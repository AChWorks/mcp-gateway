<?php

namespace App\Infrastructure\Mcp;

use App\Application\Targets\SshTargetConnectionException;
use App\Support\OperationDiagnostics;
use Closure;
use InvalidArgumentException;
use JsonException;
use Mcp\Schema\Enum\ProtocolVersion;
use stdClass;
use Throwable;

/**
 * Synchronous request/reply framing over a reliable, already admitted stdio
 * byte stream. The transport owner separates stderr, applies the same absolute
 * deadline to its I/O, and owns opening and closing the channel. No spawn,
 * reconnection, implicit authorization, HTTP envelope or automatic replay here.
 */
final class OutboundMcpLineChannel
{
    private const JSON_DECODE_DEPTH = 64;

    private string $buffer = '';

    private bool $retired = false;

    /**
     * @param  Closure(string):void  $write  Complete frame write or throw (possibly partially sent).
     * @param  Closure():?string  $read  Bounded stdout chunk, null on EOF; blocking I/O must honor deadline.
     */
    public function __construct(
        private readonly Closure $write,
        private readonly Closure $read,
        private readonly int $responseBytes,
        private readonly int $deadlineNs,
    ) {
        if ($responseBytes < 1) {
            throw new InvalidArgumentException('Outbound MCP response budget is invalid.');
        }
    }

    /**
     * @param  array<string,mixed>  $params
     * @param  Closure():void  $beforeDispatch
     * @param  (Closure(string,stdClass):void)|null  $observeMessage
     */
    public function exchange(ProtocolVersion $protocol, string $method, array $params, int|string|null $id,
        Closure $beforeDispatch, ?Closure $observeMessage = null, ?ExactMcpArguments $exactArguments = null): ?stdClass
    {
        if ($this->retired) {
            throw $this->failure('stdio_channel_unavailable', false, 'transport');
        }
        $this->assertDeadline(false);
        $this->consumeBufferedNotifications();
        try {
            $frame = OutboundMcpWire::encodeRequest(OutboundMcpWire::request($protocol, $method, $params, $id), $exactArguments)."\n";
        } catch (JsonException $exception) {
            throw new OutboundMcpFailure('invalid_arguments', 'not_executed', 'input',
                'Downstream MCP input cannot be encoded as JSON.', ['request_not_sent' => true], previous: $exception);
        }

        // Every frame, including discovery and initialization, has an
        // independent admission. Failure while writing is never proof of no-send.
        $beforeDispatch();
        $this->assertDeadline(false);
        try {
            ($this->write)($frame);
        } catch (Throwable $exception) {
            $this->retired = true;
            throw $this->failure('stdio_write_failed', true, 'transport', $exception);
        }
        if ($id === null) {
            return null;
        }

        try {
            while (true) {
                $this->assertDeadline(true);
                $line = $this->nextLine();
                try {
                    $message = json_decode($line, false, self::JSON_DECODE_DEPTH, JSON_THROW_ON_ERROR);
                } catch (JsonException $exception) {
                    throw $this->failure('invalid_response_json', true, 'response', $exception);
                }
                if (self::notification($message)) {
                    continue;
                }
                if ($message instanceof stdClass && property_exists($message, 'method')) {
                    throw $this->failure('unsupported_response_profile', true, 'response');
                }

                $wire = OutboundMcpWire::response($message, $id, $this->details(true, 'response'));
                if ($observeMessage !== null) {
                    $observeMessage($line, $wire);
                }

                return $wire;
            }
        } catch (Throwable $exception) {
            // A broken correlation or incomplete write/response must never
            // become the next operation's apparent reply on the same channel.
            $this->retired = true;
            throw $exception;
        }
    }

    private static function notification(mixed $message): bool
    {
        return $message instanceof stdClass && ($message->jsonrpc ?? null) === '2.0'
            && is_string($message->method ?? null) && ! property_exists($message, 'id')
            && ! property_exists($message, 'result') && ! property_exists($message, 'error');
    }

    private function consumeBufferedNotifications(): void
    {
        // Only complete frames already received are inspected here: never
        // perform a speculative blocking read before a new request. A stale
        // reply cannot cause a new tool dispatch while already detectable.
        while (($newline = strpos($this->buffer, "\n")) !== false) {
            $this->assertDeadline(false);
            if ($newline > $this->responseBytes) {
                $this->retired = true;
                throw $this->failure('response_too_large', false, 'response');
            }
            $line = substr($this->buffer, 0, $newline);
            $this->buffer = substr($this->buffer, $newline + 1);
            try {
                $message = json_decode($line, false, self::JSON_DECODE_DEPTH, JSON_THROW_ON_ERROR);
            } catch (JsonException $exception) {
                $this->retired = true;
                throw $this->failure('invalid_response_json', false, 'response', $exception);
            }
            if (! self::notification($message)) {
                $this->retired = true;
                throw $this->failure('invalid_rpc_envelope', false, 'response');
            }
        }
        if (strlen($this->buffer) > $this->responseBytes) {
            $this->retired = true;
            throw $this->failure('response_too_large', false, 'response');
        }
    }

    private function nextLine(): string
    {
        while (true) {
            $this->assertDeadline(true);
            $newline = strpos($this->buffer, "\n");
            if ($newline !== false) {
                if ($newline > $this->responseBytes) {
                    throw $this->failure('response_too_large', true, 'response');
                }
                $line = substr($this->buffer, 0, $newline);
                $this->buffer = substr($this->buffer, $newline + 1);

                return $line;
            }
            if (strlen($this->buffer) > $this->responseBytes) {
                throw $this->failure('response_too_large', true, 'response');
            }
            try {
                $chunk = ($this->read)();
            } catch (Throwable $exception) {
                throw $this->failure('stdio_read_failed', true, 'transport', $exception);
            }
            if ($chunk === null) {
                throw $this->failure('stdio_response_incomplete', true, 'response');
            }
            $this->buffer .= $chunk;
        }
    }

    private function assertDeadline(bool $dispatched): void
    {
        if (hrtime(true) >= $this->deadlineNs) {
            throw $this->failure('stdio_deadline_exceeded', $dispatched, 'transport');
        }
    }

    /** @return array<string,mixed> */
    private function details(bool $dispatched, string $phase): array
    {
        return [
            'failure_origin' => $phase === 'response' ? 'downstream_mcp' : 'gateway_transport',
            'failure_stage' => 'stdio_'.$phase,
            'request_not_sent' => ! $dispatched,
        ];
    }

    private function failure(string $reason, bool $dispatched, string $phase, ?Throwable $previous = null): OutboundMcpFailure
    {
        if ($previous instanceof SshTargetConnectionException) {
            $reason = $previous->reason;
        }

        $details = [...$this->details($dispatched, $phase), ...($previous instanceof SshTargetConnectionException ? $previous->diagnostics : [])];
        if ($reason === 'invalid_response_json' && $previous instanceof JsonException) {
            $details = [...$details, ...OperationDiagnostics::jsonDecodeContext($previous, self::JSON_DECODE_DEPTH)];
            if ($previous->getCode() === JSON_ERROR_DEPTH) {
                $details['failure_origin'] = 'gateway_response';
            }
        }

        return new OutboundMcpFailure($reason, $dispatched ? 'unknown' : 'not_executed', $phase,
            'Downstream MCP stdio exchange failed; no automatic replay occurred.',
            $details,
            previous: $previous);
    }
}
