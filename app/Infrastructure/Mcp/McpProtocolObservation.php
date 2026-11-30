<?php

namespace App\Infrastructure\Mcp;

use App\Infrastructure\Activity\ActivityRecorder;
use App\Support\CorrelationId;
use Illuminate\Http\Request;
use Mcp\Event\ErrorEvent;
use Mcp\Event\ResponseEvent;
use Mcp\Schema\Result\CallToolResult;
use Mcp\Schema\Result\InitializeResult;
use Mcp\Schema\Result\ListToolsResult;
use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\Http\Message\ResponseInterface;
use Throwable;

/**
 * Request-local MCP boundary evidence. SDK events distinguish protocol
 * responses from HTTP success without copying normal Tool outputs. A single
 * scoped Activity record per HTTP request avoids per-message amplification.
 */
final class McpProtocolObservation implements EventDispatcherInterface
{
    private int $started = 0;

    private int $responses = 0;

    private int $failures = 0;

    /** @var array<string,mixed> */
    private array $evidence = [];

    public function __construct(private readonly ActivityRecorder $activity)
    {
        $this->started = hrtime(true);
    }

    public function dispatch(object $event): object
    {
        try {
            if ($event instanceof ResponseEvent || $event instanceof ErrorEvent) {
                $this->responses++;
                $method = self::method($event->getRequest()::getMethod());
                $protocol = $event->getSession()->get('protocol_version');
                $base = ['method' => $method, 'protocol_version' => $protocol, 'observation' => 'sdk_response'];
                if ($event instanceof ErrorEvent) {
                    $error = $event->getError();
                    $this->rememberFailure([
                        ...$base, 'result_kind' => 'jsonrpc_error', 'jsonrpc_code' => $error->code,
                        // SDK validation/unknown-method messages may quote
                        // arbitrary input. Do not persist caller data here.
                        'message_omitted' => true,
                    ], $event->getThrowable());
                } else {
                    $result = $event->getResponse()->result;
                    if ($result instanceof CallToolResult && $result->isError) {
                        $this->rememberFailure([...$base, 'result_kind' => 'tool_error', 'message_omitted' => true]);
                    } elseif ($this->evidence === [] && $result instanceof ListToolsResult) {
                        $this->evidence = [
                            ...$base, 'result_kind' => 'inventory',
                            'tool_count' => count($result->tools),
                            'inventory_sha256' => hash('sha256', json_encode($result->tools, JSON_THROW_ON_ERROR)),
                            'has_more' => $result->nextCursor !== null,
                        ];
                    } elseif ($this->evidence === [] && $result instanceof InitializeResult) {
                        $this->evidence = [
                            ...$base, 'result_kind' => 'initialized',
                            'protocol_version' => $result->protocolVersion->value ?? $protocol,
                        ];
                    }
                }
            }
        } catch (Throwable) {
            // Observability must not change SDK execution or its response.
        }

        return $event;
    }

    /** @param array<string,mixed> $details */
    private function rememberFailure(array $details, ?Throwable $cause = null): void
    {
        $this->failures++;
        if ($this->failures === 1) {
            $this->evidence = [
                ...$details,
                ...($cause !== null ? ['exception_class' => $cause::class] : []),
            ];
        }
    }

    public function finish(Request $request, ResponseInterface $response): void
    {
        try {
            $status = $response->getStatusCode();
            // Modern discover and several early wire errors bypass SDK
            // response events. Inspect only a small, seekable JSON envelope;
            // never read/consume a streamed result or duplicate a Tool body.
            if ($this->responses === 0 && $request->isMethod('POST')) {
                $this->inspectEnvelope($response);
            }
            if ($status >= 400 && $this->failures === 0) {
                $this->rememberFailure([
                    'method' => 'unknown', 'result_kind' => 'http_rejected',
                    'observation' => 'http_only',
                ]);
            }
            if ($this->evidence === [] && $request->isMethod('DELETE')) {
                $this->evidence = [
                    'method' => 'session_delete', 'result_kind' => 'http_only', 'observation' => 'http_only',
                ];
            }
            if ($this->evidence === []) {
                return;
            }

            $this->record($request, $status);
        } catch (Throwable) {
            // The HTTP response remains authoritative even if observation fails.
        }
    }

    public function failed(Request $request, Throwable $exception): void
    {
        try {
            $this->rememberFailure([
                'method' => 'unknown', 'result_kind' => 'server_exception', 'observation' => 'server_exception',
                'message_omitted' => true,
            ], $exception);
            $this->record($request, null);
        } catch (Throwable) {
            // Do not replace the original exception.
        }
    }

    private function inspectEnvelope(ResponseInterface $response): void
    {
        $stream = $response->getBody();
        $size = $stream->getSize();
        if (! str_starts_with(strtolower($response->getHeaderLine('Content-Type')), 'application/json')
            || ! $stream->isSeekable() || $size === null
            || $size > (int) config('activity.diagnostic_details_max_bytes', 131072)) {
            return;
        }

        $position = $stream->tell();
        try {
            $stream->rewind();
            $envelope = json_decode($stream->getContents(), true, 512, JSON_THROW_ON_ERROR);
        } catch (Throwable) {
            return;
        } finally {
            $stream->seek($position);
        }

        if (! is_array($envelope) || ($envelope['jsonrpc'] ?? null) !== '2.0') {
            return;
        }
        $code = $envelope['error']['code'] ?? null;
        if (is_int($code)) {
            $this->rememberFailure([
                'method' => 'unknown', 'result_kind' => 'jsonrpc_error',
                'jsonrpc_code' => $code, 'observation' => 'wire_envelope', 'message_omitted' => true,
            ]);
        } elseif (is_array($envelope['result']['supportedVersions'] ?? null)
            && is_array($envelope['result']['capabilities'] ?? null)) {
            $this->evidence = [
                'method' => 'server/discover', 'result_kind' => 'discovered',
                'observation' => 'wire_envelope',
            ];
        }
    }

    private function record(Request $request, ?int $status): void
    {
        $details = [
            ...$this->evidence,
            'http_status' => $status,
            'duration_ms' => intdiv(max(0, hrtime(true) - $this->started), 1_000_000),
            'sdk_response_count' => $this->responses,
            'observed_failure_count' => $this->failures,
        ];
        $failure = $this->failures > 0;
        $serverFailure = $status === null || $status >= 500
            || ($details['jsonrpc_code'] ?? null) === -32603;
        if ($status === null || $status >= 500) {
            $request->attributes->set('gateway_error_logged', true);
        }
        $this->activity->record(CorrelationId::current(), 'mcp-protocol', $failure ? 'failure' : 'success', null,
            $failure ? ($serverFailure ? 'mcp_protocol_server_failure' : 'mcp_protocol_rejected') : null,
            ['mcp_boundary' => $details]);
    }

    private static function method(string $method): string
    {
        return in_array($method, ['initialize', 'server/discover', 'tools/list', 'tools/call', 'ping',
            'resources/list', 'resources/read', 'prompts/list', 'prompts/get'], true) ? $method : 'other';
    }
}
