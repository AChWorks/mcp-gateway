<?php

namespace App\Infrastructure\Mcp;

use App\Infrastructure\Activity\ActivityRecorder;
use App\Support\CorrelationId;
use App\Support\OperationDiagnostics;
use Illuminate\Http\Request;
use Mcp\Event\ErrorEvent;
use Mcp\Event\RequestEvent;
use Mcp\Event\ResponseEvent;
use Mcp\Exception\ToolNotFoundException;
use Mcp\Schema\Result\CallToolResult;
use Mcp\Schema\Result\InitializeResult;
use Mcp\Schema\Result\ListToolsResult;
use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Log\AbstractLogger;
use Stringable;
use Throwable;

/**
 * Request-local MCP boundary evidence. SDK events distinguish protocol
 * responses from HTTP success without copying normal Tool outputs. A single
 * scoped Activity record per HTTP request avoids per-message amplification.
 */
final class McpProtocolObservation extends AbstractLogger implements EventDispatcherInterface
{
    private int $started = 0;

    private int $responses = 0;

    private int $failures = 0;

    /** @var array<string,mixed> */
    private array $exceptionEvidence = [];

    /** @var array<string,mixed> */
    private array $sdkException = [];

    private bool $insideRequest = false;

    /** @var array<string,mixed> */
    private array $evidence = [];

    public function __construct(private readonly ActivityRecorder $activity)
    {
        $this->started = hrtime(true);
    }

    /**
     * SDK catches some exceptions before emitting an ErrorEvent without a cause.
     * Capture only typed exception metadata, never SDK log messages/arguments.
     */
    public function log($level, string|Stringable $message, array $context = []): void
    {
        if ($this->insideRequest && $level === 'error' && $this->sdkException === []
            && ($context['exception'] ?? null) instanceof Throwable) {
            try {
                $this->sdkException = OperationDiagnostics::unexpectedExceptionContext($context['exception']);
            } catch (Throwable) {
                // Logging is not part of the protocol outcome.
            }
        }
    }

    public function dispatch(object $event): object
    {
        try {
            if ($event instanceof RequestEvent) {
                $this->insideRequest = true;
                $this->sdkException = [];
            }
            if ($event instanceof ResponseEvent || $event instanceof ErrorEvent) {
                $this->insideRequest = false;
                $this->responses++;
                $method = self::method($event->getRequest()::getMethod());
                $protocol = $event->getSession()->get('protocol_version');
                $base = ['method' => $method, 'protocol_version' => $protocol, 'observation' => 'sdk_response'];
                if ($event instanceof ErrorEvent) {
                    $error = $event->getError();
                    $reason = null;
                    if ($method === 'tools/call' && $error->code === -32602) {
                        if (($this->sdkException['exception_class'] ?? null) === ToolNotFoundException::class) {
                            $reason = 'tool_not_registered';
                        } elseif (is_array($error->data) && is_array($error->data['validation_errors'] ?? null)
                            && $error->data['validation_errors'] !== []) {
                            $reason = 'tool_arguments_invalid';
                        }
                    }
                    $this->rememberFailure([
                        ...$base, 'result_kind' => 'jsonrpc_error', 'jsonrpc_code' => $error->code,
                        ...($reason !== null ? ['reason' => $reason] : []),
                        // SDK validation/unknown-method messages may quote
                        // arbitrary input. Do not persist caller data here.
                        'message_omitted' => true,
                    ], $event->getThrowable());
                    if ($this->failures === 1 && $this->exceptionEvidence === [] && ($error->code === -32603 || $reason === 'tool_not_registered')) {
                        $this->exceptionEvidence = $this->sdkException;
                    }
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
                            'protocol_version' => $result->protocolVersion->value,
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
            $this->evidence = $details;
            $this->exceptionEvidence = $cause !== null ? OperationDiagnostics::unexpectedExceptionContext($cause) : [];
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
                try {
                    $this->inspectEnvelope($response);
                } catch (Throwable) {
                    // A failed inspection must not erase observed HTTP status.
                }
            }
            if ($status >= 400 && $this->failures === 0) {
                $this->rememberFailure([
                    'method' => 'unknown', 'result_kind' => 'http_rejected',
                    'observation' => 'http_only',
                ]);
            }
            if ($this->evidence === [] && $this->responses === 0 && $request->isMethod('POST')
                && in_array($this->declaredMethod($request), ['initialize', 'server/discover', 'tools/list'], true)) {
                // HTTP-only evidence is explicitly not inventory proof.
                $this->evidence = ['method' => 'unknown', 'result_kind' => 'http_only', 'observation' => 'http_only'];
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

    /** A local response returned before the SDK could construct an envelope. */
    public function rejected(Request $request, int $status, string $reason): void
    {
        try {
            $this->rememberFailure([
                'method' => 'unknown', 'result_kind' => 'http_rejected',
                'observation' => 'http_only', 'reason' => $reason,
            ]);
            $this->record($request, $status);
        } catch (Throwable) {
            // Preserve the original HTTP response.
        }
    }

    public function failed(Request $request, Throwable $exception): void
    {
        try {
            $this->rememberFailure([
                'method' => 'unknown', 'result_kind' => 'server_exception', 'observation' => 'server_exception',
                'message_omitted' => true,
            ], $exception);
            $this->record($request, 500);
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
        if (($details['method'] ?? null) === 'unknown') {
            $declared = $this->declaredMethod($request);
            if ($declared !== null) {
                $details['requested_method'] = $declared;
            }
        }
        $failure = $this->failures > 0;
        $serverFailure = $status === null || $status >= 500
            || ($details['jsonrpc_code'] ?? null) === -32603;
        if ($status === null || $status >= 500) {
            $request->attributes->set('gateway_error_logged', true);
        }
        $code = $failure ? ($serverFailure ? 'mcp_protocol_server_failure'
            : (($details['result_kind'] ?? null) === 'tool_error' ? 'mcp_tool_error' : 'mcp_protocol_rejected')) : null;
        $context = ['mcp_boundary' => $details, ...$this->exceptionEvidence];
        if (! $serverFailure && $code !== 'mcp_tool_error') {
            $this->activity->recordRoutine(CorrelationId::current(), 'mcp-protocol', $failure ? 'failure' : 'success', $code, $context);
        } else {
            $this->activity->record(CorrelationId::current(), 'mcp-protocol', 'failure', null, $code, $context);
        }
    }

    private function declaredMethod(Request $request): ?string
    {
        // A declared method is not proof of dispatch. Retain only known
        // protocol labels; never arbitrary IDs, headers or argument values.
        $declared = $request->headers->get('Mcp-Method');
        if (! is_string($declared) && $request->isJson()
            && strlen($request->getContent()) <= (int) config('activity.diagnostic_details_max_bytes', 131072)) {
            $declared = $request->json('method');
        }

        return is_string($declared) ? self::method($declared) : null;
    }

    private static function method(string $method): string
    {
        return in_array($method, OperationDiagnostics::MCP_METHODS, true) ? $method : 'other';
    }
}
