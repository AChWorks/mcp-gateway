<?php

namespace App\Infrastructure\Mcp;

use App\Infrastructure\Http\SafeHttpClient;
use App\Infrastructure\Http\SafeHttpResponse;
use App\Support\DiagnosticRedactor;
use App\Support\OperationDiagnostics;
use App\Support\OperationTiming;
use Closure;
use Illuminate\Support\Facades\Cache;
use JsonException;
use Mcp\Client\Stateless\HeaderFactory;
use Mcp\Client\Stateless\RequestEnvelope;
use Mcp\Client\Stateless\ToolCatalog;
use Mcp\Schema\ClientCapabilities;
use Mcp\Schema\Enum\ProtocolVersion;
use Mcp\Schema\Implementation;
use stdClass;
use Throwable;

/**
 * Shared, synchronous Streamable HTTP JSON wire profiles. The existing SDK
 * supplies canonical modern metadata/routing headers; SafeHttpClient owns
 * actual egress, deadlines, bounded response bytes and final admission.
 *
 * No credentials, catalog or execution authority are cached here. A small
 * observed protocol hint merely avoids repeated negotiation on a verified
 * connection; no operation is replayed following a remote failure.
 */
final readonly class OutboundMcpTransport
{
    private const MODERN = ProtocolVersion::V2026_07_28;

    private const LEGACY = ProtocolVersion::V2025_11_25;

    // A bounded local observation lifetime, not a server discovery cache TTL
    // or grant lifetime. Legacy endpoints can upgrade independently.
    private const OBSERVATION_SECONDS = 300;

    public function __construct(private SafeHttpClient $http) {}

    /**
     * @param  array<string,mixed>  $params
     * @param  Closure():void  $beforeDispatch
     * @param  array<string,mixed>|null  $toolSchema  Exact currently selected tool schema, when needed for mirrored headers.
     */
    public function post(
        OutboundMcpConnection $connection,
        string $method,
        array $params,
        int|string|null $id,
        Closure $beforeDispatch,
        ?int $responseLimit = null,
        ?OperationTiming $timing = null,
        ?int $requestLimit = null,
        ?array $toolSchema = null,
    ): SafeHttpResponse {
        $payload = [
            'jsonrpc' => '2.0',
            ...($id === null ? [] : ['id' => $id]),
            'method' => $method,
            ...($params === [] && $id === null ? [] : ['params' => $params === [] ? (object) [] : $params]),
        ];
        $headers = $this->headers($connection);
        if ($connection->protocol->isModern()) {
            $envelope = new RequestEnvelope($connection->protocol, new ClientCapabilities, new Implementation('mcp-gateway', '1'));
            $payload = $envelope->stamp($payload);
            $catalog = new ToolCatalog;
            if ($method === 'tools/call' && $toolSchema !== null && is_string($params['name'] ?? null)) {
                $catalog->record([['name' => $params['name'], 'inputSchema' => $toolSchema]]);
                if ($catalog->isRejected($params['name'])) {
                    throw $this->failure('unsupported_tool_schema', 'input', false);
                }
            }
            $headers = [...$headers, ...(new HeaderFactory($catalog))->forMessage($payload, $connection->protocol)];
        }

        foreach ($headers as $value) {
            if (preg_match('/[\x00-\x1f\x7f]/', $value) === 1) {
                throw $this->failure('invalid_header', 'input', false);
            }
        }

        if ($requestLimit !== null) {
            try {
                $length = strlen(json_encode($payload, JSON_THROW_ON_ERROR));
            } catch (JsonException $exception) {
                throw new OutboundMcpFailure('invalid_arguments', 'not_executed', 'input', 'Downstream MCP input cannot be encoded as JSON.', previous: $exception);
            }
            if ($length > $requestLimit) {
                throw $this->failure('request_too_large', 'input', false);
            }
        }

        return $this->http->postJson($connection->resourceUrl, $payload, $headers, $responseLimit, $timing, $connection->relay, $beforeDispatch);
    }

    /**
     * Preserve wire JSON types. In particular {} is never a list and null
     * never stands for an absent member. Provider projections happen outside.
     */
    public function decode(SafeHttpResponse $response, int|string $id, ProtocolVersion $protocol): stdClass
    {
        if ($protocol->isModern() && ($response->header('Mcp-Session-Id') !== null
            || strtolower(trim(explode(';', $response->header('Content-Type') ?? '', 2)[0])) !== 'application/json')) {
            throw $this->failure('unsupported_response_profile', 'response', true);
        }

        try {
            $wire = json_decode($response->body, false, 64, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new OutboundMcpFailure('invalid_response_json', 'unknown', 'response', 'Downstream MCP returned an invalid JSON response.', previous: $exception);
        }
        if (! $wire instanceof stdClass) {
            throw $this->failure('invalid_response_json', 'response', true);
        }
        if (($wire->jsonrpc ?? null) !== '2.0' || ($wire->id ?? null) !== $id
            || property_exists($wire, 'result') === property_exists($wire, 'error')) {
            throw $this->failure('invalid_rpc_envelope', 'response', true);
        }
        if (property_exists($wire, 'error')) {
            if (! $wire->error instanceof stdClass || ! is_int($wire->error->code ?? null)
                || ! is_string($wire->error->message ?? null)) {
                throw $this->failure('invalid_rpc_envelope', 'response', true);
            }
        } elseif (! $wire->result instanceof stdClass) {
            throw $this->failure('invalid_rpc_result', 'response', true);
        }

        return $wire;
    }

    /** @param array<string,mixed> $result */
    public static function validDiscovery(array $result): bool
    {
        $versions = $result['supportedVersions'] ?? null;

        return self::validCacheableResult($result) && is_array($versions) && array_is_list($versions)
            && $versions !== [] && count(array_filter($versions, 'is_string')) === count($versions)
            && ($result['capabilities'] ?? null) instanceof stdClass;
    }

    /** @param array<string,mixed> $result */
    public static function validCacheableResult(array $result): bool
    {
        return ($result['resultType'] ?? null) === 'complete'
            && in_array($result['cacheScope'] ?? null, ['private', 'public'], true)
            && is_int($result['ttlMs'] ?? null) && $result['ttlMs'] >= 0;
    }

    /** @param array<string,mixed> $result */
    public function assertCompleteToolResult(array $result, ProtocolVersion $protocol): void
    {
        if ($protocol->isModern() && ($result['resultType'] ?? null) !== 'complete') {
            throw $this->failure('unsupported_result_type', 'response', true);
        }
        if (! is_array($result['content'] ?? null) || ! array_is_list($result['content'])
            || (array_key_exists('isError', $result) && ! is_bool($result['isError']))) {
            throw $this->failure('invalid_tool_result', 'response', true);
        }
        foreach ($result['content'] as $block) {
            if (! self::validContentBlock($block)) {
                throw $this->failure('invalid_tool_result', 'response', true);
            }
        }
        if (! $protocol->isModern() && isset($result['structuredContent']) && ! $result['structuredContent'] instanceof stdClass) {
            throw $this->failure('invalid_tool_result', 'response', true);
        }
    }

    /**
     * The scope is a connector-owned exact binding identity, including route
     * epoch and credential generation where applicable. The hint cannot be
     * borrowed across endpoint, binding or bearer. It is not a discover-result
     * cache (the provider may advertise ttlMs=0). Each call still reauthorizes.
     *
     * @template T
     *
     * @param  Closure():void  $beforeDispatch
     * @param  Closure():void  $beforeCleanup
     * @param  callable(OutboundMcpConnection):T  $operation
     * @return T
     */
    public function withConnection(
        OutboundMcpConnection $endpoint,
        string $scope,
        Closure $beforeDispatch,
        Closure $beforeCleanup,
        callable $operation,
        ?OperationTiming $timing = null,
    ): mixed {
        $key = 'outbound-mcp:observed-profile:'.hash('sha256', serialize([$scope, $endpoint->resourceUrl, hash('sha256', $endpoint->authorizationHeader())]));
        $version = $this->observedVersion($key);
        $cold = $version === null;
        $openedAt = $timing?->stamp() ?? 0;
        $connection = null;
        try {
            if ($version === null) {
                $version = $this->negotiate($endpoint, $beforeDispatch, $timing);
            }
            $connection = $endpoint->using($version);
            if ($version === self::LEGACY) {
                $connection = $this->initialize($connection, $beforeDispatch, $timing);
                // Every initialize-capable peer gets the standard notification.
                // It has no JSON-RPC id and cannot execute an application tool.
                $notification = $this->post($connection, 'notifications/initialized', [], null, $beforeDispatch, timing: $timing);
                if ($notification->status !== 202) {
                    $this->requireHttpSuccess($notification, $connection);
                    throw $this->failure('unsupported_response_profile', 'initialize', true);
                }
            }
            if ($cold) {
                $this->rememberVersion($key, $version);
            }
        } catch (Throwable $exception) {
            $this->forgetVersion($key);
            if ($connection !== null) {
                $this->close($connection, $beforeCleanup, $timing);
            }
            throw $exception;
        } finally {
            $timing?->finish('mcp_initialize_ms', $openedAt);
        }

        try {
            return $operation($connection);
        } catch (Throwable $exception) {
            // A stale profile can be retried only as a new, separately
            // authorized operation. Never downgrade/replay an effectful call.
            // A connector exception may wrap the shared wire failure; inspect
            // that chain rather than depend on product-specific error strings.
            for ($cause = $exception; $cause !== null; $cause = $cause->getPrevious()) {
                if ($cause instanceof OutboundMcpFailure && in_array($cause->phase, ['http', 'protocol', 'response'], true)) {
                    $this->forgetVersion($key);
                    break;
                }
            }
            throw $exception;
        } finally {
            $this->close($connection, $beforeCleanup, $timing);
        }
    }

    public function requireHttpSuccess(SafeHttpResponse $response, OutboundMcpConnection $connection): void
    {
        if ($response->status === 200) {
            return;
        }

        throw new OutboundMcpFailure(
            match ($response->status) {
                401 => 'downstream_unauthenticated',
                403 => 'downstream_forbidden',
                400, 426 => 'downstream_protocol_rejected',
                default => 'downstream_http_failure',
            },
            'unknown', 'http', 'Downstream MCP rejected the request; no automatic replay occurred.',
            ['http_status' => $response->status],
            upstreamRequestId: self::safeId($response->header('X-Request-ID'), $connection->authorizationHeader()),
        );
    }

    private function negotiate(OutboundMcpConnection $endpoint, Closure $beforeDispatch, ?OperationTiming $timing): ProtocolVersion
    {
        $modern = $endpoint->using(self::MODERN);
        $id = bin2hex(random_bytes(8));
        $response = $this->post($modern, 'server/discover', [], $id, $beforeDispatch, timing: $timing);

        // Authentication, transport failure, arbitrary HTML/404, or malformed
        // messages do not establish legacy support. Only a matched explicit
        // discovery rejection or an advertised supported version can select
        // the handshake lane. The legacy initialize then confirms that lane.
        if (! in_array($response->status, [200, 400, 426], true)) {
            $this->requireHttpSuccess($response, $modern);
        }
        $wire = $this->decode($response, $id, self::MODERN);
        if (property_exists($wire, 'error')) {
            // Pre-modern peers may reject a request without a session as
            // Invalid Request (-32600), rather than Method Not Found (-32601).
            // This fallback is ONLY for discovery, not for ordinary calls.
            if (in_array($wire->error->code, [-32600, -32601], true)) {
                return self::LEGACY;
            }
            if ($wire->error->code === -32022) {
                $supported = $wire->error->data->supported ?? null;
                if (is_array($supported) && in_array(self::LEGACY->value, $supported, true)) {
                    return self::LEGACY;
                }
            }
            throw new OutboundMcpFailure('unsupported_protocol', 'unknown', 'protocol',
                'Downstream MCP discovery was rejected.', [
                    'rpc_code' => $wire->error->code,
                    ...OperationDiagnostics::safeContext(['source_error_message' => self::redactText($wire->error->message, $modern->authorizationHeader())]),
                ]);
        }
        $this->requireHttpSuccess($response, $modern);
        $result = get_object_vars($wire->result);
        if (! self::validDiscovery($result)) {
            throw $this->failure('invalid_discovery', 'discovery', true);
        }
        if (in_array(self::MODERN->value, $result['supportedVersions'], true)) {
            return self::MODERN;
        }
        if (in_array(self::LEGACY->value, $result['supportedVersions'], true)) {
            return self::LEGACY;
        }

        throw $this->failure('unsupported_protocol', 'protocol', true);
    }

    private function initialize(OutboundMcpConnection $connection, Closure $beforeDispatch, ?OperationTiming $timing): OutboundMcpConnection
    {
        $response = $this->post($connection, 'initialize', [
            'protocolVersion' => $connection->protocol->value,
            'capabilities' => (object) [],
            'clientInfo' => ['name' => 'mcp-gateway', 'version' => '1'],
        ], 1, $beforeDispatch, timing: $timing);
        $this->requireHttpSuccess($response, $connection);
        $wire = $this->decode($response, 1, $connection->protocol);
        if (! isset($wire->result) || ($wire->result->protocolVersion ?? null) !== $connection->protocol->value
            || ! ($wire->result->capabilities ?? null) instanceof stdClass) {
            throw $this->failure('unsupported_protocol', 'initialize', true);
        }

        $sessionId = $response->header('Mcp-Session-Id');
        // Streamable HTTP permits sessionless legacy peers. If a session is
        // issued, HTTP header safety is intrinsic; no arbitrary ID length cap.
        if ($sessionId !== null && preg_match('/^[\x21-\x7e]+$/D', $sessionId) !== 1) {
            throw $this->failure('invalid_session', 'initialize', true);
        }

        return $connection->using($connection->protocol, $sessionId);
    }

    private function close(OutboundMcpConnection $connection, Closure $beforeCleanup, ?OperationTiming $timing): void
    {
        if ($connection->sessionId === null) {
            return;
        }
        $started = $timing?->stamp() ?? 0;
        try {
            $this->http->delete($connection->resourceUrl, $this->headers($connection), $timing, $connection->relay, $beforeCleanup);
        } catch (Throwable) {
            // Best effort only; never replace the authoritative operation
            // result or attempt cleanup through a retired connection binding.
        } finally {
            $timing?->finish('mcp_close_ms', $started);
        }
    }

    /** @return array<string,string> */
    private function headers(OutboundMcpConnection $connection): array
    {
        return [
            'Authorization' => $connection->authorizationHeader(),
            'Accept' => 'application/json, text/event-stream',
            'MCP-Protocol-Version' => $connection->protocol->value,
            'X-MCP-Gateway-Correlation-ID' => $connection->correlationId,
            ...($connection->sessionId === null ? [] : ['Mcp-Session-Id' => $connection->sessionId]),
        ];
    }

    private function observedVersion(string $key): ?ProtocolVersion
    {
        try {
            $value = Cache::get($key);

            return match ($value) {
                self::MODERN->value => self::MODERN,
                self::LEGACY->value => self::LEGACY,
                default => null,
            };
        } catch (Throwable) {
            return null;
        }
    }

    private function rememberVersion(string $key, ProtocolVersion $version): void
    {
        try {
            // Do not extend the original observation forever on warm calls.
            Cache::add($key, $version->value, self::OBSERVATION_SECONDS);
        } catch (Throwable) {
            // Cache is optional; current authorization and wire remain valid.
        }
    }

    private function forgetVersion(string $key): void
    {
        try {
            Cache::forget($key);
        } catch (Throwable) {
            // A stale hint can never authorize or trigger a replay.
        }
    }

    private static function validContentBlock(mixed $block): bool
    {
        if (! $block instanceof stdClass) {
            return false;
        }

        return match ($block->type ?? null) {
            'text' => is_string($block->text ?? null),
            'image', 'audio' => is_string($block->data ?? null) && is_string($block->mimeType ?? null),
            'resource_link' => is_string($block->name ?? null) && is_string($block->uri ?? null),
            'resource' => ($block->resource ?? null) instanceof stdClass
                && is_string($block->resource->uri ?? null)
                && (is_string($block->resource->text ?? null) || is_string($block->resource->blob ?? null)),
            default => false,
        };
    }

    /** Preserve bounded original error text; never infer execution status from it.
     * @param  array<string,mixed>  $result
     * @return array<string,mixed>
     */
    public function toolErrorEvidence(array $result, string $authorization): array
    {
        $texts = [];
        foreach ($result['content'] ?? [] as $block) {
            if ($block instanceof stdClass && ($block->type ?? null) === 'text' && is_string($block->text ?? null)) {
                $texts[] = self::redactText($block->text, $authorization);
            }
        }

        return $texts === [] ? [] : OperationDiagnostics::safeContext(['source_error_details' => $texts]);
    }

    public static function redactText(string $text, string $authorization): string
    {
        $token = str_starts_with($authorization, 'Bearer ') ? substr($authorization, 7) : '';

        return DiagnosticRedactor::text($token !== '' ? str_replace([$authorization, $token], '[redacted]', $text) : $text);
    }

    public static function safeId(mixed $value, string $authorization = '', int $maxBytes = 128): ?string
    {
        $token = str_starts_with($authorization, 'Bearer ') ? substr($authorization, 7) : '';

        return is_string($value) && $value !== '' && strlen($value) <= $maxBytes
            && preg_match('/[\x00-\x1f\x7f]/', $value) !== 1
            && ($token === '' || ! str_contains($value, $token)) ? $value : null;
    }

    private function failure(string $reason, string $phase, bool $dispatched): OutboundMcpFailure
    {
        return new OutboundMcpFailure($reason, $dispatched ? 'unknown' : 'not_executed', $phase, 'Downstream MCP message is invalid or incompatible.');
    }
}
