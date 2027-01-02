<?php

namespace App\Infrastructure\Mcp;

use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\SafeHttpClient;
use App\Infrastructure\Http\SafeHttpResponse;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use App\Support\DiagnosticRedactor;
use App\Support\JsonFidelity;
use App\Support\OperationDiagnostics;
use App\Support\OperationTiming;
use Closure;
use JsonException;
use Mcp\Client\Stateless\HeaderFactory;
use Mcp\Client\Stateless\ToolCatalog;
use Mcp\Client\Transport\SseParser;
use Mcp\Schema\Enum\ProtocolVersion;
use Mcp\Schema\Wire\McpHeader;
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

    private const JSON_DECODE_DEPTH = 64;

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
        ?ExactMcpArguments $exactArguments = null,
    ): SafeHttpResponse {
        $payload = OutboundMcpWire::request($connection->protocol, $method, $params, $id);
        $headers = $this->headers($connection);
        if ($connection->protocol->isModern()) {
            $catalog = new ToolCatalog;
            if ($method === 'tools/call' && $toolSchema !== null && is_string($params['name'] ?? null)) {
                $catalog->record([['name' => $params['name'], 'inputSchema' => $toolSchema]]);
                if ($catalog->isRejected($params['name'])) {
                    throw $this->failure('unsupported_tool_schema', 'input', false);
                }
            }
            $headerPayload = $payload;
            // The SDK traverses decoded associative arrays. Give it the JSON
            // semantics of schema-mirrored arguments, not PHP object identity.
            // No duplicate argument encoding for calls without annotations
            // (notably the WordPress provider wrapper and its large payloads).
            $hasMirroredArguments = $toolSchema !== null && McpHeader::annotations($toolSchema) !== [];
            if ($hasMirroredArguments) {
                try {
                    $headerPayload['params']['arguments'] = json_decode(
                        $exactArguments->json ?? json_encode($params['arguments'] ?? (object) [], JSON_THROW_ON_ERROR),
                        true, 512, JSON_THROW_ON_ERROR,
                    );
                } catch (JsonException $exception) {
                    throw new OutboundMcpFailure('invalid_arguments', 'not_executed', 'input', 'Downstream MCP input cannot be encoded as JSON.', ['request_not_sent' => true], previous: $exception);
                }
            }
            $factory = new HeaderFactory($catalog);
            $mirrored = $factory->forMessage($headerPayload, $connection->protocol);
            if ($exactArguments !== null && $hasMirroredArguments) {
                // Required routing metadata must remain consistent with
                // the original application values. Compare using the same
                // SDK factory; never dispatch the alternate projection.
                $exactHeaderPayload = $headerPayload;
                $exactHeaderPayload['params']['arguments'] = json_decode(
                    json_encode($exactArguments->numericProjection, JSON_THROW_ON_ERROR), true, 512, JSON_THROW_ON_ERROR,
                );
                if ($factory->forMessage($exactHeaderPayload, $connection->protocol) !== $mirrored) {
                    // The pinned SDK cannot form the required header for
                    // this exact value. Do not silently fall back to a
                    // rounded request, or fabricate routing metadata.
                    throw new OutboundMcpFailure('unsupported_argument_representation', 'not_executed', 'input',
                        'The current SDK cannot represent a required MCP parameter header faithfully.', [
                            'failure_origin' => 'gateway_admission', 'failure_stage' => 'admission',
                            'request_not_sent' => true,
                            'source_error_message' => 'Required MCP parameter header cannot represent the supplied numeric value with the current SDK.',
                        ]);
                }
            }
            $headers = [...$headers, ...$mirrored];
        }

        foreach ($headers as $value) {
            if (preg_match('/[\x00-\x1f\x7f]/', $value) === 1) {
                throw $this->failure('invalid_header', 'input', false);
            }
        }

        try {
            $encoded = $exactArguments === null ? null : OutboundMcpWire::encodeRequest($payload, $exactArguments);
            $length = $requestLimit === null ? null : strlen($encoded ?? json_encode($payload, JSON_THROW_ON_ERROR));
        } catch (JsonException $exception) {
            throw new OutboundMcpFailure('invalid_arguments', 'not_executed', 'input', 'Downstream MCP input cannot be encoded as JSON.', previous: $exception);
        }
        if ($requestLimit !== null && $length !== null && $length > $requestLimit) {
            throw $this->failure('request_too_large', 'input', false);
        }

        try {
            $response = $this->clientFor($connection)->postJson($connection->resourceUrl, $encoded ?? $payload, $headers, $responseLimit, $timing, $connection->relay, $beforeDispatch, $connection->httpBudget, $connection->privateRoute, registeredMcpEndpoint: true);
            $connection->observeResponse($response);

            return $response;
        } catch (UnsafeOutboundTarget|OutboundRequestException $exception) {
            throw self::transportFailure($exception, $method);
        }
    }

    /**
     * Preserve wire JSON types. In particular {} is never a list and null
     * never stands for an absent member. Provider projections happen outside.
     *
     * @param  (Closure(string,stdClass):void)|null  $observeMessage  Validated matching message; request-local, never logged.
     */
    public function decode(SafeHttpResponse $response, int|string $id, ProtocolVersion $protocol, string $stage = 'response_body', bool $allowCompletedSse = false, ?Closure $observeMessage = null): stdClass
    {
        $details = [
            'http_status' => $response->status, 'failure_origin' => 'downstream_mcp',
            'failure_stage' => $stage, 'request_not_sent' => false,
        ];
        $mediaType = strtolower(trim(explode(';', $response->header('Content-Type') ?? '', 2)[0]));
        $completedSse = $allowCompletedSse && $mediaType === 'text/event-stream';
        if ($protocol->isModern() && ($response->header('Mcp-Session-Id') !== null
            || ($mediaType !== 'application/json' && ! $completedSse))) {
            throw $this->failure('unsupported_response_profile', 'response', true, $details);
        }

        try {
            $messageJson = $response->body;
            $wire = $completedSse
                ? $this->completedSseResponse($response->body, $id, $details, $messageJson)
                : json_decode($messageJson, false, self::JSON_DECODE_DEPTH, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            $details = [...$details, ...OperationDiagnostics::jsonDecodeContext($exception, self::JSON_DECODE_DEPTH)];
            if ($exception->getCode() === JSON_ERROR_DEPTH) {
                $details['failure_origin'] = 'gateway_response';
            }
            throw new OutboundMcpFailure('invalid_response_json', 'unknown', 'response',
                'Downstream MCP response could not be decoded as JSON within the current decoder profile.', $details, previous: $exception);
        }

        $wire = OutboundMcpWire::response($wire, $id, $details);
        if ($observeMessage !== null) {
            $observeMessage($messageJson, $wire);
        }

        return $wire;
    }

    /**
     * Only a completed, bounded POST response, not a live subscription or
     * resumable stream. The pinned SDK parser owns SSE framing; decode its
     * data as objects here to preserve wire JSON identity.
     *
     * @param  array<string,mixed>  $details
     */
    private function completedSseResponse(string $body, int|string $id, array $details, string &$messageJson): stdClass
    {
        if (str_starts_with($body, "\xEF\xBB\xBF")) {
            $body = substr($body, 3);
        }
        $parser = new SseParser(max(1, strlen($body)));
        $parser->append($body);
        $result = null;
        while (($event = $parser->next()) !== null) {
            if ($event['data'] === '') {
                continue;
            }
            $message = json_decode($event['data'], false, self::JSON_DECODE_DEPTH, JSON_THROW_ON_ERROR);
            if (! $message instanceof stdClass || ($message->jsonrpc ?? null) !== '2.0') {
                throw $this->failure('invalid_rpc_envelope', 'response', true, $details);
            }
            if (property_exists($message, 'method')) {
                // Informational notifications need no reply. A server request
                // cannot be executed by this synchronous response profile.
                if (! is_string($message->method) || property_exists($message, 'id')
                    || property_exists($message, 'result') || property_exists($message, 'error')) {
                    throw $this->failure('unsupported_response_profile', 'response', true, $details);
                }

                continue;
            }
            if (($message->id ?? null) !== $id || $result !== null) {
                throw $this->failure('invalid_rpc_envelope', 'response', true, $details);
            }
            $result = $message;
            $messageJson = $event['data'];
        }

        // SSE dispatches an event only after its terminating blank line.
        // A cut-off final frame is not execution confirmation.
        return $result ?? throw $this->failure('incomplete_sse_response', 'response', true, $details);
    }

    public static function transportFailure(UnsafeOutboundTarget|OutboundRequestException $exception, string $method): OutboundMcpFailure
    {
        if ($exception instanceof UnsafeOutboundTarget) {
            return new OutboundMcpFailure('unsafe_target', 'not_executed', 'egress',
                'The bound MCP destination did not pass outbound security policy.', [
                    ...$exception->diagnostics(), 'request_not_sent' => true, 'downstream_mcp_method' => $method,
                ], previous: $exception);
        }

        return new OutboundMcpFailure($exception->reason, $exception->preDispatch ? 'not_executed' : 'unknown', 'transport',
            'Downstream MCP transport failed; the request was not replayed.', [
                'failure_origin' => match ($exception->reason) {
                    'response_too_large' => 'gateway_response',
                    'unsafe_redirect' => 'downstream_http',
                    default => 'gateway_transport',
                },
                'failure_stage' => match ($exception->reason) {
                    'response_too_large' => 'response_body',
                    'unsafe_redirect' => 'remote_http',
                    default => 'unknown',
                },
                ...$exception->details,
                'request_not_sent' => $exception->preDispatch,
                'downstream_mcp_method' => $method,
            ], previous: $exception);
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
     * @param  Closure():void  $assertObservationCurrent  Local-only binding existence/current-material check; never remote I/O or durable effect admission.
     * @param  callable(OutboundMcpConnection):T  $operation
     * @return T
     */
    public function withConnection(
        OutboundMcpConnection $endpoint,
        string $targetRecordId,
        string $scope,
        Closure $beforeDispatch,
        Closure $beforeCleanup,
        Closure $assertObservationCurrent,
        callable $operation,
        ?OperationTiming $timing = null,
    ): mixed {
        $fingerprint = hash('sha256', serialize([$scope, $endpoint->resourceUrl, hash('sha256', $endpoint->authorizationHeader() ?? ''), ...($endpoint->allowCompletedSse ? ['completed-sse'] : [])]));
        $previous = OutboundMcpProtocolObservation::read($targetRecordId);
        $version = OutboundMcpProtocolObservation::version($previous, $fingerprint);
        $cold = $version === null;
        $used = $cold ? null : $previous;
        $openedAt = $timing?->stamp() ?? 0;
        $connection = null;
        try {
            if ($version === null) {
                $version = $this->negotiate($endpoint, $beforeDispatch, $timing);
            }
            $connection = $endpoint->using($version);
            if ($version === self::LEGACY) {
                $connection = $this->initialize($connection, $beforeDispatch, $beforeCleanup, $timing);
                $notification = $this->post($connection, 'notifications/initialized', [], null, $beforeDispatch, timing: $timing);
                if ($notification->status !== 202) {
                    $this->requireHttpSuccess($notification, $connection, stage: 'initialized_notification');
                    throw $this->failure('unsupported_response_profile', 'response', true, [
                        'http_status' => $notification->status, 'failure_origin' => 'downstream_mcp',
                        'failure_stage' => 'initialized_notification',
                    ]);
                }
            }
            if ($cold) {
                $used = OutboundMcpProtocolObservation::remember($targetRecordId, $fingerprint, $version, $previous, $assertObservationCurrent);
            }
        } catch (Throwable $exception) {
            OutboundMcpProtocolObservation::forgetIfCurrent($targetRecordId, $used);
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
            // Invalidate only the observation actually used, not another
            // request's concurrently refreshed slot. No downgrade/replay.
            for ($cause = $exception; $cause !== null; $cause = $cause->getPrevious()) {
                if ($cause instanceof OutboundMcpFailure && in_array($cause->phase, ['http', 'protocol', 'response'], true)) {
                    OutboundMcpProtocolObservation::forgetIfCurrent($targetRecordId, $used);
                    break;
                }
            }
            throw $exception;
        } finally {
            $this->close($connection, $beforeCleanup, $timing);
        }
    }

    /**
     * @template T
     *
     * @param  Closure():void  $guard
     * @param  callable(OutboundMcpConnection):T  $operation
     * @return T
     */
    public function withLineConnection(OutboundMcpConnection $endpoint, Closure $guard, callable $operation): mixed
    {
        $line = $endpoint->line ?? throw new \LogicException('Missing MCP stdio channel.');
        $modern = $endpoint->using(self::MODERN);
        $id = bin2hex(random_bytes(8));
        $wire = $line->exchange(self::MODERN, 'server/discover', [], $id, $guard);
        if ($wire === null) {
            throw $this->failure('invalid_discovery', 'discovery', true);
        }
        $details = ['failure_origin' => 'downstream_mcp', 'failure_stage' => 'stdio_discovery'];
        $protocol = null;
        if (property_exists($wire, 'error')) {
            if ($wire->error->code === -32601
                || ($wire->error->code === -32022 && self::advertisesLegacyOnly($wire->error->data ?? null))) {
                $protocol = self::LEGACY;
            } else {
                throw $this->rpcFailure(null, $modern, $wire->error, 'discovery');
            }
        } else {
            $result = get_object_vars($wire->result);
            if (! self::validDiscovery($result)) {
                throw $this->failure('invalid_discovery', 'discovery', true, $details);
            }
            foreach ([self::MODERN, self::LEGACY] as $candidate) {
                if (in_array($candidate->value, $result['supportedVersions'], true)) {
                    $protocol = $candidate;
                    break;
                }
            }
        }
        if ($protocol === null) {
            throw $this->failure('unsupported_protocol', 'protocol', true, $details);
        }
        $connection = $endpoint->using($protocol);
        if (! $protocol->isModern()) {
            $wire = $line->exchange($protocol, 'initialize', [
                'protocolVersion' => $protocol->value, 'capabilities' => (object) [],
                'clientInfo' => ['name' => 'mcp-gateway', 'version' => '1'],
            ], bin2hex(random_bytes(8)), $guard);
            if ($wire === null) {
                throw $this->failure('invalid_initialize', 'initialize', true);
            }
            if (property_exists($wire, 'error')) {
                throw $this->rpcFailure(null, $connection, $wire->error, 'initialize');
            }
            $this->validateInitialize($wire->result, $protocol, ['failure_origin' => 'downstream_mcp', 'failure_stage' => 'stdio_initialize']);
            $line->exchange($protocol, 'notifications/initialized', [], null, $guard);
        }

        return $operation($connection);
    }

    public function requireHttpSuccess(SafeHttpResponse $response, OutboundMcpConnection $connection, int|string|null $id = null, string $stage = 'remote_http'): void
    {
        if ($response->status === 200) {
            return;
        }

        $evidence = [];
        if ($id !== null) {
            try {
                $messageJson = null;
                $wire = $this->decode($response, $id, $connection->protocol, $stage, $connection->allowCompletedSse,
                    static function (string $json, stdClass $wire) use (&$messageJson): void {
                        if (property_exists($wire, 'error')) {
                            $messageJson = $json;
                        }
                    });
                if (property_exists($wire, 'error')) {
                    $evidence = $this->rpcEvidence($wire->error, $connection, $messageJson);
                }
            } catch (OutboundMcpFailure $exception) {
                // The HTTP rejection remains authoritative. Retain only
                // safe decoder/profile provenance, never infer a correlated
                // RPC error or expose an unvalidated response body.
                $evidence['representation_failure'] = OperationDiagnostics::representationFailureContext([
                    'reason' => $exception->reason, ...$exception->details,
                ]);
            }
        }

        throw new OutboundMcpFailure(
            match ($response->status) {
                401 => 'downstream_unauthenticated',
                403 => 'downstream_forbidden',
                400, 426 => 'downstream_protocol_rejected',
                default => 'downstream_http_failure',
            },
            'unknown', 'http', 'Downstream MCP rejected the request; no automatic replay occurred.',
            [
                ...$evidence, 'http_status' => $response->status, 'failure_origin' => 'downstream_http',
                'failure_stage' => $stage, 'request_not_sent' => false,
            ],
            upstreamRequestId: $this->responseRequestId($response, $connection),
        );
    }

    public function rpcFailure(?SafeHttpResponse $response, OutboundMcpConnection $connection, stdClass $error, string $stage = 'operation', ?string $messageJson = null): OutboundMcpFailure
    {
        // A JSON-RPC error attests a reported failure, not rollback of a
        // possibly dispatched application effect. Only actual profile
        // rejections invalidate a warm protocol observation.
        $profile = in_array($error->code, [-32600, -32601, -32022], true);

        return new OutboundMcpFailure(
            $error->code === -32022 ? 'unsupported_protocol' : 'downstream_rpc_error',
            'unknown', $profile ? 'protocol' : 'operation', 'Downstream MCP returned a JSON-RPC error.',
            [
                ...$this->rpcEvidence($error, $connection, $messageJson), ...($response === null ? [] : ['http_status' => $response->status]),
                'failure_origin' => 'downstream_mcp', 'failure_stage' => $stage, 'request_not_sent' => false,
            ],
            upstreamRequestId: $response === null ? null : $this->responseRequestId($response, $connection),
        );
    }

    /** @return array<string,mixed> */
    private function rpcEvidence(stdClass $error, OutboundMcpConnection $connection, ?string $messageJson = null): array
    {
        $data = $error->data ?? null;
        $projection = [];
        if ($messageJson !== null) {
            // Inspect the unique, validated error object for diagnostic
            // display only. Never replace native error code or message,
            // or retain raw error bytes in Activity or logs.
            $original = JsonFidelity::objectMemberJson($messageJson, 'error');
            if ($original === null) {
                $projection['json_inspection_incomplete'] = true;
            } else {
                $fidelity = JsonFidelity::inspect($original, $error);
                foreach (['numeric_values_as_strings', 'duplicate_members_omitted'] as $flag) {
                    if ($fidelity[$flag]) {
                        $projection[$flag] = true;
                    }
                }
                if (! $fidelity['inspection_complete']) {
                    $projection['json_inspection_incomplete'] = true;
                } elseif ($fidelity['value'] instanceof stdClass) {
                    $data = $fidelity['value']->data ?? null;
                }
            }
        }

        return [
            'rpc_code' => $error->code,
            ...OperationDiagnostics::safeContext([
                'source_error_code' => $error->code,
                'source_error_message' => $connection->redactSecrets($error->message),
                ...(property_exists($error, 'data') ? ['source_error_details' => $connection->redactSecrets($data)] : []),
                'rpc_error_json_projection' => $projection,
            ]),
        ];
    }

    private function responseRequestId(SafeHttpResponse $response, OutboundMcpConnection $connection): ?string
    {
        $id = $response->header('X-Request-ID');

        return $connection->redactSecrets($id) === $id ? self::safeId($id) : null;
    }

    private function negotiate(OutboundMcpConnection $endpoint, Closure $beforeDispatch, ?OperationTiming $timing): ProtocolVersion
    {
        $modern = $endpoint->using(self::MODERN);
        $id = bin2hex(random_bytes(8));
        $response = $this->post($modern, 'server/discover', [], $id, $beforeDispatch, timing: $timing);

        // Auth, transport failure, arbitrary HTML/404, or malformed messages
        // never establish legacy support. Only an explicit matched discovery
        // rejection or a valid advertisement can select the handshake lane.
        if (! in_array($response->status, [200, 400, 426], true)) {
            $this->requireHttpSuccess($response, $modern, $id, 'discovery');
        }
        // The pinned SDK's legacy-only HTTP middleware rejects the modern
        // protocol header before decoding the request ID. This exact,
        // non-effectful version rejection can negotiate a handshake; never
        // accept uncorrelated tool responses or generic HTTP 400 errors.
        if ($response->status === 400 && $response->header('Mcp-Session-Id') === null
            && strtolower(trim(explode(';', $response->header('Content-Type') ?? '', 2)[0])) === 'application/json') {
            $rejection = json_decode($response->body);
            if ($rejection instanceof stdClass && ($rejection->jsonrpc ?? null) === '2.0'
                && ! property_exists($rejection, 'id') && ! property_exists($rejection, 'result')
                && ($rejection->error->code ?? null) === -32022
                && ($rejection->error->message ?? null) === 'Unsupported protocol version'
                && self::advertisesLegacyOnly($rejection->error->data ?? null)) {
                return self::LEGACY;
            }
        }
        $wire = $this->decode($response, $id, self::MODERN, 'discovery', $modern->allowCompletedSse);
        if (property_exists($wire, 'error')) {
            $error = $wire->error;
            // A legacy peer can explicitly require a session before this
            // unknown method (observed in official Adapter 0.6.1). Generic
            // -32600 alone says nothing about profile compatibility.
            if ($error->code === -32601 || ($error->code === -32600
                    && $error->message === 'Invalid Request: Missing Mcp-Session-Id header')) {
                return self::LEGACY;
            }
            if ($error->code === -32022) {
                if (self::advertisesLegacyOnly($error->data ?? null)) {
                    return self::LEGACY;
                }
            }

            throw $this->rpcFailure($response, $modern, $error, 'discovery');
        }
        $this->requireHttpSuccess($response, $modern, $id, 'discovery');
        $result = get_object_vars($wire->result);
        $details = [
            'http_status' => $response->status, 'failure_origin' => 'downstream_mcp',
            'failure_stage' => 'discovery',
        ];
        if (! self::validDiscovery($result)) {
            throw $this->failure('invalid_discovery', 'discovery', true, $details);
        }
        if (in_array(self::MODERN->value, $result['supportedVersions'], true)) {
            return self::MODERN;
        }
        if (in_array(self::LEGACY->value, $result['supportedVersions'], true)) {
            return self::LEGACY;
        }

        throw $this->failure('unsupported_protocol', 'protocol', true, $details);
    }

    private static function advertisesLegacyOnly(mixed $data): bool
    {
        $supported = $data->supported ?? null;

        return ($data->requested ?? null) === self::MODERN->value
            && is_array($supported) && array_is_list($supported)
            && count(array_filter($supported, 'is_string')) === count($supported)
            && in_array(self::LEGACY->value, $supported, true)
            && ! in_array(self::MODERN->value, $supported, true);
    }

    private function initialize(OutboundMcpConnection $connection, Closure $beforeDispatch, Closure $beforeCleanup, ?OperationTiming $timing): OutboundMcpConnection
    {
        $response = $this->post($connection, 'initialize', [
            'protocolVersion' => $connection->protocol->value,
            'capabilities' => (object) [],
            'clientInfo' => ['name' => 'mcp-gateway', 'version' => '1'],
        ], 1, $beforeDispatch, timing: $timing);
        $sessionId = $response->header('Mcp-Session-Id');
        // Keep even a rejected session's exact header out of error evidence.
        $diagnosticConnection = $connection->using($connection->protocol, $sessionId);
        $this->requireHttpSuccess($response, $diagnosticConnection, 1, 'initialize');
        $wire = $this->decode($response, 1, $connection->protocol, 'initialize', $connection->allowCompletedSse);
        if (property_exists($wire, 'error')) {
            throw $this->rpcFailure($response, $diagnosticConnection, $wire->error, 'initialize');
        }

        $details = [
            'http_status' => $response->status, 'failure_origin' => 'downstream_mcp',
            'failure_stage' => 'initialize',
        ];
        // Streamable HTTP permits sessionless legacy peers. If a session is
        // issued, header safety is intrinsic; no arbitrary ID length cap.
        if ($sessionId !== null && preg_match('/^[\x21-\x7e]+$/D', $sessionId) !== 1) {
            throw $this->failure('invalid_session', 'initialize', true, $details);
        }
        $connection = $connection->using($connection->protocol, $sessionId);
        try {
            $this->validateInitialize($wire->result, $connection->protocol, $details);
        } catch (OutboundMcpFailure $exception) {
            // A matched result issued a usable session identifier; retire it
            // under the exact original cleanup fence even if the result was
            // incompatible. Do not send initialized or an application call.
            $this->close($connection, $beforeCleanup, $timing);
            throw $exception;
        }

        return $connection;
    }

    /** @param array<string,mixed> $details */
    private function validateInitialize(stdClass $result, ProtocolVersion $protocol, array $details): void
    {
        if (! is_string($result->protocolVersion ?? null)
            || ! ($result->capabilities ?? null) instanceof stdClass
            || ! ($result->serverInfo ?? null) instanceof stdClass
            || ! is_string($result->serverInfo->name ?? null)
            || $result->serverInfo->name === ''
            || ! is_string($result->serverInfo->version ?? null)
            || (property_exists($result, 'instructions') && ! is_string($result->instructions))) {
            throw $this->failure('invalid_initialize', 'initialize', true, $details);
        }
        if ($result->protocolVersion !== $protocol->value) {
            throw $this->failure('unsupported_protocol', 'initialize', true, $details);
        }
    }

    private function close(OutboundMcpConnection $connection, Closure $beforeCleanup, ?OperationTiming $timing): void
    {
        if ($connection->sessionId === null) {
            return;
        }
        $started = $timing?->stamp() ?? 0;
        try {
            $this->clientFor($connection)->delete($connection->resourceUrl, $this->headers($connection), $timing, $connection->relay, $beforeCleanup, $connection->httpBudget, $connection->privateRoute, registeredMcpEndpoint: true);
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
            ...($connection->authorizationHeader() === null ? [] : ['Authorization' => $connection->authorizationHeader()]),
            'Accept' => 'application/json, text/event-stream',
            'MCP-Protocol-Version' => $connection->protocol->value,
            'X-MCP-Gateway-Correlation-ID' => $connection->correlationId,
            ...($connection->sessionId === null ? [] : ['Mcp-Session-Id' => $connection->sessionId]),
        ];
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
    public function toolErrorEvidence(array $result, OutboundMcpConnection $connection): array
    {
        $texts = [];
        foreach ($result['content'] ?? [] as $block) {
            if ($block instanceof stdClass && ($block->type ?? null) === 'text' && is_string($block->text ?? null)) {
                // Replace all known credentials on the original text before
                // generic pattern processing or serialization/truncation.
                $texts[] = DiagnosticRedactor::text($connection->redactSecrets($block->text));
            }
        }

        return $texts === [] ? [] : OperationDiagnostics::safeContext(['source_error_details' => $texts]);
    }

    public static function safeId(mixed $value, string $authorization = '', int $maxBytes = 128): ?string
    {
        $token = str_starts_with($authorization, 'Bearer ') ? substr($authorization, 7) : '';

        return is_string($value) && $value !== '' && strlen($value) <= $maxBytes
            && preg_match('/[\x00-\x1f\x7f]/', $value) !== 1
            && ($token === '' || ! str_contains($value, $token)) ? $value : null;
    }

    /** @param array<string,mixed> $details */
    private function failure(string $reason, string $phase, bool $dispatched, array $details = []): OutboundMcpFailure
    {
        return new OutboundMcpFailure($reason, $dispatched ? 'unknown' : 'not_executed', $phase,
            'Downstream MCP message is invalid or incompatible.', ['request_not_sent' => ! $dispatched, ...$details]);
    }

    private function clientFor(OutboundMcpConnection $connection): SafeHttpClient
    {
        return $connection->privateRoute === null
            ? $this->http->forWebEndpoint($connection->resourceUrl, $connection->verifyCertificate)
            : $this->http;
    }
}
