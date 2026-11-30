<?php

namespace App\Infrastructure\Mcp;

use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\Relay\ConnectionRelayRoutes;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use App\Support\OperationDiagnostics;
use Closure;
use Mcp\Schema\Enum\ProtocolVersion;

/**
 * Request-only consumer API built on the shared outbound MCP transport.
 * Provider authentication and domain outcome projections stay with the connector.
 *
 * The calling connector MUST enforce the Gateway user/client/Target/operation
 * policy and acquire the real product-user credential before each use.
 */
final readonly class RequestOnlyMcpClient
{
    public const PROTOCOL_VERSION = ProtocolVersion::V2026_07_28->value;

    public const MAX_REQUEST_BYTES = 65536;

    public const MAX_RESPONSE_BYTES = 1048576;

    public function __construct(
        private OutboundMcpTransport $transport,
        private ConnectionRelayRoutes $relays,
    ) {}

    /** @return array<string, mixed> */
    public function discover(Target $target, BoundMcpTarget $bound, string $correlationId, int $responseLimit = self::MAX_RESPONSE_BYTES): array
    {
        $result = $this->request($target, $bound, 'server/discover', [], $correlationId, responseLimit: $responseLimit);
        if (! OutboundMcpTransport::validDiscovery($result)) {
            throw $this->failure('invalid_discovery', 'discovery', false, true);
        }
        if (! in_array(self::PROTOCOL_VERSION, $result['supportedVersions'], true)) {
            throw $this->failure('unsupported_protocol', 'discovery', false, true);
        }

        return $result;
    }

    /**
     * One bounded catalog page; no implicit pagination, idle catalog refresh,
     * or trust in effect annotations as permission.
     *
     * @return array{tools:list<\stdClass>,next_cursor:?string}
     */
    public function listTools(Target $target, BoundMcpTarget $bound, string $correlationId, ?string $cursor = null, int $requestLimit = self::MAX_REQUEST_BYTES, int $responseLimit = self::MAX_RESPONSE_BYTES): array
    {
        $params = [];
        if ($cursor !== null) {
            if ($cursor === '' || preg_match('//u', $cursor) !== 1) {
                throw $this->failure('invalid_cursor', 'input', false);
            }
            $params['cursor'] = $cursor;
        }
        $result = $this->request($target, $bound, 'tools/list', $params, $correlationId, requestLimit: $requestLimit, responseLimit: $responseLimit);
        if (! OutboundMcpTransport::validCacheableResult($result)) {
            throw $this->failure('invalid_catalog', 'catalog', false, true);
        }
        $tools = $result['tools'] ?? null;
        if (! is_array($tools) || ! array_is_list($tools)) {
            throw $this->failure('invalid_catalog', 'catalog', false, true);
        }

        $names = [];
        foreach ($tools as $tool) {
            if (! $tool instanceof \stdClass || ! self::validToolName($tool->name ?? null)
                || isset($names[$tool->name])
                || ! ($tool->inputSchema ?? null) instanceof \stdClass
                || ($tool->inputSchema->type ?? null) !== 'object') {
                throw $this->failure('unsupported_tool_schema', 'catalog', false, true);
            }
            $names[$tool->name] = true;
        }

        $next = $result['nextCursor'] ?? null;
        if ($next !== null && (! is_string($next) || $next === ''
            || preg_match('//u', $next) !== 1)) {
            throw $this->failure('invalid_catalog_cursor', 'catalog', false, true);
        }

        return ['tools' => $tools, 'next_cursor' => $next];
    }

    /**
     * Invoke one provider-advertised tool AFTER the owning connector's
     * authorization and schema/argument decision. Unknown compatible names
     * are not rejected merely because Gateway source has not seen them.
     *
     * @param  array<string, mixed>  $arguments
     * @param  (Closure(array<string,mixed>,bool,string):OutboundMcpFailure)|null  $projectFailure
     * @param  array<string,mixed>|null  $toolSchema
     * @return array<string, mixed> MCP CallToolResult, including structuredContent.
     */
    public function callTool(
        Target $target,
        BoundMcpTarget $bound,
        string $toolName,
        array $arguments,
        bool $mutationRisk,
        string $correlationId,
        ?Closure $projectFailure = null,
        ?array $toolSchema = null,
        int $requestLimit = self::MAX_REQUEST_BYTES,
        int $responseLimit = self::MAX_RESPONSE_BYTES,
    ): array {
        if (! self::validToolName($toolName)) {
            throw $this->failure('unsupported_tool_name', 'input', false);
        }

        $result = $this->request($target, $bound, 'tools/call', [
            'name' => $toolName,
            'arguments' => $arguments === [] ? (object) [] : $arguments,
        ], $correlationId, $toolSchema, $requestLimit, $responseLimit);

        $this->transport->assertCompleteToolResult($result, ProtocolVersion::V2026_07_28);
        if (($result['isError'] ?? false) === true) {
            // Only the owning connector may interpret a provider-specific
            // effect receipt. The generic wire cannot trust arbitrary prose.
            throw $projectFailure !== null
                ? $projectFailure($result, $mutationRisk, $bound->authorizationHeader())
                : new OutboundMcpFailure('downstream_tool_error', 'unknown', 'operation',
                    'Downstream MCP reported an application tool failure.', [
                        'mutation_risk' => $mutationRisk,
                        ...$this->transport->toolErrorEvidence($result, $bound->authorizationHeader()),
                    ]);
        }

        return $result;
    }

    /**
     * @param  array<string, mixed>  $params
     * @param  array<string,mixed>|null  $toolSchema
     * @return array<string, mixed>
     */
    private function request(
        Target $target,
        BoundMcpTarget $bound,
        string $method,
        array $params,
        string $correlationId,
        ?array $toolSchema = null,
        int $requestLimit = self::MAX_REQUEST_BYTES,
        int $responseLimit = self::MAX_RESPONSE_BYTES,
    ): array {
        if ($correlationId === '' || preg_match('/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/D', $correlationId) !== 1) {
            throw $this->failure('invalid_correlation', 'input', false);
        }

        $bound->assertCurrentTarget($target);
        $epoch = (int) $target->transport_revision;
        $rpcId = bin2hex(random_bytes(8));
        try {
            $relay = $this->relays->httpRouteForTarget($target);
            $connection = new OutboundMcpConnection($bound->resourceUrl, $bound->authorizationHeader(), $correlationId, $relay);
            $response = $this->transport->post($connection, $method, $params, $rpcId, function () use ($bound, $target, $epoch, $relay): void {
                $bound->assertCurrentTarget($target);
                $this->relays->httpRouteAtEpoch($bound->recordId, $epoch, $relay, true);
                $bound->assertCurrentGrant();
            }, $responseLimit, requestLimit: $requestLimit, toolSchema: $toolSchema);
        } catch (UnsafeOutboundTarget $exception) {
            throw new OutboundMcpFailure(
                'unsafe_target', 'not_executed', 'egress',
                'The bound MCP destination did not pass outbound security policy.', $exception->diagnostics(), null, null, $exception,
            );
        } catch (OutboundRequestException $exception) {
            throw new OutboundMcpFailure(
                $exception->reason, $exception->preDispatch ? 'not_executed' : 'unknown', 'transport',
                'Downstream MCP transport failed; the request was not replayed.',
                $exception->details,
                null, null, $exception,
            );
        }

        $this->transport->requireHttpSuccess($response, $connection);
        $wire = $this->transport->decode($response, $rpcId, $connection->protocol);
        if (property_exists($wire, 'error')) {
            throw new OutboundMcpFailure(
                'downstream_rpc_error', 'unknown', 'protocol',
                'Downstream MCP returned a JSON-RPC error.', [
                    'rpc_code' => $wire->error->code,
                    ...OperationDiagnostics::safeContext(['source_error_message' => OutboundMcpTransport::redactText($wire->error->message, $bound->authorizationHeader())]),
                ],
                null, OutboundMcpTransport::safeId($response->header('X-Request-ID'), $bound->authorizationHeader()),
            );
        }

        return get_object_vars($wire->result);
    }

    private function failure(string $reason, string $phase, bool $mutationRisk, bool $dispatched = false): OutboundMcpFailure
    {
        return new OutboundMcpFailure(
            $reason, $mutationRisk || $dispatched ? 'unknown' : 'not_executed', $phase,
            'Downstream MCP message is invalid or incompatible.',
        );
    }

    private static function validToolName(mixed $name): bool
    {
        // The SDK safely mirrors non-ASCII names. The byte budget, not a
        // connector-specific character set or tool-count cap, bounds input.
        return is_string($name) && $name !== '' && preg_match('//u', $name) === 1
            && preg_match('/[\x00-\x1f\x7f]/', $name) !== 1;
    }
}
