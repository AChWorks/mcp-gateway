<?php

namespace App\Infrastructure\Connectors\WpAiBridge;

use App\Application\Operations\OperationalSettings;
use App\Application\Targets\TargetOperationGate;
use App\Application\Targets\WpAiBridgeTargetConnectionException;
use App\Application\Targets\WpAiBridgeTargetConnectionService;
use App\Domain\Access\AbilityExecutionClass;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\Relay\ConnectionRelayRoutes;
use App\Infrastructure\Http\OutboundHttpBudget;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Mcp\OutboundMcpConnection;
use App\Infrastructure\Mcp\OutboundMcpFailure;
use App\Infrastructure\Mcp\OutboundMcpTransport;
use App\Support\OperationTiming;
use Closure;
use stdClass;

/** @phpstan-import-type RoutingSnapshot from WpAiBridgeTargetConnectionService */
final readonly class WpAiBridgeMcpClient
{
    private const EXECUTE_TOOL = 'mcp-adapter-execute-ability';

    private const CATALOG_ABILITY = 'wp-ai-bridge/abilities-read';

    public function __construct(
        private OutboundMcpTransport $transport,
        private WpAiBridgeTargetConnectionService $targetConnections,
        private OperationalSettings $settings,
        private ConnectionRelayRoutes $relayRoutes,
    ) {}

    /** @return array<string, mixed> */
    public function readAbilities(
        Target $target,
        string $correlationId,
        Closure $authorize,
        ?string $ability = null,
        int $page = 1,
        int $perPage = 10,
        ?string $namespace = null,
        ?string $search = null,
        ?OperationTiming $timing = null,
        bool $lossAware = false,
    ): array {
        $parameters = $ability !== null
            ? ['action' => 'get', 'name' => $ability]
            : array_filter([
                'action' => 'list',
                'page' => $page,
                'per_page' => $perPage,
                'namespace' => $namespace,
                'search' => $search,
            ], static fn (mixed $value): bool => $value !== null);

        $result = $this->callAbilityOnRouting($this->routingContext($target, $timing, $authorize), $parameters, $correlationId, $authorize, $timing, $lossAware);
        if (! is_array($result)) {
            throw new WpAiBridgeMcpException('protocol_error', 'WP AI Bridge returned an invalid ability catalog result.');
        }

        return $result;
    }

    /**
     * Probe the CURRENT stored access bearer against the protected WordPress
     * MCP catalog without invoking credential refresh or generation rotation.
     * Metadata reachability alone is never accepted as authorization proof.
     *
     * @param  RoutingSnapshot  $routing
     */
    public function verifyExistingAuthorization(array $routing, string $correlationId, Closure $authorize): void
    {
        $catalog = $this->callAbilityOnRouting(
            $routing, ['action' => 'list', 'page' => 1, 'per_page' => 1],
            $correlationId, $authorize,
        );
        if (! is_array($catalog) || ! is_array($catalog['items'] ?? null)) {
            throw new WpAiBridgeMcpException('protocol_error', 'Authenticated WordPress catalog confirmation is invalid.');
        }
    }

    /**
     * Execute under the SAME request-owned downstream connection used for
     * classification. The caller must have resolved a bounded, request-local
     * permission snapshot before any downstream connection is opened.
     *
     * @param  array<string,mixed>  $input
     * @param  callable(AbilityExecutionClass):bool  $authorizeClass
     * @param  (callable(array<mixed,mixed>|null,AbilityExecutionClass):bool)|null  $verifyContract
     */
    public function executeAuthorizedAbility(
        Target $target,
        string $ability,
        array $input,
        string $correlationId,
        Closure $authorize,
        callable $authorizeClass,
        ?OperationTiming $timing = null,
        ?callable $verifyContract = null,
        ?Closure $admitRemoteEffect = null,
        ?int $deadlineNs = null,
    ): mixed {
        // Credential readiness/recovery has its own existing grant lifecycle.
        // A compound file operation must not begin that work after expiry, or
        // admit another MCP request when readiness has consumed its deadline.
        $this->assertOperationRemaining($deadlineNs);
        $routing = $this->routingContext($target, $timing, $authorize, $admitRemoteEffect, $deadlineNs);
        $this->assertOperationRemaining($deadlineNs);
        $budget = null;
        if ($deadlineNs !== null) {
            $timeouts = $this->settings->httpTimeoutsSeconds();
            $budget = new OutboundHttpBudget($timeouts['connect'], $timeouts['request'],
                max(1024, $this->settings->responseLimitBytes(false)), $deadlineNs);
        }

        return $this->withConnection($routing, $correlationId, $authorize, function (OutboundMcpConnection $connection) use ($target, $routing, $ability, $input, $authorize, $authorizeClass, $verifyContract, $timing, $admitRemoteEffect): mixed {
            $classifiedAt = $timing?->stamp() ?? 0;
            try {
                $contract = null;
                $executionClass = $this->abilityExecutionClass($routing, $ability, $connection, $authorize, $timing, $contract, $admitRemoteEffect);
            } finally {
                $timing?->finish('mcp_classification_ms', $classifiedAt);
            }
            // Only narrowly specified use cases require an exact provider
            // contract. Broad authorized dynamic execution is unchanged.
            if ($verifyContract !== null && ! $verifyContract($contract, $executionClass)) {
                throw new WpAiBridgeMcpException('forbidden', 'The required WordPress provider contract is unavailable.');
            }
            if (TargetOperationGate::isPaused($target)) {
                throw new WpAiBridgeMcpException('target_paused', 'Gateway Target operations were paused before execution.');
            }

            // Classification can take long enough for an Owner to disable,
            // detach or rebind a Relay. Recheck the exact epoch before any
            // effectful request is dispatched on the selected MCP connection.
            $dispatchedAt = $timing?->stamp() ?? 0;
            try {
                return $this->callTool($connection, $ability, $input, $executionClass->hasMutationRisk(), 3, $timing,
                    $this->guard($routing, fn (): bool => $authorizeClass($executionClass), admitRemoteEffect: $admitRemoteEffect));
            } finally {
                $timing?->finish('mcp_execute_ms', $dispatchedAt);
            }
        }, $timing, $admitRemoteEffect, $budget);
    }

    /**
     * @param  RoutingSnapshot  $routing
     * @param  array<mixed,mixed>|null  $contract
     *
     * @param-out array<mixed,mixed>|null $contract
     */
    private function abilityExecutionClass(
        array $routing,
        string $ability,
        OutboundMcpConnection $connection,
        Closure $authorize,
        ?OperationTiming $timing = null,
        ?array &$contract = null,
        ?Closure $admitRemoteEffect = null,
    ): AbilityExecutionClass {
        $catalog = $this->callTool($connection, self::CATALOG_ABILITY,
            ['action' => 'get', 'name' => $ability], false, 2, $timing, $this->guard($routing, $authorize, admitRemoteEffect: $admitRemoteEffect));

        // A failed catalog lookup is NOT an unclassified Ability. Preserve
        // the downstream error (network, auth, protocol, etc.) and do not
        // dispatch another tool call under the optional Unclassified grant.
        // Reserve Unclassified for successfully returned, incomplete effect
        // metadata; unknown names remain subject to the actual Bridge policy.
        if (! is_array($catalog)) {
            return AbilityExecutionClass::Unclassified;
        }

        $items = $catalog['items'] ?? null;
        if (! is_array($items) || count($items) !== 1 || ! is_array($items[0] ?? null)) {
            return AbilityExecutionClass::Unclassified;
        }

        $contract = $items[0];
        if (($contract['name'] ?? null) !== $ability
            || ($contract['mcp_type'] ?? null) !== 'tool'
            || ($contract['bridge_delegation'] ?? null) !== 'ability_specific') {
            return AbilityExecutionClass::Unclassified;
        }

        $annotations = $contract['annotations'] ?? null;
        if (! is_array($annotations)) {
            return AbilityExecutionClass::Unclassified;
        }

        $readonly = $annotations['readonly'] ?? null;
        $destructive = $annotations['destructive'] ?? null;

        if ($destructive === true) {
            return AbilityExecutionClass::Destructive;
        }

        if ($readonly === true && $destructive === false) {
            return AbilityExecutionClass::Readonly;
        }

        if ($readonly === false && $destructive === false) {
            return AbilityExecutionClass::Mutating;
        }

        return AbilityExecutionClass::Unclassified;
    }

    /**
     * @param  RoutingSnapshot  $routing
     * @param  array<string,mixed>  $input
     * @param  Closure():bool  $authorize
     */
    private function callAbilityOnRouting(array $routing, array $input, string $correlationId, Closure $authorize, ?OperationTiming $timing = null, bool $lossAware = false): mixed
    {
        return $this->withConnection($routing, $correlationId, $authorize,
            function (OutboundMcpConnection $connection) use ($routing, $input, $authorize, $timing, $lossAware): mixed {
                $calledAt = $timing?->stamp() ?? 0;
                try {
                    return $this->callTool($connection, self::CATALOG_ABILITY, $input, false, 2, $timing, $this->guard($routing, $authorize), $lossAware);
                } finally {
                    $timing?->finish('mcp_catalog_ms', $calledAt);
                }
            }, $timing);
    }

    /**
     * @param  RoutingSnapshot  $routing
     * @param  Closure():bool  $authorize
     * @param  callable(OutboundMcpConnection):mixed  $operation
     */
    private function withConnection(array $routing, string $correlationId, Closure $authorize, callable $operation, ?OperationTiming $timing = null, ?Closure $admitRemoteEffect = null, ?OutboundHttpBudget $budget = null): mixed
    {
        $endpoint = new OutboundMcpConnection(
            $routing['resource_url'], 'Bearer '.$routing['access_token'], $correlationId, $routing['relay'],
            httpBudget: $budget, verifyCertificate: $routing['verify_tls'],
        );
        // Protocol observation is not a credential or operation grant.
        $scope = implode(':', [
            'wp_ai_bridge', $routing['target_record_id'], (string) $routing['transport_revision'],
            $routing['credential_dispatch'], $routing['revocation_intent_id'] ?? '',
        ]);

        try {
            return $this->transport->withConnection(
                $endpoint, $routing['target_record_id'], $scope,
                $this->guard($routing, $authorize, admitRemoteEffect: $admitRemoteEffect),
                $this->guard($routing, null, true),
                fn () => $this->targetConnections->assertCurrentMcpCredential($routing),
                $operation, $timing,
            );
        } catch (OutboundMcpFailure $exception) {
            // Discovery/initialize cannot execute the requested application
            // Ability. Do not mask the original transport or RPC evidence.
            throw $this->projectFailure($exception, false);
        }
    }

    /**
     * @param  RoutingSnapshot  $routing
     * @param  (Closure():bool)|null  $authorize
     * @return Closure():void
     */
    private function guard(array $routing, ?Closure $authorize, bool $cleanup = false, ?Closure $admitRemoteEffect = null): Closure
    {
        $verify = function () use ($routing, $authorize, $cleanup): void {
            if ($authorize !== null && ! $authorize()) {
                throw new WpAiBridgeMcpException('forbidden', 'WordPress operation authority changed before dispatch.', null, [
                    'failure_origin' => 'gateway_admission', 'failure_stage' => 'admission', 'request_not_sent' => true,
                ]);
            }
            $this->assertCurrentRouting($routing);
            $this->targetConnections->assertCurrentMcpCredential($routing, $cleanup);
        };

        if ($admitRemoteEffect === null) {
            return $verify;
        }

        return static function () use ($admitRemoteEffect, $verify): void {
            if (! $admitRemoteEffect($verify)) {
                throw new WpAiBridgeMcpException('forbidden', 'WordPress durable attempt changed before dispatch.', null, [
                    'failure_origin' => 'gateway_admission', 'failure_stage' => 'admission', 'request_not_sent' => true,
                ]);
            }
        };
    }

    private function assertOperationRemaining(?int $deadlineNs): void
    {
        if ($deadlineNs !== null && hrtime(true) >= $deadlineNs) {
            throw new WpAiBridgeMcpException('file_transfer_timed_out', 'The compound WordPress operation exceeded its deadline.', null, [
                'failure_origin' => 'gateway_admission',
                'failure_stage' => 'deadline_before_dispatch',
                'request_not_sent' => true,
            ]);
        }
    }

    /** @param RoutingSnapshot $routing */
    private function assertCurrentRouting(array $routing): void
    {
        try {
            $this->relayRoutes->httpRouteAtEpoch(
                $routing['target_record_id'], $routing['transport_revision'],
                $routing['relay'], true,
            );
        } catch (OutboundRequestException $exception) {
            throw new WpAiBridgeMcpException(
                'target_changed', 'Selected Target connection route changed before dispatch.',
                $exception, $exception->details,
            );
        }
    }

    /** @return RoutingSnapshot */
    private function routingContext(Target $target, ?OperationTiming $timing, Closure $authorize, ?Closure $admitRemoteEffect = null, ?int $deadlineNs = null): array
    {
        if ($target->connector_type !== 'wp_ai_bridge') {
            throw new WpAiBridgeMcpException(
                'unsupported_connector',
                'Only an authorized WordPress Target can access this MCP connector.',
            );
        }

        if (TargetOperationGate::isPaused($target)) {
            throw new WpAiBridgeMcpException('target_paused', 'This Target is paused by the Gateway Owner.');
        }

        $credentialAt = $timing?->stamp() ?? 0;
        try {
            try {
                return $this->targetConnections->routingContextWithRecovery($target, authorize: $authorize, admitRemoteEffect: $admitRemoteEffect, deadlineNs: $deadlineNs);
            } catch (WpAiBridgeTargetConnectionException $exception) {
                if ($exception->reason === 'refresh_pending') {
                    $this->assertOperationRemaining($deadlineNs);
                }
                throw $exception;
            } catch (OutboundRequestException $exception) {
                throw new WpAiBridgeMcpException($exception->reason, 'Selected Target Relay could not be reached.', $exception, $exception->details);
            }
        } finally {
            $timing?->finish('credential_ms', $credentialAt);
        }
    }

    /**
     * @param  array<string, mixed>  $input
     * @param  Closure():void  $beforeDispatch
     */
    private function callTool(OutboundMcpConnection $connection, string $ability, array $input, bool $mutationRisk, int $requestId, ?OperationTiming $timing, Closure $beforeDispatch, bool $lossAware = false): mixed
    {
        $response = null;
        try {
            $response = $this->transport->post($connection, 'tools/call', [
                'name' => self::EXECUTE_TOOL,
                'arguments' => [
                    'ability_name' => $ability,
                    'parameters' => $input === [] ? (object) [] : $input,
                ],
            ], $requestId, $beforeDispatch, $mutationRisk ? null : $this->settings->responseLimitBytes(true), $timing);
            $this->transport->requireHttpSuccess($response, $connection, $requestId);
            $wire = $this->transport->decode($response, $requestId, $connection->protocol);
            if (property_exists($wire, 'error')) {
                throw $this->transport->rpcFailure($response, $connection, $wire->error);
            }
            $this->transport->assertCompleteToolResult(get_object_vars($wire->result), $connection->protocol);
        } catch (OutboundMcpFailure $exception) {
            throw $this->projectFailure($exception, $mutationRisk, $response?->status);
        }

        // The shared wire already validated the envelope. Only failures need
        // the complete associative error representation, including text blocks.
        if (($wire->result->isError ?? false) === true) {
            $result = self::providerArrays($wire->result);
            // Keep the original authenticated downstream error fields where
            // present. A provider WP_Error code may already be missing in the
            // upstream Adapter; do not manufacture it by parsing prose.
            $observedMessage = $this->observedToolErrorMessage($result, $connection);
            $structured = is_array($result['structuredContent'] ?? null)
                ? $result['structuredContent'] : [];
            $remoteError = is_array($structured['error'] ?? null)
                ? $structured['error'] : [];
            $nativeCode = $connection->redactSecrets(
                $remoteError['code'] ?? $structured['error_code'] ?? null,
            );
            $nativeMessage = $connection->redactSecrets(
                $remoteError['message'] ?? $structured['error'] ?? null,
            );
            $nativeData = $remoteError['data'] ?? $structured['error_data'] ?? null;
            $details = [
                'failure_origin' => 'downstream_mcp',
                'failure_stage' => 'operation',
                // Authenticated MCP-level error identity need not be the original
                // provider/WordPress WP_Error identity (Adapter can strip it).
                'provider_cause_unknown' => true,
                'request_not_sent' => false,
                'effect_unconfirmed' => $mutationRisk,
                'retry_safe' => false,
            ];
            if (is_string($nativeCode) || is_int($nativeCode)) {
                $details['source_error_code'] = $nativeCode;
            }
            if (is_string($observedMessage) || is_string($nativeMessage)) {
                $details['source_error_message'] = $observedMessage ?? $nativeMessage;
            }
            if (is_string($nativeMessage) && $nativeMessage !== $observedMessage) {
                $details['source_error_structured_message'] = $nativeMessage;
            }
            if (array_key_exists('data', $remoteError) || array_key_exists('error_data', $structured)) {
                $details['source_error_details'] = $connection->redactSecrets($nativeData);
            }
            throw new WpAiBridgeMcpException(
                'downstream_rejected',
                $observedMessage ?? (is_string($nativeMessage) ? $nativeMessage : 'WP AI Bridge rejected the Ability request.'),
                null,
                $details,
            );
        }

        $structured = $wire->result->structuredContent ?? null;
        if (! $structured instanceof stdClass || ($structured->success ?? null) !== true || ! property_exists($structured, 'data')) {
            $reason = $mutationRisk ? 'outcome_unknown' : 'protocol_error';
            throw new WpAiBridgeMcpException($reason, $mutationRisk
                ? 'The downstream mutation result is unknown and was not retried.'
                : 'WP AI Bridge returned an incompatible Ability execution result.', null, [
                    'failure_origin' => 'downstream_mcp', 'failure_stage' => 'operation',
                    'http_status' => $response->status, 'request_not_sent' => false,
                    'effect_unconfirmed' => $mutationRisk, 'retry_safe' => false,
                    'source_error_code' => 'invalid_provider_result',
                ]);
        }

        if ($lossAware) {
            // Before converting the wire's objects to PHP arrays, retain
            // member identity and count actual loss using the shared projector.
            return $this->projectAbilityCatalog($connection, $structured->data);
        }

        // Redaction already converts wire objects to the established
        // WordPress associative representation. Do that traversal once, for
        // the selected data only; successful text/meta are not returned by
        // this existing application contract.
        return $connection->redactSecrets($structured->data);
    }

    /** @return array<string,mixed> */
    private function projectAbilityCatalog(OutboundMcpConnection $connection, mixed $data): array
    {
        $rawItems = $data instanceof stdClass ? ($data->items ?? null) : null;
        $isList = is_array($rawItems) && array_is_list($rawItems);
        // Project the envelope and each item once. Do not add back an
        // omitted member name or let a redacted name become an identity.
        $envelope = $data;
        if ($isList) {
            $envelope = clone $data;
            $envelope->items = [];
        }
        $projected = $connection->projectSecrets($envelope);
        $safe = $projected['value'];
        $loss = ['redacted_values' => $projected['redacted_values'], 'omitted_members' => $projected['omitted_members'], 'omitted_abilities' => 0];
        $issues = [];
        if ($isList && $safe instanceof stdClass && property_exists($safe, 'items')) {
            foreach ($rawItems as $index => $raw) {
                $item = $connection->projectSecrets($raw);
                $loss['redacted_values'] += $item['redacted_values'];
                $loss['omitted_members'] += $item['omitted_members'];
                $name = $raw instanceof stdClass ? ($raw->name ?? null) : null;
                $value = $item['value'];
                $identityAvailable = is_string($name) && $name !== '' && $value instanceof stdClass
                    && ($value->name ?? null) === $name && $connection->projectSecrets($name)['redacted_values'] === 0;
                if (! $identityAvailable) {
                    $loss['omitted_abilities']++;
                    $issues[] = ['index' => $index, 'reason' => 'ability_identity_unavailable'];

                    continue;
                }
                if ($item['redacted_values'] > 0 || $item['omitted_members'] > 0) {
                    $issues[] = ['index' => $index, 'name' => $name, 'reason' => 'redacted_ability_metadata',
                        'projection' => ['complete' => false, 'redacted_values' => $item['redacted_values'], 'omitted_members' => $item['omitted_members']]];
                }
                $safe->items[] = $value;
            }
        } elseif ($isList) {
            $loss['omitted_abilities'] = count($rawItems);
        }

        $catalog = self::providerArrays($safe);
        if (! $isList) {
            // A malformed object-valued items member cannot establish list
            // entry identity. Never expose its redacted names as capabilities.
            $catalog = is_array($catalog) ? $catalog : [];
            unset($catalog['items']);
            $issues[] = ['reason' => 'invalid_catalog_items'];
        }

        return ['catalog' => $catalog,
            'projection' => ['complete' => $isList && array_sum($loss) === 0, ...$loss],
            'catalog_issues' => $issues];
    }

    private function projectFailure(OutboundMcpFailure $exception, bool $mutationRisk, ?int $httpStatus = null): WpAiBridgeMcpException
    {
        $unknown = $mutationRisk && $exception->outcome === 'unknown';
        $auth = in_array($exception->reason, ['downstream_unauthenticated', 'downstream_forbidden'], true);
        $transport = in_array($exception->phase, ['transport', 'egress'], true);
        $reason = match (true) {
            $unknown => 'outcome_unknown',
            $auth => 'downstream_auth',
            $transport => $exception->reason,
            default => 'protocol_error',
        };
        $message = match (true) {
            $unknown => 'The downstream mutation result is unknown and was not retried.',
            $auth => 'WP AI Bridge rejected the selected site credential.',
            $reason === 'response_too_large' => 'The downstream read is larger than the Gateway response limit. Use a targeted/paginated read or adjust the bounded read limit.',
            $reason === 'unsafe_target' => 'The bound WordPress MCP destination did not pass outbound security policy.',
            $transport => 'WP AI Bridge could not complete the downstream request.',
            default => 'WP AI Bridge returned an invalid or incompatible MCP response.',
        };

        return new WpAiBridgeMcpException($reason, $message, $exception, [
            'failure_origin' => $exception->phase === 'input' ? 'gateway_admission' : 'downstream_mcp',
            'failure_stage' => $exception->phase === 'input' ? 'admission' : 'response_body',
            'source_error_code' => $exception->reason,
            ...($httpStatus === null ? [] : ['http_status' => $httpStatus]),
            ...$exception->details,
            ...($exception->upstreamRequestId === null ? [] : ['upstream_request_id' => $exception->upstreamRequestId]),
            'request_not_sent' => $exception->outcome === 'not_executed',
            'effect_unconfirmed' => $unknown,
            'retry_safe' => false,
        ]);
    }

    /** Preserve the established WordPress application projection at the connector boundary. */
    private static function providerArrays(mixed $value): mixed
    {
        if ($value instanceof stdClass) {
            $value = get_object_vars($value);
        }

        return is_array($value) ? array_map(self::providerArrays(...), $value) : $value;
    }

    /** @param array<string, mixed> $result */
    private function observedToolErrorMessage(array $result, OutboundMcpConnection $connection): ?string
    {
        $content = $result['content'] ?? null;
        if (! is_array($content)) {
            return null;
        }

        $texts = [];
        foreach ($content as $block) {
            if (! is_array($block) || ($block['type'] ?? null) !== 'text' || ! is_string($block['text'] ?? null)) {
                continue;
            }

            // Preserve the exact received wording and useful multi-block
            // diagnostics; remove only the exact connection secrets here.
            $message = $connection->redactSecrets($block['text']);
            if (is_string($message) && trim($message) !== '') {
                $texts[] = $message;
            }
        }

        return $texts === [] ? null : implode("\n", $texts);
    }
}
