<?php

namespace App\Infrastructure\Activity;

use App\Application\Access\VerifiedExecutionContext;
use App\Domain\Targets\Target;
use App\Support\OperationDiagnostics;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Throwable;

final class ActivityRecorder
{
    public const ROUTINE_STATE_ATTRIBUTE = 'gateway_routine_diagnostic_state';

    public const ROUTINE_STATE_HEADER = 'X-Gateway-Diagnostic-State';

    /**
     * Routine MCP observations share the existing cache. Preserve
     * the first observation of a signature per hour, subject to an aggregate
     * per-category budget derived from the configured retained-row target.
     * This limits diagnostics only, never the operation or public protocol.
     *
     * @param  array<string,mixed>  $diagnostics
     */
    public function recordRoutine(string $correlationId, string $operation, string $outcome, ?string $errorCode, array $diagnostics): void
    {
        $state = 'omitted_observation_unavailable';
        try {
            $category = match ($operation) {
                'mcp-access' => 'auth',
                'mcp-rate-limit' => 'rate',
                'mcp-protocol' => $outcome === 'success' ? 'discovery' : 'protocol',
            };
            $safe = OperationDiagnostics::safeContext($diagnostics);
            $boundary = $safe['mcp_boundary'] ?? [];
            [$actorType, $actorId, $clientHash] = $this->actor();
            $profile = app('request')->attributes->get('oauth_client_profile_key');
            $signature = hash('sha256', json_encode([
                $actorType, $actorId, $clientHash, $profile, $operation, $outcome, $errorCode,
                $safe['oauth_failure_stage'] ?? null, $safe['oauth_failure_reason'] ?? null,
                array_intersect_key($boundary, array_flip(['method', 'requested_method', 'protocol_version',
                    'result_kind', 'observation', 'reason', 'http_status', 'jsonrpc_code',
                    'inventory_sha256', 'tool_count', 'has_more'])),
            ], JSON_THROW_ON_ERROR));
            // Only bounded server-derived evidence enters the signature;
            // never an unauthenticated caller's address/token/name.
            $state = RoutineActivityBudget::reserve($category, $signature);
            if ($state === 'reserved') {
                $state = $this->record($correlationId, $operation, $outcome, null, $errorCode, $safe)
                    ? 'retained' : 'omitted_storage_unavailable';
            }
        } catch (Throwable) {
            // Cache failure must not block the request or turn
            // every repeat into a DB insert / warning. Explicit omission
            // is reported on the response; genuine failures use record().
        }
        if (app()->bound('request')) {
            app('request')->attributes->set(self::ROUTINE_STATE_ATTRIBUTE, $state);
        }
    }

    /** @param array<string,mixed> $diagnostics */
    public function record(
        string $correlationId,
        string $operation,
        string $outcome,
        ?Target $target = null,
        ?string $errorCode = null,
        array $diagnostics = [],
        ?ActivityAttribution $attribution = null,
    ): bool {
        [$correlationId, $operation, $outcome, $target, $errorCode] = $this->normalized(
            $correlationId,
            $operation,
            $outcome,
            $target,
            $errorCode,
        );

        // Preserve observed errors with selective credential redaction in the
        // existing Activity store. Unknown effects remain non-retryable.
        try {
            $safeDetails = in_array($outcome, ['failure', 'unknown'], true)
                ? OperationDiagnostics::safeContext([
                    ...$diagnostics,
                    ...($outcome === 'unknown' ? ['retry_safe' => false] : []),
                ])
                : ($outcome === 'success' && (isset($diagnostics['timing']) || isset($diagnostics['api_operation']) || isset($diagnostics['mcp_boundary'])
                    || ($operation === 'ssh-script-run' && isset($diagnostics['script_stage']))
                    || ($operation === 'mcp-tool-call' && isset($diagnostics['input_projection'])) || $attribution !== null)
                    ? OperationDiagnostics::safeContext($diagnostics)
                    : []);
            $this->persist($correlationId, $operation, $outcome, $target, $errorCode, $safeDetails, $attribution);
            // One shared operational diagnostic path across WordPress, SSH,
            // inventory, MCP and file handlers; no raw inputs or tool outputs.
            // Routine rejected/invalid requests remain in Activity only so
            // hostile traffic cannot amplify the daily server log.
            // Proven pre-dispatch contention already has an exact Activity
            // reference. Avoid re-logging each rate-limited attempt to the
            // PHP daily log; keep unexpected admission failures and unknown
            // remote effects visible as WARNINGS.
            $routineContention = in_array($errorCode, ['rate_limited', 'connection_busy'], true)
                && ($safeDetails['failure_origin'] ?? null) === 'gateway_admission'
                && ($safeDetails['request_not_sent'] ?? null) === true;
            if (in_array($outcome, ['failure', 'unknown'], true)
                && ! $routineContention
                && ! in_array($errorCode, ['target_not_found', 'forbidden', 'invalid_input', 'mcp_principal_rate_limited', 'mcp_edge_rate_limited', 'mcp_protocol_rejected', 'mcp_auth_rejected', 'batch_not_admitted'], true)) {
                OperationDiagnostics::failure($operation, $errorCode ?? 'operation_failed', $target, [
                    ...$diagnostics,
                    'retry_safe' => $outcome === 'unknown' ? false : ($diagnostics['retry_safe'] ?? null),
                ], $correlationId);
            }

            return true;
        } catch (Throwable $exception) {
            // A failed Activity insert must not undo or reclassify a remote
            // effect. Log the actual storage failure category and the database
            // driver's original message, not the QueryException's interpolated
            // SQL/bindings (which may include sensitive request identifiers).
            try {
                $cause = $exception->getPrevious();
                $diagnostics = OperationDiagnostics::safeContext([
                    'exception_class' => $exception::class,
                    'source_error_code' => (string) $exception->getCode(),
                    'gateway_error_message' => $cause?->getMessage(),
                ]);
                Log::warning('Gateway activity persistence failed.', [
                    'correlation_id' => $correlationId,
                    'operation' => $operation,
                    'target_id' => $target?->target_id,
                    'target_record_id' => $target?->getKey(),
                    'connector_type_snapshot' => $target?->connector_type,
                    'outcome' => $outcome,
                    'error_code' => $errorCode,
                    'failure_stage' => 'activity_persist',
                    // Preserve the original safe operation evidence even
                    // when the Activity insert failed. Never use raw context
                    // if filtering itself failed.
                    'diagnostic_context' => $safeDetails ?? [],
                    ...$diagnostics,
                ]);
            } catch (Throwable) {
                // Diagnostics are best-effort and must not change the routed result.
            }

            return false;
        }
    }

    public function recordRequired(
        string $correlationId,
        string $operation,
        string $outcome,
        ?Target $target = null,
        ?string $errorCode = null,
        ?ActivityAttribution $attribution = null,
    ): void {
        $this->persist(...$this->normalized(
            $correlationId,
            $operation,
            $outcome,
            $target,
            $errorCode,
        ), attribution: $attribution);
    }

    /**
     * Required transactional evidence for a bounded working set of mutations.
     * The caller owns the transaction and must not swallow an insert failure.
     *
     * @param  list<array{string,string,string,?Target,?string}>  $events
     */
    public function recordRequiredBatch(array $events): void
    {
        $rows = [];
        foreach ($events as $event) {
            $rows[] = $this->row(...$this->normalized(...$event));
        }
        if ($rows !== []) {
            DB::table('activity_events')->insert($rows);
        }
    }

    /**
     * @return array{string,string,string,?Target,?string}
     */
    private function normalized(
        string $correlationId,
        string $operation,
        string $outcome,
        ?Target $target,
        ?string $errorCode,
    ): array {
        return [
            $this->correlationId($correlationId),
            $this->safeIdentifier($operation, 128) ?? 'unknown',
            $this->safeIdentifier($outcome, 32) ?? 'unknown',
            $target,
            $this->safeIdentifier($errorCode, 64),
        ];
    }

    /** @param array<string,mixed> $safeDetails */
    private function persist(
        string $correlationId,
        string $operation,
        string $outcome,
        ?Target $target,
        ?string $errorCode,
        array $safeDetails = [],
        ?ActivityAttribution $attribution = null,
    ): void {
        DB::table('activity_events')->insert($this->row($correlationId, $operation, $outcome,
            $target, $errorCode, $safeDetails, $attribution));
    }

    /**
     * @param  array<string,mixed>  $safeDetails
     * @return array<string,mixed>
     */
    private function row(
        string $correlationId,
        string $operation,
        string $outcome,
        ?Target $target,
        ?string $errorCode,
        array $safeDetails = [],
        ?ActivityAttribution $attribution = null,
    ): array {
        [$actorType, $actorId, $clientHash] = $attribution === null
            ? $this->actor()
            : [$attribution->actorType, $attribution->actorId, $attribution->clientHash];
        $request = app()->bound('request') ? app('request') : null;
        $context = $request?->attributes->get(VerifiedExecutionContext::REQUEST_ATTRIBUTE);
        $profileKey = $attribution !== null
            ? $attribution->clientProfileKey
            : ($context instanceof VerifiedExecutionContext ? $context->profileKey : $request?->attributes->get('oauth_client_profile_key'));

        return [
            'id' => (string) Str::ulid(),
            'correlation_id' => $correlationId,
            'actor_type' => $actorType,
            'actor_id' => $actorId,
            'client_id_hash' => $clientHash,
            'client_profile_key' => $clientHash !== null && is_string($profileKey)
                && preg_match('/^[a-z][a-z0-9_-]{0,47}$/D', $profileKey) === 1
                ? $profileKey : null,
            'target_id' => $target?->target_id,
            'target_record_id' => $target?->getKey(),
            'connector_type_snapshot' => $target?->connector_type,
            'operation' => $operation,
            'outcome' => $outcome,
            'error_code' => $errorCode,
            'diagnostic_context' => $safeDetails === [] ? null
                : json_encode($safeDetails, JSON_THROW_ON_ERROR),
            'created_at' => now(),
        ];
    }

    /** @return array{string,?string,?string} */
    private function actor(): array
    {
        if (! app()->bound('request')) {
            return ['system', null, null];
        }

        $request = app('request');
        $context = $request->attributes->get(VerifiedExecutionContext::REQUEST_ATTRIBUTE);
        if ($context instanceof VerifiedExecutionContext) {
            return [$context->channel === 'mcp' ? 'oauth_user' : 'administrator',
                (string) $context->actorId, $context->clientId === null ? null : hash('sha256', $context->clientId)];
        }
        $clientId = $request->attributes->get('oauth_client_id');
        $clientHash = is_string($clientId) && $clientId !== ''
            ? hash('sha256', $clientId)
            : null;

        $oauthUserId = $request->attributes->get('oauth_user_id');
        if (is_int($oauthUserId) || is_string($oauthUserId)) {
            $actorId = $this->safeIdentifier((string) $oauthUserId, 128);
            if ($actorId !== null) {
                return ['oauth_user', $actorId, $clientHash];
            }
        }

        // An unauthenticated MCP edge request cannot inherit a browser
        // guard identity. The middleware must establish its own principal.
        if ($request->is('mcp', 'mcp/*')) {
            return ['anonymous', null, null];
        }

        $user = $request->user();
        if ($user !== null) {
            $actorId = $this->safeIdentifier((string) $user->getAuthIdentifier(), 128);

            return ['administrator', $actorId, $clientHash];
        }

        return ['anonymous', null, $clientHash];
    }

    private function correlationId(string $value): string
    {
        return Str::isUuid($value) ? $value : (string) Str::uuid();
    }

    private function safeIdentifier(?string $value, int $max): ?string
    {
        if ($value === null) {
            return null;
        }

        $value = trim($value);
        if ($value === '') {
            return null;
        }

        $value = preg_replace('/[^A-Za-z0-9._:@\/-]+/', '_', $value) ?? '';
        $value = trim($value, '_');
        if ($value === '') {
            return null;
        }

        return mb_substr($value, 0, $max);
    }
}
