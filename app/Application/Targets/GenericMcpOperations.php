<?php

namespace App\Application\Targets;

use App\Application\Access\AccessControl;
use App\Application\Access\OperationAdmission;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpClient;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetConfig;
use App\Infrastructure\Mcp\ExactMcpArguments;
use App\Infrastructure\Mcp\OutboundMcpConnection;
use App\Infrastructure\Mcp\OutboundMcpFailure;
use App\Infrastructure\Mcp\OutboundMcpTransport;
use App\Models\User;
use App\Support\CorrelationId;
use App\Support\JsonFidelity;
use App\Support\OperationDiagnostics;
use Closure;
use InvalidArgumentException;
use JsonException;
use stdClass;
use Throwable;

/**
 * Common application operations for one registered Target, never a URL proxy.
 *
 * @phpstan-type ApplicationProjection array{complete:bool,redacted_values:int,omitted_members:int,json_inspection_incomplete?:bool,numeric_values_as_strings?:bool,duplicate_members_omitted?:bool,structured_result_unavailable?:bool,unavailable_number_values?:int,exact_json_available?:bool,exact_json_unavailable_reason?:string}
 */
final readonly class GenericMcpOperations
{
    private const ARGUMENT_JSON_DEPTH = 64;

    public function __construct(
        private AccessControl $access,
        private OperationAdmission $admission,
        private ActivityRecorder $activity,
        private GenericMcpClient $client,
        private OutboundMcpTransport $transport,
    ) {}

    /** @return array<string,mixed> */
    public function catalog(User $user, string $targetId, ?string $cursor = null, ?string $search = null, ?Closure $discoveryGuard = null): array
    {
        return $this->run($user, $targetId, GatewayPermission::GenericMcpInspect, 'mcp-tools-list',
            function (OutboundMcpConnection $connection, Closure $guard, Closure $markCall) use ($cursor, $search): array {
                $messageJson = null;
                $message = null;
                $page = $this->client->page($connection, $guard, $cursor,
                    static function (string $json, stdClass $wire) use (&$messageJson, &$message): void {
                        $messageJson = $json;
                        $message = $wire;
                    });
                // Retain whole-page schema diagnostics, including safely
                // projected names outside the search result. Valid unselected
                // entries contribute no projected data or raw slices.
                $selection = [];
                $schemaProblems = [];
                foreach ($page['tools'] as $index => $tool) {
                    $problem = $this->client->schemaProblem($tool, $connection->protocol->isModern());
                    $matches = self::matchesSearch($tool, $search);
                    if ($matches || $problem !== null) {
                        $selection[$index] = $matches;
                    }
                    if ($problem !== null) {
                        $schemaProblems[$index] = $problem;
                    }
                }
                $count = count($page['tools']);
                $source = $this->catalogSources($messageJson, $message, $count, count($selection) === $count ? null : array_keys($selection));
                $tools = [];
                $issues = [];
                $loss = ['redacted_values' => 0, 'omitted_members' => 0, 'omitted_tools' => 0];
                $fidelityLoss = $source['incomplete'] ? ['json_inspection_incomplete' => true] : [];
                foreach ($selection as $index => $matches) {
                    $projected = $this->projectTool($connection, $page['tools'][$index], $source['entries'][$index] ?? null, $source['incomplete']);
                    if (isset($schemaProblems[$index])) {
                        $issues[] = ['index' => $index, 'name' => $projected['name'], 'reason' => $schemaProblems[$index]];
                    }
                    if (! $matches) {
                        continue;
                    }
                    $projection = $projected['projection'];
                    $loss['redacted_values'] += $projection['redacted_values'];
                    $loss['omitted_members'] += $projection['omitted_members'];
                    foreach (['json_inspection_incomplete', 'numeric_values_as_strings', 'duplicate_members_omitted', 'structured_result_unavailable'] as $flag) {
                        if (($projection[$flag] ?? false) === true) {
                            $fidelityLoss[$flag] = true;
                        }
                    }
                    if (isset($projection['unavailable_number_values'])) {
                        $fidelityLoss['unavailable_number_values'] = ($fidelityLoss['unavailable_number_values'] ?? 0) + $projection['unavailable_number_values'];
                    }
                    if ($projected['identity_redacted']) {
                        $loss['omitted_tools']++;
                        $issues[] = ['index' => $index, 'reason' => 'redacted_tool_identity', 'projection' => $projection];

                        continue;
                    }
                    if (! $projection['complete']) {
                        $redacted = $projection['redacted_values'] > 0 || $projection['omitted_members'] > 0;
                        $issues[] = ['index' => $index, 'name' => $projected['name'],
                            'reason' => $redacted ? 'redacted_tool_metadata' : 'json_fidelity_incomplete',
                            'projection' => $projection,
                            ...isset($projected['tool_json']) ? ['tool_json' => $projected['tool_json']] : []];
                    }
                    $tools[] = $projected['tool'];
                }
                $next = $page['next_cursor'];
                $cursorProjection = $connection->projectSecrets($next);
                $cursorAvailable = $cursorProjection['redacted_values'] === 0;

                return ['ok' => true, 'tools' => $tools,
                    'catalog_issues' => $issues,
                    'projection' => ['complete' => array_sum($loss) === 0 && $fidelityLoss === [], ...$loss, ...$fidelityLoss],
                    'next_cursor' => $cursorAvailable ? $next : null,
                    'has_more' => $next !== null, 'cursor_available' => $cursorAvailable,
                    'search_scope' => 'current_page', 'page_complete' => true,
                    'catalog_complete' => $cursor === null && $next === null,
                    'protocol' => $connection->protocol->value];
            }, $discoveryGuard);
    }

    private static function matchesSearch(mixed $tool, ?string $search): bool
    {
        if ($search === null || $search === '') {
            return true;
        }
        foreach (['name', 'title', 'description'] as $field) {
            if ($tool instanceof stdClass && is_string($tool->{$field} ?? null) && mb_stripos($tool->{$field}, $search) !== false) {
                return true;
            }
        }

        return false;
    }

    /**
     * Recover only the tool entries of an already validated page, in their
     * original index order, when native decoding lost information. Never
     * return the entire unfiltered page as a fallback for a single tool.
     *
     * @param  list<int>|null  $indices
     * @return array{entries:?array<int,string>,incomplete:bool}
     */
    private function catalogSources(?string $messageJson, ?stdClass $message, int $count, ?array $indices): array
    {
        if (! $this->messageNeedsInspection($messageJson, $message)) {
            return ['entries' => null, 'incomplete' => false];
        }
        $result = $messageJson === null ? null : JsonFidelity::objectMemberJson($messageJson, 'result');
        $tools = $result === null ? null : JsonFidelity::arrayMemberJson($result, 'tools');
        $entries = $tools === null ? null : JsonFidelity::arrayElementsJson($tools, $indices, $count);

        return ['entries' => $entries, 'incomplete' => $entries === null];
    }

    private function messageNeedsInspection(?string $messageJson, ?stdClass $message): bool
    {
        if ($messageJson === null || $message === null) {
            return true;
        }
        $inspection = JsonFidelity::inspect($messageJson, $message, normalize: false);

        return ! $inspection['inspection_complete'] || $inspection['numeric_values_as_strings'] || $inspection['duplicate_members_omitted'];
    }

    /**
     * An exact tool name is either safely disclosed or unavailable; a
     * redaction placeholder must never masquerade as a callable identity.
     * Project only for display, not for native tool selection or routing.
     *
     * @return array{tool:mixed,name:?string,identity_redacted:bool,projection:ApplicationProjection,tool_json?:string}
     */
    private function projectTool(OutboundMcpConnection $connection, mixed $tool, ?string $original = null, bool $inspectionIncomplete = false): array
    {
        $projected = $this->projectValue($connection, $tool, $original, $inspectionIncomplete);
        $name = $tool instanceof stdClass && is_string($tool->name ?? null) ? $tool->name : null;
        $safeTool = $projected['value'];
        $identityRedacted = $name !== null && (
            ! $safeTool instanceof stdClass || ($safeTool->name ?? null) !== $name
            || $connection->projectSecrets($name)['redacted_values'] > 0
        );
        if ($identityRedacted && $safeTool instanceof stdClass) {
            unset($safeTool->name);
        }
        $projection = $projected['projection'];
        if ($identityRedacted && ($projection['exact_json_available'] ?? false)) {
            $projection['exact_json_available'] = false;
            $projection['exact_json_unavailable_reason'] = 'credential_protection';
        }

        return ['tool' => $safeTool, 'name' => $identityRedacted ? null : $name,
            'identity_redacted' => $identityRedacted,
            'projection' => $projection,
            ...(! $identityRedacted && isset($projected['exact_json']) ? ['tool_json' => $projected['exact_json']] : [])];
    }

    /**
     * @param  array{value:mixed,redacted_values:int,omitted_members:int}  $projected
     * @return array{complete:bool,redacted_values:int,omitted_members:int}
     */
    private function projectionEvidence(array $projected): array
    {
        return ['complete' => $projected['redacted_values'] === 0 && $projected['omitted_members'] === 0,
            'redacted_values' => $projected['redacted_values'], 'omitted_members' => $projected['omitted_members']];
    }

    /** @return array<string,mixed> */
    public function detail(User $user, string $targetId, string $name, ?Closure $discoveryGuard = null): array
    {
        return $this->run($user, $targetId, GatewayPermission::GenericMcpInspect, 'mcp-tool-detail',
            function (OutboundMcpConnection $connection, Closure $guard, Closure $markCall) use ($name): array {
                $original = null;
                $incomplete = true;
                $tool = $this->client->find($connection, $guard, $name,
                    function (?string $json, ?stdClass $wire, int $index, int $count) use (&$original, &$incomplete): void {
                        $source = $this->catalogSources($json, $wire, $count, [$index]);
                        $original = $source['entries'][$index] ?? null;
                        $incomplete = $source['incomplete'];
                    });

                $projected = $this->projectTool($connection, $tool, $original, $incomplete);

                return ['ok' => true, 'tool' => $projected['tool'],
                    'identity_available' => ! $projected['identity_redacted'], 'projection' => $projected['projection'],
                    ...isset($projected['tool_json']) ? ['tool_json' => $projected['tool_json']] : [],
                    'schema_problem' => $this->client->schemaProblem($tool, $connection->protocol->isModern()),
                    'protocol' => $connection->protocol->value];
            }, $discoveryGuard);
    }

    /** @return array<string,mixed> */
    public function execute(User $user, string $targetId, string $name, string $argumentsJson = '{}'): array
    {
        $preparedInput = [];

        return $this->run($user, $targetId, GatewayPermission::GenericMcpExecute, 'mcp-tool-call',
            function (OutboundMcpConnection $connection, Closure $guard, Closure $markCall) use ($name, $argumentsJson, &$preparedInput): array {
                try {
                    $parsed = ExactMcpArguments::parse($argumentsJson, self::ARGUMENT_JSON_DEPTH);
                } catch (JsonException $exception) {
                    throw new OutboundMcpFailure('invalid_arguments', 'not_executed', 'input',
                        'arguments_json could not be decoded within the current JSON decoder profile.', [
                            'failure_origin' => 'gateway_admission', 'failure_stage' => 'admission',
                            'request_not_sent' => true,
                            ...OperationDiagnostics::jsonDecodeContext($exception, self::ARGUMENT_JSON_DEPTH),
                        ], previous: $exception);
                } catch (InvalidArgumentException $exception) {
                    throw new OutboundMcpFailure('invalid_arguments', 'not_executed', 'input', $exception->getMessage(), previous: $exception);
                }
                $arguments = $parsed['native'];
                $exactArguments = $parsed['exact'];
                if ($parsed['input_projection'] !== []) {
                    // This describes the prepared representation only; the
                    // existing dispatch/outcome evidence still owns effect.
                    $preparedInput = ['input_projection' => $parsed['input_projection']];
                }
                $tool = $this->client->find($connection, $guard, $name);
                $messageJson = null;
                $message = null;
                $result = $this->client->call($connection, static function () use ($guard, $markCall): void {
                    $guard();
                    $markCall();
                }, $tool, $arguments, static function (string $json, stdClass $wire) use (&$messageJson, &$message): void {
                    $messageJson = $json;
                    $message = $wire;
                }, $exactArguments);
                $failed = ($result['isError'] ?? false) === true;
                $projection = $this->projectResult($connection, $result, $messageJson, $message);

                return ['ok' => ! $failed, 'outcome' => $failed ? 'unknown' : 'completed',
                    ...($failed ? ['error' => 'downstream_tool_error', 'retry_safe' => false,
                        '_diagnostics' => $this->transport->toolErrorEvidence($result, $connection)] : []),
                    ...$projection,
                    'protocol' => $connection->protocol->value];
            }, preparedInput: static function () use (&$preparedInput): array {
                return $preparedInput;
            });
    }

    /**
     * Report provider outcome from the validated native protocol result, not
     * from the application projection. Exact fallback is result-only and
     * must pass both existing decoded-secret and serialized-echo checks.
     *
     * @param  array<string,mixed>  $result
     * @return array<string,mixed>
     */
    private function projectResult(OutboundMcpConnection $connection, array $result, ?string $messageJson, ?stdClass $message): array
    {
        $needsInspection = $this->messageNeedsInspection($messageJson, $message);
        $original = $needsInspection && $messageJson !== null
            ? JsonFidelity::objectMemberJson($messageJson, 'result') : null;
        $projected = $this->projectValue($connection, (object) $result, $original,
            $needsInspection && $original === null, reuseSecretFreeValue: true);

        return ['result' => $projected['value'], 'projection' => $projected['projection'],
            ...isset($projected['exact_json']) ? ['result_json' => $projected['exact_json']] : []];
    }

    /**
     * One loss-aware application projection for call results and displayed
     * catalog entries. The original slice is evidence, not a wire authority.
     * Unavailable numbers do not erase otherwise serializable fields.
     *
     * @return array{value:mixed,projection:ApplicationProjection,exact_json?:string}
     */
    private function projectValue(OutboundMcpConnection $connection, mixed $value, ?string $original, bool $inspectionIncomplete, bool $reuseSecretFreeValue = false): array
    {
        $evidence = $inspectionIncomplete ? ['json_inspection_incomplete' => true] : [];
        if ($original !== null) {
            $fidelity = JsonFidelity::inspect($original, $value);
            if (! $fidelity['inspection_complete']) {
                $evidence['json_inspection_incomplete'] = true;
            }
            if ($fidelity['numeric_values_as_strings']) {
                $evidence['numeric_values_as_strings'] = true;
            }
            if ($fidelity['duplicate_members_omitted']) {
                $evidence['duplicate_members_omitted'] = true;
            }
            if ($fidelity['inspection_complete']) {
                $value = $fidelity['value'];
            }
        }
        $projected = $connection->projectSecrets($value, reuseSecretFreeValue: $reuseSecretFreeValue);
        $projection = $this->projectionEvidence($projected);
        if ($evidence !== []) {
            if (json_encode($projected['value']) === false) {
                $unavailable = 0;
                $projected['value'] = JsonFidelity::replaceNonFinite($projected['value'], $unavailable);
                if ($unavailable > 0) {
                    $evidence['unavailable_number_values'] = $unavailable;
                }
                if (json_encode($projected['value']) === false) {
                    $projected['value'] = null;
                    $evidence['structured_result_unavailable'] = true;
                }
            }
            $available = $original !== null && $projection['complete'] && $connection->canExposeJson($original);
            $projection = [...$projection, 'complete' => false, ...$evidence, 'exact_json_available' => $available,
                ...($available ? [] : ['exact_json_unavailable_reason' => $original === null
                    ? 'original_result_unavailable' : 'credential_protection'])];

            return ['value' => $projected['value'], 'projection' => $projection,
                ...($available ? ['exact_json' => $original] : [])];
        }

        return ['value' => $projected['value'], 'projection' => $projection];
    }

    /**
     * @param  callable(OutboundMcpConnection,Closure():void,Closure():void):array<string,mixed>  $operation
     * @param  (Closure():array<string,mixed>)|null  $preparedInput  Safe request-local representation evidence, including on failures.
     * @return array<string,mixed>
     */
    private function run(User $user, string $id, GatewayPermission $permission, string $label, callable $operation, ?Closure $discoveryGuard = null, ?Closure $preparedInput = null): array
    {
        $context = $this->admission->capture($user);
        $target = $this->access->scopeTargets(Target::query(), $user, $permission)
            ->where('connector_type', GenericMcpTargetConfig::TYPE)->where('target_id', $id)->first();
        $reference = CorrelationId::current();
        if (! $target instanceof Target) {
            $this->activity->record($reference, $label, 'failure', null, 'target_not_found');

            return ['ok' => false, 'error' => 'target_not_found', 'outcome' => 'not_executed', 'diagnostic_reference' => $reference];
        }

        $authorize = fn (): bool => $this->admission->allows($context, $user, $target, $permission, $context->channel === 'mcp')
            && ($discoveryGuard === null || $discoveryGuard());
        $config = GenericMcpTargetConfig::forTarget($target);
        $attempted = false;
        $mark = static function () use (&$attempted): void {
            $attempted = true;
        };
        try {
            if (! $authorize()) {
                throw new OutboundMcpFailure('forbidden', 'not_executed', 'admission', 'Current permission is unavailable.');
            }
            if ($config === null) {
                throw new OutboundMcpFailure('target_changed', 'not_executed', 'admission', 'Target configuration is unavailable.');
            }
            $result = $this->client->using($target, $config, GenericMcpTargetConfig::credential($target), $authorize,
                static fn (OutboundMcpConnection $connection, Closure $guard) => $operation($connection, $guard, $mark), actor: $user);
            $ok = $result['ok'] === true;
            $details = $result['_diagnostics'] ?? [];
            $inputEvidence = $preparedInput?->__invoke() ?? [];
            unset($result['_diagnostics']);
            $this->activity->record($reference, $label, $ok ? 'success' : 'unknown', $target,
                $ok ? null : 'downstream_tool_error', $ok ? $inputEvidence : [...$details, ...$inputEvidence, 'request_not_sent' => false,
                    'effect_unconfirmed' => true, 'retry_safe' => false, 'failure_origin' => 'downstream_mcp', 'failure_stage' => 'operation']);

            return ['target_id' => $target->target_id, ...$result, ...$inputEvidence, 'diagnostic_reference' => $reference];
        } catch (OutboundMcpFailure $exception) {
            $reason = $exception->reason;
            $outcome = $attempted && $exception->outcome !== 'not_executed' ? 'unknown' : 'not_executed';
            $details = $exception->details;
        } catch (Throwable $exception) {
            $reason = 'operation_unconfirmed';
            $outcome = $attempted ? 'unknown' : 'not_executed';
            $details = OperationDiagnostics::unexpectedExceptionContext($exception);
        }
        $inputEvidence = $preparedInput?->__invoke() ?? [];
        $this->activity->record($reference, $label, $outcome === 'unknown' ? 'unknown' : 'failure', $target, $reason,
            [...$details, ...$inputEvidence, 'effect_unconfirmed' => $outcome === 'unknown', 'retry_safe' => $outcome !== 'unknown']);

        $needsAccount = $config?->auth_mode === 'user_oauth' && in_array($reason, [
            'oauth_link_required', 'oauth_reconnect_required', 'oauth_refresh_pending', 'oauth_token_rejected',
            'oauth_scope_required', 'oauth_invalid_grant', 'oauth_provider_required', 'oauth_profile_changed',
            'oauth_disconnect_pending', 'oauth_grant_changed',
        ], true) && $authorize();

        return ['ok' => false, 'target_id' => $target->target_id, 'error' => $reason,
            'outcome' => $outcome, 'retry_safe' => $outcome !== 'unknown',
            ...($needsAccount ? ['account_connection_url' => route('admin.targets.oauth-account', ['target' => $target->target_id])] : []),
            ...$inputEvidence, 'diagnostic_reference' => $reference, 'diagnostics' => OperationDiagnostics::safeContext($details)];
    }
}
