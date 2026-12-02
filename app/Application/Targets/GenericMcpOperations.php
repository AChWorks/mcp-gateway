<?php

namespace App\Application\Targets;

use App\Application\Access\AccessControl;
use App\Application\Access\OperationAdmission;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpClient;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetConfig;
use App\Infrastructure\Mcp\OutboundMcpConnection;
use App\Infrastructure\Mcp\OutboundMcpFailure;
use App\Infrastructure\Mcp\OutboundMcpTransport;
use App\Models\User;
use App\Support\CorrelationId;
use App\Support\OperationDiagnostics;
use Closure;
use JsonException;
use stdClass;
use Throwable;

/** Common application operations for one registered Target, never a URL proxy. */
final readonly class GenericMcpOperations
{
    public function __construct(
        private AccessControl $access,
        private OperationAdmission $admission,
        private ActivityRecorder $activity,
        private GenericMcpClient $client,
        private OutboundMcpTransport $transport,
    ) {}

    /** @return array<string,mixed> */
    public function catalog(User $user, string $targetId, ?string $cursor = null, ?string $search = null): array
    {
        return $this->run($user, $targetId, GatewayPermission::GenericMcpInspect, 'mcp-tools-list',
            function (OutboundMcpConnection $connection, Closure $guard, Closure $markCall) use ($cursor, $search): array {
                $page = $this->client->page($connection, $guard, $cursor);
                $tools = [];
                $issues = [];
                foreach ($page['tools'] as $index => $tool) {
                    $problem = $this->client->schemaProblem($tool, $connection->protocol->isModern());
                    if ($problem !== null) {
                        $issues[] = ['index' => $index, 'name' => $tool instanceof stdClass ? ($tool->name ?? null) : null, 'reason' => $problem];
                    }
                    if ($search !== null && $search !== '') {
                        $matches = false;
                        foreach (['name', 'title', 'description'] as $field) {
                            if ($tool instanceof stdClass && is_string($tool->{$field} ?? null) && mb_stripos($tool->{$field}, $search) !== false) {
                                $matches = true;
                            }
                        }
                        if (! $matches) {
                            continue;
                        }
                    }
                    $tools[] = $tool;
                }
                $next = $page['next_cursor'];
                $safeNext = $connection->redactSecrets($next, true);

                return ['ok' => true, 'tools' => $connection->redactSecrets($tools, true),
                    'catalog_issues' => $connection->redactSecrets($issues, true),
                    'next_cursor' => $next === $safeNext ? $next : null,
                    'has_more' => $next !== null, 'cursor_available' => $next === $safeNext,
                    'search_scope' => 'current_page', 'page_complete' => true,
                    'catalog_complete' => $cursor === null && $next === null,
                    'protocol' => $connection->protocol->value];
            });
    }

    /** @return array<string,mixed> */
    public function detail(User $user, string $targetId, string $name): array
    {
        return $this->run($user, $targetId, GatewayPermission::GenericMcpInspect, 'mcp-tool-detail',
            function (OutboundMcpConnection $connection, Closure $guard, Closure $markCall) use ($name): array {
                $tool = $this->client->find($connection, $guard, $name);

                return ['ok' => true, 'tool' => $connection->redactSecrets($tool, true),
                    'schema_problem' => $this->client->schemaProblem($tool, $connection->protocol->isModern()),
                    'protocol' => $connection->protocol->value];
            });
    }

    /** @return array<string,mixed> */
    public function execute(User $user, string $targetId, string $name, string $argumentsJson = '{}'): array
    {
        return $this->run($user, $targetId, GatewayPermission::GenericMcpExecute, 'mcp-tool-call',
            function (OutboundMcpConnection $connection, Closure $guard, Closure $markCall) use ($name, $argumentsJson): array {
                try {
                    $arguments = json_decode($argumentsJson, false, 64, JSON_THROW_ON_ERROR);
                } catch (JsonException) {
                    $arguments = null;
                }
                if (! $arguments instanceof stdClass) {
                    throw new OutboundMcpFailure('invalid_arguments', 'not_executed', 'input', 'arguments_json must contain one JSON object.');
                }
                $tool = $this->client->find($connection, $guard, $name);
                $result = $this->client->call($connection, static function () use ($guard, $markCall): void {
                    $guard();
                    $markCall();
                }, $tool, $arguments);
                $failed = ($result['isError'] ?? false) === true;

                return ['ok' => ! $failed, 'outcome' => $failed ? 'unknown' : 'completed',
                    ...($failed ? ['error' => 'downstream_tool_error', 'retry_safe' => false,
                        '_diagnostics' => $connection->redactSecrets($this->transport->toolErrorEvidence($result, $connection->authorizationHeader() ?? ''))] : []),
                    'result' => $connection->redactSecrets((object) $result, true),
                    'protocol' => $connection->protocol->value];
            });
    }

    /**
     * @param  callable(OutboundMcpConnection,Closure():void,Closure():void):array<string,mixed>  $operation
     * @return array<string,mixed>
     */
    private function run(User $user, string $id, GatewayPermission $permission, string $label, callable $operation): array
    {
        $context = $this->admission->capture($user);
        $target = $this->access->scopeTargets(Target::query(), $user, $permission)
            ->where('connector_type', GenericMcpTargetConfig::TYPE)->where('target_id', $id)->first();
        $reference = CorrelationId::current();
        if (! $target instanceof Target) {
            $this->activity->record($reference, $label, 'failure', null, 'target_not_found');

            return ['ok' => false, 'error' => 'target_not_found', 'outcome' => 'not_executed', 'diagnostic_reference' => $reference];
        }

        $authorize = fn (): bool => $this->admission->allows($context, $user, $target, $permission, $context->channel === 'mcp');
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
                static fn (OutboundMcpConnection $connection, Closure $guard) => $operation($connection, $guard, $mark));
            $ok = $result['ok'] === true;
            $details = $result['_diagnostics'] ?? [];
            unset($result['_diagnostics']);
            $this->activity->record($reference, $label, $ok ? 'success' : 'unknown', $target,
                $ok ? null : 'downstream_tool_error', $ok ? [] : [...$details, 'request_not_sent' => false, 'retry_safe' => false]);

            return ['target_id' => $target->target_id, ...$result, 'diagnostic_reference' => $reference];
        } catch (OutboundMcpFailure $exception) {
            $reason = $exception->reason;
            $outcome = $attempted && $exception->outcome !== 'not_executed' ? 'unknown' : 'not_executed';
            $details = $exception->details;
        } catch (Throwable $exception) {
            $reason = 'operation_unconfirmed';
            $outcome = $attempted ? 'unknown' : 'not_executed';
            $details = OperationDiagnostics::unexpectedExceptionContext($exception);
        }
        $this->activity->record($reference, $label, $outcome === 'unknown' ? 'unknown' : 'failure', $target, $reason,
            [...$details, 'effect_unconfirmed' => $outcome === 'unknown', 'retry_safe' => $outcome !== 'unknown']);

        return ['ok' => false, 'target_id' => $target->target_id, 'error' => $reason,
            'outcome' => $outcome, 'retry_safe' => $outcome !== 'unknown',
            'diagnostic_reference' => $reference, 'diagnostics' => OperationDiagnostics::safeContext($details)];
    }
}
