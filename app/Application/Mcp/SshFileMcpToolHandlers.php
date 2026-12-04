<?php

namespace App\Application\Mcp;

use App\Application\Access\AccessControl;
use App\Application\Targets\SshFileRuntime;
use App\Application\Targets\SshTargetConnectionException;
use App\Application\Targets\TargetOperationGate;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Models\User;
use App\Support\CorrelationId;
use App\Support\OperationDiagnostics;
use Closure;
use Throwable;

/** Target/operation-scoped SFTP tools. Never audit file data or full paths. */
final readonly class SshFileMcpToolHandlers
{
    public function __construct(
        private AccessControl $access,
        private ActivityRecorder $activity,
        private SshFileRuntime $runtime,
    ) {}

    /** @return array<string,mixed> */
    public function stat(User $user, string $target_id, string $path): array
    {
        return $this->dispatch($user, $target_id, 'ssh-file-stat', GatewayPermission::SshFileRead,
            fn (Target $target): array => $this->runtime->stat($user, $target, $path));
    }

    /** @return array<string,mixed> */
    public function list(User $user, string $target_id, string $path, int $limit = 100, ?string $cursor = null): array
    {
        return $this->dispatch($user, $target_id, 'ssh-file-list', GatewayPermission::SshFileRead,
            fn (Target $target): array => $this->runtime->list($user, $target, $path, $limit, $cursor));
    }

    /** @return array<string,mixed> */
    public function read(
        User $user, string $target_id, string $path, int $offset = 0, int $length = 16384,
        ?int $expected_size = null, ?int $expected_mtime = null,
    ): array {
        return $this->dispatch($user, $target_id, 'ssh-file-read', GatewayPermission::SshFileRead,
            fn (Target $target): array => $this->runtime->read(
                $user, $target, $path, $offset, $length, $expected_size, $expected_mtime,
            ));
    }

    /** @return array<string,mixed> */
    public function write(
        User $user, string $target_id, string $path, string $content_base64,
        bool $overwrite = false, ?int $expected_size = null, ?int $expected_mtime = null,
    ): array {
        return $this->dispatch($user, $target_id, 'ssh-file-write', GatewayPermission::SshFileWrite,
            fn (Target $target): array => $this->runtime->write(
                $user, $target, $path, $content_base64, $overwrite, $expected_size, $expected_mtime,
            ));
    }

    /** @param Closure(Target):array<string,mixed> $action
     * @return array<string,mixed>
     */
    private function dispatch(
        User $user, string $targetId, string $tool, GatewayPermission $permission, Closure $action,
    ): array {
        if (strlen($targetId) > 64
            || preg_match('/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/D', $targetId) !== 1) {
            return $this->failed($tool, null, 'target_not_found');
        }

        $target = $this->access->scopeTargets(Target::query(), $user, $permission)
            ->where('target_id', $targetId)
            ->where('connector_type', 'ssh_direct')
            ->first();
        if (! $target instanceof Target) {
            return $this->failed($tool, null, 'target_not_found');
        }

        if (TargetOperationGate::isPaused($target)) {
            return $this->failed($tool, $target, 'target_paused');
        }

        try {
            $result = $action($target);
        } catch (SshTargetConnectionException $exception) {
            return $this->failed($tool, $target, $exception->reason, $exception->diagnostics);
        } catch (Throwable $exception) {
            return $this->failed($tool, $target, 'file_unavailable', [
                'failure_origin' => 'unknown',
                'failure_stage' => 'unknown',
                'provider_cause_unknown' => true,
                'exception_class' => $exception::class,
            ]);
        }

        $unknown = ($result['status'] ?? '') === 'outcome_unknown';
        $diagnostics = $unknown && is_array($result['__diagnostic_context'] ?? null)
            ? $result['__diagnostic_context'] : [];
        // Internal raw-source evidence (already safely redacted by runtime)
        // must never appear in public MCP result bodies.
        unset($result['__diagnostic_context']);
        $reference = CorrelationId::current();
        $this->activity->record(
            $reference, $tool, $unknown ? 'unknown' : 'success',
            $target, $unknown ? 'outcome_unknown' : null,
            $unknown ? [
                'failure_origin' => 'unknown',
                'failure_stage' => 'operation',
                'effect_unconfirmed' => true,
                'retry_safe' => false,
                ...$diagnostics,
            ] : [],
        );

        return [
            'ok' => ! $unknown,
            'target_id' => $target->target_id,
            'result' => $result,
            ...($unknown ? ['error' => [
                'code' => 'outcome_unknown',
                'message' => 'Remote file mutation may have occurred; inspect before any manual retry.',
                'next_step' => OperationDiagnostics::nextStep('outcome_unknown'),
                'diagnostic_reference' => $reference,
            ]] : []),
        ];
    }

    /**
     * @param  array<string,mixed>  $observed
     * @return array<string,mixed>
     */
    private function failed(string $tool, ?Target $target, string $code, array $observed = []): array
    {
        $reference = CorrelationId::current();
        $admission = in_array($code, ['rate_limited', 'connection_busy', 'admission_unavailable'], true);
        $this->activity->record($reference, $tool, 'failure', $target, $code, [
            ...($admission ? [
                'failure_origin' => 'gateway_admission',
                'failure_stage' => 'admission',
                'pre_dispatch' => true,
                'retry_safe' => true,
            ] : []),
            ...($code === 'egress_denied' && $observed === [] ? [
                'failure_origin' => 'gateway_admission',
                'failure_stage' => 'connection_setup',
                'request_not_sent' => true,
            ] : []),
            ...($code === 'file_unavailable' && $observed === [] ? [
                'failure_origin' => 'unknown',
                'failure_stage' => 'operation',
                'provider_cause_unknown' => true,
            ] : []),
            ...$observed,
        ]);

        return [
            'ok' => false,
            'error' => [
                'code' => $code,
                'message' => $code === 'target_not_found'
                    ? 'SSH Target is unavailable.'
                    : 'SSH file operation could not be completed safely.',
                'next_step' => OperationDiagnostics::nextStep($code),
                ...OperationDiagnostics::rateLimitRetry($code, $observed),
                ...($target instanceof Target && ! in_array($code, [
                    'target_not_found', 'invalid_input', 'target_paused',
                ], true) ? ['diagnostic_reference' => $reference] : []),
            ],
        ];
    }
}
