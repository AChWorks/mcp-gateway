<?php

namespace App\Infrastructure\Connectors\SshDirect;

use App\Application\Operations\OperationalSettings;
use App\Application\Targets\SshTargetConnectionException;
use Closure;
use Illuminate\Cache\Lock;
use Illuminate\Contracts\Cache\Lock as LockContract;
use Illuminate\Support\Facades\Cache;
use Throwable;

/** Shared Target rate budget; replacement coordination begins only at publication. */
final readonly class SshFileAdmission
{
    public function __construct(private OperationalSettings $settings) {}

    public function run(string $targetRecordId, Closure $operation, ?int $operationDeadlineNs = null, ?SshLogicalOperation $rate = null, ?string $actorId = null): mixed
    {
        $remaining = $operationDeadlineNs === null ? 0
            : max(0, (int) ceil(($operationDeadlineNs - hrtime(true)) / 1_000_000_000));
        if ($remaining > 3600) {
            throw new SshTargetConnectionException('invalid_input');
        }
        try {
            if ($rate === null) {
                SshOperationRate::admit($targetRecordId, [SshRateLane::File], $this->settings);
            } else {
                $rate->reserve($actorId ?? '', $targetRecordId, [SshRateLane::File], $this->settings);
            }
        } catch (SshTargetConnectionException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new SshTargetConnectionException('admission_unavailable', [
                'failure_origin' => 'gateway_admission',
                'failure_stage' => 'admission',
                'request_not_sent' => true,
                'retry_safe' => true,
            ]);
        }

        return $operation();
    }

    /**
     * Keep the existing Target scope: native path aliases are not stable
     * resource identities. Only verified staging's metadata/publication and
     * settlement need this fence. Wait within the ORIGINAL operation budget.
     */
    public function acquireReplacement(string $targetRecordId, int $deadlineNs): LockContract
    {
        while (true) {
            $remainingNs = $deadlineNs - hrtime(true);
            if ($remainingNs <= 0) {
                throw $this->publicationFailure('transfer_timed_out');
            }
            $remaining = intdiv($remainingNs - 1, 1_000_000_000) + 1;
            try {
                $lock = Cache::lock($this->key($targetRecordId).':lease', $remaining <= 55 ? 90 : $remaining + 90);
                if ($lock->get()) {
                    return $lock;
                }
            } catch (Throwable) {
                throw $this->publicationFailure('admission_unavailable');
            }
            // Laravel's normal lock polling cadence, shortened at the
            // monotonic deadline; never restart or reserve another rate slot.
            $sleepNs = $deadlineNs - hrtime(true);
            if ($sleepNs > 0) {
                usleep(min(250_000, max(1, intdiv($sleepNs, 1000))));
            }
        }
    }

    /** Confirm ownership where the existing Laravel lock supports observation. */
    public function confirmReplacement(LockContract $lock): void
    {
        try {
            if ($lock instanceof Lock && ! $lock->isOwnedByCurrentProcess()) {
                throw $this->publicationFailure('admission_unavailable');
            }
        } catch (SshTargetConnectionException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw $this->publicationFailure('admission_unavailable');
        }
    }

    public function releaseReplacement(?LockContract $lock): void
    {
        try {
            $lock?->release();
        } catch (Throwable) {
            // Finite expiry preserves replacement recovery if cache is lost.
        }
    }

    private function key(string $targetRecordId): string
    {
        return 'ssh-file:'.hash('sha256', $targetRecordId);
    }

    private function publicationFailure(string $reason): SshTargetConnectionException
    {
        // Private remote staging has already been dispatched. Never label a
        // publication-admission failure as a pre-dispatch retry-safe failure.
        return new SshTargetConnectionException($reason, [
            'failure_origin' => 'gateway_admission',
            'failure_stage' => 'prepublication',
            'request_not_sent' => false,
            'retry_safe' => false,
            'publication_attempted' => false,
        ]);
    }
}
