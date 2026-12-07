<?php

namespace App\Infrastructure\Connectors\SshDirect;

use App\Application\Operations\OperationalSettings;
use App\Application\Targets\SshTargetConnectionException;
use Closure;
use Throwable;

/** Separate command rate budget; independent pinned sessions can overlap. */
final readonly class SshCommandAdmission
{
    public function __construct(private OperationalSettings $settings) {}

    public function run(string $targetRecordId, Closure $operation, int $execTimeoutSeconds = 30, ?SshLogicalOperation $rate = null, ?string $actorId = null): mixed
    {
        if ($execTimeoutSeconds < 1 || $execTimeoutSeconds > 600) {
            throw new SshTargetConnectionException('invalid_input');
        }

        // The remote session owns its deadline and effect evidence. Neither
        // a long command nor a killed worker may reserve the entire Target.
        try {
            if ($rate === null) {
                SshOperationRate::admit($targetRecordId, [SshRateLane::Command], $this->settings);
            } else {
                $rate->reserve($actorId ?? '', $targetRecordId, [SshRateLane::Command], $this->settings);
            }
        } catch (SshTargetConnectionException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new SshTargetConnectionException('admission_unavailable');
        }

        return $operation();
    }
}
