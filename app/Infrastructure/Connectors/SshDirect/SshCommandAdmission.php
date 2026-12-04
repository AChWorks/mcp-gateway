<?php

namespace App\Infrastructure\Connectors\SshDirect;

use App\Application\Operations\OperationalSettings;
use App\Application\Targets\SshTargetConnectionException;
use Closure;
use Illuminate\Support\Facades\Cache;
use Throwable;

/** Separate command admission budget; login verification's limited rate is not a command quota. */
final readonly class SshCommandAdmission
{
    public function __construct(private OperationalSettings $settings) {}

    public function run(string $targetRecordId, Closure $operation, int $execTimeoutSeconds = 30): mixed
    {
        $base = 'ssh-command:'.hash('sha256', $targetRecordId);
        try {
            // Lease spans bounded transport setup, the *admitted actual*
            // selected exec deadline, and cleanup margin. A fixed 90-second
            // lease would permit overlapping effectful calls after 90s.
            // Preserve the current lease for the default <=30-second path.
            if ($execTimeoutSeconds < 1 || $execTimeoutSeconds > 600) {
                throw new SshTargetConnectionException('invalid_input');
            }
            $lock = Cache::lock($base.':lease', $execTimeoutSeconds <= 30 ? 90 : $execTimeoutSeconds + 90);
            if (! $lock->get()) {
                throw new SshTargetConnectionException('connection_busy');
            }
        } catch (SshTargetConnectionException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new SshTargetConnectionException('admission_unavailable');
        }

        try {
            try {
                SshOperationRate::admit($base.':rate', $this->settings->sshCommandOperationsPerMinute());
            } catch (SshTargetConnectionException $exception) {
                throw $exception;
            } catch (Throwable) {
                throw new SshTargetConnectionException('admission_unavailable');
            }

            return $operation();
        } finally {
            try {
                $lock->release();
            } catch (Throwable) {
                // Finite lease expiry is fail-safe if a worker loses its cache connection.
            }
        }
    }
}
