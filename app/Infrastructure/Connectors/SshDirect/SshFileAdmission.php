<?php

namespace App\Infrastructure\Connectors\SshDirect;

use App\Application\Operations\OperationalSettings;
use App\Application\Targets\SshTargetConnectionException;
use Closure;
use Illuminate\Support\Facades\Cache;
use Throwable;

/** Shared Target rate budget; only replacements retain write coordination. */
final readonly class SshFileAdmission
{
    public function __construct(private OperationalSettings $settings) {}

    public function run(string $targetRecordId, Closure $operation, ?int $operationDeadlineNs = null, bool $replacement = false): mixed
    {
        $key = 'ssh-file:'.hash('sha256', $targetRecordId);
        $remaining = $operationDeadlineNs === null ? 0
            : max(0, (int) ceil(($operationDeadlineNs - hrtime(true)) / 1_000_000_000));
        if ($remaining > 3600) {
            throw new SshTargetConnectionException('invalid_input');
        }

        // Reads own independent sessions; create-only publication uses an
        // exclusive native hardlink. Do not serialize either across a Target.
        // Replacements retain the existing coordination for metadata and
        // publication/readback: lexical paths cannot identify remote aliases.
        $lock = null;
        if ($replacement) {
            try {
                $lock = Cache::lock($key.':lease', $remaining <= 55 ? 90 : $remaining + 90);
                if (! $lock->get()) {
                    throw new SshTargetConnectionException('connection_busy');
                }
            } catch (SshTargetConnectionException $exception) {
                throw $exception;
            } catch (Throwable) {
                throw new SshTargetConnectionException('admission_unavailable');
            }
        }

        try {
            try {
                SshOperationRate::admit($key.':rate', $this->settings->sshFileOperationsPerMinute());
            } catch (SshTargetConnectionException $exception) {
                throw $exception;
            } catch (Throwable) {
                throw new SshTargetConnectionException('admission_unavailable');
            }

            return $operation();
        } finally {
            try {
                $lock?->release();
            } catch (Throwable) {
                // Finite expiry preserves replacement recovery if cache is lost.
            }
        }
    }
}
