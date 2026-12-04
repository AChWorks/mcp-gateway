<?php

namespace Tests\Support;

use App\Application\Targets\SshCommandRuntime;
use App\Application\Targets\SshExecutionAdmission;
use App\Application\Targets\SshFileRuntime;
use App\Application\Targets\SshTargetConnectionService;
use Illuminate\Database\Events\QueryExecuted;

/** Distinguish the shared admission reads of an actual SFTP operation from command/control reads. */
final class SftpAdmissionProbe
{
    // Pre-login, post-login, pre-staging, then immediately before payload.
    // The native tests also prove the actual zero-byte private inode at this fence.
    public const PRE_PAYLOAD_FENCE = 4;

    public static function readsCredential(QueryExecuted $query, string $credentialId): bool
    {
        $sql = str_replace(['"', chr(96)], '', strtolower($query->sql));
        // The shared effect fence now reads one fresh joined binding. Match
        // the exact credential predicate/identity rather than the retired
        // standalone lookup; retain the nearest-runtime check below.
        if (! str_contains($sql, 'left join target_credentials as binding_credential')
            || ! str_contains($sql, 'binding_credential.id = ?')
            || ! str_contains($sql, 'binding_credential_encrypted_payload')
            || (string) ($query->bindings[1] ?? '') !== $credentialId) {
            return false;
        }

        $admission = false;
        foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS) as $frame) {
            $class = $frame['class'] ?? null;
            if ($class === SshExecutionAdmission::class) {
                $admission = true;
            }
            // The nearest runtime owns the read, including nested proof
            // commands and reverification triggered by the query listener.
            if (in_array($class, [SshCommandRuntime::class, SshFileRuntime::class, SshTargetConnectionService::class], true)) {
                return $admission && $class === SshFileRuntime::class;
            }
        }

        return false;
    }
}
