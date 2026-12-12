<?php

declare(strict_types=1);

namespace McpGatewayUpdate;

use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use RuntimeException;
use Throwable;

final class UpdateBusyException extends RuntimeException {}

final class WebUpdater
{
    public const BROWSER_SESSION_TTL_SECONDS = 1800;

    private const MANAGED_ROOT = [
        '.env.example',
        'LICENSE',
        'VERSION',
        'app',
        'artisan',
        'bootstrap',
        'composer.json',
        'config',
        'database',
        'resources',
        'routes',
        'vendor',
    ];

    // The release owns exactly these two files, NEVER the surrounding bin/
    // directory. Other operator-maintained files must survive updates/restore.
    private const MANAGED_BIN_PINS = [
        'managed-reverse-target.sh' => 'installer_sha256',
        'managed-reverse-gateway.sh' => 'gateway_script_sha256',
    ];

    private const MANAGED_PUBLIC_PATHS_FILE = 'MANAGED_PUBLIC_PATHS';

    private const BACKUP_MANIFEST_FILE = 'BACKUP_MANIFEST.sha256';

    public function __construct(
        private readonly string $basePath,
        private readonly string $packagePath,
        private readonly ?\Closure $clock = null,
        // Private local Owner recovery can read the old migration ledger
        // without loading any class from the newly staged candidate runtime.
        private readonly ?\Closure $recoveryLedgerReader = null,
    ) {}

    /**
     * The entrypoint supplies the complete, freshly loaded local users row
     * after authenticating its session. This does not authenticate client input.
     *
     * @param  array<string,mixed>|null  $account
     */
    public static function accountMayStart(?array $account): bool
    {
        return $account !== null
            && isset($account['id'])
            && (is_int($account['id']) || is_string($account['id']))
            && ctype_digit((string) $account['id'])
            && (int) $account['id'] >= 1
            && ($account['role'] ?? null) === 'owner'
            && in_array($account['access_enabled'] ?? null, [true, 1, '1'], true);
    }

    /** @return array{installed:string,target:string,checks:array<string,bool>} */
    public function inspect(): array
    {
        $this->assertBaseLayout();
        $this->assertPackageIntegrity();

        $installed = $this->readVersion($this->basePath.'/VERSION', 'Installed VERSION');
        $target = $this->readVersion($this->packagePath.'/UPDATE_VERSION', 'UPDATE_VERSION');
        $payloadVersion = $this->readVersion($this->packagePath.'/payload/VERSION', 'Payload VERSION');

        if ($payloadVersion !== $target) {
            throw new RuntimeException('Update metadata and payload version do not match.');
        }

        if (version_compare($installed, $target, '>=')) {
            throw new RuntimeException(sprintf(
                'This package cannot update MCP Gateway %s to %s. The target version must be newer.',
                $installed,
                $target,
            ));
        }

        $checks = [
            'Current installation detected' => true,
            'Update package integrity verified' => true,
            'Private .env will be preserved' => is_file($this->basePath.'/.env'),
            'Persistent storage is available' => is_dir($this->basePath.'/storage/app/private'),
            'Application root is writable' => is_writable($this->basePath),
            'Persistent storage is writable' => is_writable($this->basePath.'/storage/app/private'),
            'Private update staging is writable' => is_writable($this->packagePath),
            'Public directory is writable' => is_writable($this->basePath.'/public'),
            'Temporary public update staging is writable' => is_writable($this->basePath.'/public/update'),
        ];

        $failedChecks = array_keys(array_filter($checks, static fn (bool $passed): bool => ! $passed));
        $failedChecks = array_map(
            static fn (string $check): string => $check === 'Temporary public update staging is writable'
                ? 'Temporary public/update/ is not writable by the PHP worker. Check only this temporary directory: its owner must match the PHP worker (often www on aaPanel), with owner-write permission such as 0755. Do not use 0777 or change public/.user.ini or unrelated public/ files'
                : $check,
            $failedChecks,
        );
        if ($failedChecks !== []) {
            throw new RuntimeException('Update preflight failed: '.implode('; ', $failedChecks).'.');
        }

        $this->assertManagedMutationPreflight();
        $checks['Gateway-managed paths are replaceable and recoverable'] = true;

        return [
            'installed' => $installed,
            'target' => $target,
            'checks' => $checks,
        ];
    }

    /** @return array{from:string,to:string,continuation:string} */
    public function stage(string $browserToken): array
    {
        return $this->withExecutionLock(fn (): array => $this->timed('stage-total', fn (): array => $this->stageLocked($browserToken)));
    }

    private function stageLocked(string $browserToken): array
    {
        if (is_file($this->statePath())) {
            throw new RuntimeException('An update is already staged. Resume or recover it; do not start another update.');
        }
        $this->assertBrowserToken($browserToken);
        $info = $this->inspect();
        $from = $info['installed'];
        $to = $info['target'];
        $continuation = bin2hex(random_bytes(32));

        $this->runArtisan('gateway:check', ['--no-interaction' => true], 'Current Gateway preflight failed. No files were changed.');

        $backup = $this->timed('backup', fn (): string => $this->createBackup($from, $to));
        try {
            $this->assertBackupCredible($backup, $from, $to);
        } catch (Throwable $exception) {
            try {
                $this->removePath($backup);
            } catch (Throwable) {
            }
            throw $exception;
        }
        try {
            $this->runArtisan('down', ['--retry' => 60, '--no-interaction' => true], 'Could not enter maintenance mode. No application files were changed.');
        } catch (Throwable $exception) {
            try {
                $this->removePath($backup);
            } catch (Throwable) {
            }
            $this->tryResumeApplication();
            throw $exception;
        }

        $filesMutated = false;

        try {
            $this->writeState([
                'from' => $from,
                'to' => $to,
                'backup' => $backup,
                'phase' => 'replace-files',
                'migration_started' => false,
                'browser_token_hash' => hash('sha256', $browserToken),
                'continuation_token' => $continuation,
            ]);

            $filesMutated = true;
            $this->timed('replace-files', fn () => $this->replaceManagedFiles());

            if (! is_file($this->basePath.'/.env')) {
                throw new RuntimeException('Persistent .env disappeared unexpectedly.');
            }
            if (! is_file($this->basePath.'/storage/app/private/installed')) {
                throw new RuntimeException('Installed marker disappeared unexpectedly.');
            }
            $this->timed('verify-installed', fn () => $this->assertInstalledRuntimeMatchesPackage($to));

            $this->writeState([
                'from' => $from,
                'to' => $to,
                'backup' => $backup,
                'phase' => 'files-replaced',
                'migration_started' => false,
                'browser_token_hash' => hash('sha256', $browserToken),
                'continuation_token' => $continuation,
                'continuation_expires_at' => $this->now() + self::BROWSER_SESSION_TTL_SECONDS,
            ]);

            return ['from' => $from, 'to' => $to, 'continuation' => $continuation];
        } catch (Throwable $exception) {
            if ($filesMutated && is_string($backup)) {
                try {
                    // The first replacement might have only partly completed.
                    // Journal the *automatic* destructive restore BEFORE
                    // changing files; a crash cannot masquerade as a fully
                    // staged, safely resumable pre-migration update.
                    $this->writeState([
                        'from' => $from, 'to' => $to, 'backup' => $backup,
                        'phase' => 'failed-before-migration-restore',
                        'migration_started' => false,
                        'recovery_origin' => 'automatic',
                        'browser_token_hash' => hash('sha256', $browserToken),
                        'continuation_token' => $continuation,
                    ]);
                    $this->restoreFiles($backup, $from, $to);
                } catch (Throwable $restoreException) {
                    $this->tryWriteState([
                        'from' => $from,
                        'to' => $to,
                        'backup' => $backup,
                        'phase' => 'failed-before-migration-restore',
                        'migration_started' => false,
                        'browser_token_hash' => hash('sha256', $browserToken),
                        'continuation_token' => $continuation,
                    ]);

                    throw new RuntimeException(
                        'The update failed before database migration and automatic code restore was not safe or could not complete. The application remains in maintenance mode; preserve the updater state and retained private code backup for recovery.',
                        0,
                        $restoreException,
                    );
                }
            } elseif (is_string($backup)) {
                try {
                    $this->removePath($backup);
                } catch (Throwable) {
                }
            }

            if ($filesMutated) {
                // Do not silently discard a recovery journal or claim HTTP
                // readiness solely because code restoration completed.
                $this->writeState([
                    'from' => $from, 'to' => $to, 'backup' => $backup,
                    'phase' => 'recovery-files-restored', 'migration_started' => false,
                    'recovery_origin' => 'automatic',
                    'browser_token_hash' => hash('sha256', $browserToken),
                    'continuation_token' => $continuation,
                ]);
            } else {
                @unlink($this->statePath());
            }
            $this->tryResumeApplication();

            throw new RuntimeException(
                $filesMutated
                    ? 'The update failed before database migration. Gateway-managed files were restored, but public HTTP readiness has NOT been verified. Retained recovery state requires Owner reconciliation. '.$exception->getMessage()
                    : 'The update failed before application files were changed. Maintenance exit was attempted; verify HTTP health. '.$exception->getMessage(),
                0,
                $exception,
            );
        }
    }

    /** @return array{from:string,to:string,cleanup_warning:?string,state_retained:bool} */
    public function finish(string $browserToken, string $continuation, bool $retainTerminal = false): array
    {
        return $this->withExecutionLock(fn (): array => $this->timed('finish-total', fn (): array => $this->finishLocked($browserToken, $continuation, $retainTerminal)));
    }

    private function finishLocked(string $browserToken, string $continuation, bool $retainTerminal): array
    {
        $state = $this->readState();
        $this->assertContinuation($state, $browserToken, $continuation);

        $from = $this->requireStateString($state, 'from');
        $to = $this->requireStateString($state, 'to');
        $backup = $this->requireStateString($state, 'backup');
        $phase = $this->requireStateString($state, 'phase');

        if ($phase !== 'files-replaced') {
            throw new RuntimeException('Updater state is not ready for the post-update step.');
        }

        $installed = $this->readVersion($this->basePath.'/VERSION', 'Installed VERSION');
        if ($installed !== $to) {
            throw new RuntimeException('Installed files do not match the expected target version.');
        }

        $migrationStarted = false;
        $backupCredible = false;

        try {
            $this->assertBackupCredible($backup, $from, $to);
            $backupCredible = true;
            $this->timed('verify-installed', fn () => $this->assertInstalledRuntimeMatchesPackage($to));
            $this->runArtisan('optimize:clear', ['--no-interaction' => true], 'Cache cleanup failed after file replacement.');

            $state['phase'] = 'migrate';
            $state['migration_started'] = true;
            $this->writeState($state);
            $migrationStarted = true;

            $this->runArtisan('migrate', ['--force' => true, '--no-interaction' => true], 'Database migration failed. The application remains in maintenance mode.');
            $this->runArtisan('gateway:check', ['--no-interaction' => true], 'Post-update Gateway validation failed. The application remains in maintenance mode.');
            $this->runArtisan('up', ['--no-interaction' => true], 'Update completed but maintenance mode could not be cleared automatically.');
        } catch (Throwable $exception) {
            if (! $migrationStarted) {
                if (! $backupCredible) {
                    $state['phase'] = 'failed-before-migration-backup';
                    $state['migration_started'] = false;
                    $this->tryWriteState($state);

                    throw new RuntimeException(
                        'Pre-migration recovery backup failed integrity validation. Database migration did not start and automatic code restore was not attempted. The application remains in maintenance mode; preserve the updater state and retained backup for manual recovery.',
                        0,
                        $exception,
                    );
                }

                try {
                    // A migration has NOT begun. Persist a fail-closed
                    // recovery marker before the first destructive rollback
                    // so a crash cannot leave a false files-replaced grant.
                    $state['phase'] = 'failed-before-migration-restore';
                    $state['recovery_origin'] = 'automatic';
                    $this->writeState($state);
                    $this->restoreFiles($backup, $from, $to);
                    $state['phase'] = 'recovery-files-restored';
                    $state['migration_started'] = false;
                    $state['recovery_origin'] = 'automatic';
                    $this->writeState($state);
                    $this->tryResumeApplication();
                } catch (Throwable $restoreException) {
                    $state['phase'] = 'failed-before-migration-restore';
                    $state['migration_started'] = false;
                    $this->tryWriteState($state);

                    throw new RuntimeException(
                        'The update failed before database migration and automatic code restore was not safe or could not complete. The application remains in maintenance mode; preserve the updater state and retained private code backup for recovery.',
                        0,
                        $restoreException,
                    );
                }

                throw new RuntimeException(
                    'The update failed before database migration. Gateway-managed files were restored, but HTTP readiness is NOT verified; private recovery state is retained. '.$exception->getMessage(),
                    0,
                    $exception,
                );
            }

            $state['phase'] = 'failed-after-migration-start';
            $state['migration_started'] = true;
            $this->tryWriteState($state);

            throw new RuntimeException(
                'The update reached the database-migration boundary and could not finish safely. Automatic code rollback was not attempted. '.$exception->getMessage(),
                0,
                $exception,
            );
        }

        // Migrations, health checks and maintenance exit already succeeded.
        // Housekeeping errors must never be reported as database failures.
        return [
            'from' => $from,
            'to' => $to,
            'cleanup_warning' => $this->finishSuccessfulUpdate($state, $to, $retainTerminal),
            'state_retained' => is_file($this->statePath()),
        ];
    }

    /**
     * Complete housekeeping only after all critical postflight checks succeed.
     * The completion marker persists before pruning old backups, so interrupted
     * cleanup cannot be mistaken for a partially migrated database.
     *
     * @param  array<string,mixed>  $state
     */
    private function finishSuccessfulUpdate(array $state, string $to, bool $retainTerminal = false): ?string
    {
        $warnings = [];
        $state['phase'] = 'completed';
        $state['postflight_completed_at'] = $this->now();

        try {
            $this->writeState($state);
        } catch (Throwable) {
            $warnings[] = 'Postflight succeeded, but its completion state could not be persisted.';
            error_log('MCP Gateway updater completion marker write failed after successful postflight.');
        }

        // The independent worker must durably acknowledge the engine's terminal
        // result before its evidence or staging can disappear. A lost Finish
        // response must not strand an otherwise verified installation.
        if ($retainTerminal) {
            return $warnings === [] ? null : implode(' ', $warnings);
        }

        return $this->cleanupTerminal($to, $warnings);
    }

    /** @param list<string> $warnings */
    private function cleanupTerminal(string $to, array $warnings = [], bool $recovered = false): ?string
    {
        try {
            if (! $recovered) {
                $this->pruneBackups();
            }
        } catch (Throwable) {
            $warnings[] = 'Old code backups could not be pruned; operator cleanup is required.';
            error_log('MCP Gateway updater backup pruning failed after successful postflight.');
        }

        if (is_file($this->statePath()) && ! @unlink($this->statePath())) {
            $warnings[] = 'Private updater state could not be removed. The temporary updater was retained for safe inspection; do not start another update.';
            error_log('MCP Gateway updater state cleanup failed after successful postflight.');

            return implode(' ', $warnings);
        }

        try {
            $cleanupWarning = $this->cleanupUpdater($to, ! $recovered);
            if ($cleanupWarning !== null) {
                $warnings[] = $cleanupWarning;
            }
        } catch (Throwable) {
            $warnings[] = 'Temporary updater cleanup could not finish; inspect staging before another update.';
            error_log('MCP Gateway updater temporary cleanup failed after successful postflight.');
        }

        return $warnings === [] ? null : implode(' ', $warnings);
    }

    /**
     * Private state for the matching browser only. No backup paths are exposed.
     *
     * @return array{phase:string,running:bool,expired:bool,continuation:?string,recoveryOrigin:string}|null
     */
    public function browserUpdateStatus(string $browserToken): ?array
    {
        if (! is_file($this->statePath())) {
            return null;
        }
        try {
            $state = $this->readState();
            if (! $this->browserTokenMatches($state, $browserToken)) {
                return null;
            }
            $phase = $state['phase'] ?? '';
            if (! is_string($phase) || ! in_array($phase, [
                'replace-files', 'files-replaced', 'migrate', 'completed',
                'failed-before-migration-backup', 'failed-before-migration-restore',
                'failed-after-migration-start', 'recovery-restoring', 'recovery-files-restored',
                'recovery-http-unverified', 'recovery-completed',
            ], true)) {
                $phase = 'unknown';
            }
            $running = $this->executionInProgress();
            // An idle migrate record may be a crashed migration OR a completed
            // postflight whose final state write and unlink both failed.
            // Without a durable completion marker, neither outcome is proven.
            if ($phase === 'migrate' && ! $running) {
                $phase = 'postflight-unverified';
            }
            $expired = $phase === 'files-replaced'
                && ! $this->validContinuationExpiry($state['continuation_expires_at'] ?? null);
            $token = $state['continuation_token'] ?? null;
            $continuation = $phase === 'files-replaced' && ! $running && ! $expired
                && is_string($token) && preg_match('/^[a-f0-9]{64}$/D', $token) === 1
                ? $token : null;
            // Older journals do not prove whether recovery was automatic
            // or explicitly requested by a local Owner. Never invent it.
            $recoveryOrigin = in_array($state['recovery_origin'] ?? null, ['automatic', 'owner-local'], true)
                ? $state['recovery_origin'] : 'unknown';

            return compact('phase', 'running', 'expired', 'continuation', 'recoveryOrigin');
        } catch (Throwable) {
            return null;
        }
    }

    public function pendingContinuation(string $browserToken): ?string
    {
        return $this->browserUpdateStatus($browserToken)['continuation'] ?? null;
    }

    /** @return array<string,mixed>|null */
    public function failedState(string $browserToken): ?array
    {
        if (! is_file($this->statePath())) {
            return null;
        }

        try {
            $state = $this->readState();
            $phase = $state['phase'] ?? null;
            if (is_string($phase) && str_starts_with($phase, 'failed-') && $this->browserTokenMatches($state, $browserToken)) {
                return $state;
            }
        } catch (Throwable) {
        }

        return null;
    }

    /**
     * Operator-local, strictly pre-migration CODE recovery. The caller must
     * provide an authenticated OS shell running as the same unprivileged UID
     * that created the maintenance marker. Never expose this action via HTTP.
     *
     * A detached browser is not authorization to mutate code or database.
     * Preview performs no updater write, migration, or managed-code swap;
     * Laravel bootstrap may regenerate non-secret cache manifests.
     *
     * @return array{phase:string,from:string,to:string,backup:string,ready:bool}
     */
    public function preMigrationRecoveryStatus(): array
    {
        if ($this->executionInProgress()) {
            throw new UpdateBusyException('An updater worker currently holds the update lock.');
        }

        return $this->preMigrationRecoveryPlan($this->readState());
    }

    /**
     * Restore only Gateway-managed code, preserving private state and the
     * original backup. A separate fresh PHP process must verify the restored
     * runtime before removing maintenance mode.
     *
     * @return array{phase:string,from:string,to:string,backup:string,ready:bool}
     */
    public function recoverPreMigrationFiles(): array
    {
        return $this->withExecutionLock(function (): array {
            $state = $this->readState();
            $plan = $this->preMigrationRecoveryPlan($state);

            if (in_array($plan['phase'], ['recovery-files-restored', 'recovery-http-unverified', 'recovery-completed'], true)) {
                return $plan;
            }

            if (! in_array($plan['phase'], ['recovery-restoring'], true)) {
                // This second independently checksummed snapshot is retained
                // for forensics and interrupted recovery; never prune here.
                $archive = $this->createBackup($plan['to'], $plan['from']);
                $this->assertBackupCredible($archive, $plan['to'], $plan['from']);
                $state['recovery_archive'] = $archive;
                $state['recovery_started_at'] = $this->now();
            }

            $state['phase'] = 'recovery-restoring';
            $state['recovery_origin'] = 'owner-local';
            $this->writeState($state); // Crash-durable BEFORE the first destructive file change.
            $this->restoreFiles($plan['backup'], $plan['from'], $plan['to']);
            $this->assertRestoredRuntimeMatchesBackup($plan['backup']);

            $state['phase'] = 'recovery-files-restored';
            $state['recovery_files_restored_at'] = $this->now();
            $this->writeState($state);

            return [...$plan, 'phase' => 'recovery-files-restored'];
        });
    }

    /**
     * The health step runs AFTER a new PHP subprocess bootstraps the restored
     * runtime, and may be repeated safely if the HTTP verification fails.
     */
    public function markPreMigrationRecoveryStatus(string $phase): void
    {
        if (! in_array($phase, ['recovery-http-unverified', 'recovery-completed'], true)) {
            throw new RuntimeException('Unsupported recovery completion status.');
        }

        $this->withExecutionLock(function () use ($phase): void {
            $state = $this->readState();
            $plan = $this->preMigrationRecoveryPlan($state);
            if (! in_array($plan['phase'], ['recovery-files-restored', 'recovery-http-unverified', 'recovery-completed'], true)) {
                throw new RuntimeException('Recovery files are not fully restored.');
            }
            $this->assertRestoredRuntimeMatchesBackup($plan['backup'], true);
            if ($phase === 'recovery-completed' && $plan['phase'] !== 'recovery-completed') {
                $state['recovery_http_verified_at'] = $this->now();
            }
            $state['phase'] = $phase;
            $this->writeState($state);
        });
    }

    /**
     * Private snapshot, staged-file identity and committed migration ledger
     * MUST agree. A migration marker with true/unknown, a possibly advanced
     * ledger or a missing backup requires manual reconciliation, NEVER restore.
     *
     * @param  array<string,mixed>  $state
     * @return array{phase:string,from:string,to:string,backup:string,ready:bool}
     */
    private function preMigrationRecoveryPlan(array $state): array
    {
        $phase = $this->requireStateString($state, 'phase');
        // Partially copied/reverted managed code is NOT safe for this narrow
        // automatic snapshot model. Require separate manual reconciliation
        // rather than claiming the pre-restore archive identifies one version.
        $allowed = [
            'files-replaced', 'recovery-restoring', 'recovery-files-restored',
            'recovery-http-unverified', 'recovery-completed',
        ];
        if (($state['migration_started'] ?? null) !== false) {
            throw new RuntimeException('Database migration may have started or the updater state is unknown; code rollback is forbidden.');
        }
        if (! in_array($phase, $allowed, true)) {
            throw new RuntimeException('The updater did not prove a complete pre-migration staged runtime, or postflight is uncertain. Reconcile before attempting code recovery.');
        }
        if (! is_file($this->basePath.'/storage/framework/down')) {
            if (! in_array($phase, ['recovery-files-restored', 'recovery-http-unverified', 'recovery-completed'], true)) {
                throw new RuntimeException('Maintenance marker is missing; reconcile externally before any recovery mutation.');
            }
        }

        $from = $this->requireStateString($state, 'from');
        $to = $this->requireStateString($state, 'to');
        $backup = $this->requireStateString($state, 'backup');
        $root = realpath($this->basePath.'/storage/app/private/update-backups');
        $resolved = realpath($backup);
        if ($root === false || $resolved === false || dirname($resolved) !== $root || $backup !== $resolved
            || is_link($backup)) {
            throw new RuntimeException('Recovery backup is outside the dedicated, non-symlinked private backup directory.');
        }
        if ($this->readVersion($this->packagePath.'/UPDATE_VERSION', 'Recovery UPDATE_VERSION') !== $to) {
            throw new RuntimeException('The staged recovery package version does not match the retained state.');
        }

        $this->assertPackageIntegrity();
        $this->assertBackupCredible($backup, $from, $to);
        // A partially published update may contain a mixture of old and new
        // script bytes. The authenticated backup is the only extra accepted
        // source of prior script identity during Owner-only recovery.
        $this->assertManagedMutationPreflight($backup);

        $this->assertMigrationLedgerMatches($backup.'/files/database/migrations', $backup);

        if ($phase === 'files-replaced') {
            $this->assertInstalledRuntimeMatchesPackage($to);
        } elseif (in_array($phase, ['recovery-files-restored', 'recovery-http-unverified', 'recovery-completed'], true)) {
            $this->assertRestoredRuntimeMatchesBackup($backup, true);
        } elseif ($phase === 'recovery-restoring') {
            $archive = $state['recovery_archive'] ?? null;
            if (! is_string($archive) || realpath($archive) === false
                || dirname((string) realpath($archive)) !== $root) {
                throw new RuntimeException('Interrupted recovery lacks its protected pre-restore archive.');
            }
            $this->assertBackupCredible($archive, $to, $from);
        }

        return ['phase' => $phase, 'from' => $from, 'to' => $to, 'backup' => $backup,
            'ready' => true];
    }

    private function assertMigrationLedgerMatches(string $directory, string $backup): void
    {
        // The verified release's migration files define its exact ledger.
        // A matching ledger alone never proves an interrupted DDL outcome;
        // callers must first establish their engine phase boundary.
        if ($this->recoveryLedgerReader === null && ! Schema::hasTable('migrations')) {
            throw new RuntimeException('Migration ledger is absent; operator reconciliation required.');
        }
        $expected = [];
        foreach (glob($directory.'/*.php') ?: [] as $path) {
            if (is_link($path) || ! is_file($path)) {
                throw new RuntimeException('Migration proof contains an invalid migration path.');
            }
            $expected[] = basename($path, '.php');
        }
        $actual = $this->recoveryLedgerReader !== null
            ? ($this->recoveryLedgerReader)($backup)
            : DB::table('migrations')->pluck('migration')->all();
        if ($expected === [] || ! is_array($actual) || count($actual) !== count(array_unique($actual))) {
            throw new RuntimeException('Migration ledger cannot prove the expected schema state.');
        }
        sort($expected, SORT_STRING);
        sort($actual, SORT_STRING);
        if ($actual !== $expected) {
            throw new RuntimeException('Database migration ledger differs from the expected runtime. No automatic code rollback or terminal reconciliation is permitted.');
        }

    }

    /**
     * Reuse the existing snapshot, manifest, ledger and execution lock to
     * prove a terminal engine outcome. The proof is bound to this exact
     * online admission and journal; VERSION/HTTP alone never suffice.
     *
     * @param  array<string,mixed>  $identity
     * @return array<string,mixed>
     */
    public function onlineTerminalEvidence(array $identity): array
    {
        return $this->withExecutionLock(fn (): array => $this->onlineTerminalEvidenceLocked($identity, true));
    }

    /**
     * Only the coordinator acknowledges the verified outcome before cleanup.
     * Local reconciliation supplies the fresh private recovery CLI proof;
     * ordinary Finish has just completed the engine and HTTP checks.
     *
     * @param  array<string,mixed>  $identity
     * @param  array<string,mixed>|null  $proof
     */
    public function finalizeOnlineTerminal(array $identity, ?array $proof, \Closure $beforeCleanup): ?string
    {
        return $this->withExecutionLock(function () use ($identity, $proof, $beforeCleanup): ?string {
            $current = $this->onlineTerminalEvidenceLocked($identity, false);
            if (($proof === null && $current['outcome'] !== 'completed')
                || ($proof !== null && $proof !== $current)) {
                throw new RuntimeException('The verified terminal engine outcome changed. Repeat the read-only proof, not the update.');
            }
            $beforeCleanup($current);

            // Recovery preserves both the original snapshot and forensic
            // archive; only the already reconciled staging is removable.
            return $this->cleanupTerminal($current['to'], recovered: $current['outcome'] === 'recovered');
        });
    }

    /**
     * @param  array<string,mixed>  $identity
     * @return array<string,mixed>
     */
    private function onlineTerminalEvidenceLocked(array $identity, bool $verifyLedger): array
    {
        $path = $this->statePath();
        if (is_link($path) || is_link($this->basePath.'/storage/framework/down')
            || file_exists($this->basePath.'/storage/framework/down')) {
            throw new RuntimeException('Terminal reconciliation requires a safe journal and confirmed maintenance exit.');
        }
        $state = $this->readState();
        $from = $this->requireStateString($state, 'from');
        $to = $this->requireStateString($state, 'to');
        $hash = $this->requireStateString($state, 'browser_token_hash');
        if (($identity['from'] ?? null) !== $from || ($identity['to'] ?? null) !== $to
            || ! is_string($identity['browser_hash'] ?? null) || ! hash_equals($hash, $identity['browser_hash'])) {
            throw new RuntimeException('The terminal engine journal does not belong to this online admission.');
        }
        $phase = $state['phase'] ?? null;
        $recovered = $phase === 'recovery-completed' && ($state['migration_started'] ?? null) === false
            && is_int($state['recovery_http_verified_at'] ?? null) && $state['recovery_http_verified_at'] > 0;
        $completed = $phase === 'completed' && ($state['migration_started'] ?? null) === true
            && is_int($state['postflight_completed_at'] ?? null) && $state['postflight_completed_at'] > 0;
        if (! $recovered && ! $completed) {
            throw new RuntimeException('Stage, recovery or postflight is still uncertain. No terminal cleanup is permitted.');
        }

        $backup = $this->requireStateString($state, 'backup');
        $root = realpath($this->basePath.'/storage/app/private/update-backups');
        $resolved = realpath($backup);
        if ($root === false || $resolved === false || dirname($resolved) !== $root || $backup !== $resolved || is_link($backup)
            || $this->readVersion($this->packagePath.'/UPDATE_VERSION', 'Terminal UPDATE_VERSION') !== $to) {
            throw new RuntimeException('The retained backup or package identity cannot be reconciled.');
        }
        if ($recovered && $verifyLedger) {
            // Includes original DB identity, snapshot, ledger and restored files.
            $this->preMigrationRecoveryPlan($state);
        } else {
            $this->assertPackageIntegrity();
            $this->assertBackupCredible($backup, $from, $to);
            if ($recovered) {
                $this->assertRestoredRuntimeMatchesBackup($backup, true);
            } else {
                $this->assertInstalledRuntimeMatchesPackage($to, true);
                if ($verifyLedger) {
                    $this->assertMigrationLedgerMatches($this->packagePath.'/payload/database/migrations', $backup);
                }
            }
        }
        $installed = $recovered ? $from : $to;
        if ($this->readVersion($this->basePath.'/VERSION', 'Terminal installed VERSION') !== $installed) {
            throw new RuntimeException('The installed runtime does not match the verified terminal outcome.');
        }

        $digest = hash_file('sha256', $path);
        if (! is_string($digest)) {
            throw new RuntimeException('The terminal engine journal could not be bound to its verified outcome.');
        }

        return [
            'outcome' => $recovered ? 'recovered' : 'completed',
            'from' => $from, 'to' => $to, 'installed' => $installed,
            'state_sha256' => $digest,
            'backup' => $backup,
        ];
    }

    private function assertRestoredRuntimeMatchesBackup(string $backup, bool $allowGeneratedCache = false): void
    {
        if (! is_file($backup.'/'.self::BACKUP_MANIFEST_FILE)) {
            throw new RuntimeException('Restored runtime verification is missing its original backup.');
        }
        $lines = file($backup.'/'.self::BACKUP_MANIFEST_FILE, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            throw new RuntimeException('Cannot verify restored runtime.');
        }
        foreach ($lines as $line) {
            if (! preg_match('/^([a-f0-9]{64})  files\/(.+)$/', $line, $match)) {
                continue;
            }
            $relative = $match[2];
            // Artisan may regenerate non-authoritative bootstrap/cache files
            // during the fresh-process readiness step. Do not treat its
            // correctly generated manifests as unauthorized code changes.
            if ($allowGeneratedCache && str_starts_with($relative, 'bootstrap/cache/')
                && $relative !== 'bootstrap/cache/.gitignore') {
                continue;
            }
            $target = $this->basePath.'/'.$relative;
            if (! is_file($target) || is_link($target)
                || ! hash_equals($match[1], (string) hash_file('sha256', $target))) {
                throw new RuntimeException('Restored Gateway-managed files do not match the authenticated pre-upgrade code snapshot.');
            }
        }
        foreach (array_keys(self::MANAGED_BIN_PINS) as $script) {
            $relative = 'bin/'.$script;
            if (! is_file($backup.'/files/'.$relative)
                && (file_exists($this->basePath.'/'.$relative) || is_link($this->basePath.'/'.$relative))) {
                throw new RuntimeException('A newly introduced Managed Reverse SSH installer was not removed by restore: '.$relative.'.');
            }
        }
    }

    private function assertBaseLayout(): void
    {
        foreach (['.env', 'VERSION', 'artisan', 'vendor/autoload.php', 'storage/app/private/installed'] as $required) {
            if (! file_exists($this->basePath.'/'.$required)) {
                throw new RuntimeException('This directory does not look like an installed MCP Gateway deployment; missing '.$required.'.');
            }
        }

        if (is_dir($this->basePath.'/.git') || is_file($this->basePath.'/composer.lock')) {
            throw new RuntimeException('The browser updater is for deployment-ZIP installations. Use the documented source/Composer path for a source checkout.');
        }

        foreach (array_merge(self::MANAGED_ROOT, ['public', 'storage', 'storage/app', 'storage/app/private']) as $entry) {
            if (is_link($this->basePath.'/'.$entry)) {
                throw new RuntimeException('The installation contains an unsupported symlink: '.$entry.'.');
            }
        }
    }

    private function assertManagedMutationPreflight(?string $verifiedBackup = null): void
    {
        foreach (self::MANAGED_ROOT as $entry) {
            $this->assertManagedRootPathPreflight($this->basePath.'/'.$entry, $entry);
        }

        $this->assertManagedBinPathPreflight($verifiedBackup);

        foreach ($this->managedPublicPaths($this->packagePath.'/'.self::MANAGED_PUBLIC_PATHS_FILE) as $relative) {
            $this->assertManagedPublicPathPreflight($relative);
        }
    }

    private function assertManagedRootPathPreflight(string $path, string $relative): void
    {
        if (is_link($path)) {
            throw new RuntimeException('Gateway-managed path contains an unsupported symlink: '.$relative.'.');
        }
        if (! file_exists($path)) {
            return;
        }
        if (is_file($path)) {
            if (! is_readable($path)) {
                throw new RuntimeException('Gateway-managed file is not readable for backup: '.$relative.'.');
            }
            if (! is_writable(dirname($path))) {
                throw new RuntimeException('Gateway-managed file cannot be replaced because its parent directory is not writable: '.$relative.'.');
            }

            return;
        }
        if (! is_dir($path)) {
            throw new RuntimeException('Gateway-managed path has an unsupported filesystem type: '.$relative.'.');
        }
        if (! is_readable($path) || ! is_writable($path)) {
            throw new RuntimeException('Gateway-managed directory is not readable and writable for backup/replacement: '.$relative.'.');
        }

        $items = scandir($path);
        if ($items === false) {
            throw new RuntimeException('Could not inspect Gateway-managed directory during preflight: '.$relative.'.');
        }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $childRelative = $relative.'/'.$item;
            $this->assertManagedRootPathPreflight($path.'/'.$item, $childRelative);
        }
    }

    /** @return array<string,string> */
    private function pinnedManagedBinHashes(string $config, bool $required): array
    {
        $source = @file_get_contents($config);
        if (! is_string($source)) {
            throw new RuntimeException('Managed Reverse SSH installer identity configuration is unreadable.');
        }

        $hashes = [];
        foreach (self::MANAGED_BIN_PINS as $script => $setting) {
            $pattern = "/'".preg_quote($setting, '/')."'\s*=>\s*'([a-f0-9]{64})'/";
            $count = preg_match_all($pattern, $source, $matches);
            if ($count !== 1) {
                if ($required) {
                    throw new RuntimeException('Release is missing a single pinned Managed Reverse SSH script SHA256: '.$script.'.');
                }

                continue;
            }
            $hashes[$script] = $matches[1][0];
        }

        return $hashes;
    }

    private function assertManagedBinPathPreflight(?string $verifiedBackup = null): void
    {
        $dir = $this->basePath.'/bin';
        if (is_link($dir) || (file_exists($dir) && ! is_dir($dir))) {
            throw new RuntimeException('Gateway-managed bin/ has an unsafe parent type or symlink.');
        }
        if (is_dir($dir)) {
            if (! is_readable($dir) || ! is_writable($dir) || (fileperms($dir) & 0002) !== 0) {
                throw new RuntimeException('Gateway-managed bin/ is not safely readable/writable (or is world-writable).');
            }
            // Do not follow even an unrelated symlink within this shared
            // privileged-script namespace. Preserve ordinary operator files.
            $items = scandir($dir);
            if ($items === false) {
                throw new RuntimeException('Gateway-managed bin/ cannot be inspected.');
            }
            foreach ($items as $item) {
                if ($item !== '.' && $item !== '..' && is_link($dir.'/'.$item)) {
                    throw new RuntimeException('Gateway-managed bin/ contains an unexpected symbolic link: '.$item.'.');
                }
            }
        } elseif (! is_writable($this->basePath)) {
            throw new RuntimeException('Gateway-managed bin/ cannot be created in the installed application root.');
        }

        // Normal Browser Update must trust and validate the current live
        // config. On an authenticated interrupted restore, however, config/
        // may have been removed between unlink and backup copy. Never trust
        // that partially published live tree: only the verified original
        // backup and the separately authenticated staged package provide
        // installer identities during Owner-local pre-migration recovery.
        $oldHashes = $verifiedBackup === null
            ? $this->pinnedManagedBinHashes($this->basePath.'/config/ssh.php', false)
            : [];
        $newHashes = $this->pinnedManagedBinHashes($this->packagePath.'/payload/config/ssh.php', true);
        $backupHashes = $verifiedBackup !== null
            ? $this->pinnedManagedBinHashes($verifiedBackup.'/files/config/ssh.php', false)
            : [];
        foreach (array_keys(self::MANAGED_BIN_PINS) as $script) {
            $path = $dir.'/'.$script;
            if (is_link($path)) {
                throw new RuntimeException('Gateway-managed script is a symbolic link: bin/'.$script.'.');
            }
            if (! file_exists($path)) {
                continue;
            }
            if (! is_file($path) || ! is_readable($path)) {
                throw new RuntimeException('Gateway-managed script has an unsafe file type or permissions: bin/'.$script.'.');
            }
            $actual = hash_file('sha256', $path);
            $old = $oldHashes[$script] ?? null;
            $backupPin = $backupHashes[$script] ?? null;
            $backupFile = $verifiedBackup !== null ? $verifiedBackup.'/files/bin/'.$script : null;
            $matchesBackup = is_string($backupFile) && is_file($backupFile)
                && hash_equals((string) hash_file('sha256', $backupFile), (string) $actual)
                && is_string($backupPin) && hash_equals($backupPin, (string) $actual);
            if (! is_string($actual)
                || (! hash_equals($newHashes[$script], $actual)
                    && (! is_string($old) || ! hash_equals($old, $actual))
                    && ! $matchesBackup)) {
                throw new RuntimeException('Existing bin/ script is not an approved prior or current release artifact: bin/'.$script.'.');
            }
        }
    }

    private function assertManagedPublicPathPreflight(string $relative): void
    {
        $public = $this->basePath.'/public';
        $segments = explode('/', $relative);
        $leaf = array_pop($segments);
        $parent = $public;

        foreach ($segments as $segment) {
            $candidate = $parent.'/'.$segment;
            if (is_link($candidate)) {
                throw new RuntimeException('Gateway-managed public path has a symlinked parent: public/'.$relative.'.');
            }
            if (file_exists($candidate) && ! is_dir($candidate)) {
                throw new RuntimeException('Gateway-managed public path has a non-directory parent conflict: public/'.$relative.'.');
            }
            if (is_dir($candidate)) {
                if (! is_readable($candidate) || ! is_writable($candidate)) {
                    throw new RuntimeException('Gateway-managed public path parent is not readable/writable: public/'.$relative.'.');
                }
                $parent = $candidate;

                continue;
            }
            if (! is_writable($parent)) {
                throw new RuntimeException('Gateway-managed public path cannot create its missing parent: public/'.$relative.'.');
            }

            return;
        }

        if (! is_string($leaf) || $leaf === '') {
            throw new RuntimeException('Gateway-managed public path is invalid.');
        }
        $target = $parent.'/'.$leaf;
        if (is_link($target)) {
            throw new RuntimeException('Gateway-managed public path is an unsupported symlink: public/'.$relative.'.');
        }
        if (is_dir($target)) {
            throw new RuntimeException('Gateway-managed public path conflicts with a directory: public/'.$relative.'.');
        }
        if (is_file($target) && ! is_readable($target)) {
            throw new RuntimeException('Gateway-managed public file is not readable for backup: public/'.$relative.'.');
        }
        if (! is_writable($parent)) {
            throw new RuntimeException('Gateway-managed public path cannot be replaced because its parent is not writable: public/'.$relative.'.');
        }
    }

    private function assertPackageIntegrity(): void
    {
        foreach (['UPDATE_VERSION', 'PUBLIC_ENTRY_SHA256', self::MANAGED_PUBLIC_PATHS_FILE, 'manifest.sha256', 'payload', 'WebUpdater.php', 'Recover.php'] as $required) {
            if (! file_exists($this->packagePath.'/'.$required)) {
                throw new RuntimeException('The extracted update package is incomplete; missing '.$required.'.');
            }
        }

        $expectedPackageTop = ['PUBLIC_ENTRY_SHA256', 'UPDATE_VERSION', self::MANAGED_PUBLIC_PATHS_FILE, 'WebUpdater.php', 'Recover.php', 'manifest.sha256', 'payload'];
        $actualPackageTop = $this->directoryNames($this->packagePath);
        sort($expectedPackageTop);
        sort($actualPackageTop);
        if ($actualPackageTop !== $expectedPackageTop) {
            throw new RuntimeException('The private update staging directory contains unexpected files. Remove or rename the conflicting root update directory and re-extract the named update ZIP.');
        }

        $expectedPublicTop = ['index.php'];
        $actualPublicTop = $this->directoryNames($this->basePath.'/public/update');
        if ($actualPublicTop !== $expectedPublicTop) {
            throw new RuntimeException('The temporary public update directory contains unexpected files. Remove or rename the conflicting public/update directory and re-extract the named update ZIP.');
        }

        if ($this->containsSymlink($this->packagePath)) {
            throw new RuntimeException('The update package contains a symbolic link and was rejected.');
        }

        $expectedEntryHash = trim((string) file_get_contents($this->packagePath.'/PUBLIC_ENTRY_SHA256'));
        $entryPath = $this->basePath.'/public/update/index.php';
        $actualEntryHash = is_file($entryPath) ? hash_file('sha256', $entryPath) : false;
        if (! preg_match('/^[a-f0-9]{64}$/', $expectedEntryHash) || ! is_string($actualEntryHash) || ! hash_equals($expectedEntryHash, $actualEntryHash)) {
            throw new RuntimeException('Temporary public updater integrity check failed. Re-extract the named update ZIP.');
        }

        $expectedTop = [
            '.env.example', 'LICENSE', 'VERSION', 'app', 'artisan', 'bin', 'bootstrap', 'composer.json',
            'config', 'database', 'public', 'resources', 'routes', 'vendor',
        ];
        $actualTop = $this->directoryNames($this->packagePath.'/payload');
        sort($expectedTop);
        sort($actualTop);
        if ($actualTop !== $expectedTop) {
            throw new RuntimeException('Update payload layout is invalid.');
        }
        if (file_exists($this->packagePath.'/payload/.env') || file_exists($this->packagePath.'/payload/storage')) {
            throw new RuntimeException('Update payload must not contain production .env or persistent storage.');
        }
        if (! is_file($this->packagePath.'/payload/vendor/autoload.php')) {
            throw new RuntimeException('Update payload is missing production Composer dependencies.');
        }

        $bin = $this->packagePath.'/payload/bin';
        if (! is_dir($bin) || is_link($bin)) {
            throw new RuntimeException('Update payload is missing approved Managed Reverse SSH installers.');
        }
        $actualScripts = $this->directoryNames($bin);
        $expectedScripts = array_keys(self::MANAGED_BIN_PINS);
        sort($actualScripts);
        sort($expectedScripts);
        if ($actualScripts !== $expectedScripts) {
            throw new RuntimeException('Update payload contains missing or unexpected bin/ scripts.');
        }
        $pinned = $this->pinnedManagedBinHashes($this->packagePath.'/payload/config/ssh.php', true);
        foreach ($pinned as $script => $digest) {
            $file = $bin.'/'.$script;
            if (! is_file($file) || is_link($file)
                || ! hash_equals($digest, (string) hash_file('sha256', $file))) {
                throw new RuntimeException('Update payload script does not match its immutable release-pinned SHA256: '.$script.'.');
            }
        }

        $lines = file($this->packagePath.'/manifest.sha256', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false || $lines === []) {
            throw new RuntimeException('Update manifest is empty or unreadable.');
        }

        $seen = [];
        foreach ($lines as $line) {
            if (! preg_match('/^([a-f0-9]{64})  (.+)$/', $line, $match)) {
                throw new RuntimeException('Update manifest contains an invalid entry.');
            }
            $relative = $match[2];
            if (! $this->safeRelativePath($relative) || isset($seen[$relative])) {
                throw new RuntimeException('Update manifest contains an unsafe or duplicate path.');
            }
            $full = $this->packagePath.'/'.$relative;
            if (! is_file($full) || is_link($full)) {
                throw new RuntimeException('Update manifest references a missing or invalid file: '.$relative.'.');
            }
            $actual = hash_file('sha256', $full);
            if (! is_string($actual) || ! hash_equals($match[1], $actual)) {
                throw new RuntimeException('Update package checksum validation failed. Re-download the named update ZIP.');
            }
            $seen[$relative] = true;
        }

        $managedPublicPaths = $this->managedPublicPaths($this->packagePath.'/'.self::MANAGED_PUBLIC_PATHS_FILE);
        $managedPublicLookup = array_fill_keys($managedPublicPaths, true);
        foreach ($this->recursiveFiles($this->packagePath.'/payload/public', '') as $relative) {
            $publicPath = ltrim($relative, '/');
            if (! isset($managedPublicLookup[$publicPath])) {
                throw new RuntimeException('Update payload contains a public file outside the Gateway-owned manifest: public/'.$publicPath.'.');
            }
        }

        $requiredManifest = ['PUBLIC_ENTRY_SHA256', 'UPDATE_VERSION', self::MANAGED_PUBLIC_PATHS_FILE, 'WebUpdater.php', 'Recover.php'];
        foreach ($this->recursiveFiles($this->packagePath.'/payload', 'payload') as $relative) {
            $requiredManifest[] = $relative;
        }
        sort($requiredManifest);
        $actualManifest = array_keys($seen);
        sort($actualManifest);
        if ($requiredManifest !== $actualManifest) {
            throw new RuntimeException('Update manifest does not exactly cover the package payload.');
        }
    }

    private function assertBackupCredible(string $backup, string $from, string $to): void
    {
        $expectedTop = [
            self::BACKUP_MANIFEST_FILE,
            self::MANAGED_PUBLIC_PATHS_FILE,
            'FROM_VERSION',
            'TO_VERSION',
            'files',
        ];
        $actualTop = $this->directoryNames($backup);
        sort($expectedTop);
        sort($actualTop);
        if ($actualTop !== $expectedTop || is_link($backup.'/files')) {
            throw new RuntimeException('Pre-migration recovery backup layout is incomplete or unexpected.');
        }

        foreach ([self::BACKUP_MANIFEST_FILE, self::MANAGED_PUBLIC_PATHS_FILE, 'FROM_VERSION', 'TO_VERSION'] as $requiredFile) {
            if (! is_file($backup.'/'.$requiredFile) || is_link($backup.'/'.$requiredFile)) {
                throw new RuntimeException('Pre-migration recovery backup is incomplete.');
            }
        }
        if (! is_dir($backup.'/files') || ! is_file($backup.'/files/VERSION')) {
            throw new RuntimeException('Pre-migration recovery backup is incomplete.');
        }

        $manifestLines = file($backup.'/'.self::BACKUP_MANIFEST_FILE, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($manifestLines === false || $manifestLines === []) {
            throw new RuntimeException('Pre-migration recovery backup integrity manifest is empty or unreadable.');
        }

        $seen = [];
        foreach ($manifestLines as $line) {
            if (! preg_match('/^([a-f0-9]{64})  (.+)$/', $line, $match)) {
                throw new RuntimeException('Pre-migration recovery backup integrity manifest contains an invalid entry.');
            }
            $relative = $match[2];
            if (! $this->safeRelativePath($relative)
                || $relative === self::BACKUP_MANIFEST_FILE
                || isset($seen[$relative])) {
                throw new RuntimeException('Pre-migration recovery backup integrity manifest contains an unsafe or duplicate path.');
            }
            $full = $backup.'/'.$relative;
            if (! is_file($full) || is_link($full)) {
                throw new RuntimeException('Pre-migration recovery backup file is missing or invalid: '.$relative.'.');
            }
            $actual = hash_file('sha256', $full);
            if (! is_string($actual) || ! hash_equals($match[1], $actual)) {
                throw new RuntimeException('Pre-migration recovery backup checksum validation failed: '.$relative.'.');
            }
            $seen[$relative] = true;
        }

        $requiredManifest = ['FROM_VERSION', 'TO_VERSION', self::MANAGED_PUBLIC_PATHS_FILE];
        foreach ($this->recursiveFiles($backup.'/files', 'files') as $relative) {
            $requiredManifest[] = $relative;
        }
        sort($requiredManifest);
        $actualManifest = array_keys($seen);
        sort($actualManifest);
        if ($requiredManifest !== $actualManifest) {
            throw new RuntimeException('Pre-migration recovery backup integrity manifest does not exactly cover the recovery set.');
        }

        if ($this->readVersion($backup.'/FROM_VERSION', 'Backup FROM_VERSION') !== $from
            || $this->readVersion($backup.'/TO_VERSION', 'Backup TO_VERSION') !== $to
            || $this->readVersion($backup.'/files/VERSION', 'Backup installed VERSION') !== $from) {
            throw new RuntimeException('Pre-migration recovery backup identity does not match the update.');
        }

        $backupPublicPaths = $this->managedPublicPaths($backup.'/'.self::MANAGED_PUBLIC_PATHS_FILE);
        $packagePublicPaths = $this->managedPublicPaths($this->packagePath.'/'.self::MANAGED_PUBLIC_PATHS_FILE);
        if ($backupPublicPaths !== $packagePublicPaths) {
            throw new RuntimeException('Pre-migration recovery backup public ownership manifest does not match the update.');
        }

        if (is_link($backup.'/files/bin')
            || (file_exists($backup.'/files/bin') && ! is_dir($backup.'/files/bin'))) {
            throw new RuntimeException('Pre-migration backup bin/ has an unsafe type.');
        }
        if (is_dir($backup.'/files/bin')) {
            $allowedBin = array_fill_keys(array_keys(self::MANAGED_BIN_PINS), true);
            foreach ($this->directoryNames($backup.'/files/bin') as $name) {
                if (! isset($allowedBin[$name]) || ! is_file($backup.'/files/bin/'.$name)
                    || is_link($backup.'/files/bin/'.$name)) {
                    throw new RuntimeException('Pre-migration backup includes an unowned bin/ path.');
                }
            }
        }

        if (is_dir($backup.'/files/public')) {
            $allowed = array_fill_keys($backupPublicPaths, true);
            foreach ($this->recursiveFiles($backup.'/files/public', '') as $relative) {
                $publicPath = ltrim($relative, '/');
                if (! isset($allowed[$publicPath])) {
                    throw new RuntimeException('Pre-migration recovery backup contains an unexpected public path: public/'.$publicPath.'.');
                }
            }
        }
    }

    private function assertInstalledRuntimeMatchesPackage(string $targetVersion, bool $allowGeneratedCache = false): void
    {
        if ($this->readVersion($this->basePath.'/VERSION', 'Installed VERSION') !== $targetVersion) {
            throw new RuntimeException('Installed managed runtime version does not match the update target.');
        }

        $lines = file($this->packagePath.'/manifest.sha256', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false || $lines === []) {
            throw new RuntimeException('Update manifest is unavailable while verifying the installed managed runtime.');
        }

        foreach ($lines as $line) {
            if (! preg_match('/^([a-f0-9]{64})  payload\/(.+)$/', $line, $match)) {
                continue;
            }

            $relative = $match[2];
            // Postflight may legitimately regenerate these non-authoritative
            // cache manifests; the pre-migration check remains byte-exact.
            if ($allowGeneratedCache && in_array($relative, ['bootstrap/cache/packages.php', 'bootstrap/cache/services.php'], true)) {
                continue;
            }
            $target = str_starts_with($relative, 'public/')
                ? $this->basePath.'/public/'.substr($relative, strlen('public/'))
                : $this->basePath.'/'.$relative;

            if (! is_file($target) || is_link($target)) {
                throw new RuntimeException('Installed managed runtime path is missing or invalid: '.$relative.'.');
            }
            $actual = hash_file('sha256', $target);
            if (! is_string($actual) || ! hash_equals($match[1], $actual)) {
                throw new RuntimeException('Installed managed runtime path does not match the verified payload: '.$relative.'.');
            }
        }
    }

    private function replaceManagedFiles(): void
    {
        $invalidate = $this->runtimeOpcodeInvalidator();
        foreach (self::MANAGED_ROOT as $entry) {
            $target = $this->basePath.'/'.$entry;
            $this->removePath($target, $invalidate);
            $this->copyPath($this->packagePath.'/payload/'.$entry, $target, invalidate: $invalidate);
        }

        // Only two application-owned script leaves. Never replace bin/ itself:
        // it may contain unrelated operator tools and pre-existing state.
        $bin = $this->basePath.'/bin';
        if (is_link($bin) || (file_exists($bin) && ! is_dir($bin))) {
            throw new RuntimeException('Managed Reverse SSH bin/ parent became unsafe before replacement.');
        }
        foreach (array_keys(self::MANAGED_BIN_PINS) as $script) {
            $target = $bin.'/'.$script;
            if (file_exists($target) || is_link($target)) {
                $this->removePath($target, $invalidate);
            }
            $this->copyPath($this->packagePath.'/payload/bin/'.$script, $target, invalidate: $invalidate);
        }

        $this->replaceManagedPublicFiles($invalidate);
    }

    private function replaceManagedPublicFiles(?\Closure $invalidate): void
    {
        if (! is_dir($this->basePath.'/public/update')) {
            throw new RuntimeException('Temporary public updater disappeared before file replacement.');
        }

        foreach ($this->managedPublicPaths($this->packagePath.'/'.self::MANAGED_PUBLIC_PATHS_FILE) as $relative) {
            $target = $this->basePath.'/public/'.$relative;
            $source = $this->packagePath.'/payload/public/'.$relative;

            if (is_dir($target) && ! is_link($target)) {
                throw new RuntimeException('Gateway-managed public path conflicts with a directory: public/'.$relative.'.');
            }

            if (file_exists($target) || is_link($target)) {
                try {
                    $this->removePath($target, $invalidate);
                } catch (Throwable $exception) {
                    throw new RuntimeException('Could not replace Gateway-managed public path: public/'.$relative.'.', 0, $exception);
                }
            }

            if (is_file($source)) {
                $this->copyPath($source, $target, invalidate: $invalidate);
            }
        }
    }

    private function createBackup(string $from, string $to): string
    {
        $backupBase = $this->basePath.'/storage/app/private/update-backups';
        if (! is_dir($backupBase) && ! mkdir($backupBase, 0700, true) && ! is_dir($backupBase)) {
            throw new RuntimeException('Could not create the updater backup directory.');
        }

        $backup = $backupBase.'/'.gmdate('Ymd\\THis\\Z').'-'.bin2hex(random_bytes(4)).'-'.$from.'-to-'.$to;
        if (! mkdir($backup.'/files', 0700, true) && ! is_dir($backup.'/files')) {
            throw new RuntimeException('Could not create the updater code backup.');
        }

        try {
            foreach (self::MANAGED_ROOT as $entry) {
                $source = $this->basePath.'/'.$entry;
                if (file_exists($source) || is_link($source)) {
                    $this->copyPath($source, $backup.'/files/'.$entry);
                }
            }
            foreach (array_keys(self::MANAGED_BIN_PINS) as $script) {
                $source = $this->basePath.'/bin/'.$script;
                if (file_exists($source) || is_link($source)) {
                    $this->copyPath($source, $backup.'/files/bin/'.$script);
                }
            }

            $managedPublicPaths = $this->managedPublicPaths($this->packagePath.'/'.self::MANAGED_PUBLIC_PATHS_FILE);
            foreach ($managedPublicPaths as $relative) {
                $source = $this->basePath.'/public/'.$relative;
                if (is_dir($source) && ! is_link($source)) {
                    throw new RuntimeException('Gateway-managed public path conflicts with a directory while creating backup: public/'.$relative.'.');
                }
                if (file_exists($source) || is_link($source)) {
                    $this->copyPath($source, $backup.'/files/public/'.$relative);
                }
            }

            if (file_put_contents($backup.'/'.self::MANAGED_PUBLIC_PATHS_FILE, implode("\n", $managedPublicPaths)."\n", LOCK_EX) === false
                || file_put_contents($backup.'/FROM_VERSION', $from."\n", LOCK_EX) === false
                || file_put_contents($backup.'/TO_VERSION', $to."\n", LOCK_EX) === false) {
                throw new RuntimeException('Could not finalize updater backup metadata.');
            }

            $manifestPaths = ['FROM_VERSION', 'TO_VERSION', self::MANAGED_PUBLIC_PATHS_FILE];
            foreach ($this->recursiveFiles($backup.'/files', 'files') as $relative) {
                $manifestPaths[] = $relative;
            }
            sort($manifestPaths, SORT_STRING);

            $manifestLines = [];
            foreach ($manifestPaths as $relative) {
                $full = $backup.'/'.$relative;
                if (! is_file($full) || is_link($full)) {
                    throw new RuntimeException('Could not finalize updater backup integrity manifest; invalid recovery path: '.$relative.'.');
                }
                $hash = hash_file('sha256', $full);
                if (! is_string($hash)) {
                    throw new RuntimeException('Could not hash updater backup recovery path: '.$relative.'.');
                }
                $manifestLines[] = $hash.'  '.$relative;
            }
            if (file_put_contents($backup.'/'.self::BACKUP_MANIFEST_FILE, implode("\n", $manifestLines)."\n", LOCK_EX) === false) {
                throw new RuntimeException('Could not finalize updater backup integrity manifest.');
            }
        } catch (Throwable $exception) {
            $this->removePath($backup);
            throw $exception;
        }

        return $backup;
    }

    private function restoreFiles(string $backup, string $from, string $to): void
    {
        $this->assertBackupCredible($backup, $from, $to);
        $invalidate = $this->runtimeOpcodeInvalidator();
        $managedPublicPaths = $this->managedPublicPaths($backup.'/'.self::MANAGED_PUBLIC_PATHS_FILE);

        foreach (self::MANAGED_ROOT as $entry) {
            $this->removePath($this->basePath.'/'.$entry, $invalidate);
            if (file_exists($backup.'/files/'.$entry)) {
                $this->copyPath($backup.'/files/'.$entry, $this->basePath.'/'.$entry, invalidate: $invalidate);
            }
        }

        $bin = $this->basePath.'/bin';
        if (is_link($bin) || (file_exists($bin) && ! is_dir($bin))) {
            throw new RuntimeException('Restoring owned scripts would traverse an unsafe bin/ path.');
        }
        foreach (array_keys(self::MANAGED_BIN_PINS) as $script) {
            $target = $bin.'/'.$script;
            if (file_exists($target) || is_link($target)) {
                if (! is_file($target) || is_link($target)) {
                    throw new RuntimeException('Cannot restore managed script over an unsafe path: bin/'.$script.'.');
                }
                $this->removePath($target, $invalidate);
            }
            if (is_file($backup.'/files/bin/'.$script)) {
                $this->copyPath($backup.'/files/bin/'.$script, $target, invalidate: $invalidate);
            }
        }

        foreach ($managedPublicPaths as $relative) {
            $target = $this->basePath.'/public/'.$relative;
            $source = $backup.'/files/public/'.$relative;

            if (is_dir($target) && ! is_link($target)) {
                throw new RuntimeException('Gateway-managed public path conflicts with a directory during restore: public/'.$relative.'.');
            }

            if (file_exists($target) || is_link($target)) {
                try {
                    $this->removePath($target, $invalidate);
                } catch (Throwable $exception) {
                    throw new RuntimeException('Could not restore Gateway-managed public path: public/'.$relative.'.', 0, $exception);
                }
            }

            if (is_file($source)) {
                $this->copyPath($source, $target, invalidate: $invalidate);
            }
        }
    }

    private function cleanupUpdater(string $version, bool $removeUpload = true): ?string
    {
        $warning = null;
        $canonicalZip = $this->basePath.'/mcp-gateway-update-v'.$version.'.zip';

        foreach ($removeUpload ? [$canonicalZip, $canonicalZip.'.sha256'] : [] as $file) {
            if (is_file($file) && ! @unlink($file)) {
                $warning = 'Update completed, but the uploaded release ZIP/checksum could not be removed automatically.';
            }
        }

        try {
            $this->removePath($this->packagePath);
        } catch (Throwable) {
            $warning = 'Update completed, but the private update staging directory could not be removed automatically.';
        }
        try {
            $this->removePath($this->basePath.'/public/update');
        } catch (Throwable) {
            $warning = 'Update completed, but the temporary /update/ endpoint could not be removed automatically. It is locked by the installed-version check and should be removed manually.';
        }

        return $warning;
    }

    private function pruneBackups(): void
    {
        $base = $this->basePath.'/storage/app/private/update-backups';
        if (! is_dir($base)) {
            return;
        }

        $scan = scandir($base);
        $entries = $scan === false ? [] : array_values(array_filter($scan, static fn (string $name): bool => $name !== '.' && $name !== '..' && is_dir($base.'/'.$name)));
        rsort($entries, SORT_STRING);
        foreach (array_slice($entries, 3) as $name) {
            $this->removePath($base.'/'.$name);
        }
    }

    /** @param array<string,mixed> $parameters */
    private function runArtisan(string $command, array $parameters, string $failure): void
    {
        try {
            $exit = $this->timed('artisan-'.$command, fn (): int => Artisan::call($command, $parameters));
        } catch (Throwable $exception) {
            throw new RuntimeException($failure, 0, $exception);
        }

        if ($exit !== 0) {
            throw new RuntimeException($failure);
        }
    }

    private function tryResumeApplication(): void
    {
        try {
            Artisan::call('up', ['--no-interaction' => true]);
        } catch (Throwable) {
        }
    }

    private function now(): int
    {
        return $this->clock === null ? time() : ($this->clock)();
    }

    /** Log only bounded phase names and duration, never state or credentials. */
    private function timed(string $phase, callable $operation): mixed
    {
        $start = hrtime(true);
        try {
            return $operation();
        } finally {
            error_log(sprintf('MCP Gateway updater phase=%s elapsed_ms=%d',
                $phase, intdiv(hrtime(true) - $start, 1000000)));
        }
    }

    /** Serialize all stage/finish mutations, including DDL, across PHP workers. */
    private function withExecutionLock(callable $operation): mixed
    {
        $path = dirname($this->statePath()).'/update-execution.lock';
        $handle = @fopen($path, 'c');
        if ($handle === false) {
            throw new RuntimeException('Private updater lock is not writable.');
        }
        @chmod($path, 0600);
        if (! @flock($handle, LOCK_EX | LOCK_NB)) {
            fclose($handle);
            throw new UpdateBusyException('Another update step is already running. Do not submit it again.');
        }
        try {
            return $operation();
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }

    /** A missing lock means idle; unreadable locks are treated as busy. */
    private function executionInProgress(): bool
    {
        $path = dirname($this->statePath()).'/update-execution.lock';
        if (! is_file($path)) {
            return false;
        }
        $handle = @fopen($path, 'rb');
        if ($handle === false) {
            return true;
        }
        $available = @flock($handle, LOCK_EX | LOCK_NB);
        if ($available) {
            flock($handle, LOCK_UN);
        }
        fclose($handle);

        return ! $available;
    }

    /**
     * Commit private updater state atomically and crash-durably. Migration
     * and recovery may cross their irreversible boundary ONLY after this
     * file AND its containing directory have both been fsync'd.
     *
     * A torn/uncommitted journal is never a recovery grant. The execution
     * lock serializes writers, while same-directory rename makes readers
     * observe either the old complete journal or the new complete journal.
     *
     * @param  array<string,mixed>  $state
     */
    private function writeState(array $state): void
    {
        $encoded = json_encode($state, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)."\n";
        $path = $this->statePath();
        $directory = dirname($path);
        if (is_link($path) || is_link($directory) || ! is_dir($directory)) {
            throw new RuntimeException('Private updater state location is not safe.');
        }

        $temporary = @tempnam($directory, '.update-state-');
        if (! is_string($temporary) || dirname($temporary) !== $directory) {
            throw new RuntimeException('Could not create a private temporary updater journal.');
        }

        try {
            $handle = @fopen($temporary, 'c+b');
            if ($handle === false) {
                throw new RuntimeException('Could not open private temporary updater journal.');
            }
            try {
                if (! @chmod($temporary, 0600)) {
                    throw new RuntimeException('Could not secure private updater journal permissions.');
                }
                $bytes = strlen($encoded);
                $written = 0;
                while ($written < $bytes) {
                    $count = @fwrite($handle, substr($encoded, $written));
                    if (! is_int($count) || $count < 1) {
                        throw new RuntimeException('Could not persist updater journal bytes.');
                    }
                    $written += $count;
                }
                if (! @fflush($handle) || ! function_exists('fsync') || ! @fsync($handle)) {
                    throw new RuntimeException('Could not durably flush private updater journal.');
                }
            } finally {
                fclose($handle);
            }

            if (! @rename($temporary, $path)) {
                throw new RuntimeException('Could not atomically commit private updater journal.');
            }
            // Linux/PHP 8.4 permits a read-only directory stream. Failure to
            // durably commit the rename aborts before DDL or file recovery.
            $parent = @fopen($directory, 'rb');
            if ($parent === false) {
                throw new RuntimeException('Could not open updater journal directory for durability barrier.');
            }
            try {
                if (! @fsync($parent)) {
                    throw new RuntimeException('Could not durably commit updater journal directory.');
                }
            } finally {
                fclose($parent);
            }
        } finally {
            if (is_file($temporary)) {
                @unlink($temporary);
            }
        }
    }

    /** @param array<string,mixed> $state */
    private function tryWriteState(array $state): void
    {
        try {
            $this->writeState($state);
        } catch (Throwable) {
        }
    }

    /** @return array<string,mixed> */
    private function readState(): array
    {
        $handle = @fopen($this->statePath(), 'rb');
        if ($handle === false) {
            throw new RuntimeException('Updater state is missing or unreadable.');
        }
        try {
            if (! flock($handle, LOCK_SH)) {
                throw new RuntimeException('Updater state could not be locked for reading.');
            }
            $raw = stream_get_contents($handle);
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
        if (! is_string($raw)) {
            throw new RuntimeException('Updater state is missing or unreadable.');
        }
        $state = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        if (! is_array($state)) {
            throw new RuntimeException('Updater state is invalid.');
        }

        return $state;
    }

    private function statePath(): string
    {
        return $this->basePath.'/storage/app/private/update-state.json';
    }

    /** @param array<string,mixed> $state */
    private function assertContinuation(array $state, string $browserToken, string $continuation): void
    {
        if (! $this->browserTokenMatches($state, $browserToken)) {
            throw new RuntimeException('The browser update session is invalid or expired.');
        }
        if (! $this->validContinuationExpiry($state['continuation_expires_at'] ?? null)) {
            throw new RuntimeException('The continuation is expired or its expiry cannot be verified. Preserve update state and follow recovery guidance.');
        }
        $expected = $state['continuation_token'] ?? null;
        if (! is_string($expected) || ! preg_match('/^[a-f0-9]{64}$/', $expected) || ! hash_equals($expected, $continuation)) {
            throw new RuntimeException('The update continuation token is invalid or expired.');
        }
    }

    /**
     * A missing, malformed, stale or implausibly far-future expiry is never
     * valid. Both read-only GET and mutation-enabling Finish use this gate.
     */
    private function validContinuationExpiry(mixed $expiresAt): bool
    {
        $now = $this->now();

        return is_int($expiresAt) && $expiresAt > $now
            && $expiresAt <= $now + self::BROWSER_SESSION_TTL_SECONDS;
    }

    /** @param array<string,mixed> $state */
    private function browserTokenMatches(array $state, string $browserToken): bool
    {
        if (! preg_match('/^[a-f0-9]{64}$/', $browserToken)) {
            return false;
        }
        $expected = $state['browser_token_hash'] ?? null;

        return is_string($expected) && preg_match('/^[a-f0-9]{64}$/', $expected) && hash_equals($expected, hash('sha256', $browserToken));
    }

    private function assertBrowserToken(string $browserToken): void
    {
        if (! preg_match('/^[a-f0-9]{64}$/', $browserToken)) {
            throw new RuntimeException('The browser update session is invalid. Reload /update/ and try again.');
        }
    }

    /** @param array<string,mixed> $state */
    private function requireStateString(array $state, string $key): string
    {
        $value = $state[$key] ?? null;
        if (! is_string($value) || $value === '') {
            throw new RuntimeException('Updater state is missing '.$key.'.');
        }

        return $value;
    }

    private function readVersion(string $path, string $label): string
    {
        $raw = @file_get_contents($path);
        $version = is_string($raw) ? trim($raw) : '';
        if (! preg_match('/^\d+\.\d+\.\d+(?:-rc\.[1-9][0-9]*)?$/D', $version)) {
            throw new RuntimeException($label.' is invalid.');
        }

        return $version;
    }

    private function containsSymlink(string $path): bool
    {
        if (is_link($path)) {
            return true;
        }
        if (! is_dir($path)) {
            return false;
        }
        $items = scandir($path);
        if ($items === false) {
            throw new RuntimeException('Could not inspect update package paths.');
        }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            if ($this->containsSymlink($path.'/'.$item)) {
                return true;
            }
        }

        return false;
    }

    /** @return list<string> */
    private function directoryNames(string $path): array
    {
        $items = scandir($path);
        if ($items === false) {
            throw new RuntimeException('Could not inspect update payload layout.');
        }

        return array_values(array_filter($items, static fn (string $item): bool => $item !== '.' && $item !== '..'));
    }

    /** @return list<string> */
    private function recursiveFiles(string $root, string $prefix): array
    {
        $files = [];
        $walk = function (string $dir, string $relative) use (&$walk, &$files): void {
            $items = scandir($dir);
            if ($items === false) {
                throw new RuntimeException('Could not inspect update payload files.');
            }
            foreach ($items as $item) {
                if ($item === '.' || $item === '..') {
                    continue;
                }
                $full = $dir.'/'.$item;
                $rel = $relative.'/'.$item;
                if (is_link($full)) {
                    throw new RuntimeException('Update package contains a symbolic link.');
                }
                if (is_dir($full)) {
                    $walk($full, $rel);
                } elseif (is_file($full)) {
                    $files[] = $rel;
                }
            }
        };
        $walk($root, $prefix);

        return $files;
    }

    private function safeRelativePath(string $path): bool
    {
        return $path !== ''
            && ! str_starts_with($path, '/')
            && ! str_contains($path, '\\')
            && ! preg_match('#(^|/)\.\.(/|$)#', $path)
            && ! str_contains($path, "\0");
    }

    /** @return list<string> */
    private function managedPublicPaths(string $manifestPath): array
    {
        $lines = file($manifestPath, FILE_IGNORE_NEW_LINES);
        if ($lines === false || $lines === []) {
            throw new RuntimeException('Gateway-managed public path manifest is empty or unreadable.');
        }

        $paths = [];
        $seen = [];
        foreach ($lines as $line) {
            if ($line === ''
                || trim($line) !== $line
                || ! preg_match('#^[A-Za-z0-9._/-]+$#', $line)
                || ! $this->safeRelativePath($line)
                || str_ends_with($line, '/')
                || $line === 'update'
                || str_starts_with($line, 'update/')
                || isset($seen[$line])) {
                throw new RuntimeException('Gateway-managed public path manifest contains an unsafe, blank, or duplicate entry.');
            }
            $seen[$line] = true;
            $paths[] = $line;
        }

        sort($paths, SORT_STRING);

        return $paths;
    }

    /**
     * The Stage request has already loaded the previous runtime. PHP opcode
     * caches can retain those scripts beyond unlink/copy and across requests.
     * Invalidate only this installation's managed files, never the shared
     * host cache. A disabled/unavailable optional cache API remains supported.
     *
     * @return (\Closure(string): void)|null
     */
    private function runtimeOpcodeInvalidator(): ?\Closure
    {
        if (! function_exists('opcache_get_status') || ! function_exists('opcache_invalidate')) {
            return null;
        }

        $status = @opcache_get_status(false);
        if (! is_array($status) || empty($status['opcache_enabled'])) {
            return null;
        }

        return static function (string $path): void {
            clearstatcache(true, $path);
            if (! @opcache_invalidate($path, true)) {
                throw new RuntimeException('Could not invalidate a Gateway-managed runtime file in the active PHP opcode cache.');
            }
        };
    }

    /** @param list<string> $excludeNames */
    private function copyPath(string $source, string $target, array $excludeNames = [], ?\Closure $invalidate = null): void
    {
        if (is_link($source)) {
            throw new RuntimeException('Refusing to copy a symbolic link.');
        }
        if (is_file($source)) {
            $parent = dirname($target);
            if (! is_dir($parent) && ! mkdir($parent, 0755, true) && ! is_dir($parent)) {
                throw new RuntimeException('Could not create destination directory: '.$parent.'.');
            }
            if (! copy($source, $target)) {
                throw new RuntimeException('Could not copy update file to: '.$target.'.');
            }
            if (str_ends_with($target, '/bootstrap/cache/config.php') && ! chmod($target, 0600)) {
                throw new RuntimeException('Cannot preserve private Laravel configuration-cache permissions.');
            }
            if ($invalidate !== null) {
                $invalidate($target);
            }

            return;
        }
        if (! is_dir($source)) {
            throw new RuntimeException('Update source path is missing: '.$source.'.');
        }
        if (! is_dir($target) && ! mkdir($target, 0755, true) && ! is_dir($target)) {
            throw new RuntimeException('Could not create update destination directory: '.$target.'.');
        }
        $items = scandir($source);
        if ($items === false) {
            throw new RuntimeException('Could not enumerate update source directory.');
        }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..' || in_array($item, $excludeNames, true)) {
                continue;
            }
            $this->copyPath($source.'/'.$item, $target.'/'.$item, invalidate: $invalidate);
        }
    }

    private function removePath(string $path, ?\Closure $invalidate = null): void
    {
        if (! file_exists($path) && ! is_link($path)) {
            return;
        }
        if (is_link($path) || is_file($path)) {
            // A removed script may not exist in the incoming runtime. Do not
            // follow symlinks into operator-owned paths for invalidation.
            if ($invalidate !== null && ! is_link($path)) {
                $invalidate($path);
            }
            if (! @unlink($path)) {
                throw new RuntimeException('Could not remove path: '.$path.'.');
            }

            return;
        }
        $items = scandir($path);
        if ($items === false) {
            throw new RuntimeException('Could not enumerate path for removal: '.$path.'.');
        }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $this->removePath($path.'/'.$item, $invalidate);
        }
        if (! @rmdir($path)) {
            throw new RuntimeException('Could not remove directory: '.$path.'.');
        }
    }
}
