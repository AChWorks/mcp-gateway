<?php

namespace Tests\Feature\Mcp;

use App\Application\Targets\SshJobCoordinator;
use App\Application\Targets\SshTargetConnectionException;
use App\Application\Targets\SshTargetRegistration;
use App\Domain\Targets\TargetConnectionState;
use App\Infrastructure\Connectors\SshDirect\SshDialAddressPolicy;
use App\Infrastructure\Connectors\SshDirect\SshRegisteredEndpoint;
use App\Infrastructure\Connectors\SshDirect\SshTargetBinding;
use App\Infrastructure\Connectors\SshDirect\SshTargetConfig;
use App\Models\User;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\Group;
use RuntimeException;
use Tests\TestCase;

/**
 * Real independent PHP processes/connections against disposable MariaDB.
 * No real SSH, external request, production Target or remote side effect.
 */
#[Group('database-concurrency')]
#[Group('mariadb-only')]
final class SshJobAdmissionConcurrencyTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        if (! in_array(DB::getDriverName(), ['mariadb', 'mysql'], true)) {
            $this->markTestSkipped('MariaDB is required for independent Job admission locking.');
        }
        $db = (string) DB::connection()->getDatabaseName();
        if (! app()->environment('testing')
            || preg_match('/(?:^|[_-])(?:test|testing|ci)(?:[_-]|$)/i', $db) !== 1) {
            throw new RuntimeException('SSH concurrency fixture refuses non-test MariaDB.');
        }

        Artisan::call('migrate:fresh', ['--force' => true]);
    }

    public function test_two_simultaneous_independent_starts_cannot_both_pass_a_limit_of_one(): void
    {
        $user = User::query()->create([
            'name' => 'SSH Job concurrency',
            'email' => 'ssh-job-concurrency@example.test',
            'password' => 'CorrectHorse!234',
            'role' => 'owner', 'target_scope_mode' => 'all', 'access_enabled' => true,
        ]);
        $hostKey = 'ssh-ed25519 '.base64_encode(
            pack('N', 11).'ssh-ed25519'.pack('N', 32).str_repeat("\x52", 32),
        );
        $target = app(SshTargetRegistration::class)->register(
            'ssh-job-admission-race', 'SSH admission test',
            'fixture.example.test', 22, 'fixture-user', $hostKey,
            'password', 'only-test-credential', null,
        );
        $target->forceFill(['connection_state' => TargetConnectionState::Connected])->save();
        DB::table('operational_settings')->where('id', 1)->update([
            'ssh_job_max_active_per_user' => 1,
            'ssh_job_preparing_grace_seconds' => 30,
            'ssh_job_reconcile_grace_seconds' => 60,
        ]);

        $directory = storage_path('framework/testing/ssh-job-admission-'.bin2hex(random_bytes(8)));
        if (! mkdir($directory, 0700, true) && ! is_dir($directory)) {
            throw new RuntimeException('Could not create private process barrier.');
        }
        $workers = [];
        try {
            foreach (['a', 'b'] as $name) {
                $pipes = [];
                $process = proc_open([
                    PHP_BINARY, base_path('tests/Support/ssh_job_concurrent_start.php'),
                    $directory, $name, (string) $user->getKey(),
                ], [
                    0 => ['file', '/dev/null', 'r'],
                    1 => ['pipe', 'w'],
                    2 => ['pipe', 'w'],
                ], $pipes, base_path());
                if (! is_resource($process)) {
                    throw new RuntimeException('Failed to open independent admission worker.');
                }
                $workers[$name] = ['process' => $process, 'pipes' => $pipes];
            }

            $this->waitUntil(static fn (): bool => is_file($directory.'/ready-a') && is_file($directory.'/ready-b'));
            touch($directory.'/go');
            // One worker must be parked *after its successful committed DB
            // insert* but BEFORE any remote side effect. The second must
            // return rate_limited without entering that probe.
            $this->waitUntil(static fn (): bool => is_file($directory.'/probe-a') || is_file($directory.'/probe-b'));
            $winner = is_file($directory.'/probe-a') ? 'a' : 'b';
            $loser = $winner === 'a' ? 'b' : 'a';
            $this->waitUntil(static fn (): bool => is_file($directory.'/result-'.$loser));
            self::assertFileDoesNotExist($directory.'/probe-'.$loser);
            $blocked = json_decode((string) file_get_contents($directory.'/result-'.$loser),
                true, flags: JSON_THROW_ON_ERROR);
            self::assertSame('rate_limited', $blocked['error']['code'] ?? null);
            self::assertSame(1, DB::table('ssh_command_jobs')->count());
            self::assertSame('preparing',
                DB::table('ssh_command_jobs')->value('status'));

            touch($directory.'/release');
            $this->waitUntil(static fn (): bool => is_file($directory.'/result-'.$winner));
            $accepted = json_decode((string) file_get_contents($directory.'/result-'.$winner),
                true, flags: JSON_THROW_ON_ERROR);
            self::assertSame('failed', $accepted['result']['status'] ?? null);
            self::assertSame('egress_denied', $accepted['error']['code'] ?? null);
            self::assertFalse($accepted['result']['launch_admitted']);
            self::assertSame(1, DB::table('ssh_command_jobs')->count());
            self::assertSame('failed',
                DB::table('ssh_command_jobs')->value('status'));
            foreach ($workers as &$worker) {
                $stdout = stream_get_contents($worker['pipes'][1]);
                $stderr = stream_get_contents($worker['pipes'][2]);
                fclose($worker['pipes'][1]);
                fclose($worker['pipes'][2]);
                $worker['pipes'] = [];
                $exit = proc_close($worker['process']);
                $worker['process'] = null;
                self::assertSame(0, $exit, trim((string) $stderr).substr((string) $stdout, 0, 120));
            }
            unset($worker);
        } finally {
            touch($directory.'/release');
            touch($directory.'/go');
            foreach ($workers as $worker) {
                if (is_resource($worker['process'])) {
                    proc_terminate($worker['process']);
                    proc_close($worker['process']);
                }
                foreach ($worker['pipes'] as $pipe) {
                    if (is_resource($pipe)) {
                        fclose($pipe);
                    }
                }
            }
            foreach (glob($directory.'/*') ?: [] as $file) {
                unlink($file);
            }
            rmdir($directory);
        }
    }

    public function test_v3_mariadb_journal_preserves_exact_original_identity_and_uncertain_lease(): void
    {
        $user = User::query()->create([
            'name' => 'SSH v3 Job', 'email' => 'ssh-v3-job@example.test',
            'password' => 'CorrectHorse!234',
            'role' => 'owner', 'target_scope_mode' => 'all', 'access_enabled' => true,
        ]);
        $hostKey = 'ssh-ed25519 '.base64_encode(
            pack('N', 11).'ssh-ed25519'.pack('N', 32).str_repeat("\x52", 32),
        );
        $target = app(SshTargetRegistration::class)->register(
            'ssh-job-v3-origin', 'Original SSH identity',
            'original.example.test', 22, 'original-user', $hostKey,
            'password', 'test-only-password', null,
        );
        $config = SshTargetConfig::query()->where('target_record_id', $target->getKey())->firstOrFail();
        $binding = SshTargetBinding::hash($target, $config);
        self::assertTrue(Schema::hasColumn('ssh_command_jobs', 'original_host'));
        self::assertTrue(Schema::hasColumn('ssh_command_jobs', 'admission_expires_at'));
        self::assertTrue(Schema::hasColumn('ssh_command_jobs', 'reconcile_grace_seconds'));
        self::assertTrue(Schema::hasColumn('ssh_command_jobs', 'preparing_expires_at'));

        // Fresh v3 deliberately does not infer historical identities for an
        // unknown launch; only an exact verified snapshot is a cleanup grant.
        $ids = [(string) Str::ulid(), (string) Str::ulid()];
        $future = now()->addDay()->toDateTimeString();
        foreach ($ids as $i => $id) {
            DB::table('ssh_command_jobs')->insert([
                'id' => $id, 'target_record_id' => $target->getKey(),
                'user_id' => $user->getKey(), 'client_identity_hash' => hash('sha256', 'v3-client-'.$i),
                'request_id' => (string) Str::uuid(), 'script_digest' => hash('sha256', 'v3-script-'.$i),
                'target_binding_hash' => $i === 0 ? $binding : hash('sha256', 'unverified-binding'),
                'unit_mode' => 'user', 'status' => 'launch_unknown', 'runtime_seconds' => 300,
                'original_host' => $i === 0 ? 'original.example.test' : null,
                'original_os_username' => $i === 0 ? 'original-user' : null,
                'reconcile_grace_seconds' => 3600, 'preparing_expires_at' => now()->addHour(),
                'admission_expires_at' => $future, 'expires_at' => now()->addDays(2),
                'created_at' => now(), 'updated_at' => now(),
            ]);
        }

        $matched = DB::table('ssh_command_jobs')->where('id', $ids[0])->first();
        $unknown = DB::table('ssh_command_jobs')->where('id', $ids[1])->first();
        self::assertSame('original.example.test', $matched->original_host);
        self::assertSame('original-user', $matched->original_os_username);
        self::assertNull($unknown->original_host);
        self::assertNull($unknown->original_os_username);
        self::assertSame(3600, (int) $matched->reconcile_grace_seconds);
        self::assertSame(3600, (int) $unknown->reconcile_grace_seconds);
        self::assertNotNull($matched->preparing_expires_at);
        self::assertNotNull($unknown->preparing_expires_at);
        self::assertSame($future, $matched->admission_expires_at);
        self::assertSame('launch_unknown', $unknown->status);
        self::assertSame('launch_unknown', $matched->status);
    }

    public function test_receipt_settlement_compare_and_swap_preserves_competing_terminal_evidence_across_connections(): void
    {
        // No remote effects in this case: actual native observations and
        // overlapping status/cancel are covered by SshJobFixtureTest. Here
        // exercise the real journal CAS with independent committed SQL
        // connections, including different competing terminal evidence.
        $dials = 0;
        $this->app->instance(SshDialAddressPolicy::class, new class(function () use (&$dials): void {
            $dials++;
        }) implements SshDialAddressPolicy
        {

            public function __construct(private readonly \Closure $observe) {}

            public function approvedDialAddresses(SshRegisteredEndpoint $endpoint, ?int $deadlineNs = null): array
            {
                ($this->observe)();

                throw new SshTargetConnectionException('egress_denied');
            }
        });
        $owner = User::query()->create([
            'name' => 'Receipt settlement fixture', 'email' => 'receipt-settlement@example.test',
            'password' => 'CorrectHorse!234', 'role' => 'owner',
            'target_scope_mode' => 'all', 'access_enabled' => true,
        ]);
        $hostKey = 'ssh-ed25519 '.base64_encode(
            pack('N', 11).'ssh-ed25519'.pack('N', 32).str_repeat("\x52", 32),
        );
        $target = app(SshTargetRegistration::class)->register(
            'ssh-receipt-race', 'Receipt journal fixture', 'fixture.example.test', 22,
            'fixture-user', $hostKey, 'password', 'only-test-credential', null,
        );
        $target->forceFill(['connection_state' => TargetConnectionState::Connected])->save();
        $config = SshTargetConfig::query()->where('target_record_id', $target->getKey())->sole();
        $client = hash('sha256', 'receipt-settlement');
        $jobs = app(SshJobCoordinator::class);
        $transition = new \ReflectionMethod(SshJobCoordinator::class, 'transition');
        $primaryName = DB::getDefaultConnection();
        $primary = DB::connection();
        $secondaryName = 'ssh_receipt_competitor';
        config()->set('database.connections.'.$secondaryName, $primary->getConfig());
        $secondary = DB::connection($secondaryName);
        try {
            self::assertNotSame($primary->getPdo(), $secondary->getPdo());
            self::assertNotSame($primary->selectOne('SELECT CONNECTION_ID() AS id')->id,
                $secondary->selectOne('SELECT CONNECTION_ID() AS id')->id);
            self::assertSame(0, $primary->transactionLevel());
            self::assertSame(0, $secondary->transactionLevel());
            foreach (['completed', 'canceled'] as $winner) {
                $id = (string) Str::ulid();
                $primary->table('ssh_command_jobs')->insert([
                    'id' => $id, 'target_record_id' => $target->getKey(), 'user_id' => $owner->getKey(),
                    'client_identity_hash' => $client, 'request_id' => (string) Str::uuid(),
                    'script_digest' => hash('sha256', 'synthetic-job-'.$id),
                    'target_binding_hash' => SshTargetBinding::hash($target, $config),
                    'unit_mode' => 'user', 'status' => 'cancel_requested', 'runtime_seconds' => 180,
                    'launch_admitted' => true, 'expires_at' => now()->subMinute(),
                    'created_at' => now(), 'updated_at' => now(),
                ]);
                self::assertFalse($transition->invoke($jobs, $id, 'cancel_requested', 'canceled',
                    ['terminal_reason' => 'canceled', 'exit_code' => null], true));
                self::assertSame(0, $jobs->prune());

                // Synthetic committed receipt, not a claim of native stop.
                // Both independent observers see the same pending state
                // before either terminal CAS is attempted.
                $secondary->transaction(static function () use ($secondary, $id): void {
                    $secondary->table('ssh_command_jobs')->where('id', $id)
                        ->update(['cancel_stop_acknowledged_at' => now()]);
                });
                $stale = $primary->table('ssh_command_jobs')->where('id', $id)->sole();
                self::assertSame('cancel_requested', $stale->status);
                self::assertNotNull($stale->cancel_stop_acknowledged_at);
                self::assertSame((array) $stale, (array) $secondary->table('ssh_command_jobs')->where('id', $id)->sole());
                self::assertSame(0, $jobs->prune(), 'Receipt without terminal settlement must not authorize prune.');

                DB::setDefaultConnection($secondaryName);
                $winnerExtra = $winner === 'completed'
                    ? ['terminal_reason' => 'script_exit', 'exit_code' => 0]
                    : ['terminal_reason' => 'canceled', 'exit_code' => null];
                self::assertTrue($transition->invoke($jobs, $id, 'cancel_requested', $winner, $winnerExtra, $winner === 'canceled'));
                $committed = (array) $secondary->table('ssh_command_jobs')->where('id', $id)->sole();
                DB::setDefaultConnection($primaryName);

                $loser = $winner === 'completed' ? 'canceled' : 'completed';
                $loserExtra = $loser === 'completed'
                    ? ['terminal_reason' => 'script_exit', 'exit_code' => 0]
                    : ['terminal_reason' => 'canceled', 'exit_code' => null];
                self::assertFalse($transition->invoke($jobs, $id, $stale->status, $loser, $loserExtra, $loser === 'canceled'));
                self::assertSame($committed, (array) $primary->table('ssh_command_jobs')->where('id', $id)->sole());
                self::assertSame($stale->cancel_stop_acknowledged_at, $committed['cancel_stop_acknowledged_at']);
                self::assertTrue(now()->lt($committed['expires_at']));
                self::assertSame($winner, $jobs->status($owner, $target->target_id, $client, $id)['status']);
                self::assertSame($winner, $jobs->cancel($owner, $target->target_id, $client, $id)['status']);
                self::assertSame(0, $jobs->prune());
            }
            self::assertSame(0, $dials, 'Terminal and retained journal-only operations must not dial.');
        } finally {
            DB::setDefaultConnection($primaryName);
            DB::purge($secondaryName);
            config()->set('database.connections.'.$secondaryName, null);
        }
    }

    private function waitUntil(callable $ready): void
    {
        $deadline = microtime(true) + 12;
        while (! $ready()) {
            if (microtime(true) >= $deadline) {
                throw new RuntimeException('Timed out waiting for independent SSH admission workers.');
            }
            usleep(10000);
        }
    }
}
