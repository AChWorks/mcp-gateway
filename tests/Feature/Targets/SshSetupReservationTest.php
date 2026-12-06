<?php

namespace Tests\Feature\Targets;

use App\Application\Batch\DeferredBatchAuthority;
use App\Application\Batch\TargetBatchCoordinator;
use App\Application\Batch\TargetBatchWorker;
use App\Application\Mcp\SshJobMcpToolHandlers;
use App\Application\Targets\SshJobCoordinator;
use App\Application\Targets\SshTargetConnectionException;
use App\Application\Targets\SshTargetRegistration;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Infrastructure\Connectors\SshDirect\SshConnectionAdmission;
use App\Infrastructure\Connectors\SshDirect\SshDialAddressPolicy;
use App\Infrastructure\Connectors\SshDirect\SshRegisteredEndpoint;
use App\Models\User;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Testing\RefreshDatabaseState;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use RuntimeException;
use Tests\TestCase;

/** Real admission transactions must not be nested in RefreshDatabase. */
final class SshSetupReservationTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        $database = (string) DB::connection()->getDatabaseName();
        $driver = DB::getDriverName();
        if (! app()->environment('testing')
            || ! (($driver === 'sqlite' && $database === ':memory:')
                || (in_array($driver, ['mariadb', 'mysql'], true)
                    && preg_match('/(?:^|[_-])(?:test|testing|ci)(?:[_-]|$)/i', $database) === 1))) {
            throw new RuntimeException('SSH setup reservation fixture refuses non-test databases.');
        }
        // This fixture commits real rows. A later RefreshDatabase test must
        // rebuild instead of reusing the parent's cached migration state.
        RefreshDatabaseState::$migrated = false;
        Artisan::call('migrate:fresh', ['--force' => true]);
        $this->app->bind(SshDialAddressPolicy::class, static fn (): SshDialAddressPolicy => new class implements SshDialAddressPolicy
        {
            public function approvedDialAddresses(SshRegisteredEndpoint $endpoint, ?int $deadlineNs = null): array
            {
                throw new SshTargetConnectionException('egress_denied');
            }
        });
    }

    public static function extendedSetupReservationCases(): array
    {
        return [
            'extended nominal setup' => [60, 90, 219],
            'beyond legacy small integer bounds' => [65536, 65536, 196587],
        ];
    }

    #[Group('database-concurrency')]
    #[DataProvider('extendedSetupReservationCases')]
    public function test_extended_setup_reservations_preserve_original_job_runtime_and_expiry_fence(int $connect, int $handshake, int $extra): void
    {
        [$user, $target, $client] = $this->fixture();
        config()->set(['ssh.setup.connect_seconds' => $connect, 'ssh.setup.handshake_seconds' => $handshake]);
        DB::table('operational_settings')->where('id', 1)->update([
            'ssh_job_preparing_grace_seconds' => 30,
            'ssh_job_reconcile_grace_seconds' => 60,
        ]);
        $tool = app(SshJobMcpToolHandlers::class);
        $id = $tool->start($user, $target->target_id, $client,
            (string) Str::uuid(), 'echo no-replay', 16)['result']['job_id'];
        DB::table('ssh_command_jobs')->where('id', $id)->update([
            'status' => 'preparing', 'unit_mode' => null,
        ]);
        $first = DB::table('ssh_command_jobs')->where('id', $id)->sole();
        $start = Carbon::parse($first->created_at);
        self::assertSame($start->copy()->addSeconds(30 + $extra)->timestamp,
            Carbon::parse($first->preparing_expires_at)->timestamp);
        self::assertSame($start->copy()->addSeconds(30 + $extra + 16 + 60)->timestamp,
            Carbon::parse($first->admission_expires_at)->timestamp);
        $transition = new \ReflectionMethod(SshJobCoordinator::class, 'transition');
        $renew = new \ReflectionMethod(SshJobCoordinator::class, 'reserveDispatchLease');
        try {
            Carbon::setTestNow($start->copy()->addSeconds(30 + $extra - 9));
            self::assertTrue($transition->invoke(app(SshJobCoordinator::class),
                $id, 'preparing', 'launch_unknown', ['unit_mode' => 'user']));
            $fenced = DB::table('ssh_command_jobs')->where('id', $id)->sole();
            self::assertSame(now()->addSeconds(360 + 90 + 2 * $extra + 16 + 60)->timestamp,
                Carbon::parse($fenced->admission_expires_at)->timestamp);
            Carbon::setTestNow(Carbon::parse($fenced->admission_expires_at)->subSecond());
            self::assertTrue($renew->invoke(app(SshJobCoordinator::class), $id));
            $renewed = DB::table('ssh_command_jobs')->where('id', $id)->sole();
            self::assertSame(now()->addSeconds(90 + $extra + 16 + 60)->timestamp,
                Carbon::parse($renewed->admission_expires_at)->timestamp);
            self::assertSame(16, (int) $renewed->runtime_seconds);
            self::assertSame(60, (int) $renewed->reconcile_grace_seconds);
            Carbon::setTestNow(Carbon::parse($renewed->admission_expires_at)->addSecond());
            self::assertFalse($renew->invoke(app(SshJobCoordinator::class), $id));
        } finally {
            Carbon::setTestNow();
        }
    }

    public static function extendedSetupLeaseCases(): array
    {
        return ['still live after legacy lease' => [100, true], 'expired extended lease' => [251, false]];
    }

    #[DataProvider('extendedSetupLeaseCases')]
    public function test_real_command_batch_respects_extended_setup_lease_without_spending_exec_budget(int $elapsed, bool $admitted): void
    {
        if (getenv('SSH_FIXTURE_ENABLED') !== '1') {
            $this->markTestSkipped('Requires the established CI disposable loopback OpenSSH fixture.');
        }
        config()->set([
            'ssh.setup.connect_seconds' => 60, 'ssh.setup.handshake_seconds' => 90,
            'batch.lease_margin_seconds' => 30,
        ]);
        $policy = new class($elapsed) implements SshDialAddressPolicy
        {
            public ?int $leaseSeconds = null;

            public bool $hasAggregate = false;

            public function __construct(private readonly int $elapsed) {}

            public function approvedDialAddresses(SshRegisteredEndpoint $endpoint, ?int $deadlineNs = null): array
            {
                $row = DB::table('target_batch_items')->where('status', 'dispatching')->sole();
                $start = Carbon::parse($row->started_at);
                $this->leaseSeconds = Carbon::parse($row->lease_expires_at)->timestamp - $start->timestamp;
                $this->hasAggregate = $deadlineNs !== null;
                // Advance only the durable lease's test clock. Spend more
                // actual time in setup than the selected 1s exec budget.
                Carbon::setTestNow($start->copy()->addSeconds($this->elapsed));
                usleep(1_200_000);

                return ['127.0.0.1'];
            }
        };
        $this->app->instance(SshDialAddressPolicy::class, $policy);
        $hostKey = preg_split('/\s+/', trim((string) file_get_contents((string) getenv('SSH_FIXTURE_ED25519_HOST_PUB'))));
        $pin = implode(' ', array_slice($hostKey, 0, 2));
        $user = User::query()->create([
            'name' => 'SSH setup lease fixture', 'email' => 'ssh-setup-lease@example.test',
            'password' => 'FixturePassword!234', 'role' => 'owner',
            'target_scope_mode' => 'all', 'access_enabled' => true, 'ai_access_enabled' => true,
        ]);
        $target = app(SshTargetRegistration::class)->register(
            'batch-extended-ssh-lease', 'Disposable SSH setup lease', 'fixture.example.test',
            (int) getenv('SSH_FIXTURE_PORT_MODERN'), (string) getenv('SSH_FIXTURE_USER'),
            $pin, 'private_key', (string) file_get_contents((string) getenv('SSH_FIXTURE_RSA_LOGIN_KEY_PLAIN')), null,
        );
        $target->forceFill(['connection_state' => TargetConnectionState::Connected])->save();
        $request = Request::create('/admin/target-batches', 'POST');
        $request->setUserResolver(static fn (): User => $user);
        $origin = app(DeferredBatchAuthority::class)->captureWeb($user, $request);
        $core = app(TargetBatchCoordinator::class);
        $arguments = ['command' => 'printf setup-ok', 'timeout_seconds' => 1];
        $preview = $core->preview($user, $origin, 'ssh.command.run', [$target->target_id], $arguments);
        self::assertSame(1, $preview['eligible_count']);
        $batch = $core->create($user, $origin, (string) Str::uuid(), 'ssh.command.run',
            [$target->target_id], $arguments, $preview['preview_token']);
        try {
            $result = app(TargetBatchWorker::class)->workOnce();
            $child = DB::table('target_batch_items')->where('batch_id', $batch['batch_id'])->sole();
            $diagnostic = json_encode($result, JSON_THROW_ON_ERROR);
            self::assertSame(250, $policy->leaseSeconds, $diagnostic);
            self::assertFalse($policy->hasAggregate, 'Ordinary exec has no aggregate setup+exec deadline.');
            self::assertNotNull($child->effect_admitted, $diagnostic);
            self::assertSame($admitted, (bool) $child->effect_admitted, $diagnostic);
            self::assertSame($admitted ? 'completed' : 'blocked', $result['status'], $diagnostic);
            if ($admitted) {
                $stored = $core->status($user, $origin, $batch['batch_id'])['items'][0]['result'];
                self::assertSame('setup-ok', $stored['result']['stdout']);
                self::assertSame(0, $stored['result']['exit_code']);
            } else {
                self::assertSame('dispatch_lease_expired', $result['error_code']);
            }
            self::assertNull(app(TargetBatchWorker::class)->workOnce());
        } finally {
            Carbon::setTestNow();
        }
    }

    #[Group('database-concurrency')]
    public function test_new_job_checks_full_actual_timestamp_envelope_before_any_probe_and_preserves_exact_recovery(): void
    {
        [$user, $target, $client] = $this->fixture();
        $spy = $this->denyAndCountDial();
        [$sql, $maximum, $originalTimezone] = $this->timestampBoundary();
        $base = Carbon::parse('2026-12-06 21:00:00', 'UTC');
        DB::table('operational_settings')->where('id', 1)->update([
            'ssh_job_preparing_grace_seconds' => 30,
            'ssh_job_reconcile_grace_seconds' => 60,
        ]);
        $tool = app(SshJobMcpToolHandlers::class);
        $coordinator = app(SshJobCoordinator::class);
        try {
            Carbon::setTestNow($base);
            // Initial expiry fits, but the TWO-session staging expiry
            // cannot fit even if the probe returns immediately.
            $extra = intdiv($maximum - $base->timestamp, 2) + 1;
            config()->set(['ssh.setup.connect_seconds' => $extra + 5, 'ssh.setup.handshake_seconds' => 8]);
            self::assertLessThan($maximum, $base->timestamp + 30 + $extra + 76);
            self::assertGreaterThan($maximum, $base->timestamp + 450 + 2 * $extra + 76);
            $result = $tool->start($user, $target->target_id, $client, (string) Str::uuid(), 'echo fixture', 16);
            if ($sql) {
                self::assertSame('admission_unavailable', $result['error']['code']);
                self::assertSame(0, DB::table('ssh_command_jobs')->count());
                self::assertSame(0, $spy->attempts);
                $event = DB::table('activity_events')->where('correlation_id', $result['error']['diagnostic_reference'])->firstOrFail();
                $context = json_decode((string) $event->diagnostic_context, true, 512, JSON_THROW_ON_ERROR);
                self::assertSame('ssh_job_reservation_unrepresentable', $context['source_error_code']);
                self::assertTrue($context['request_not_sent']);
            } else {
                // SQLite's actual text representation is NOT limited to the
                // unrelated MySQL/MariaDB TIMESTAMP boundary.
                self::assertSame('egress_denied', $result['error']['code']);
                self::assertSame(1, $spy->attempts);
                $row = DB::table('ssh_command_jobs')->where('id', $result['result']['job_id'])->sole();
                self::assertFalse((bool) $row->launch_admitted);
                self::assertSame('failed', $row->status);
            }

            // Exact last permissible renewal: preparing - 1, then staging
            // lease - 1, then full final dispatch/runtime/reconcile budget.
            // Horizon = (30+extra-1)+(450+2*extra+76-1)+(90+extra+76).
            $extra = intdiv($maximum - $base->timestamp - 720, 4);
            $preparing = 30 + $extra;
            $staging = 450 + 2 * $extra + 76;
            $dispatch = 90 + $extra + 76;
            $horizon = $preparing - 1 + $staging - 1 + $dispatch;
            $start = Carbon::createFromTimestampUTC($maximum - $horizon);
            config()->set('ssh.setup.connect_seconds', $extra + 5);
            Carbon::setTestNow($start->copy()->addSecond());
            if ($sql) {
                $before = $spy->attempts;
                $result = $tool->start($user, $target->target_id, $client, (string) Str::uuid(), 'echo fixture', 16);
                self::assertSame('admission_unavailable', $result['error']['code']);
                self::assertSame(0, DB::table('ssh_command_jobs')->count());
                self::assertSame($before, $spy->attempts);
            }

            Carbon::setTestNow($start);
            $request = (string) Str::uuid();
            $result = $tool->start($user, $target->target_id, $client, $request, 'echo fixture', 16);
            self::assertSame('egress_denied', $result['error']['code']);
            $id = $result['result']['job_id'];
            $before = $spy->attempts;
            // A later incompatible configuration cannot invalidate the
            // already recorded exact request or cause a second probe.
            config()->set('ssh.setup.connect_seconds', 0);
            $recovered = $tool->start($user, $target->target_id, $client, $request, 'echo fixture', 16);
            self::assertSame($id, $recovered['result']['job_id']);
            self::assertSame($before, $spy->attempts);
            config()->set('ssh.setup.connect_seconds', $extra + 5);
            DB::table('ssh_command_jobs')->where('id', $id)->update(['status' => 'preparing', 'unit_mode' => null]);
            Carbon::setTestNow($start->copy()->addSeconds($preparing - 1));
            $transition = new \ReflectionMethod(SshJobCoordinator::class, 'transition');
            self::assertTrue($transition->invoke($coordinator, $id, 'preparing', 'launch_unknown', ['unit_mode' => 'user']));
            $fenced = DB::table('ssh_command_jobs')->where('id', $id)->sole();
            self::assertSame(now()->addSeconds($staging)->timestamp, Carbon::parse($fenced->admission_expires_at)->timestamp);
            Carbon::setTestNow(Carbon::parse($fenced->admission_expires_at)->subSecond());
            $renew = new \ReflectionMethod(SshJobCoordinator::class, 'reserveDispatchLease');
            self::assertTrue($renew->invoke($coordinator, $id));
            $row = DB::table('ssh_command_jobs')->where('id', $id)->sole();
            self::assertSame($maximum, Carbon::parse($row->admission_expires_at)->timestamp);
            self::assertSame(16, (int) $row->runtime_seconds);
            self::assertSame(60, (int) $row->reconcile_grace_seconds);
            self::assertFalse((bool) $row->launch_admitted);
            self::assertSame($before, $spy->attempts);
            if ($sql) {
                // Independent native storage witness: the exact maximum
                // was really persisted, not merely accepted by our helper.
                try {
                    DB::table('ssh_command_jobs')->where('id', $id)->update([
                        'admission_expires_at' => Carbon::createFromTimestampUTC($maximum + 1)->toDateTimeString(),
                    ]);
                    self::fail('The real TIMESTAMP column accepted an out-of-range value.');
                } catch (QueryException $exception) {
                    self::assertSame('22007', (string) $exception->getCode());
                }
                self::assertSame($maximum, Carbon::parse(DB::table('ssh_command_jobs')->where('id', $id)->value('admission_expires_at'))->timestamp);
            }
        } finally {
            Carbon::setTestNow();
            $this->restoreDatabaseTimezone($originalTimezone);
        }
    }

    #[Group('database-concurrency')]
    public function test_batch_checks_actual_timestamp_before_claim_and_never_substitutes_a_short_lease(): void
    {
        [$user, $target] = $this->fixture();
        $spy = $this->denyAndCountDial();
        [$sql, $maximum, $originalTimezone] = $this->timestampBoundary();
        $start = Carbon::parse('2026-12-06 21:00:00', 'UTC');
        config()->set(['batch.lease_margin_seconds' => 30, 'ssh.setup.handshake_seconds' => 8]);
        $request = Request::create('/admin/target-batches', 'POST');
        $request->setUserResolver(static fn (): User => $user);
        $origin = app(DeferredBatchAuthority::class)->captureWeb($user, $request);
        $core = app(TargetBatchCoordinator::class);
        $arguments = ['command' => 'printf fixture', 'timeout_seconds' => 1];
        $create = static function () use ($core, $user, $origin, $target, $arguments): string {
            $preview = $core->preview($user, $origin, 'ssh.command.run', [$target->target_id], $arguments);

            return $core->create($user, $origin, (string) Str::uuid(), 'ssh.command.run',
                [$target->target_id], $arguments, $preview['preview_token'])['batch_id'];
        };
        $worker = app(TargetBatchWorker::class);
        try {
            Carbon::setTestNow($start);
            $extra = $maximum - $start->timestamp - 31;
            config()->set('ssh.setup.connect_seconds', $extra + 6); // one second beyond
            $id = $create();
            $result = $worker->workOnce();
            $row = DB::table('target_batch_items')->where('batch_id', $id)->sole();
            if ($sql) {
                self::assertSame('blocked', $result['status']);
                self::assertSame('admission_unavailable', $result['error_code']);
                self::assertNull($row->dispatch_attempt_id);
                self::assertNull($row->lease_expires_at);
                self::assertFalse((bool) $row->effect_admitted);
                self::assertSame(0, $spy->attempts);
                $stored = $core->status($user, $origin, $id)['items'][0]['result'];
                self::assertSame('batch_reservation_unrepresentable', $stored['diagnostics']['source_error_code']);
                self::assertTrue($stored['diagnostics']['request_not_sent']);
                self::assertFalse($stored['diagnostics']['effect_unconfirmed']);
            } else {
                self::assertSame('egress_denied', $result['error_code']);
                self::assertSame($maximum + 1, Carbon::parse($row->lease_expires_at)->timestamp);
                self::assertSame(1, $spy->attempts);
            }

            // Invalid configured profile also cannot use the old fallback
            // 30-second reservation or reach the native connector.
            config()->set('ssh.setup.connect_seconds', 0);
            $bad = $create();
            $before = $spy->attempts;
            $result = $worker->workOnce();
            self::assertSame('blocked', $result['status']);
            self::assertSame('admission_unavailable', $result['error_code']);
            $row = DB::table('target_batch_items')->where('batch_id', $bad)->sole();
            self::assertNull($row->dispatch_attempt_id);
            self::assertNull($row->lease_expires_at);
            self::assertSame($before, $spy->attempts);
            self::assertSame('ssh_setup_budget_invalid', $core->status($user, $origin, $bad)['items'][0]['result']['diagnostics']['source_error_code']);

            // A representable later child remains runnable and retains its
            // exact lease, even at the actual SQL column maximum.
            config()->set('ssh.setup.connect_seconds', $extra + 5);
            $valid = $create();
            $result = $worker->workOnce();
            self::assertSame('egress_denied', $result['error_code']);
            $row = DB::table('target_batch_items')->where('batch_id', $valid)->sole();
            self::assertNotNull($row->dispatch_attempt_id);
            self::assertSame($maximum, Carbon::parse($row->lease_expires_at)->timestamp);
            self::assertFalse((bool) $row->effect_admitted);
            self::assertSame($before + 1, $spy->attempts);
            self::assertNull($worker->workOnce());
        } finally {
            Carbon::setTestNow();
            $this->restoreDatabaseTimezone($originalTimezone);
        }
    }

    public static function databaseCacheLockTableCases(): array
    {
        return [
            'existing default table with unset environment' => [null, 'cache_locks'],
            'explicit custom lock table' => ['setup_fixture_locks', 'setup_fixture_locks'],
        ];
    }

    #[Group('database-concurrency')]
    #[DataProvider('databaseCacheLockTableCases')]
    public function test_optional_database_cache_uses_actual_lock_column_width_not_a_global_ceiling(?string $configuredLockTable, string $lockTable): void
    {
        // Test-owned tables only, under the same independent database guard.
        Schema::create('setup_fixture_cache', static function (Blueprint $table): void {
            $table->string('key')->primary();
            $table->text('value');
            $table->integer('expiration');
        });
        Schema::create($lockTable, static function (Blueprint $table): void {
            $table->string('key')->primary();
            $table->string('owner');
            $table->integer('expiration');
        });
        $previous = config('cache.default');
        $previousStore = config('cache.stores.database');
        $sql = DB::connection() instanceof MySqlConnection;
        config()->set([
            'cache.default' => 'database',
            'cache.stores.database.connection' => DB::getDefaultConnection(),
            'cache.stores.database.lock_connection' => DB::getDefaultConnection(),
            'cache.stores.database.table' => 'setup_fixture_cache',
            'cache.stores.database.lock_table' => $configuredLockTable,
            'ssh.setup.connect_seconds' => 5,
            'ssh.setup.handshake_seconds' => 8,
            'ssh.verification.lease_seconds' => 30,
        ]);
        Cache::purge('database');
        $admission = new SshConnectionAdmission;
        $target = 'database-representation-fixture';
        try {
            // Exercise the deployed default setup as well as the selected
            // wider profile, using the actual resolved Laravel lock table.
            Carbon::setTestNow(Carbon::parse('2026-12-06 21:00:00', 'UTC'));
            self::assertSame($configuredLockTable, config('cache.stores.database.lock_table'));
            self::assertSame('normal', $admission->run($target, static function () use ($lockTable): string {
                self::assertSame(now()->getTimestamp() + 30, (int) DB::table($lockTable)->sole()->expiration);

                return 'normal';
            }));
            self::assertSame(0, DB::table($lockTable)->count());
            config()->set(['ssh.setup.connect_seconds' => 60, 'ssh.setup.handshake_seconds' => 90]);
            self::assertSame('widened', $admission->run($target, static function () use ($lockTable): string {
                self::assertSame(now()->getTimestamp() + 249, (int) DB::table($lockTable)->sole()->expiration);

                return 'widened';
            }));
            self::assertSame(0, DB::table($lockTable)->count());
            Carbon::setTestNow(Carbon::createFromTimestampUTC(2147483647 - 249));
            self::assertSame('exact', $admission->run($target, static function () use ($lockTable): string {
                self::assertSame(2147483647, (int) DB::table($lockTable)->sole()->expiration);

                return 'exact';
            }));
            Carbon::setTestNow(now()->addSecond());
            if ($sql) {
                try {
                    $admission->run($target, static fn () => self::fail('Unrepresentable DB cache lease reached verification.'));
                    self::fail('Unrepresentable lease was accepted.');
                } catch (SshTargetConnectionException $exception) {
                    self::assertSame('admission_unavailable', $exception->reason);
                    self::assertSame('ssh_verification_reservation_unrepresentable', $exception->diagnostics['source_error_code']);
                    self::assertTrue($exception->diagnostics['request_not_sent']);
                }
            } else {
                self::assertSame('extended', $admission->run($target, static function () use ($lockTable): string {
                    self::assertSame(2147483648, (int) DB::table($lockTable)->sole()->expiration);

                    return 'extended';
                }));
            }
            self::assertSame(0, DB::table($lockTable)->count());
            // A real wider configured column must not inherit a signed INT
            // limit. No production cache migration or schema change.
            Schema::table($lockTable, static function (Blueprint $table): void {
                $table->bigInteger('expiration')->change();
            });
            self::assertSame('wide', $admission->run($target, static function () use ($lockTable): string {
                self::assertSame(2147483648, (int) DB::table($lockTable)->sole()->expiration);

                return 'wide';
            }));
            self::assertSame(0, DB::table($lockTable)->count());
        } finally {
            Carbon::setTestNow();
            Cache::purge('database');
            config()->set(['cache.default' => $previous, 'cache.stores.database' => $previousStore]);
        }
    }

    /** @return array{bool,int,?string} */
    private function timestampBoundary(): array
    {
        $connection = DB::connection();
        if (! $connection instanceof MySqlConnection) {
            return [false, 4294967295, null];
        }
        $timezone = (string) DB::scalar('SELECT @@session.time_zone');
        DB::statement("SET time_zone = '+00:00'");
        $extended = $connection->isMaria() && (int) DB::scalar("SELECT UNIX_TIMESTAMP('2106-02-07 06:28:15')") === 4294967295;

        return [true, $extended ? 4294967295 : 2147483647, $timezone];
    }

    private function restoreDatabaseTimezone(?string $timezone): void
    {
        if ($timezone !== null) {
            DB::statement('SET time_zone = ?', [$timezone]);
        }
    }

    private function denyAndCountDial(): object
    {
        $spy = new class implements SshDialAddressPolicy
        {
            public int $attempts = 0;

            public function approvedDialAddresses(SshRegisteredEndpoint $endpoint, ?int $deadlineNs = null): array
            {
                $this->attempts++;
                throw new SshTargetConnectionException('egress_denied');
            }
        };
        $this->app->instance(SshDialAddressPolicy::class, $spy);

        return $spy;
    }

    /** @return array{0:User,1:Target,2:string} */
    private function fixture(): array
    {
        $owner = User::query()->create([
            'name' => 'SSH lifecycle fixture',
            'email' => bin2hex(random_bytes(6)).'@example.test',
            'password' => 'CorrectHorse!234', 'role' => 'owner',
            'target_scope_mode' => 'all', 'access_enabled' => true,
        ]);
        $key = 'ssh-ed25519 '.base64_encode(pack('N', 11).'ssh-ed25519'.pack('N', 32).str_repeat("\x52", 32));
        $target = app(SshTargetRegistration::class)->register(
            'ssh-lifecycle-test', 'SSH lifecycle test', 'fixture.example.test', 22,
            'fixture-user', $key, 'password', 'test-secret', null,
        );
        $target->forceFill(['connection_state' => TargetConnectionState::Connected])->save();

        return [$owner, $target, hash('sha256', 'lifecycle-client')];
    }
}
