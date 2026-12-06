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
use App\Infrastructure\Connectors\SshDirect\SshDialAddressPolicy;
use App\Infrastructure\Connectors\SshDirect\SshRegisteredEndpoint;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabaseState;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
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
