<?php

namespace Tests\Feature\Mcp;

use App\Application\Access\AccessControl;
use App\Application\Mcp\SshJobMcpToolHandlers;
use App\Application\Targets\SshCommandRuntime;
use App\Application\Targets\SshFileRuntime;
use App\Application\Targets\SshJobCoordinator;
use App\Application\Targets\SshJobLaunchAdmission;
use App\Application\Targets\SshJobRemoteIdentity;
use App\Application\Targets\SshTargetConnectionException;
use App\Application\Targets\SshTargetReconfiguration;
use App\Application\Targets\SshTargetRegistration;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Connectors\SshDirect\SshDialAddressPolicy;
use App\Infrastructure\Connectors\SshDirect\SshRegisteredEndpoint;
use App\Infrastructure\Connectors\SshDirect\SshTargetBinding;
use App\Infrastructure\Connectors\SshDirect\SshTargetConfig;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Component\Process\Process;
use Tests\TestCase;

final class SshJobLifecycleRecoveryTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        // All network access denied: no real or simulated remote mutation.
        $this->app->bind(SshDialAddressPolicy::class, static fn (): SshDialAddressPolicy => new class implements SshDialAddressPolicy
        {
            public function approvedDialAddresses(SshRegisteredEndpoint $endpoint, ?int $deadlineNs = null): array
            {
                throw new SshTargetConnectionException('egress_denied');
            }
        });
    }

    public function test_remote_spool_preflight_preserves_evidence_before_any_unlink_and_normal_cleanup_succeeds(): void
    {
        $directory = sys_get_temp_dir().'/ssh-job-spool-'.bin2hex(random_bytes(8));
        self::assertTrue(mkdir($directory, 0700));
        $witnesses = ['stdout' => 'job output', 'stderr' => 'job diagnostics', 'exit-code' => '0'];
        foreach ($witnesses as $name => $contents) {
            self::assertSame(strlen($contents), file_put_contents($directory.'/'.$name, $contents));
        }

        try {
            // Execute the exact production remote shell command in an
            // isolated local temp directory; no SSH network/dial is allowed.
            $command = (new \ReflectionMethod(SshJobCoordinator::class, 'spoolCleanupCommand'))
                ->invoke(app(SshJobCoordinator::class), $directory, 0);
            $run = static function () use ($command): Process {
                $process = new Process(['/bin/sh', '-c', $command]);
                $process->run();

                return $process;
            };
            $assertPreserved = static function () use ($directory, $witnesses): void {
                self::assertDirectoryExists($directory);
                foreach ($witnesses as $name => $contents) {
                    self::assertSame($contents, file_get_contents($directory.'/'.$name));
                }
            };

            foreach (['unexpected-entry', '.hidden-entry', "line\nbreak"] as $name) {
                file_put_contents($directory.'/'.$name, 'unrecognized');
                $result = $run();
                self::assertFalse($result->isSuccessful());
                self::assertStringContainsString('ssh_job_spool_unexpected_entry', $result->getErrorOutput());
                $assertPreserved();
                unlink($directory.'/'.$name);
            }

            symlink('stdout', $directory.'/wrapper.sh');
            $result = $run();
            self::assertFalse($result->isSuccessful());
            self::assertStringContainsString('ssh_job_spool_incompatible_entry', $result->getErrorOutput());
            $assertPreserved();
            unlink($directory.'/wrapper.sh');

            mkdir($directory.'/stderr.pipe', 0700);
            $result = $run();
            self::assertFalse($result->isSuccessful());
            self::assertStringContainsString('ssh_job_spool_incompatible_entry', $result->getErrorOutput());
            $assertPreserved();
            rmdir($directory.'/stderr.pipe');

            file_put_contents($directory.'/exit-code', '7');
            $result = $run();
            self::assertFalse($result->isSuccessful());
            self::assertStringContainsString('ssh_job_spool_exit_marker_mismatch', $result->getErrorOutput());
            self::assertSame('job output', file_get_contents($directory.'/stdout'));
            self::assertSame('job diagnostics', file_get_contents($directory.'/stderr'));
            file_put_contents($directory.'/exit-code', '0');

            $result = $run();
            self::assertTrue($result->isSuccessful(), $result->getErrorOutput());
            self::assertDirectoryDoesNotExist($directory);
        } finally {
            if (is_dir($directory)) {
                foreach (array_diff(scandir($directory) ?: [], ['.', '..']) as $name) {
                    $path = $directory.'/'.$name;
                    if (is_dir($path) && ! is_link($path)) {
                        rmdir($path);
                    } else {
                        unlink($path);
                    }
                }
                rmdir($directory);
            }
        }
    }

    public function test_missing_or_collected_systemd_unit_is_never_stopped_execution_proof(): void
    {
        $probe = new \ReflectionMethod(SshJobCoordinator::class, 'stoppedUnitEvidence');
        $jobs = app(SshJobCoordinator::class);
        // Captured shape from actual `systemctl show` on a nonexistent unit:
        // the executable exits successfully despite no unit ever existing.
        $missing = "MainPID=0\nControlPID=0\nLoadState=not-found\nActiveState=inactive\n";
        self::assertFalse($probe->invoke($jobs, $missing));
        self::assertFalse($probe->invoke($jobs, str_replace('not-found', 'masked', $missing)));
        self::assertFalse($probe->invoke($jobs, "ActiveState=inactive\nMainPID=0\nControlPID=0\n"));
        self::assertTrue($probe->invoke($jobs,
            "LoadState=loaded\nActiveState=inactive\nMainPID=0\nControlPID=0\n"));
        self::assertTrue($probe->invoke($jobs,
            "LoadState=loaded\nActiveState=failed\nMainPID=0\nControlPID=0\n"));
        self::assertFalse($probe->invoke($jobs,
            "LoadState=loaded\nActiveState=active\nMainPID=10\nControlPID=0\n"));
        self::assertFalse($probe->invoke($jobs,
            "LoadState=loaded\nActiveState=inactive\nMainPID=0\nControlPID=90\n"));

        $collected = new \ReflectionMethod(SshJobCoordinator::class, 'collectedUnitEvidence');
        self::assertTrue($collected->invoke($jobs, $missing),
            'Unit collection requires additional independent terminal proof.');
        self::assertFalse($collected->invoke($jobs,
            "LoadState=not-found\nActiveState=active\nMainPID=0\nControlPID=0\n"));
        self::assertFalse($collected->invoke($jobs,
            "LoadState=not-found\nActiveState=inactive\nMainPID=1\nControlPID=0\n"));
        self::assertFalse($collected->invoke($jobs,
            "LoadState=loaded\nActiveState=inactive\nMainPID=0\nControlPID=0\n"));

        $history = new \ReflectionMethod(SshJobCoordinator::class, 'collectedTerminalProof');
        self::assertNull($history->invoke($jobs, (object) [
            'status' => 'launch_unknown', 'terminal_reason' => null, 'exit_code' => null,
        ]));
        self::assertNull($history->invoke($jobs, (object) [
            'status' => 'failed', 'terminal_reason' => 'systemd_exit-code', 'exit_code' => null,
        ]));
        self::assertNull($history->invoke($jobs, (object) [
            'status' => 'canceled', 'terminal_reason' => 'outcome_unknown', 'exit_code' => null,
        ]));
        self::assertSame('canceled', $history->invoke($jobs, (object) [
            'status' => 'canceled', 'terminal_reason' => 'canceled', 'exit_code' => null,
        ]));
        self::assertSame('exit_marker', $history->invoke($jobs, (object) [
            'status' => 'failed', 'terminal_reason' => 'systemd_exit-code', 'exit_code' => 7,
        ]));
        self::assertSame('exit_marker', $history->invoke($jobs, (object) [
            'status' => 'completed', 'terminal_reason' => 'script_exit', 'exit_code' => 0,
        ]));
        self::assertNull($history->invoke($jobs, (object) [
            'status' => 'failed', 'terminal_reason' => 'pre_dispatch_abandoned', 'exit_code' => 0,
        ]));
    }

    #[Group('database-concurrency')]
    public function test_prune_persistent_cursor_advances_past_more_than_200_deleted_target_rows(): void
    {
        [$user, $target, $client] = $this->fixture();
        // Cursor maintenance needs retained rows, not a remote launch.
        $config = SshTargetConfig::query()->where('target_record_id', $target->getKey())->sole();
        $source = [
            'target_record_id' => $target->getKey(), 'user_id' => $user->getKey(),
            'original_user_id' => $user->getKey(), 'original_target_record_id' => $target->getKey(),
            'client_identity_hash' => $client, 'script_digest' => hash('sha256', 'fixture-script'),
            'target_binding_hash' => SshTargetBinding::hash($target, $config),
            'runtime_seconds' => 30, 'launch_admitted' => null,
            'created_at' => now()->toDateTimeString(), 'updated_at' => now()->toDateTimeString(),
        ];

        $blocked = [];
        for ($i = 0; $i < 275; $i++) {
            $blocked[] = [
                ...$source,
                'id' => (string) Str::ulid(),
                'request_id' => (string) Str::uuid(),
                'user_id' => null, 'target_record_id' => null,
                'status' => 'completed', 'exit_code' => 0,
                'terminal_reason' => 'script_exit',
                'expires_at' => now()->subDays(2)->toDateTimeString(),
                'created_at' => now()->subDays(3)->toDateTimeString(),
                'updated_at' => now()->subDays(3)->toDateTimeString(),
            ];
        }
        foreach (array_chunk($blocked, 50) as $chunk) {
            DB::table('ssh_command_jobs')->insert($chunk);
        }
        DB::table('ssh_command_jobs')->insert([
            ...$source,
            'id' => (string) Str::ulid(),
            'request_id' => (string) Str::uuid(),
            'status' => 'unsupported',
            'terminal_reason' => 'host_unsupported',
            'expires_at' => now()->subDay()->toDateTimeString(),
        ]);
        self::assertSame(276, DB::table('ssh_command_jobs')->count());

        $jobs = app(SshJobCoordinator::class);
        self::assertSame(0, $jobs->prune(), 'First fixed-size scan sees only blocked older identities.');
        $cursor = DB::table('ssh_job_maintenance_progress')->where('operation', 'prune')->first();
        self::assertNotNull($cursor->last_id);
        self::assertSame(1, $jobs->prune(), 'Later eligible records must not starve behind old rows.');
        self::assertSame(275, DB::table('ssh_command_jobs')->count());
        self::assertSame(275, DB::table('ssh_command_jobs')->whereNull('user_id')->count());
        $report = $jobs->maintain();
        self::assertSame(0, $report['prune']['cleaned']);
        self::assertGreaterThanOrEqual(1, $report['prune']['blocked_by_identity']);
        self::assertSame(275, $report['expired_terminal_backlog']);
        self::assertNotEmpty($report['diagnostic_id']);
    }

    public function test_scheduled_maintenance_does_not_replay_uncertain_remote_job(): void
    {
        [$user, $target, $client] = $this->fixture();
        $result = app(SshJobMcpToolHandlers::class)->start(
            $user, $target->target_id, $client, (string) Str::uuid(), 'echo unknown',
        );
        $id = $result['result']['job_id'];
        DB::table('ssh_command_jobs')->where('id', $id)->update([
            'status' => 'launch_unknown', 'unit_mode' => 'user', 'launch_admitted' => null,
            'updated_at' => now()->subHour(),
            'admission_expires_at' => now()->subHour(),
            'expires_at' => now()->subDay(),
        ]);

        self::assertSame(0, Artisan::call('gateway:ssh-jobs-prune'));
        self::assertSame('launch_unknown',
            DB::table('ssh_command_jobs')->where('id', $id)->value('status'));
        self::assertSame(1, DB::table('ssh_command_jobs')->count());
        $report = app(SshJobCoordinator::class)->maintain();
        self::assertSame(1, $report['expired_unresolved_backlog']);
        self::assertSame(0, $report['reconcile']['terminal_reconciled']);
    }

    public function test_probe_observations_distinguish_capability_negative_from_unconfirmed_or_failed_native_results(): void
    {
        [$user, $target, $client] = $this->fixture();
        $tools = app(SshJobMcpToolHandlers::class);
        $jobs = app(SshJobCoordinator::class);
        $classify = new \ReflectionMethod(SshJobCoordinator::class, 'classifyProbe');
        $settle = new \ReflectionMethod(SshJobCoordinator::class, 'settleLaunch');
        $cases = [
            'capability-negative' => [
                ['status' => 'completed', 'exit_code' => 0, 'stdout' => 'unsupported'],
                'job_unsupported', 'unsupported', 'host_unsupported', 'gateway_response',
            ],
            'unconfirmed-result' => [
                ['status' => 'outcome_unknown', 'exit_code' => null, 'error_code' => 'outcome_unknown'],
                'outcome_unknown', 'failed', 'pre_dispatch_failed', 'unknown',
            ],
            'native-nonzero' => [
                ['status' => 'completed', 'exit_code' => 1, 'error_code' => 'remote_exit_nonzero'],
                'remote_exit_nonzero', 'failed', 'pre_dispatch_failed', 'gateway_response',
            ],
            'unexpected-completed-response' => [
                ['status' => 'completed', 'exit_code' => 0, 'stdout' => 'unexpected'],
                'job_state_unconfirmed', 'failed', 'pre_dispatch_failed', 'unknown',
            ],
            'retired-attempt' => [
                ['status' => 'failed', 'error_code' => 'job_attempt_retired'],
                'job_attempt_retired', 'failed', 'pre_dispatch_failed', 'gateway_admission',
            ],
        ];
        foreach ($cases as $name => [$native, $code, $state, $reason, $origin]) {
            $request = (string) Str::uuid();
            // Seed a durable preparing intent through the real no-egress
            // coordinator, then inject an already observed result at the
            // classification/settlement boundary, not a real remote effect.
            $first = $tools->start($user, $target->target_id, $client, $request, 'echo fixture '.$name);
            $id = $first['result']['job_id'];
            DB::table('ssh_command_jobs')->where('id', $id)->update([
                'status' => 'preparing', 'terminal_reason' => null,
                'launch_observation_ciphertext' => null,
            ]);
            $observation = $classify->invoke($jobs, $native);
            self::assertSame($code, $observation['error_code']);
            $result = $settle->invoke($jobs, $target, $id, 'probe', $observation);
            self::assertSame($state, $result['status']);
            self::assertSame($reason, $result['terminal_reason']);
            self::assertFalse($result['launch_admitted']);
            self::assertSame($code, $result['launch_error_code']);
            $row = DB::table('ssh_command_jobs')->where('id', $id)->sole();
            self::assertNull($row->unit_mode);
            $evidence = json_decode(Crypt::decryptString($row->launch_observation_ciphertext), true, flags: JSON_THROW_ON_ERROR);
            self::assertSame($native['status'], $evidence['status']);
            self::assertSame($code, $evidence['error_code']);
            self::assertSame($origin, $evidence['diagnostics']['failure_origin']);
            self::assertSame('probe', $evidence['diagnostics']['job_stage']);
            self::assertFalse($evidence['diagnostics']['job_launch_admitted']);
            self::assertFalse($evidence['diagnostics']['effect_unconfirmed']);
            $recovered = $tools->start($user, $target->target_id, $client, $request, 'echo fixture '.$name);
            self::assertSame($id, $recovered['result']['job_id']);
            self::assertFalse($recovered['ok']);
            self::assertSame($code, $recovered['error']['code']);
            self::assertFalse($recovered['result']['retry_safe']);
        }
        foreach (['user', 'system'] as $mode) {
            $supported = ['status' => 'completed', 'exit_code' => 0, 'stdout' => $mode];
            self::assertSame($supported, $classify->invoke($jobs, $supported));
        }
        self::assertSame(count($cases), DB::table('ssh_command_jobs')->count());

        // A late negative result is an observation only; it must not rewrite
        // a cancellation that already won the preparing-state fence.
        $id = DB::table('ssh_command_jobs')->where('terminal_reason', 'host_unsupported')->value('id');
        DB::table('ssh_command_jobs')->where('id', $id)->update([
            'status' => 'canceled', 'terminal_reason' => 'pre_dispatch_canceled',
            'launch_observation_ciphertext' => null,
        ]);
        $late = $classify->invoke($jobs, ['status' => 'completed', 'exit_code' => 0, 'stdout' => 'unsupported']);
        $result = $settle->invoke($jobs, $target, $id, 'probe', $late);
        self::assertSame('canceled', $result['status']);
        self::assertSame('pre_dispatch_canceled', $result['terminal_reason']);
        self::assertFalse($result['launch_admitted']);
        self::assertSame('job_unsupported', $result['launch_error_code']);
    }

    public function test_crashed_preparing_recovers_and_late_probe_cannot_cross_launch_fence(): void
    {
        [$user, $target, $client] = $this->fixture();
        $requestId = (string) Str::uuid();
        $tools = app(SshJobMcpToolHandlers::class);
        $id = $tools->start($user, $target->target_id, $client, $requestId, 'echo one')['result']['job_id'];
        DB::table('ssh_command_jobs')->where('id', $id)->update([
            'status' => 'preparing', 'unit_mode' => null,
            'created_at' => now()->subMinutes(5),
            'preparing_expires_at' => now()->subMinute(),
            'admission_expires_at' => now()->addHour(),
        ]);
        self::assertSame('failed', $tools->status($user, $target->target_id, $client, $id)['result']['status']);
        self::assertSame('pre_dispatch_abandoned',
            DB::table('ssh_command_jobs')->where('id', $id)->value('terminal_reason'));
        self::assertSame($id, $tools->start($user, $target->target_id, $client,
            $requestId, 'echo one')['result']['job_id']);

        // A late PHP probe cannot proceed to mkdir/script/systemd-run.
        $transition = new \ReflectionMethod(SshJobCoordinator::class, 'transition');
        self::assertFalse($transition->invoke(app(SshJobCoordinator::class),
            $id, 'preparing', 'launch_unknown', ['unit_mode' => 'user']));
        self::assertSame('failed', DB::table('ssh_command_jobs')->where('id', $id)->value('status'));
        // Terminal pre-dispatch recovery requires no SSH/Target permissions to prune.
        DB::table('ssh_command_jobs')->where('id', $id)->update(['expires_at' => now()->subDay()]);
        self::assertSame(1, app(SshJobCoordinator::class)->prune());
        self::assertSame(0, DB::table('ssh_command_jobs')->count());
    }

    public function test_preparing_grace_snapshot_is_not_shortened_by_later_owner_policy(): void
    {
        [$user, $target, $client] = $this->fixture();
        DB::table('operational_settings')->where('id', 1)->update([
            'ssh_job_preparing_grace_seconds' => 120,
        ]);
        $tool = app(SshJobMcpToolHandlers::class);
        $id = $tool->start($user, $target->target_id, $client,
            (string) Str::uuid(), 'echo snapshot')['result']['job_id'];
        $created = Carbon::now();
        DB::table('ssh_command_jobs')->where('id', $id)
            ->update(['status' => 'preparing']);

        try {
            // A new Owner value may not preempt an already-probing request.
            DB::table('operational_settings')->where('id', 1)->update([
                'ssh_job_preparing_grace_seconds' => 30,
            ]);
            Carbon::setTestNow($created->copy()->addSeconds(45));
            self::assertSame('preparing',
                $tool->status($user, $target->target_id, $client, $id)['result']['status']);
            Carbon::setTestNow($created->copy()->addSeconds(121));
            self::assertSame('failed',
                $tool->status($user, $target->target_id, $client, $id)['result']['status']);
            self::assertSame('pre_dispatch_abandoned',
                DB::table('ssh_command_jobs')->where('id', $id)->value('terminal_reason'));
        } finally {
            Carbon::setTestNow();
        }
    }

    public function test_expired_uncertain_leases_free_admission_without_erase_or_replay(): void
    {
        [$user, $target, $client] = $this->fixture();
        $tools = app(SshJobMcpToolHandlers::class);
        $old = [];
        foreach (['launch_unknown', 'cancel_requested'] as $state) {
            $requestId = (string) Str::uuid();
            $id = $tools->start($user, $target->target_id, $client,
                $requestId, 'echo keep')['result']['job_id'];
            DB::table('ssh_command_jobs')->where('id', $id)->update([
                'status' => $state, 'unit_mode' => 'user', 'launch_admitted' => true,
                'admission_expires_at' => now()->subMinute(),
                'expires_at' => now()->subDay(),
            ]);
            $old[] = [$id, $requestId, $state];
        }
        // A remote script MIGHT have run; expiry is NOT proof of completion,
        // nor permission to re-execute that same caller-generated request ID.
        $third = $tools->start($user, $target->target_id, $client, (string) Str::uuid(), 'echo new');
        self::assertSame('failed', $third['result']['status']);
        self::assertSame(3, DB::table('ssh_command_jobs')->count());
        foreach ($old as [$id, $requestId, $state]) {
            self::assertSame($id, $tools->start($user, $target->target_id, $client,
                $requestId, 'echo keep')['result']['job_id']);
            self::assertSame($state, DB::table('ssh_command_jobs')->where('id', $id)->value('status'));
        }
        // Pruning cannot delete unverified remote evidence even past retention.
        self::assertSame(0, app(SshJobCoordinator::class)->prune());
        self::assertSame(3, DB::table('ssh_command_jobs')->count());
    }

    public function test_owner_tunable_active_count_and_maximum_runtime_apply_to_new_jobs(): void
    {
        [$user, $target, $client] = $this->fixture();
        DB::table('operational_settings')->where('id', 1)->update([
            'ssh_job_max_active_per_user' => 3,
            'ssh_job_max_runtime_seconds' => 86400,
            'ssh_job_retention_hours' => 168,
            'ssh_job_preparing_grace_seconds' => 240,
            'ssh_job_reconcile_grace_seconds' => 900,
        ]);
        $tools = app(SshJobMcpToolHandlers::class);
        foreach (range(1, 3) as $i) {
            $id = $tools->start($user, $target->target_id, $client,
                (string) Str::uuid(), 'echo hello-'.$i, 86400)['result']['job_id'];
            DB::table('ssh_command_jobs')->where('id', $id)->update(['status' => 'running']);
            $row = DB::table('ssh_command_jobs')->where('id', $id)->first();
            self::assertSame(86400, (int) $row->runtime_seconds);
            self::assertSame(900, (int) $row->reconcile_grace_seconds);
            // The Job snapshots deadlines from its own creation time. Using
            // a second wall-clock now() races the next integer second in CI.
            $createdAt = Carbon::parse($row->created_at);
            self::assertSame(
                $createdAt->copy()->addSeconds(240)->timestamp,
                Carbon::parse($row->preparing_expires_at)->timestamp,
            );
            self::assertSame(
                $createdAt->copy()->addSeconds(240 + 86400 + 900)->timestamp,
                Carbon::parse($row->admission_expires_at)->timestamp,
            );
        }
        self::assertSame('rate_limited',
            $tools->start($user, $target->target_id, $client, (string) Str::uuid(),
                'echo four', 86400)['error']['code']);

        DB::table('ssh_command_jobs')->update(['admission_expires_at' => now()->subMinute()]);
        self::assertSame('invalid_input',
            $tools->start($user, $target->target_id, $client, (string) Str::uuid(),
                'echo five', 86401)['error']['code']);
        $fresh = $tools->start($user, $target->target_id, $client, (string) Str::uuid(),
            'echo six', 86400);
        self::assertSame('failed', $fresh['result']['status']);
        self::assertSame(4, DB::table('ssh_command_jobs')->count());
    }

    public function test_minimum_grace_delayed_launch_keeps_single_slot_through_actual_dispatch_and_runtime(): void
    {
        [$user, $target, $client] = $this->fixture();
        DB::table('operational_settings')->where('id', 1)->update([
            'ssh_job_max_active_per_user' => 1,
            'ssh_job_preparing_grace_seconds' => 30,
            'ssh_job_reconcile_grace_seconds' => 60,
        ]);
        $tool = app(SshJobMcpToolHandlers::class);
        $requestId = (string) Str::uuid();
        $id = $tool->start($user, $target->target_id, $client,
            $requestId, 'echo never-relaunch', 16)['result']['job_id'];
        // Real SSH is denied. Re-create just the durable prelaunch state to
        // test the scheduling fence with deterministic elapsed wall time.
        DB::table('ssh_command_jobs')->where('id', $id)->update([
            'status' => 'preparing', 'unit_mode' => null,
        ]);
        $first = DB::table('ssh_command_jobs')->where('id', $id)->first();
        $originalExpiry = Carbon::parse($first->admission_expires_at);
        self::assertSame(60, (int) $first->reconcile_grace_seconds);
        // Anchor the simulated elapsed time to the durable creation stamp.
        // A later wall-clock read can cross a second boundary and make the
        // intended 29-second transition occur at or after the 30-second fence.
        $start = Carbon::parse($first->created_at);
        self::assertSame($start->copy()->addSeconds(30)->timestamp,
            Carbon::parse($first->preparing_expires_at)->timestamp);
        $transition = new \ReflectionMethod(SshJobCoordinator::class, 'transition');
        $renew = new \ReflectionMethod(SshJobCoordinator::class, 'reserveDispatchLease');

        try {
            Carbon::setTestNow($start->copy()->addSeconds(29));
            self::assertTrue($transition->invoke(app(SshJobCoordinator::class),
                $id, 'preparing', 'launch_unknown', ['unit_mode' => 'user']));
            $fenced = DB::table('ssh_command_jobs')->where('id', $id)->first();
            self::assertGreaterThan(
                Carbon::now()->addSeconds(360 + 90 + 16 + 60 - 1)->timestamp,
                Carbon::parse($fenced->admission_expires_at)->timestamp,
            );
            // The original creation-based lease expires while post-fence
            // staging still runs. Admission must remain consumed.
            Carbon::setTestNow($start->copy()->addSeconds(160));
            self::assertTrue($originalExpiry->isPast());
            self::assertSame('rate_limited',
                $tool->start($user, $target->target_id, $client,
                    (string) Str::uuid(), 'echo overlap', 16)['error']['code']);

            // Simulate a slow but still-fenced pipeline just before dispatch.
            // This forces a real deadline *extension*, not only a fixed
            // creation-time budget.
            Carbon::setTestNow($start->copy()->addSeconds(449));
            $beforeDispatch = DB::table('ssh_command_jobs')
                ->where('id', $id)->value('admission_expires_at');
            self::assertTrue($renew->invoke(app(SshJobCoordinator::class), $id));
            $afterDispatch = DB::table('ssh_command_jobs')
                ->where('id', $id)->value('admission_expires_at');
            self::assertGreaterThan(
                Carbon::parse((string) $beforeDispatch)->timestamp,
                Carbon::parse((string) $afterDispatch)->timestamp,
            );

            // Later Owner policy changes cannot affect this Job's original
            // one-minute reconciliation grace. No zero or shorter lease.
            DB::table('operational_settings')->where('id', 1)->update([
                'ssh_job_reconcile_grace_seconds' => 3600,
            ]);
            self::assertSame(60,
                (int) DB::table('ssh_command_jobs')
                    ->where('id', $id)->value('reconcile_grace_seconds'));
            self::assertEqualsWithDelta(
                90 + 16 + 60,
                Carbon::now()->diffInSeconds(Carbon::parse($afterDispatch)),
                1,
            );
            Carbon::setTestNow(Carbon::parse($afterDispatch)->subSecond());
            self::assertSame('rate_limited',
                $tool->start($user, $target->target_id, $client,
                    (string) Str::uuid(), 'echo still-overlap', 16)['error']['code']);

            Carbon::setTestNow(Carbon::parse($afterDispatch)->addSecond());
            self::assertSame('failed',
                $tool->start($user, $target->target_id, $client,
                    (string) Str::uuid(), 'echo new', 16)['result']['status']);
            // Old immutable request ID continues to resolve to the one old
            // journal entry; no command has ever been remotely dispatched.
            self::assertSame($id, $tool->start($user, $target->target_id, $client,
                $requestId, 'echo never-relaunch', 16)['result']['job_id']);
            self::assertSame('failed',
                DB::table('ssh_command_jobs')->where('id', $id)->value('status'));
            self::assertSame('pre_launch_abandoned',
                DB::table('ssh_command_jobs')->where('id', $id)->value('terminal_reason'));
        } finally {
            Carbon::setTestNow();
        }
    }

    public function test_dispatch_lease_never_shortens_and_stale_or_canceled_launch_cannot_dispatch(): void
    {
        [$user, $target, $client] = $this->fixture();
        $tool = app(SshJobMcpToolHandlers::class);
        $id = $tool->start($user, $target->target_id, $client,
            (string) Str::uuid(), 'echo no-replay', 16)['result']['job_id'];
        DB::table('ssh_command_jobs')->where('id', $id)->update([
            'status' => 'launch_unknown', 'unit_mode' => 'user',
            'admission_expires_at' => now()->addDays(2),
        ]);
        $renew = new \ReflectionMethod(SshJobCoordinator::class, 'reserveDispatchLease');
        $far = DB::table('ssh_command_jobs')->where('id', $id)->value('admission_expires_at');
        self::assertTrue($renew->invoke(app(SshJobCoordinator::class), $id));
        self::assertSame($far,
            DB::table('ssh_command_jobs')->where('id', $id)->value('admission_expires_at'));

        DB::table('ssh_command_jobs')->where('id', $id)
            ->update(['status' => 'cancel_requested']);
        self::assertFalse($renew->invoke(app(SshJobCoordinator::class), $id));
        DB::table('ssh_command_jobs')->where('id', $id)
            ->update(['status' => 'launch_unknown',
                'admission_expires_at' => now()->subSecond()]);
        self::assertFalse($renew->invoke(app(SshJobCoordinator::class), $id));

        // A still-live lease must not permit dispatch after the original
        // Gateway principal has been disabled, regardless of old snapshots.
        DB::table('ssh_command_jobs')->where('id', $id)->update([
            'admission_expires_at' => now()->addHour(),
        ]);
        DB::table('users')->where('id', $user->getKey())->update(['access_enabled' => false]);
        self::assertFalse($renew->invoke(app(SshJobCoordinator::class), $id));
    }

    public function test_operator_refuses_active_lease_and_requires_exact_attested_original_binding(): void
    {
        [$user, $target, $client] = $this->fixture();
        $jobId = app(SshJobMcpToolHandlers::class)->start($user, $target->target_id,
            $client, (string) Str::uuid(), 'echo secure')['result']['job_id'];
        DB::table('ssh_command_jobs')->where('id', $jobId)->update(['status' => 'launch_unknown']);
        $original = DB::table('ssh_command_jobs')->where('id', $jobId)->first();
        self::assertSame((int) $user->getKey(), (int) $original->original_user_id);
        self::assertSame((string) $target->getKey(), $original->original_target_record_id);
        self::assertSame('ssh-lifecycle-test', $original->original_target_id);
        self::assertSame('fixture.example.test', $original->original_host);
        self::assertSame(22, (int) $original->original_port);
        self::assertSame('fixture-user', $original->original_os_username);
        self::assertSame('password', $original->original_auth_method);
        self::assertSame(64, strlen((string) $original->original_host_key_digest));
        $jobs = app(SshJobCoordinator::class);
        try {
            $jobs->operatorRetire($jobId, $original->target_binding_hash,
                'Original systemd unit stopped and spool removed');
            self::fail('Admission must remain protected until the lease ends');
        } catch (SshTargetConnectionException $exception) {
            self::assertSame('job_admission_active', $exception->reason);
        }
        self::assertSame(1, Artisan::call('gateway:ssh-jobs-reconcile', [
            'operation' => 'retire', 'job' => $jobId,
            '--confirm' => $jobId, '--binding' => $original->target_binding_hash,
            '--reason' => 'Original systemd unit stopped and spool removed',
        ]));

        DB::table('ssh_command_jobs')->where('id', $jobId)->update([
            'admission_expires_at' => now()->subMinute(),
        ]);
        try {
            $jobs->operatorRetire($jobId, str_repeat('a', 64),
                'Original systemd unit stopped and spool removed');
            self::fail('A mismatching immutable Target binding must never retire another Job');
        } catch (SshTargetConnectionException $exception) {
            self::assertSame('target_not_found', $exception->reason);
        }

        // Simulate user and Target deletion/rotation. Operator records local
        // attestation WITHOUT using live permissions or a rebound host.
        $user->delete();
        $target->delete();
        self::assertSame(0, Artisan::call('gateway:ssh-jobs-reconcile', [
            'operation' => 'inspect', 'job' => $jobId,
        ]));
        $inspection = Artisan::output();
        self::assertStringContainsString('fixture.example.test:22', $inspection);
        self::assertStringContainsString('fixture-user', $inspection);
        self::assertStringContainsString((string) $original->target_binding_hash, $inspection);
        self::assertStringNotContainsString('test-secret', $inspection);
        self::assertSame(0, Artisan::call('gateway:ssh-jobs-reconcile', [
            'operation' => 'retire', 'job' => $jobId,
            '--confirm' => $jobId, '--binding' => $original->target_binding_hash,
            '--reason' => 'Verified original remote unit inactive and old private spool deleted',
            '--attest-remote-cleaned' => true,
        ]));
        $result = $jobs->operatorRetire($jobId, $original->target_binding_hash,
            'Verified original remote unit inactive and old private spool deleted');
        self::assertSame('retired', $result['status']);
        self::assertFalse($result['complete']);
        self::assertFalse($result['continuation_available']);
        $row = DB::table('ssh_command_jobs')->where('id', $jobId)->first();
        self::assertNull($row->user_id);
        self::assertNull($row->target_record_id);
        // Non-FK immutable identity survives linked User/Target deletion.
        self::assertSame($original->original_user_id, $row->original_user_id);
        self::assertSame($original->original_target_record_id, $row->original_target_record_id);
        self::assertSame($original->original_host, $row->original_host);
        self::assertSame($original->original_host_key_digest, $row->original_host_key_digest);
        self::assertSame($original->script_digest, $row->script_digest);
        self::assertSame($original->request_id, $row->request_id);
        self::assertSame('operator_attested_cleanup', $row->terminal_reason);
        self::assertNotNull($row->operator_attested_at);
        self::assertSame(0, app(SshJobCoordinator::class)->prune());
        DB::table('ssh_command_jobs')->where('id', $jobId)->update(['expires_at' => now()->subDay()]);
        self::assertSame(1, app(SshJobCoordinator::class)->prune());
        self::assertSame(0, DB::table('ssh_command_jobs')->count());
    }

    public function test_revoked_access_or_rebound_target_prevents_automatic_remote_cleanup(): void
    {
        [$user, $target, $client] = $this->fixture();
        $jobId = app(SshJobMcpToolHandlers::class)->start($user, $target->target_id,
            $client, (string) Str::uuid(), 'echo old')['result']['job_id'];
        DB::table('ssh_command_jobs')->where('id', $jobId)->update([
            'status' => 'completed', 'launch_admitted' => true, 'terminal_reason' => 'script_exit',
            'exit_code' => 0, 'expires_at' => now()->subDay(),
        ]);
        DB::table('ssh_direct_target_configs')->where('target_record_id', $target->getKey())
            ->update(['username' => 'rotated-identity']);
        self::assertSame(0, app(SshJobCoordinator::class)->prune());
        DB::table('ssh_direct_target_configs')->where('target_record_id', $target->getKey())
            ->update(['username' => 'fixture-user']);
        $user->forceFill(['access_enabled' => false])->save();
        self::assertSame(0, app(SshJobCoordinator::class)->prune());
        self::assertSame(1, DB::table('ssh_command_jobs')->count());
    }

    public function test_v3_baseline_refuses_rollback_even_after_safe_job_retirement_and_pruning(): void
    {
        [$user, $target, $client] = $this->fixture();
        $id = app(SshJobMcpToolHandlers::class)->start(
            $user, $target->target_id, $client, (string) Str::uuid(), 'echo maybe')['result']['job_id'];
        $job = DB::table('ssh_command_jobs')->where('id', $id)->first();
        $baseline = require database_path('migrations/0001_01_01_000001_create_gateway_v3_schema.php');

        try {
            $baseline->down();
            self::fail('Uncertain Job must not allow a destructive baseline rollback.');
        } catch (\RuntimeException $exception) {
            self::assertStringContainsString('Do not roll back the Gateway v3 baseline', $exception->getMessage());
        }
        self::assertSame(1, DB::table('ssh_command_jobs')->where('id', $id)->count());

        DB::table('ssh_command_jobs')->where('id', $id)->update([
            'status' => 'launch_unknown', 'admission_expires_at' => now()->subDay(),
        ]);
        app(SshJobCoordinator::class)->operatorRetire(
            $id, $job->target_binding_hash,
            'Original remote unit and private spool verified already removed',
        );
        DB::table('ssh_command_jobs')->where('id', $id)->update(['expires_at' => now()->subDay()]);
        self::assertSame(1, app(SshJobCoordinator::class)->prune());
        self::assertSame(0, DB::table('ssh_command_jobs')->count());

        // Even an empty journal cannot authorize deleting v3 core identity,
        // credential, authorization or connector schema in place.
        try {
            $baseline->down();
            self::fail('A clean journal must not make the baseline rollback destructive.');
        } catch (\RuntimeException $exception) {
            self::assertStringContainsString('Do not roll back the Gateway v3 baseline', $exception->getMessage());
        }
        self::assertTrue(Schema::hasColumn('ssh_command_jobs', 'admission_expires_at'));
        self::assertTrue(Schema::hasColumn('ssh_command_jobs', 'preparing_expires_at'));
    }

    public function test_pause_after_simulated_job_staging_fences_later_sftp_and_systemd_launch_without_replay(): void
    {
        [$user, $target, $client] = $this->fixture();
        $config = SshTargetConfig::query()
            ->where('target_record_id', $target->getKey())->firstOrFail();
        $binding = SshTargetBinding::hash($target, $config);
        $requestId = (string) Str::uuid();
        $script = 'echo must-not-run-after-pause';
        $tools = app(SshJobMcpToolHandlers::class);

        // A local no-egress probe creates a durable journal row. Advance its
        // verified identity/lease through the same coordinator CAS used after
        // a successful probe, simulating completed mkdir/script staging.
        // No daemon, real host, remote file or extra test-only product seam.
        $first = $tools->start($user, $target->target_id, $client, $requestId, $script);
        self::assertSame('failed', $first['result']['status']);
        $id = $first['result']['job_id'];
        DB::table('ssh_command_jobs')->where('id', $id)->update([
            'status' => 'preparing',
            'unit_mode' => null,
            'terminal_reason' => null,
            'preparing_expires_at' => now()->addMinute(),
            'admission_expires_at' => now()->addHour(),
        ]);
        $transition = new \ReflectionMethod(SshJobCoordinator::class, 'transition');
        self::assertTrue($transition->invoke(app(SshJobCoordinator::class),
            $id, 'preparing', 'launch_unknown', ['unit_mode' => 'user']));
        self::assertSame('launch_unknown', DB::table('ssh_command_jobs')->where('id', $id)->value('status'));

        // The Owner pauses AFTER the first stage, before a later SFTP write
        // and the final remote systemd-run command are attempted.
        $this->actingAs($user)->post(route('admin.targets.operations.update', [
            'target' => $target->target_id,
        ]), ['state' => 'paused'])->assertRedirect();
        $policy = new class implements SshDialAddressPolicy
        {
            public int $attempts = 0;

            public function approvedDialAddresses(SshRegisteredEndpoint $endpoint, ?int $deadlineNs = null): array
            {
                $this->attempts++;

                throw new SshTargetConnectionException('egress_denied');
            }
        };
        $this->app->instance(SshDialAddressPolicy::class, $policy);
        $commands = app(SshCommandRuntime::class);
        $files = app(SshFileRuntime::class);
        $directory = '/var/tmp/.mcp-gateway-job-'.$id;

        // All these calls are actual retained-Job stage runtime entrypoints.
        // A stale hydrated Target must re-read Pause BEFORE credential use
        // or any network dial; the final systemd-run must never be issued.
        foreach ([
            'post-probe-mkdir' => 'mkdir -m 700 -- '.escapeshellarg($directory),
            'final-systemd-run' => 'systemd-run --user --unit=test -- /bin/sh '.$directory.'/wrapper.sh',
        ] as $phase => $command) {
            try {
                $commands->run($user, $target, $command, 8, $binding);
                self::fail('The paused Target must block '.$phase.' before remote exec.');
            } catch (SshTargetConnectionException $exception) {
                self::assertSame('target_paused', $exception->reason, $phase);
            }
        }

        foreach ([
            'staged-script' => [$directory.'/script.sh', base64_encode($script)],
            'staged-wrapper' => [$directory.'/wrapper.sh', base64_encode('#!/bin/sh')],
        ] as $phase => [$path, $content]) {
            try {
                $files->write($user, $target, $path, $content, expectedTargetBinding: $binding);
                self::fail('The paused Target must block '.$phase.' before SFTP.');
            } catch (SshTargetConnectionException $exception) {
                self::assertSame('target_paused', $exception->reason, $phase);
            }
        }
        self::assertSame(0, $policy->attempts, 'No staged file or systemd-run request reached outbound SSH.');

        // Pause does not invent remote exit, cancellation or a new Job ID.
        $journal = DB::table('ssh_command_jobs')->where('id', $id)->first();
        self::assertSame('launch_unknown', $journal->status);
        self::assertNull($journal->terminal_reason);
        self::assertNull($journal->exit_code);
        self::assertSame($binding, $journal->target_binding_hash);
        self::assertSame($id, $tools->start(
            $user, $target->target_id, $client, $requestId, $script,
        )['result']['job_id']);
        self::assertSame('target_paused', $tools->start(
            $user, $target->target_id, $client, (string) Str::uuid(), $script,
        )['error']['code']);
        $status = $tools->status($user, $target->target_id, $client, $id);
        self::assertSame('launch_unknown', $status['result']['status']);
        self::assertFalse($status['result']['launch_admitted']);
        self::assertFalse($status['result']['remote_observed']);
        self::assertSame(1, DB::table('ssh_command_jobs')->count(), 'An old Job must not be relaunched or erased.');
        self::assertSame('launch_unknown', DB::table('ssh_command_jobs')->where('id', $id)->value('status'));
    }

    public function test_final_job_admission_rechecks_lease_and_cancellation_and_never_replays(): void
    {
        [$user, $target, $client] = $this->fixture();
        $tools = app(SshJobMcpToolHandlers::class);
        $id = $tools->start($user, $target->target_id, $client, (string) Str::uuid(), 'echo never-replay')['result']['job_id'];
        $job = DB::table('ssh_command_jobs')->where('id', $id);
        $job->update(['status' => 'launch_unknown', 'unit_mode' => 'user', 'launch_admitted' => false,
            'admission_expires_at' => now()->addMinute(), 'launch_observation_ciphertext' => null]);
        $gate = (new SshJobLaunchAdmission(app(AccessControl::class), $id, (int) $user->getKey(), (string) $target->getKey()))->stage('launch');
        self::assertTrue($gate(static function (): void {}, 'login'));
        self::assertFalse((bool) $job->value('launch_admitted'));
        try {
            $gate(static function (): void {
                Carbon::setTestNow(now()->addMinutes(2));
            }, 'command');
            self::fail('Lease must be checked after native verifier.');
        } catch (SshTargetConnectionException $exception) {
            self::assertSame('dispatch_lease_expired', $exception->reason);
            self::assertFalse((bool) $job->value('launch_admitted'));
        } finally {
            Carbon::setTestNow();
        }
        $cancel = $tools->cancel($user, $target->target_id, $client, $id);
        self::assertSame('canceled', $cancel['result']['status']);
        self::assertSame('pre_launch_canceled', $cancel['result']['terminal_reason']);
        self::assertFalse($cancel['result']['launch_admitted']);
        self::assertFalse($tools->output($user, $target->target_id, $client, $id)['result']['available']);
        try {
            $gate(static function (): void {}, 'command');
            self::fail('Canceled attempt must not admit a command.');
        } catch (SshTargetConnectionException $exception) {
            self::assertSame('job_attempt_retired', $exception->reason);
        }
        $job->update(['status' => 'launch_unknown', 'terminal_reason' => null, 'admission_expires_at' => now()->addMinute()]);
        self::assertTrue($gate(static function (): void {}, 'command'));
        self::assertTrue((bool) $job->value('launch_admitted'));
        try {
            $gate(static function (): void {}, 'command');
            self::fail('A second launch command must never be admitted.');
        } catch (SshTargetConnectionException $exception) {
            self::assertSame('job_attempt_retired', $exception->reason);
        }
        $cancel = $tools->cancel($user, $target->target_id, $client, $id);
        self::assertSame('cancel_requested', $cancel['result']['status']);
        self::assertTrue($cancel['result']['launch_admitted']);
        $late = (new \ReflectionMethod(SshJobCoordinator::class, 'settleLaunch'))
            ->invoke(app(SshJobCoordinator::class), $target, $id, 'launch', ['status' => 'completed', 'exit_code' => 0]);
        self::assertSame('cancel_requested', $late['status']);
        self::assertNotNull($job->value('launch_observation_ciphertext'));
        self::assertFalse($late['retry_safe']);
    }

    public function test_artifact_identity_is_independent_of_route_and_login_material_but_not_peer_or_account(): void
    {
        [$user, $target, $client] = $this->fixture();
        $config = SshTargetConfig::query()->where('target_record_id', $target->getKey())->sole();
        $original = SshJobRemoteIdentity::peerFingerprint($target, $config);
        $config->forceFill(['host' => 'another-alias.example.test', 'port' => 2222, 'auth_method' => 'private_key', 'binding_revision' => 9]);
        self::assertSame($original, SshJobRemoteIdentity::peerFingerprint($target, $config));
        $config->forceFill(['username' => 'another-user']);
        self::assertNotSame($original, SshJobRemoteIdentity::peerFingerprint($target, $config));
        $config->refresh();
        $config->forceFill(['pinned_host_key' => 'another-key']);
        self::assertNotSame($original, SshJobRemoteIdentity::peerFingerprint($target, $config));
    }

    public function test_same_endpoint_credential_rotation_fences_new_job_stages_without_changing_peer_identity(): void
    {
        [$user, $target] = $this->fixture();
        $config = SshTargetConfig::query()->sole();
        $oldCredential = TargetCredential::query()->sole();
        $oldMaterial = $oldCredential->materialFingerprint();
        $oldDispatch = $oldCredential->dispatchFingerprint();
        $binding = SshTargetBinding::hash($target, $config);
        $service = app(SshTargetReconfiguration::class);
        $input = [
            'configuration_revision' => $service->revision($target),
            'ssh_host' => $config->host, 'ssh_port' => $config->port,
            'ssh_username' => $config->username, 'ssh_host_key' => $config->pinned_host_key,
            'ssh_auth_method' => 'password', 'ssh_trust_confirmed' => 'yes', 'ssh_password' => 'new-secret',
        ];
        self::assertTrue($service->update($target, $input));
        // Isolated runtime test: actual fresh authentication is covered by
        // the native fixture; no network is permitted in this test.
        $target->fresh()->forceFill(['connection_state' => TargetConnectionState::Connected])->save();
        self::assertSame($binding, SshTargetBinding::hash($target->fresh(), $config->fresh()));
        $newMaterial = $oldCredential->fresh()->materialFingerprint();
        $newDispatch = $oldCredential->fresh()->dispatchFingerprint();
        self::assertNotSame($oldMaterial, $newMaterial);
        self::assertNotSame($oldDispatch, $newDispatch);

        $policy = new class implements SshDialAddressPolicy
        {
            public int $attempts = 0;

            public function approvedDialAddresses(SshRegisteredEndpoint $endpoint, ?int $deadlineNs = null): array
            {
                $this->attempts++;
                throw new SshTargetConnectionException('egress_denied');
            }
        };
        $this->app->instance(SshDialAddressPolicy::class, $policy);
        $commands = app(SshCommandRuntime::class);
        $files = app(SshFileRuntime::class);
        $stream = fopen('php://temp', 'w+b');
        self::assertIsResource($stream);
        fwrite($stream, 'fixture');
        rewind($stream);
        try {
            foreach ([
                fn () => $commands->run($user, $target, 'true', 5, $binding, expectedCredentialDispatch: $oldDispatch),
                fn () => $files->write($user, $target, '/tmp/fixture', base64_encode('fixture'), expectedTargetBinding: $binding, expectedCredentialDispatch: $oldDispatch),
                fn () => $files->uploadFromStream($user, $target, '/tmp/fixture', $stream, 7, hash('sha256', 'fixture'), 65536, 30, '/tmp', expectedTargetBinding: $binding, expectedCredentialDispatch: $oldDispatch),
            ] as $operation) {
                try {
                    $operation();
                    self::fail('A new phase must reject its stale login material before dialing.');
                } catch (SshTargetConnectionException $exception) {
                    self::assertSame('target_changed', $exception->reason);
                }
            }
            self::assertSame(0, $policy->attempts);
            try {
                $commands->run($user, $target, 'true', 5, $binding, expectedCredentialDispatch: $newDispatch);
                self::fail('Fixture policy denies every real dial.');
            } catch (SshTargetConnectionException $exception) {
                self::assertSame('egress_denied', $exception->reason);
            }
            self::assertSame(1, $policy->attempts);
            DB::transaction(function () use ($target, $oldCredential): void {
                Target::query()->whereKey($target->getKey())->lockForUpdate()->sole();
                $oldCredential->fresh()->supersedeAuthority();
            });
            self::assertSame($newMaterial, $oldCredential->fresh()->materialFingerprint());
            try {
                $commands->run($user, $target, 'true', 5, $binding, expectedCredentialDispatch: $newDispatch);
                self::fail('A superseded semantic grant must not authorize a new launch stage.');
            } catch (SshTargetConnectionException $exception) {
                self::assertSame('target_changed', $exception->reason);
            }
            self::assertSame(1, $policy->attempts);
        } finally {
            fclose($stream);
        }

        // A genuine endpoint A -> B -> A must still fence its old identity.
        foreach (['other.example.test', $config->host] as $host) {
            self::assertTrue($service->update($target->fresh(), [
                ...$input, 'configuration_revision' => $service->revision($target->fresh()),
                'ssh_host' => $host, 'ssh_password' => null,
            ]));
        }
        self::assertSame(2, $config->fresh()->binding_revision);
        self::assertNotSame($binding, SshTargetBinding::hash($target->fresh(), $config->fresh()));
    }

    public function test_rebound_target_cannot_receive_later_job_phase_commands_or_sftp(): void
    {
        [$user, $target, $client] = $this->fixture();
        $config = SshTargetConfig::query()
            ->where('target_record_id', $target->getKey())->firstOrFail();
        $original = SshTargetBinding::hash($target, $config);

        // A Job is admitted against original A. The real initial probe is
        // blocked by the test's no-egress policy; simulate its successful
        // immutable pre-dispatch fence without any remote systemd activity.
        $tool = app(SshJobMcpToolHandlers::class);
        $id = $tool->start($user, $target->target_id, $client,
            (string) Str::uuid(), 'echo original-host')['result']['job_id'];
        DB::table('ssh_command_jobs')->where('id', $id)->update([
            'status' => 'preparing', 'unit_mode' => null,
            'preparing_expires_at' => now()->addMinute(),
            'admission_expires_at' => now()->addHour(),
        ]);
        $transition = new \ReflectionMethod(SshJobCoordinator::class, 'transition');
        self::assertTrue($transition->invoke(app(SshJobCoordinator::class),
            $id, 'preparing', 'launch_unknown', ['unit_mode' => 'user']));

        // Represents a completed admin reconfiguration+reconnect of the SAME
        // Target ID from endpoint A to B between distinct SSH connections.
        DB::table('ssh_direct_target_configs')->where('id', $config->getKey())->update([
            'host' => 'replacement-host.example.test',
            'username' => 'replacement-user',
        ]);
        self::assertSame(TargetConnectionState::Connected,
            $target->fresh()->getAttribute('connection_state'));
        $changed = SshTargetConfig::query()
            ->whereKey($config->getKey())->firstOrFail();
        self::assertNotSame($original,
            SshTargetBinding::hash($target, $changed));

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
        $command = app(SshCommandRuntime::class);
        $files = app(SshFileRuntime::class);
        $directory = '/var/tmp/.mcp-gateway-job-'.$id;
        $denied = static function (callable $operation): void {
            try {
                $operation();
                self::fail('A Job phase must not dial or mutate the rebound host.');
            } catch (SshTargetConnectionException $exception) {
                self::assertSame('target_changed', $exception->reason);
            }
        };

        // These are distinct actual runtime entrypoints (not an initial
        // Coordinator-only check). Every one must reject B before dialing.
        foreach ([
            'post-fence-mkdir' => 'mkdir -m 700 -- '.escapeshellarg($directory),
            'final-systemd-run' => 'systemd-run --unit=test -- /bin/sh /tmp/script.sh',
            'late-probe' => 'command -v systemd-run',
        ] as $phase => $text) {
            $denied(static fn () => $command->run($user, $target, $text, 8, $original));
        }
        $denied(static fn () => $files->write(
            $user, $target, $directory.'/script.sh', base64_encode('echo original'),
            expectedTargetBinding: $original,
        ));
        $denied(static fn () => $files->write(
            $user, $target, $directory.'/wrapper.sh', base64_encode('#!/bin/sh'),
            expectedTargetBinding: $original,
        ));
        $denied(static fn () => $files->read(
            $user, $target, $directory.'/exit-code', 0, 8,
            expectedTargetBinding: $original,
        ));
        self::assertSame(0, $spy->attempts, 'The rebound host must not receive any network dial.');
        self::assertSame($original,
            DB::table('ssh_command_jobs')->where('id', $id)->value('target_binding_hash'));
        self::assertSame('launch_unknown',
            DB::table('ssh_command_jobs')->where('id', $id)->value('status'));
        DB::table('ssh_command_jobs')->where('id', $id)->update(['launch_admitted' => true]);
        $status = $tool->status($user, $target->target_id, $client, $id);
        self::assertSame('target_changed', $status['error']['code']);
        self::assertSame($id, $status['result']['job_id']);
        self::assertFalse($status['result']['remote_observed']);
        self::assertSame(0, $spy->attempts);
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
