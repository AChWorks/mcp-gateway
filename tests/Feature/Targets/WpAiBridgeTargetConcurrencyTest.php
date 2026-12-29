<?php

namespace Tests\Feature\Targets;

use App\Application\Targets\TargetTransportBinding;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Connectors\Relay\ConnectionRelay;
use App\Infrastructure\Connectors\WpAiBridge\WpAiBridgeTargetConfig;
use App\Infrastructure\Connectors\WpAiBridge\WpAiBridgeTargetVault;
use App\Infrastructure\OAuth\GatewayBridgeClientIdentity;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use RuntimeException;
use Tests\TestCase;

#[Group('database-concurrency')]
#[Group('mariadb-only')]
final class WpAiBridgeTargetConcurrencyTest extends TestCase
{
    private bool $ownsFixture = false;

    protected function setUp(): void
    {
        parent::setUp();

        if (! in_array(DB::getDriverName(), ['mariadb', 'mysql'], true)) {
            $this->markTestSkipped('Independent MariaDB connections are needed for WordPress refresh races.');
        }

        config()->set('bridge.client.id', 'https://gateway.example.test/oauth/client.json');
        config()->set('bridge.client.redirect_uri', 'https://gateway.example.test/oauth/targets/callback');
        config()->set('bridge.client.jwks_uri', 'https://gateway.example.test/oauth/jwks.json');
        // This suite intentionally wipes/rebuilds schema for independent
        // worker connections. Never let a developer accidentally point it at
        // a non-disposable database.
        $database = (string) DB::connection()->getDatabaseName();
        if (! app()->environment('testing')
            || preg_match('/(?:^|[_-])(?:test|testing|ci)(?:[_-]|$)/i', $database) !== 1) {
            throw new RuntimeException('WordPress concurrency fixture refuses a non-test MariaDB database.');
        }

        Artisan::call('migrate:fresh', ['--force' => true]);
        $this->ownsFixture = true;
        Artisan::call('gateway:bridge-client-keygen', ['--force' => true]);
        $this->createExpiredCredential();
    }

    protected function tearDown(): void
    {
        try {
            // RefreshDatabase tests that run next must not inherit the
            // committed seed from these deliberately cross-process cases.
            if ($this->ownsFixture && Schema::hasTable('targets')) {
                Target::query()->where('target_id', 'race')->delete();
            }
        } finally {
            parent::tearDown();
        }
    }

    public function test_two_process_refresh_and_disconnect_cannot_race_over_rotating_token_generation(): void
    {
        $directory = storage_path('framework/testing/wp-target-race-'.bin2hex(random_bytes(8)));
        if (! mkdir($directory, 0700, true) && ! is_dir($directory)) {
            throw new RuntimeException('Cannot create process barrier directory.');
        }
        $processes = [];

        try {
            $processes[] = $this->startWorker($directory, 'refresh', 'first', true);
            $this->waitFor($directory.'/remote-first');
            self::assertSame(1, DB::table('downstream_oauth_refresh_intents')->count());

            $processes[] = $this->startWorker($directory, 'refresh', 'second', false);
            $processes[] = $this->startWorker($directory, 'disconnect', 'third', false);
            $this->waitFor($directory.'/ready-second');
            $this->waitFor($directory.'/ready-third');

            self::assertSame(['status' => 'blocked', 'reason' => 'refresh_pending'],
                $this->completeWorker($processes[1]));
            self::assertSame(['status' => 'blocked', 'reason' => 'refresh_pending'],
                $this->completeWorker($processes[2]));

            self::assertFileDoesNotExist($directory.'/remote-second');
            self::assertFileDoesNotExist($directory.'/remote-third');
            self::assertSame(1, DB::table('downstream_oauth_refresh_intents')->count());
            self::assertSame(1, (int) DB::table('downstream_oauth_credential_metadata')->value('generation'));

            touch($directory.'/release');
            self::assertSame(['status' => 'ok', 'result' => 'race-rotated-access'],
                $this->completeWorker($processes[0]));

            self::assertSame(2, (int) DB::table('downstream_oauth_credential_metadata')->value('generation'));
            self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
            $credential = TargetCredential::query()->firstOrFail();
            $secret = app(WpAiBridgeTargetVault::class)->openCredential(Target::query()->firstOrFail(), $credential);
            self::assertSame('race-rotated-refresh', $secret['refresh_token']);

            // Only *after* all in-flight rotations have settled can an
            // independent process revoke the actual successor and disconnect.
            $processes[] = $this->startWorker($directory, 'disconnect', 'fourth', false);
            self::assertSame(['status' => 'ok', 'result' => 'disconnected'],
                $this->completeWorker($processes[3]));
            self::assertFileExists($directory.'/remote-fourth');
            self::assertSame(0, DB::table('target_credentials')->count());
            self::assertSame(0, DB::table('downstream_oauth_revocation_intents')->count());
            self::assertSame('disconnected', Target::query()->firstOrFail()->connection_state->value);
        } finally {
            touch($directory.'/release');
            foreach ($processes as $worker) {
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

    public function test_independent_route_change_preserves_inflight_refresh_commit_and_fences_old_mcp_route(): void
    {
        $directory = storage_path('framework/testing/wp-route-race-'.bin2hex(random_bytes(8)));
        if (! mkdir($directory, 0700, true) && ! is_dir($directory)) {
            throw new RuntimeException('Cannot create process barrier directory.');
        }
        $processes = [];
        try {
            $relay = ConnectionRelay::query()->create([
                'relay_id' => 'wp-race-relay', 'display_name' => 'Race fixture',
                'control_host' => '192.0.2.2', 'control_port' => 22,
                'control_user' => 'fixture',
                'control_host_key' => 'ssh-ed25519 '.base64_encode(pack('N', 11).'ssh-ed25519'.pack('N', 32).str_repeat('c', 32)),
                'local_socks_port' => 46081,
            ]);
            DB::table('connection_relays')->where('id', $relay->getKey())->update(['enabled' => true]);
            $processes[] = $this->startWorker($directory, 'refresh', 'first', true);
            $this->waitFor($directory.'/remote-first');
            self::assertSame(1, DB::table('downstream_oauth_refresh_intents')->count());

            $target = Target::query()->where('target_id', 'race')->firstOrFail();
            $bindings = app(TargetTransportBinding::class);
            self::assertTrue($bindings->change($target, $bindings->revision($target), $relay->relay_id));
            self::assertSame(1, DB::table('target_credentials')->count());
            self::assertSame(1, DB::table('downstream_oauth_refresh_intents')->count());
            touch($directory.'/release');
            self::assertSame(['status' => 'blocked', 'reason' => 'network_failure'],
                $this->completeWorker($processes[0]));
            self::assertSame(1, DB::table('target_credentials')->count());
            self::assertSame(2, (int) DB::table('downstream_oauth_credential_metadata')->value('generation'));
            self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
            self::assertSame('connected', $target->fresh()->connection_state->value);
            self::assertSame(1, $target->fresh()->transport_revision);
        } finally {
            touch($directory.'/release');
            foreach ($processes as $worker) {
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

    /** @return array<string,array{int,bool}> */
    public static function concurrentReaderDelays(): array
    {
        return [
            'short' => [200_000, false],
            'slow admitted refresh' => [8_500_000, false],
            'admitted recovery after first window' => [200_000, true],
        ];
    }

    #[DataProvider('concurrentReaderDelays')]
    public function test_parallel_catalog_reader_reuses_only_the_first_workers_rotated_credential(int $delay, bool $recovery): void
    {
        $directory = storage_path('framework/testing/wp-catalog-race-'.bin2hex(random_bytes(8)));
        if (! mkdir($directory, 0700, true) && ! is_dir($directory)) {
            throw new RuntimeException('Cannot create catalog race barrier directory.');
        }
        $processes = [];

        try {
            // Freeze the issuer timeout before the first claim.
            DB::table('operational_settings')->update(['wp_request_timeout_seconds' => 20]);
            if ($recovery) {
                $lost = $this->startWorker($directory, 'lose-refresh', 'lost', false);
                self::assertSame(['status' => 'blocked', 'reason' => 'refresh_ambiguous'], $this->completeWorker($lost));
                self::assertFileExists($directory.'/remote-lost');
                self::assertSame(1, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
                // The actual first request failed ambiguously. Advance only
                // this disposable journal's age to exercise the late claim
                // without a 40s test delay.
                DB::table('downstream_oauth_refresh_intents')->update([
                    'created_at' => now()->subSeconds(40), 'updated_at' => now()->subSeconds(40),
                ]);
            }
            $processes[] = $this->startWorker($directory, 'refresh', 'first', true);
            $this->waitFor($directory.'/remote-first');
            self::assertSame(1, DB::table('downstream_oauth_refresh_intents')->count());
            self::assertSame(20, (int) DB::table('downstream_oauth_refresh_intents')->value('request_timeout_seconds'));
            self::assertSame($recovery ? 2 : 1, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
            if ($recovery) {
                // Recovery is already admitted. The reader arrives after
                // the 45s admission window, not before the second claim.
                $firstClaim = strtotime((string) DB::table('downstream_oauth_refresh_intents')->value('created_at'));
                $remaining = $firstClaim + 45 - time();
                if ($remaining > 0) {
                    sleep($remaining + 1);
                }
            }
            // The reader starts with a DIFFERENT actual Owner setting;
            // its local setting cache must not shorten the admitted claim.
            DB::table('operational_settings')->update(['wp_request_timeout_seconds' => 2]);

            // Simulate two close MCP requests: the first owns the actual
            // remote rotation, while the second must wait for its DB commit.
            $processes[] = $this->startWorker($directory, 'routing', 'second', false);
            $this->waitFor($directory.'/ready-second');
            $this->waitFor($directory.'/waiting-second');
            $started = hrtime(true);
            usleep($delay);
            self::assertFileDoesNotExist($directory.'/remote-second');

            touch($directory.'/release');
            self::assertSame(['status' => 'ok', 'result' => 'race-rotated-access'],
                $this->completeWorker($processes[0]));
            self::assertSame(['status' => 'ok', 'result' => 'race-rotated-access'],
                $this->completeWorker($processes[1]));
            $elapsed = (hrtime(true) - $started) / 1_000_000_000;
            self::assertLessThan($delay / 1_000_000 + 2, $elapsed);
            self::assertFileDoesNotExist($directory.'/remote-second');
            self::assertSame(2, (int) DB::table('downstream_oauth_credential_metadata')->value('generation'));
            self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
            if (getenv('MGW_RACE_REPORT') === '1') {
                $metrics = file_get_contents($directory.'/metrics-second');
                fwrite(STDERR, 'WP reader recovery='.(int) $recovery." delay_us=$delay ".trim((string) $metrics)."\n");
            }
        } finally {
            touch($directory.'/release');
            foreach ($processes as $worker) {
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

    /** @return array<string,array{bool}> */
    public static function lateFailureOrders(): array
    {
        return [
            'late initial rejection while recovery is settling' => [false],
            'terminal recovery followed by late initial ambiguity' => [true],
        ];
    }

    #[DataProvider('lateFailureOrders')]
    public function test_late_initial_failure_cannot_replace_current_recovery_evidence(bool $rejectRecovery): void
    {
        $directory = storage_path('framework/testing/wp-attempt-order-'.bin2hex(random_bytes(8)));
        if (! mkdir($directory, 0700, true)) {
            throw new RuntimeException('Cannot create refresh settlement barrier directory.');
        }
        $workers = [];
        try {
            DB::table('operational_settings')->update(['wp_request_timeout_seconds' => 20]);
            $workers['first'] = $this->startWorker($directory, $rejectRecovery ? 'lose-refresh' : 'reject-refresh', 'first', true);
            $this->waitFor($directory.'/remote-first');
            $original = DB::table('downstream_oauth_refresh_intents')->sole();
            self::assertSame(1, (int) $original->attempts);

            // Advance only this isolated journal's first claim age. Both
            // fake issuer responses are still independently held. The real
            // service must admit and dispatch the one allowed recovery.
            $originalAge = now()->subSeconds(30);
            DB::table('downstream_oauth_refresh_intents')->where('id', $original->id)
                ->update(['created_at' => $originalAge, 'updated_at' => $originalAge]);
            $workers['recovery'] = $this->startWorker($directory, $rejectRecovery ? 'reject-refresh' : 'refresh', 'recovery', true);
            $this->waitFor($directory.'/remote-recovery');
            $claim = (array) DB::table('downstream_oauth_refresh_intents')->sole();
            self::assertSame(2, (int) $claim['attempts']);
            self::assertSame($original->id, $claim['id']);
            self::assertNotSame($claim['created_at'], $claim['updated_at']);
            // Distinguish actual claim from a later failure timestamp even
            // with the database's whole-second precision.
            sleep(1);

            if ($rejectRecovery) {
                touch($directory.'/release-recovery');
                self::assertSame(['status' => 'blocked', 'reason' => 'refresh_rejected'],
                    $this->completeWorker($workers['recovery']));
                // Terminal denial retires only delayed recovery authority.
                self::assertNotNull($claim['wp_operation_id']);
                $claim['wp_operation_id'] = null;
                self::assertSame($claim, (array) DB::table('downstream_oauth_refresh_intents')->sole());
                self::assertSame('refresh_rejected', Target::query()->firstOrFail()->last_error_code);
            }
            $before = Target::query()->firstOrFail()->only(['connection_state', 'last_error_code', 'last_failure_code', 'last_failure_at']);
            touch($directory.'/release-first');
            self::assertSame(['status' => 'blocked', 'reason' => $rejectRecovery ? 'refresh_ambiguous' : 'refresh_rejected'],
                $this->completeWorker($workers['first']));
            self::assertSame($claim, (array) DB::table('downstream_oauth_refresh_intents')->sole());
            self::assertEquals($before, Target::query()->firstOrFail()->only(array_keys($before)));
            self::assertSame(1, (int) DB::table('downstream_oauth_credential_metadata')->value('generation'));

            $workers['reader'] = $this->startWorker($directory, 'routing', 'reader', false);
            if ($rejectRecovery) {
                $began = hrtime(true);
                self::assertSame(['status' => 'blocked', 'reason' => 'refresh_pending'],
                    $this->completeWorker($workers['reader']));
                self::assertLessThan(2_000_000_000, hrtime(true) - $began);
                self::assertFileDoesNotExist($directory.'/waiting-reader');
                self::assertSame($claim, (array) DB::table('downstream_oauth_refresh_intents')->sole());
                self::assertSame('refresh_rejected', Target::query()->firstOrFail()->last_error_code);
            } else {
                $this->waitFor($directory.'/waiting-reader');
                touch($directory.'/release-recovery');
                self::assertSame(['status' => 'ok', 'result' => 'race-rotated-access'],
                    $this->completeWorker($workers['recovery']));
                self::assertSame(['status' => 'ok', 'result' => 'race-rotated-access'],
                    $this->completeWorker($workers['reader']));
                self::assertSame(2, (int) DB::table('downstream_oauth_credential_metadata')->value('generation'));
                self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
            }
            self::assertFileDoesNotExist($directory.'/remote-reader');
            self::assertCount(2, glob($directory.'/remote-*') ?: []);
        } finally {
            touch($directory.'/release');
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

    /** @return array{process: resource|false, pipes: array<int,resource>} */
    private function startWorker(string $directory, string $action, string $id, bool $holdRemote): array
    {
        $pipes = [];
        $process = proc_open([
            PHP_BINARY,
            base_path('tests/Support/wp_target_concurrent_action.php'),
            $action, $directory, $id, $holdRemote ? 'yes' : 'no',
        ], [
            0 => ['file', '/dev/null', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ], $pipes, base_path());
        if (! is_resource($process)) {
            throw new RuntimeException('Could not launch WP concurrency worker.');
        }

        return ['process' => $process, 'pipes' => $pipes];
    }

    /** @param array{process: resource|false,pipes: array<int,resource>} $worker
     * @return array{status:string,reason?:string,result?:string}
     */
    private function completeWorker(array &$worker): array
    {
        $stdout = stream_get_contents($worker['pipes'][1]);
        $stderr = stream_get_contents($worker['pipes'][2]);
        fclose($worker['pipes'][1]);
        fclose($worker['pipes'][2]);
        $worker['pipes'] = [];
        $exit = proc_close($worker['process']);
        $worker['process'] = false;
        self::assertSame(0, $exit, trim((string) $stderr));
        $result = json_decode((string) $stdout, true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($result);

        return $result;
    }

    private function waitFor(string $path): void
    {
        $deadline = microtime(true) + 10;
        while (! is_file($path)) {
            if (microtime(true) >= $deadline) {
                throw new RuntimeException('Timed out waiting for independent WordPress worker.');
            }
            usleep(10000);
        }
    }

    private function createExpiredCredential(): void
    {
        $base = 'https://race.example.test';
        $resource = $base.'/wp-json/wp-ai-bridge/v1/mcp';
        $client = app(GatewayBridgeClientIdentity::class)->clientId();

        $target = Target::query()->create([
            'target_id' => 'race',
            'display_name' => 'Isolated WP Race',
            'connector_type' => 'wp_ai_bridge',
            'connection_state' => 'connected',
            'connected_at' => now(),
        ]);
        WpAiBridgeTargetConfig::query()->create([
            'target_record_id' => $target->getKey(),
            'base_url' => $base,
            'base_url_hash' => hash('sha256', $base),
            'mcp_resource_url' => $resource,
            'oauth_issuer_url' => $base,
            'oauth_authorization_url' => $base.'/wp-ai-bridge/oauth/authorize',
            'oauth_token_url' => $base.'/wp-json/wp-ai-bridge/v1/oauth/token',
            'oauth_revocation_url' => $base.'/wp-json/wp-ai-bridge/v1/oauth/revoke',
        ]);
        $credential = TargetCredential::query()->create([
            'target_record_id' => $target->getKey(),
            'connector_type' => 'wp_ai_bridge',
            'purpose' => 'wordpress_oauth',
            'encrypted_payload' => app(WpAiBridgeTargetVault::class)->sealCredential(
                $target, $client, $resource, 'race-old-access', 'race-old-refresh',
                now()->subMinute(), ['mcp:use', 'offline_access'],
            ),
        ]);
        DB::table('downstream_oauth_credential_metadata')->insert([
            'credential_id' => $credential->getKey(),
            'client_id' => $client,
            'resource_url' => $resource,
            'binding_hash' => hash('sha256',
                $target->getKey()."\0".$target->target_id."\0".$client."\0".$resource,
            ),
            'access_expires_at' => now()->subMinute(),
            'refresh_expires_at' => now()->addHours(2),
            'refresh_due_at' => now()->subMinute(),
            'generation' => 1,
        ]);
    }
}
