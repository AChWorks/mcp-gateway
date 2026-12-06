<?php

namespace Tests\Unit\Infrastructure\Connectors\SshDirect;

use App\Application\Targets\SshFileRuntime;
use App\Application\Targets\SshTargetConnectionException;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\SshDirect\SshFileAdmission;
use App\Models\User;
use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\FileStore;
use Illuminate\Cache\Repository;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Str;
use RuntimeException;
use Symfony\Component\Process\Process;
use Tests\TestCase;

final class SshFileAdmissionTest extends TestCase
{
    public function test_rate_and_target_isolation(): void
    {
        $service = app(SshFileAdmission::class);
        $id = Str::random(24);
        for ($i = 0; $i < 30; $i++) {
            self::assertSame('ok', $service->run($id, static fn (): string => 'ok'));
        }
        try {
            $service->run($id, static fn (): string => 'unexpected');
            self::fail('Expected rate_limited');
        } catch (SshTargetConnectionException $exception) {
            self::assertSame('rate_limited', $exception->reason);
        }
        self::assertSame('other', $service->run(Str::random(24), static fn (): string => 'other'));
    }

    public function test_replacement_lease_covers_original_deadline_without_changing_short_operations(): void
    {
        $service = app(SshFileAdmission::class);
        foreach ([55 => 90, 56 => 146, 3600 => 3690] as $seconds => $expected) {
            $id = Str::random(24);
            $key = 'ssh-file:'.hash('sha256', $id).':lease';
            $lease = $service->acquireReplacement($id, hrtime(true) + $seconds * 1_000_000_000);
            try {
                $locks = Cache::getStore()->locks;
                self::assertArrayHasKey($key, $locks);
                self::assertEqualsWithDelta($expected, now()->diffInSeconds($locks[$key]['expiresAt']), 2);
            } finally {
                $service->releaseReplacement($lease);
            }
        }
        try {
            $service->run('too-long', static fn (): string => 'wrong',
                hrtime(true) + 3601 * 1_000_000_000);
            self::fail('SFTP lock must reject out-of-policy deadlines.');
        } catch (SshTargetConnectionException $exception) {
            self::assertSame('invalid_input', $exception->reason);
        }
    }

    public function test_stream_primitive_accepts_exact_3600_seconds_but_rejects_larger_budgets(): void
    {
        $reflection = new \ReflectionClass(SshFileRuntime::class);
        $runtime = $reflection->newInstanceWithoutConstructor();
        $validate = $reflection->getMethod('validateStreamDeadline');
        $validate->invoke($runtime, 3600);
        try {
            $validate->invoke($runtime, 3601);
            self::fail('A stream must reject over-policy budgets before SFTP.');
        } catch (SshTargetConnectionException $exception) {
            self::assertSame('invalid_input', $exception->reason);
        }
    }

    public function test_upload_stream_honors_an_already_expired_whole_file_deadline_before_remote_effects(): void
    {
        // No network fixture required: an expired ingress deadline must fail
        // before connector/credential inspection, not reset for SFTP staging.
        $runtime = (new \ReflectionClass(SshFileRuntime::class))->newInstanceWithoutConstructor();
        $source = fopen('php://temp', 'w+b');
        self::assertIsResource($source);
        try {
            $runtime->uploadFromStream(
                new User, new Target, '/tmp/destination.bin', $source,
                0, hash('sha256', ''), 65536, 3600, '/tmp/private',
                overallDeadlineNs: hrtime(true) - 1,
            );
            self::fail('An expired whole-file deadline must not restart at SFTP dispatch.');
        } catch (SshTargetConnectionException $exception) {
            self::assertSame('transfer_timed_out', $exception->reason);
        } finally {
            fclose($source);
        }
    }

    public function test_publication_coordination_never_blocks_rate_admission_and_uses_original_deadline(): void
    {
        $service = app(SshFileAdmission::class);
        $id = Str::random(24);
        $holder = $service->acquireReplacement($id, hrtime(true) + 30_000_000_000);
        try {
            self::assertSame('independent', $service->run($id, static fn (): string => 'independent'));
            $other = $service->acquireReplacement($id.'-other', hrtime(true) + 30_000_000_000);
            $service->releaseReplacement($other);
            $started = hrtime(true);
            try {
                $service->acquireReplacement($id, $started + 30_000_000);
                self::fail('Another replacement must not enter publication.');
            } catch (SshTargetConnectionException $exception) {
                self::assertSame('transfer_timed_out', $exception->reason);
                self::assertSame('prepublication', $exception->diagnostics['failure_stage']);
                self::assertFalse($exception->diagnostics['request_not_sent']);
                self::assertFalse($exception->diagnostics['retry_safe']);
                self::assertFalse($exception->diagnostics['publication_attempted']);
            }
            self::assertLessThan(500_000_000, hrtime(true) - $started);
            $service->confirmReplacement($holder);
        } finally {
            $service->releaseReplacement($holder);
        }
        $next = $service->acquireReplacement($id, hrtime(true) + 30_000_000_000);
        $service->confirmReplacement($next);
        $service->releaseReplacement($next);
    }

    public function test_independent_workers_wait_for_the_same_file_cache_publication_lease(): void
    {
        $files = new Filesystem;
        $directory = sys_get_temp_dir().'/gateway-publication-'.Str::random(24);
        $files->makeDirectory($directory, 0700);
        $id = Str::random(24);
        $key = 'ssh-file:'.hash('sha256', $id).':lease';
        $child = new Process([PHP_BINARY, '-r', <<<'PHP'
            require $argv[1];
            $store = new Illuminate\Cache\FileStore(new Illuminate\Filesystem\Filesystem, $argv[2]);
            $lock = $store->lock($argv[3], 20);
            if (!$lock->get()) { exit(2); }
            echo "held\n";
            flush();
            while (!is_file($argv[2].'/release')) { usleep(10000); }
            usleep(250000);
            if (!$lock->release()) { exit(3); }
            PHP, base_path('vendor/autoload.php'), $directory, $key], timeout: 15);
        Cache::swap(new Repository(new FileStore($files, $directory)));
        $service = app(SshFileAdmission::class);
        try {
            $child->start();
            self::assertTrue($child->waitUntil(static fn ($type, $output): bool => str_contains($output, 'held')));
            self::assertSame('staging-admitted', $service->run($id, static fn (): string => 'staging-admitted'));
            try {
                $service->acquireReplacement($id, hrtime(true) + 50_000_000);
                self::fail('Another process owns this Target publication lease.');
            } catch (SshTargetConnectionException $exception) {
                self::assertSame('transfer_timed_out', $exception->reason);
            }
            $files->put($directory.'/release', '');
            $lease = $service->acquireReplacement($id, hrtime(true) + 5_000_000_000);
            try {
                $service->confirmReplacement($lease);
                self::assertSame(0, $child->wait(), $child->getErrorOutput());
            } finally {
                $service->releaseReplacement($lease);
            }
        } finally {
            $child->stop();
            $files->deleteDirectory($directory);
        }
    }

    public function test_lost_publication_lease_cannot_authorize_effect_or_release_its_successor(): void
    {
        $service = app(SshFileAdmission::class);
        $id = Str::random(24);
        $old = $service->acquireReplacement($id, hrtime(true) + 1_000_000_000);
        $this->travel(91)->seconds();
        $current = $service->acquireReplacement($id, hrtime(true) + 1_000_000_000);
        try {
            try {
                $service->confirmReplacement($old);
                self::fail('Expired ownership must not authorize a replacement.');
            } catch (SshTargetConnectionException $exception) {
                self::assertSame('admission_unavailable', $exception->reason);
                self::assertFalse($exception->diagnostics['publication_attempted']);
                self::assertFalse($exception->diagnostics['retry_safe']);
            }
            $service->releaseReplacement($old);
            $service->confirmReplacement($current);
        } finally {
            $service->releaseReplacement($current);
            $this->travelBack();
        }
    }

    public function test_publication_backend_failure_is_not_a_pre_dispatch_admission_refusal(): void
    {
        Cache::swap(new Repository(new class extends ArrayStore
        {
            public function lock($name, $seconds = 0, $owner = null)
            {
                throw new RuntimeException('fixture cache unavailable');
            }
        }));
        try {
            app(SshFileAdmission::class)->acquireReplacement('fixture', hrtime(true) + 1_000_000_000);
            self::fail('Unconfirmed lock acquisition must not admit publication.');
        } catch (SshTargetConnectionException $exception) {
            self::assertSame('admission_unavailable', $exception->reason);
            self::assertSame('gateway_admission', $exception->diagnostics['failure_origin']);
            self::assertSame('prepublication', $exception->diagnostics['failure_stage']);
            self::assertFalse($exception->diagnostics['request_not_sent']);
            self::assertFalse($exception->diagnostics['retry_safe']);
        }
    }
}
