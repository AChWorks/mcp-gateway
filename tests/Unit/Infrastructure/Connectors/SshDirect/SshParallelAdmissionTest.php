<?php

namespace Tests\Unit\Infrastructure\Connectors\SshDirect;

use App\Infrastructure\Connectors\SshDirect\SshCommandAdmission;
use App\Support\AtomicFileRateLimiter;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

final class SshParallelAdmissionTest extends TestCase
{
    /** @return array<string,array{bool}> */
    public static function workerOutcomes(): array
    {
        return ['normal completion' => [false], 'worker termination' => [true]];
    }

    #[DataProvider('workerOutcomes')]
    public function test_independent_same_target_commands_overlap_across_processes(bool $terminate): void
    {
        if (! function_exists('pcntl_fork')) {
            $this->markTestSkipped('Multi-process admission proof requires pcntl.');
        }

        if ($terminate && ! function_exists('posix_kill')) {
            $this->markTestSkipped('posix_kill is required for worker termination validation.');
        }

        $directory = sys_get_temp_dir().'/ssh-parallel-'.Str::random(16);
        File::ensureDirectoryExists($directory);
        $previousFile = config('cache.stores.file');
        $previousDefault = config('cache.default');
        $previousLimiter = RateLimiter::getFacadeRoot();
        $pid = null;

        try {
            config()->set('cache.stores.file.path', $directory.'/cache');
            config()->set('cache.stores.file.lock_path', $directory.'/cache');
            config()->set('cache.default', 'file');
            Cache::purge('file');
            RateLimiter::swap(new AtomicFileRateLimiter(Cache::store('file')));
            $admission = app(SshCommandAdmission::class);
            $target = 'parallel-fixture';
            $pid = pcntl_fork();
            self::assertNotSame(-1, $pid);
            if ($pid === 0) {
                try {
                    $admission->run($target, static function () use ($directory): void {
                        touch($directory.'/entered');
                        $deadline = hrtime(true) + 10_000_000_000;
                        while (! is_file($directory.'/release') && hrtime(true) < $deadline) {
                            usleep(10000);
                        }
                        if (! is_file($directory.'/release')) {
                            exit(2);
                        }
                    });
                    exit(0);
                } catch (\Throwable) {
                    exit(1);
                }
            }

            $deadline = hrtime(true) + 5_000_000_000;
            while (! is_file($directory.'/entered') && hrtime(true) < $deadline) {
                usleep(10000);
            }
            self::assertFileExists($directory.'/entered');
            self::assertSame('overlap', $admission->run($target, static fn () => 'overlap'));
            self::assertSame(2, RateLimiter::attempts('ssh-command:'.hash('sha256', $target).':rate'));
            self::assertSame(0, pcntl_waitpid($pid, $status, WNOHANG), 'First command must still be active.');
            if ($terminate) {
                self::assertTrue(posix_kill($pid, SIGKILL));
                self::assertSame($pid, pcntl_waitpid($pid, $status));
                $pid = null;
                self::assertTrue(pcntl_wifsignaled($status));
                self::assertSame(SIGKILL, pcntl_wtermsig($status));
                self::assertSame('after-worker-loss', $admission->run($target, static fn () => 'after-worker-loss'));
                self::assertSame(3, RateLimiter::attempts('ssh-command:'.hash('sha256', $target).':rate'));
            }
        } finally {
            if (is_int($pid) && $pid > 0) {
                touch($directory.'/release');
                pcntl_waitpid($pid, $status);
            }
            config()->set('cache.stores.file', $previousFile);
            config()->set('cache.default', $previousDefault);
            Cache::purge('file');
            RateLimiter::swap($previousLimiter);
            File::deleteDirectory($directory);
        }
        if (! $terminate) {
            self::assertTrue(pcntl_wifexited($status));
            self::assertSame(0, pcntl_wexitstatus($status));
        }
    }
}
