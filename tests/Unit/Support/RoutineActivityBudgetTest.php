<?php

namespace Tests\Unit\Support;

use App\Infrastructure\Activity\RoutineActivityBudget;
use Closure;
use Illuminate\Cache\FileStore;
use Illuminate\Cache\Repository;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Str;
use Tests\TestCase;

final class RoutineActivityBudgetTest extends TestCase
{
    public function test_stale_file_cache_read_cannot_erase_new_window_reservation(): void
    {
        $directory = sys_get_temp_dir().'/activity-rollover-'.Str::random(16);
        File::ensureDirectoryExists($directory);
        $previousLimiter = config('cache.limiter');
        // Use Laravel's actual FileStore, pausing only the filesystem read
        // after the shared file lock has been released. No sleeps or race
        // probabilities: the second reservation runs before the first read
        // returns its captured previous-window bytes to getPayload().
        $files = new class extends Filesystem
        {
            public ?string $pausedPath = null;

            public ?Closure $afterRead = null;

            public function get($path, $lock = false)
            {
                $contents = parent::get($path, $lock);
                if ($path === $this->pausedPath && $lock && $this->afterRead !== null) {
                    $resume = $this->afterRead;
                    $this->afterRead = null;
                    $resume();
                }

                return $contents;
            }
        };
        $store = new FileStore($files, $directory);
        Cache::extend('routine-rollover-fixture', static fn () => new Repository($store));
        config()->set('cache.stores.routine-rollover-fixture', ['driver' => 'routine-rollover-fixture']);
        config()->set('cache.limiter', 'routine-rollover-fixture');
        config()->set('activity.max_rows', 384); // One reservation per category/window.
        try {
            $this->travelTo(now()->startOfHour()->addMinutes(59));
            $previous = hash('sha256', 'previous');
            $current = hash('sha256', 'current');
            self::assertSame('reserved', RoutineActivityBudget::reserve('auth', $previous));
            $this->travel(1)->minutes();

            $nested = null;
            $files->pausedPath = $store->path('activity:routine:auth');
            $files->afterRead = static function () use (&$nested, $current): void {
                $nested = RoutineActivityBudget::reserve('auth', $current);
            };

            $outer = RoutineActivityBudget::reserve('auth', $current);
            self::assertSame('reserved', $nested);
            self::assertSame('omitted_routine_repeat', $outer,
                'An earlier file read must not delete a reservation written after that read.');
            self::assertSame('omitted_routine_repeat', RoutineActivityBudget::reserve('auth', $current));
            self::assertSame('omitted_routine_budget', RoutineActivityBudget::reserve('auth', $previous));
            self::assertLessThanOrEqual(2, count(File::allFiles($directory)));
        } finally {
            $this->travelBack();
            config()->set('cache.limiter', $previousLimiter);
            Cache::purge('routine-rollover-fixture');
            File::deleteDirectory($directory);
        }
    }

    public function test_concurrent_file_cache_reservations_are_bounded_and_use_fixed_keys(): void
    {
        if (! function_exists('pcntl_fork') || ! function_exists('pcntl_waitpid')) {
            $this->markTestSkipped('pcntl required for concurrent file cache validation.');
        }

        $directory = sys_get_temp_dir().'/activity-routine-'.Str::random(16);
        File::ensureDirectoryExists($directory);
        $previousFile = config('cache.stores.file');
        $previousLimiter = config('cache.limiter');
        $children = [];
        try {
            config()->set('cache.stores.file.path', $directory);
            config()->set('cache.stores.file.lock_path', $directory);
            config()->set('cache.limiter', 'file');
            config()->set('activity.max_rows', 1536); // Four per category/window.
            Cache::purge('file');
            $this->travelTo(now()->startOfHour()->addMinutes(5));
            // Exercise both concurrent initial reservations and concurrent
            // rollover with the previous window's set still on disk.
            for ($window = 0; $window < 2; $window++) {
                if ($window > 0) {
                    $this->travel(1)->hours();
                }
                for ($i = 0; $i < 4; $i++) {
                    $pid = pcntl_fork();
                    if ($pid === -1) {
                        self::fail('Unable to fork observation fixture.');
                    }
                    if ($pid === 0) {
                        $reserved = 0;
                        for ($j = 0; $j < 20; $j++) {
                            if (RoutineActivityBudget::reserve('auth', hash('sha256', $i.':'.$j)) === 'reserved') {
                                $reserved++;
                            }
                        }
                        exit($reserved);
                    }
                    $children[] = $pid;
                }

                $total = 0;
                foreach ($children as $pid) {
                    self::assertSame($pid, pcntl_waitpid($pid, $status));
                    self::assertTrue(pcntl_wifexited($status));
                    $total += pcntl_wexitstatus($status);
                }
                $children = [];
                self::assertSame(4, $total);
                self::assertSame('omitted_routine_budget', RoutineActivityBudget::reserve('auth', hash('sha256', 'new')));
            }
            self::assertSame('reserved', RoutineActivityBudget::reserve('discovery', hash('sha256', 'discovery')));
            self::assertSame('omitted_routine_repeat', RoutineActivityBudget::reserve('discovery', hash('sha256', 'discovery')));
            // The cache contains only the two category values and their locks,
            // not a file per distinct request signature.
            self::assertLessThanOrEqual(4, count(File::allFiles($directory)));
            $lock = Cache::store('file')->getStore()->lock('activity:routine:protocol:reserve', 5);
            self::assertTrue($lock->get());
            try {
                self::assertSame('omitted_observation_unavailable', RoutineActivityBudget::reserve('protocol', hash('sha256', 'busy')));
            } finally {
                $lock->release();
            }
            self::assertSame('reserved', RoutineActivityBudget::reserve('protocol', hash('sha256', 'busy')));
        } finally {
            foreach ($children as $pid) {
                if (function_exists('posix_kill')) {
                    posix_kill($pid, SIGTERM);
                }
                pcntl_waitpid($pid, $status);
            }
            $this->travelBack();
            config()->set('cache.stores.file', $previousFile);
            config()->set('cache.limiter', $previousLimiter);
            Cache::purge('file');
            File::deleteDirectory($directory);
        }
    }
}
