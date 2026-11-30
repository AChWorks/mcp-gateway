<?php

namespace Tests\Unit\Support;

use App\Infrastructure\Activity\RoutineActivityBudget;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Str;
use Tests\TestCase;

final class RoutineActivityBudgetTest extends TestCase
{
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
            $this->travel(61)->minutes();
            self::assertSame('reserved', RoutineActivityBudget::reserve('auth', hash('sha256', 'new')));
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
