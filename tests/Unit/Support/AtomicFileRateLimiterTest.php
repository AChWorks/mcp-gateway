<?php

namespace Tests\Unit\Support;

use App\Support\AtomicFileRateLimiter;
use Illuminate\Cache\FileStore;
use Illuminate\Cache\RateLimiter;
use Illuminate\Cache\Repository;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Str;
use Tests\TestCase;

final class AtomicFileRateLimiterTest extends TestCase
{
    public function test_file_counter_crossing_expiry_during_read_never_carries_an_old_hit(): void
    {
        $directory = sys_get_temp_dir().'/rate-boundary-'.Str::random(16);
        $this->freezeSecond();
        $store = new ExpiryBoundaryFileStore(new Filesystem, $directory);
        $limiter = new AtomicFileRateLimiter(new Repository($store));
        $key = 'synthetic-counter';

        try {
            self::assertSame(1, $limiter->hit($key, 1));
            $store->advanceDuringCounterRead = $key;
            self::assertSame(1, $limiter->hit($key, 1), 'The next window must not inherit a hit from the expired one.');
            self::assertNull($store->advanceDuringCounterRead, 'The controlled expiry boundary must actually occur.');
            self::assertSame(1, $limiter->availableIn($key));
            self::assertSame(1, $limiter->attempts($key));
            self::assertSame(2, $limiter->hit($key, 1));
            self::assertTrue($limiter->tooManyAttempts($key, 2));
            self::assertNotSame('9999999999', substr((string) file_get_contents($store->path($key)), 0, 10));

            $this->travel(1)->seconds();
            self::assertSame(0, $limiter->attempts($key));
            self::assertFalse($limiter->tooManyAttempts($key, 2));
            self::assertSame(1, $limiter->hit($key, 1));
        } finally {
            $this->travelBack();
            File::deleteDirectory($directory);
        }
    }

    public function test_ordinary_file_hits_obey_the_logical_window_despite_physical_expiry_skew(): void
    {
        $directory = sys_get_temp_dir().'/rate-window-'.Str::random(16);
        $this->freezeSecond();
        $store = new FileStore(new Filesystem, $directory);
        $limiter = new AtomicFileRateLimiter(new Repository($store));
        $key = 'synthetic-old-counter';

        try {
            // A retained legacy count remains chargeable while its logical
            // timer is live; it must not be carried into the next window.
            $end = now()->timestamp + 60;
            self::assertTrue($store->forever($key, 3));
            self::assertTrue($store->put($key.':timer', $end, 61));
            $this->travel(23)->seconds();
            self::assertSame(4, $limiter->hit($key, 60));
            self::assertSame($end, $store->get($key.':timer'));
            self::assertSame(37, $limiter->availableIn($key));
            self::assertTrue($limiter->tooManyAttempts($key, 4));
            $this->travel(37)->seconds();
            self::assertSame(0, $limiter->attempts($key));
            self::assertFalse($limiter->tooManyAttempts($key, 1));
            self::assertSame(1, $limiter->hit($key, 60));
            self::assertSame(now()->timestamp + 60, $store->get($key.':timer'));
            self::assertSame(2, $limiter->hit($key, 60));
            self::assertTrue($limiter->tooManyAttempts($key, 2));
        } finally {
            $this->travelBack();
            File::deleteDirectory($directory);
        }
    }

    public function test_concurrent_file_cache_attempts_are_all_accounted_for(): void
    {
        if (! function_exists('pcntl_fork') || ! function_exists('pcntl_waitpid')) {
            $this->markTestSkipped('pcntl is required for multi-process rate-limit validation.');
        }

        $directory = sys_get_temp_dir().'/oauth-file-rate-limit-'.Str::random(16);
        File::ensureDirectoryExists($directory);

        $previousFile = config('cache.stores.file');
        $children = [];

        try {
            config()->set('cache.stores.file.path', $directory);
            config()->set('cache.stores.file.lock_path', $directory);
            Cache::purge('file');

            $limiter = new AtomicFileRateLimiter(Cache::store('file'));
            $key = 'test:client:profile:bucket';
            for ($i = 0; $i < 6; $i++) {
                $pid = pcntl_fork();
                if ($pid === -1) {
                    self::fail('Unable to fork a rate-limit test worker.');
                }
                if ($pid === 0) {
                    for ($j = 0; $j < 20; $j++) {
                        $limiter->hit($key, 60);
                    }

                    exit(0);
                }

                $children[] = $pid;
            }

            foreach ($children as $pid) {
                self::assertSame($pid, pcntl_waitpid($pid, $status));
                self::assertTrue(pcntl_wifexited($status));
                self::assertSame(0, pcntl_wexitstatus($status));
            }
            $children = [];
            self::assertSame(120, $limiter->attempts($key));
        } finally {
            foreach ($children as $pid) {
                if (function_exists('posix_kill')) {
                    posix_kill($pid, SIGTERM);
                }
                pcntl_waitpid($pid, $status);
            }

            config()->set('cache.stores.file', $previousFile);
            Cache::purge('file');
            File::deleteDirectory($directory);
        }
    }

    public function test_parallel_reservations_grant_exactly_the_existing_budget(): void
    {
        if (! function_exists('pcntl_fork') || ! function_exists('pcntl_waitpid')) {
            $this->markTestSkipped('pcntl is required for multi-process rate-limit validation.');
        }

        $directory = sys_get_temp_dir().'/ssh-rate-reservation-'.Str::random(16);
        File::ensureDirectoryExists($directory);
        $previousFile = config('cache.stores.file');
        $children = [];

        try {
            config()->set('cache.stores.file.path', $directory);
            config()->set('cache.stores.file.lock_path', $directory);
            Cache::purge('file');

            $limiter = new AtomicFileRateLimiter(Cache::store('file'));
            $key = 'ssh:target:reservation';
            for ($i = 0; $i < 6; $i++) {
                $pid = pcntl_fork();
                self::assertNotSame(-1, $pid);
                if ($pid === 0) {
                    try {
                        $granted = 0;
                        for ($j = 0; $j < 4; $j++) {
                            $retry = $limiter->reserve($key, 7, 60);
                            if ($retry === null) {
                                $granted++;
                            } elseif ($retry < 1 || $retry > 60) {
                                exit(10);
                            }
                        }
                        exit($granted);
                    } catch (\Throwable) {
                        exit(11);
                    }
                }
                $children[$pid] = $pid;
            }

            $granted = 0;
            foreach ($children as $pid) {
                self::assertSame($pid, pcntl_waitpid($pid, $status));
                unset($children[$pid]);
                self::assertTrue(pcntl_wifexited($status));
                self::assertLessThanOrEqual(4, pcntl_wexitstatus($status));
                $granted += pcntl_wexitstatus($status);
            }
            self::assertSame(7, $granted);
            self::assertSame(7, $limiter->attempts($key));
            self::assertNotNull($limiter->reserve($key, 7, 60));
            self::assertNull($limiter->reserve($key, 8, 60));
            self::assertSame(8, $limiter->attempts($key));
            self::assertNull($limiter->reserve($key.':other-target', 7, 60));
        } finally {
            foreach ($children as $pid) {
                if (function_exists('posix_kill')) {
                    posix_kill($pid, SIGTERM);
                }
                pcntl_waitpid($pid, $status);
            }
            config()->set('cache.stores.file', $previousFile);
            Cache::purge('file');
            File::deleteDirectory($directory);
        }
    }

    public function test_compound_and_ordinary_reservations_share_exact_file_cache_counters(): void
    {
        if (! function_exists('pcntl_fork') || ! function_exists('pcntl_waitpid')) {
            $this->markTestSkipped('pcntl is required for multi-process rate-limit validation.');
        }

        $directory = sys_get_temp_dir().'/ssh-paired-reservation-'.Str::random(16);
        File::ensureDirectoryExists($directory);
        $previousFile = config('cache.stores.file');
        $children = [];
        $command = 'ssh-command:pair-test:rate';
        $file = 'ssh-file:pair-test:rate';
        $cases = [
            [$command => 7, $file => 9],
            [$file => 9, $command => 7],
            [$command => 7],
            [$file => 9],
            [$command => 7],
            [$file => 9],
        ];

        try {
            config()->set('cache.stores.file.path', $directory);
            config()->set('cache.stores.file.lock_path', $directory);
            Cache::purge('file');
            $limiter = new AtomicFileRateLimiter(Cache::store('file'));
            foreach ($cases as $limits) {
                $pid = pcntl_fork();
                self::assertNotSame(-1, $pid);
                if ($pid === 0) {
                    try {
                        $granted = 0;
                        for ($j = 0; $j < 5; $j++) {
                            if ($limiter->reserveMany($limits, 60) === null) {
                                $granted++;
                            }
                        }
                        exit($granted);
                    } catch (\Throwable) {
                        exit(11);
                    }
                }
                $children[$pid] = $limits;
            }
            $commandGrants = $fileGrants = 0;
            foreach ($children as $pid => $limits) {
                self::assertSame($pid, pcntl_waitpid($pid, $status));
                unset($children[$pid]);
                self::assertTrue(pcntl_wifexited($status));
                $granted = pcntl_wexitstatus($status);
                self::assertLessThanOrEqual(5, $granted);
                if (isset($limits[$command])) {
                    $commandGrants += $granted;
                }
                if (isset($limits[$file])) {
                    $fileGrants += $granted;
                }
            }
            self::assertSame(7, $commandGrants);
            self::assertSame(9, $fileGrants);
            self::assertSame($commandGrants, $limiter->attempts($command));
            self::assertSame($fileGrants, $limiter->attempts($file));
        } finally {
            foreach (array_keys($children) as $pid) {
                if (function_exists('posix_kill')) {
                    posix_kill($pid, SIGTERM);
                }
                pcntl_waitpid($pid, $status);
            }
            config()->set('cache.stores.file', $previousFile);
            Cache::purge('file');
            File::deleteDirectory($directory);
        }
    }

    public function test_file_lock_timeout_denies_hit_without_unprotected_fallback(): void
    {
        $directory = sys_get_temp_dir().'/oauth-file-rate-lock-timeout-'.Str::random(16);
        File::ensureDirectoryExists($directory);
        $previousFile = config('cache.stores.file');

        try {
            config()->set('cache.stores.file.path', $directory);
            config()->set('cache.stores.file.lock_path', $directory);
            Cache::purge('file');

            $store = Cache::store('file');
            $limiter = new AtomicFileRateLimiter($store);
            $key = 'uncontended-safe-identity';
            $heldLock = $store->getStore()->lock('gateway:rate-increment:'.hash('sha256', $key), 10);
            self::assertTrue($heldLock->get());

            try {
                try {
                    $limiter->hit($key, 60);
                    self::fail('Counter update bypassed an unavailable file lock.');
                } catch (LockTimeoutException) {
                    self::assertSame(0, $limiter->attempts($key));
                }
            } finally {
                $heldLock->release();
            }

            self::assertSame(1, $limiter->hit($key, 60));
        } finally {
            config()->set('cache.stores.file', $previousFile);
            Cache::purge('file');
            File::deleteDirectory($directory);
        }
    }

    public function test_compound_lock_timeout_preserves_both_counters_and_releases_acquired_lane(): void
    {
        $directory = sys_get_temp_dir().'/ssh-paired-lock-timeout-'.Str::random(16);
        File::ensureDirectoryExists($directory);
        $previousFile = config('cache.stores.file');

        try {
            config()->set('cache.stores.file.path', $directory);
            config()->set('cache.stores.file.lock_path', $directory);
            Cache::purge('file');

            $store = Cache::store('file');
            $limiter = new AtomicFileRateLimiter($store);
            $command = 'ssh-command:pair-timeout:rate';
            $file = 'ssh-file:pair-timeout:rate';
            self::assertNull($limiter->reserveMany([$command => 3, $file => 3], 60));
            $heldLock = $store->getStore()->lock('gateway:rate-increment:'.hash('sha256', $file), 10);
            self::assertTrue($heldLock->get());

            try {
                try {
                    $limiter->reserveMany([$file => 3, $command => 3], 60);
                    self::fail('Compound admission bypassed an unavailable lane.');
                } catch (LockTimeoutException) {
                    self::assertSame(1, $limiter->attempts($command));
                    self::assertSame(1, $limiter->attempts($file));
                }

                // The available lane must not retain the failed pair's lock,
                // and an independent reservation can still make progress.
                self::assertNull($limiter->reserve($command, 3, 60));
                self::assertSame(2, $limiter->attempts($command));
                self::assertSame(1, $limiter->attempts($file));
            } finally {
                $heldLock->release();
            }

            self::assertNull($limiter->reserveMany([$command => 3, $file => 3], 60));
            self::assertSame(3, $limiter->attempts($command));
            self::assertSame(2, $limiter->attempts($file));
        } finally {
            config()->set('cache.stores.file', $previousFile);
            Cache::purge('file');
            File::deleteDirectory($directory);
        }
    }

    public function test_non_file_cache_driver_keeps_native_rate_limiter_behavior(): void
    {
        self::assertInstanceOf(AtomicFileRateLimiter::class, app(RateLimiter::class));

        $limiter = new AtomicFileRateLimiter(Cache::store('array'));
        $key = 'test:native:'.Str::random(16);

        self::assertSame(1, $limiter->hit($key, 60));
        self::assertSame(2, $limiter->hit($key, 60));
        self::assertTrue($limiter->tooManyAttempts($key, 2));
        $limiter->clear($key);
        self::assertSame(0, $limiter->attempts($key));
    }
}

/** Shift the clock between the real FileStore expiry check and TTL calculation. */
final class ExpiryBoundaryFileStore extends FileStore
{
    public ?string $advanceDuringCounterRead = null;

    private ?string $readingKey = null;

    protected function getPayload($key)
    {
        $this->readingKey = $key;
        try {
            return parent::getPayload($key);
        } finally {
            $this->readingKey = null;
        }
    }

    protected function unserialize($value)
    {
        $decoded = parent::unserialize($value);
        if ($this->advanceDuringCounterRead !== null && $this->advanceDuringCounterRead === $this->readingKey) {
            $this->advanceDuringCounterRead = null;
            Carbon::setTestNow(Carbon::now()->addSecond());
        }

        return $decoded;
    }
}
