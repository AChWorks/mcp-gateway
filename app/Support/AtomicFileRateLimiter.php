<?php

namespace App\Support;

use Illuminate\Cache\FileStore;
use Illuminate\Cache\RateLimiter;
use Illuminate\Contracts\Cache\LockProvider;
use RuntimeException;

/**
 * Laravel's FileStore::increment() is a get/put pair, so concurrent workers
 * can discard each other's hits. Keep the normal Laravel limiter semantics
 * while serializing only updates to the same counter on the default file cache.
 *
 * Other cache drivers retain Laravel's native counter implementation.
 */
final class AtomicFileRateLimiter extends RateLimiter
{
    public function increment($key, $decaySeconds = 60, $amount = 1)
    {
        $store = $this->cache->getStore();
        if (! $store instanceof FileStore) {
            return parent::increment($key, $decaySeconds, $amount);
        }

        // A per-counter lock avoids global serialization across users/clients.
        // If acquisition times out, fail closed rather than permit an uncounted
        // request; do not silently fall back to the racy native increment.
        $lockName = $this->counterLockName($key);

        return $store->lock($lockName, 5)->block(3, function () use ($key, $decaySeconds, $amount): int {
            return parent::increment($key, $decaySeconds, $amount);
        });
    }

    /**
     * Atomically reserve a hit in an existing fixed window, without holding
     * the counter lock during the operation it admits. Null means admitted;
     * a nonnegative integer is the observed remaining retry window.
     */
    public function reserve(string $key, int $limit, int $decaySeconds): ?int
    {
        $store = $this->cache->getStore();
        if (! $store instanceof LockProvider) {
            throw new RuntimeException('The rate cache cannot coordinate concurrent admission.');
        }

        // Reuse the same counter lock as file-backed increments. Do not
        // nest increment()'s lock or hold a lock across network I/O.
        return $store->lock($this->counterLockName($key), 5)->block(3, function () use ($key, $limit, $decaySeconds): ?int {
            if ($this->tooManyAttempts($key, $limit)) {
                return $this->availableIn($key);
            }

            // A failed increment must not admit an uncounted operation.
            $hits = parent::increment($key, $decaySeconds);
            if ($hits < 1) {
                throw new RuntimeException('The rate cache did not reserve an operation.');
            }

            // A concurrent native counter writer must not grant an
            // additional operation if the returned count exceeds the policy.
            return $hits > $limit ? $this->availableIn($key) : null;
        });
    }

    private function counterLockName(string $key): string
    {
        return 'gateway:rate-increment:'.hash('sha256', $this->cleanRateLimiterKey($key));
    }
}
