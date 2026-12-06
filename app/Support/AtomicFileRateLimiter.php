<?php

namespace App\Support;

use Illuminate\Cache\FileStore;
use Illuminate\Cache\RateLimiter;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Support\Carbon;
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

        // The framework's increment() can report a calculated value even
        // when FileStore::put() returned false. Its tooManyAttempts() also
        // resets a counter when the timer is missing. Neither is proof of
        // a persisted reservation. Keep the existing keys and coordinate
        // only this short check/write/readback section.
        $lockName = $this->counterLockName($key);
        $key = $this->cleanRateLimiterKey($key);

        return $store->lock($lockName, 5)->block(3, function () use ($key, $limit, $decaySeconds): ?int {
            $timerKey = $key.':timer';
            $expiresAt = $this->reservationInteger($this->cache->get($timerKey));
            $hits = $this->reservationInteger($this->withoutSerializationOrCompression(fn () => $this->cache->get($key)));

            if ($expiresAt === 0) {
                throw new RuntimeException('The rate cache contains an invalid timer.');
            }
            if ($expiresAt !== null && $expiresAt <= $this->currentTime()) {
                // An explicitly observed expired timer proves that the
                // old window ended, even if physical cache expiry lags.
                // Retire it before add/readback, rather than accepting an
                // old count of 1 as evidence of a newly persisted count.
                if (($hits !== null && ! $this->cache->forget($key))
                    || ! $this->cache->forget($timerKey)) {
                    throw new RuntimeException('The expired rate window could not be retired.');
                }
                $expiresAt = null;
                $hits = null;
            }

            if ($expiresAt === null && $hits === null) {
                $expiresAt = $this->availableAt($decaySeconds);
                $expiry = Carbon::createFromTimestamp($expiresAt);
                // Add, never overwrite, on apparent cache misses. A masked
                // read failure may hide an existing, still-live window.
                if (! $this->cache->add($timerKey, $expiresAt, $expiry)
                    || $this->reservationInteger($this->cache->get($timerKey)) !== $expiresAt
                    || ! $this->withoutSerializationOrCompression(fn () => $this->cache->add($key, 1, $expiry))) {
                    throw new RuntimeException('The rate cache did not initialize a reservation.');
                }
                $hits = 1;
            } else {
                if ($expiresAt === null || $hits === null) {
                    // Never reinterpret half a live window as zero usage.
                    // Leave the surviving key alone so expiry or backend
                    // recovery can resolve the incomplete reservation.
                    throw new RuntimeException('The active rate window is incomplete.');
                }

                if ($hits >= $limit) {
                    return max(0, $expiresAt - $this->currentTime());
                }

                $hits++;
                // Preserve the original absolute deadline, not a fresh
                // decay interval after every operation or settings change.
                $expiry = Carbon::createFromTimestamp($expiresAt);
                if (! $this->withoutSerializationOrCompression(fn () => $this->cache->put($key, $hits, $expiry))) {
                    throw new RuntimeException('The rate cache did not update the reservation.');
                }
            }

            // Even a successful add/put acknowledgement does not by itself
            // establish a readable counter and its matching, live timer.
            if ($this->reservationInteger($this->withoutSerializationOrCompression(fn () => $this->cache->get($key))) !== $hits
                || $this->reservationInteger($this->cache->get($timerKey)) !== $expiresAt
                || $expiresAt <= $this->currentTime()) {
                throw new RuntimeException('The rate reservation could not be confirmed.');
            }

            return null;
        });
    }

    private function reservationInteger(mixed $value): ?int
    {
        if ($value === null) {
            return null;
        }

        // Redis counters can be decimal strings; reject malformed or
        // negative values instead of treating them as an unused window.
        $number = is_int($value) || is_string($value) ? filter_var($value, FILTER_VALIDATE_INT) : false;
        if ($number === false || $number < 0) {
            throw new RuntimeException('The rate cache contains an invalid reservation.');
        }

        return $number;
    }

    private function counterLockName(string $key): string
    {
        return 'gateway:rate-increment:'.hash('sha256', $this->cleanRateLimiterKey($key));
    }
}
