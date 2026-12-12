<?php

namespace App\Support;

use Illuminate\Cache\FileStore;
use Illuminate\Cache\Lock;
use Illuminate\Cache\RateLimiter;
use Illuminate\Contracts\Cache\Lock as LockContract;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Support\Carbon;
use RuntimeException;
use Throwable;

/**
 * Laravel's FileStore::increment() is a get/put pair, so concurrent workers
 * can discard each other's hits. Its remaining-TTL calculation can also
 * cross expiry and persist an old count indefinitely. Keep the framework's
 * fixed-window semantics using the existing logical timer and per-key lock.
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
            $key = $this->cleanRateLimiterKey($key);
            $timerKey = $key.':timer';
            $expiresAt = $this->reservationInteger($this->cache->get($timerKey));
            $hits = (int) parent::attempts($key);

            // Read both entries before choosing the window: a short timer can
            // expire during the counter read. A retained physical count must
            // not become the first count of a new logical window.
            $renew = $expiresAt === null || $expiresAt <= $this->currentTime();
            if ($renew) {
                $expiresAt = $this->availableAt($decaySeconds);
                $hits = 0;
            }
            $hits += $amount;

            // An already expired window needs no persisted hit. Repository
            // put with an absolute expiry cannot pass TTL zero to FileStore
            // (where zero means forever). Do not prolong a live window.
            if ($expiresAt <= $this->currentTime()) {
                return $hits;
            }
            $expiry = Carbon::createFromTimestamp($expiresAt);
            if (! $this->cache->put($key, $hits, $expiry) && $expiresAt > $this->currentTime()) {
                throw new RuntimeException('The rate cache could not persist the counter.');
            }
            // Publish a renewed timer only after replacing the expired count,
            // so a reader cannot see a new window with the previous count.
            if ($renew && $expiresAt > $this->currentTime()
                && ! $this->cache->put($timerKey, $expiresAt, $expiry) && $expiresAt > $this->currentTime()) {
                throw new RuntimeException('The rate cache could not persist the timer.');
            }

            return $hits;
        });
    }

    public function attempts($key)
    {
        if (! $this->cache->getStore() instanceof FileStore) {
            return parent::attempts($key);
        }

        $key = $this->cleanRateLimiterKey($key);
        $expiresAt = $this->reservationInteger($this->cache->get($key.':timer'));
        if ($expiresAt === null || $expiresAt <= $this->currentTime()) {
            return 0;
        }
        $hits = parent::attempts($key);

        // Physical expiry can lag the logical timer by a clock tick. Never
        // report old hits as active, even if the cache files still exist.
        return $expiresAt > $this->currentTime() ? $hits : 0;
    }

    public function tooManyAttempts($key, $maxAttempts)
    {
        if (! $this->cache->getStore() instanceof FileStore) {
            return parent::tooManyAttempts($key, $maxAttempts);
        }

        // The next locked increment renews an expired window. Do not delete
        // a counter outside that lock based on a separate stale timer read.
        return $this->attempts($key) >= $maxAttempts;
    }

    /**
     * Atomically reserve a hit in an existing fixed window, without holding
     * the counter lock during the operation it admits. Null means admitted;
     * a nonnegative integer is the observed remaining retry window.
     */
    public function reserve(string $key, int $limit, int $decaySeconds): ?int
    {
        return $this->reserveMany([$key => $limit], $decaySeconds);
    }

    /**
     * Reserve one hit in each independently metered lane of a compound
     * operation. All required lanes are inspected under the SAME ordered
     * per-counter locks as ordinary admission, before any count changes.
     * Cache writes are not a distributed transaction: on an uncertain or
     * partial write, deny dispatch and preserve every surviving reservation.
     *
     * @param  array<string,int>  $limits
     */
    public function reserveMany(array $limits, int $decaySeconds): ?int
    {
        $store = $this->cache->getStore();
        if (! $store instanceof LockProvider) {
            throw new RuntimeException('The rate cache cannot coordinate concurrent admission.');
        }

        $normalized = [];
        foreach ($limits as $key => $limit) {
            $normalized[$this->cleanRateLimiterKey($key)] = $limit;
        }
        ksort($normalized, SORT_STRING);

        // Preserve the existing short acquisition budget and lease. Do not
        // wait holding one lane while trying to acquire a second lane.
        $deadline = hrtime(true) + 3_000_000_000;
        $fileStore = $store instanceof FileStore;
        $retryDelay = $fileStore ? 5_000 : 250_000;
        while (true) {
            $locks = [];
            try {
                foreach ($normalized as $key => $limit) {
                    $lock = $store->lock($this->counterLockName($key), 5);
                    if (! $lock->get()) {
                        break;
                    }
                    $locks[] = $lock;
                }
                if (count($locks) === count($normalized)) {
                    $this->assertReservationLocks($locks);
                    $windows = [];
                    $retryAfter = null;
                    foreach ($normalized as $key => $limit) {
                        $window = $this->readReservation($key);
                        $windows[$key] = $window;
                        if (! $window['expired'] && $window['expires_at'] !== null && $window['hits'] !== null && $window['hits'] >= $limit) {
                            $retryAfter = max($retryAfter ?? 0, $window['expires_at'] - $this->currentTime(), 0);
                        }
                    }
                    if ($retryAfter !== null) {
                        return $retryAfter;
                    }
                    $confirmed = [];
                    foreach ($windows as $key => $window) {
                        $this->assertReservationLocks($locks);
                        $confirmed[$key] = $this->writeReservation($key, $window, $decaySeconds);
                    }
                    $this->assertReservationLocks($locks);
                    foreach ($confirmed as $key => $window) {
                        $this->confirmReservation($key, $window['hits'], $window['expires_at']);
                    }

                    $this->assertReservationLocks($locks);

                    return null;
                }
            } finally {
                $this->releaseReservationLocks($locks);
            }
            $remaining = $deadline - hrtime(true);
            if ($remaining <= 0) {
                throw new LockTimeoutException;
            }
            // File-backed counter updates are short. Stagger competing
            // workers, backing off to the original polling interval without
            // extending the acquisition budget or spinning on the store.
            $sleep = $fileStore ? random_int(intdiv($retryDelay, 2), $retryDelay) : $retryDelay;
            usleep(min($sleep, max(1, intdiv($remaining, 1000))));
            $retryDelay = min(250_000, $retryDelay * 2);
        }
    }

    /** @param list<LockContract> $locks */
    private function assertReservationLocks(array $locks): void
    {
        foreach ($locks as $lock) {
            if ($lock instanceof Lock && ! $lock->isOwnedByCurrentProcess()) {
                throw new RuntimeException('The rate reservation lock is no longer owned.');
            }
        }
    }

    /** @param list<LockContract> $locks */
    private function releaseReservationLocks(array $locks): void
    {
        $failure = null;
        foreach (array_reverse($locks) as $lock) {
            try {
                // Release only our own lease; never force-unlock another
                // request. Finite expiry permits recovery after a backend loss.
                $lock->release();
            } catch (Throwable $exception) {
                $failure ??= $exception;
            }
        }
        if ($failure !== null) {
            throw $failure;
        }
    }

    /** @return array{hits:?int,expires_at:?int,expired:bool} */
    private function readReservation(string $key): array
    {
        $expiresAt = $this->reservationInteger($this->cache->get($key.':timer'));
        $hits = $this->reservationInteger($this->withoutSerializationOrCompression(fn () => $this->cache->get($key)));
        if ($expiresAt === 0) {
            throw new RuntimeException('The rate cache contains an invalid timer.');
        }
        $expired = $expiresAt !== null && $expiresAt <= $this->currentTime();
        if (! $expired && (($expiresAt === null) !== ($hits === null))) {
            // Never reinterpret half a live window as zero usage.
            throw new RuntimeException('The active rate window is incomplete.');
        }

        return ['hits' => $hits, 'expires_at' => $expiresAt, 'expired' => $expired];
    }

    /**
     * @param  array{hits:?int,expires_at:?int,expired:bool}  $window
     * @return array{hits:int,expires_at:int}
     */
    private function writeReservation(string $key, array $window, int $decaySeconds): array
    {
        $timerKey = $key.':timer';
        $expiresAt = $window['expires_at'];
        $hits = $window['hits'];
        if ($window['expired']) {
            // Explicitly observed logical expiry is necessary before
            // replacing surviving physical keys.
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
            // Add, never overwrite, on apparent cache misses.
            if (! $this->cache->add($timerKey, $expiresAt, $expiry)
                || $this->reservationInteger($this->cache->get($timerKey)) !== $expiresAt
                || ! $this->withoutSerializationOrCompression(fn () => $this->cache->add($key, 1, $expiry))) {
                throw new RuntimeException('The rate cache did not initialize a reservation.');
            }
            $hits = 1;
        } else {
            if ($expiresAt === null || $hits === null || $expiresAt <= $this->currentTime()) {
                throw new RuntimeException('The active rate window changed during reservation.');
            }
            $hits++;
            $expiry = Carbon::createFromTimestamp($expiresAt);
            if (! $this->withoutSerializationOrCompression(fn () => $this->cache->put($key, $hits, $expiry))) {
                throw new RuntimeException('The rate cache did not update the reservation.');
            }
        }
        $this->confirmReservation($key, $hits, $expiresAt);

        return ['hits' => $hits, 'expires_at' => $expiresAt];
    }

    private function confirmReservation(string $key, int $hits, int $expiresAt): void
    {
        if ($this->reservationInteger($this->withoutSerializationOrCompression(fn () => $this->cache->get($key))) !== $hits
            || $this->reservationInteger($this->cache->get($key.':timer')) !== $expiresAt
            || $expiresAt <= $this->currentTime()) {
            throw new RuntimeException('The rate reservation could not be confirmed.');
        }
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
