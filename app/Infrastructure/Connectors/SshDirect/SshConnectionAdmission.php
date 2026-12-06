<?php

namespace App\Infrastructure\Connectors\SshDirect;

use App\Application\Targets\SshTargetConnectionException;
use Closure;
use Illuminate\Cache\DatabaseStore;
use Illuminate\Cache\FileLock;
use Illuminate\Cache\MemcachedLock;
use Illuminate\Contracts\Cache\Lock;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Database\MySqlConnection;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\RateLimiter;
use Throwable;

/**
 * Serializes SSH verification per Target across PHP workers and limits real
 * outbound authentication attempts. Authorization must happen before entry.
 */
final class SshConnectionAdmission
{
    public function run(string $targetRecordId, Closure $operation): mixed
    {
        try {
            $seconds = $this->leaseSeconds();
            $cache = Cache::store();
            $store = $cache->getStore();
            if (! $store instanceof LockProvider) {
                throw new SshTargetConnectionException('admission_unavailable');
            }
            $lock = $store->lock($this->key('lease', $targetRecordId), $seconds);
            $maximumExpiry = $this->maximumLeaseExpiry($cache, $lock, $seconds);
            $this->assertRepresentableLease($seconds, $maximumExpiry);
            if (! $lock->get()) {
                throw new SshTargetConnectionException('connection_busy');
            }
        } catch (SshTargetConnectionException $exception) {
            throw $exception;
        } catch (Throwable) {
            throw new SshTargetConnectionException('admission_unavailable');
        }

        try {
            // The clock may have advanced while acquiring the backend lock.
            // Never admit work with a silently saturated finite lease.
            $this->assertRepresentableLease($seconds, $maximumExpiry);
            $rateKey = $this->key('rate', $targetRecordId);
            try {
                if (RateLimiter::tooManyAttempts($rateKey, $this->maxAttempts())) {
                    throw new SshTargetConnectionException('rate_limited');
                }

                // Count only attempts that actually own the per-Target lease.
                RateLimiter::hit($rateKey, $this->decaySeconds());
            } catch (SshTargetConnectionException $exception) {
                throw $exception;
            } catch (Throwable) {
                throw new SshTargetConnectionException('admission_unavailable');
            }

            return $operation();
        } finally {
            // A failed release must not turn an already-completed verification
            // into a false failure. The finite lease still self-expires.
            try {
                $lock->release();
            } catch (Throwable) {
                // Intentionally fail-safe through finite lease expiry.
            }
        }
    }

    private function maxAttempts(): int
    {
        return max(1, min(60, (int) config('ssh.verification.max_attempts_per_minute', 6)));
    }

    private function decaySeconds(): int
    {
        return max(10, min(3600, (int) config('ssh.verification.decay_seconds', 60)));
    }

    private function leaseSeconds(): int
    {
        // Retain the existing base lease policy and its recovery margin.
        // The added allowance follows a deliberately larger setup profile,
        // not the old 120-second clamp on the base lease.
        return max(20, min(120, (int) config('ssh.verification.lease_seconds', 30)))
            + SshSetupBudget::configured()->additionalReservationSeconds();
    }

    private function maximumLeaseExpiry(Repository $cache, Lock $lock, int $seconds): ?int
    {
        if ($lock instanceof FileLock) {
            // Laravel FileStore writes ten decimal digits and saturates
            // above this UNIX timestamp, rather than rejecting the TTL.
            return 9999999999;
        }
        if ($lock instanceof MemcachedLock && $seconds > 864000) {
            // Laravel converts long Memcached leases to absolute expiration;
            // the binary protocol's expiry field is an unsigned 32-bit value.
            return 4294967295;
        }

        $store = $cache->getStore();
        if ($store instanceof DatabaseStore) {
            // The optional DB cache table is deployment-owned. Inspect its
            // actual lock connection and integer column rather than assuming
            // Laravel's usual signed INT schema or imposing it on all stores.
            $connection = $store->getLockConnection() ?? $store->getConnection();
            if ($connection instanceof MySqlConnection) {
                // Match Laravel CacheManager's NULL fallback as well as an
                // absent key; the optional environment value may be unset.
                $table = (string) (config('cache.stores.'.Cache::getDefaultDriver().'.lock_table') ?? 'cache_locks');
                $type = strtolower($connection->getSchemaBuilder()->getColumnType($table, 'expiration', true));
                if (preg_match('/^(tinyint|smallint|mediumint|int|integer|bigint)\b/', $type, $matches) === 1) {
                    $bits = match ($matches[1]) {
                        'tinyint' => 8, 'smallint' => 16, 'mediumint' => 24,
                        'int', 'integer' => 32, default => 64,
                    };
                    if ($bits < 64) {
                        return (1 << ($bits - (str_contains($type, 'unsigned') ? 0 : 1))) - 1;
                    }
                }
            }
        }

        // Other native backends do not share these representations. Keep
        // their own acquisition contract; do not apply a global cache cap.
        return null;
    }

    private function assertRepresentableLease(int $seconds, ?int $maximumExpiry): void
    {
        if ($maximumExpiry !== null && $seconds > $maximumExpiry - now()->getTimestamp()) {
            throw new SshTargetConnectionException('admission_unavailable', [
                'failure_origin' => 'gateway_admission', 'failure_stage' => 'admission',
                'source_error_code' => 'ssh_verification_reservation_unrepresentable',
                'gateway_error_message' => 'The selected SSH setup and verification lease exceed the configured cache expiration representation.',
                'request_not_sent' => true,
            ]);
        }
    }

    private function key(string $kind, string $targetRecordId): string
    {
        return 'ssh-login-verify:'.$kind.':'.hash('sha256', $targetRecordId);
    }
}
