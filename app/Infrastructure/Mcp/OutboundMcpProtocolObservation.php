<?php

namespace App\Infrastructure\Mcp;

use Closure;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Support\Facades\Cache;
use Mcp\Schema\Enum\ProtocolVersion;
use Throwable;

/**
 * One advisory observation slot per immutable registered Target, not one
 * physical cache entry per rotating credential/route. No authorization,
 * endpoint, bearer, session or tool data is persisted.
 *
 * @phpstan-type Observation array{fingerprint:string, protocol:string, expires_at:int, revision:string}
 */
final class OutboundMcpProtocolObservation
{
    // A local rediscovery interval, not a grant or discovery-result lifetime.
    private const OBSERVATION_SECONDS = 300;

    public static function key(string $targetRecordId): string
    {
        return 'outbound-mcp:profile:'.hash('sha256', $targetRecordId);
    }

    /** @return Observation|null */
    public static function read(string $targetRecordId): ?array
    {
        try {
            return self::readFrom(Cache::store(), self::key($targetRecordId));
        } catch (Throwable) {
            return null;
        }
    }

    /** @return Observation|null */
    private static function readFrom(Repository $cache, string $key): ?array
    {
        $value = $cache->get($key);

        return is_array($value)
            && is_string($value['fingerprint'] ?? null)
            && is_string($value['protocol'] ?? null)
            && is_int($value['expires_at'] ?? null)
            && is_string($value['revision'] ?? null)
            ? ['fingerprint' => $value['fingerprint'], 'protocol' => $value['protocol'],
                'expires_at' => $value['expires_at'], 'revision' => $value['revision']]
            : null;
    }

    /** @param Observation|null $observation */
    public static function version(?array $observation, string $fingerprint): ?ProtocolVersion
    {
        if ($observation === null || $observation['expires_at'] <= now()->timestamp
            || ! hash_equals($observation['fingerprint'], $fingerprint)) {
            return null;
        }

        return match ($observation['protocol']) {
            ProtocolVersion::V2026_07_28->value => ProtocolVersion::V2026_07_28,
            ProtocolVersion::V2025_11_25->value => ProtocolVersion::V2025_11_25,
            default => null,
        };
    }

    /**
     * Compare the original slot under a short local lock. A slower discovery
     * cannot overwrite a concurrent successor. The connector verifies that
     * the binding still exists before storing an observation, not a new grant.
     * Keep physical entries non-expiring: FileStore's lazy expiry deletion can
     * erase a successor written after another reader captured expired bytes.
     *
     * @param  Observation|null  $previous
     * @param  Closure():void  $assertCurrent
     * @return Observation|null
     */
    public static function remember(string $targetRecordId, string $fingerprint, ProtocolVersion $version, ?array $previous, Closure $assertCurrent): ?array
    {
        try {
            $cache = Cache::store();
            $store = $cache->getStore();
            if (! $store instanceof LockProvider) {
                return null;
            }

            $key = self::key($targetRecordId);
            $stored = $store->lock($key.':update', 5)->get(static function () use ($cache, $key, $fingerprint, $version, $previous, $assertCurrent): ?array {
                if (self::readFrom($cache, $key) !== $previous) {
                    return null;
                }
                $assertCurrent();
                $value = [
                    'fingerprint' => $fingerprint, 'protocol' => $version->value,
                    'expires_at' => now()->timestamp + self::OBSERVATION_SECONDS,
                    'revision' => bin2hex(random_bytes(8)),
                ];

                return $cache->forever($key, $value) ? $value : null;
            });

            return is_array($stored) ? $stored : null;
        } catch (Throwable) {
            return null;
        }
    }

    /** @param Observation|null $used */
    public static function forgetIfCurrent(string $targetRecordId, ?array $used): void
    {
        if ($used === null) {
            return;
        }
        try {
            $cache = Cache::store();
            $store = $cache->getStore();
            if ($store instanceof LockProvider) {
                $key = self::key($targetRecordId);
                $store->lock($key.':update', 5)->get(static function () use ($cache, $key, $used): void {
                    if (self::readFrom($cache, $key) === $used) {
                        $cache->forget($key);
                    }
                });
            }
        } catch (Throwable) {
            // Advisory cache failure does not affect the actual operation.
        }
    }

    /** Called after committed removal of a registered Target or its binding. */
    public static function retire(string $targetRecordId): void
    {
        try {
            $cache = Cache::store();
            $store = $cache->getStore();
            if ($store instanceof LockProvider) {
                $key = self::key($targetRecordId);
                $store->lock($key.':update', 5)->block(2, static fn (): bool => $cache->forget($key));
            }
        } catch (Throwable) {
            // Retirement is best effort; a stored hint cannot authorize use.
        }
    }
}
