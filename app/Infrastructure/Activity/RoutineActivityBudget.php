<?php

namespace App\Infrastructure\Activity;

use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Support\Facades\Cache;
use Throwable;

/** Bounded observation reservations, not admission to any Gateway operation. */
final class RoutineActivityBudget
{
    public const WINDOW_SECONDS = 3600;

    /**
     * Four fixed categories share one quarter of the retained-row target
     * per day, evenly across hourly windows. A small installation can still
     * retain at least one observation per category/window.
     */
    public static function reserve(string $category, string $signature): string
    {
        if (! in_array($category, ['auth', 'rate', 'discovery', 'protocol'], true)) {
            return 'omitted_observation_unavailable';
        }
        $limit = max(1, intdiv((int) config('activity.max_rows', 5000), 4 * 24 * 4));
        $bucket = 'activity:routine:'.$category;

        try {
            $cache = Cache::store(config('cache.limiter'));
            $store = $cache->getStore();
            if (! $store instanceof LockProvider) {
                return 'omitted_observation_unavailable';
            }

            $window = intdiv(now()->timestamp, self::WINDOW_SECONDS);
            $signatures = self::signatures($cache->get($bucket), $window);
            $decision = self::omission($signatures, $signature, $limit);
            if ($decision !== null) {
                return $decision;
            }

            // Keep physical entries non-expiring: FileStore can delete an
            // expired file after reading stale bytes outside this lock.
            // Reset only the logical window under the reservation lock.
            // Four stable, bounded sets need no physical expiry.
            $result = $store->lock($bucket.':reserve', 5)->get(static function () use ($cache, $bucket, $signature, $limit): string {
                $window = intdiv(now()->timestamp, self::WINDOW_SECONDS);
                $signatures = self::signatures($cache->get($bucket), $window);
                $decision = self::omission($signatures, $signature, $limit);
                if ($decision !== null) {
                    return $decision;
                }
                $signatures[$signature] = true;

                return $cache->forever($bucket, ['window' => $window, 'signatures' => $signatures])
                    ? 'reserved' : 'omitted_observation_unavailable';
            });

            return is_string($result) ? $result : 'omitted_observation_unavailable';
        } catch (Throwable) {
            // A cache failure must not fail the request or permit unbounded
            // Activity writes or repeated fallback warnings.
            return 'omitted_observation_unavailable';
        }
    }

    /** @return array<string,true>|null */
    private static function signatures(mixed $stored, int $window): ?array
    {
        if ($stored === null || (is_array($stored) && ($stored['window'] ?? null) !== $window)) {
            return [];
        }

        return is_array($stored) && is_array($stored['signatures'] ?? null)
            ? $stored['signatures'] : null;
    }

    /** @param array<string,true>|null $signatures */
    private static function omission(?array $signatures, string $signature, int $limit): ?string
    {
        if ($signatures === null) {
            return 'omitted_observation_unavailable';
        }
        if (isset($signatures[$signature])) {
            return 'omitted_routine_repeat';
        }

        return count($signatures) >= $limit ? 'omitted_routine_budget' : null;
    }
}
