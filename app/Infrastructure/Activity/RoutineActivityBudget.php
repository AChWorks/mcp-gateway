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

            // The fast path is read-only. Reserve only a new signature under
            // a short, nonblocking lock and re-read before changing the set.
            // Four stable cache entries bound key count even for changing
            // inventories, including on a lazily expiring file cache.
            $result = $store->lock($bucket.':reserve', 5)->get(static function () use ($cache, $bucket, $signature, $limit): string {
                $timestamp = now()->timestamp;
                $window = intdiv($timestamp, self::WINDOW_SECONDS);
                $signatures = self::signatures($cache->get($bucket), $window);
                $decision = self::omission($signatures, $signature, $limit);
                if ($decision !== null) {
                    return $decision;
                }
                $signatures[$signature] = true;

                return $cache->put($bucket, ['window' => $window, 'signatures' => $signatures],
                    self::WINDOW_SECONDS - $timestamp % self::WINDOW_SECONDS)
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
