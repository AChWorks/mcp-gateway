<?php

declare(strict_types=1);

namespace App\Providers;

use App\Support\CorrelationId;
use Illuminate\Cache\FileStore;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Foundation\Http\Events\RequestHandled;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;
use Throwable;

/**
 * Isolated installed fixture only. Observes existing HTTP receipts and, on
 * rejection, reads the actual file-cache counter/timer without changing them.
 * Never copies bearer/session material, URLs, tool arguments or result bodies.
 */
final class FixtureMcpRateEvidence
{
    public static function observe(RequestHandled $event): void
    {
        $request = $event->request;
        if (! $request->is('mcp', 'mcp/*')) {
            return;
        }
        try {
            $response = $event->response;
            $correlation = $response->headers->get(CorrelationId::HEADER);
            $method = $request->input('method');
            $profile = $request->attributes->get('oauth_client_profile_key');
            $actor = $request->attributes->get('oauth_user_id');
            $row = [
                'started_at_ms' => (int) round((defined('LARAVEL_START') ? LARAVEL_START : microtime(true)) * 1000),
                'observed_at_ms' => (int) round(microtime(true) * 1000),
                'http_method' => $request->method(),
                'rpc_method' => in_array($method, ['initialize', 'notifications/initialized', 'tools/list', 'tools/call', 'ping'], true) ? $method : null,
                'profile' => in_array($profile, ['acceptance', 'capacity', 'ungranted', 'never_granted'], true) ? $profile : null,
                'fixture_actor' => is_string($actor) && ctype_digit($actor) ? (int) $actor : null,
                'http_status' => $response->getStatusCode(),
                'correlation_id' => is_string($correlation) && Str::isUuid($correlation) ? $correlation : null,
            ];
            if ($response->getStatusCode() === 429) {
                $payload = json_decode((string) $response->getContent(), true);
                $reason = $payload['error']['data']['reason'] ?? null;
                $row['reason'] = in_array($reason, ['mcp_edge_rate_limited', 'mcp_principal_rate_limited'], true) ? $reason : 'other_429';
                foreach (['Retry-After', 'X-RateLimit-Limit', 'X-RateLimit-Remaining', 'X-RateLimit-Reset'] as $header) {
                    $value = $response->headers->get($header);
                    $row[$header] = is_string($value) && ctype_digit($value) ? (int) $value : null;
                }
                $row['activity'] = DB::table('activity_events')
                    ->where('correlation_id', $row['correlation_id'])
                    ->where('operation', 'mcp-rate-limit')
                    ->value('error_code');
                $row['windows'] = [];
                $store = Cache::driver(config('cache.limiter'))->getStore();
                if ($store instanceof FileStore) {
                    $names = $row['reason'] === 'mcp_edge_rate_limited' ? ['mcp-edge'] : ['mcp-edge', 'mcp'];
                    foreach ($names as $name) {
                        $definition = RateLimiter::limiter($name);
                        foreach ((array) $definition($request) as $limit) {
                            if (! $limit instanceof Limit) {
                                continue;
                            }
                            // Match the installed framework named middleware key.
                            // Do not include the actual key or the underlying identity in evidence.
                            $key = md5($name.$limit->key);
                            $row['windows'][] = [
                                'lane' => $name,
                                'window_seconds' => $limit->decaySeconds,
                                'max_attempts' => $limit->maxAttempts,
                                'counter' => self::snapshot($store, $key),
                                'timer' => self::snapshot($store, $key.':timer'),
                            ];
                        }
                    }
                }
            }
            file_put_contents(dirname(base_path()).'/logs/mcp-admission.jsonl', json_encode($row, JSON_THROW_ON_ERROR)."\n", FILE_APPEND | LOCK_EX);
        } catch (Throwable $error) {
            error_log('MIXED_RATE_EVIDENCE_UNAVAILABLE class='.$error::class);
        }
    }

    /** @return array{expires_at:int,value:int}|null */
    private static function snapshot(FileStore $store, string $key): ?array
    {
        $handle = @fopen($store->path($key), 'rb');
        if ($handle === false) {
            return null;
        }
        try {
            if (! flock($handle, LOCK_SH)) {
                return null;
            }
            $raw = fread($handle, 96);
            if (! is_string($raw) || preg_match('/^([0-9]{10})i:([0-9]+);$/D', $raw, $match) !== 1) {
                return null;
            }

            return ['expires_at' => (int) $match[1], 'value' => (int) $match[2]];
        } finally {
            fclose($handle);
        }
    }
}
