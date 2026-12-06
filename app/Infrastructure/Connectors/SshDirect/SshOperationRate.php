<?php

namespace App\Infrastructure\Connectors\SshDirect;

use App\Application\Targets\SshTargetConnectionException;
use App\Support\AtomicFileRateLimiter;
use Illuminate\Cache\RateLimiter;
use Throwable;

/** Existing shared Target rate policy, independent of remote session lifetime. */
final class SshOperationRate
{
    public const WINDOW_SECONDS = 60;

    public static function admit(string $rateKey, int $limit): void
    {
        try {
            $limiter = app(RateLimiter::class);
            if (! $limiter instanceof AtomicFileRateLimiter) {
                throw new SshTargetConnectionException('admission_unavailable');
            }
            $retryAfter = $limiter->reserve($rateKey, $limit, self::WINDOW_SECONDS);
        } catch (Throwable) {
            // No remote dispatch has occurred; cache failure is not SSH
            // contention and must never fall back to unmetered admission.
            throw new SshTargetConnectionException('admission_unavailable');
        }

        if ($retryAfter !== null) {
            throw new SshTargetConnectionException('rate_limited', [
                'retry_after_seconds' => $retryAfter,
                'failure_origin' => 'gateway_admission',
                'failure_stage' => 'admission',
                'request_not_sent' => true,
            ]);
        }
    }
}
