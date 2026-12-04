<?php

namespace App\Infrastructure\Connectors\SshDirect;

use App\Application\Targets\SshTargetConnectionException;
use Illuminate\Support\Facades\RateLimiter;

/** One existing fixed-window policy, applied only under the corresponding Target lease. */
final class SshOperationRate
{
    public const WINDOW_SECONDS = 60;

    public static function admit(string $rateKey, int $limit): void
    {
        if (RateLimiter::tooManyAttempts($rateKey, $limit)) {
            // Use the actual remaining window rather than a fresh 60 seconds.
            // Settings changes never reset existing counters or lease identity.
            throw new SshTargetConnectionException('rate_limited', [
                'retry_after_seconds' => RateLimiter::availableIn($rateKey),
                'failure_origin' => 'gateway_admission',
                'failure_stage' => 'admission',
                'request_not_sent' => true,
            ]);
        }

        RateLimiter::hit($rateKey, self::WINDOW_SECONDS);
    }
}
