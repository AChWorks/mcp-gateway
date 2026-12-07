<?php

namespace App\Infrastructure\Connectors\SshDirect;

use App\Application\Operations\OperationalSettings;
use App\Application\Targets\SshTargetConnectionException;
use Illuminate\Cache\RateLimiter;
use Throwable;

/** Existing shared Target rate policy, independent of remote session lifetime. */
final class SshOperationRate
{
    public const WINDOW_SECONDS = 60;

    /** @param list<SshRateLane> $lanes */
    public static function admit(string $targetRecordId, array $lanes, OperationalSettings $settings): void
    {
        try {
            $limits = [];
            foreach ($lanes as $lane) {
                $limits[$lane->key($targetRecordId)] = $lane->limit($settings);
            }
            $retryAfter = app(RateLimiter::class)->reserveMany($limits, self::WINDOW_SECONDS);
        } catch (Throwable) {
            // No remote dispatch has occurred; cache failure is not SSH
            // contention and must never fall back to unmetered admission.
            throw new SshTargetConnectionException('admission_unavailable', [
                'failure_origin' => 'gateway_admission',
                'failure_stage' => 'admission',
                'request_not_sent' => true,
                'retry_safe' => true,
            ]);
        }

        if ($retryAfter !== null) {
            throw new SshTargetConnectionException('rate_limited', [
                'retry_after_seconds' => $retryAfter,
                'failure_origin' => 'gateway_admission',
                'failure_stage' => 'admission',
                'request_not_sent' => true,
                'retry_safe' => true,
            ]);
        }
    }
}
