<?php

namespace App\Infrastructure\Http\Api;

use App\Infrastructure\Http\OutboundHttpBudget;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\SafeHttpResponse;
use Closure;
use Illuminate\Support\Sleep;

/** Only for idempotent document reads on one selected Relay. */
final class OpenApiRelayDownload
{
    // Allow a short interruption or one five-second tunnel restart.
    private const BACKOFF_MS = [250, 1000, 4000];

    /** @param Closure(OutboundHttpBudget): SafeHttpResponse $download */
    public static function run(OutboundHttpBudget $budget, Closure $download): SafeHttpResponse
    {
        $deadline = min($budget->deadlineNs ?? PHP_INT_MAX, hrtime(true) + $budget->requestSeconds * 1_000_000_000);
        $shared = new OutboundHttpBudget($budget->connectSeconds, $budget->requestSeconds, $budget->responseBytes, $deadline);
        $possiblySent = false;

        for ($attempt = 0; ; $attempt++) {
            $delay = self::BACKOFF_MS[$attempt] ?? null;
            try {
                $response = $download($shared);
                $possiblySent = true;
                if (! in_array($response->status, [502, 503, 504], true) || $response->header('Retry-After') !== null
                    || ! self::hasTime($deadline, $delay)) {
                    return $response;
                }
                unset($response);
            } catch (OutboundRequestException $error) {
                $possiblySent = $possiblySent || ! $error->preDispatch;
                if (! self::transient($error) || ! self::hasTime($deadline, $delay)) {
                    // A final local rejection cannot undo a previous transmission.
                    if ($possiblySent && $error->preDispatch) {
                        throw new OutboundRequestException($error->reason, $error->getMessage(), $error->details, false);
                    }
                    throw $error;
                }
            }

            Sleep::usleep($delay * 1000);
        }
    }

    private static function hasTime(int $deadline, ?int $delayMs): bool
    {
        return $delayMs !== null && $deadline - hrtime(true) > ($delayMs + 1) * 1_000_000;
    }

    private static function transient(OutboundRequestException $error): bool
    {
        $status = $error->details['http_status'] ?? null;

        return $error->reason === 'network_failure'
            && ($status === null || ($status >= 200 && $status < 300))
            && in_array($error->details['failure_stage'] ?? null, [
                'relay_socks_connect', 'tcp_connect', 'request_timeout', 'response_transfer',
            ], true);
    }
}
