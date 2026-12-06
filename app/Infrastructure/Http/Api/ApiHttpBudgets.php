<?php

namespace App\Infrastructure\Http\Api;

use App\Application\Operations\OperationalSettings;
use App\Infrastructure\Http\OutboundHttpBudget;
use App\Infrastructure\Http\OutboundRequestException;

/** API connector policy, independent of the shared HTTP transport. */
final readonly class ApiHttpBudgets
{
    public function __construct(private OperationalSettings $settings) {}

    public function apiRequest(): OutboundHttpBudget
    {
        return $this->api(max(1024, (int) config('bridge.http.api_response_max_bytes', 1048576)));
    }

    public function arvanDocument(): OutboundHttpBudget
    {
        return $this->api(max(1024, (int) config('bridge.http.api_document_max_bytes', 2097152)));
    }

    private function api(int $bytes): OutboundHttpBudget
    {
        $connect = config('api_http.api.connect_seconds');
        $request = config('api_http.api.request_seconds');
        // Only absent components inherit the installed WP-effective values.
        // Fully explicit API settings do not consult WP operational settings.
        $legacy = $connect === null || $request === null ? $this->settings->httpTimeoutsSeconds() : [];
        $connectSeconds = self::seconds($connect ?? $legacy['connect']);
        $requestSeconds = $request === null
            ? max($connectSeconds, self::seconds($legacy['request']))
            : self::seconds($request);

        return self::budget($connectSeconds, $requestSeconds, $bytes);
    }

    public function restCatalog(int $bytes): OutboundHttpBudget
    {
        return $this->restOperation($bytes);
    }

    public function restOAuth(): OutboundHttpBudget
    {
        return $this->restOperation((int) config('bridge.http.max_response_bytes'));
    }

    private function restOperation(int $bytes): OutboundHttpBudget
    {
        // Preserve the old graph/OAuth path's deployment (not Admin) values,
        // including its normalization when the request/aggregate is absent.
        $connect = self::seconds(config('api_http.rest_operation.connect_seconds')
            ?? (int) config('bridge.http.connect_timeout_seconds'));
        $request = config('api_http.rest_operation.request_seconds');
        $request = $request === null
            ? max($connect, (int) config('bridge.http.request_timeout_seconds'))
            : self::seconds($request);
        $aggregate = config('api_http.rest_operation.aggregate_seconds');
        $duration = self::seconds($aggregate ?? max($request, (int) config('generic_mcp.operation_timeout_seconds')));
        $now = hrtime(true);
        if ($duration > intdiv(PHP_INT_MAX - $now, 1_000_000_000)) {
            self::invalid();
        }

        return self::budget($connect, $request, $bytes, $now + $duration * 1_000_000_000);
    }

    private static function budget(int $connect, int $request, int $bytes, ?int $deadline = null): OutboundHttpBudget
    {
        if ($connect > $request || $bytes < 1 || $request > intdiv(PHP_INT_MAX - hrtime(true), 1_000_000_000)) {
            self::invalid();
        }

        return new OutboundHttpBudget($connect, $request, $bytes, $deadline);
    }

    private static function seconds(mixed $value): int
    {
        // Do not silently coerce invalid/overflowing explicitly configured
        // values to zero or a saturated integer. No arbitrary numeric ceiling.
        if (is_string($value) && ctype_digit($value)) {
            $canonical = ltrim($value, '0');
            $integer = (int) $value;
            if ((string) $integer === $canonical && $integer > 0) {
                return $integer;
            }
        } elseif (is_int($value) && $value > 0) {
            return $value;
        }

        self::invalid();
    }

    private static function invalid(): never
    {
        throw new OutboundRequestException('invalid_configuration', 'The API HTTP budget is invalid.', [], true);
    }
}
