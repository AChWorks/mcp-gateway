<?php

namespace Tests\Feature\Sites;

use App\Application\Operations\OperationalSettings;
use App\Infrastructure\Http\Api\ApiHttpBudgets;
use App\Infrastructure\Http\Api\ApiHttpTransport;
use App\Infrastructure\Http\OutboundRequestException;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

final class ApiHttpBudgetsTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        config()->set([
            'bridge.http.connect_timeout_seconds' => 2,
            'bridge.http.request_timeout_seconds' => 7,
            'generic_mcp.operation_timeout_seconds' => 90,
            'api_http.api.connect_seconds' => null,
            'api_http.api.request_seconds' => null,
            'api_http.rest_operation.connect_seconds' => null,
            'api_http.rest_operation.request_seconds' => null,
            'api_http.rest_operation.aggregate_seconds' => null,
        ]);
        DB::table('operational_settings')->where('id', 1)->update([
            'wp_connect_timeout_seconds' => 3, 'wp_request_timeout_seconds' => 21,
        ]);
        $this->app->forgetInstance(OperationalSettings::class);
    }

    public function test_partial_explicit_values_preserve_remaining_legacy_components_and_size_budgets(): void
    {
        config()->set([
            'api_http.api.connect_seconds' => '0004',
            'api_http.rest_operation.request_seconds' => '11',
            'bridge.http.api_response_max_bytes' => 12345,
            'bridge.http.api_document_max_bytes' => 23456,
            'bridge.http.max_response_bytes' => 34567,
        ]);
        $profiles = app(ApiHttpBudgets::class);
        $api = $profiles->apiRequest();
        self::assertSame([4, 21, 12345, null], [$api->connectSeconds, $api->requestSeconds, $api->responseBytes, $api->deadlineNs]);
        $doc = $profiles->arvanDocument();
        self::assertSame([4, 60, 23456, null], [$doc->connectSeconds, $doc->requestSeconds, $doc->responseBytes, $doc->deadlineNs]);
        $now = hrtime(true);
        $rest = $profiles->restCatalog(45678);
        self::assertSame([2, 60, 45678], [$rest->connectSeconds, $rest->requestSeconds, $rest->responseBytes]);
        self::assertGreaterThanOrEqual($now + 90_000_000_000, $rest->deadlineNs);
        self::assertLessThanOrEqual(hrtime(true) + 90_000_000_000, $rest->deadlineNs);
        self::assertSame(34567, $profiles->restOAuth()->responseBytes);

        // Absent request still uses the old normalization; a new explicit
        // request cannot silently be increased above what the operator selected.
        config()->set('api_http.api.connect_seconds', 25);
        self::assertSame(25, $profiles->apiRequest()->requestSeconds);
        config()->set('api_http.rest_operation.connect_seconds', 12);
        config()->set('api_http.rest_operation.request_seconds', null);
        config()->set('generic_mcp.operation_timeout_seconds', 3);
        $rest = $profiles->restOAuth();
        self::assertSame(12, $rest->connectSeconds);
        self::assertSame(12, $rest->requestSeconds);
        self::assertGreaterThan(hrtime(true) + 11_000_000_000, $rest->deadlineNs);
    }

    public function test_target_overrides_cannot_change_an_inherited_graph_deadline(): void
    {
        config()->set('generic_mcp.operation_timeout_seconds', 90);
        foreach ([[7, 240, 90], [120, 10, 120]] as [$deployment, $target, $total]) {
            config()->set('api_http.rest_operation.request_seconds', $deployment);
            $start = hrtime(true);
            $budget = app(ApiHttpBudgets::class)->restCatalog(1024, $target);
            self::assertSame($target, $budget->requestSeconds);
            self::assertGreaterThanOrEqual($start + $total * 1_000_000_000, $budget->deadlineNs);
            self::assertLessThanOrEqual(hrtime(true) + $total * 1_000_000_000, $budget->deadlineNs);
        }
    }

    public function test_fully_explicit_profiles_do_not_consult_wordpress_operational_state(): void
    {
        config()->set([
            'api_http.api.connect_seconds' => 2, 'api_http.api.request_seconds' => 5,
            'api_http.rest_operation.connect_seconds' => 2, 'api_http.rest_operation.request_seconds' => 5,
            'api_http.rest_operation.aggregate_seconds' => 180,
        ]);
        DB::table('operational_settings')->where('id', 1)->delete();
        $this->app->forgetInstance(OperationalSettings::class);
        $profiles = app(ApiHttpBudgets::class);
        self::assertSame(5, $profiles->apiRequest()->requestSeconds);
        self::assertSame(60, $profiles->arvanDocument()->requestSeconds);
        self::assertSame(60, $profiles->restCatalog(1024)->requestSeconds);
        self::assertSame(5, $profiles->restOAuth()->requestSeconds);
        self::assertSame(95, $profiles->arvanDocument(95)->requestSeconds);
        self::assertSame(75, $profiles->restCatalog(1024, 75)->requestSeconds);
        self::assertSame(1, $profiles->restCatalog(1024, 1)->connectSeconds);
        self::assertSame(1, $profiles->arvanDocument(1)->connectSeconds);
    }

    public static function invalidExplicitValues(): array
    {
        return [
            'zero' => ['0'], 'negative' => ['-3'], 'decimal' => ['2.5'],
            'empty' => [''], 'nonnumeric' => ['bad'], 'boolean' => [true],
            'overflow' => ['999999999999999999999999999999999999'],
            'nanosecond overflow' => [PHP_INT_MAX],
        ];
    }

    #[DataProvider('invalidExplicitValues')]
    public function test_invalid_api_request_budget_is_unsent_and_does_not_use_legacy_fallback(mixed $value): void
    {
        config()->set('api_http.api.request_seconds', $value);
        Http::fake();
        try {
            app(ApiHttpTransport::class)->request('https://api.example.test/v1', 'POST', '/items');
            self::fail('Invalid explicit configuration cannot dispatch.');
        } catch (OutboundRequestException $e) {
            self::assertSame('invalid_configuration', $e->reason);
            self::assertTrue($e->preDispatch);
        }
        Http::assertNothingSent();
    }

    public function test_optional_query_capacity_never_has_an_implicit_maximum_or_silent_invalid_override(): void
    {
        $profiles = app(ApiHttpBudgets::class);
        config()->set('api_http.api.query_max_bytes', null);
        self::assertNull($profiles->apiQueryMaxBytes());
        config()->set('api_http.api.query_max_bytes', '262144');
        self::assertSame(262144, $profiles->apiQueryMaxBytes());
        config()->set('api_http.api.query_max_bytes', '0');
        Http::fake();
        try {
            app(ApiHttpTransport::class)->request('https://api.example.test/v1', 'GET', '/items');
            self::fail('Explicit invalid query budget cannot dispatch.');
        } catch (OutboundRequestException $exception) {
            self::assertSame('invalid_configuration', $exception->reason);
            self::assertTrue($exception->preDispatch);
        }
        Http::assertNothingSent();
    }

    public function test_explicit_inconsistent_request_and_unrepresentable_aggregate_fail_at_budget_construction(): void
    {
        $profiles = app(ApiHttpBudgets::class);
        foreach ([
            ['api_http.api.request_seconds' => 2],
            ['api_http.rest_operation.request_seconds' => 1],
            ['api_http.rest_operation.aggregate_seconds' => PHP_INT_MAX],
        ] as $index => $settings) {
            config()->set($settings);
            try {
                $index === 0 ? $profiles->apiRequest() : $profiles->restOAuth();
                self::fail('Invalid budget must be diagnosed before dispatch.');
            } catch (OutboundRequestException $e) {
                self::assertSame('invalid_configuration', $e->reason);
                self::assertTrue($e->preDispatch);
            }
            config()->set(array_fill_keys(array_keys($settings), null));
        }
    }
}
