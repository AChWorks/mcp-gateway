<?php

namespace Tests\Feature\Mcp;

use App\Infrastructure\Http\DnsResolver;
use App\Infrastructure\Http\OutboundHttpBudget;
use App\Infrastructure\Mcp\OutboundMcpConnection;
use App\Infrastructure\Mcp\OutboundMcpFailure;
use App\Infrastructure\Mcp\OutboundMcpTransport;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Mcp\Schema\Enum\ProtocolVersion;
use Tests\TestCase;

final class OutboundMcpConnectorBudgetTest extends TestCase
{
    public function test_expired_prepared_mcp_request_is_projected_as_not_executed(): void
    {
        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return ['1.1.1.1'];
            }
        });
        Http::preventStrayRequests();
        Http::fake(fn () => self::fail('An expired mutation must not be sent.'));
        $deadline = hrtime(true) + 500_000_000;
        $connection = (new OutboundMcpConnection('https://fixture.example.test/mcp', null, 'fixture',
            httpBudget: new OutboundHttpBudget(1, 1, 8192, $deadline)))
            ->using(ProtocolVersion::V2025_11_25, 'fixture-session');

        try {
            app(OutboundMcpTransport::class)->post($connection, 'tools/call', [
                'name' => 'fixture-mutation', 'arguments' => [],
            ], 1, static function () use ($deadline): void {
                while (($remaining = $deadline - hrtime(true)) > 2_000_000) {
                    usleep((int) min(20_000, intdiv($remaining - 1_000_000, 1000)));
                }
                while (hrtime(true) < $deadline - 900_000) {
                    // The transport cannot represent a positive sub-ms timeout.
                }
            });
            self::fail('Expected an unsent deadline failure.');
        } catch (OutboundMcpFailure $exception) {
            self::assertSame('network_failure', $exception->reason);
            self::assertSame('not_executed', $exception->outcome);
            self::assertSame('deadline_before_dispatch', $exception->details['failure_stage']);
            self::assertTrue($exception->details['request_not_sent']);
        }
        Http::assertNothingSent();
    }

    public function test_explicit_connector_budget_and_no_auth_are_preserved_across_protocol_binding(): void
    {
        config()->set('bridge.http.max_response_bytes', 1024);
        config()->set('bridge.http.connect_timeout_seconds', 1);
        config()->set('bridge.http.request_timeout_seconds', 1);

        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                self::assertDeadline($deadlineNs);

                return ['1.1.1.1'];
            }

            private static function assertDeadline(?int $deadlineNs): void
            {
                TestCase::assertNotNull($deadlineNs);
                TestCase::assertGreaterThan(2_000_000_000, $deadlineNs - hrtime(true));
            }
        });

        Http::preventStrayRequests();
        Http::fake(function (Request $request) {
            self::assertFalse($request->hasHeader('Authorization'));
            self::assertSame('fixture-session', $request->header('Mcp-Session-Id')[0]);

            return Http::response(str_repeat('a', 4096), 200);
        });
        $budget = new OutboundHttpBudget(3, 6, 8192);
        $connection = (new OutboundMcpConnection('https://fixture.example.test/mcp', null, 'fixture', httpBudget: $budget))
            ->using(ProtocolVersion::V2025_11_25, 'fixture-session');
        self::assertSame($budget, $connection->httpBudget);
        self::assertNull($connection->authorizationHeader());
        $calls = 0;
        $result = app(OutboundMcpTransport::class)->post($connection, 'tools/list', [], 1, function () use (&$calls): void {
            $calls++;
        });
        self::assertSame(4096, strlen($result->body));
        self::assertSame(1, $calls);
        Http::assertSentCount(1);
    }
}
