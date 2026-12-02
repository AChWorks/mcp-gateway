<?php

namespace Tests\Feature\Mcp;

use App\Infrastructure\Http\DnsResolver;
use App\Infrastructure\Http\OutboundHttpBudget;
use App\Infrastructure\Mcp\OutboundMcpConnection;
use App\Infrastructure\Mcp\OutboundMcpTransport;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Mcp\Schema\Enum\ProtocolVersion;
use Tests\TestCase;

final class OutboundMcpConnectorBudgetTest extends TestCase
{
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
