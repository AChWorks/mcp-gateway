<?php

namespace Tests\Feature\Security;

use App\Support\AtomicFileRateLimiter;
use App\Support\CorrelationId;
use Illuminate\Cache\FileStore;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Cache\RateLimiting\Unlimited;
use Illuminate\Cache\Repository;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;
use Tests\TestCase;

final class RateLimitObservabilityTest extends TestCase
{
    use RefreshDatabase;

    public function test_mcp_edge_rate_limit_is_burst_aware_json_rpc_correlated_and_recorded(): void
    {
        $definition = RateLimiter::limiter('mcp-edge');
        self::assertIsCallable($definition);

        $probe = Request::create('/mcp', 'POST');
        $productionLimits = $definition($probe);
        self::assertIsArray($productionLimits);
        self::assertCount(2, $productionLimits);
        self::assertContainsOnlyInstancesOf(Limit::class, $productionLimits);
        self::assertSame(120, $productionLimits[0]->maxAttempts);
        self::assertSame(1, $productionLimits[0]->decaySeconds);
        self::assertSame(1200, $productionLimits[1]->maxAttempts);
        self::assertSame(60, $productionLimits[1]->decaySeconds);
        self::assertIsCallable($productionLimits[0]->responseCallback);
        self::assertIsCallable($productionLimits[1]->responseCallback);

        $responseCallback = $productionLimits[1]->responseCallback;
        RateLimiter::for('mcp-edge', static function (Request $request) use ($responseCallback): Limit {
            return Limit::perMinute(1)
                ->by('mcp-edge-test:'.$request->ip())
                ->response($responseCallback);
        });

        $payload = [
            'jsonrpc' => '2.0',
            'id' => 7,
            'method' => 'tools/list',
        ];

        $this->postJson('/mcp', $payload)->assertUnauthorized();

        $limited = $this->postJson('/mcp', $payload)
            ->assertStatus(429)
            ->assertHeader('Retry-After')
            ->assertHeader(CorrelationId::HEADER)
            ->assertJsonPath('jsonrpc', '2.0')
            ->assertJsonPath('id', 7)
            ->assertJsonPath('error.data.reason', 'mcp_edge_rate_limited');

        $correlationId = (string) $limited->headers->get(CorrelationId::HEADER);
        self::assertTrue(Str::isUuid($correlationId));
        self::assertSame($correlationId, $limited->json('error.data.correlation_id'));

        self::assertDatabaseHas('activity_events', [
            'correlation_id' => $correlationId,
            'operation' => 'mcp-rate-limit',
            'outcome' => 'failure',
            'error_code' => 'mcp_edge_rate_limited',
        ]);
    }

    public function test_file_backed_ingress_preserves_burst_and_sustained_admission_across_expiry(): void
    {
        $directory = sys_get_temp_dir().'/mcp-edge-rate-window-'.Str::random(16);
        $filesystem = new Filesystem;
        $original = RateLimiter::getFacadeRoot();
        $limiter = new AtomicFileRateLimiter(new Repository(new FileStore($filesystem, $directory)));
        // Keep the actual named edge definition and response callback. Only
        // this isolated test uses smaller budgets to prove both windows.
        $limiter->for('mcp-edge', $original->limiter('mcp-edge'));
        $limiter->for('mcp', $original->limiter('mcp'));
        RateLimiter::swap($limiter);
        config()->set('mcp.rate_limits.edge.burst_per_second', 2);
        config()->set('mcp.rate_limits.edge.per_minute', 4);
        $this->freezeSecond();

        try {
            $payload = ['jsonrpc' => '2.0', 'id' => 7, 'method' => 'tools/list'];
            for ($i = 0; $i < 2; $i++) {
                $this->postJson('/mcp', $payload)->assertUnauthorized();
            }
            $this->postJson('/mcp', $payload)->assertStatus(429)
                ->assertHeader('Retry-After', '1')
                ->assertJsonPath('error.data.reason', 'mcp_edge_rate_limited');

            $this->travel(1)->seconds();
            for ($i = 0; $i < 2; $i++) {
                $this->postJson('/mcp', $payload)->assertUnauthorized();
            }
            $this->postJson('/mcp', $payload)->assertStatus(429);
            $this->travel(1)->seconds();
            // The burst has expired, but the independent sustained budget
            // remains exhausted. An expired burst cannot clear that budget.
            $this->postJson('/mcp', $payload)->assertStatus(429)
                ->assertHeader('Retry-After', '58')
                ->assertJsonPath('error.data.reason', 'mcp_edge_rate_limited');

            $this->travel(58)->seconds();
            $this->postJson('/mcp', $payload)->assertUnauthorized();
        } finally {
            $this->travelBack();
            RateLimiter::swap($original);
            $filesystem->deleteDirectory($directory);
        }
    }

    public function test_authenticated_mcp_limiter_allows_bursts_and_keeps_diagnostic_reason(): void
    {
        $definition = RateLimiter::limiter('mcp');
        self::assertIsCallable($definition);

        $request = Request::create('/mcp', 'POST', [
            'jsonrpc' => '2.0',
            'id' => 'principal-limit',
            'method' => 'tools/list',
        ]);
        $request->attributes->set('oauth_client_id', 'https://chatgpt.com/oauth/client.json');
        $request->attributes->set('oauth_client_profile_key', 'chatgpt');
        $request->attributes->set('oauth_user_id', '42');
        $this->app->instance('request', $request);

        $limits = $definition($request);
        self::assertIsArray($limits);
        self::assertCount(2, $limits);
        self::assertContainsOnlyInstancesOf(Limit::class, $limits);
        self::assertSame(60, $limits[0]->maxAttempts);
        self::assertSame(1, $limits[0]->decaySeconds);
        self::assertSame(600, $limits[1]->maxAttempts);
        self::assertSame(60, $limits[1]->decaySeconds);
        self::assertIsCallable($limits[0]->responseCallback);
        self::assertIsCallable($limits[1]->responseCallback);

        $response = ($limits[1]->responseCallback)($request, [
            'Retry-After' => 30,
            'X-RateLimit-Limit' => 600,
            'X-RateLimit-Remaining' => 0,
        ]);

        self::assertSame(429, $response->getStatusCode());
        self::assertSame('30', $response->headers->get('Retry-After'));

        $payload = json_decode((string) $response->getContent(), true, flags: JSON_THROW_ON_ERROR);
        self::assertSame('mcp_principal_rate_limited', $payload['error']['data']['reason'] ?? null);
        self::assertTrue(Str::isUuid((string) ($payload['error']['data']['correlation_id'] ?? '')));

        self::assertDatabaseHas('activity_events', [
            'operation' => 'mcp-rate-limit',
            'outcome' => 'failure',
            'error_code' => 'mcp_principal_rate_limited',
        ]);
    }

    public function test_unauthenticated_options_bypasses_principal_limiter_but_keeps_edge_protection(): void
    {
        $principalDefinition = RateLimiter::limiter('mcp');
        self::assertIsCallable($principalDefinition);
        self::assertInstanceOf(
            Unlimited::class,
            $principalDefinition(Request::create('/mcp', 'OPTIONS')),
        );

        $edgeDefinition = RateLimiter::limiter('mcp-edge');
        self::assertIsCallable($edgeDefinition);

        $productionLimits = $edgeDefinition(Request::create('/mcp', 'OPTIONS'));
        self::assertIsArray($productionLimits);
        self::assertCount(2, $productionLimits);

        $responseCallback = $productionLimits[1]->responseCallback;
        self::assertIsCallable($responseCallback);

        RateLimiter::for('mcp-edge', static function (Request $request) use ($responseCallback): Limit {
            return Limit::perMinute(1)
                ->by('mcp-edge-options-test:'.$request->ip())
                ->response($responseCallback);
        });

        $first = $this->call('OPTIONS', '/mcp');
        self::assertNotSame(429, $first->getStatusCode());

        $this->call('OPTIONS', '/mcp')
            ->assertStatus(429)
            ->assertHeader('Retry-After')
            ->assertJsonPath('error.data.reason', 'mcp_edge_rate_limited');
    }

    public function test_mcp_rate_limit_configuration_cannot_disable_protection_with_zero_values(): void
    {
        config()->set('mcp.rate_limits.edge.burst_per_second', 0);
        config()->set('mcp.rate_limits.edge.per_minute', 0);

        $definition = RateLimiter::limiter('mcp-edge');
        self::assertIsCallable($definition);

        $limits = $definition(Request::create('/mcp', 'POST'));
        self::assertIsArray($limits);
        self::assertCount(2, $limits);
        self::assertSame(1, $limits[0]->maxAttempts);
        self::assertSame(1, $limits[1]->maxAttempts);
    }

    public function test_rate_limited_token_and_revocation_requests_retain_activity_without_log_amplification(): void
    {
        RateLimiter::for('oauth-token', static function (Request $request): Limit {
            return Limit::perMinute(1)->by('oauth-bounded:'.$request->path().':'.$request->ip());
        });
        $this->post('/oauth/token', ['client_id' => 'invalid'])->assertStatus(400);
        $this->post('/oauth/revoke', ['client_id' => 'invalid'])->assertStatus(401);
        Log::spy();
        foreach (['/oauth/token' => 'oauth-token-unknown', '/oauth/revoke' => 'oauth-token-revoke'] as $path => $operation) {
            for ($i = 0; $i < 6; $i++) {
                $response = $this->post($path, ['client_id' => 'invalid', 'client_secret' => 'sentinel-input'])
                    ->assertStatus(429)->assertHeader(CorrelationId::HEADER);
                $id = (string) $response->headers->get(CorrelationId::HEADER);
                self::assertTrue(Str::isUuid($id));
                $event = DB::table('activity_events')->where('correlation_id', $id)->first();
                self::assertNotNull($event);
                self::assertSame($operation, $event->operation);
                self::assertSame('rate_limited', $event->error_code);
                $details = json_decode((string) $event->diagnostic_context, true, flags: JSON_THROW_ON_ERROR);
                self::assertSame('gateway_admission', $details['failure_origin']);
                self::assertTrue($details['request_not_sent']);
                self::assertStringNotContainsString('sentinel-input', (string) $event->diagnostic_context);
            }
            Log::shouldNotHaveReceived('warning');
            Log::shouldNotHaveReceived('info');
        }
    }

    public function test_oauth_token_throttle_is_correlated_recorded_and_does_not_store_token_input(): void
    {
        RateLimiter::for('oauth-token', static function (Request $request): Limit {
            return Limit::perMinute(1)->by('oauth-token-test:'.$request->ip());
        });

        $secretRefreshToken = 'refresh-secret-must-not-be-retained';
        $payload = [
            'grant_type' => 'refresh_token',
            'refresh_token' => $secretRefreshToken,
        ];

        $first = $this->post('/oauth/token', $payload)
            ->assertStatus(400)
            ->assertHeader(CorrelationId::HEADER);
        self::assertTrue(Str::isUuid((string) $first->headers->get(CorrelationId::HEADER)));

        $limited = $this->post('/oauth/token', $payload)
            ->assertStatus(429)
            ->assertHeader('Retry-After')
            ->assertHeader(CorrelationId::HEADER);

        $correlationId = (string) $limited->headers->get(CorrelationId::HEADER);
        self::assertTrue(Str::isUuid($correlationId));

        self::assertDatabaseHas('activity_events', [
            'correlation_id' => $correlationId,
            'operation' => 'oauth-token-refresh',
            'outcome' => 'failure',
            'error_code' => 'rate_limited',
        ]);

        $serialized = json_encode(DB::table('activity_events')->get()->all(), JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($secretRefreshToken, $serialized);
        self::assertStringNotContainsString('refresh_token', $serialized);
        self::assertStringNotContainsString('client_assertion', $serialized);
    }
}
