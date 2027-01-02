<?php

namespace Tests\Feature\Targets;

use App\Application\Admin\TargetDashboardOverview;
use App\Application\Mcp\TargetMcpToolHandlers;
use App\Application\Operations\OperationalSettings;
use App\Application\Targets\ConnectionRelayAdministration;
use App\Application\Targets\TargetConnectorFailure;
use App\Application\Targets\TargetTransportBinding;
use App\Application\Targets\WpAiBridgeTargetConnectionException;
use App\Application\Targets\WpAiBridgeTargetConnectionService;
use App\Application\Targets\WpAiBridgeTargetReconfiguration;
use App\Application\Targets\WpAiBridgeTargetRegistration;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Connectors\Relay\ConnectionRelay;
use App\Infrastructure\Connectors\WpAiBridge\WpAiBridgeTargetVault;
use App\Infrastructure\Http\DnsResolver;
use App\Infrastructure\Http\OAuthEndpoint;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\OAuth\GatewayBridgeClientIdentity;
use App\Models\User;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use GuzzleHttp\Exception\ConnectTimeoutException as GuzzleConnectTimeoutException;
use GuzzleHttp\Exception\NetworkTimeoutException as GuzzleNetworkTimeoutException;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\PromiseInterface;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\QueryException;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Sleep;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use Tests\TestCase;

final class WpAiBridgeTargetConnectionTest extends TestCase
{
    use RefreshDatabase;

    private bool $failRevocation = false;

    private bool $plainPermalinks = false;

    private ?\Closure $duringBridgeRequest = null;

    /** @var list<string> Only in-memory test fixture, never logs. */
    private array $revocationTokenAttempts = [];

    private ?string $revokeFailureMode = null;

    private bool $tryConcurrentRevoke = false;

    private bool $concurrentRevokeBlocked = false;

    private bool $allowProtectedCatalogProbe = false;

    private bool $rejectProtectedCatalogProbe = false;

    private int $catalogProbeCalls = 0;

    private ?\Closure $duringCatalogProbe = null;

    private bool $failTokenExchange = false;

    private bool $loseCallbackResponse = false;

    private bool $failMetadata = false;

    private bool $failRefresh = false;

    private bool $failRefreshOnce = false;

    private bool $failClientAuthentication = false;

    private bool $temporarilyUnavailable400Once = false;

    private int $refreshTokenTtl = 7200;

    private bool $rejectRefresh = false;

    private bool $malformedRefresh = false;

    /** @var list<array<string,mixed>> */
    private array $refreshForms = [];

    private int $refreshCalls = 0;

    // A transport attempt is not proof that the remote token endpoint
    // accepted an HTTP request. Track actual fixture-side processing apart.
    private int $refreshHandledByBridge = 0;

    private ?string $refreshTransportFailure = null;

    private bool $attemptConcurrentDisconnect = false;

    private bool $sawCallbackFence = false;

    /** @var list<int> */
    private array $outboundTransactionLevels = [];

    protected function setUp(): void
    {
        parent::setUp();
        config()->set('bridge.client.id', 'https://gateway.example.test/oauth/client.json');
        config()->set('bridge.client.name', 'Gateway Test');
        // Breaking Target release advertises an exact new connector redirect.
        config()->set('bridge.client.redirect_uri', 'https://gateway.example.test/oauth/targets/callback');
        config()->set('bridge.client.jwks_uri', 'https://gateway.example.test/oauth/jwks.json');
        Artisan::call('gateway:bridge-client-keygen', ['--force' => true]);

        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return str_ends_with($host, '.example.test') ? ['1.1.1.1'] : [];
            }
        });

        Http::preventStrayRequests();
        Http::fake(fn (Request $request) => $this->bridgeResponse($request));
    }

    public static function registeredWebOrigins(): array
    {
        return [
            'default TLS' => ['https://alpha.example.test', true],
            'HTTP on an explicit port' => ['http://alpha.example.test:8080', true],
            'TLS verification disabled for this origin' => ['https://alpha.example.test:4040', false],
        ];
    }

    #[DataProvider('registeredWebOrigins')]
    public function test_plain_permalink_oauth_lifecycle_uses_exact_resource_and_assertion_audience(string $origin, bool $verifyTls): void
    {
        $this->plainPermalinks = true;
        $target = app(WpAiBridgeTargetRegistration::class)->register('alpha', 'WP alpha', $origin, verifyTls: $verifyTls);
        $service = app(WpAiBridgeTargetConnectionService::class);
        $resource = $origin.'/?rest_route=/wp-ai-bridge/v1/mcp';
        $url = $service->begin($target);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $args);
        self::assertSame($resource, $args['resource']);
        $service->completeCallback($args['state'], 'alpha-code', $origin, null);
        self::assertSame($verifyTls, $service->routingContext($target)['verify_tls']);
        self::assertSame('alpha-access', $service->accessToken($target));
        self::assertSame($resource, app(WpAiBridgeTargetVault::class)
            ->openCredential($target, $this->credential($target))['resource_url']);
        $service->testConnection($target);
        $this->expire($target);
        self::assertSame('alpha-rotated-access', $service->accessToken($target));
        self::assertSame(1, $this->refreshCalls);
        self::assertTrue($service->disconnect($target));
        self::assertSame(['alpha-rotated-refresh', 'alpha-rotated-access'], $this->revocationTokenAttempts);
        self::assertSame(0, DB::table('target_credentials')->count());
    }

    public static function permalinkModes(): array
    {
        return ['pretty' => [false], 'plain' => [true]];
    }

    public function test_old_site_callback_is_not_advertised_or_routable_in_breaking_target_release(): void
    {
        $this->get('/oauth/sites/callback')->assertNotFound();
        self::assertSame(
            'https://gateway.example.test/oauth/targets/callback',
            (string) config('bridge.client.redirect_uri'),
        );
    }

    public function test_two_targets_have_isolated_encrypted_oauth_and_exact_issuer_bound_replay_safe_callback(): void
    {
        $alpha = $this->target('alpha');
        $beta = $this->target('beta');
        $service = app(WpAiBridgeTargetConnectionService::class);
        $url = $service->begin($alpha);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $args);

        self::assertSame('S256', $args['code_challenge_method']);
        self::assertSame(config('bridge.client.redirect_uri'), $args['redirect_uri']);
        self::assertSame(TargetConnectionState::Pending, $alpha->refresh()->connection_state);
        self::assertSame(1, DB::table('downstream_oauth_flows')->where('target_record_id', $alpha->getKey())->count());

        try {
            $service->completeCallback($args['state'], 'alpha-code', 'https://evil.example.test', null);
            self::fail('Mismatched issuer was accepted.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('issuer_mismatch', $exception->reason);
        }
        self::assertNull(DB::table('downstream_oauth_flows')->where('target_record_id', $alpha->getKey())->value('consumed_at'));

        $service->completeCallback($args['state'], 'alpha-code', 'https://alpha.example.test', null);
        self::assertSame(TargetConnectionState::Connected, $alpha->refresh()->connection_state);
        self::assertSame('alpha-access', $service->accessToken($alpha));
        self::assertSame('beta-access', $this->pair($beta));
        self::assertSame(0, DB::table('downstream_oauth_flows')->count());

        $alphaCredential = $this->credential($alpha);
        $betaCredential = $this->credential($beta);
        self::assertNotSame($alphaCredential->encrypted_payload, $betaCredential->encrypted_payload);
        self::assertStringNotContainsString('alpha-access', $alphaCredential->encrypted_payload);
        self::assertStringNotContainsString('alpha-refresh', $alphaCredential->encrypted_payload);
        self::assertSame('wordpress_oauth', $alphaCredential->purpose);
        $secret = app(WpAiBridgeTargetVault::class)->openCredential($alpha, $alphaCredential);
        self::assertSame('alpha-refresh', $secret['refresh_token']);
        self::assertSame('mcp:use', $secret['scopes'][0]);

        try {
            $service->completeCallback($args['state'], 'alpha-code', 'https://alpha.example.test', null);
            self::fail('OAuth callback state replay was accepted.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('invalid_state', $exception->reason);
        }

        // A copied ciphertext may never act as authorization for a different Target.
        DB::table('target_credentials')->where('id', $betaCredential->getKey())
            ->update(['encrypted_payload' => $alphaCredential->encrypted_payload]);
        try {
            $service->accessToken($beta);
            self::fail('Cross-Target encrypted credential replay was accepted.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('credential_unavailable', $exception->reason);
        }
    }

    public function test_admin_wordpress_disconnect_reports_precise_safe_transport_stage_and_preserves_revocation_intent(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->actingAs($this->user('owner', 'all'));

        // Replacing HTTP stubs after authorization simulates an actual
        // connection refusal at the WordPress revocation endpoint.
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake(static fn (Request $request) => Http::failedConnection(
            'cURL error 7: Connection refused PRIVATE_OAUTH_TOKEN_SHOULD_NEVER_LOG',
        ));

        Log::spy();
        $result = $this->post('/admin/targets/alpha/disconnect')
            ->assertAdminRedirect('/admin/targets/alpha')
            ->assertSessionHasErrors('target')
            ->assertSessionHas('diagnostic_code', 'network_failure')
            ->assertSessionHas('diagnostic_stage', 'tcp_connect');
        $reference = (string) session('diagnostic_reference');
        self::assertTrue(Str::isUuid($reference));
        $result->assertHeader('X-Correlation-ID', $reference);

        $this->assertDatabaseHas('downstream_oauth_revocation_intents', [
            'target_record_id' => $target->getKey(),
            'kind' => 'disconnect',
        ]);
        self::assertSame(1, TargetCredential::query()->where('target_record_id', $target->getKey())->count());
        self::assertSame(TargetConnectionState::Error, $target->fresh()->connection_state);
        self::assertSame('network_failure', $target->fresh()->last_error_code);

        $this->get((string) $result->headers->get('Location'))->assertOk()
            ->assertSee('Credential revocation is pending')
            ->assertSee('network_failure')
            ->assertSee('tcp_connect')
            ->assertSee($reference)
            ->assertSee('What to check');

        Log::shouldHaveReceived('warning')->once()->withArgs(
            static function (string $message, array $context) use ($reference): bool {
                return $message === 'Gateway operation failure.'
                    && ($context['correlation_id'] ?? null) === $reference
                    && ($context['operation'] ?? null) === 'target-disconnect'
                    && ($context['error_code'] ?? null) === 'network_failure'
                    && ($context['failure_stage'] ?? null) === 'tcp_connect'
                    && ($context['request_not_sent'] ?? null) === true
                    && ! str_contains(json_encode($context, JSON_THROW_ON_ERROR), 'PRIVATE_OAUTH_TOKEN');
            },
        );
    }

    public function test_admin_connection_discovery_retains_actionable_public_dns_rejection_context(): void
    {
        $target = $this->target('alpha');
        $this->actingAs($this->user('owner', 'all'));
        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return $host === 'alpha.example.test' ? ['127.0.0.1'] : ['1.1.1.1'];
            }
        });

        Log::spy();
        $response = $this->post('/admin/targets/alpha/test', [
            'base_url' => 'https://user:DO_NOT_LOG_PASSWORD@evil.example.test/?token=DO_NOT_LOG_TOKEN',
        ])->assertAdminRedirect('/admin/targets/alpha')
            ->assertSessionHasErrors('target')
            ->assertSessionHas('diagnostic_code', 'unsafe_target')
            ->assertSessionHas('diagnostic_stage', 'dns_lookup')
            ->assertSessionHas('diagnostic_context', static fn (array $context): bool => ($context['outbound_address_source'] ?? null) === 'dns'
                && ($context['outbound_rejection_reason'] ?? null) === 'dns_non_public'
                && ($context['outbound_rejected_address'] ?? null) === '127.0.0.1'
                && ($context['outbound_address_class'] ?? null) === 'loopback'
            );

        $reference = (string) session('diagnostic_reference');
        self::assertTrue(Str::isUuid($reference));
        $response->assertHeader('X-Correlation-ID', $reference);
        $html = $this->get((string) $response->headers->get('Location'))->assertOk()
            ->assertSee('unsafe_target')
            ->assertSee('127.0.0.1')
            ->assertSee('loopback')
            ->assertSee('/etc/hosts')
            ->assertSee($reference)
            ->getContent();
        self::assertStringNotContainsString('DO_NOT_LOG_PASSWORD', $html);
        self::assertStringNotContainsString('DO_NOT_LOG_TOKEN', $html);
        self::assertStringNotContainsString('DO_NOT_LOG_PASSWORD', json_encode(session('diagnostic_context'), JSON_THROW_ON_ERROR));
        self::assertSame(0, TargetCredential::query()->count());

        Log::shouldHaveReceived('warning')->once()->withArgs(static function (string $message, array $context): bool {
            $evidence = json_encode($context, JSON_THROW_ON_ERROR);

            return $message === 'Gateway operation failure.'
                && ($context['outbound_rejected_address'] ?? null) === '127.0.0.1'
                && ! str_contains($evidence, 'DO_NOT_LOG_PASSWORD')
                && ! str_contains($evidence, 'DO_NOT_LOG_TOKEN');
        });
    }

    public function test_uncertain_disconnect_cannot_replay_and_requires_wordpress_side_attestation(): void
    {
        $alpha = $this->target('alpha');
        $service = app(WpAiBridgeTargetConnectionService::class);
        $this->pair($alpha);
        $baselineLevel = DB::transactionLevel();
        $credential = $this->credential($alpha);
        $authority = $credential->authorityFingerprint();
        $material = $credential->materialFingerprint();
        $this->failRevocation = true;

        try {
            $service->disconnect($alpha);
            self::fail('Failed remote revocation was treated as successful.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('revocation_failed', $exception->reason);
        }

        self::assertSame(TargetConnectionState::Error, $alpha->refresh()->connection_state);
        self::assertSame('revocation_failed', $alpha->last_error_code);
        self::assertSame(1, DB::table('downstream_oauth_revocation_intents')->count());
        self::assertSame(1, DB::table('target_credentials')->count());
        self::assertSame(1, $credential->fresh()->authority_revision);
        self::assertNotSame($authority, $credential->fresh()->authorityFingerprint());
        self::assertSame($material, $credential->fresh()->materialFingerprint());
        $intentBefore = (array) DB::table('downstream_oauth_revocation_intents')->sole();
        $failureAt = $alpha->getRawOriginal('last_failure_at');
        $this->failMetadataCheck($alpha);
        $service->testConnection($alpha);
        self::assertSame($intentBefore, (array) DB::table('downstream_oauth_revocation_intents')->sole());
        self::assertSame($failureAt, $alpha->refresh()->getRawOriginal('last_failure_at'));
        self::assertSame('revocation_failed', $alpha->last_failure_code);
        self::assertSame('revocation_failed', $alpha->last_error_code,
            'A successful metadata probe must not mask unresolved credential revocation.');
        try {
            $service->accessToken($alpha);
            self::fail('Revocation-pending credential was used.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('revocation_pending', $exception->reason);
        }
        try {
            $service->begin($alpha);
            self::fail('Revocation-pending credential was reauthorized.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('revocation_pending', $exception->reason);
        }

        $this->failRevocation = false;
        $intentId = (string) DB::table('downstream_oauth_revocation_intents')->value('id');
        $attempts = $this->revocationTokenAttempts;
        try {
            $service->disconnect($alpha, $intentId);
            self::fail('A WordPress HTTP 400 revoke was blindly replayed.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('revocation_uncertain', $exception->reason);
        }
        self::assertSame($attempts, $this->revocationTokenAttempts);
        // This models the Owner's separate saved WordPress client-approval
        // removal. The Gateway intentionally cannot verify that change.
        DB::table('downstream_oauth_revocation_intents')->where('id', $intentId)
            ->update(['updated_at' => now()->subMinutes(3)]);
        $service->reconcileRevokedDisconnect($alpha, $intentId, static function (Target $locked): void {
            app(ActivityRecorder::class)
                ->recordRequired((string) Str::uuid(), 'wordpress-disconnect-remote-revocation-attested',
                    'operator-attested', $locked);
        }, static fn (): bool => true);
        self::assertSame(TargetConnectionState::Disconnected, $alpha->refresh()->connection_state);
        self::assertSame(0, DB::table('downstream_oauth_revocation_intents')->count());
        self::assertSame(0, DB::table('target_credentials')->count());
        self::assertSame(0, DB::table('downstream_oauth_credential_metadata')->count());
        self::assertTrue($this->outboundTransactionLevels !== []);
        foreach ($this->outboundTransactionLevels as $level) {
            self::assertSame($baselineLevel, $level, 'Network I/O occurred while another DB transaction was held.');
        }
    }

    public function test_authoritative_denial_consumes_state_but_missing_issuer_does_not(): void
    {
        $alpha = $this->target('alpha');
        $service = app(WpAiBridgeTargetConnectionService::class);
        $url = $service->begin($alpha);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $args);

        try {
            $service->completeCallback($args['state'], null, null, 'access_denied');
            self::fail('Unsigned denial was accepted.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('issuer_mismatch', $exception->reason);
        }
        self::assertSame(TargetConnectionState::Pending, $alpha->refresh()->connection_state);

        try {
            $service->completeCallback($args['state'], null, 'https://alpha.example.test', 'access_denied');
            self::fail('OAuth denial became success.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('authorization_denied', $exception->reason);
        }
        self::assertSame(TargetConnectionState::Disconnected, $alpha->refresh()->connection_state);
        self::assertSame('oauth_access_denied', $alpha->last_error_code);
        self::assertSame(0, DB::table('downstream_oauth_flows')->count());
        $this->failMetadataCheck($alpha);
        $service->testConnection($alpha->fresh());
        self::assertSame('oauth_access_denied', $alpha->refresh()->last_error_code);
        self::assertSame('oauth_access_denied', $alpha->last_failure_code);
        self::assertSame(TargetConnectionState::Disconnected, $alpha->connection_state);

    }

    public function test_admin_callback_and_access_gates_operate_on_target_not_old_site_routes(): void
    {
        $owner = $this->user('owner', 'all');
        $operator = $this->user('operator', 'selected');
        $alpha = $this->target('alpha');
        $beta = $this->target('beta');

        $this->actingAs($operator)->post('/admin/targets/beta/connect')->assertForbidden();
        $this->post('/admin/targets/beta/disconnect')->assertForbidden();
        $this->actingAs($owner)->get('/admin/targets/alpha')->assertOk()
            ->assertSee('Authorize WordPress');
        $response = $this->post('/admin/targets/alpha/connect');
        $response->assertStatus(303);
        $handoffUrl = (string) $response->headers->get('Location');
        self::assertStringStartsWith('/admin/targets/alpha/external-authorization/', (string) parse_url($handoffUrl, PHP_URL_PATH));
        self::assertStringNotContainsString('state=', $handoffUrl);

        $handoff = $this->get($handoffUrl)->assertOk()
            ->assertHeader('Referrer-Policy', 'no-referrer');
        self::assertStringContainsString("form-action 'self'", (string) $handoff->headers->get('Content-Security-Policy'));
        $html = html_entity_decode($handoff->getContent(), ENT_QUOTES | ENT_HTML5);
        self::assertSame(1, preg_match('/<meta http-equiv="refresh" content="0;url=([^"]+)">/', $html, $matches));
        $url = $matches[1];
        self::assertStringStartsWith('https://alpha.example.test/wp-ai-bridge/oauth/authorize?', $url);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $args);
        self::assertArrayHasKey('state', $args);

        // The handoff is consumed, and refreshing its GET cannot issue OAuth
        // again or replay the original Admin POST.
        $this->get($handoffUrl)->assertAdminRedirect('/admin/targets/alpha')
            ->assertSessionHasErrors('target');
        self::assertSame(1, DB::table('downstream_oauth_flows')->count());

        $this->get('/oauth/targets/callback?'.http_build_query([
            'state' => $args['state'],
            'code' => 'alpha-code',
            'iss' => 'https://alpha.example.test',
        ]))->assertAdminRedirect('/admin/targets/alpha');

        $this->get('/admin/targets/alpha')->assertOk()
            ->assertSee('Reauthorize')
            ->assertSee('Disconnect WordPress')
            ->assertDontSee('alpha-refresh');
        self::assertSame(TargetConnectionState::Connected, $alpha->refresh()->connection_state);
        self::assertSame(TargetConnectionState::Disconnected, $beta->refresh()->connection_state);

        $this->post('/admin/targets/alpha/disconnect')->assertAdminRedirect('/admin/targets/alpha');
        $this->get('/admin/targets/alpha')->assertOk()->assertSee('Authorize WordPress');
        self::assertSame(TargetConnectionState::Disconnected, $alpha->refresh()->connection_state);
    }

    public function test_authorization_handoff_is_bound_to_admin_identity_and_expires_without_restarting_oauth(): void
    {
        $owner = $this->user('owner', 'all');
        $other = $this->user('viewer', 'all');
        $alpha = $this->target('alpha');

        $this->actingAs($owner);
        $first = (string) $this->post('/admin/targets/alpha/connect')
            ->assertStatus(303)->headers->get('Location');
        self::assertSame(1, DB::table('downstream_oauth_flows')->count());
        self::assertSame(TargetConnectionState::Pending, $alpha->fresh()->connection_state);

        // Changing the authenticated principal does not transfer the URL,
        // even if the session still carries the one-time handoff value.
        $this->actingAs($other)->get($first)
            ->assertAdminRedirect('/admin/targets/alpha')->assertSessionHasErrors('target');
        $this->actingAs($owner)->get($first)->assertAdminRedirect('/admin/targets/alpha');

        $second = (string) $this->post('/admin/targets/alpha/connect')
            ->assertStatus(303)->headers->get('Location');
        $this->travel(121)->seconds();
        $this->get($second)->assertAdminRedirect('/admin/targets/alpha')
            ->assertSessionHasErrors('target');
        self::assertSame(1, DB::table('downstream_oauth_flows')->count());
    }

    public function test_restart_of_pending_admin_authorization_rotates_state_without_duplicate_flow_or_post_replay(): void
    {
        $alpha = $this->target('alpha');
        $this->actingAs($this->user('owner', 'all'));
        $firstGet = (string) $this->post('/admin/targets/alpha/connect')
            ->assertStatus(303)->headers->get('Location');
        $firstHtml = html_entity_decode($this->get($firstGet)->assertOk()->getContent(), ENT_QUOTES | ENT_HTML5);
        self::assertSame(1, preg_match('/<meta http-equiv="refresh" content="0;url=([^"]+)">/', $firstHtml, $firstMatch));
        parse_str((string) parse_url($firstMatch[1], PHP_URL_QUERY), $firstArgs);

        $secondGet = (string) $this->post('/admin/targets/alpha/connect')
            ->assertStatus(303)->headers->get('Location');
        $secondHtml = html_entity_decode($this->get($secondGet)->assertOk()->getContent(), ENT_QUOTES | ENT_HTML5);
        self::assertSame(1, preg_match('/<meta http-equiv="refresh" content="0;url=([^"]+)">/', $secondHtml, $secondMatch));
        parse_str((string) parse_url($secondMatch[1], PHP_URL_QUERY), $secondArgs);

        self::assertNotSame($firstArgs['state'], $secondArgs['state']);
        self::assertSame(1, DB::table('downstream_oauth_flows')->count());
        self::assertSame(TargetConnectionState::Pending, $alpha->fresh()->connection_state);

        try {
            app(WpAiBridgeTargetConnectionService::class)
                ->completeCallback($firstArgs['state'], 'old-code', 'https://alpha.example.test', null);
            self::fail('Superseded authorization state was accepted.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('invalid_state', $exception->reason);
        }

        $this->get('/oauth/targets/callback?'.http_build_query([
            'state' => $secondArgs['state'], 'code' => 'alpha-code', 'iss' => 'https://alpha.example.test',
        ]))->assertAdminRedirect('/admin/targets/alpha');
        self::assertSame(TargetConnectionState::Connected, $alpha->fresh()->connection_state);
        self::assertSame(0, DB::table('downstream_oauth_flows')->count());
    }

    public function test_connected_target_reconnect_uses_the_same_secure_browser_handoff(): void
    {
        $alpha = $this->target('alpha');
        $this->pair($alpha);
        $this->actingAs($this->user('owner', 'all'));
        $handoff = (string) $this->post('/admin/targets/alpha/reconnect')
            ->assertStatus(303)->headers->get('Location');
        self::assertStringContainsString('/admin/targets/alpha/external-authorization/', $handoff);
        $html = html_entity_decode($this->get($handoff)->assertOk()->getContent(), ENT_QUOTES | ENT_HTML5);
        self::assertSame(1, preg_match('/<meta http-equiv="refresh" content="0;url=([^"]+)">/', $html, $matches));
        parse_str((string) parse_url($matches[1], PHP_URL_QUERY), $args);
        self::assertSame('S256', $args['code_challenge_method']);
        self::assertSame(TargetConnectionState::Pending, $alpha->fresh()->connection_state);
        self::assertSame(0, TargetCredential::query()->where('target_record_id', $alpha->getKey())->count());
        self::assertSame(1, DB::table('downstream_oauth_flows')->count());
    }

    public function test_external_authorization_get_rechecks_current_permission_and_cannot_be_opened_anonymously(): void
    {
        $owner = $this->user('owner', 'all');
        $this->target('alpha');
        $this->get('/admin/targets/alpha/external-authorization/'.str_repeat('a', 32))
            ->assertAdminRedirect('/admin/login');

        $this->actingAs($owner);
        $handoff = (string) $this->post('/admin/targets/alpha/connect')
            ->assertStatus(303)->headers->get('Location');

        // If the user's role is reduced after POST, the subsequent GET
        // must not expose the provider URL or bypass the new access policy.
        $owner->forceFill(['role' => 'viewer'])->save();
        $this->get($handoff)->assertForbidden();
        $this->get($handoff)->assertAdminRedirect('/admin/targets/alpha')
            ->assertSessionHasErrors('target');
    }

    public function test_changed_connector_endpoints_cannot_receive_an_existing_oauth_secret(): void
    {
        $alpha = $this->target('alpha');
        $service = app(WpAiBridgeTargetConnectionService::class);
        $this->pair($alpha);
        $config = DB::table('wp_ai_bridge_target_configs')->where('target_record_id', $alpha->getKey());

        $config->update(['oauth_revocation_url' => 'https://evil.example.test/collect']);
        try {
            $service->disconnect($alpha);
            self::fail('Credential tokens were sent to another origin.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('target_changed', $exception->reason);
        }
        Http::assertNotSent(static fn (Request $request): bool => str_contains($request->url(), 'evil.example.test'));
        self::assertSame(0, DB::table('downstream_oauth_revocation_intents')->count());
        self::assertSame(1, DB::table('target_credentials')->count());

        $config->update([
            'oauth_revocation_url' => 'https://alpha.example.test/wp-json/wp-ai-bridge/v1/oauth/revoke',
            'mcp_resource_url' => 'https://evil.example.test/mcp',
        ]);
        try {
            $service->accessToken($alpha);
            self::fail('Credential from another resource was used.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('target_changed', $exception->reason);
        }
        $config->update(['mcp_resource_url' => 'https://alpha.example.test/wp-json/wp-ai-bridge/v1/mcp']);
        self::assertSame('alpha-access', $service->accessToken($alpha));
        $service->disconnect($alpha);
        self::assertSame(0, DB::table('target_credentials')->count());
    }

    public function test_unimplemented_non_wordpress_connector_cannot_enter_wordpress_oauth_flow(): void
    {
        $owner = $this->user('owner', 'all');
        $ssh = Target::query()->create([
            'target_id' => 'ssh-only',
            'display_name' => 'SSH machine',
            'connector_type' => 'ssh_direct',
        ]);

        $this->actingAs($owner)->post('/admin/targets/ssh-only/connect')
            ->assertAdminRedirect('/admin/targets/ssh-only')
            ->assertSessionHasErrors('target');
        self::assertSame(0, DB::table('downstream_oauth_flows')->count());
        self::assertSame(0, DB::table('target_credentials')->count());
        self::assertSame('ssh_direct', $ssh->refresh()->connector_type);
        Http::assertNothingSent();
    }

    public function test_pending_unconsumed_callback_can_be_cancelled_without_issuing_tokens(): void
    {
        $alpha = $this->target('alpha');
        $service = app(WpAiBridgeTargetConnectionService::class);
        $url = $service->begin($alpha);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $args);

        $service->disconnect($alpha);
        self::assertSame(TargetConnectionState::Disconnected, $alpha->refresh()->connection_state);
        self::assertSame(0, DB::table('downstream_oauth_flows')->count());

        try {
            $service->completeCallback($args['state'], 'alpha-code', 'https://alpha.example.test', null);
            self::fail('Cancelled callback state was accepted.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('invalid_state', $exception->reason);
        }
    }

    public function test_failed_token_exchange_consumes_state_without_storing_secret_and_allows_fresh_authorization(): void
    {
        $alpha = $this->target('alpha');
        $service = app(WpAiBridgeTargetConnectionService::class);
        $url = $service->begin($alpha);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $args);
        $this->failTokenExchange = true;

        try {
            $service->completeCallback($args['state'], 'alpha-code', 'https://alpha.example.test', null);
            self::fail('Rejected token exchange was accepted.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('token_exchange_failed', $exception->reason);
        }

        self::assertSame(TargetConnectionState::ReconnectRequired, $alpha->refresh()->connection_state);
        self::assertSame(0, DB::table('target_credentials')->count());
        self::assertSame(0, DB::table('downstream_oauth_flows')->count());
        try {
            $service->completeCallback($args['state'], 'alpha-code', 'https://alpha.example.test', null);
            self::fail('Failed exchange state was replayed.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('invalid_state', $exception->reason);
        }

        $this->failTokenExchange = false;
        $this->pair($alpha);
        self::assertSame(TargetConnectionState::Connected, $alpha->refresh()->connection_state);
    }

    /** @return array<string, array{string, string}> */
    public static function oauthPreparationFailures(): array
    {
        return [
            'missing key' => ['missing', 'client_assertion_unavailable'],
            'invalid key' => ['invalid', 'client_assertion_unavailable'],
            'mismatched key' => ['mismatch', 'client_assertion_unavailable'],
            'unsafe DNS' => ['dns', 'unsafe_target'],
        ];
    }

    #[DataProvider('oauthPreparationFailures')]
    public function test_oauth_callback_local_preparation_failure_preserves_exact_flow(string $failure, string $reason): void
    {
        $target = $this->target('alpha');
        $url = app(WpAiBridgeTargetConnectionService::class)->begin($target);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $args);
        $before = DB::table('downstream_oauth_flows')->first();
        $requestCount = Http::recorded()->count();

        $this->withOAuthPreparationFailure($failure, function (callable $breakPreparation) use ($args, $reason, $failure): void {
            $service = app(WpAiBridgeTargetConnectionService::class);
            $breakPreparation();
            try {
                $service->completeCallback($args['state'], 'alpha-code', 'https://alpha.example.test', null);
                self::fail('Local preparation failure must be a typed, recoverable callback failure.');
            } catch (WpAiBridgeTargetConnectionException $exception) {
                self::assertSame($reason, $exception->reason);
                self::assertTrue($exception->diagnostics['pre_dispatch'] ?? false);
                if ($failure === 'dns') {
                    self::assertMixedDnsDiagnostic($exception->diagnostics);
                }
            }
        });

        self::assertSame($requestCount, Http::recorded()->count());
        $after = DB::table('downstream_oauth_flows')->first();
        self::assertSame($before->id, $after->id);
        self::assertSame($before->state_hash, $after->state_hash);
        self::assertSame($before->encrypted_context, $after->encrypted_context);
        self::assertSame($before->expires_at, $after->expires_at);
        self::assertNull($after->consumed_at);
        self::assertSame(TargetConnectionState::Pending, $target->refresh()->connection_state);
        self::assertSame($reason, $target->last_error_code);
        self::assertSame(0, DB::table('target_credentials')->count());

        $service = app(WpAiBridgeTargetConnectionService::class);
        try {
            $service->completeCallback($args['state'], 'alpha-code', 'https://beta.example.test', null);
            self::fail('Repair must not permit a different issuer.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('issuer_mismatch', $exception->reason);
        }
        self::assertSame($requestCount, Http::recorded()->count());
        $service->completeCallback($args['state'], 'alpha-code', 'https://alpha.example.test', null);
        self::assertSame($requestCount + 1, Http::recorded()->count());
        self::assertSame('alpha-access', $service->accessToken($target->fresh()));
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
        self::assertSame(0, DB::table('downstream_oauth_flows')->count());
    }

    /** @return array<string,array{string,string,bool}> */
    public static function callbackPreparationDiagnostics(): array
    {
        return [
            'signed-in signing failure' => ['missing', 'client_assertion_unavailable', true],
            'guest mixed DNS failure' => ['dns', 'unsafe_target', false],
        ];
    }

    #[DataProvider('callbackPreparationDiagnostics')]
    public function test_callback_preparation_failure_uses_safe_existing_diagnostic_and_exact_retry(string $failure, string $reason, bool $signedIn): void
    {
        $target = $this->target('alpha');
        if ($signedIn) {
            $this->actingAs($this->user('owner', 'all'));
        }
        $url = app(WpAiBridgeTargetConnectionService::class)->begin($target);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $args);
        $callback = '/oauth/targets/callback?'.http_build_query([
            'state' => $args['state'],
            'code' => 'private-fixture-authorization-code',
            'iss' => 'https://alpha.example.test',
        ]);
        $requestCount = Http::recorded()->count();
        Log::spy();

        $this->withOAuthPreparationFailure($failure, function (callable $breakPreparation) use ($callback, $args, $failure, $reason, $target): void {
            $breakPreparation();
            $response = $this->get($callback)->assertAdminRedirect('/admin/targets')
                ->assertSessionHas('target_connection_failed', true)
                ->assertSessionHas('diagnostic_code', $reason)
                ->assertSessionMissing('diagnostic_context')
                ->assertSessionMissing('diagnostic_stage');
            $reference = (string) session('diagnostic_reference');
            self::assertTrue(Str::isUuid($reference));
            $response->assertHeader('X-Correlation-ID', $reference);
            $keyPath = (string) config('bridge.keys.private');
            Log::shouldHaveReceived('warning')->once()->withArgs(
                static function (string $message, array $context) use ($reference, $args, $keyPath, $failure, $reason, $target): bool {
                    $serialized = json_encode($context, JSON_THROW_ON_ERROR);

                    return $message === 'Gateway operation failure.'
                        && ($context['operation'] ?? null) === 'wordpress-oauth-callback'
                        && ($context['error_code'] ?? null) === $reason
                        && ($context['correlation_id'] ?? null) === $reference
                        && ($context['request_not_sent'] ?? null) === true
                        && ($context['failure_origin'] ?? null) === 'gateway_admission'
                        && ($context['failure_stage'] ?? null) === ($failure === 'dns' ? 'dns_lookup' : 'admission')
                        && ($context['outbound_rejection_reason'] ?? null) === ($failure === 'dns' ? 'dns_non_public' : null)
                        && ($context['target_id'] ?? null) === null
                        && ($context['connector_type'] ?? null) === null
                        && ! array_key_exists('outbound_rejected_address', $context)
                        && ! array_key_exists('gateway_error_message', $context)
                        && ! str_contains($serialized, $args['state'])
                        && ! str_contains($serialized, 'private-fixture-authorization-code')
                        && ! str_contains($serialized, $keyPath)
                        && ! str_contains($serialized, '10.0.0.8')
                        && ! str_contains($serialized, 'alpha.example.test')
                        && ! str_contains($serialized, (string) $target->getKey());
                },
            );
        });

        self::assertSame($requestCount, Http::recorded()->count());
        $this->get($callback)->assertAdminRedirect('/admin/targets/alpha');
        self::assertSame($requestCount + 1, Http::recorded()->count());
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
    }

    /** @return array<string, array{string}> */
    public static function retiredCallbackFlows(): array
    {
        return ['expired' => ['expired'], 'superseded' => ['superseded']];
    }

    #[DataProvider('retiredCallbackFlows')]
    public function test_callback_preparation_repair_cannot_reopen_retired_flow(string $retirement): void
    {
        $target = $this->target('alpha');
        $service = app(WpAiBridgeTargetConnectionService::class);
        $url = $service->begin($target);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $args);
        $this->withOAuthPreparationFailure('missing', function (callable $breakPreparation) use ($service, $args): void {
            $breakPreparation();
            try {
                $service->completeCallback($args['state'], 'alpha-code', 'https://alpha.example.test', null);
                self::fail('Expected local signing failure.');
            } catch (WpAiBridgeTargetConnectionException $exception) {
                self::assertSame('client_assertion_unavailable', $exception->reason);
            }
        });

        if ($retirement === 'expired') {
            $this->travelTo(now()->addSeconds((int) config('bridge.oauth.flow_ttl_seconds') + 1));
        } else {
            $service->begin($target->fresh());
        }
        $before = (array) DB::table('downstream_oauth_flows')->first();
        $requestCount = Http::recorded()->count();
        try {
            $service->completeCallback($args['state'], 'alpha-code', 'https://alpha.example.test', null);
            self::fail('Repair reopened an expired or superseded flow.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('invalid_state', $exception->reason);
        } finally {
            $this->travelBack();
        }
        self::assertSame($before, (array) DB::table('downstream_oauth_flows')->first());
        self::assertSame($requestCount, Http::recorded()->count());
        self::assertSame(0, DB::table('target_credentials')->count());
    }

    public function test_callback_lost_remote_response_does_not_allow_retry(): void
    {
        $target = $this->target('alpha');
        $service = app(WpAiBridgeTargetConnectionService::class);
        $url = $service->begin($target);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $args);
        $this->loseCallbackResponse = true;
        $observed = false;
        $this->duringBridgeRequest = static function (Request $request) use (&$observed): void {
            self::assertStringEndsWith('/oauth/token', $request->url());
            $observed = true;
        };
        try {
            $service->completeCallback($args['state'], 'alpha-code', 'https://alpha.example.test', null);
            self::fail('Lost response must not become a successful callback.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('network_failure', $exception->reason);
        }
        self::assertTrue($observed);
        self::assertSame(TargetConnectionState::ReconnectRequired, $target->refresh()->connection_state);
        self::assertSame(0, DB::table('downstream_oauth_flows')->count());
        self::assertSame(0, DB::table('target_credentials')->count());
        $this->loseCallbackResponse = false;
        $this->duringBridgeRequest = static function (): void {
            self::fail('A possibly consumed authorization code was replayed.');
        };
        try {
            $service->completeCallback($args['state'], 'alpha-code', 'https://alpha.example.test', null);
            self::fail('Lost response reopened callback state.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('invalid_state', $exception->reason);
        }
    }

    public function test_public_metadata_checks_preserve_settled_oauth_failure_diagnostics(): void
    {
        $target = $this->target('alpha');
        $service = app(WpAiBridgeTargetConnectionService::class);
        parse_str((string) parse_url($service->begin($target), PHP_URL_QUERY), $args);
        $this->failTokenExchange = true;
        try {
            $service->completeCallback($args['state'], 'alpha-code', 'https://alpha.example.test', null);
            self::fail('Rejected exchange was accepted.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('token_exchange_failed', $exception->reason);
        }
        self::assertSame(0, DB::table('downstream_oauth_flows')->count());
        $target->refresh();
        $failureAt = $target->getRawOriginal('last_failure_at');
        $owner = $this->user('owner', 'all');
        $this->actingAs($owner);
        $context = app(TargetMcpToolHandlers::class);
        $overview = app(TargetDashboardOverview::class);
        $slot = DB::table('target_check_evidence')->where('target_record_id', $target->getKey())
            ->where('kind', 'wordpress_metadata');

        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake(static fn (Request $request) => Http::response([], 404));
        try {
            $service->testConnection($target);
            self::fail('Missing metadata was accepted.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('missing_bridge', $exception->reason);
        }
        Http::assertSentCount(1);
        self::assertSame('missing_bridge', $slot->value('error_code'));
        $target->refresh();
        self::assertSame(TargetConnectionState::ReconnectRequired, $target->connection_state);
        self::assertSame('token_exchange_failed', $target->last_error_code);
        self::assertSame('token_exchange_failed', $target->last_failure_code);
        self::assertSame($failureAt, $target->getRawOriginal('last_failure_at'));
        self::assertSame('token_exchange_failed', $context->targetContext($owner, 'alpha')['target']['last_error_code']);
        self::assertSame(1, $overview->forUser($owner)['attentionCount']);
        $this->get('/admin/targets/alpha')->assertOk()->assertSee('token_exchange_failed')
            ->assertSee('Last check failed')->assertSee('missing_bridge');

        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake(fn (Request $request) => $this->bridgeResponse($request));
        $service->testConnection($target->fresh());
        Http::assertSentCount(2);
        $target->refresh();
        self::assertSame(TargetConnectionState::ReconnectRequired, $target->connection_state);
        self::assertSame('token_exchange_failed', $target->last_error_code);
        self::assertSame('token_exchange_failed', $target->last_failure_code);
        self::assertSame($failureAt, $target->getRawOriginal('last_failure_at'));
        self::assertNull($slot->value('error_code'));
        self::assertSame('missing_bridge', $slot->value('last_failure_code'));
        self::assertSame('token_exchange_failed', $context->targetContext($owner, 'alpha')['target']['last_error_code']);
        self::assertSame(1, $overview->forUser($owner)['attentionCount']);
        $this->get('/admin/targets/alpha')->assertOk()->assertSee('token_exchange_failed')
            ->assertSee('Last check succeeded')->assertSee('Historical failure: missing_bridge')
            ->assertDontSee('Last check failed')
            ->assertDontSee('Earlier error before the most recent successful metadata check: token_exchange_failed');
        Http::assertSentCount(2);
    }

    public function test_metadata_owned_setup_error_recovers_without_clearing_an_independent_same_code_error(): void
    {
        $target = $this->target('alpha');
        $service = app(WpAiBridgeTargetConnectionService::class);
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake(static fn (Request $request) => Http::response([], 404));
        try {
            $service->begin($target);
            self::fail('Missing metadata was accepted.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('missing_bridge', $exception->reason);
        }
        self::assertSame(TargetConnectionState::Error, $target->fresh()->connection_state);
        self::assertSame('missing_bridge', $target->fresh()->last_error_code);
        self::assertSame('wordpress_metadata', $target->fresh()->getAttribute('last_error_check_kind'));

        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake(fn (Request $request) => $this->bridgeResponse($request));
        $service->testConnection($target->fresh());
        self::assertSame(TargetConnectionState::Disconnected, $target->fresh()->connection_state);
        self::assertNull($target->fresh()->last_error_code);
        self::assertNull($target->fresh()->getAttribute('last_error_check_kind'));

        // Simulate an already retained diagnostic of unproven lifecycle origin
        // whose reason happens to be the same as the previous metadata check.
        DB::table('targets')->where('id', $target->getKey())->update([
            'connection_state' => 'error', 'last_error_code' => 'missing_bridge',
        ]);
        DB::table('target_check_evidence')->where('target_record_id', $target->getKey())
            ->where('kind', 'wordpress_metadata')->update(['error_code' => 'missing_bridge']);
        $service->testConnection($target->fresh());
        self::assertSame(TargetConnectionState::Error, $target->fresh()->connection_state);
        self::assertSame('missing_bridge', $target->fresh()->last_error_code);
    }

    public function test_metadata_failure_and_success_leave_pending_oauth_callback_unchanged(): void
    {
        $target = $this->target('alpha');
        $service = app(WpAiBridgeTargetConnectionService::class);
        parse_str((string) parse_url($service->begin($target), PHP_URL_QUERY), $args);
        $flow = (array) DB::table('downstream_oauth_flows')->sole();
        $this->failMetadataCheck($target);
        self::assertSame(TargetConnectionState::Pending, $target->refresh()->connection_state);
        self::assertNull($target->last_error_code);
        self::assertSame($flow, (array) DB::table('downstream_oauth_flows')->sole());
        $service->testConnection($target->fresh());
        self::assertSame($flow, (array) DB::table('downstream_oauth_flows')->sole());
        self::assertSame(TargetConnectionState::Pending, $target->refresh()->connection_state);
        $service->completeCallback($args['state'], 'alpha-code', 'https://alpha.example.test', null);
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
        self::assertNull($target->last_error_code);
        self::assertNull($target->getAttribute('last_error_check_kind'));
    }

    public function test_callback_in_flight_is_fenced_against_disconnect(): void
    {
        $alpha = $this->target('alpha');
        $service = app(WpAiBridgeTargetConnectionService::class);
        $url = $service->begin($alpha);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $args);
        $this->attemptConcurrentDisconnect = true;

        $service->completeCallback($args['state'], 'alpha-code', 'https://alpha.example.test', null);
        self::assertTrue($this->sawCallbackFence);
        self::assertSame(TargetConnectionState::Connected, $alpha->refresh()->connection_state);
        self::assertSame('alpha-access', $service->accessToken($alpha));
    }

    public function test_target_refresh_rotates_expired_credentials_with_generation_fencing_and_no_network_under_lock(): void
    {
        $alpha = $this->target('alpha');
        $beta = $this->target('beta');
        $service = app(WpAiBridgeTargetConnectionService::class);
        $this->pair($alpha);
        $this->pair($beta);
        $this->expire($alpha);
        $baseline = DB::transactionLevel();
        $oldCredential = $this->credential($alpha);
        $authority = $oldCredential->authorityFingerprint();
        $material = $oldCredential->materialFingerprint();

        self::assertSame('alpha-rotated-access', $service->accessToken($alpha));
        self::assertSame('alpha-rotated-access', $service->accessToken($alpha));
        self::assertSame('beta-access', $service->accessToken($beta));
        self::assertSame(1, $this->refreshCalls);
        self::assertSame($authority, $this->credential($alpha)->authorityFingerprint());
        self::assertNotSame($material, $this->credential($alpha)->materialFingerprint());
        self::assertSame(2, (int) DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $this->credential($alpha)->getKey())->value('generation'));
        self::assertSame(1, (int) DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $this->credential($beta)->getKey())->value('generation'));
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame('alpha-rotated-refresh', app(WpAiBridgeTargetVault::class)
            ->openCredential($alpha, $this->credential($alpha))['refresh_token']);

        foreach ($this->outboundTransactionLevels as $level) {
            self::assertSame($baseline, $level, 'Refresh performed remote I/O inside a database transaction.');
        }
    }

    /** @return array<string,array{string}> */
    public static function recoveryClaimChanges(): array
    {
        return [
            'different intent' => ['replacement'],
            'disappeared intent, expired bearer' => ['missing'],
            'same grant successor' => ['successor'],
            'expired successor' => ['expired_successor'],
            'superseded semantic grant' => ['grant'],
            'changed predecessor material' => ['material'],
            'unchanged exact intent' => ['exact'],
        ];
    }

    #[DataProvider('recoveryClaimChanges')]
    public function test_ambiguous_recovery_is_exact_at_locked_claim(string $change): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $this->failRefreshOnce = true;
        $service = app(WpAiBridgeTargetConnectionService::class);
        $authorized = true;
        $armed = false;
        $changed = false;
        $originalId = null;
        $replacementId = (string) Str::ulid();
        $initialFingerprint = $this->credential($target)->dispatchFingerprint();

        Sleep::fake();
        Sleep::whenFakingSleep(function () use ($target, &$authorized, &$armed, &$originalId, $change): void {
            $authorized = false;
            $originalId = (string) DB::table('downstream_oauth_refresh_intents')->value('id');
            DB::table('downstream_oauth_refresh_intents')->update(['created_at' => now()->subSeconds(20)]);
            // Simulate another lifecycle operation returning the Target to
            // Connected. Its intent/material change occurs at locked claim.
            if (in_array($change, ['missing', 'successor', 'expired_successor'], true)) {
                $target->forceFill(['connection_state' => TargetConnectionState::Connected])->save();
            }
            $armed = true;
        });
        DB::listen(function (QueryExecuted $query) use ($target, $change, &$armed, &$changed, $replacementId): void {
            $sql = str_replace(['"', chr(96)], '', strtolower($query->sql));
            if (! $armed || $changed || ! str_contains($sql, 'from targets where targets.id = ?')
                || ! in_array('withLockedTarget', array_column(debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS), 'function'), true)) {
                return;
            }
            $changed = true;
            $armed = false;
            if ($change === 'replacement') {
                DB::table('downstream_oauth_refresh_intents')->update(['id' => $replacementId]);
            } elseif ($change === 'grant') {
                $this->credential($target)->supersedeAuthority();
            } elseif ($change === 'material') {
                $this->expire($target);
            } elseif (in_array($change, ['missing', 'successor', 'expired_successor'], true)) {
                if ($change !== 'missing') {
                    $credential = $this->credential($target);
                    $vault = app(WpAiBridgeTargetVault::class);
                    $prior = $vault->openCredential($target, $credential);
                    $expiry = $change === 'successor' ? now()->addHour() : now()->subMinute();
                    $credential->forceFill(['encrypted_payload' => $vault->sealCredential(
                        $target, $prior['client_id'], $prior['resource_url'],
                        'alpha-concurrent-access', 'alpha-concurrent-refresh', $expiry, $prior['scopes'],
                    )])->save();
                    DB::table('downstream_oauth_credential_metadata')->where('credential_id', $credential->getKey())
                        ->update(['generation' => 2, 'access_expires_at' => $expiry, 'refresh_due_at' => now()->subMinute()]);
                }
                DB::table('downstream_oauth_refresh_intents')->delete();
            }
        });

        try {
            $result = $service->routingContextWithRecovery($target, authorize: static function () use (&$authorized): bool {
                return $authorized;
            });
            if (! in_array($change, ['exact', 'successor'], true)) {
                self::fail('Old recovery selected unrelated or fresh authority.');
            }
            self::assertSame($change === 'exact' ? 'alpha-rotated-access' : 'alpha-concurrent-access', $result['access_token']);
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertNotContains($change, ['exact', 'successor']);
            self::assertContains($exception->reason, ['refresh_pending', 'refresh_conflict', 'target_changed']);
        } finally {
            Sleep::fake(false);
        }
        self::assertTrue($changed, 'The deterministic mutation-boundary barrier must run.');
        self::assertFalse($authorized);
        self::assertSame($change === 'exact' ? 2 : 1, $this->refreshCalls);
        if (in_array($change, ['exact', 'successor'], true)) {
            self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
            self::assertSame(2, (int) DB::table('downstream_oauth_credential_metadata')->value('generation'));
        } else {
            // The deterministic SQLite barrier injects the competing state
            // inside the claim transaction; its rejection rolls the injected
            // mutation back as well. No extra claim or token send survives.
            $this->assertDatabaseHas('downstream_oauth_refresh_intents', ['id' => $originalId, 'attempts' => 1]);
            self::assertSame($initialFingerprint, $this->credential($target)->dispatchFingerprint());
            self::assertSame(1, (int) DB::table('downstream_oauth_credential_metadata')->value('generation'));
        }
    }

    public function test_ambiguous_recovery_cannot_follow_a_retired_route(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $relay = $this->relay('replacement-route', 46081);
        $this->failRefreshOnce = true;
        $service = app(WpAiBridgeTargetConnectionService::class);
        $bindings = app(TargetTransportBinding::class);

        Sleep::fake();
        Sleep::whenFakingSleep(function () use ($target, $relay, $bindings): void {
            DB::table('downstream_oauth_refresh_intents')->update(['created_at' => now()->subSeconds(20)]);
            self::assertTrue($bindings->change($target->fresh(), $bindings->revision($target->fresh()), $relay->relay_id));
        });
        try {
            $service->routingContextWithRecovery($target);
            self::fail('Recovery followed a different route.');
        } catch (WpAiBridgeTargetConnectionException|OutboundRequestException $exception) {
            self::assertContains($exception->reason, ['target_changed', 'refresh_conflict', 'relay_unavailable']);
        } finally {
            Sleep::fake(false);
        }

        self::assertSame(1, $this->refreshCalls);
        self::assertSame(1, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
        self::assertSame(1, (int) DB::table('downstream_oauth_credential_metadata')->value('generation'));
        self::assertSame(1, $target->fresh()->transport_revision);
    }

    /** @return array<string,array{int,int,?int}> */
    public static function concurrentRefreshClaims(): array
    {
        return [
            'first attempt' => [1, 0, 5],
            'legacy timeout' => [1, 0, null],
            'recovery still settling after admission window' => [2, 47, 20],
        ];
    }

    #[DataProvider('concurrentRefreshClaims')]
    public function test_concurrent_reader_reuses_only_a_committed_refresh_successor(int $attempts, int $age, ?int $timeout): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $credential = $this->credential($target);
        $this->seedPendingRefresh($target, $age, $attempts);
        DB::table('downstream_oauth_refresh_intents')->update([
            'request_timeout_seconds' => $timeout,
            'updated_at' => $attempts === 2 ? now()->subSeconds(5) : now(),
        ]);
        $sleeps = 0;

        Sleep::fake();
        Sleep::whenFakingSleep(function () use ($target, $credential, &$sleeps): void {
            $sleeps++;
            if ($sleeps !== 1) {
                return;
            }

            // Another process finishes the original remote exchange and
            // atomically persists the rotated credential. The waiting reader
            // itself may never send a second rotating-token HTTP request.
            DB::transaction(function () use ($target, $credential): void {
                $vault = app(WpAiBridgeTargetVault::class);
                $prior = $vault->openCredential($target, $credential);
                $credential->forceFill(['encrypted_payload' => $vault->sealCredential(
                    $target, $prior['client_id'], $prior['resource_url'],
                    'alpha-concurrent-access', 'alpha-concurrent-refresh',
                    now()->addHour(), $prior['scopes'],
                )])->save();
                DB::table('downstream_oauth_credential_metadata')
                    ->where('credential_id', $credential->getKey())
                    ->update([
                        'generation' => 2,
                        'access_expires_at' => now()->addHour(),
                        'refresh_expires_at' => now()->addMonth(),
                        'refresh_due_at' => now()->addWeeks(2),
                    ]);
                DB::table('downstream_oauth_refresh_intents')
                    ->where('target_record_id', $target->getKey())->delete();
            });
        });

        try {
            self::assertSame('alpha-concurrent-access',
                app(WpAiBridgeTargetConnectionService::class)
                    ->routingContextWithRecovery($target)['access_token']);
            self::assertSame(1, $sleeps);
            self::assertSame(0, $this->refreshCalls);
            self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
        } finally {
            Sleep::fake(false);
        }
    }

    /** @return array<string,array{string}> */
    public static function concurrentSuccessorChanges(): array
    {
        return [
            'different pending intent' => ['replacement'],
            'changed route while pending' => ['route'],
            'valid successor but caller revoked' => ['authority'],
            'expired successor' => ['expired'],
            'superseded successor grant' => ['grant'],
        ];
    }

    #[DataProvider('concurrentSuccessorChanges')]
    public function test_waiting_reader_cannot_acquire_unrelated_or_new_refresh_authority(string $change): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $this->seedPendingRefresh($target);
        $replacementId = (string) Str::ulid();
        $sleeps = 0;

        Sleep::fake();
        Sleep::whenFakingSleep(function () use ($target, $change, $replacementId, &$sleeps): void {
            if (++$sleeps !== 1) {
                return;
            }

            // Unlike the locked-claim barrier, this state is committed before
            // the waiting reader reacquires its Target lock.
            if ($change === 'replacement') {
                DB::table('downstream_oauth_refresh_intents')->update([
                    'id' => $replacementId, 'created_at' => now()->subSeconds(20),
                ]);

                return;
            }

            if ($change === 'route') {
                DB::table('targets')->where('id', $target->getKey())->increment('transport_revision');

                return;
            }

            DB::transaction(function () use ($target, $change): void {
                $credential = $this->credential($target);
                $vault = app(WpAiBridgeTargetVault::class);
                $prior = $vault->openCredential($target, $credential);
                $expiry = $change === 'expired' ? now()->subMinute() : now()->addHour();
                $credential->forceFill(['encrypted_payload' => $vault->sealCredential(
                    $target, $prior['client_id'], $prior['resource_url'],
                    'alpha-concurrent-access', 'alpha-concurrent-refresh', $expiry, $prior['scopes'],
                )])->save();
                if ($change === 'grant') {
                    $credential->supersedeAuthority();
                }
                DB::table('downstream_oauth_credential_metadata')->where('credential_id', $credential->getKey())
                    ->update(['generation' => 2, 'access_expires_at' => $expiry, 'refresh_due_at' => now()->subSecond()]);
                DB::table('downstream_oauth_refresh_intents')->delete();
            });
        });

        $service = app(WpAiBridgeTargetConnectionService::class);
        try {
            $service->routingContextWithRecovery($target, authorize: static fn (): bool => false);
            self::fail('A waiting reader accepted unrelated or expired refresh authority.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertContains($exception->reason, ['refresh_pending', 'refresh_conflict', 'forbidden']);
        } finally {
            Sleep::fake(false);
        }

        self::assertSame(1, $sleeps);
        self::assertSame(0, $this->refreshCalls);
        if ($change === 'replacement') {
            $this->assertDatabaseHas('downstream_oauth_refresh_intents', ['id' => $replacementId, 'attempts' => 1]);
            self::assertSame(1, (int) DB::table('downstream_oauth_credential_metadata')->value('generation'));

            return;
        }

        if ($change === 'route') {
            self::assertSame(1, DB::table('downstream_oauth_refresh_intents')->count());
            self::assertSame(1, (int) DB::table('downstream_oauth_credential_metadata')->value('generation'));

            return;
        }

        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(2, (int) DB::table('downstream_oauth_credential_metadata')->value('generation'));
        if ($change === 'expired') {
            try {
                $service->routingContext($target, authorize: static fn (): bool => false);
                self::fail('Fresh ordinary rotation requires current admission.');
            } catch (WpAiBridgeTargetConnectionException $exception) {
                self::assertSame('forbidden', $exception->reason);
            }
            self::assertSame(0, $this->refreshCalls);
            self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
            self::assertSame('alpha-rotated-access',
                $service->routingContext($target, authorize: static fn (): bool => true)['access_token']);
            self::assertSame(1, $this->refreshCalls);
        }
    }

    public function test_concurrent_reader_does_not_trust_a_removed_intent_without_new_credential_generation(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $this->seedPendingRefresh($target);

        Sleep::fake();
        Sleep::whenFakingSleep(static function () use ($target): void {
            DB::table('downstream_oauth_refresh_intents')
                ->where('target_record_id', $target->getKey())->delete();
        });

        try {
            app(WpAiBridgeTargetConnectionService::class)
                ->routingContextWithRecovery($target);
            self::fail('An unverified disappearing intent was accepted.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_pending', $exception->reason);
        } finally {
            Sleep::fake(false);
        }
        self::assertSame(0, $this->refreshCalls);
        self::assertSame(1, (int) DB::table('downstream_oauth_credential_metadata')->value('generation'));
    }

    public function test_concurrent_refresh_wait_respects_caller_deadline_without_replay(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $this->seedPendingRefresh($target);
        DB::table('downstream_oauth_refresh_intents')->update(['request_timeout_seconds' => 20]);
        $started = hrtime(true);
        try {
            app(WpAiBridgeTargetConnectionService::class)->routingContextWithRecovery($target, deadlineNs: $started + 300_000_000);
            self::fail('Unresolved refresh returned a credential.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_pending', $exception->reason);
        }
        $elapsed = (hrtime(true) - $started) / 1_000_000_000;
        self::assertGreaterThanOrEqual(0.25, $elapsed);
        self::assertLessThan(2, $elapsed);
        self::assertSame(0, $this->refreshCalls);
        self::assertSame(1, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
    }

    public function test_definitively_rejected_refresh_does_not_start_successor_wait_from_terminal_timestamp(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $this->seedPendingRefresh($target, 1, 2);
        $target->forceFill(['connection_state' => TargetConnectionState::Error, 'last_error_code' => 'refresh_rejected',
            'last_failure_at' => now()])->save();

        Sleep::fake();
        try {
            app(WpAiBridgeTargetConnectionService::class)->routingContextWithRecovery($target);
            self::fail('Rejected refresh returned a credential.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_pending', $exception->reason);
        } finally {
            Sleep::assertNeverSlept();
            Sleep::fake(false);
        }
        self::assertSame(0, $this->refreshCalls);
    }

    public function test_old_ambiguous_refresh_does_not_wait_or_replay_from_another_reader(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $this->seedPendingRefresh($target, ageSeconds: 120, attempts: 2);

        Sleep::fake();
        try {
            app(WpAiBridgeTargetConnectionService::class)
                ->routingContextWithRecovery($target);
            self::fail('A stale, twice-attempted rotating grant was replayed.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_pending', $exception->reason);
        } finally {
            Sleep::assertNeverSlept();
            Sleep::fake(false);
        }
        self::assertSame(0, $this->refreshCalls);
    }

    public function test_tcp_refusal_on_initial_refresh_is_definitively_unconsumed(): void
    {
        $this->assertFirstConnectionFailureDefersRefresh('connect');
    }

    public function test_tls_certificate_failure_on_initial_refresh_is_definitively_unconsumed(): void
    {
        $this->assertFirstConnectionFailureDefersRefresh('tls');
    }

    public function test_connection_timeout_on_initial_refresh_is_definitively_unconsumed(): void
    {
        $this->assertFirstConnectionFailureDefersRefresh('connect_timeout');
    }

    public function test_uncertain_network_timeout_does_not_clear_first_refresh_intent(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $service = app(WpAiBridgeTargetConnectionService::class);
        $this->refreshTransportFailure = 'network_timeout';
        config(['bridge.timing.enabled' => true]);
        Log::spy();

        try {
            $service->accessToken($target);
            self::fail('An uncertain post-send timeout must not clear the rotating-token intent.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }

        self::assertSame(1, $this->refreshCalls);
        self::assertSame(0, $this->refreshHandledByBridge);
        self::assertSame(1, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
        self::assertSame(TargetConnectionState::Error, $target->refresh()->connection_state);
        self::assertSame('refresh_ambiguous', $target->last_error_code);
        self::assertSame(1, DB::table('target_credentials')->count());
        Log::shouldHaveReceived('warning')->withArgs(static fn (string $message, array $context): bool => $message === 'WordPress OAuth refresh transport outcome ambiguous.'
            && ($context['cause_code'] ?? null) === 'network_failure'
            && ($context['failure_stage'] ?? null) === 'request_timeout'
            && isset($context['timing']['dns_policy_ms'], $context['timing']['http_transport_ms'])
            && ($context['request_not_sent'] ?? null) === false
            && ($context['recovery_attempt'] ?? null) === false
            && ! str_contains(json_encode($context, JSON_THROW_ON_ERROR), 'alpha-refresh')
        )->once();
    }

    public function test_connection_refusal_during_one_shot_recovery_does_not_clear_prior_ambiguity(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $service = app(WpAiBridgeTargetConnectionService::class);
        $this->failRefreshOnce = true;

        try {
            $service->accessToken($target);
            self::fail('An ambiguous original refresh cannot count as completed.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }

        DB::table('downstream_oauth_refresh_intents')
            ->update(['created_at' => now()->subSeconds(20)]);
        $this->refreshTransportFailure = 'connect';

        try {
            $service->accessToken($target);
            self::fail('A connection failure on recovery cannot erase a possibly rotated predecessor.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }

        self::assertSame(2, $this->refreshCalls);
        self::assertSame(1, $this->refreshHandledByBridge);
        self::assertSame(2, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
        self::assertSame(TargetConnectionState::Error, $target->refresh()->connection_state);
        self::assertSame(1, DB::table('target_credentials')->count());
        $this->refreshTransportFailure = null;

        try {
            $service->accessToken($target);
            self::fail('A third attempt must remain fenced even after TCP recovers.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_pending', $exception->reason);
        }
        self::assertSame(2, $this->refreshCalls);
    }

    public function test_mixed_dns_policy_on_first_refresh_preserves_grant_and_rejects_http_dispatch(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $before = app(WpAiBridgeTargetVault::class)
            ->openCredential($target, $this->credential($target));

        $dns = $this->installSwitchablePrivateDnsFixture();
        $dns->reject = true;
        $service = app(WpAiBridgeTargetConnectionService::class);
        Log::spy();

        try {
            $service->routingContextWithRecovery($target);
            self::fail('Private DNS must be rejected before the token exchange.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_unavailable', $exception->reason);
            self::assertMixedDnsDiagnostic($exception->diagnostics);
        }

        self::assertSame(0, $this->refreshCalls);
        self::assertSame(0, $this->refreshHandledByBridge);
        Log::shouldHaveReceived('warning')->withArgs(static function (string $message, array $context): bool {
            if ($message !== 'WordPress OAuth refresh failed before dispatch.' || ($context['cause_code'] ?? null) !== 'unsafe_target') {
                return false;
            }
            self::assertMixedDnsDiagnostic($context);
            self::assertTrue(Str::isUuid($context['correlation_id'] ?? ''));
            self::assertTrue($context['request_not_sent']);
            self::assertFalse($context['recovery_attempt']);

            return true;
        })->once();
        $this->assertDeferredFirstRefreshIsUnconsumed($target, $before['refresh_token']);

        $dns->reject = false;
        $this->makeRefreshDueNow($target);
        self::assertSame('alpha-rotated-access', $service->accessToken($target));
        self::assertSame(1, $this->refreshCalls);
        self::assertSame(1, $this->refreshHandledByBridge);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
    }

    public function test_unavailable_signing_key_on_first_refresh_preserves_grant_and_retries_after_repair(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $before = app(WpAiBridgeTargetVault::class)
            ->openCredential($target, $this->credential($target));
        $originalKeyPath = (string) config('bridge.keys.private');
        config()->set('bridge.keys.private', sys_get_temp_dir().'/absent-gateway-key-'.Str::random(20));
        $service = app(WpAiBridgeTargetConnectionService::class);

        try {
            $service->routingContextWithRecovery($target);
            self::fail('Missing signing material must not leave an orphan refresh intent.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_unavailable', $exception->reason);
        } finally {
            config()->set('bridge.keys.private', $originalKeyPath);
        }

        self::assertSame(0, $this->refreshCalls);
        $this->assertDeferredFirstRefreshIsUnconsumed($target, $before['refresh_token']);
        $this->makeRefreshDueNow($target);
        self::assertSame('alpha-rotated-access', $service->accessToken($target));
        self::assertSame(1, $this->refreshHandledByBridge);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
    }

    public function test_mismatched_signing_key_on_first_refresh_is_unconsumed_and_recoverable(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $before = app(WpAiBridgeTargetVault::class)
            ->openCredential($target, $this->credential($target));

        // Generate an unrelated *test-only* RSA private key, never touch the
        // currently configured Gateway signing material or real credentials.
        $unrelated = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        self::assertNotFalse($unrelated);
        self::assertTrue(openssl_pkey_export($unrelated, $unrelatedPem));
        $temporary = tempnam(sys_get_temp_dir(), 'mcp-gateway-key-fixture-');
        self::assertNotFalse($temporary);
        $original = (string) config('bridge.keys.private');
        try {
            self::assertNotFalse(file_put_contents($temporary, $unrelatedPem));
            config()->set('bridge.keys.private', $temporary);
            $service = app(WpAiBridgeTargetConnectionService::class);
            try {
                $service->accessToken($target);
                self::fail('A mismatched RSA keypair must not leave a remote token attempt or an orphan intent.');
            } catch (WpAiBridgeTargetConnectionException $exception) {
                self::assertSame('refresh_unavailable', $exception->reason);
            }
        } finally {
            config()->set('bridge.keys.private', $original);
            unlink($temporary);
        }

        self::assertSame(0, $this->refreshCalls);
        $this->assertDeferredFirstRefreshIsUnconsumed($target, $before['refresh_token']);
        $this->makeRefreshDueNow($target);
        self::assertSame('alpha-rotated-access', app(WpAiBridgeTargetConnectionService::class)->accessToken($target));
        self::assertSame(1, $this->refreshHandledByBridge);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
    }

    public function test_weak_but_matching_rsa_key_jwt_domain_exception_does_not_orphan_first_refresh(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $credential = $this->credential($target);
        $credentialId = (string) $credential->getKey();
        $ciphertext = (string) $credential->getRawOriginal('encrypted_payload');
        $secret = app(WpAiBridgeTargetVault::class)->openCredential($target, $credential);
        $service = app(WpAiBridgeTargetConnectionService::class);
        Log::spy();

        $this->withMatchingWeakRsaSigningKeys(function () use ($service, $target): void {
            // Exercise the actual locked firebase/php-jwt RSA 2048-bit policy.
            // The Gateway's earlier parse/match checks must all succeed.
            $this->assertJwtRejectsWeakButMatchingKey();

            try {
                $service->accessToken($target);
                self::fail('A locally rejected JWT must not orphan an unused offline refresh.');
            } catch (WpAiBridgeTargetConnectionException $exception) {
                self::assertSame('refresh_unavailable', $exception->reason);
            }
        });

        self::assertSame(0, $this->refreshCalls, 'Signing happens before any outbound token HTTP.');
        self::assertSame(0, $this->refreshHandledByBridge);
        self::assertSame($credentialId, (string) $this->credential($target)->getKey());
        self::assertSame($ciphertext, (string) $this->credential($target)->getRawOriginal('encrypted_payload'));
        $this->assertDeferredFirstRefreshIsUnconsumed($target, $secret['refresh_token']);

        $recordId = (string) $target->getKey();
        Log::shouldHaveReceived('warning')->withArgs(static fn (string $message, array $context): bool => $message === 'WordPress OAuth refresh failed before dispatch.'
            && array_keys($context) === [
                'failure_origin', 'failure_stage', 'correlation_id',
                'target_record_id', 'cause_code', 'request_not_sent', 'recovery_attempt', 'attempt',
            ]
            && Str::isUuid($context['correlation_id'] ?? '')
            && ($context['target_record_id'] ?? null) === $recordId
            && ($context['cause_code'] ?? null) === 'client_assertion_unavailable'
            && ($context['failure_origin'] ?? null) === 'gateway_admission'
            && ($context['failure_stage'] ?? null) === 'admission'
            && ($context['request_not_sent'] ?? null) === true
        )->once();

        try {
            $service->accessToken($target);
            self::fail('A restored signing key must honor the bounded retry deadline.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_unavailable', $exception->reason);
        }
        self::assertSame(0, $this->refreshCalls);

        $this->makeRefreshDueNow($target);
        self::assertSame('alpha-rotated-access', $service->accessToken($target));
        self::assertSame(1, $this->refreshCalls);
        self::assertSame(1, $this->refreshHandledByBridge);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
    }

    public function test_weak_matching_rsa_key_domain_exception_on_recovery_never_reopens_old_refresh(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $credential = $this->credential($target);
        $credentialId = (string) $credential->getKey();
        $ciphertext = (string) $credential->getRawOriginal('encrypted_payload');
        $refreshToken = app(WpAiBridgeTargetVault::class)->openCredential($target, $credential)['refresh_token'];
        $service = app(WpAiBridgeTargetConnectionService::class);

        $this->failRefreshOnce = true;
        try {
            $service->accessToken($target);
            self::fail('An ambiguous original refresh must not be considered successful.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }

        $intent = DB::table('downstream_oauth_refresh_intents')->first();
        self::assertNotNull($intent);
        self::assertSame(1, (int) $intent->attempts);
        DB::table('downstream_oauth_refresh_intents')->where('id', $intent->id)
            ->update(['created_at' => now()->subSeconds(20)]);
        Log::spy();

        $this->withMatchingWeakRsaSigningKeys(function () use ($service, $target): void {
            $this->assertJwtRejectsWeakButMatchingKey();

            try {
                $service->accessToken($target);
                self::fail('Second-attempt local JWT rejection must not clear the first uncertain rotation.');
            } catch (WpAiBridgeTargetConnectionException $exception) {
                self::assertSame('refresh_ambiguous', $exception->reason);
            }
        });

        self::assertSame(1, $this->refreshCalls, 'A local signing failure cannot issue the second HTTP POST.');
        self::assertSame(1, $this->refreshHandledByBridge);
        $after = DB::table('downstream_oauth_refresh_intents')->first();
        self::assertNotNull($after);
        self::assertSame((string) $intent->id, (string) $after->id);
        self::assertSame(2, (int) $after->attempts);
        self::assertSame($credentialId, (string) $this->credential($target)->getKey());
        self::assertSame($ciphertext, (string) $this->credential($target)->getRawOriginal('encrypted_payload'));
        self::assertSame($refreshToken, app(WpAiBridgeTargetVault::class)
            ->openCredential($target, $this->credential($target))['refresh_token']);
        self::assertSame(TargetConnectionState::Error, $target->refresh()->connection_state);
        self::assertSame('refresh_ambiguous', $target->last_error_code);
        $recordId = (string) $target->getKey();
        Log::shouldHaveReceived('warning')->withArgs(static fn (string $message, array $context): bool => $message === 'WordPress OAuth refresh transport outcome ambiguous.'
            && array_keys($context) === [
                'failure_origin', 'failure_stage', 'correlation_id',
                'target_record_id', 'cause_code', 'request_not_sent', 'recovery_attempt', 'attempt',
            ]
            && Str::isUuid($context['correlation_id'] ?? '')
            && ($context['target_record_id'] ?? null) === $recordId
            && ($context['cause_code'] ?? null) === 'client_assertion_unavailable'
            && ($context['failure_origin'] ?? null) === 'gateway_admission'
            && ($context['failure_stage'] ?? null) === 'admission'
            && ($context['request_not_sent'] ?? null) === true
        )->once();

        try {
            $service->accessToken($target);
            self::fail('Even after restoring the key, a third token exchange must stay fenced.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_pending', $exception->reason);
        }
        self::assertSame(1, $this->refreshCalls);
        self::assertSame(2, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
    }

    public function test_mixed_dns_policy_during_recovery_keeps_prior_unknown_rotation_fenced(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $service = app(WpAiBridgeTargetConnectionService::class);
        $this->failRefreshOnce = true;
        try {
            $service->accessToken($target);
            self::fail('Original rotation must remain uncertain.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }
        $this->failRefreshOnce = false;
        DB::table('downstream_oauth_refresh_intents')
            ->update(['created_at' => now()->subSeconds(20)]);

        $dns = $this->installSwitchablePrivateDnsFixture();
        $dns->reject = true;
        $recover = app(WpAiBridgeTargetConnectionService::class);
        Log::spy();
        try {
            $recover->accessToken($target);
            self::fail('A blocked second attempt cannot clear the unknown first rotation.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
            self::assertMixedDnsDiagnostic($exception->diagnostics);
            self::assertArrayNotHasKey('request_not_sent', $exception->diagnostics);
            self::assertArrayNotHasKey('retry_safe', $exception->diagnostics);
        }
        Log::shouldHaveReceived('warning')->withArgs(static function (string $message, array $context): bool {
            if ($message !== 'WordPress OAuth refresh transport outcome ambiguous.' || ($context['cause_code'] ?? null) !== 'unsafe_target') {
                return false;
            }
            self::assertMixedDnsDiagnostic($context);
            self::assertTrue(Str::isUuid($context['correlation_id'] ?? ''));
            self::assertTrue($context['request_not_sent'], 'Only the current recovery request was not sent.');
            self::assertTrue($context['recovery_attempt']);

            return true;
        })->once();

        self::assertSame(1, $this->refreshCalls);
        self::assertSame(2, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
        self::assertSame(TargetConnectionState::Error, $target->refresh()->connection_state);
        self::assertSame(1, DB::table('target_credentials')->count());
        $dns->reject = false;
        try {
            $recover->accessToken($target);
            self::fail('Unsafe DNS recovery must not permit a third request.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_pending', $exception->reason);
        }
        self::assertSame(1, $this->refreshCalls);
    }

    public function test_missing_signing_key_during_recovery_keeps_prior_unknown_rotation_fenced(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $service = app(WpAiBridgeTargetConnectionService::class);
        $this->failRefreshOnce = true;
        try {
            $service->accessToken($target);
            self::fail('Original rotation must remain uncertain.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }
        DB::table('downstream_oauth_refresh_intents')
            ->update(['created_at' => now()->subSeconds(20)]);

        $original = (string) config('bridge.keys.private');
        config()->set('bridge.keys.private', sys_get_temp_dir().'/missing-gateway-key-'.Str::random(20));
        try {
            $service->accessToken($target);
            self::fail('Missing assertion on recovery cannot clear a potentially used predecessor.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        } finally {
            config()->set('bridge.keys.private', $original);
        }

        self::assertSame(1, $this->refreshCalls);
        self::assertSame(2, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
        self::assertSame(TargetConnectionState::Error, $target->refresh()->connection_state);
        self::assertSame(1, DB::table('target_credentials')->count());
        try {
            $service->accessToken($target);
            self::fail('A third request after unprepared recovery must be rejected.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_pending', $exception->reason);
        }
        self::assertSame(1, $this->refreshCalls);
    }

    public function test_first_refresh_dns_pre_dispatch_failure_preserves_offline_credential_and_retries_later(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $before = app(WpAiBridgeTargetVault::class)
            ->openCredential($target, $this->credential($target));
        $dns = new class implements DnsResolver
        {
            public bool $fail = true;

            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                if ($this->fail) {
                    throw new OutboundRequestException('network_failure', 'Synthetic pre-dispatch DNS timeout.', [], true);
                }

                return ['1.1.1.1'];
            }
        };
        $this->app->instance(DnsResolver::class, $dns);
        $service = app(WpAiBridgeTargetConnectionService::class);

        try {
            $service->routingContextWithRecovery($target);
            self::fail('Unsent refresh exchange must be deferred rather than retried immediately.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_unavailable', $exception->reason);
        }

        self::assertSame(0, $this->refreshCalls, 'Pre-dispatch DNS failure must not reach the token endpoint.');
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
        self::assertSame('refresh_unavailable', $target->last_error_code);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(1, DB::table('target_credentials')->count());
        self::assertSame($before['refresh_token'], app(WpAiBridgeTargetVault::class)
            ->openCredential($target, $this->credential($target))['refresh_token']);

        try {
            $service->routingContextWithRecovery($target);
            self::fail('Backoff is required instead of spinning on another failed lookup.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_unavailable', $exception->reason);
        }
        self::assertSame(0, $this->refreshCalls);

        // Restore the disposable DNS fixture after the server-side bounded backoff.
        $dns->fail = false;
        DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $this->credential($target)->getKey())
            ->update(['refresh_due_at' => now()->subSecond()]);

        self::assertSame('alpha-rotated-access', $service->accessToken($target));
        self::assertSame(1, $this->refreshCalls);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
    }

    public function test_pre_dispatch_failure_during_single_use_recovery_preserves_uncertain_first_rotation(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $dns = new class implements DnsResolver
        {
            public bool $fail = false;

            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                if ($this->fail) {
                    throw new OutboundRequestException('network_failure', 'Synthetic recovery DNS failure.', [], true);
                }

                return ['1.1.1.1'];
            }
        };
        $this->app->instance(DnsResolver::class, $dns);
        $service = app(WpAiBridgeTargetConnectionService::class);
        $this->failRefreshOnce = true;

        try {
            $service->accessToken($target);
            self::fail('Original remote rotation must remain uncertain.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }
        self::assertSame(1, $this->refreshCalls);
        DB::table('downstream_oauth_refresh_intents')
            ->update(['created_at' => now()->subSeconds(20)]);

        $dns->fail = true;
        try {
            $service->routingContext($target);
            self::fail('Recovery DNS failure cannot undo prior uncertain rotation.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }

        self::assertSame(1, $this->refreshCalls);
        self::assertSame(2, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
        self::assertSame(TargetConnectionState::Error, $target->refresh()->connection_state);
        self::assertSame('refresh_ambiguous', $target->last_error_code);
        self::assertSame(1, DB::table('target_credentials')->count());

        $dns->fail = false;
        try {
            $service->accessToken($target);
            self::fail('Unknown successor cannot permit a third blind refresh.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_pending', $exception->reason);
        }
        self::assertSame(1, $this->refreshCalls);
    }

    public function test_owner_network_timeout_changes_cannot_shorten_inflight_refresh_recovery_fence(): void
    {
        config()->set([
            'api_http.api.connect_seconds' => 1, 'api_http.api.request_seconds' => 2,
            'api_http.rest_operation.connect_seconds' => 1,
            'api_http.rest_operation.request_seconds' => 3,
            'api_http.rest_operation.aggregate_seconds' => 4,
        ]);
        $owner = $this->user('owner', 'all');
        $settings = app(OperationalSettings::class);
        $settings->save($owner, [
            'wp_response_kib' => null,
            'wp_readonly_response_kib' => null,
            'wp_connect_timeout_seconds' => 10,
            'wp_request_timeout_seconds' => 30,
        ], 0);

        $alpha = $this->target('alpha');
        $this->pair($alpha);
        $this->expire($alpha);
        $service = app(WpAiBridgeTargetConnectionService::class);
        $this->failRefresh = true;
        try {
            $service->accessToken($alpha);
            self::fail('First lost response must be uncertain.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }
        self::assertSame(30, (int) DB::table('downstream_oauth_refresh_intents')
            ->value('request_timeout_seconds'));
        self::assertSame(35, $service->refreshRecoveryMinimumAge(
            DB::table('downstream_oauth_refresh_intents')->first()));

        // A new Owner edit may shorten *subsequent* HTTP requests, never
        // the admission fence of the already-possibly-sent refresh.
        $settings->save($owner, [
            'wp_response_kib' => null,
            'wp_readonly_response_kib' => null,
            'wp_connect_timeout_seconds' => 1,
            'wp_request_timeout_seconds' => 2,
        ], 1);
        self::assertSame(['connect' => 1, 'request' => 2],
            (new OperationalSettings)->httpTimeoutsSeconds());

        DB::table('downstream_oauth_refresh_intents')
            ->update(['created_at' => now()->subSeconds(20)]);
        try {
            $service->accessToken($alpha);
            self::fail('Owner reset must not permit an overlap with the old 30s request.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_pending', $exception->reason);
        }
        self::assertSame(1, $this->refreshCalls);
        self::assertSame(1, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
        DB::table('downstream_oauth_refresh_intents')
            ->update(['created_at' => now()->subSeconds(38)]);
        $this->failRefresh = false;
        self::assertSame('alpha-rotated-access', $service->accessToken($alpha));
        self::assertSame(2, $this->refreshCalls);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());

        // Pre-upgrade nullable rows must not let a later Owner override
        // shorten the original source-config request fence.
        $legacy = (object) ['request_timeout_seconds' => null];
        self::assertSame(12, $service->refreshRecoveryMinimumAge($legacy));
        $corrupt = (object) ['request_timeout_seconds' => 0];
        self::assertGreaterThanOrEqual(45, $service->refreshRecoveryMinimumAge($corrupt));
    }

    public function test_pre_upgrade_null_refresh_snapshot_preserves_original_effective_connect_deadline_after_owner_override(): void
    {
        // Before this migration the HTTP transport used max(connect, request),
        // so connect=15/request=5 could keep the original rotation in flight
        // for a full 15 seconds. The persisted intent is simulated as a
        // historical, pre-upgrade row with a NULL timeout snapshot.
        config()->set('bridge.http.connect_timeout_seconds', 15);
        config()->set('bridge.http.request_timeout_seconds', 5);
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $service = app(WpAiBridgeTargetConnectionService::class);
        $this->failRefresh = true;
        try {
            $service->accessToken($target);
            self::fail('The first ambiguous old-token refresh must be fenced.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }
        self::assertSame(1, $this->refreshCalls);
        self::assertSame(15, (int) DB::table('downstream_oauth_refresh_intents')
            ->value('request_timeout_seconds'));
        DB::table('downstream_oauth_refresh_intents')
            ->update(['request_timeout_seconds' => null]);

        $settings = app(OperationalSettings::class);
        $settings->save($this->user('owner', 'all'), [
            'wp_response_kib' => null,
            'wp_readonly_response_kib' => null,
            'wp_connect_timeout_seconds' => 1,
            'wp_request_timeout_seconds' => 2,
        ], 0);
        self::assertSame(['connect' => 1, 'request' => 2], $settings->httpTimeoutsSeconds());
        $intent = DB::table('downstream_oauth_refresh_intents')->first();
        self::assertNotNull($intent);
        self::assertNull($intent->request_timeout_seconds);
        self::assertSame(20, $service->refreshRecoveryMinimumAge($intent));

        foreach ([12, 19] as $ageSeconds) {
            DB::table('downstream_oauth_refresh_intents')->update([
                'created_at' => now()->subSeconds($ageSeconds),
            ]);
            try {
                $service->accessToken($target);
                self::fail('A pre-migration old refresh request must not overlap at '.$ageSeconds.' seconds.');
            } catch (WpAiBridgeTargetConnectionException $exception) {
                self::assertSame('refresh_pending', $exception->reason);
            }
            self::assertSame(1, $this->refreshCalls);
            self::assertSame(1, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
        }

        // No additional remote request is dispatched until after the full
        // legacy effective deadline, still inside the existing 45s window.
        DB::table('downstream_oauth_refresh_intents')->update([
            'created_at' => now()->subSeconds(24),
        ]);
        $this->failRefresh = false;
        self::assertSame('alpha-rotated-access', $service->accessToken($target));
        self::assertSame(2, $this->refreshCalls);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame('alpha-rotated-access', $service->accessToken($target));
        self::assertSame(2, $this->refreshCalls, 'A third old-token recovery request is forbidden.');
    }

    public function test_pre_upgrade_null_refresh_snapshot_fences_manual_revocation_settling_with_legacy_connect_deadline(): void
    {
        config()->set('bridge.http.connect_timeout_seconds', 15);
        config()->set('bridge.http.request_timeout_seconds', 5);
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $service = app(WpAiBridgeTargetConnectionService::class);
        $this->failRefresh = true;
        try {
            $service->accessToken($target);
            self::fail('Ambiguous old-token refresh must be recorded.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }
        DB::table('downstream_oauth_refresh_intents')->update([
            'request_timeout_seconds' => null,
            'created_at' => now()->subSeconds(85),
        ]);
        $settings = app(OperationalSettings::class);
        $settings->save($this->user('owner', 'all'), [
            'wp_response_kib' => null,
            'wp_readonly_response_kib' => null,
            'wp_connect_timeout_seconds' => 1,
            'wp_request_timeout_seconds' => 2,
        ], 0);
        $intent = DB::table('downstream_oauth_refresh_intents')->first();
        self::assertNotNull($intent);
        self::assertSame(20, $service->refreshRecoveryMinimumAge($intent));
        $auditRecorded = false;
        try {
            $service->reconcileRevokedRefresh($target, (string) $intent->id, static function () use (&$auditRecorded): void {
                $auditRecorded = true;
            }, static fn (): bool => true);
            self::fail('Manual reconciliation cannot settle before 60 + 15 + 15 seconds.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_settling', $exception->reason);
        }
        self::assertFalse($auditRecorded);
        self::assertSame(1, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(1, DB::table('target_credentials')->count());
        self::assertSame(1, $this->refreshCalls);

        DB::table('downstream_oauth_refresh_intents')->update([
            'created_at' => now()->subSeconds(96),
        ]);
        $service->reconcileRevokedRefresh($target, (string) $intent->id, static function () use (&$auditRecorded): void {
            $auditRecorded = true;
        }, static fn (): bool => true);
        self::assertTrue($auditRecorded);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(0, DB::table('target_credentials')->count());
        self::assertSame(TargetConnectionState::Disconnected, $target->refresh()->connection_state);
        self::assertSame(1, $this->refreshCalls);
    }

    public function test_rollback_refuses_to_discard_unresolved_original_http_timeout_snapshot(): void
    {
        $alpha = $this->target('alpha');
        $this->pair($alpha);
        $this->expire($alpha);
        $this->failRefresh = true;
        try {
            app(WpAiBridgeTargetConnectionService::class)->accessToken($alpha);
            self::fail('Lost refresh response must be ambiguous.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }
        self::assertSame(1, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertNotNull(DB::table('downstream_oauth_refresh_intents')->value('request_timeout_seconds'));
        $migration = require database_path('migrations/0001_01_01_000001_create_gateway_v3_schema.php');
        try {
            $migration->down();
            self::fail('Schema rollback must not discard an unresolved possibly sent refresh timeout fence.');
        } catch (\RuntimeException $exception) {
            self::assertStringContainsString('Do not roll back the Gateway v3 baseline', $exception->getMessage());
        }
        self::assertTrue(Schema::hasColumn('downstream_oauth_refresh_intents', 'request_timeout_seconds'));
        self::assertTrue(Schema::hasColumn('operational_settings', 'wp_request_timeout_seconds'));
        self::assertSame(1, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(1, $this->refreshCalls);
    }

    public function test_lost_refresh_response_fences_disconnect_and_supports_only_one_bounded_recovery(): void
    {
        $alpha = $this->target('alpha');
        $service = app(WpAiBridgeTargetConnectionService::class);
        $this->pair($alpha);
        $this->expire($alpha);
        $this->failRefresh = true;

        try {
            $service->accessToken($alpha);
            self::fail('Failed first refresh was treated as success.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }
        self::assertSame(1, $this->refreshCalls);
        self::assertSame(1, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
        self::assertSame(TargetConnectionState::Error, $alpha->refresh()->connection_state);

        try {
            $service->disconnect($alpha);
            self::fail('Unknown rotating successor was silently disconnected.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_pending', $exception->reason);
        }
        $intentBefore = (array) DB::table('downstream_oauth_refresh_intents')->sole();
        $failureAt = $alpha->getRawOriginal('last_failure_at');
        $this->failMetadataCheck($alpha);
        $service->testConnection($alpha);
        self::assertSame($intentBefore, (array) DB::table('downstream_oauth_refresh_intents')->sole());
        self::assertSame($failureAt, $alpha->refresh()->getRawOriginal('last_failure_at'));
        self::assertSame('refresh_ambiguous', $alpha->last_failure_code);
        self::assertSame('refresh_ambiguous', $alpha->last_error_code);
        try {
            $service->accessToken($alpha);
            self::fail('An in-flight refresh was replayed concurrently.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_pending', $exception->reason);
        }
        self::assertSame(1, $this->refreshCalls);

        // Simulate passage of the configured request timeout, still inside
        // WordPress's fixed 60-second one-shot recovery envelope.
        DB::table('downstream_oauth_refresh_intents')->update(['created_at' => now()->subSeconds(20)]);
        $this->failRefresh = false;
        self::assertSame('alpha-rotated-access', $service->accessToken($alpha));
        self::assertSame(2, $this->refreshCalls);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(TargetConnectionState::Connected, $alpha->refresh()->connection_state);
    }

    public function test_definitively_rejected_refresh_blocks_remote_replay_and_requires_reconciliation(): void
    {
        $alpha = $this->target('alpha');
        $service = app(WpAiBridgeTargetConnectionService::class);
        $this->pair($alpha);
        $this->expire($alpha);
        $this->rejectRefresh = true;
        Log::spy();

        try {
            $service->accessToken($alpha);
            self::fail('Rejected refresh was accepted.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_rejected', $exception->reason);
        }
        self::assertSame(2, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
        $rejected = DB::table('downstream_oauth_refresh_intents')->sole();
        self::assertSame($rejected->created_at, $rejected->updated_at, 'Initial rejection is not a recovery claim.');
        Sleep::fake();
        try {
            $service->routingContextWithRecovery($alpha);
            self::fail('An initial terminal rejection started a successor wait.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_pending', $exception->reason);
        } finally {
            Sleep::assertNeverSlept();
            Sleep::fake(false);
        }
        DB::table('downstream_oauth_refresh_intents')->update(['created_at' => now()->subSeconds(20)]);
        try {
            $service->accessToken($alpha);
            self::fail('Rejected refresh was automatically replayed.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_pending', $exception->reason);
        }
        self::assertSame(1, $this->refreshCalls);
        self::assertSame(1, DB::table('target_credentials')->count());
        Log::shouldHaveReceived('warning')->withArgs(static fn (string $message, array $context): bool => $message === 'WordPress OAuth refresh request declined.'
            && ($context['http_status'] ?? null) === 400
            && ($context['oauth_error'] ?? null) === 'invalid_grant'
            && ($context['cause_code'] ?? null) === 'refresh_rejected'
            && ($context['recovery_attempt'] ?? null) === false
            && ! str_contains(json_encode($context, JSON_THROW_ON_ERROR), 'alpha-refresh')
        )->once();
    }

    public function test_scheduler_recovers_two_timeouts_with_the_original_identified_operation(): void
    {
        $site = $this->target('alpha');
        $this->pair($site);
        $this->expire($site);
        $this->refreshTransportFailure = 'network_timeout';
        $intents = DB::table('downstream_oauth_refresh_intents');
        config(['bridge.http.refresh_timeout_seconds' => 11]);
        for ($i = 1; $i <= 2; $i++) {
            try {
                app(WpAiBridgeTargetConnectionService::class)->accessToken($site);
                self::fail('A timeout cannot return an access token.');
            } catch (WpAiBridgeTargetConnectionException $e) {
                self::assertSame('refresh_ambiguous', $e->reason);
            }
            $intents->update(['created_at' => now()->subSeconds(20)]);
        }
        $this->refreshTransportFailure = null;
        $this->artisan('gateway:wordpress-credentials-maintain')->assertSuccessful();
        self::assertSame(2, $this->refreshCalls);
        self::assertSame(11, (int) $intents->value('request_timeout_seconds'));
        $intents->update(['created_at' => now()->subSeconds(155), 'updated_at' => now()->subSeconds(140)]);
        $this->artisan('gateway:wordpress-credentials-maintain')->assertSuccessful();
        self::assertSame(3, $this->refreshCalls);
        self::assertSame(0, $intents->count());
        self::assertSame(TargetConnectionState::Connected, $site->refresh()->connection_state);
        self::assertSame(['refresh_token', 'refresh_token', 'urn:wp-ai-bridge:grant:refresh-recovery'], array_column($this->refreshForms, 'grant_type'));
        self::assertCount(1, array_unique(array_column($this->refreshForms, 'wpai_refresh_id')));
        self::assertCount(3, array_unique(array_column($this->refreshForms, 'client_assertion')));
    }

    public function test_crash_before_durable_admission_cannot_authorize_recovery(): void
    {
        $site = $this->target('alpha');
        $this->pair($site);
        $this->expire($site);
        $service = app(WpAiBridgeTargetConnectionService::class);
        try {
            $service->routingContext($site, admitRemoteEffect: static function (\Closure $verify): bool {
                $verify();
                throw new \RuntimeException('Interrupted before admission');
            });
            self::fail('Expected simulated interruption.');
        } catch (\RuntimeException $exception) {
            self::assertSame('Interrupted before admission', $exception->getMessage());
        }
        $intents = DB::table('downstream_oauth_refresh_intents');
        self::assertSame('', $intents->value('wp_operation_id'));
        $intents->update(['created_at' => now()->subSeconds(20)]);
        try {
            $service->accessToken($site);
            self::fail('An unadmitted request was resumed.');
        } catch (WpAiBridgeTargetConnectionException $e) {
            self::assertSame('refresh_pending', $e->reason);
        }
        $intents->update(['created_at' => now()->subSeconds(200), 'updated_at' => now()->subSeconds(200)]);
        $this->artisan('gateway:wordpress-credentials-maintain')->assertSuccessful();
        self::assertSame(0, $this->refreshCalls);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(1, DB::table('target_credentials')->count());
    }

    public function test_crash_after_admission_can_only_settle_the_original_rotation(): void
    {
        $site = $this->target('alpha');
        $this->pair($site);
        $this->expire($site);
        $this->duringBridgeRequest = static function (): void {
            throw new \RuntimeException('Worker exited after admission');
        };
        try {
            app(WpAiBridgeTargetConnectionService::class)->accessToken($site);
            self::fail('Expected simulated worker interruption.');
        } catch (\RuntimeException $exception) {
            self::assertSame('Worker exited after admission', $exception->getMessage());
        }
        $intents = DB::table('downstream_oauth_refresh_intents');
        $operation = $intents->value('wp_operation_id');
        self::assertNotEmpty($operation);
        $intents->update(['created_at' => now()->subSeconds(110), 'updated_at' => now()->subSeconds(110)]);
        $this->artisan('gateway:wordpress-credentials-maintain')->assertSuccessful();
        self::assertSame($operation, $this->refreshForms[0]['wpai_refresh_id']);
        self::assertSame('urn:wp-ai-bridge:grant:refresh-recovery', $this->refreshForms[0]['grant_type']);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
    }

    public function test_changed_binding_cannot_starve_the_next_delayed_recovery(): void
    {
        $this->failRefresh = true;
        foreach (['alpha', 'beta'] as $name) {
            $site = $this->target($name);
            $this->pair($site);
            $this->expire($site);
            try {
                app(WpAiBridgeTargetConnectionService::class)->accessToken($site);
                self::fail('Expected unresolved rotation.');
            } catch (WpAiBridgeTargetConnectionException $e) {
                self::assertSame('refresh_ambiguous', $e->reason);
            }
            $at = now()->subSeconds($name === 'alpha' ? 155 : 150);
            DB::table('downstream_oauth_refresh_intents')->where('target_record_id', $site->getKey())
                ->update(['created_at' => $at, 'updated_at' => $at]);
            if ($name === 'alpha') {
                $site->increment('transport_revision');
            }
        }
        $this->failRefresh = false;
        $this->artisan('gateway:wordpress-credentials-maintain --limit=1')->assertFailed();
        self::assertSame(2, $this->refreshCalls);
        $this->artisan('gateway:wordpress-credentials-maintain --limit=1')->assertSuccessful();
        self::assertSame(3, $this->refreshCalls);
        self::assertSame(1, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(TargetConnectionState::Connected, $site->refresh()->connection_state);
    }

    public function test_delayed_recovery_is_bounded_and_fenced_after_an_interrupted_worker(): void
    {
        $site = $this->target('alpha');
        $this->pair($site);
        $this->expire($site);
        $this->failRefresh = true;
        $service = app(WpAiBridgeTargetConnectionService::class);
        try {
            $service->accessToken($site);
            self::fail('An ambiguous exchange must not return a bearer.');
        } catch (WpAiBridgeTargetConnectionException $e) {
            self::assertSame('refresh_ambiguous', $e->reason);
        }
        $intents = DB::table('downstream_oauth_refresh_intents');
        $id = $intents->value('wp_operation_id');
        $intents->update(['created_at' => now()->subSeconds(901), 'updated_at' => now()->subSeconds(901)]);
        $this->artisan('gateway:wordpress-credentials-maintain')->assertSuccessful();
        $intents->update(['created_at' => now()->subSeconds(130), 'updated_at' => now()->subSeconds(130), 'wp_operation_id' => null]);
        $this->artisan('gateway:wordpress-credentials-maintain')->assertSuccessful();
        $intents->update(['wp_operation_id' => str_repeat('0', 64)]);
        $this->artisan('gateway:wordpress-credentials-maintain')->assertFailed();
        self::assertSame(1, $this->refreshCalls);
        $intents->update(['wp_operation_id' => $id]);
        $site->forceFill(['operations_paused' => true])->save();
        $this->artisan('gateway:wordpress-credentials-maintain')->assertSuccessful();
        self::assertSame(1, $this->refreshCalls);
        $site->forceFill(['operations_paused' => false])->save();
        foreach ([100, 100, 190, 310] as $delay) {
            $intents->update(['created_at' => now()->subSeconds(800), 'updated_at' => now()->subSeconds($delay)]);
            $this->artisan('gateway:wordpress-credentials-maintain')->assertFailed();
            $this->artisan('gateway:wordpress-credentials-maintain')->assertSuccessful();
        }
        $intents->update(['updated_at' => now()->subSeconds(400)]);
        $this->artisan('gateway:wordpress-credentials-maintain')->assertSuccessful();
        self::assertSame(5, $this->refreshCalls);
        self::assertSame(5, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
        self::assertSame(1, (int) DB::table('downstream_oauth_credential_metadata')->value('generation'));
    }

    public function test_second_unknown_rotation_never_triggers_a_third_refresh_replay(): void
    {
        $alpha = $this->target('alpha');
        $service = app(WpAiBridgeTargetConnectionService::class);
        $this->pair($alpha);
        $this->expire($alpha);
        $this->failRefresh = true;

        for ($attempt = 1; $attempt <= 2; $attempt++) {
            if ($attempt === 2) {
                DB::table('downstream_oauth_refresh_intents')->update(['created_at' => now()->subSeconds(20)]);
            }
            try {
                $service->accessToken($alpha);
                self::fail('A failed refresh returned a valid bearer.');
            } catch (WpAiBridgeTargetConnectionException $exception) {
                self::assertSame('refresh_ambiguous', $exception->reason);
            }
        }
        self::assertSame(2, $this->refreshCalls);
        self::assertSame(2, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));

        $this->failRefresh = false;
        try {
            $service->accessToken($alpha);
            self::fail('An unresolved second rotation was replayed a third time.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_pending', $exception->reason);
        }
        self::assertSame(2, $this->refreshCalls);
        self::assertSame(1, DB::table('target_credentials')->count());
    }

    #[Group('database-concurrency')]
    public function test_wordpress_maintenance_cursor_advances_past_more_than_200_persistently_unusable_due_targets(): void
    {
        $healthy = $this->target('healthy');
        $this->pair($healthy);
        $credential = $this->credential($healthy);
        $original = (array) DB::table('target_credentials')->where('id', $credential->getKey())->first();
        $metadata = (array) DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $credential->getKey())->first();
        DB::table('downstream_oauth_credential_metadata')->where('credential_id', $credential->getKey())
            ->update(['refresh_due_at' => now()->subDay()]);

        // Intentionally orphaned connector config: no usable endpoint, and the
        // encrypted payload stays bound to the original healthy Target.
        for ($i = 0; $i < 220; $i++) {
            $name = sprintf('unusable-%03d', $i);
            $target = Target::query()->create([
                'target_id' => $name,
                'display_name' => $name,
                'connector_type' => 'wp_ai_bridge',
                'connection_state' => TargetConnectionState::Connected,
            ]);
            $credId = (string) Str::ulid();
            DB::table('target_credentials')->insert([
                ...$original, 'id' => $credId, 'target_record_id' => $target->getKey(),
            ]);
            DB::table('downstream_oauth_credential_metadata')->insert([
                ...$metadata, 'credential_id' => $credId,
                'refresh_due_at' => now()->subDays(3),
            ]);
        }
        self::assertSame(221, DB::table('downstream_oauth_credential_metadata')->count());
        for ($run = 0; $run < 5; $run++) {
            Artisan::call('gateway:wordpress-credentials-maintain', ['--limit' => '50']);
            self::assertSame(0, $this->refreshCalls - ($run === 4 ? 1 : 0),
                'Unusable earlier credentials must not dispatch a remote refresh.');
        }
        self::assertSame(1, $this->refreshCalls, 'Healthy later Target must get a turn.');
        self::assertSame(2, (int) DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $credential->getKey())->value('generation'));
        self::assertNotNull(DB::table('wp_credential_maintenance_progress')->where('id', 1)
            ->value('last_target_id'));
    }

    public function test_due_idle_maintenance_rotates_only_selected_wordpress_target_before_expiry(): void
    {
        $alpha = $this->target('alpha');
        $beta = $this->target('beta');
        $this->pair($alpha);
        $this->pair($beta);
        $due = DB::table('downstream_oauth_credential_metadata')->where('credential_id', $this->credential($alpha)->getKey())->first();
        self::assertNotNull($due);
        self::assertGreaterThan(time() + 3000, strtotime((string) $due->refresh_expires_at));
        self::assertGreaterThan(time() + 1000, strtotime((string) $due->refresh_due_at));
        DB::table('downstream_oauth_credential_metadata')->where('credential_id', $this->credential($alpha)->getKey())
            ->update(['refresh_due_at' => now()->subMinute()]);

        $baseline = DB::transactionLevel();
        self::assertSame(0, Artisan::call('gateway:wordpress-credentials-maintain'));
        self::assertSame(1, $this->refreshCalls);
        self::assertSame('alpha-rotated-access',
            app(WpAiBridgeTargetConnectionService::class)->accessToken($alpha));
        self::assertSame('beta-access',
            app(WpAiBridgeTargetConnectionService::class)->accessToken($beta));
        self::assertSame(1, $this->refreshCalls);
        self::assertSame(2, (int) DB::table('downstream_oauth_credential_metadata')->where('credential_id', $this->credential($alpha)->getKey())->value('generation'));
        self::assertSame(1, (int) DB::table('downstream_oauth_credential_metadata')->where('credential_id', $this->credential($beta)->getKey())->value('generation'));
        self::assertGreaterThan(time() + 1000,
            strtotime((string) DB::table('downstream_oauth_credential_metadata')->where('credential_id', $this->credential($alpha)->getKey())->value('refresh_due_at')));
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
        foreach ($this->outboundTransactionLevels as $level) {
            self::assertSame($baseline, $level, 'Idle refresh performed remote I/O under a database lock.');
        }
    }

    public function test_temporary_http_400_invalid_client_preserves_unconsumed_offline_grant_for_later_read(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $credential = $this->credential($target);
        $before = app(WpAiBridgeTargetVault::class)->openCredential($target, $credential);
        $this->failClientAuthentication = true;
        $service = app(WpAiBridgeTargetConnectionService::class);

        Sleep::fake();
        try {
            try {
                $service->routingContextWithRecovery($target);
                self::fail('Temporary pre-rotation client authentication was treated as success.');
            } catch (WpAiBridgeTargetConnectionException $exception) {
                self::assertSame('refresh_unavailable', $exception->reason);
            }
            Sleep::assertNeverSlept();
        } finally {
            Sleep::fake(false);
        }

        self::assertSame(1, $this->refreshCalls);
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
        self::assertSame('refresh_unavailable', $target->last_error_code);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(1, DB::table('target_credentials')->count());
        $after = app(WpAiBridgeTargetVault::class)->openCredential($target, $this->credential($target));
        self::assertSame($before['refresh_token'], $after['refresh_token']);
        self::assertSame(1, (int) DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $credential->getKey())->value('generation'));
        $retryAt = strtotime((string) DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $credential->getKey())->value('refresh_due_at'));
        self::assertGreaterThan(time(), $retryAt);
        self::assertLessThanOrEqual(time() + 60, $retryAt);

        try {
            $service->routingContextWithRecovery($target);
            self::fail('A follow-up read spun another network refresh before backoff.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_unavailable', $exception->reason);
        }
        self::assertSame(1, $this->refreshCalls);
        self::assertSame(0, Artisan::call('gateway:wordpress-credentials-maintain'));
        self::assertSame(1, $this->refreshCalls);

        // Dependency restored; time advances to the scheduled bounded retry.
        $this->failClientAuthentication = false;
        DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $credential->getKey())
            ->update(['refresh_due_at' => now()->subSecond()]);
        self::assertSame('alpha-rotated-access', $service->routingContextWithRecovery($target)['access_token']);
        self::assertSame(2, $this->refreshCalls);
        self::assertSame(2, (int) DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $credential->getKey())->value('generation'));
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
        self::assertNull($target->last_error_code);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
    }

    public function test_idle_maintenance_http_400_invalid_client_defers_without_revoking_or_recovery_replay(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $credential = $this->credential($target);
        DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $credential->getKey())
            ->update(['refresh_due_at' => now()->subSecond()]);
        $this->failClientAuthentication = true;

        Sleep::fake();
        try {
            self::assertSame(1, Artisan::call('gateway:wordpress-credentials-maintain'));
            Sleep::assertNeverSlept();
        } finally {
            Sleep::fake(false);
        }
        self::assertSame(1, $this->refreshCalls);
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
        self::assertSame('refresh_unavailable', $target->last_error_code);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(1, (int) DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $credential->getKey())->value('generation'));
        self::assertSame('alpha-access',
            app(WpAiBridgeTargetConnectionService::class)->accessToken($target));
        self::assertSame(0, Artisan::call('gateway:wordpress-credentials-maintain'));
        self::assertSame(1, $this->refreshCalls);

        $this->failClientAuthentication = false;
        DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $credential->getKey())
            ->update(['refresh_due_at' => now()->subSecond()]);
        self::assertSame(0, Artisan::call('gateway:wordpress-credentials-maintain'));
        self::assertSame(2, $this->refreshCalls);
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
        self::assertNull($target->last_error_code);
    }

    public function test_invalid_client_on_second_attempt_cannot_clear_prior_ambiguous_rotation(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $this->failRefreshOnce = true;
        $service = app(WpAiBridgeTargetConnectionService::class);
        try {
            $service->routingContext($target);
            self::fail('The first lost response must remain uncertain.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }

        DB::table('downstream_oauth_refresh_intents')->update([
            'created_at' => now()->subSeconds(20),
        ]);
        $this->failClientAuthentication = true;
        try {
            $service->routingContext($target);
            self::fail('The second request was falsely accepted.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }
        self::assertSame(2, $this->refreshCalls);
        self::assertSame(2, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
        self::assertSame(1, DB::table('target_credentials')->count());
        self::assertSame(TargetConnectionState::Error, $target->refresh()->connection_state);

        $this->failClientAuthentication = false;
        try {
            $service->routingContext($target);
            self::fail('A third replay was permitted after an uncertain successor.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_pending', $exception->reason);
        }
        self::assertSame(2, $this->refreshCalls);
    }

    public function test_http_400_temporarily_unavailable_keeps_lost_successor_recovery_fence(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $this->temporarilyUnavailable400Once = true;

        Sleep::fake();
        Sleep::whenFakingSleep(static function (): void {
            DB::table('downstream_oauth_refresh_intents')->update([
                'created_at' => now()->subSeconds(20),
            ]);
        });
        try {
            $response = app(WpAiBridgeTargetConnectionService::class)
                ->routingContextWithRecovery($target);
            Sleep::assertSleptTimes(1);
        } finally {
            Sleep::fake(false);
        }

        self::assertSame('alpha-rotated-access', $response['access_token']);
        self::assertSame(2, $this->refreshCalls);
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
    }

    public function test_lost_refresh_successor_expiry_is_anchored_to_first_request(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $this->failRefreshOnce = true;
        $service = app(WpAiBridgeTargetConnectionService::class);
        try {
            $service->routingContext($target);
            self::fail('The first response must be uncertain.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }
        $issuedAt = time() - 20;
        DB::table('downstream_oauth_refresh_intents')->update([
            'created_at' => now()->subSeconds(20),
        ]);
        self::assertSame('alpha-rotated-access', $service->accessToken($target));

        $meta = DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $this->credential($target)->getKey())->first();
        self::assertNotNull($meta);
        self::assertEqualsWithDelta($issuedAt + 3600,
            strtotime((string) $meta->access_expires_at), 2);
        self::assertEqualsWithDelta($issuedAt + 7200,
            strtotime((string) $meta->refresh_expires_at), 2);
        self::assertEqualsWithDelta($issuedAt + 3600,
            strtotime((string) $meta->refresh_due_at), 2);
    }

    public function test_stale_health_does_not_rotate_30_day_offline_refresh_on_access_token_half_life(): void
    {
        $target = $this->target('alpha');
        $this->refreshTokenTtl = 2592000; // WordPress's currently advertised 30-day lifetime.
        $this->pair($target);

        $metadata = DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $this->credential($target)->getKey())->first();
        self::assertNotNull($metadata);
        $refreshDue = strtotime((string) $metadata->refresh_due_at);
        self::assertGreaterThan(time() + 14 * 86400, $refreshDue);
        self::assertLessThan(time() + 16 * 86400, $refreshDue);

        // Stale means an old health observation, not disconnection or
        // permission to rotate this still-valid offline grant every 30m.
        $target->forceFill(['last_success_at' => now()->subWeeks(3)])->save();
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
        self::assertSame(0, Artisan::call('gateway:wordpress-credentials-maintain'));
        self::assertSame(0, $this->refreshCalls);
        self::assertSame(1, DB::table('target_credentials')->count());

        // The expired 1h access bearer must be transparently replaced on the
        // next read, without interpreting three weeks of Stale as revocation.
        $this->expire($target);
        self::assertSame('alpha-rotated-access',
            app(WpAiBridgeTargetConnectionService::class)
                ->routingContextWithRecovery($target)['access_token']);
        self::assertSame(1, $this->refreshCalls);
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
    }

    public function test_on_demand_access_refresh_recovers_single_transient_503_without_reauthorization(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $this->failRefreshOnce = true;

        Sleep::fake();
        Sleep::whenFakingSleep(static function (): void {
            DB::table('downstream_oauth_refresh_intents')->update([
                'created_at' => now()->subSeconds(20),
            ]);
        });
        try {
            $response = app(WpAiBridgeTargetConnectionService::class)
                ->routingContextWithRecovery($target);
            Sleep::assertSleptTimes(1);
        } finally {
            Sleep::fake(false);
        }

        self::assertSame('alpha-rotated-access', $response['access_token']);
        self::assertSame(2, $this->refreshCalls);
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(1, DB::table('target_credentials')->count());
        self::assertNull($target->last_error_code);
    }

    public function test_on_demand_refresh_never_recovers_rejected_or_exhausted_refresh(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $this->rejectRefresh = true;

        Sleep::fake();
        try {
            try {
                app(WpAiBridgeTargetConnectionService::class)
                    ->routingContextWithRecovery($target);
                self::fail('A definitive invalid_grant must not be retried.');
            } catch (WpAiBridgeTargetConnectionException $exception) {
                self::assertSame('refresh_rejected', $exception->reason);
            }
            Sleep::assertNeverSlept();
        } finally {
            Sleep::fake(false);
        }
        self::assertSame(1, $this->refreshCalls);
        self::assertSame(2, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
    }

    public function test_on_demand_refresh_never_replays_outside_the_one_shot_window(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $this->failRefreshOnce = true;

        try {
            app(WpAiBridgeTargetConnectionService::class)->routingContext($target);
            self::fail('First uncertain refresh should not be treated as a successful call.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }
        DB::table('downstream_oauth_refresh_intents')->update([
            'created_at' => now()->subSeconds(50),
        ]);

        Sleep::fake();
        try {
            try {
                app(WpAiBridgeTargetConnectionService::class)
                    ->routingContextWithRecovery($target);
                self::fail('Expired recovery intent must not be replayed.');
            } catch (WpAiBridgeTargetConnectionException $exception) {
                self::assertSame('refresh_pending', $exception->reason);
            }
            Sleep::assertNeverSlept();
        } finally {
            Sleep::fake(false);
        }
        self::assertSame(1, $this->refreshCalls);
        self::assertSame(1, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
    }

    public function test_ambiguous_idle_maintenance_uses_only_one_bounded_recovery_then_fails_closed(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $this->credential($target)->getKey())
            ->update(['refresh_due_at' => now()->subMinute()]);
        $this->failRefresh = true;

        Sleep::fake();
        Sleep::whenFakingSleep(static function (): void {
            // Simulate waiting inside the single-use WordPress window without
            // introducing a real 12-second pause in the feature suite.
            DB::table('downstream_oauth_refresh_intents')->update([
                'created_at' => now()->subSeconds(20),
            ]);
        });
        try {
            self::assertSame(1, Artisan::call('gateway:wordpress-credentials-maintain'));
            Sleep::assertSleptTimes(1);
        } finally {
            Sleep::fake(false);
        }

        self::assertSame(2, $this->refreshCalls);
        self::assertSame(1, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(2, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
        self::assertSame(TargetConnectionState::Error, $target->refresh()->connection_state);
        self::assertSame('refresh_ambiguous', $target->last_error_code);
        // A later cron tick must never replay the same old token a third time.
        self::assertSame(0, Artisan::call('gateway:wordpress-credentials-maintain'));
        self::assertSame(2, $this->refreshCalls);
    }

    public function test_idle_refresh_retries_once_after_lost_response_and_restores_connected_state(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $this->credential($target)->getKey())
            ->update(['refresh_due_at' => now()->subMinute()]);
        $this->failRefreshOnce = true;

        Sleep::fake();
        Sleep::whenFakingSleep(static function (): void {
            DB::table('downstream_oauth_refresh_intents')->update([
                'created_at' => now()->subSeconds(20),
            ]);
        });
        try {
            self::assertSame(0, Artisan::call('gateway:wordpress-credentials-maintain'));
            Sleep::assertSleptTimes(1);
        } finally {
            Sleep::fake(false);
        }

        self::assertSame(2, $this->refreshCalls);
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
        self::assertNull($target->last_error_code);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(2, (int) DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $this->credential($target)->getKey())->value('generation'));
        self::assertSame('alpha-rotated-access',
            app(WpAiBridgeTargetConnectionService::class)->accessToken($target));
    }

    public static function maintenanceRecoveryOutcomes(): array
    {
        return [
            'compatible successor' => [true],
            'second response remains uncertain' => [false],
        ];
    }

    #[DataProvider('maintenanceRecoveryOutcomes')]
    public function test_idle_maintenance_settles_ambiguous_refresh_before_another_slow_target(bool $recoverySucceeds): void
    {
        $settings = app(OperationalSettings::class);
        $settings->save($this->user('owner', 'all'), [
            'wp_connect_timeout_seconds' => 10,
            'wp_request_timeout_seconds' => 30,
        ], 0);
        $alpha = $this->target('alpha');
        $beta = $this->target('beta');
        $this->pair($alpha);
        $this->pair($beta);
        foreach ([[$alpha, 2], [$beta, 1]] as [$target, $minutes]) {
            DB::table('downstream_oauth_credential_metadata')
                ->where('credential_id', $this->credential($target)->getKey())
                ->update(['refresh_due_at' => now()->subMinutes($minutes)]);
        }
        $order = [];
        $this->failRefreshOnce = true;
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake(function (Request $request) use ($alpha, &$order, $recoverySucceeds): PromiseInterface {
            if (($request->data()['grant_type'] ?? null) === 'refresh_token') {
                $host = (string) parse_url($request->url(), PHP_URL_HOST);
                $order[] = $host;
                $intent = DB::table('downstream_oauth_refresh_intents')->where('target_record_id', $alpha->getKey());
                if (count($order) === 1) {
                    self::assertSame('alpha.example.test', $host);
                    self::assertSame(30, (int) $intent->value('request_timeout_seconds'));
                    // Synthetic elapsed time: the first response is lost
                    // near its supported 30-second transport deadline.
                    $intent->update(['created_at' => now()->subSeconds(30)]);
                } elseif ($host === 'alpha.example.test') {
                    // The exact recovery can also remain uncertain. This
                    // must not prevent the next independently due Target.
                    $this->failRefreshOnce = ! $recoverySucceeds;
                } elseif ($host === 'beta.example.test') {
                    // A second unrelated 30-second request may use the rest
                    // of alpha's 45-second local recovery admission window.
                    $intent->update(['created_at' => now()->subSeconds(60)]);
                }
            }

            return $this->bridgeResponse($request);
        });
        Sleep::fake();
        Sleep::whenFakingSleep(static function () use ($alpha): void {
            DB::table('downstream_oauth_refresh_intents')->where('target_record_id', $alpha->getKey())
                ->update(['created_at' => now()->subSeconds(36)]);
        });
        try {
            $result = Artisan::call('gateway:wordpress-credentials-maintain');
            self::assertSame(['alpha.example.test', 'alpha.example.test', 'beta.example.test'], $order);
            self::assertSame($recoverySucceeds ? 0 : 1, $result);
            self::assertStringContainsString($recoverySucceeds
                ? 'scanned=2 renewed=2 recovered=1 failed=0'
                : 'scanned=2 renewed=1 recovered=0 failed=1', Artisan::output());
            Sleep::assertSleptTimes(1);
        } finally {
            Sleep::fake(false);
        }
        self::assertSame(3, $this->refreshCalls);
        self::assertSame($recoverySucceeds ? 0 : 1, DB::table('downstream_oauth_refresh_intents')->count());
        if (! $recoverySucceeds) {
            self::assertSame(2, (int) DB::table('downstream_oauth_refresh_intents')
                ->where('target_record_id', $alpha->getKey())->value('attempts'));
        }
        self::assertSame($recoverySucceeds ? TargetConnectionState::Connected : TargetConnectionState::Error,
            $alpha->fresh()->connection_state);
        self::assertSame(TargetConnectionState::Connected, $beta->fresh()->connection_state);
        self::assertSame($recoverySucceeds ? 2 : 1, (int) DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $this->credential($alpha)->getKey())->value('generation'));
        self::assertSame(2, (int) DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $this->credential($beta)->getKey())->value('generation'));
        self::assertSame(0, Artisan::call('gateway:wordpress-credentials-maintain'));
        self::assertSame(3, $this->refreshCalls, 'No third old-token attempt or duplicate healthy renewal.');
    }

    public function test_idle_maintenance_cannot_recover_a_replacement_intent(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        DB::table('downstream_oauth_credential_metadata')->where('credential_id', $this->credential($target)->getKey())
            ->update(['refresh_due_at' => now()->subMinute()]);
        $this->failRefreshOnce = true;
        $replacementId = (string) Str::ulid();

        Sleep::fake();
        Sleep::whenFakingSleep(static function () use ($replacementId): void {
            DB::table('downstream_oauth_refresh_intents')->update([
                'id' => $replacementId, 'created_at' => now()->subSeconds(20),
            ]);
        });
        try {
            self::assertSame(1, Artisan::call('gateway:wordpress-credentials-maintain'));
            Sleep::assertSleptTimes(1);
        } finally {
            Sleep::fake(false);
        }

        self::assertSame(1, $this->refreshCalls);
        $this->assertDatabaseHas('downstream_oauth_refresh_intents', ['id' => $replacementId, 'attempts' => 1]);
        self::assertSame(1, (int) DB::table('downstream_oauth_credential_metadata')->value('generation'));
    }

    public function test_idle_refresh_terminal_rejection_never_queues_automatic_recovery(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $this->credential($target)->getKey())
            ->update(['refresh_due_at' => now()->subMinute()]);
        $this->rejectRefresh = true;

        Sleep::fake();
        try {
            self::assertSame(1, Artisan::call('gateway:wordpress-credentials-maintain'));
            Sleep::assertNeverSlept();
        } finally {
            Sleep::fake(false);
        }
        self::assertSame(1, $this->refreshCalls);
        self::assertSame('refresh_rejected', $target->refresh()->last_error_code);
        self::assertSame(2, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
    }

    public function test_idle_refresh_abandons_replay_when_settling_would_exceed_recovery_window(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $this->credential($target)->getKey())
            ->update(['refresh_due_at' => now()->subMinute()]);
        $this->failRefreshOnce = true;

        Sleep::fake();
        Sleep::whenFakingSleep(static function (): void {
            // Simulate a delayed CLI wakeup; no replay after the short window.
            DB::table('downstream_oauth_refresh_intents')->update([
                'created_at' => now()->subSeconds(60),
            ]);
        });
        try {
            self::assertSame(1, Artisan::call('gateway:wordpress-credentials-maintain'));
            Sleep::assertSleptTimes(1);
        } finally {
            Sleep::fake(false);
        }

        self::assertSame(1, $this->refreshCalls);
        self::assertSame(1, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
        self::assertSame(TargetConnectionState::Error, $target->refresh()->connection_state);
    }

    public function test_expired_offline_credential_is_rejected_without_remote_refresh(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $this->credential($target)->getKey())
            ->update([
                'refresh_due_at' => now()->subMinutes(5),
                'refresh_expires_at' => now()->subMinute(),
            ]);

        self::assertSame(1, Artisan::call('gateway:wordpress-credentials-maintain'));
        self::assertSame(0, $this->refreshCalls);
        self::assertSame(TargetConnectionState::Error, $target->refresh()->connection_state);
        self::assertSame('refresh_expired', $target->last_error_code);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
    }

    public function test_encrypted_oauth_flow_expiry_cannot_be_extended_by_editing_database_timestamp(): void
    {
        $target = $this->target('alpha');
        $service = app(WpAiBridgeTargetConnectionService::class);
        $url = $service->begin($target);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $params);
        self::assertIsString($params['state']);

        // The encrypted state binds its original expiration. Changing only
        // the database row must not extend the authorization window.
        DB::table('downstream_oauth_flows')->where('target_record_id', $target->getKey())
            ->update(['expires_at' => now()->addDays(2)]);
        try {
            $service->completeCallback($params['state'], 'alpha-code', 'https://alpha.example.test', null);
            self::fail('Database timestamp manipulation extended the protected OAuth flow.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('invalid_state', $exception->reason);
        }

        self::assertSame(0, DB::table('target_credentials')->count());
        self::assertSame(TargetConnectionState::Pending, $target->refresh()->connection_state);
    }

    public function test_unrotated_refresh_success_is_ambiguous_and_never_replaces_known_ciphertext(): void
    {
        $target = $this->target('alpha');
        $service = app(WpAiBridgeTargetConnectionService::class);
        $this->pair($target);
        $original = $this->credential($target);
        $originalCiphertext = $original->encrypted_payload;
        $this->expire($target);
        $ciphertextBeforeRefresh = $this->credential($target)->encrypted_payload;
        $this->malformedRefresh = true;

        try {
            $service->accessToken($target);
            self::fail('Unrotated OAuth refresh token was accepted.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }

        self::assertSame(1, $this->refreshCalls);
        self::assertSame($ciphertextBeforeRefresh, $this->credential($target)->encrypted_payload);
        self::assertNotSame($originalCiphertext, $ciphertextBeforeRefresh);
        self::assertSame(1, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(TargetConnectionState::Error, $target->refresh()->connection_state);
        try {
            $service->disconnect($target);
            self::fail('Unknown downstream token state was disconnected without reconciliation.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_pending', $exception->reason);
        }
    }

    public function test_manual_ambiguous_refresh_reconciliation_is_owner_only_and_requires_remote_attestation(): void
    {
        $alpha = $this->target('alpha');
        $beta = $this->target('beta');
        $service = app(WpAiBridgeTargetConnectionService::class);
        $this->pair($alpha);
        $this->pair($beta);
        $this->expire($alpha);
        $this->failRefresh = true;

        try {
            $service->accessToken($alpha);
            self::fail('Ambiguous rotating refresh was accepted.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }

        $intent = DB::table('downstream_oauth_refresh_intents')->where('target_record_id', $alpha->getKey())->first();
        self::assertNotNull($intent);
        $payload = [
            'intent_id' => $intent->id,
            'confirm_target_id' => 'alpha',
            'wordpress_client_revoked' => 'yes',
            'other_clients_affected' => 'yes',
            'current_password' => 'CorrectHorse!234',
        ];

        $this->actingAs($this->user('operator', 'all'))
            ->post('/admin/targets/alpha/reconcile-refresh', $payload)->assertForbidden();
        $this->actingAs($this->user('owner', 'all'))
            ->post('/admin/targets/alpha/reconcile-refresh', [
                ...$payload, 'current_password' => 'wrong',
            ])->assertSessionHasErrors('current_password');
        $this->post('/admin/targets/alpha/reconcile-refresh', [
            ...$payload, 'wordpress_client_revoked' => '',
        ])->assertSessionHasErrors('wordpress_client_revoked');
        $this->get('/admin/targets/alpha')->assertOk()
            ->assertSee('Manual WordPress refresh recovery')
            ->assertSee('other non-ChatGPT OAuth clients');

        self::assertSame(1, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(2, DB::table('target_credentials')->count());

        // The remote one-shot recovery window must expire first.
        $this->post('/admin/targets/alpha/reconcile-refresh', $payload)
            ->assertAdminRedirect('/admin/targets/alpha')
            ->assertSessionHasErrors('target');
        self::assertSame(2, DB::table('target_credentials')->count());

        // Purely test a simulated human-confirmed WordPress-side client
        // approval-revision change; this cannot prove a real remote revocation.
        DB::table('downstream_oauth_refresh_intents')->where('id', $intent->id)
            ->update(['created_at' => now()->subMinutes(3)]);
        $refreshCallsBefore = $this->refreshCalls;
        $this->post('/admin/targets/alpha/reconcile-refresh', $payload)
            ->assertAdminRedirect('/admin/targets/alpha')
            ->assertSessionHasNoErrors();

        self::assertSame($refreshCallsBefore, $this->refreshCalls);
        self::assertSame(TargetConnectionState::Disconnected, $alpha->refresh()->connection_state);
        self::assertSame('manual_revocation_attested', $alpha->last_error_code);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(0, DB::table('target_credentials')->where('target_record_id', $alpha->getKey())->count());
        self::assertSame(1, DB::table('target_credentials')->where('target_record_id', $beta->getKey())->count());
        self::assertSame('beta-access', $service->accessToken($beta));

        self::assertSame(1, DB::table('activity_events')
            ->where('target_record_id', $alpha->getKey())
            ->where('operation', 'wordpress-refresh-remote-revocation-attested')
            ->where('outcome', 'operator-attested')->count());
        $this->post('/admin/targets/alpha/reconcile-refresh', $payload)
            ->assertSessionHasErrors('target');
        // Fresh pairing is possible only after the operator restores
        // Gateway client approval and initiates a new WordPress OAuth flow.
        self::assertStringContainsString('state=', $service->begin($alpha));
    }

    public function test_refresh_manual_reconciliation_rejects_stale_intent_and_wrong_target(): void
    {
        $alpha = $this->target('alpha');
        $this->pair($alpha);
        $this->expire($alpha);
        $this->failRefresh = true;
        try {
            app(WpAiBridgeTargetConnectionService::class)->accessToken($alpha);
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }

        $intent = DB::table('downstream_oauth_refresh_intents')->first();
        self::assertNotNull($intent);
        DB::table('downstream_oauth_refresh_intents')->where('id', $intent->id)
            ->update(['created_at' => now()->subMinutes(3)]);

        $this->actingAs($this->user('owner', 'all'));
        $payload = [
            'intent_id' => $intent->id,
            'confirm_target_id' => 'other-target',
            'wordpress_client_revoked' => 'yes',
            'other_clients_affected' => 'yes',
            'current_password' => 'CorrectHorse!234',
        ];
        $this->post('/admin/targets/alpha/reconcile-refresh', $payload)
            ->assertSessionHasErrors('confirm_target_id');
        $this->post('/admin/targets/alpha/reconcile-refresh', [
            ...$payload, 'confirm_target_id' => 'alpha', 'intent_id' => (string) Str::ulid(),
        ])->assertSessionHasErrors('target');

        self::assertSame(1, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(1, DB::table('target_credentials')->count());
        self::assertSame(0, DB::table('activity_events')
            ->where('operation', 'wordpress-refresh-remote-revocation-attested')->count());
    }

    public function test_manual_revocation_reconciliation_rolls_back_if_required_audit_fails(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $this->failRefresh = true;
        $service = app(WpAiBridgeTargetConnectionService::class);
        try {
            $service->accessToken($target);
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_ambiguous', $exception->reason);
        }

        $intent = DB::table('downstream_oauth_refresh_intents')->first();
        self::assertNotNull($intent);
        DB::table('downstream_oauth_refresh_intents')->where('id', $intent->id)
            ->update(['created_at' => now()->subMinutes(3)]);
        $credentialId = (string) $this->credential($target)->getKey();

        try {
            $service->reconcileRevokedRefresh($target, $intent->id, static function (): void {
                throw new \RuntimeException('Synthetic mandatory audit database failure.');
            }, static fn (): bool => true);
            self::fail('An absent mandatory audit was treated as completed reconciliation.');
        } catch (\RuntimeException $exception) {
            self::assertSame('Synthetic mandatory audit database failure.', $exception->getMessage());
        }

        self::assertSame(1, DB::table('downstream_oauth_refresh_intents')->where('id', $intent->id)->count());
        self::assertSame(1, DB::table('target_credentials')->where('id', $credentialId)->count());
        self::assertSame(1, DB::table('downstream_oauth_credential_metadata')->where('credential_id', $credentialId)->count());
        self::assertSame(TargetConnectionState::Error, $target->refresh()->connection_state);
        self::assertSame('refresh_ambiguous', $target->last_error_code);
    }

    /**
     * Exercise a well-formed matching RSA keypair that the locked JWT library
     * rejects at signing time. Fixtures are temporary; production keys and
     * the repository's key generation policy remain untouched.
     *
     * @param  callable(): void  $callback
     */
    private function withMatchingWeakRsaSigningKeys(callable $callback): void
    {
        $generated = openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        self::assertNotFalse($generated);
        self::assertTrue(openssl_pkey_export($generated, $privatePem));
        $details = openssl_pkey_get_details($generated);
        self::assertIsArray($details);
        self::assertIsString($details['key'] ?? null);

        $privateFile = tempnam(sys_get_temp_dir(), 'gateway-short-rsa-private-');
        self::assertNotFalse($privateFile);
        $publicFile = tempnam(sys_get_temp_dir(), 'gateway-short-rsa-public-');
        self::assertNotFalse($publicFile);
        $originalPrivate = (string) config('bridge.keys.private');
        $originalPublic = (string) config('bridge.keys.public');

        try {
            self::assertNotFalse(file_put_contents($privateFile, $privatePem));
            self::assertNotFalse(file_put_contents($publicFile, $details['key']));
            config()->set('bridge.keys.private', $privateFile);
            config()->set('bridge.keys.public', $publicFile);
            $callback();
        } finally {
            config()->set('bridge.keys.private', $originalPrivate);
            config()->set('bridge.keys.public', $originalPublic);
            unlink($privateFile);
            unlink($publicFile);
        }
    }

    private function assertJwtRejectsWeakButMatchingKey(): void
    {
        try {
            $identity = app(GatewayBridgeClientIdentity::class);
            $identity->downstreamAssertion($identity->clientId(),
                OAuthEndpoint::fromUrl('https://alpha.example.test/wp-json/wp-ai-bridge/v1/oauth/token'));
            self::fail('The locked JWT library must reject an RSA key smaller than 2048 bits.');
        } catch (\DomainException $exception) {
            self::assertNotSame('', $exception->getMessage());
        }
    }

    private function assertFirstConnectionFailureDefersRefresh(string $mode): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->expire($target);
        $before = app(WpAiBridgeTargetVault::class)
            ->openCredential($target, $this->credential($target));
        $service = app(WpAiBridgeTargetConnectionService::class);
        $this->refreshTransportFailure = $mode;

        try {
            $service->routingContextWithRecovery($target);
            self::fail('A failed TCP/TLS handshake must not strand an unconsumed refresh grant.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_unavailable', $exception->reason);
        }

        self::assertSame(1, $this->refreshCalls, 'One transport attempt was made.');
        self::assertSame(0, $this->refreshHandledByBridge, 'No token request reached the fixture endpoint.');
        $this->assertDeferredFirstRefreshIsUnconsumed($target, $before['refresh_token']);
        try {
            $service->routingContextWithRecovery($target);
            self::fail('A transient handshake failure must use bounded backoff.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('refresh_unavailable', $exception->reason);
        }
        self::assertSame(1, $this->refreshCalls);

        $this->refreshTransportFailure = null;
        $this->makeRefreshDueNow($target);
        self::assertSame('alpha-rotated-access', $service->accessToken($target));
        self::assertSame(2, $this->refreshCalls);
        self::assertSame(1, $this->refreshHandledByBridge);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
    }

    private function assertDeferredFirstRefreshIsUnconsumed(Target $target, string $refreshToken): void
    {
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
        self::assertSame('refresh_unavailable', $target->last_error_code);
        self::assertSame(0, DB::table('downstream_oauth_refresh_intents')->count());
        self::assertSame(1, DB::table('target_credentials')->count());
        self::assertSame($refreshToken, app(WpAiBridgeTargetVault::class)
            ->openCredential($target, $this->credential($target))['refresh_token']);
        self::assertSame(1, (int) DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $this->credential($target)->getKey())->value('generation'));
        $dueAt = strtotime((string) DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $this->credential($target)->getKey())->value('refresh_due_at'));
        self::assertGreaterThan(time(), $dueAt);
        self::assertLessThanOrEqual(time() + 60, $dueAt);
    }

    private function makeRefreshDueNow(Target $target): void
    {
        DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $this->credential($target)->getKey())
            ->update(['refresh_due_at' => now()->subSecond()]);
    }

    /** @param array<string,mixed> $context */
    private static function assertMixedDnsDiagnostic(array $context): void
    {
        self::assertSame('gateway_admission', $context['failure_origin'] ?? null);
        self::assertSame('dns_lookup', $context['failure_stage'] ?? null);
        self::assertSame('dns_non_public', $context['outbound_rejection_reason'] ?? null);
        self::assertSame('10.0.0.8', $context['outbound_rejected_address'] ?? null);
        self::assertSame('private', $context['outbound_address_class'] ?? null);
        self::assertSame('dns', $context['outbound_address_source'] ?? null);
        $serialized = json_encode($context, JSON_THROW_ON_ERROR);
        foreach (['alpha-refresh', 'alpha-access', 'alpha-code', 'client_assertion', 'code_verifier', 'PRIVATE KEY'] as $secret) {
            self::assertStringNotContainsString($secret, $serialized);
        }
    }

    private function installSwitchablePrivateDnsFixture(): DnsResolver
    {
        $dns = new class implements DnsResolver
        {
            public bool $reject = false;

            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return $this->reject
                    ? ['8.8.8.8', '10.0.0.8']
                    : ['8.8.8.8'];
            }
        };
        $this->app->instance(DnsResolver::class, $dns);

        return $dns;
    }

    /**
     * Install only disposable test preparation failures. The caller chooses
     * the exact failure boundary, including after the first revoke request.
     */
    private function withOAuthPreparationFailure(string $failure, callable $callback): void
    {
        if ($failure === 'dns') {
            $dns = $this->installSwitchablePrivateDnsFixture();
            try {
                $callback(static function () use ($dns): void {
                    $dns->reject = true;
                });
            } finally {
                $dns->reject = false;
            }

            return;
        }

        $original = (string) config('bridge.keys.private');
        $path = tempnam(sys_get_temp_dir(), 'gateway-oauth-preparation-');
        self::assertNotFalse($path);
        try {
            if ($failure === 'missing') {
                self::assertTrue(unlink($path));
            } elseif ($failure === 'mismatch') {
                $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
                self::assertNotFalse($key);
                self::assertTrue(openssl_pkey_export($key, $pem));
                self::assertNotFalse(file_put_contents($path, $pem));
            } else {
                self::assertSame('invalid', $failure);
                self::assertNotFalse(file_put_contents($path, 'invalid fixture key'));
            }
            $callback(static function () use ($path): void {
                config()->set('bridge.keys.private', $path);
            });
        } finally {
            config()->set('bridge.keys.private', $original);
            if (is_file($path)) {
                unlink($path);
            }
        }
    }

    /** @return array<string, array{string, string, int}> */
    public static function revokePreparationFailures(): array
    {
        $cases = [];
        foreach (self::oauthPreparationFailures() as $name => [$failure, $reason]) {
            foreach ([0, 1] as $confirmed) {
                $cases[$name.' after '.$confirmed.' acknowledgments'] = [$failure, $reason, $confirmed];
            }
        }

        return $cases;
    }

    #[DataProvider('revokePreparationFailures')]
    public function test_revoke_local_preparation_failure_preserves_exact_progress(string $failure, string $reason, int $confirmed): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $credentialId = $this->credential($target)->getKey();
        $requestCount = Http::recorded()->count();

        $this->withOAuthPreparationFailure($failure, function (callable $breakPreparation) use ($target, $confirmed, $reason, $failure): void {
            $service = app(WpAiBridgeTargetConnectionService::class);
            if ($confirmed === 0) {
                $breakPreparation();
            } else {
                $this->duringBridgeRequest = static function (Request $request) use ($breakPreparation): void {
                    self::assertStringEndsWith('/oauth/revoke', $request->url());
                    self::assertSame('alpha-refresh', $request->data()['token']);
                    $breakPreparation();
                };
            }
            if ($failure === 'dns') {
                $this->actingAs($this->user('owner', 'all'));
                Log::spy();
                $result = $this->post('/admin/targets/alpha/disconnect')
                    ->assertAdminRedirect('/admin/targets/alpha')
                    ->assertSessionHasErrors('target')
                    ->assertSessionHas('diagnostic_code', $reason)
                    ->assertSessionHas('diagnostic_stage', 'dns_lookup');
                $context = session('diagnostic_context');
                self::assertMixedDnsDiagnostic($context);
                self::assertTrue($context['request_not_sent']);
                self::assertTrue($context['retry_safe']);
                $reference = (string) session('diagnostic_reference');
                self::assertTrue(Str::isUuid($reference));
                $result->assertHeader('X-Correlation-ID', $reference);
                Log::shouldHaveReceived('warning')->once()->withArgs(static function (string $message, array $context) use ($reference): bool {
                    if ($message !== 'Gateway operation failure.' || ($context['correlation_id'] ?? null) !== $reference
                        || ($context['operation'] ?? null) !== 'target-disconnect' || ($context['error_code'] ?? null) !== 'unsafe_target') {
                        return false;
                    }
                    self::assertMixedDnsDiagnostic($context);
                    self::assertTrue($context['request_not_sent']);
                    self::assertTrue($context['retry_safe']);

                    return true;
                });
            } else {
                try {
                    $service->disconnect($target);
                    self::fail('Local preparation failure must preserve revocation progress.');
                } catch (WpAiBridgeTargetConnectionException $exception) {
                    self::assertSame($reason, $exception->reason);
                    self::assertTrue($exception->diagnostics['pre_dispatch']);
                    self::assertTrue($exception->diagnostics['retry_safe']);
                }
            }
        });

        self::assertSame($requestCount + $confirmed, Http::recorded()->count());
        self::assertSame(array_slice(['alpha-refresh'], 0, $confirmed), $this->revocationTokenAttempts);
        $intent = DB::table('downstream_oauth_revocation_intents')->first();
        self::assertSame('retryable', $intent->phase);
        self::assertSame($confirmed, (int) $intent->token_confirmed);
        self::assertSame($credentialId, $this->credential($target)->getKey());
        self::assertSame(TargetConnectionState::Error, $target->refresh()->connection_state);
        self::assertSame($reason, $target->last_error_code);

        $service = app(WpAiBridgeTargetConnectionService::class);
        try {
            $service->disconnect($target, (string) Str::ulid());
            self::fail('Repair must not accept a stale intent.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('revocation_conflict', $exception->reason);
        }
        try {
            $service->disconnect($target, (string) $intent->id, static fn (): bool => false);
            self::fail('Repair must not restore revoked control authority.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('forbidden', $exception->reason);
        }
        self::assertSame($requestCount + $confirmed, Http::recorded()->count());
        self::assertSame('retryable', DB::table('downstream_oauth_revocation_intents')->value('phase'));
        self::assertTrue($service->disconnect($target, (string) $intent->id));
        self::assertSame(['alpha-refresh', 'alpha-access'], $this->revocationTokenAttempts);
        self::assertSame($requestCount + 2, Http::recorded()->count());
        self::assertSame(0, DB::table('target_credentials')->count());
        self::assertSame(0, DB::table('downstream_oauth_revocation_intents')->count());
        self::assertSame(TargetConnectionState::Disconnected, $target->refresh()->connection_state);
    }

    public function test_predispatch_retry_completes_only_same_intent_and_prevents_double_submit(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->revokeFailureMode = 'pre_dispatch';
        try {
            app(WpAiBridgeTargetConnectionService::class)->disconnect($target);
            self::fail('Expected pre-dispatch refusal.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('network_failure', $exception->reason);
            self::assertTrue($exception->diagnostics['pre_dispatch']);
        }
        $intent = DB::table('downstream_oauth_revocation_intents')->first();
        self::assertSame('retryable', $intent->phase);
        self::assertSame(0, (int) $intent->token_confirmed);
        $this->actingAs($this->user('owner', 'all'))->get('/admin/targets/alpha')
            ->assertOk()->assertSee('Finish disconnect')->assertSee('Cancel pending disconnect');
        $this->revokeFailureMode = null;
        $this->post('/admin/targets/alpha/finish-disconnect', ['intent_id' => $intent->id])
            ->assertAdminRedirect('/admin/targets/alpha')->assertSessionHas('status');
        self::assertSame(['alpha-refresh', 'alpha-refresh', 'alpha-access'], $this->revocationTokenAttempts);
        self::assertSame(TargetConnectionState::Disconnected, $target->refresh()->connection_state);
        $this->post('/admin/targets/alpha/finish-disconnect', ['intent_id' => $intent->id])
            ->assertSessionHasErrors('target');
        self::assertSame(['alpha-refresh', 'alpha-refresh', 'alpha-access'], $this->revocationTokenAttempts);
    }

    public function test_expiring_access_token_hides_cancel_and_preserves_service_authority(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->revokeFailureMode = 'pre_dispatch';
        try {
            app(WpAiBridgeTargetConnectionService::class)->disconnect($target);
            self::fail('Expected pre-dispatch refusal.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('network_failure', $exception->reason);
        }
        $intent = DB::table('downstream_oauth_revocation_intents')->first();
        self::assertSame('retryable', $intent->phase);

        $owner = $this->user('owner', 'all');
        $this->actingAs($owner)->get('/admin/targets/alpha')
            ->assertOk()->assertSee('Cancel pending disconnect');

        // The recorded metadata and encrypted credential both become expired.
        $this->expire($target);
        DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $this->credential($target)->getKey())
            ->update(['access_expires_at' => now()->subMinute()]);

        $this->get('/admin/targets/alpha')
            ->assertOk()
            ->assertDontSee('Cancel pending disconnect')
            ->assertSee('verification token has expired or expires too soon')
            ->assertSee('Finish disconnect');

        // The same UI refusal also covers tokens expiring within 30 seconds.
        DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $this->credential($target)->getKey())
            ->update(['access_expires_at' => now()->addSeconds(25)]);
        $this->get('/admin/targets/alpha')
            ->assertOk()
            ->assertDontSee('Cancel pending disconnect')
            ->assertSee('verification token has expired or expires too soon');

        // Forged POST is still rejected by the authoritative credential check.
        $this->post('/admin/targets/alpha/cancel-disconnect', [
            'intent_id' => $intent->id, 'confirm_target_id' => 'alpha',
            'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors('target')
            ->assertSessionHas('diagnostic_code', 'cancel_verification_unavailable');
        self::assertSame('retryable', DB::table('downstream_oauth_revocation_intents')->value('phase'));
        self::assertSame(TargetConnectionState::Error, $target->refresh()->connection_state);
        self::assertSame(0, $this->catalogProbeCalls);
    }

    public function test_partial_acknowledgment_resumes_without_replaying_first_token(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->revokeFailureMode = 'second_pre_dispatch';
        try {
            app(WpAiBridgeTargetConnectionService::class)->disconnect($target);
            self::fail('Expected second-token refusal.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('network_failure', $exception->reason);
        }
        $intent = DB::table('downstream_oauth_revocation_intents')->first();
        self::assertSame('retryable', $intent->phase);
        self::assertSame(1, (int) $intent->token_confirmed);
        $this->revokeFailureMode = null;
        app(WpAiBridgeTargetConnectionService::class)->disconnect($target, (string) $intent->id);
        self::assertSame(['alpha-refresh', 'alpha-access', 'alpha-access'], $this->revocationTokenAttempts);
        self::assertSame(TargetConnectionState::Disconnected, $target->refresh()->connection_state);
    }

    public function test_lost_revoke_response_never_allows_cancel_or_replay_after_public_metadata_success(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->revokeFailureMode = 'response_lost';
        try {
            app(WpAiBridgeTargetConnectionService::class)->disconnect($target);
            self::fail('Response loss must not become confirmed revocation.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('network_failure', $exception->reason);
            self::assertFalse($exception->diagnostics['pre_dispatch']);
        }
        $intent = DB::table('downstream_oauth_revocation_intents')->first();
        self::assertSame('unknown', $intent->phase);
        $this->revokeFailureMode = null;
        app(WpAiBridgeTargetConnectionService::class)->testConnection($target);
        self::assertSame(TargetConnectionState::Error, $target->refresh()->connection_state);
        self::assertSame(1, DB::table('target_credentials')->count());
        $this->actingAs($this->user('owner', 'all'))->get('/admin/targets/alpha')
            ->assertOk()->assertSee('WordPress-side recovery for uncertain revocation')
            ->assertDontSee('Cancel pending disconnect')
            ->assertSee('Last check succeeded')
            ->assertSee('Blocked: the existing WordPress credential cannot be used.');
        try {
            app(WpAiBridgeTargetConnectionService::class)->cancelNeverSentDisconnect(
                $target, (string) $intent->id,
                static function (): void {
                    self::fail('Invalid cancel attempted remote verification.');
                },
                static function (): void {
                    self::fail('Invalid cancel wrote audit.');
                },
                static fn (): bool => true,
            );
            self::fail('Unknown revocation was cancelled.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('cancel_not_safe', $exception->reason);
        }
        try {
            app(WpAiBridgeTargetConnectionService::class)->disconnect($target, (string) $intent->id);
            self::fail('Unknown revoke was replayed.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('revocation_uncertain', $exception->reason);
        }
        self::assertSame(['alpha-refresh'], $this->revocationTokenAttempts);
    }

    public function test_concurrent_disconnect_is_rejected_before_duplicate_remote_request(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->tryConcurrentRevoke = true;
        app(WpAiBridgeTargetConnectionService::class)->disconnect($target);
        self::assertTrue($this->concurrentRevokeBlocked);
        self::assertSame(['alpha-refresh', 'alpha-access'], $this->revocationTokenAttempts);
        self::assertSame(0, DB::table('downstream_oauth_revocation_intents')->count());
    }

    #[DataProvider('permalinkModes')]
    public function test_owner_cancel_requires_authenticated_catalog_and_audits_only_verified_success(bool $plain): void
    {
        $this->plainPermalinks = $plain;
        $target = $this->target('alpha');
        $owner = $this->user('owner', 'all');
        $this->pair($target);
        $this->revokeFailureMode = 'pre_dispatch';
        try {
            app(WpAiBridgeTargetConnectionService::class)->disconnect($target);
            self::fail('Expected refusal before remote dispatch.');
        } catch (WpAiBridgeTargetConnectionException) {
        }
        $id = (string) DB::table('downstream_oauth_revocation_intents')->value('id');
        $this->revokeFailureMode = null;
        $this->allowProtectedCatalogProbe = true;
        $this->rejectProtectedCatalogProbe = true;
        $payload = [
            'intent_id' => $id,
            'confirm_target_id' => 'alpha',
            'current_password' => 'CorrectHorse!234',
        ];

        $this->actingAs($owner)->post('/admin/targets/alpha/cancel-disconnect', $payload)
            ->assertSessionHasErrors('target')->assertSessionHas('diagnostic_code', 'cancel_verification_failed');
        self::assertSame('retryable', DB::table('downstream_oauth_revocation_intents')->value('phase'));
        self::assertSame(TargetConnectionState::Error, $target->refresh()->connection_state);
        self::assertSame(1, DB::table('target_credentials')->count());

        $this->rejectProtectedCatalogProbe = false;
        $this->post('/admin/targets/alpha/cancel-disconnect', $payload)
            ->assertAdminRedirect('/admin/targets/alpha')->assertSessionHas('status');
        self::assertSame(1, $this->catalogProbeCalls);
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
        self::assertNull($target->last_error_code);
        self::assertSame(0, DB::table('downstream_oauth_revocation_intents')->count());
        self::assertSame(1, DB::table('target_credentials')->count());
        $this->assertDatabaseHas('activity_events', [
            'target_id' => 'alpha', 'operation' => 'wordpress-disconnect-cancel-verified',
            'outcome' => 'success',
        ]);
        self::assertSame(['alpha-refresh'], $this->revocationTokenAttempts);
    }

    /** @return array<string,array{string}> */
    public static function cancellationAuthorityChanges(): array
    {
        return [
            'connect denial' => ['connect'],
            'disconnect denial' => ['disconnect'],
            'scope removed' => ['scope'],
            'account disabled' => ['account'],
        ];
    }

    #[DataProvider('cancellationAuthorityChanges')]
    public function test_cancel_disconnect_rechecks_current_control_after_catalog_response(string $change): void
    {
        $target = $this->target('alpha');
        $admin = $this->user('administrator', 'selected');
        DB::table('user_target_access')->insert([
            'user_id' => $admin->getKey(), 'target_record_id' => $target->getKey(), 'allowed' => true,
        ]);
        $this->pair($target);
        $service = app(WpAiBridgeTargetConnectionService::class);
        $this->revokeFailureMode = 'pre_dispatch';
        try {
            $service->disconnect($target);
            self::fail('Expected a proven never-sent revoke.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('network_failure', $exception->reason);
        }
        $intent = DB::table('downstream_oauth_revocation_intents')->sole();
        $before = $this->credential($target)->dispatchFingerprint();
        $this->allowProtectedCatalogProbe = true;
        $this->revokeFailureMode = null;
        $this->duringCatalogProbe = static function () use ($admin, $change): void {
            if ($change === 'account') {
                User::query()->whereKey($admin->getKey())->update(['access_enabled' => false]);
            } elseif ($change === 'scope') {
                DB::table('user_target_access')->where('user_id', $admin->getKey())->delete();
            } else {
                DB::table('user_permission_denials')->insert([
                    'user_id' => $admin->getKey(),
                    'permission' => ($change === 'connect' ? GatewayPermission::TargetsConnect : GatewayPermission::TargetsDisconnect)->value,
                ]);
            }
        };
        $payload = ['intent_id' => $intent->id, 'confirm_target_id' => 'alpha',
            'current_password' => 'CorrectHorse!234'];
        $this->actingAs($admin)->post('/admin/targets/alpha/cancel-disconnect', $payload)
            ->assertSessionHasErrors('target')->assertSessionHas('diagnostic_code', 'forbidden');
        self::assertSame(1, $this->catalogProbeCalls);
        $this->assertDatabaseHas('downstream_oauth_revocation_intents', [
            'id' => $intent->id, 'phase' => 'retryable', 'token_confirmed' => 0,
        ]);
        self::assertSame(TargetConnectionState::Error, $target->refresh()->connection_state);
        self::assertSame($before, $this->credential($target)->dispatchFingerprint());
        $this->assertDatabaseMissing('activity_events', [
            'operation' => 'wordpress-disconnect-cancel-verified', 'outcome' => 'success',
        ]);

        $this->duringCatalogProbe = null;
        $this->actingAs($this->user('owner', 'all'))->post('/admin/targets/alpha/cancel-disconnect', $payload)
            ->assertAdminRedirect('/admin/targets/alpha')->assertSessionHas('status');
        self::assertSame(2, $this->catalogProbeCalls);
        self::assertSame(0, DB::table('downstream_oauth_revocation_intents')->count());
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
        self::assertSame($before, $this->credential($target)->dispatchFingerprint());
        self::assertSame(['alpha-refresh'], $this->revocationTokenAttempts);
    }

    public function test_disconnect_recovery_rejects_operator_stale_intent_wrong_target_and_password(): void
    {
        $alpha = $this->target('alpha');
        $beta = $this->target('beta');
        $this->pair($alpha);
        $this->pair($beta);
        $this->revokeFailureMode = 'pre_dispatch';
        foreach ([$alpha, $beta] as $target) {
            try {
                app(WpAiBridgeTargetConnectionService::class)->disconnect($target);
            } catch (WpAiBridgeTargetConnectionException) {
            }
        }
        $alphaId = (string) DB::table('downstream_oauth_revocation_intents')
            ->where('target_record_id', $alpha->getKey())->value('id');
        $payload = [
            'intent_id' => $alphaId,
            'confirm_target_id' => 'alpha',
            'current_password' => 'CorrectHorse!234',
        ];

        $this->actingAs($this->user('operator', 'all'))
            ->post('/admin/targets/alpha/cancel-disconnect', $payload)->assertForbidden();
        $this->post('/admin/targets/alpha/reconcile-disconnect', [
            ...$payload, 'wordpress_client_revoked' => 'yes', 'other_clients_affected' => 'yes',
        ])->assertForbidden();
        $this->actingAs($this->user('owner', 'all'))
            ->post('/admin/targets/alpha/cancel-disconnect',
                [...$payload, 'current_password' => 'incorrect'])->assertSessionHasErrors('current_password');
        $this->post('/admin/targets/alpha/cancel-disconnect',
            [...$payload, 'confirm_target_id' => 'beta'])->assertSessionHasErrors('confirm_target_id');
        $this->post('/admin/targets/alpha/cancel-disconnect',
            [...$payload, 'intent_id' => (string) Str::ulid()])->assertSessionHasErrors('target');
        $this->post('/admin/targets/beta/finish-disconnect', ['intent_id' => $alphaId])
            ->assertSessionHasErrors('target');
        self::assertSame(2, DB::table('downstream_oauth_revocation_intents')->count());
        self::assertSame(2, DB::table('target_credentials')->count());
        self::assertSame(['alpha-refresh', 'beta-refresh'], $this->revocationTokenAttempts);
    }

    public function test_pre_upgrade_disconnect_intent_does_not_inherit_replay_authorization(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $id = (string) Str::ulid();
        DB::table('downstream_oauth_revocation_intents')->insert([
            'id' => $id, 'target_record_id' => $target->getKey(),
            'kind' => 'disconnect', 'created_at' => now()->subHour(), 'updated_at' => now()->subHour(),
        ]);
        self::assertSame('legacy_unknown', DB::table('downstream_oauth_revocation_intents')->value('phase'));
        try {
            app(WpAiBridgeTargetConnectionService::class)->disconnect($target, $id);
            self::fail('Legacy intent was replayed.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('revocation_conflict', $exception->reason);
        }
        $this->actingAs($this->user('owner', 'all'))->get('/admin/targets/alpha')
            ->assertSee('WordPress-side recovery for uncertain revocation')
            ->assertDontSee('Cancel pending disconnect');
        self::assertSame([], $this->revocationTokenAttempts);
    }

    public function test_attestation_waits_for_inflight_settlement_and_rolls_back_on_audit_failure(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $this->failRevocation = true;
        try {
            app(WpAiBridgeTargetConnectionService::class)->disconnect($target);
        } catch (WpAiBridgeTargetConnectionException) {
        }
        $id = (string) DB::table('downstream_oauth_revocation_intents')->value('id');
        $payload = [
            'intent_id' => $id,
            'confirm_target_id' => 'alpha',
            'wordpress_client_revoked' => 'yes',
            'other_clients_affected' => 'yes',
            'current_password' => 'CorrectHorse!234',
        ];
        $this->actingAs($this->user('owner', 'all'))
            ->post('/admin/targets/alpha/reconcile-disconnect', $payload)
            ->assertSessionHasErrors('target')->assertSessionHas('diagnostic_code', 'refresh_settling');
        self::assertSame(1, DB::table('target_credentials')->count());

        DB::table('downstream_oauth_revocation_intents')->where('id', $id)
            ->update(['updated_at' => now()->subMinutes(3)]);
        try {
            app(WpAiBridgeTargetConnectionService::class)->reconcileRevokedDisconnect(
                $target, $id, static function (): void {
                    throw new \RuntimeException('Audit storage unavailable');
                },
                static fn (): bool => true,
            );
            self::fail('Failed audit committed local delete.');
        } catch (\RuntimeException $exception) {
            self::assertSame('Audit storage unavailable', $exception->getMessage());
        }
        self::assertSame(1, DB::table('target_credentials')->count());
        self::assertSame(1, DB::table('downstream_oauth_revocation_intents')->count());
        $this->post('/admin/targets/alpha/reconcile-disconnect', $payload)
            ->assertAdminRedirect('/admin/targets/alpha')->assertSessionHas('status');
        $this->assertDatabaseHas('activity_events', [
            'operation' => 'wordpress-disconnect-remote-revocation-attested',
            'outcome' => 'operator-attested',
        ]);
        self::assertSame(0, DB::table('target_credentials')->count());
        self::assertSame(TargetConnectionState::Disconnected, $target->refresh()->connection_state);
    }

    /** @return array<string,array{string}> */
    public static function attestationOperations(): array
    {
        return ['refresh' => ['refresh'], 'disconnect' => ['disconnect']];
    }

    #[DataProvider('attestationOperations')]
    public function test_attestation_rechecks_control_under_target_lock(string $operation): void
    {
        $target = $this->target('alpha');
        $admin = $this->user('administrator', 'selected');
        DB::table('user_target_access')->insert([
            'user_id' => $admin->getKey(), 'target_record_id' => $target->getKey(), 'allowed' => true,
        ]);
        $this->pair($target);
        $service = app(WpAiBridgeTargetConnectionService::class);
        if ($operation === 'refresh') {
            $this->expire($target);
            $this->failRefreshOnce = true;
            $table = 'downstream_oauth_refresh_intents';
            try {
                $service->accessToken($target);
                self::fail('Expected ambiguous refresh.');
            } catch (WpAiBridgeTargetConnectionException $exception) {
                self::assertSame('refresh_ambiguous', $exception->reason);
            }
            DB::table($table)->update(['created_at' => now()->subMinutes(3)]);
        } else {
            $this->failRevocation = true;
            $table = 'downstream_oauth_revocation_intents';
            try {
                $service->disconnect($target);
                self::fail('Expected unresolved revocation.');
            } catch (WpAiBridgeTargetConnectionException) {
            }
            DB::table($table)->update(['updated_at' => now()->subMinutes(3)]);
        }

        $intentId = (string) DB::table($table)->value('id');
        $before = $this->credential($target)->dispatchFingerprint();
        $refreshCalls = $this->refreshCalls;
        $revokeAttempts = $this->revocationTokenAttempts;
        $boundary = false;
        DB::listen(static function (QueryExecuted $query) use ($admin, &$boundary): void {
            $sql = str_replace(['"', chr(96)], '', strtolower($query->sql));
            if ($boundary || ! str_contains($sql, 'from targets where targets.id = ?')
                || ! in_array('withLockedTarget', array_column(debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS), 'function'), true)) {
                return;
            }
            $boundary = true;
            DB::table('user_permission_denials')->insert([
                'user_id' => $admin->getKey(), 'permission' => GatewayPermission::TargetsDisconnect->value,
            ]);
        });
        $payload = [
            'intent_id' => $intentId, 'confirm_target_id' => 'alpha',
            'wordpress_client_revoked' => 'yes', 'other_clients_affected' => 'yes',
            'current_password' => 'CorrectHorse!234',
        ];
        $path = '/admin/targets/alpha/reconcile-'.$operation;
        $this->actingAs($admin)->post($path, $payload)
            ->assertSessionHasErrors('target')->assertSessionHas('diagnostic_code', 'forbidden');
        self::assertTrue($boundary);
        self::assertSame($before, $this->credential($target)->dispatchFingerprint());
        $this->assertDatabaseHas($table, ['id' => $intentId]);
        $this->assertDatabaseMissing('activity_events', [
            'operation' => 'wordpress-'.$operation.'-remote-revocation-attested', 'outcome' => 'operator-attested',
        ]);
        $this->actingAs($this->user('owner', 'all'))->post($path, $payload)->assertSessionHas('status');
        self::assertSame(0, DB::table($table)->count());
        self::assertSame(0, DB::table('target_credentials')->count());
        self::assertSame($refreshCalls, $this->refreshCalls);
        self::assertSame($revokeAttempts, $this->revocationTokenAttempts);
    }

    public function test_disconnect_replay_fence_migration_prevents_downgrade_with_unresolved_intents(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        DB::table('downstream_oauth_revocation_intents')->insert([
            'id' => (string) Str::ulid(), 'target_record_id' => $target->getKey(),
            'kind' => 'disconnect', 'created_at' => now(), 'updated_at' => now(),
        ]);
        $migration = require database_path('migrations/0001_01_01_000001_create_gateway_v3_schema.php');
        try {
            $migration->down();
            self::fail('Unsafe schema downgrade passed an unresolved intent.');
        } catch (\RuntimeException $exception) {
            self::assertStringContainsString('Do not roll back the Gateway v3 baseline', $exception->getMessage());
        }
        self::assertTrue(Schema::hasColumn('downstream_oauth_revocation_intents', 'phase'));
    }

    public function test_db_audit_failure_after_all_remote_acks_preserves_confirmed_intent_without_revoke_replay(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        DB::unprepared('CREATE TRIGGER fail_confirmed BEFORE INSERT ON activity_events '.
            "WHEN NEW.operation = 'wordpress-disconnect-confirmed' ".
            "BEGIN SELECT RAISE(ABORT, 'test required audit unavailable'); END");
        $this->actingAs($this->user('owner', 'all'))
            ->post('/admin/targets/alpha/disconnect')
            ->assertAdminRedirect('/admin/targets/alpha')
            ->assertSessionHas('diagnostic_code', 'operation_unconfirmed');
        $intent = DB::table('downstream_oauth_revocation_intents')->first();
        self::assertSame('confirmed', $intent->phase);
        self::assertSame(2, (int) $intent->token_confirmed);
        self::assertSame(1, DB::table('target_credentials')->count());
        self::assertSame(['alpha-refresh', 'alpha-access'], $this->revocationTokenAttempts);
        $this->get('/admin/targets/alpha')
            ->assertOk()->assertSee('Finish confirmed disconnect');
        DB::unprepared('DROP TRIGGER fail_confirmed');
        $this->post('/admin/targets/alpha/finish-disconnect', ['intent_id' => $intent->id])
            ->assertAdminRedirect('/admin/targets/alpha')->assertSessionHas('status');
        self::assertSame(['alpha-refresh', 'alpha-access'], $this->revocationTokenAttempts);
        self::assertSame(0, DB::table('target_credentials')->count());
        self::assertSame(TargetConnectionState::Disconnected, $target->refresh()->connection_state);
        $this->assertDatabaseHas('activity_events', [
            'operation' => 'wordpress-disconnect-confirmed', 'outcome' => 'success',
        ]);
    }

    public function test_failed_required_intent_audit_never_dispatches_remote_revocation(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        DB::unprepared('CREATE TRIGGER fail_intent BEFORE INSERT ON activity_events '.
            "WHEN NEW.operation = 'wordpress-disconnect-intent' ".
            "BEGIN SELECT RAISE(ABORT, 'test intent audit unavailable'); END");
        $this->actingAs($this->user('owner', 'all'))
            ->post('/admin/targets/alpha/disconnect')
            ->assertAdminRedirect('/admin/targets/alpha')
            ->assertSessionHas('diagnostic_code', 'operation_unconfirmed');
        self::assertSame(0, DB::table('downstream_oauth_revocation_intents')->count());
        self::assertSame(1, DB::table('target_credentials')->count());
        self::assertSame(TargetConnectionState::Connected, $target->refresh()->connection_state);
        self::assertSame([], $this->revocationTokenAttempts);
        DB::unprepared('DROP TRIGGER fail_intent');
    }

    public function test_certificate_choice_is_bound_to_disconnected_wordpress_origin_and_revision(): void
    {
        $target = $this->target('alpha');
        $service = app(WpAiBridgeTargetReconfiguration::class);
        $query = DB::table('wp_ai_bridge_target_configs')->where('target_record_id', $target->getKey());
        self::assertTrue((bool) $query->value('verify_tls'));
        $original = $service->revision($target);
        self::assertTrue($service->update($target, [
            'base_url' => 'https://alpha.example.test', 'configuration_revision' => $original, 'wp_verify_tls' => '0',
        ]));
        self::assertFalse((bool) $query->value('verify_tls'));
        $revision = $service->revision($target);
        self::assertNotSame($original, $revision);
        self::assertFalse($service->update($target, [
            'base_url' => 'https://alpha.example.test', 'configuration_revision' => $revision,
        ]));
        self::assertTrue($service->update($target, [
            'base_url' => 'https://alpha.example.test:4040', 'configuration_revision' => $revision,
        ]));
        self::assertTrue((bool) $query->value('verify_tls'));
    }

    public function test_each_target_bound_discovery_request_checks_the_exact_route_epoch(): void
    {
        $first = $this->relay('discovery-first', 46081);
        $second = $this->relay('discovery-second', 46082);
        $bindings = app(TargetTransportBinding::class);
        $admin = app(ConnectionRelayAdministration::class);
        $connection = app(WpAiBridgeTargetConnectionService::class);
        $reconfigure = app(WpAiBridgeTargetReconfiguration::class);
        foreach (['begin', 'testConnection', 'origin'] as $action) {
            foreach (['direct-relay', 'disabled', 'relay-aba', 'direct-ok', 'relay-ok'] as $scenario) {
                $id = strtolower($action).'-'.$scenario;
                $target = $this->target($id);
                $change = static function (?string $relayId) use ($bindings, $target): void {
                    $target->refresh();
                    self::assertTrue($bindings->change($target, $bindings->revision($target), $relayId));
                };
                if (in_array($scenario, ['disabled', 'relay-aba', 'relay-ok'], true)) {
                    $change($first->relay_id);
                }
                $target->refresh();
                $original = clone $target;
                $configQuery = DB::table('wp_ai_bridge_target_configs')->where('target_record_id', $target->getKey());
                $before = (array) $configQuery->sole();
                $revision = $reconfigure->revision($target);
                $count = Http::recorded()->count();
                $valid = in_array($scenario, ['direct-ok', 'relay-ok'], true);
                $this->duringBridgeRequest = static function (Request $request) use ($scenario, $change, $admin, $first, $second): void {
                    self::assertStringEndsWith('/.well-known/oauth-protected-resource', $request->url());
                    switch ($scenario) {
                        case 'direct-relay':
                            $change($first->relay_id);
                            break;
                        case 'disabled':
                            self::assertTrue($admin->setEnabled($first, $first->fresh()->lifecycle_revision, false));
                            break;
                        case 'relay-aba':
                            $change($second->relay_id);
                            $change($first->relay_id);
                            break;
                    }
                };

                try {
                    match ($action) {
                        'begin' => $connection->begin($original),
                        'testConnection' => $connection->testConnection($original),
                        'origin' => $reconfigure->update($original, [
                            'base_url' => 'https://new-'.$id.'.example.test', 'configuration_revision' => $revision,
                        ]),
                    };
                    self::assertTrue($valid, 'Discovery crossed a retired route.');
                } catch (WpAiBridgeTargetConnectionException|TargetConnectorFailure $e) {
                    self::assertFalse($valid, $e->getMessage());
                    self::assertSame('relay_unavailable', $e->reason);
                }

                self::assertSame($count + ($valid ? 2 : 1), Http::recorded()->count());
                if (! $valid) {
                    self::assertSame($before, (array) $configQuery->sole(),
                        'Superseded discovery must not persist success or failure against the new route.');
                    self::assertNull($target->fresh()->last_tested_at);
                    self::assertNull($target->fresh()->last_error_code);
                    self::assertSame(TargetConnectionState::Disconnected, $target->fresh()->connection_state);
                    self::assertFalse(DB::table('downstream_oauth_flows')->where('target_record_id', $target->getKey())->exists());
                }
                if ($scenario === 'disabled') {
                    self::assertTrue($admin->setEnabled($first, $first->fresh()->lifecycle_revision, true));
                }
            }
        }
    }

    public function test_route_changes_and_disable_preserve_wordpress_authorization_and_use_new_route(): void
    {
        $target = $this->target('alpha');
        $other = $this->target('beta');
        $this->pair($target);
        $this->pair($other);
        $cipher = $this->credential($target)->encrypted_payload;
        $credentialId = $this->credential($target)->getKey();
        $otherId = $this->credential($other)->getKey();
        $first = $this->relay('first', 46081);
        $second = $this->relay('second', 46082);
        $bindings = app(TargetTransportBinding::class);
        $service = app(WpAiBridgeTargetConnectionService::class);

        foreach ([$first->relay_id, $second->relay_id, null] as $route) {
            $target->refresh();
            if ($route === null) {
                self::assertTrue(app(ConnectionRelayAdministration::class)->setEnabled($second->fresh(), 1, false));
                $target->refresh();
                self::assertSame(TargetConnectionState::Connected, $target->connection_state);
                self::assertSame($cipher, $this->credential($target)->encrypted_payload);
                try {
                    $service->routingContext($target);
                    self::fail('A disabled route unexpectedly dispatched or fell back.');
                } catch (OutboundRequestException $exception) {
                    self::assertTrue($exception->preDispatch);
                }
            }
            $old = clone $target;
            $count = Http::recorded()->count();
            self::assertTrue($bindings->change($target, $bindings->revision($target), $route));
            self::assertSame($count, Http::recorded()->count());
            $target->refresh();
            self::assertSame($old->transport_revision + 1, $target->transport_revision);
            self::assertSame(TargetConnectionState::Connected, $target->connection_state);
            self::assertSame($credentialId, $this->credential($target)->getKey());
            self::assertSame($cipher, $this->credential($target)->encrypted_payload);
            self::assertSame('alpha-access', $service->accessToken($target));
            try {
                $service->routingContext($old);
                self::fail('A stale operation snapshot was admitted.');
            } catch (WpAiBridgeTargetConnectionException $exception) {
                self::assertSame('target_changed', $exception->reason);
            }
        }

        self::assertFalse($bindings->change($target, $bindings->revision($target), null));
        self::assertSame($otherId, $this->credential($other)->getKey());
        self::assertSame([], $this->revocationTokenAttempts);
    }

    public function test_pending_callback_and_handoff_survive_a_route_change(): void
    {
        $target = $this->target('alpha');
        $relay = $this->relay('new-route', 46081);
        $this->actingAs($this->user('owner', 'all'));
        $handoff = (string) $this->post('/admin/targets/alpha/connect')->assertStatus(303)->headers->get('Location');
        $service = app(WpAiBridgeTargetConnectionService::class);
        $url = $service->begin($target->fresh());
        parse_str((string) parse_url($url, PHP_URL_QUERY), $args);
        $bindings = app(TargetTransportBinding::class);
        $target->refresh();
        $flowId = DB::table('downstream_oauth_flows')->value('id');
        self::assertTrue($bindings->change($target, $bindings->revision($target), $relay->relay_id));
        $this->get($handoff)->assertOk();
        self::assertSame($flowId, DB::table('downstream_oauth_flows')->value('id'));
        self::assertSame(TargetConnectionState::Pending, $target->fresh()->connection_state);
        $service->completeCallback($args['state'], 'code', 'https://alpha.example.test', null);
        self::assertSame('alpha-access', $service->accessToken($target->fresh()));
    }

    public function test_callback_can_retry_proven_not_sent_after_disabled_route_is_replaced(): void
    {
        $target = $this->target('alpha');
        $relay = $this->relay('new-route', 46081);
        $bindings = app(TargetTransportBinding::class);
        self::assertTrue($bindings->change($target, $bindings->revision($target), $relay->relay_id));
        $service = app(WpAiBridgeTargetConnectionService::class);
        $url = $service->begin($target->fresh());
        parse_str((string) parse_url($url, PHP_URL_QUERY), $args);
        $flowId = DB::table('downstream_oauth_flows')->value('id');
        self::assertTrue(app(ConnectionRelayAdministration::class)->setEnabled($relay->fresh(), 1, false));
        try {
            $service->completeCallback($args['state'], 'code', 'https://alpha.example.test', null);
            self::fail('Token exchange succeeded with an unavailable route.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('network_failure', $exception->reason);
        }
        self::assertSame($flowId, DB::table('downstream_oauth_flows')->value('id'));
        self::assertNull(DB::table('downstream_oauth_flows')->value('consumed_at'));
        self::assertSame(TargetConnectionState::Pending, $target->fresh()->connection_state);
        $target->refresh();
        self::assertTrue($bindings->change($target, $bindings->revision($target), null));
        $service->completeCallback($args['state'], 'code', 'https://alpha.example.test', null);
        self::assertSame('alpha-access', $service->accessToken($target->fresh()));
    }

    public function test_already_dispatched_oauth_effects_commit_to_same_identity_after_route_change(): void
    {
        $relay = $this->relay('new-route', 46081);
        $service = app(WpAiBridgeTargetConnectionService::class);
        $bindings = app(TargetTransportBinding::class);

        foreach (['callback', 'refresh', 'disconnect'] as $operation) {
            $target = $this->target($operation);
            $args = [];
            $credentialId = null;
            if ($operation === 'callback') {
                $url = $service->begin($target);
                parse_str((string) parse_url($url, PHP_URL_QUERY), $args);
            } else {
                $this->pair($target);
                $credentialId = $this->credential($target)->getKey();
                if ($operation === 'refresh') {
                    $this->expire($target);
                }
            }
            $target->refresh();
            $this->duringBridgeRequest = function () use ($target, $bindings, $relay): void {
                $current = $target->fresh();
                self::assertTrue($bindings->change($current, $bindings->revision($current), $relay->relay_id));
            };
            if ($operation === 'callback') {
                $service->completeCallback($args['state'], 'code', 'https://callback.example.test', null);
                self::assertSame('callback-access', $service->accessToken($target->fresh()));
            } elseif ($operation === 'refresh') {
                try {
                    $service->accessToken($target);
                    self::fail('The old route snapshot should not admit new MCP traffic.');
                } catch (OutboundRequestException $exception) {
                    self::assertTrue($exception->preDispatch);
                }
                self::assertSame($credentialId, $this->credential($target)->getKey());
                self::assertSame(2, (int) DB::table('downstream_oauth_credential_metadata')->where('credential_id', $credentialId)->value('generation'));
                self::assertSame('refresh-rotated-access', $service->accessToken($target->fresh()));
            } else {
                self::assertTrue($service->disconnect($target));
                $this->assertDatabaseMissing('target_credentials', ['target_record_id' => $target->getKey()]);
                self::assertSame(TargetConnectionState::Disconnected, $target->fresh()->connection_state);
            }
            $this->assertDatabaseMissing('downstream_oauth_refresh_intents', ['target_record_id' => $target->getKey()]);
            $this->assertDatabaseMissing('downstream_oauth_revocation_intents', ['target_record_id' => $target->getKey()]);
            $this->assertDatabaseMissing('downstream_oauth_flows', ['target_record_id' => $target->getKey()]);
        }
        self::assertCount(2, $this->revocationTokenAttempts);
    }

    public function test_route_change_preserves_unresolved_revocation_and_can_finish_via_new_route(): void
    {
        $target = $this->target('alpha');
        $relay = $this->relay('unreachable', 46081);
        $bindings = app(TargetTransportBinding::class);
        self::assertTrue($bindings->change($target, $bindings->revision($target), $relay->relay_id));
        $target->refresh();
        $this->pair($target);
        $this->revokeFailureMode = 'second_pre_dispatch';
        $service = app(WpAiBridgeTargetConnectionService::class);
        try {
            $service->disconnect($target->fresh());
            self::fail('Expected a partially acknowledged revocation.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('network_failure', $exception->reason);
        }
        $intent = DB::table('downstream_oauth_revocation_intents')->first();
        self::assertSame(1, (int) $intent->token_confirmed);
        $target->refresh();
        $count = Http::recorded()->count();
        self::assertTrue($bindings->change($target, $bindings->revision($target), null));
        self::assertSame($count, Http::recorded()->count());
        $this->assertDatabaseHas('downstream_oauth_revocation_intents', ['id' => $intent->id, 'token_confirmed' => 1]);
        $this->revokeFailureMode = null;
        self::assertTrue($service->disconnect($target->fresh(), (string) $intent->id));
        $this->assertDatabaseMissing('downstream_oauth_revocation_intents', ['id' => $intent->id]);
        $this->assertDatabaseMissing('target_credentials', ['target_record_id' => $target->getKey()]);
    }

    public function test_rebind_rollback_preserves_credential_and_pending_work_if_audit_fails(): void
    {
        if (DB::getDriverName() !== 'sqlite') {
            self::markTestSkipped('Uses a disposable SQLite audit fault trigger.');
        }
        $target = $this->target('alpha');
        $this->pair($target);
        $this->seedPendingRefresh($target);
        $target->refresh();
        $credentialId = $this->credential($target)->getKey();
        $relay = $this->relay('new-route', 46081);
        $bindings = app(TargetTransportBinding::class);
        DB::unprepared('CREATE TRIGGER fail_route_audit BEFORE INSERT ON activity_events '.
            "WHEN NEW.operation = 'target-relay-reconfigure' ".
            "BEGIN SELECT RAISE(ABORT, 'test route audit unavailable'); END");
        try {
            $bindings->change($target, $bindings->revision($target), $relay->relay_id);
            self::fail('Route change committed without required audit.');
        } catch (QueryException $exception) {
            self::assertStringContainsString('test route audit unavailable', $exception->getMessage());
        } finally {
            DB::unprepared('DROP TRIGGER fail_route_audit');
        }
        self::assertSame($credentialId, $this->credential($target)->getKey());
        self::assertNull($target->fresh()->relay_record_id);
        self::assertSame(0, $target->fresh()->transport_revision);
        $this->assertDatabaseHas('downstream_oauth_refresh_intents', ['credential_id' => $credentialId]);
        self::assertSame([], $this->revocationTokenAttempts);
    }

    public function test_route_form_is_independent_of_credential_refresh_but_rejects_stale_route(): void
    {
        $target = $this->target('alpha');
        $this->pair($target);
        $target->refresh();
        $relay = $this->relay('new-route', 46081);
        $bindings = app(TargetTransportBinding::class);
        $revision = $bindings->revision($target);
        $this->expire($target);
        $service = app(WpAiBridgeTargetConnectionService::class);
        self::assertSame('alpha-rotated-access', $service->accessToken($target->fresh()));
        self::assertSame($revision, $bindings->revision($target->fresh()));
        $ciphertext = $this->credential($target)->encrypted_payload;
        $this->actingAs($this->user('administrator', 'all'));
        $form = ['route_revision' => $revision, 'connection_relay_id' => $relay->relay_id];
        $this->put('/admin/targets/alpha/relay-route', [...$form, 'current_password' => 'wrong'])
            ->assertSessionHasErrors('current_password');
        $this->put('/admin/targets/alpha/relay-route', [...$form, 'current_password' => 'CorrectHorse!234'])
            ->assertAdminRedirect('/admin/targets/alpha/edit')->assertSessionHasNoErrors();
        self::assertSame(1, $target->fresh()->transport_revision);
        self::assertSame($ciphertext, $this->credential($target)->encrypted_payload);
        $this->put('/admin/targets/alpha/relay-route', [...$form, 'connection_relay_id' => '', 'current_password' => 'CorrectHorse!234'])
            ->assertSessionHasErrors('route_revision');
        self::assertSame('alpha-rotated-access', $service->accessToken($target->fresh()));
    }

    private function relay(string $id, int $port): ConnectionRelay
    {
        $relay = ConnectionRelay::query()->create([
            'relay_id' => $id, 'display_name' => 'Fixture '.$id,
            'control_host' => '192.0.2.2', 'control_port' => 22,
            'control_user' => 'fixture',
            'control_host_key' => 'ssh-ed25519 '.base64_encode(pack('N', 11).'ssh-ed25519'.pack('N', 32).str_repeat('c', 32)),
            'local_socks_port' => $port,
        ]);
        DB::table('connection_relays')->where('id', $relay->getKey())->update(['enabled' => true]);

        return $relay->fresh();
    }

    private function seedPendingRefresh(Target $target, int $ageSeconds = 0, int $attempts = 1): void
    {
        $credential = $this->credential($target);
        $generation = DB::table('downstream_oauth_credential_metadata')
            ->where('credential_id', $credential->getKey())->value('generation');
        DB::table('downstream_oauth_refresh_intents')->insert([
            'id' => (string) Str::ulid(),
            'target_record_id' => $target->getKey(),
            'credential_id' => $credential->getKey(),
            'generation' => $generation,
            'attempts' => $attempts,
            'request_timeout_seconds' => 5,
            'created_at' => now()->subSeconds($ageSeconds),
            'updated_at' => now(),
        ]);
    }

    private function expire(Target $target): void
    {
        $vault = app(WpAiBridgeTargetVault::class);
        $credential = $this->credential($target);
        $secret = $vault->openCredential($target, $credential);
        $credential->forceFill(['encrypted_payload' => $vault->sealCredential(
            $target, $secret['client_id'], $secret['resource_url'],
            $secret['access_token'], $secret['refresh_token'],
            now()->subMinute(), $secret['scopes'],
        )])->save();
    }

    private function failMetadataCheck(Target $target): void
    {
        $this->failMetadata = true;
        try {
            app(WpAiBridgeTargetConnectionService::class)->testConnection($target->fresh());
            self::fail('Missing metadata was accepted.');
        } catch (WpAiBridgeTargetConnectionException $exception) {
            self::assertSame('missing_bridge', $exception->reason);
        } finally {
            $this->failMetadata = false;
        }
    }

    private function pair(Target $target): string
    {
        $service = app(WpAiBridgeTargetConnectionService::class);
        $url = $service->begin($target);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $args);
        $service->completeCallback($args['state'], $target->target_id.'-code',
            'https://'.$target->target_id.'.example.test', null);

        return $service->accessToken($target);
    }

    private function target(string $name): Target
    {
        return app(WpAiBridgeTargetRegistration::class)
            ->register($name, 'WP '.$name, 'https://'.$name.'.example.test');
    }

    private function credential(Target $target): TargetCredential
    {
        return TargetCredential::query()->where('target_record_id', $target->getKey())->firstOrFail();
    }

    private function user(string $role, string $scope): User
    {
        return User::query()->create([
            'name' => 'Operator '.$role,
            'email' => Str::random(10).'@example.test',
            'password' => 'CorrectHorse!234',
            'role' => $role,
            'target_scope_mode' => $scope,
            'access_enabled' => true,
        ]);
    }

    private function bridgeResponse(Request $request): PromiseInterface
    {
        $this->outboundTransactionLevels[] = DB::transactionLevel();
        if ($this->duringBridgeRequest !== null) {
            $hook = $this->duringBridgeRequest;
            $this->duringBridgeRequest = null;
            $hook($request);
        }
        $url = $request->url();
        $host = (string) parse_url($url, PHP_URL_HOST);
        $port = parse_url($url, PHP_URL_PORT);
        $base = parse_url($url, PHP_URL_SCHEME).'://'.$host.($port === null ? '' : ':'.$port);
        $path = (string) parse_url($url, PHP_URL_PATH);
        $restBase = $base.($this->plainPermalinks ? '/?rest_route=' : '/wp-json');
        if ($this->plainPermalinks && $path === '/') {
            $query = (string) parse_url($url, PHP_URL_QUERY);
            self::assertStringStartsWith('rest_route=/wp-ai-bridge/v1/', $query);
            $path = '/wp-json'.substr($query, strlen('rest_route='));
            self::assertSame($restBase.substr($path, strlen('/wp-json')), $url);
            if (str_contains($path, '/oauth/')) {
                $key = file_get_contents((string) config('bridge.keys.public'));
                self::assertIsString($key);
                $claims = JWT::decode((string) $request->data()['client_assertion'], new Key($key, 'RS256'));
                self::assertSame($url, $claims->aud);
                self::assertSame(config('bridge.client.id'), $claims->iss);
            }
        }

        if ($path === '/.well-known/oauth-protected-resource') {
            if ($this->failMetadata) {
                return Http::response([], 404);
            }

            return Http::response([
                'resource' => $restBase.'/wp-ai-bridge/v1/mcp',
                'authorization_servers' => [$base],
                'scopes_supported' => ['mcp:use', 'offline_access'],
                'bearer_methods_supported' => ['header'],
            ], 200);
        }
        if ($path === '/.well-known/oauth-authorization-server') {
            return Http::response([
                'issuer' => $base,
                'authorization_endpoint' => $base.'/wp-ai-bridge/oauth/authorize',
                'token_endpoint' => $restBase.'/wp-ai-bridge/v1/oauth/token',
                'revocation_endpoint' => $restBase.'/wp-ai-bridge/v1/oauth/revoke',
                'client_id_metadata_document_supported' => true,
                'authorization_response_iss_parameter_supported' => true,
                'token_endpoint_auth_methods_supported' => ['private_key_jwt'],
                'token_endpoint_auth_signing_alg_values_supported' => ['RS256'],
                'revocation_endpoint_auth_methods_supported' => ['private_key_jwt'],
                'revocation_endpoint_auth_signing_alg_values_supported' => ['RS256'],
                'grant_types_supported' => ['authorization_code', 'refresh_token'],
                'response_types_supported' => ['code'],
                'code_challenge_methods_supported' => ['S256'],
                'scopes_supported' => ['mcp:use', 'offline_access'],
            ], 200);
        }
        if ($path === '/wp-json/wp-ai-bridge/v1/oauth/token') {
            if (in_array($request->data()['grant_type'] ?? null, ['refresh_token', 'urn:wp-ai-bridge:grant:refresh-recovery'], true)) {
                $this->refreshCalls++;
                $this->refreshForms[] = $request->data();
                if ($this->refreshTransportFailure !== null) {
                    return match ($this->refreshTransportFailure) {
                        'connect' => Http::failedConnection('Connection refused')($request),
                        'tls' => Http::failedConnection('SSL certificate problem')($request),
                        'connect_timeout' => Create::rejectionFor(new GuzzleConnectTimeoutException(
                            'Connection timed out before TLS handshake.',
                            $request->toPsrRequest(),
                        )),
                        'network_timeout' => Create::rejectionFor(new GuzzleNetworkTimeoutException(
                            'Timed out after transmitting refresh request bytes.',
                            $request->toPsrRequest(),
                        )),
                        default => self::fail('Unexpected transport fixture failure mode.'),
                    };
                }
                $this->refreshHandledByBridge++;
                if ($this->failClientAuthentication) {
                    // Real Bridge emits this before accessing any refresh
                    // source on temporary client-metadata or JWKS HTTP 503.
                    return Http::response(['error' => 'invalid_client'], 400);
                }
                if ($this->temporarilyUnavailable400Once) {
                    $this->temporarilyUnavailable400Once = false;

                    return Http::response(['error' => 'temporarily_unavailable'], 400);
                }
                if ($this->failRefresh) {
                    return Http::response(['error' => 'temporarily_unavailable'], 503);
                }
                if ($this->failRefreshOnce) {
                    $this->failRefreshOnce = false;

                    return Http::response(['error' => 'temporarily_unavailable'], 503);
                }
                if ($this->rejectRefresh) {
                    return Http::response(['error' => 'invalid_grant'], 400);
                }
                if ($this->malformedRefresh) {
                    return Http::response([
                        'token_type' => 'Bearer',
                        'expires_in' => 3600,
                        'access_token' => explode('.', $host)[0].'-unexpected-access',
                        'refresh_token' => explode('.', $host)[0].'-refresh',
                        'scope' => 'mcp:use offline_access',
                    ], 200);
                }

                return Http::response([
                    'token_type' => 'Bearer',
                    'expires_in' => 3600,
                    'refresh_token_expires_in' => $this->refreshTokenTtl,
                    'access_token' => explode('.', $host)[0].'-rotated-access',
                    'refresh_token' => explode('.', $host)[0].'-rotated-refresh',
                    'scope' => 'mcp:use offline_access',
                ], 200);
            }
            if ($this->attemptConcurrentDisconnect) {
                $this->attemptConcurrentDisconnect = false;
                try {
                    app(WpAiBridgeTargetConnectionService::class)
                        ->disconnect(Target::query()->where('target_id', 'alpha')->firstOrFail());
                    self::fail('Disconnect bypassed the consumed OAuth callback fence.');
                } catch (WpAiBridgeTargetConnectionException $exception) {
                    self::assertSame('callback_pending', $exception->reason);
                    $this->sawCallbackFence = true;
                }
            }
            if ($this->loseCallbackResponse) {
                return Create::rejectionFor(new GuzzleNetworkTimeoutException(
                    'Response timed out after authorization code request bytes were sent.',
                    $request->toPsrRequest(),
                ));
            }
            if ($this->failTokenExchange) {
                return Http::response(['error' => 'invalid_grant'], 400);
            }

            return Http::response([
                'token_type' => 'Bearer',
                'expires_in' => 3600,
                'refresh_token_expires_in' => $this->refreshTokenTtl,
                'access_token' => explode('.', $host)[0].'-access',
                'refresh_token' => explode('.', $host)[0].'-refresh',
                'scope' => 'mcp:use offline_access',
            ], 200);
        }
        if ($path === '/wp-json/wp-ai-bridge/v1/oauth/revoke') {
            $this->revocationTokenAttempts[] = (string) ($request->data()['token'] ?? '');
            if ($this->tryConcurrentRevoke) {
                $this->tryConcurrentRevoke = false;
                $target = Target::query()->where('target_id', explode('.', $host)[0])->firstOrFail();
                $intentId = (string) DB::table('downstream_oauth_revocation_intents')
                    ->where('target_record_id', $target->getKey())->value('id');
                try {
                    app(WpAiBridgeTargetConnectionService::class)->disconnect($target, $intentId);
                    self::fail('Concurrent remote revoke dispatch was permitted.');
                } catch (WpAiBridgeTargetConnectionException $exception) {
                    $this->concurrentRevokeBlocked = $exception->reason === 'revocation_uncertain';
                }
            }
            if ($this->revokeFailureMode === 'pre_dispatch'
                || ($this->revokeFailureMode === 'second_pre_dispatch' && count($this->revocationTokenAttempts) === 2)) {
                return Http::failedConnection('cURL error 7: connection refused')($request);
            }
            if ($this->revokeFailureMode === 'response_lost') {
                return Create::rejectionFor(new GuzzleNetworkTimeoutException(
                    'Response timed out after revoke request bytes were sent.',
                    $request->toPsrRequest(),
                ));
            }

            return $this->failRevocation ? Http::response(['error' => 'invalid_client'], 400) : Http::response('', 200);
        }
        if ($path === '/wp-json/wp-ai-bridge/v1/mcp' && $this->allowProtectedCatalogProbe) {
            if ($request->method() === 'DELETE') {
                return Http::response('', 200);
            }
            $rpc = $request->data();
            if ($this->rejectProtectedCatalogProbe) {
                return Http::response(['error' => 'invalid_token'], 401);
            }
            if (($rpc['method'] ?? null) === 'server/discover') {
                return Http::response([
                    'jsonrpc' => '2.0', 'id' => $rpc['id'],
                    'error' => ['code' => -32600, 'message' => 'Invalid Request: Missing Mcp-Session-Id header'],
                ], 400, ['Content-Type' => 'application/json']);
            }
            if (($rpc['method'] ?? null) === 'notifications/initialized') {
                return Http::response('', 202);
            }
            if (($rpc['method'] ?? null) === 'initialize') {
                return Http::response([
                    'jsonrpc' => '2.0', 'id' => 1,
                    'result' => ['protocolVersion' => '2025-11-25', 'capabilities' => (object) [], 'serverInfo' => ['name' => 'fixture', 'version' => '1']],
                ], 200, ['Mcp-Session-Id' => 'verified-test-session']);
            }
            if (($rpc['method'] ?? null) === 'tools/call'
                && ($rpc['params']['arguments']['ability_name'] ?? null) === 'wp-ai-bridge/abilities-read'
                && $request->hasHeader('Authorization', 'Bearer '.explode('.', $host)[0].'-access')) {
                $this->catalogProbeCalls++;
                $this->duringCatalogProbe?->__invoke();

                return Http::response([
                    'jsonrpc' => '2.0', 'id' => 2,
                    'result' => ['content' => [], 'structuredContent' => ['success' => true,
                        'data' => ['items' => [['name' => 'wp-ai-bridge/test']]]]],
                ], 200);
            }

            return Http::response(['error' => 'unrecognized_rpc'], 400);
        }

        return Http::response(['error' => 'missing'], 404);
    }
}
