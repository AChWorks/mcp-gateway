<?php

namespace Tests\Feature\OAuth;

use App\Domain\Access\GatewayRole;
use App\Domain\Access\TargetScopeMode;
use App\Infrastructure\OAuth\ClientProfileRegistry;
use App\Infrastructure\OAuth\DcrClientRegistration;
use App\Infrastructure\OAuth\League\Repositories\ClientRepository;
use App\Infrastructure\OAuth\OAuthAuthorizationStore;
use App\Infrastructure\OAuth\OAuthClientApprovalUnavailable;
use App\Infrastructure\OAuth\RefreshTokenInspector;
use App\Models\User;
use Firebase\JWT\JWT;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Routing\Middleware\ThrottleRequests;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use Tests\TestCase;

#[Group('database-access')]
final class DcrOAuthFlowTest extends TestCase
{
    use ExercisesMcpBearer;
    use RefreshDatabase;

    private const CLAUDE = 'https://claude.ai/api/mcp/auth_callback';

    private const SERVICE = 'https://service.example.test/oauth/callback';

    private const EXTRA = '[{"name":"Example","method":"client_secret_post","redirect_uris":["https://service.example.test/oauth/callback","https://service.example.test/other"]},{"name":"Test public","method":"none","redirect_uris":["https://public.example.test/return"]}]';

    public static function providers(): iterable
    {
        yield 'Claude hosted' => [self::CLAUDE, 'Claude', 'none'];
        yield 'Public service' => ['https://public.example.test/return', 'Test public', 'none'];
        yield 'Confidential service' => [self::SERVICE, 'Example', 'client_secret_post'];
    }

    #[DataProvider('providers')]
    public function test_provider_registration_consent_mcp_rotation_and_revocation(string $uri, string $name, string $method): void
    {
        // Isolate DCR discovery from the built-in public CIMD profile.
        app(ClientProfileRegistry::class)->disable('cimd_claude');
        config(['oauth.dcr.providers' => self::EXTRA, 'oauth.dcr.cimd_advertise' => true]);
        $this->getJson('/.well-known/oauth-authorization-server')->assertOk()
            ->assertJsonPath('client_id_metadata_document_supported', true)
            ->assertJsonPath('token_endpoint_auth_methods_supported.2', 'none');
        $request = [...$this->registrationMetadata(), 'client_name' => 'Impersonated service',
            'redirect_uris' => [$uri], 'token_endpoint_auth_method' => $method, 'scope' => 'mcp offline_access'];
        $registered = $this->postJson('/oauth/register', $request)->assertCreated()
            ->assertJsonPath('client_name', $name.' (DCR)')->assertJsonPath('token_endpoint_auth_method', $method);
        $id = $registered->json('client_id');
        $credentials = ['client_id' => $id];
        if ($method === 'none') {
            $registered->assertJsonMissingPath('client_secret')->assertJsonMissingPath('client_secret_expires_at');
        } else {
            $credentials['client_secret'] = $registered->json('client_secret');
            self::assertNotEmpty($credentials['client_secret']);
        }
        $registry = app(ClientProfileRegistry::class);
        $key = $this->profileKeyFor($id);
        self::assertSame($method !== 'none', app(ClientRepository::class)->getClientEntity($id)->isConfidential());
        $other = $this->postJson('/oauth/register', $request)->assertCreated()->json('client_id');
        self::assertNotSame($other, $id);
        self::assertSame(0, DB::table('oauth_authorizations')->count());

        // Closing enrollment and removing the configured provider do not rewrite a registration.
        config(['oauth.dcr.registration_enabled' => false, 'oauth.dcr.providers' => '[]']);
        $registry->assertReady();
        $this->postJson('/oauth/register', $request)->assertNotFound();
        $discovery = $this->getJson('/.well-known/oauth-authorization-server')->assertOk()->assertJsonMissingPath('registration_endpoint');
        foreach (['token_endpoint_auth_methods_supported', 'revocation_endpoint_auth_methods_supported'] as $field) {
            self::assertSame($method === 'none', in_array('none', $discovery->json($field), true));
        }
        $params = [...$this->authorizationParameters($id), 'redirect_uri' => $uri, 'scope' => 'mcp offline_access'];
        $user = $this->operator();
        $this->actingAs($user);
        $this->get('/oauth/authorize?'.http_build_query([...$params, 'redirect_uri' => self::CALLBACK]))->assertUnauthorized();
        $this->get('/oauth/authorize?'.http_build_query([...$params, 'code_challenge_method' => 'plain']))->assertBadRequest();
        $this->get('/oauth/authorize?'.http_build_query($params))->assertOk()
            ->assertSee('Authorize '.$name.' (DCR)')->assertDontSee('Impersonated service');
        $redirect = (string) $this->post('/oauth/authorize', [...$params, 'decision' => 'approve'])
            ->assertRedirect()->headers->get('Location');
        self::assertStringStartsWith($uri.'?', $redirect);
        self::assertNotNull(DB::table('oauth_dcr_clients')->where('client_id', $id)->value('ever_authorized_at'));
        $payload = [...$credentials, 'grant_type' => 'authorization_code', 'redirect_uri' => $uri,
            'code' => $this->redirectCode($redirect), 'code_verifier' => str_repeat('v', 64), 'resource' => config('oauth.resource')];
        $this->post('/oauth/token', [...$payload, 'client_secret' => str_repeat('x', 42)])->assertUnauthorized();
        $this->post('/oauth/token', [...$payload, 'resource' => 'https://wrong.test/mcp'])->assertBadRequest();
        $this->post('/oauth/token', [...$payload, 'code_verifier' => str_repeat('z', 64)])->assertBadRequest();
        $issued = $this->post('/oauth/token', $payload)->assertOk();
        $this->exerciseBearer($issued->json('access_token'));
        $rotation = [...$credentials, 'grant_type' => 'refresh_token', 'refresh_token' => $issued->json('refresh_token'), 'resource' => config('oauth.resource')];
        $this->post('/oauth/token', [...$rotation, 'client_id' => $other])->assertStatus($method === 'none' ? 400 : 401);
        $rotated = $this->post('/oauth/token', $rotation)->assertOk();
        self::assertNotSame($rotation['refresh_token'], $rotated->json('refresh_token'));
        $this->post('/oauth/token', $rotation)->assertBadRequest();
        $access = $rotated->json('access_token');
        $this->post('/oauth/revoke', [...$credentials, 'token' => explode('.', $access)[0].'.'.explode('.', $access)[1].'.invalid'])->assertOk();
        $this->exerciseBearer($access);
        $publicKey = config('oauth.keys.public');
        try {
            if ($uri === self::CLAUDE) {
                foreach ([$publicKey.'.missing', __FILE__] as $badKey) {
                    config(['oauth.keys.public' => $badKey]);
                    $this->post('/oauth/revoke', [...$credentials, 'token' => $access])
                        ->assertStatus(503)->assertHeader('Retry-After', '60')
                        ->assertJsonPath('error', 'temporarily_unavailable')->assertDontSee($badKey);
                    self::assertNull(DB::table('oauth_authorizations')->where('client_id', $id)->value('revoked_at'));
                }
                config(['oauth.keys.public' => $publicKey]);
                $this->exerciseBearer($access);
                $this->post('/oauth/revoke', [...$credentials, 'token' => $access])->assertOk();
            } else {
                config(['oauth.keys.public' => $publicKey.'.missing']);
                $this->post('/oauth/revoke', [...$credentials, 'token' => $rotated->json('refresh_token')])->assertOk();
            }
        } finally {
            config(['oauth.keys.public' => $publicKey]);
        }
        $this->postJson('/mcp', [], ['Authorization' => 'Bearer '.$rotated->json('access_token')])->assertUnauthorized();
        $this->post('/oauth/token', [...$rotation, 'refresh_token' => $rotated->json('refresh_token')])->assertBadRequest();
        $user->forceFill(['role' => GatewayRole::Owner->value])->save();
        $this->actingAs($user)->get('/admin/oauth-clients')->assertOk()->assertSee($id)->assertSee($registry->registeredDcrProfiles()[$key]['strategy']);
        $registry->disable($key);
        $registry->retireDcr($key);
        self::assertNull($registry->active($id));
        self::assertNotNull($registry->active($other));
        $registry->disable($this->profileKeyFor($other));
        $this->getJson('/.well-known/oauth-authorization-server')->assertOk()
            ->assertJsonPath('token_endpoint_auth_methods_supported', ['private_key_jwt', 'client_secret_post']);
    }

    public function test_dcr_requires_exact_single_provider_and_configured_method(): void
    {
        $this->withoutMiddleware(ThrottleRequests::class);
        config(['oauth.dcr.providers' => self::EXTRA]);
        foreach ([
            [[self::CALLBACK], 'none'], [[self::CLAUDE, self::SERVICE], 'none'],
            [[self::CLAUDE, 'https://public.example.test/return'], 'none'],
            [[self::SERVICE, self::CALLBACK], 'client_secret_post'],
            [[self::CLAUDE.'?x'], 'none'], [[self::CLAUDE.'#x'], 'none'], [[self::CLAUDE.'/'], 'none'],
            [['https://claude.ai.example.test/api/mcp/auth_callback'], 'none'],
            [['https://claude.ai@evil.test/api/mcp/auth_callback'], 'none'],
            [[self::SERVICE], 'none'], [[self::CLAUDE], 'private_key_jwt'],
        ] as [$uris, $method]) {
            $this->postJson('/oauth/register', ['redirect_uris' => $uris, 'token_endpoint_auth_method' => $method])->assertBadRequest();
        }
        self::assertSame(0, DB::table('oauth_dcr_clients')->count());
        $this->postJson('/oauth/register', ['redirect_uris' => [self::SERVICE, 'https://service.example.test/other']])
            ->assertCreated()->assertJsonPath('client_name', 'Example (DCR)');
    }

    public function test_invalid_dcr_settings_fail_preflight_and_never_issue_credentials(): void
    {
        $this->withoutMiddleware(ThrottleRequests::class);
        foreach (['{', '{}', '[null]', '[{"name":"Other","method":"none","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}]',
            str_replace('Example', 'ChatGPT', self::EXTRA), str_replace('client_secret_post', 'unknown', self::EXTRA),
            ...array_map(fn ($uri) => str_replace(self::SERVICE, $uri, self::EXTRA), [
                'https://*.example.test/path', 'http://localhost:9000/cb', 'https://user@host.test/cb',
                self::CALLBACK, 'https://service.example.test/other', 'https://public.example.test/return',
            ])] as $bad) {
            config(['oauth.dcr.providers' => $bad]);
            self::assertNotSame(0, Artisan::call('gateway:oauth-client-profile', ['operation' => 'check']));
            $this->postJson('/oauth/register', ['redirect_uris' => [self::CLAUDE]])->assertStatus(503);
        }
        self::assertSame(0, DB::table('oauth_dcr_clients')->count());
    }

    private const CALLBACK = 'https://chatgpt.com/connector_platform_oauth_redirect';

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('oauth.dcr.registration_enabled', true);
        config()->set('oauth.dcr.cimd_advertise', false);

        Artisan::call('gateway:oauth-keygen', ['--force' => true]);
    }

    public function test_discovery_selects_dcr_without_removing_the_legacy_cimd_profile(): void
    {
        $this->getJson('/.well-known/oauth-authorization-server')
            ->assertOk()
            ->assertJsonPath('registration_endpoint', rtrim((string) config('oauth.issuer'), '/').'/oauth/register')
            ->assertJsonPath('client_id_metadata_document_supported', false)
            ->assertJsonPath('token_endpoint_auth_methods_supported.0', 'private_key_jwt')
            ->assertJsonPath('token_endpoint_auth_methods_supported.1', 'client_secret_post')
            ->assertJsonPath('revocation_endpoint_auth_methods_supported.0', 'private_key_jwt')
            ->assertJsonPath('revocation_endpoint_auth_methods_supported.1', 'client_secret_post')
            ->assertJsonPath('revocation_endpoint_auth_signing_alg_values_supported.0', 'RS256');

        $profile = app(ClientProfileRegistry::class)->active('https://chatgpt.com/oauth/client.json');
        self::assertSame('cimd_private_key_jwt', $profile['strategy'] ?? null);

        self::assertSame(15552000, (int) config('oauth.ttl.refresh_token_seconds'));
        self::assertSame(3600, (int) config('oauth.ttl.access_token_seconds'));
    }

    public function test_disabled_registration_is_not_advertised_but_existing_dcr_clients_stay_valid(): void
    {
        [$client] = $this->registerClient();

        config()->set('oauth.dcr.registration_enabled', false);

        $this->getJson('/.well-known/oauth-authorization-server')->assertJsonMissingPath('registration_endpoint');
        $this->postJson('/oauth/register', $this->registrationMetadata())->assertNotFound();

        self::assertSame(
            'dcr_client_secret_post',
            app(ClientProfileRegistry::class)->active($client['client_id'])['strategy'] ?? null,
        );
    }

    public function test_dcr_auth_code_refresh_recovery_revocation_and_identity_isolation(): void
    {
        [$first, $secret] = $this->registerClient();
        [$second, $secondSecret] = $this->registerClient();
        $user = $this->operator();

        $verifier = str_repeat('v', 64);
        $parameters = $this->authorizationParameters($first['client_id'], $verifier);

        $this->actingAs($user)
            ->get('/oauth/authorize?'.http_build_query($parameters))
            ->assertOk()
            ->assertSee('Authorize ChatGPT')
            ->assertHeader('X-Frame-Options', 'DENY');

        $authorization = $this->actingAs($user)
            ->post('/oauth/authorize', [...$parameters, 'decision' => 'approve']);
        $authorization->assertRedirect();
        $code = $this->redirectCode((string) $authorization->headers->get('Location'));

        $payload = [
            'grant_type' => 'authorization_code',
            'client_id' => $first['client_id'],
            'client_secret' => $secret,
            'redirect_uri' => self::CALLBACK,
            'code' => $code,
            'code_verifier' => $verifier,
            'resource' => config('oauth.resource'),
        ];

        $this->post('/oauth/token', [...$payload, 'client_id' => $second['client_id']])
            ->assertUnauthorized();
        $this->post('/oauth/token', [...$payload, 'client_secret' => 'wrong-secret'])
            ->assertUnauthorized();

        $issued = $this->post('/oauth/token', $payload);
        $issued->assertOk()->assertJsonStructure(['access_token', 'refresh_token']);
        $access = (string) $issued->json('access_token');
        $refresh = (string) $issued->json('refresh_token');

        $accessParts = explode('.', $access);
        self::assertCount(3, $accessParts);
        $accessClaims = json_decode(JWT::urlsafeB64Decode($accessParts[1]), true, flags: JSON_THROW_ON_ERROR);
        self::assertSame($first['client_id'], $accessClaims['aud'] ?? null);
        self::assertSame((string) config('oauth.resource'), DB::table('oauth_access_tokens')
            ->where('client_id', $first['client_id'])->value('resource'));

        self::assertSame(1, DB::table('oauth_authorizations')->where('client_id', $first['client_id'])->count());
        self::assertSame(0, DB::table('oauth_authorizations')->where('client_id', $second['client_id'])->count());

        // A DCR client never needs the ChatGPT CIMD/JWKS fetch.
        $rotate = ['grant_type' => 'refresh_token', 'client_id' => $first['client_id'],
            'client_secret' => $secret, 'refresh_token' => $refresh,
            'resource' => config('oauth.resource')];

        $rotated = $this->post('/oauth/token', $rotate);
        $rotated->assertOk()->assertJsonStructure(['access_token', 'refresh_token']);
        self::assertNotSame($refresh, $rotated->json('refresh_token'));

        $recovered = $this->post('/oauth/token', $rotate);
        $recovered->assertOk();
        self::assertSame($rotated->getContent(), $recovered->getContent());

        $this->post('/oauth/token', $rotate)->assertStatus(400);
        self::assertSame(1, DB::table('oauth_refresh_tokens')->whereNull('revoked_at')->count());

        $replacement = (string) $rotated->json('refresh_token');
        $replacementPayload = app(RefreshTokenInspector::class)->inspect($replacement);
        self::assertIsArray($replacementPayload);
        self::assertSame($first['client_id'], $replacementPayload['client_id'] ?? null);

        // Authentication is required before revocation. A different correctly
        // authenticated client still has no authority over this grant.
        $revoke = ['client_id' => $first['client_id'], 'client_secret' => $secret,
            'token' => $replacement, 'token_type_hint' => 'refresh_token'];
        $this->post('/oauth/revoke', [...$revoke, 'client_secret' => 'incorrect-secret'])
            ->assertUnauthorized()->assertJsonPath('error', 'invalid_client');
        $revocationFailure = DB::table('activity_events')
            ->where('operation', 'oauth-token-revoke')->where('error_code', 'invalid_client')
            ->orderByDesc('id')->first();
        self::assertNotNull($revocationFailure);
        $revocationDetails = json_decode((string) $revocationFailure->diagnostic_context, true, flags: JSON_THROW_ON_ERROR);
        self::assertSame('dcr_client_auth', $revocationDetails['oauth_failure_stage'] ?? null);
        self::assertSame('secret_method_or_format_invalid', $revocationDetails['oauth_failure_reason'] ?? null);
        self::assertStringNotContainsString($secret, (string) $revocationFailure->diagnostic_context);
        $wellFormedWrongSecret = str_repeat('x', 48);
        $this->post('/oauth/revoke', [...$revoke, 'client_secret' => $wellFormedWrongSecret])
            ->assertUnauthorized()->assertJsonPath('error', 'invalid_client');
        $mismatchFailure = DB::table('activity_events')
            ->where('operation', 'oauth-token-revoke')->where('error_code', 'invalid_client')
            ->orderByDesc('id')->first();
        self::assertNotNull($mismatchFailure);
        $mismatchDetails = json_decode((string) $mismatchFailure->diagnostic_context, true, flags: JSON_THROW_ON_ERROR);
        self::assertSame('secret_mismatch_or_client_unavailable', $mismatchDetails['oauth_failure_reason'] ?? null);
        self::assertStringNotContainsString($wellFormedWrongSecret, (string) $mismatchFailure->diagnostic_context);
        $this->post('/oauth/revoke', array_diff_key($revoke, ['client_secret' => true]))
            ->assertUnauthorized();
        $this->post('/oauth/revoke', [...$revoke, 'client_assertion' => 'mixed-method'])
            ->assertUnauthorized();
        $this->post('/oauth/revoke', [...$revoke, 'client_id' => $second['client_id'],
            'client_secret' => $secondSecret])->assertOk();
        self::assertSame(0, DB::table('oauth_authorizations')
            ->where('client_id', $first['client_id'])->whereNotNull('revoked_at')->count());

        $this->post('/oauth/revoke', [
            'client_id' => $first['client_id'], 'client_secret' => $secret,
            'token' => $replacement, 'token_type_hint' => 'refresh_token',
        ])->assertOk();

        self::assertSame(1, DB::table('oauth_authorizations')
            ->where('client_id', $first['client_id'])->whereNotNull('revoked_at')->count());
        $this->post('/oauth/token', [...$rotate, 'refresh_token' => $replacement])->assertStatus(400);
    }

    public function test_dcr_authorization_enforces_pkce_resource_and_exact_registered_redirect(): void
    {
        [$client] = $this->registerClient();
        $user = $this->operator();
        $valid = $this->authorizationParameters($client['client_id']);

        $this->actingAs($user)->get('/oauth/authorize?'.http_build_query([
            ...$valid, 'code_challenge_method' => 'plain',
        ]))->assertStatus(400);

        $this->actingAs($user)->get('/oauth/authorize?'.http_build_query([
            ...$valid, 'resource' => 'https://attacker.example/mcp',
        ]))->assertStatus(400);

        $this->actingAs($user)->get('/oauth/authorize?'.http_build_query([
            ...$valid, 'redirect_uri' => 'https://attacker.example/callback',
        ]))->assertUnauthorized();

        $this->actingAs($user)->get('/oauth/authorize?'.http_build_query([
            ...$valid, 'scope' => 'offline_access',
        ]))->assertStatus(400);

        self::assertSame(0, DB::table('oauth_authorizations')->count());
        self::assertSame(0, DB::table('oauth_auth_codes')->count());
    }

    public function test_dcr_does_not_inherit_prior_cimd_permissions_and_respects_ai_opt_in(): void
    {
        [$client, $secret] = $this->registerClient();
        $user = $this->operator();
        $user->forceFill(['ai_access_enabled' => false])->save();

        $parameters = $this->authorizationParameters($client['client_id']);
        $this->actingAs($user)->get('/oauth/authorize?'.http_build_query($parameters))->assertForbidden();
        $this->post('/oauth/authorize', [...$parameters, 'decision' => 'approve'])->assertForbidden();
        $this->post('/oauth/token', ['client_id' => $client['client_id'], 'client_secret' => $secret,
            'grant_type' => 'refresh_token', 'resource' => config('oauth.resource'), 'refresh_token' => 'any'])
            ->assertStatus(400);

        self::assertSame(0, DB::table('oauth_authorizations')->count());
        self::assertSame(0, DB::table('oauth_access_tokens')->count());
    }

    public function test_dcr_registration_rejects_bad_callbacks_incompatible_contracts_and_credentials(): void
    {
        $this->withoutMiddleware(ThrottleRequests::class);
        $valid = $this->registrationMetadata();

        $bad = [
            ['redirect_uris' => ['https://attacker.example/callback']],
            ['redirect_uris' => ['http://chatgpt.com/connector_platform_oauth_redirect']],
            ['redirect_uris' => ['https://chatgpt.com/connector_platform_oauth_redirect#fragment']],
            ['redirect_uris' => [self::CALLBACK, self::CALLBACK]],
            ['redirect_uris' => []],
            ['redirect_uris' => 'not-an-array'],
            ['token_endpoint_auth_method' => 'none'],
            ['token_endpoint_auth_method' => 'private_key_jwt'],
            ['grant_types' => ['client_credentials']],
            ['grant_types' => [['nested-array']]],
            ['response_types' => ['token']],
            ['client_name' => ''],
        ];

        foreach ($bad as $overrides) {
            $this->postJson('/oauth/register', array_replace($valid, $overrides))
                ->assertStatus(400)->assertJsonPath('error', 'invalid_client_metadata');
        }

        $this->post('/oauth/register', $valid)->assertStatus(400);
        $this->call('POST', '/oauth/register', [], [], [], ['CONTENT_TYPE' => 'application/json'], '[]')
            ->assertStatus(400);
        $this->call('POST', '/oauth/register', [], [], [], ['CONTENT_TYPE' => 'application/json'], str_repeat('x', 8200))
            ->assertStatus(400);
        self::assertSame(0, DB::table('oauth_dcr_clients')->count());
    }

    public function test_admin_can_inspect_and_explicitly_revoke_only_a_registered_dcr_identity(): void
    {
        [$client, $secret] = $this->registerClient();
        $owner = User::query()->create([
            'name' => 'Gateway Owner', 'email' => 'dcr-owner@example.test',
            'password' => Hash::make('Test-passphrase-for-only-this-fixture'),
            'role' => GatewayRole::Owner->value, 'target_scope_mode' => TargetScopeMode::All->value,
            'access_enabled' => true, 'ai_access_enabled' => true,
        ]);
        $this->actingAs($owner)->get('/admin/oauth-clients')
            ->assertOk()
            ->assertSee($client['client_id'])
            ->assertSee('dcr_client_secret_post')
            ->assertDontSee($secret);

        Artisan::call('gateway:oauth-client-profile', ['operation' => 'list']);
        self::assertStringContainsString($client['client_id'], Artisan::output());

        Artisan::call('gateway:oauth-client-profile', [
            'operation' => 'disable', 'key' => $this->profileKeyFor($client['client_id']),
        ]);
        self::assertNull(DB::table('oauth_client_profiles')
            ->where('client_id', $client['client_id'])->value('disabled_at'));

        self::assertSame(0, Artisan::call('gateway:oauth-client-profile', [
            'operation' => 'disable', 'key' => $this->profileKeyFor($client['client_id']),
            '--confirm' => true,
        ]));
        self::assertNotNull(DB::table('oauth_client_profiles')
            ->where('client_id', $client['client_id'])->value('disabled_at'));
        self::assertNull(app(ClientProfileRegistry::class)->active($client['client_id']));
        self::assertNotSame(0, Artisan::call('gateway:oauth-client-profile', [
            'operation' => 'enable', 'key' => $this->profileKeyFor($client['client_id']),
            '--confirm' => true,
        ]));
    }

    public function test_registration_rate_limit_prevents_unbounded_client_creation(): void
    {
        $responses = [];
        for ($i = 0; $i < 7; $i++) {
            $responses[] = $this->postJson('/oauth/register', $this->registrationMetadata())->status();
        }
        self::assertSame([201, 201, 201, 201, 201, 429, 429], $responses);
        self::assertSame(5, DB::table('oauth_dcr_clients')->count());
    }

    public function test_stale_consent_preflight_cannot_insert_a_grant_after_dcr_retirement(): void
    {
        [$retired, $oldSecret] = $this->registerClient();
        [$unaffected, $otherSecret] = $this->registerClient();
        $user = $this->operator();

        $registry = app(ClientProfileRegistry::class);
        $oldKey = $this->profileKeyFor($retired['client_id']);

        // Simulate consent rendering / OAuth validation that occurs before the
        // Owner disables the client. The later approval must ignore this stale
        // positive preflight and inspect the current locked DB state instead.
        $preflight = $registry->active($retired['client_id']);
        self::assertSame(1, $preflight['generation'] ?? null);

        $registry->disable($oldKey);
        $registry->retireDcr($oldKey);

        try {
            app(OAuthAuthorizationStore::class)->approve(
                $user->id, $retired['client_id'], (string) config('oauth.resource'), ['mcp'],
            );
            self::fail('A stale preflight must never create a grant after retirement.');
        } catch (OAuthClientApprovalUnavailable $exception) {
            self::assertStringContainsString('disabled or unregistered', $exception->getMessage());
        }

        self::assertSame(0, DB::table('oauth_authorizations')->where('client_id', $retired['client_id'])->count());
        self::assertSame(0, DB::table('oauth_auth_codes')->where('client_id', $retired['client_id'])->count());
        self::assertSame(0, DB::table('oauth_access_tokens')->where('client_id', $retired['client_id'])->count());
        self::assertSame(0, DB::table('oauth_refresh_tokens')->where('client_id', $retired['client_id'])->count());
        self::assertSame(0, DB::table('oauth_refresh_recoveries')->where('client_id', $retired['client_id'])->count());
        self::assertNotNull(DB::table('oauth_dcr_clients')->where('client_id', $retired['client_id'])->value('retired_at'));

        // The invalidated client cannot complete the browser or token flows.
        $parameters = $this->authorizationParameters($retired['client_id']);
        $this->actingAs($user)->post('/oauth/authorize', [
            ...$parameters, 'decision' => 'approve',
        ])->assertUnauthorized();
        $this->post('/oauth/token', [
            'grant_type' => 'refresh_token', 'client_id' => $retired['client_id'],
            'client_secret' => $oldSecret, 'refresh_token' => 'invalid-old-token',
            'resource' => config('oauth.resource'),
        ])->assertUnauthorized();

        // Another client under the same user is not locked out or revoked.
        $otherParameters = $this->authorizationParameters($unaffected['client_id']);
        $authorization = $this->actingAs($user)->post('/oauth/authorize', [
            ...$otherParameters, 'decision' => 'approve',
        ])->assertRedirect();
        $this->post('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => $unaffected['client_id'],
            'client_secret' => $otherSecret,
            'redirect_uri' => self::CALLBACK,
            'code' => $this->redirectCode((string) $authorization->headers->get('Location')),
            'code_verifier' => str_repeat('v', 64),
            'resource' => config('oauth.resource'),
        ])->assertOk()->assertJsonStructure(['access_token', 'refresh_token']);
        self::assertSame(1, DB::table('oauth_authorizations')
            ->where('client_id', $unaffected['client_id'])->whereNull('revoked_at')->count());
    }

    public function test_idempotent_retirement_refuses_a_corrupted_unrevoked_historical_grant(): void
    {
        [$client] = $this->registerClient();
        $registry = app(ClientProfileRegistry::class);
        $key = $this->profileKeyFor($client['client_id']);
        $user = $this->operator();
        $registry->disable($key);
        $registry->retireDcr($key);

        // A read-only invariant guard must report corruption rather than
        // silently treating the tombstone as healthy. Historical rows remain.
        DB::table('oauth_authorizations')->insert([
            'id' => (string) Str::ulid(),
            'user_id' => $user->id,
            'client_id' => $client['client_id'],
            'client_profile_key' => $key,
            'client_profile_generation' => 1,
            'resource' => (string) config('oauth.resource'),
            'resource_hash' => hash('sha256', (string) config('oauth.resource')),
            'scopes' => json_encode(['mcp'], JSON_THROW_ON_ERROR),
            'revoked_at' => null, 'created_at' => now(), 'updated_at' => now(),
        ]);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Revoke every client authorization');
        $registry->retireDcr($key);
    }

    public function test_dcr_retirement_requires_explicit_disable_and_confirmation_without_reusing_identity(): void
    {
        [$client, $secret] = $this->registerClient();
        [$unaffected] = $this->registerClient();
        $profileKey = $this->profileKeyFor($client['client_id']);

        self::assertNotSame(0, Artisan::call('gateway:oauth-client-profile', [
            'operation' => 'retire', 'key' => $profileKey,
        ]));
        self::assertNotSame(0, Artisan::call('gateway:oauth-client-profile', [
            'operation' => 'retire', 'key' => $profileKey, '--confirm' => true,
        ]));
        self::assertSame(0, DB::table('oauth_dcr_clients')->whereNotNull('retired_at')->count());

        app(ClientProfileRegistry::class)->disable($profileKey);

        self::assertSame(0, Artisan::call('gateway:oauth-client-profile', [
            'operation' => 'retire', 'key' => $profileKey, '--confirm' => true,
        ]));
        self::assertSame(1, DB::table('oauth_dcr_clients')->whereNotNull('retired_at')->count());
        self::assertSame(2, DB::table('oauth_dcr_clients')->count());
        self::assertNotNull(DB::table('oauth_dcr_clients')->where('client_id', $client['client_id'])
            ->value('secret_hash'));
        self::assertNull(app(ClientProfileRegistry::class)->active($client['client_id']));
        self::assertNotNull(app(ClientProfileRegistry::class)->active($unaffected['client_id']));
        self::assertSame(2, (int) DB::table('oauth_client_profiles')
            ->where('profile_key', $profileKey)->value('generation'));

        // The tombstone and disabled generation survive repeated commands;
        // neither the secret nor the old profile can be resurrected.
        self::assertSame(0, Artisan::call('gateway:oauth-client-profile', [
            'operation' => 'retire', 'key' => $profileKey, '--confirm' => true,
        ]));
        self::assertNotSame(0, Artisan::call('gateway:oauth-client-profile', [
            'operation' => 'enable', 'key' => $profileKey, '--confirm' => true,
        ]));
        self::assertSame(1, DB::table('oauth_dcr_clients')->whereNotNull('retired_at')->count());

        Artisan::call('gateway:oauth-client-profile', ['operation' => 'list']);
        self::assertStringContainsString('retired (permanent)', Artisan::output());

        $owner = User::query()->create([
            'name' => 'Retirement Owner', 'email' => 'retirement-owner@example.test',
            'password' => Hash::make('Only-a-test-fixture-secret'),
            'role' => GatewayRole::Owner->value, 'target_scope_mode' => TargetScopeMode::All->value,
            'access_enabled' => true, 'ai_access_enabled' => true,
        ]);
        $this->actingAs($owner)->get('/admin/oauth-clients')
            ->assertOk()->assertSee('Retired (permanent)')->assertDontSee($secret);
    }

    public function test_dcr_retirement_refuses_unrevoked_grants_and_preserves_existing_token_history(): void
    {
        [$client, $secret] = $this->registerClient();
        $profileKey = $this->profileKeyFor($client['client_id']);
        $user = $this->operator();
        $verifier = str_repeat('v', 64);
        $parameters = $this->authorizationParameters($client['client_id'], $verifier);
        $redirect = $this->actingAs($user)->post('/oauth/authorize', [
            ...$parameters, 'decision' => 'approve',
        ])->assertRedirect();
        $code = $this->redirectCode((string) $redirect->headers->get('Location'));

        $issued = $this->post('/oauth/token', [
            'grant_type' => 'authorization_code', 'client_id' => $client['client_id'],
            'client_secret' => $secret, 'code' => $code, 'code_verifier' => $verifier,
            'redirect_uri' => self::CALLBACK, 'resource' => config('oauth.resource'),
        ])->assertOk();
        $oldRefresh = (string) $issued->json('refresh_token');
        self::assertNotSame('', $oldRefresh);

        $registry = app(ClientProfileRegistry::class);
        $registry->disable($profileKey);

        try {
            $registry->retireDcr($profileKey);
            self::fail('Retirement must reject a remaining unrevoked consent.');
        } catch (\RuntimeException $exception) {
            self::assertStringContainsString('Revoke every client authorization', $exception->getMessage());
        }
        self::assertSame(0, DB::table('oauth_dcr_clients')->whereNotNull('retired_at')->count());

        // Revoking the parent consent makes ALL its FK-bound codes, access
        // tokens, refresh tokens and recovery envelopes unusable. Do not
        // delete the child/history rows to reclaim a registration slot.
        $authorizationId = DB::table('oauth_authorizations')->where('client_id', $client['client_id'])
            ->value('id');
        self::assertNotNull($authorizationId);
        DB::table('oauth_authorizations')->where('id', $authorizationId)
            ->update(['revoked_at' => now(), 'updated_at' => now()]);
        self::assertSame(1, DB::table('oauth_access_tokens')
            ->where('client_id', $client['client_id'])->count());
        self::assertSame(1, DB::table('oauth_refresh_tokens')
            ->where('client_id', $client['client_id'])->count());

        $registry->retireDcr($profileKey);
        self::assertNotNull(DB::table('oauth_dcr_clients')->where('profile_key', $profileKey)
            ->value('retired_at'));
        self::assertSame(1, DB::table('oauth_access_tokens')
            ->where('client_id', $client['client_id'])->count());
        self::assertSame(1, DB::table('oauth_refresh_tokens')
            ->where('client_id', $client['client_id'])->count());
        $this->post('/oauth/token', [
            'grant_type' => 'refresh_token', 'client_id' => $client['client_id'],
            'client_secret' => $secret, 'refresh_token' => $oldRefresh,
            'resource' => config('oauth.resource'),
        ])->assertUnauthorized();
        app(ClientProfileRegistry::class)->assertReady();
    }

    public function test_dcr_retirement_restores_capacity_with_tombstones_retained(): void
    {
        // This fixture intentionally exercises an Owner-lowered 512-client
        // setting; the independent default-boundary test covers 1024 clients.
        DB::table('operational_settings')->where('id', 1)->update([
            'dcr_registration_capacity' => 512,
        ]);
        // Seed 512 structurally valid dormant registered clients without using
        // the public HTTP throttle or any real Gateway credential.
        $profileRows = [];
        $clientRows = [];
        for ($i = 0; $i < 512; $i++) {
            $id = 'dcr_'.str_pad(dechex($i), 48, '0', STR_PAD_LEFT);
            $key = 'dcr_'.str_pad(dechex($i), 32, '0', STR_PAD_LEFT);
            $profileRows[] = ['profile_key' => $key, 'client_id' => $id,
                'auth_strategy' => 'dcr_client_secret_post', 'generation' => 1,
                'disabled_at' => null, 'created_at' => now(), 'updated_at' => now()];
            $clientRows[] = ['client_id' => $id, 'profile_key' => $key,
                'secret_hash' => hash('sha256', $id),
                'redirect_uris' => json_encode([self::CALLBACK], JSON_THROW_ON_ERROR),
                'display_name' => 'ChatGPT (DCR)', 'retired_at' => null,
                'created_at' => now(), 'updated_at' => now()];
        }
        foreach (array_chunk($profileRows, 60) as $chunk) {
            DB::table('oauth_client_profiles')->insert($chunk);
        }
        foreach (array_chunk($clientRows, 60) as $chunk) {
            DB::table('oauth_dcr_clients')->insert($chunk);
        }

        $registration = app(DcrClientRegistration::class);
        try {
            $registration->register($this->registrationMetadata());
            self::fail('Registration must reject exactly 512 occupied slots.');
        } catch (\RuntimeException $exception) {
            self::assertStringContainsString('capacity is unavailable', $exception->getMessage());
        }
        self::assertSame(512, DB::table('oauth_dcr_clients')->whereNull('retired_at')->count());

        // Reclaim a dormant disabled registration without deleting its
        // immutable identity. No existing registered profile is reactivated.
        $registry = app(ClientProfileRegistry::class);
        $retiredKey = $profileRows[0]['profile_key'];
        $registry->disable($retiredKey);
        $registry->retireDcr($retiredKey);

        $fresh = $registration->register($this->registrationMetadata());
        self::assertMatchesRegularExpression('/^dcr_[0-9a-f]{48}$/D', $fresh['client_id']);
        self::assertSame(513, DB::table('oauth_dcr_clients')->count());
        self::assertSame(512, DB::table('oauth_dcr_clients')->whereNull('retired_at')->count());
        self::assertSame(1, DB::table('oauth_dcr_clients')->whereNotNull('retired_at')->count());
        self::assertSame(2, (int) DB::table('oauth_client_profiles')
            ->where('profile_key', $retiredKey)->value('generation'));
        self::assertNotNull($registry->active($profileRows[1]['client_id']));
        self::assertNull($registry->active($profileRows[0]['client_id']));
    }

    public function test_dcr_refresh_ttl_is_extended_by_rotation_without_regranting_or_reenabling(): void
    {
        [$client, $secret] = $this->registerClient();
        $user = $this->operator();
        $verifier = str_repeat('v', 64);
        $parameters = $this->authorizationParameters($client['client_id'], $verifier);
        $authorization = $this->actingAs($user)
            ->post('/oauth/authorize', [...$parameters, 'decision' => 'approve']);
        $authorization->assertRedirect();

        $issued = $this->post('/oauth/token', [
            'grant_type' => 'authorization_code', 'client_id' => $client['client_id'],
            'client_secret' => $secret, 'redirect_uri' => self::CALLBACK,
            'code' => $this->redirectCode((string) $authorization->headers->get('Location')),
            'code_verifier' => $verifier, 'resource' => config('oauth.resource'),
        ])->assertOk();

        $old = (string) $issued->json('refresh_token');
        $oldPayload = app(RefreshTokenInspector::class)->inspect($old);
        self::assertIsArray($oldPayload);
        self::assertGreaterThan(time() + 15550000, $oldPayload['expire_time']);

        // League OAuth creates DateTimeImmutable directly; Laravel's test clock
        // does not alter its token expiry. Cross a real second boundary.
        sleep(2);

        $rotated = $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => $client['client_id'],
            'client_secret' => $secret, 'refresh_token' => $old,
            'resource' => config('oauth.resource'),
        ])->assertOk();

        $updated = app(RefreshTokenInspector::class)->inspect((string) $rotated->json('refresh_token'));
        self::assertIsArray($updated);
        self::assertGreaterThan($oldPayload['expire_time'], $updated['expire_time']);
        self::assertSame(1, DB::table('oauth_authorizations')->count());
    }

    public function test_v3_schema_rollback_refuses_to_discard_a_registered_dcr_client(): void
    {
        $this->registerClient();

        $migration = require database_path('migrations/0001_01_01_000001_create_gateway_v3_schema.php');

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Do not roll back the Gateway v3 baseline');
        $migration->down();
    }

    public function test_dcr_registration_never_persists_plaintext_secret_and_can_preflight(): void
    {
        [$client, $secret] = $this->registerClient();

        $stored = DB::table('oauth_dcr_clients')->where('client_id', $client['client_id'])->first();
        self::assertNotNull($stored);
        self::assertSame(hash('sha256', $secret), $stored->secret_hash);
        self::assertStringNotContainsString($secret, json_encode($stored, JSON_THROW_ON_ERROR));
        self::assertSame('dcr_client_secret_post', DB::table('oauth_client_profiles')
            ->where('client_id', $client['client_id'])->value('auth_strategy'));

        app(ClientProfileRegistry::class)->assertReady();
    }

    private function profileKeyFor(string $clientId): string
    {
        return (string) DB::table('oauth_dcr_clients')->where('client_id', $clientId)
            ->value('profile_key');
    }

    /** @return array{0: array<string, mixed>, 1: string} */
    private function registerClient(): array
    {
        $response = $this->postJson('/oauth/register', $this->registrationMetadata())->assertCreated();
        $metadata = $response->json();

        self::assertIsArray($metadata);
        self::assertMatchesRegularExpression('/^dcr_[0-9a-f]{48}$/D', $metadata['client_id']);
        self::assertSame(0, $metadata['client_secret_expires_at']);
        self::assertSame('client_secret_post', $metadata['token_endpoint_auth_method']);
        self::assertSame([self::CALLBACK], $metadata['redirect_uris']);

        return [$metadata, (string) $metadata['client_secret']];
    }

    /** @return array<string, mixed> */
    private function registrationMetadata(): array
    {
        return ['client_name' => 'ChatGPT', 'redirect_uris' => [self::CALLBACK],
            'grant_types' => ['authorization_code', 'refresh_token'],
            'response_types' => ['code'], 'token_endpoint_auth_method' => 'client_secret_post'];
    }

    /** @return array<string, string> */
    private function authorizationParameters(string $clientId, string $verifier = 'vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv'): array
    {
        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');

        return ['response_type' => 'code', 'client_id' => $clientId, 'redirect_uri' => self::CALLBACK,
            'scope' => 'mcp', 'state' => 'state-'.Str::uuid(), 'code_challenge' => $challenge,
            'code_challenge_method' => 'S256', 'resource' => (string) config('oauth.resource')];
    }

    private function redirectCode(string $location): string
    {
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
        self::assertSame((string) config('oauth.issuer'), $query['iss'] ?? null);
        self::assertIsString($query['code'] ?? null);

        return $query['code'];
    }

    private function operator(): User
    {
        return User::query()->create([
            'name' => 'DCR Test Operator', 'email' => 'dcr-operator@example.test',
            'password' => 'Test-only-not-a-real-password',
            'role' => GatewayRole::Operator->value,
            'target_scope_mode' => TargetScopeMode::Selected->value,
            'access_enabled' => true, 'ai_access_enabled' => true,
        ]);
    }
}
