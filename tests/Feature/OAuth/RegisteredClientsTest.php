<?php

namespace Tests\Feature\OAuth;

use App\Domain\Access\GatewayRole;
use App\Domain\Access\TargetScopeMode;
use App\Infrastructure\OAuth\ClientProfileRegistry;
use App\Infrastructure\OAuth\League\Repositories\ClientRepository;
use App\Infrastructure\OAuth\PersonalTokenLifetime;
use App\Models\User;
use Carbon\CarbonImmutable;
use Firebase\JWT\JWT;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use Tests\TestCase;

#[Group('database-access')]
final class RegisteredClientsTest extends TestCase
{
    use RefreshDatabase;

    /** @return iterable<array{string,string}> */
    public static function methods(): iterable
    {
        yield ['none', 'http://127.0.0.1:4183/callback'];
        yield ['client_secret_basic', 'http://localhost:4183/callback'];
        yield ['client_secret_post', 'https://agent.example.test/callback'];
    }

    #[DataProvider('methods')]
    public function test_registered_client_flow(string $method, string $uri): void
    {
        Artisan::call('gateway:oauth-keygen', ['--force' => true]);
        $secret = bin2hex(random_bytes(32));
        $client = ['name' => 'Test client', 'method' => $method, 'redirect_uris' => [$uri]];
        if ($method !== 'none') {
            $client['secret_sha256'] = hash('sha256', $secret);
        }
        config(['oauth.registered_clients' => json_encode(['test' => $client], JSON_THROW_ON_ERROR)]);
        $registry = app(ClientProfileRegistry::class);
        self::assertNull($registry->active('app_test'));
        $registry->register('app_test');
        $registry->assertReady();
        $this->getJson('/.well-known/oauth-authorization-server')->assertOk()->assertJsonFragment(['token_endpoint_auth_methods_supported' => array_values(array_unique(['private_key_jwt', 'client_secret_post', $method]))]);
        $user = User::query()->create(['name' => 'Test', 'email' => 'test@example.test', 'password' => 'fixture-only', 'role' => GatewayRole::Operator->value, 'target_scope_mode' => TargetScopeMode::Selected->value, 'access_enabled' => true, 'ai_access_enabled' => true]);
        $verifier = str_repeat('v', 64);
        $params = ['response_type' => 'code', 'client_id' => 'app_test', 'redirect_uri' => $uri, 'scope' => 'mcp', 'state' => 'test-state', 'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='), 'code_challenge_method' => 'S256', 'resource' => config('oauth.resource')];
        $this->actingAs($user);
        $this->get('/oauth/authorize?'.http_build_query([...$params, 'redirect_uri' => str_replace(['4183', 'agent.'], ['4184', 'other.'], $uri)]))->assertUnauthorized();
        $this->get('/oauth/authorize?'.http_build_query([...$params, 'code_challenge_method' => 'plain']))->assertBadRequest();
        $this->get('/oauth/authorize?'.http_build_query($params))->assertOk()->assertSee('Authorize Test client');
        $redirect = $this->post('/oauth/authorize', [...$params, 'decision' => 'approve'])->assertRedirect()->headers->get('Location');
        self::assertStringStartsWith($uri.'?', (string) $redirect);
        parse_str((string) parse_url((string) $redirect, PHP_URL_QUERY), $query);
        $headers = $method === 'client_secret_basic' ? ['Authorization' => 'Basic '.base64_encode('app_test:'.$secret)] : [];
        $credentials = match ($method) {
            'client_secret_basic' => [],
            'client_secret_post' => ['client_id' => 'app_test', 'client_secret' => $secret],
            default => ['client_id' => 'app_test'],
        };
        $payload = [...$credentials, 'grant_type' => 'authorization_code', 'code' => $query['code'], 'resource' => config('oauth.resource'), 'redirect_uri' => $uri, 'code_verifier' => $verifier];
        $this->post('/oauth/token', [...$payload, 'client_secret' => 'wrong'], $headers)->assertUnauthorized();
        $this->post('/oauth/token', [...$payload, 'resource' => 'https://wrong.test/mcp'], $headers)->assertBadRequest();
        $issued = $this->post('/oauth/token', $payload, $headers)->assertOk();
        $rotation = [...$credentials, 'grant_type' => 'refresh_token', 'refresh_token' => $issued->json('refresh_token'), 'resource' => config('oauth.resource')];
        $token = $this->post('/oauth/token', $rotation, $headers)->assertOk()->json('access_token');
        $this->post('/oauth/token', $rotation, $headers)->assertStatus(400);
        (require database_path('migrations/0001_01_01_000023_retire_personal_jwts.php'))->up();
        $this->exerciseBearer($token);
        DB::table('oauth_access_tokens')->update(['expires_at' => null]);
        $this->postJson('/mcp', [], ['Authorization' => 'Bearer '.$token])->assertUnauthorized();
        DB::table('oauth_access_tokens')->update(['expires_at' => now()->addMinute()]);
        $this->post('/oauth/revoke', [...$credentials, 'token' => $token], $headers)->assertOk();
        $this->postJson('/mcp', [], ['Authorization' => 'Bearer '.$token])->assertUnauthorized();
    }

    public function test_personal_lifetimes_use_calendar_boundaries(): void
    {
        $start = CarbonImmutable::parse('2028-01-31 22:00:00 UTC');
        $actual = [];
        foreach (PersonalTokenLifetime::cases() as $duration) {
            $actual[$duration->value] = $duration->expiry($start)?->format('Y-m-d H:i');
        }
        self::assertSame([
            '3h' => '2028-02-01 01:00', '1d' => '2028-02-01 22:00', '3d' => '2028-02-03 22:00',
            '7d' => '2028-02-07 22:00', '1m' => '2028-02-29 22:00', '3m' => '2028-04-30 22:00',
            '6m' => '2028-07-31 22:00', '1y' => '2029-01-31 22:00', 'never' => null,
        ], $actual);
    }

    public function test_personal_tokens_are_one_time_user_bound_independently_revocable_and_follow_ai_access(): void
    {
        Artisan::call('gateway:oauth-keygen', ['--force' => true]);
        $operator = static fn (string $name) => User::query()->create(['name' => $name, 'email' => $name.'@example.test', 'password' => 'fixture-only', 'role' => GatewayRole::Operator->value, 'target_scope_mode' => TargetScopeMode::Selected->value, 'access_enabled' => true, 'ai_access_enabled' => true]);
        $user = $operator('first');
        $other = $operator('second');
        $url = '/admin/connection/tokens';
        $input = ['current_password' => 'fixture-only', 'label' => 'Desktop client', 'lifetime' => '1d'];
        $this->actingAs($user);
        $this->post($url, [...$input, 'current_password' => 'wrong'])->assertSessionHasErrors('current_password');
        $this->post($url, [...$input, 'lifetime' => '2d'])->assertSessionHasErrors('lifetime');
        $this->post($url, [...$input, 'lifetime' => null])->assertSessionHasErrors('lifetime');
        $created = $this->post($url, [...$input, 'lifetime' => 'never'])->assertOk()->assertSee('Bearer token');
        self::assertStringContainsString('no-store', (string) $created->headers->get('Cache-Control'));
        $first = $created->viewData('bearer');
        $ref = $created->viewData('reference');
        $created->assertSee($ref)->assertSee('Never expires');
        self::assertMatchesRegularExpression('/^mcp_[A-Za-z0-9_-]{43}$/D', $first);
        self::assertSame(1, substr_count($created->getContent(), $first));
        $id = DB::table('oauth_access_tokens')->value('id');
        self::assertSame(hash('sha256', $first), $id);
        foreach ([$id, $first.'x', substr($first, 0, -1), 'mcp_'.str_repeat('a', 43)] as $invalid) {
            $this->postJson('/mcp', [], ['Authorization' => 'Bearer '.$invalid])->assertUnauthorized();
        }
        $this->assertDatabaseHas('oauth_access_tokens', ['id' => $id, 'expires_at' => null]);
        $this->get('/admin/connection')->assertSee('Never expires');
        $replacement = $this->post($url, $input)->assertOk();
        $second = $replacement->viewData('bearer');
        $next = $replacement->viewData('reference');
        self::assertNotSame($ref, $next);
        $replacement->assertSee($next)->assertDontSee($first);
        $this->get('/admin/connection')->assertOk()->assertSee('Desktop client')->assertSee('<code dir="ltr">'.$ref.'</code>', false)->assertSee('<code dir="ltr">'.$next.'</code>', false)->assertDontSee($first)->assertDontSee($second);
        $this->actingAs($other)->get('/admin/connection')->assertDontSee('Desktop client');
        $this->delete($url.'/'.$id, $input)->assertNotFound();
        $this->actingAs($user);
        $legacy = bin2hex(random_bytes(40));
        $row = (array) DB::table('oauth_access_tokens')->where('id', $id)->first();
        DB::table('oauth_access_tokens')->insert([...$row, 'id' => $legacy]);
        $jwt = JWT::encode(['aud' => ['personal'], 'jti' => $legacy, 'sub' => (string) $user->id,
            'scopes' => [config('oauth.scope')]], file_get_contents(config('oauth.keys.private')), 'RS256');
        $this->postJson('/mcp', [], ['Authorization' => 'Bearer '.$jwt])->assertUnauthorized();
        (require database_path('migrations/0001_01_01_000023_retire_personal_jwts.php'))->up();
        self::assertNotNull(DB::table('oauth_access_tokens')->where('id', $legacy)->value('revoked_at'));
        $this->exerciseBearer($first);
        $this->delete($url.'/'.$id, $input)->assertRedirectContains('/admin/connection');
        $this->postJson('/mcp', [], ['Authorization' => 'Bearer '.$first])->assertUnauthorized();
        $this->exerciseBearer($second);
        $user->update(['ai_access_enabled' => false]);
        $this->postJson('/mcp', [], ['Authorization' => 'Bearer '.$second])->assertUnauthorized();
        $this->post($url, $input)->assertForbidden();
        $user->update(['ai_access_enabled' => true]);
        $registry = app(ClientProfileRegistry::class);
        $registry->disable('personal');
        $registry->enable('personal');
        $this->get('/admin/connection')->assertDontSee($next);
        $this->postJson('/mcp', [], ['Authorization' => 'Bearer '.$second])->assertUnauthorized();
        $third = $this->post($url, $input)->assertOk()->viewData('bearer');
        DB::table('oauth_access_tokens')->update(['expires_at' => now()->subMinute()]);
        $this->postJson('/mcp', [], ['Authorization' => 'Bearer '.$third])->assertUnauthorized();
        self::assertNull(app(ClientRepository::class)->getClientEntity('personal'));
    }

    private function exerciseBearer(string $bearer): void
    {
        $request = fn (string $method, array $params) => $this->withHeaders([
            'Authorization' => 'Bearer '.$bearer,
            'Host' => (string) parse_url((string) config('oauth.resource'), PHP_URL_HOST),
            'MCP-Protocol-Version' => '2026-07-28', 'Mcp-Method' => $method,
            ...($method === 'tools/call' ? ['Mcp-Name' => $params['name']] : []),
        ])->postJson('/mcp', [
            'jsonrpc' => '2.0', 'id' => 21, 'method' => $method,
            'params' => [...$params, '_meta' => [
                'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
                'io.modelcontextprotocol/clientCapabilities' => (object) [],
                'io.modelcontextprotocol/clientInfo' => ['name' => 'generic-fixture', 'version' => '1.0'],
            ]],
        ]);
        self::assertContains('targets-list', array_column($request('tools/list', [])->assertOk()->json('result.tools'), 'name'));
        $request('tools/call', ['name' => 'targets-list', 'arguments' => (object) []])->assertOk()->assertJsonPath('result.structuredContent.ok', true);
        $request('tools/call', ['name' => 'target-context', 'arguments' => ['target_id' => 'unassigned-target']])->assertOk()->assertJsonPath('result.structuredContent.error.code', 'target_not_found');
        $this->flushHeaders();
    }

    public function test_rejects_unsafe_callbacks(): void
    {
        foreach (['http://example.test/cb', 'http://localhost.evil.test:1234/cb', 'https://host.test/cb#x', 'https://user@host.test/cb', 'https://*.example.test/cb'] as $uri) {
            config(['oauth.registered_clients' => json_encode(['test' => ['method' => 'none', 'name' => 'Client', 'redirect_uris' => [$uri]]], JSON_THROW_ON_ERROR)]);
            try {
                app(ClientProfileRegistry::class)->configured();
                self::fail($uri);
            } catch (\RuntimeException $e) {
                self::assertStringContainsString('callback', $e->getMessage());
            }
        }
    }
}
