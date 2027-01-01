<?php

namespace Tests\Feature\OAuth;

use App\Domain\Access\GatewayRole;
use App\Domain\Access\TargetScopeMode;
use App\Infrastructure\Http\DnsResolver;
use App\Infrastructure\OAuth\ClientProfileRegistry;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use Tests\TestCase;

#[Group('database-access')]
final class PublicCimdTest extends TestCase
{
    use ExercisesMcpBearer;
    use RefreshDatabase;

    private const ID = 'https://claude.ai/oauth/mcp-oauth-client-metadata';

    private const CALLBACK = 'https://claude.ai/api/mcp/auth_callback';

    private const EXTRA = 'https://agent.example.org/client.json';

    private const OTHER = 'https://agent.example.org/oauth/return';

    protected function setUp(): void
    {
        parent::setUp();
        Artisan::call('gateway:oauth-keygen', ['--force' => true]);
        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return ['93.184.216.34'];
            }
        });
        Http::preventStrayRequests();
        config(['oauth.dcr.registration_enabled' => false]);
    }

    private function loginOperator(): void
    {
        $this->actingAs(User::query()->create(['name' => 'Operator', 'email' => 'test@example.org', 'password' => 'fixture-only',
            'role' => GatewayRole::Operator->value, 'target_scope_mode' => TargetScopeMode::Selected->value,
            'access_enabled' => true, 'ai_access_enabled' => true]));
    }

    private function parameters(string $id = self::ID, string $uri = self::CALLBACK): array
    {
        return ['response_type' => 'code', 'client_id' => $id, 'redirect_uri' => $uri, 'scope' => 'mcp offline_access',
            'resource' => config('oauth.resource'), 'prompt' => 'consent', 'state' => 'fresh-state',
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', str_repeat('v', 64), true)), '+/', '-_'), '='),
            'code_challenge_method' => 'S256'];
    }

    private function document(string $id = self::ID, string $uri = self::CALLBACK): array
    {
        return ['client_id' => $id, 'client_name' => 'Remote display name', 'redirect_uris' => [$uri],
            'grant_types' => ['authorization_code', 'refresh_token', 'urn:ietf:params:oauth:grant-type:jwt-bearer'],
            'response_types' => ['code'], 'token_endpoint_auth_method' => 'none'];
    }

    private function addService(): void
    {
        config(['oauth.cimd_providers' => json_encode(['example' => ['name' => 'Example', 'client_id' => self::EXTRA,
            'redirect_uris' => [self::OTHER]]], JSON_THROW_ON_ERROR)]);
        $this->artisan('gateway:oauth-client-profile register cimd_example --confirm')->assertSuccessful();
    }

    public function test_hosted_claude_default_and_another_configured_service(): void
    {
        Http::fake([self::ID => Http::response($this->document(), 200, ['Cache-Control' => 'public, max-age=300']),
            self::EXTRA => Http::response($this->document(self::EXTRA, self::OTHER))]);
        $this->loginOperator();
        $this->get('/oauth/authorize?'.http_build_query($this->parameters()))->assertOk()->assertSee('Authorize Claude (CIMD)');
        $this->getJson('/.well-known/oauth-authorization-server')->assertOk()->assertJsonMissingPath('registration_endpoint')
            ->assertJsonPath('client_id_metadata_document_supported', true)->assertJsonPath('token_endpoint_auth_methods_supported.2', 'none');
        $this->addService();
        $registry = app(ClientProfileRegistry::class);
        $registry->assertReady();
        foreach ([[self::ID, self::CALLBACK, 'Claude', self::EXTRA], [self::EXTRA, self::OTHER, 'Example', self::ID]] as [$id,$uri,$name,$other]) {
            $params = $this->parameters($id, $uri);
            $this->get('/oauth/authorize?'.http_build_query($params))->assertOk()->assertSee('Authorize '.$name.' (CIMD)')->assertDontSee('Remote display name');
            $denied = $this->post('/oauth/authorize', [...$params, 'decision' => 'deny'])->assertRedirect()->headers->get('Location');
            self::assertStringContainsString('error=access_denied', (string) $denied);
            $location = (string) $this->post('/oauth/authorize', [...$params, 'decision' => 'approve'])->assertRedirect()->headers->get('Location');
            self::assertStringStartsWith($uri.'?', $location);
            parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
            self::assertSame('fresh-state', $query['state']);
            self::assertSame(config('oauth.issuer'), $query['iss']);
            $payload = ['client_id' => $id, 'grant_type' => 'authorization_code', 'code' => $query['code'], 'redirect_uri' => $uri, 'resource' => config('oauth.resource'), 'code_verifier' => str_repeat('v', 64)];
            $this->post('/oauth/token', [...$payload, 'client_secret' => 'unexpected'])->assertUnauthorized();
            $this->post('/oauth/token', [...$payload, 'client_assertion' => 'unexpected'])->assertUnauthorized();
            $this->post('/oauth/token', [...$payload, 'client_id' => $other])->assertBadRequest();
            $this->post('/oauth/token', [...$payload, 'code_verifier' => str_repeat('w', 64)])->assertBadRequest();
            $issued = $this->post('/oauth/token', $payload)->assertOk();
            $this->exerciseBearer($issued->json('access_token'));
            $rotate = ['grant_type' => 'refresh_token', 'client_id' => $id, 'refresh_token' => $issued->json('refresh_token'), 'resource' => config('oauth.resource')];
            $this->post('/oauth/token', [...$rotate, 'client_id' => $other])->assertBadRequest();
            $rotated = $this->post('/oauth/token', $rotate)->assertOk();
            self::assertNotSame($rotate['refresh_token'], $rotated->json('refresh_token'));
            $this->post('/oauth/token', $rotate)->assertBadRequest();
            $token = $rotated->json('access_token');
            $this->post('/oauth/revoke', ['client_id' => $other, 'token' => $token])->assertOk();
            $this->exerciseBearer($token);
            if ($id === self::EXTRA) {
                $registry->disable('cimd_example');
                $registry->enable('cimd_example');
                $this->post('/oauth/token', [...$rotate, 'refresh_token' => $rotated->json('refresh_token')])->assertBadRequest();
            } else {
                $this->post('/oauth/revoke', ['client_id' => $id, 'token' => $token])->assertOk();
            }
            $this->postJson('/mcp', [], ['Authorization' => 'Bearer '.$token])->assertUnauthorized();
        }
        Http::assertSentCount(2);
        self::assertSame(0, DB::table('oauth_dcr_clients')->count());
    }

    public function test_no_network_for_unknown_inactive_or_mismatched_requests(): void
    {
        Http::fake();
        $get = fn (array $params) => $this->get('/oauth/authorize?'.http_build_query($params));
        $params = $this->parameters();
        $get($params)->assertUnauthorized();
        $this->loginOperator();
        foreach ([$this->parameters(self::EXTRA, self::OTHER), $this->parameters(self::ID.'?bad'), $this->parameters(self::ID, self::CALLBACK.'/'), $this->parameters(self::ID, self::OTHER), array_diff_key($params, ['redirect_uri' => true])] as $candidate) {
            $get($candidate)->assertUnauthorized()->assertHeaderMissing('Location');
        }
        $get([...$params, 'resource' => 'https://other.example/mcp'])->assertBadRequest();
        $get([...$params, 'code_challenge_method' => 'plain'])->assertBadRequest();
        $registry = app(ClientProfileRegistry::class);
        $registry->disable('cimd_claude');
        $get($params)->assertUnauthorized();
        $registry->assertReady();
        $this->getJson('/.well-known/oauth-authorization-server')->assertJsonPath('token_endpoint_auth_methods_supported', ['private_key_jwt', 'client_secret_post']);
        Http::assertNothingSent();
    }

    public function test_current_document_and_local_policy_must_both_approve_exact_callback(): void
    {
        $this->loginOperator();
        $params = $this->parameters();
        Http::fakeSequence()->push($this->document(), 200, ['Cache-Control' => 'no-store'])
            ->push($this->document(self::ID, self::OTHER), 200, ['Cache-Control' => 'max-age=0'])
            ->push($this->document(), 200, ['Cache-Control' => 'max-age=10', 'Age' => '12'])
            ->pushStatus(503);
        $get = fn () => $this->get('/oauth/authorize?'.http_build_query($params));
        $get()->assertOk();
        $this->post('/oauth/authorize', [...$params, 'decision' => 'approve'])->assertUnauthorized()->assertHeaderMissing('Location');
        $get()->assertOk();
        $this->post('/oauth/authorize', [...$params, 'decision' => 'approve'])->assertStatus(503)->assertHeader('Retry-After', '60')->assertHeaderMissing('Location');
        self::assertSame(0, DB::table('oauth_authorizations')->count());
        Http::assertSentCount(4);
    }

    public function test_public_method_default_and_compatible_declarations(): void
    {
        $this->loginOperator();
        $doc = $this->document();
        unset($doc['token_endpoint_auth_method']);
        $plural = ['token_endpoint_auth_methods_supported' => ['none']];
        $sequence = Http::fakeSequence();
        foreach ([$doc, $doc + $plural, $this->document() + $plural,
            $doc + ['token_endpoint_auth_methods_supported' => ['tls_client_auth', 'none']]] as $valid) {
            $sequence->push($valid, 200, ['Cache-Control' => 'no-cache']);
        }
        $url = '/oauth/authorize?'.http_build_query($this->parameters());
        for ($i = 0; $i < 4; $i++) {
            $this->get($url)->assertOk()->assertSee('Authorize Claude (CIMD)');
        }
        Http::assertSentCount(4);
    }

    public function test_invalid_metadata_is_rejected_without_redirect_grant_or_error_caching(): void
    {
        $this->loginOperator();
        $doc = $this->document();
        $seq = Http::fakeSequence()->push('internal-mark', 302, ['Location' => self::EXTRA])->push('bad-json', 200, ['Content-Type' => 'application/json'])
            ->push(json_encode($doc), 200, ['Content-Type' => 'text/html'])->push(str_repeat('x', 70000), 200, ['Content-Type' => 'application/json']);
        $bad = [
            ['token_endpoint_auth_method' => null], ['token_endpoint_auth_methods_supported' => null],
            ['token_endpoint_auth_methods_supported' => []], ['token_endpoint_auth_methods_supported' => 'none'],
            ['token_endpoint_auth_methods_supported' => ['private_key_jwt']],
            ['token_endpoint_auth_methods_supported' => [false, 'none']],
            ['token_endpoint_auth_methods_supported' => ['none', 'client_secret_basic']],
            ['token_endpoint_auth_methods_supported' => ['none', 'private_key_jwt']],
            ['token_endpoint_auth_method' => 'private_key_jwt', 'token_endpoint_auth_methods_supported' => ['none']],
            ['jwks' => ['keys' => []], 'jwks_uri' => self::EXTRA],
            ['client_id' => self::EXTRA], ['client_name' => ' '], ['redirect_uris' => (object) ['a' => self::CALLBACK]], ['redirect_uris' => []],
            ['token_endpoint_auth_method' => 'private_key_jwt'], ['client_secret' => 'internal-mark'], ['client_secret_expires_at' => 0], ['grant_types' => ['authorization_code', false]], ['grant_types' => ['refresh_token']], ['response_types' => ['token']]];
        foreach ($bad as $override) {
            $seq->push([...$doc, ...$override]);
        }
        $seq->push($doc);
        $url = '/oauth/authorize?'.http_build_query($this->parameters());
        for ($i = 0; $i < count($bad) + 4; $i++) {
            $this->get($url)->assertUnauthorized()->assertJsonPath('error', 'invalid_client')
                ->assertHeaderMissing('Retry-After')->assertHeaderMissing('Location')->assertDontSee('internal-mark');
        }
        self::assertSame(0, DB::table('oauth_authorizations')->count());
        $this->get($url)->assertOk();
        Http::assertSentCount(count($bad) + 5);
    }

    public function test_disallowed_resolution_is_rejected_before_http(): void
    {
        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return ['127.0.0.1'];
            }
        });
        $this->loginOperator();
        Http::fake();
        $this->get('/oauth/authorize?'.http_build_query($this->parameters()))->assertUnauthorized()->assertHeaderMissing('Location');
        Http::assertNothingSent();
    }

    public static function invalidSettings(): iterable
    {
        yield ['[]'];
        yield ['{"claude":{}}'];
        $ok = ['name' => 'Example', 'client_id' => self::EXTRA, 'redirect_uris' => [self::OTHER]];
        foreach ([['name' => 'Claude'], ['client_id' => self::ID], ['client_id' => 'https://agent.example.org/'], ['client_id' => 'http://agent.example.org/id'],
            ['redirect_uris' => ['https://agent.example.org/*']], ['method' => 'client_secret_post'], ['redirect_uris' => ['http://localhost:4721/cb']]] as $bad) {
            yield [json_encode(['example' => [...$ok, ...$bad]], JSON_THROW_ON_ERROR)];
        }
    }

    #[DataProvider('invalidSettings')]
    public function test_invalid_or_conflicting_profiles_are_rejected(string $settings): void
    {
        config(['oauth.cimd_providers' => $settings]);
        $this->expectException(\RuntimeException::class);
        app(ClientProfileRegistry::class)->configured();
    }
}
