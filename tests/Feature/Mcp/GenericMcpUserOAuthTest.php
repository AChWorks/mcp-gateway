<?php

namespace Tests\Feature\Mcp;

use App\Application\Access\VerifiedExecutionContext;
use App\Application\Targets\GenericMcpOperations;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpOAuth;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetAdapter;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetConfig;
use App\Infrastructure\Http\DnsResolver;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\OAuth\DownstreamOAuthClientDocument;
use App\Infrastructure\OAuth\DownstreamOAuthGrantScope;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Tests\TestCase;

final class GenericMcpUserOAuthTest extends TestCase
{
    use RefreshDatabase;

    private const ENDPOINT = 'https://peer.example.test/mcp';

    private const ISSUER = 'https://auth.example.test/tenant';

    private const PASSWORD = 'Test-only-password-123!';

    protected function setUp(): void
    {
        parent::setUp();
        config()->set('bridge.client.redirect_uri', 'https://gateway.example.test/oauth/targets/callback');
        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return ['1.1.1.1'];
            }
        });
        Http::preventStrayRequests();
    }

    private function user(string $name, string $role = 'owner'): User
    {
        return User::query()->create(['name' => $name, 'email' => $name.'@example.test', 'password' => self::PASSWORD,
            'role' => $role, 'target_scope_mode' => 'all', 'access_enabled' => true, 'ai_access_enabled' => true]);
    }

    private function target(): Target
    {
        return app(GenericMcpTargetAdapter::class)->register([
            'target_id' => 'personal-peer', 'display_name' => 'Personal MCP',
            'mcp_endpoint_url' => self::ENDPOINT, 'mcp_auth_mode' => 'user_oauth',
        ]);
    }

    private function metadata(): array
    {
        return [
            'issuer' => self::ISSUER,
            'authorization_endpoint' => 'https://consent.example.test/authorize?tenant=test',
            'token_endpoint' => 'https://token.example.test/token?tenant=test',
            'registration_endpoint' => 'https://token.example.test/register?tenant=test',
            'revocation_endpoint' => 'https://token.example.test/revoke?tenant=test',
            'response_types_supported' => ['code'],
            'code_challenge_methods_supported' => ['S256'],
            'grant_types_supported' => ['authorization_code', 'refresh_token'],
            'token_endpoint_auth_methods_supported' => ['none'],
            'revocation_endpoint_auth_methods_supported' => ['none'],
            'client_id_metadata_document_supported' => true,
            'authorization_response_iss_parameter_supported' => false,
        ];
    }

    private function providerResponse(Request $request): mixed
    {
        return match ($request->url()) {
            'https://peer.example.test/.well-known/oauth-protected-resource/mcp' => Http::response([
                'resource' => self::ENDPOINT, 'authorization_servers' => [self::ISSUER], 'scopes_supported' => ['read'],
            ]),
            'https://auth.example.test/.well-known/oauth-authorization-server/tenant' => Http::response($this->metadata()),
            default => null,
        };
    }

    public function test_native_admin_review_callback_and_personal_dispatch_for_two_users(): void
    {
        $owner = $this->user('owner');
        $other = $this->user('other', 'operator');
        $target = $this->target();
        $key = DownstreamOAuthClientDocument::callbackKey((string) $target->getKey(), self::ISSUER);
        $calls = [];
        $auth = [];
        $scopeRequired = false;
        Http::fake(function (Request $request) use ($key, &$calls, &$auth, &$scopeRequired) {
            $metadata = $this->providerResponse($request);
            if ($metadata !== null) {
                self::assertFalse($request->hasHeader('Authorization'));

                return $metadata;
            }
            if ($request->url() === 'https://token.example.test/token?tenant=test') {
                self::assertSame(DownstreamOAuthClientDocument::clientId($key), $request['client_id']);
                self::assertSame(self::ENDPOINT, $request['resource']);
                self::assertSame(DownstreamOAuthClientDocument::redirectUri($key), $request['redirect_uri']);
                $code = $request['code'];
                self::assertSame($auth[$code]['code_challenge'], rtrim(strtr(base64_encode(hash('sha256', $request['code_verifier'], true)), '+/', '-_'), '='));

                return Http::response(['token_type' => 'Bearer', 'access_token' => 'personal-'.$code, 'refresh_token' => 'refresh-'.$code, 'expires_in' => 3600]);
            }
            if ($request->url() === 'https://token.example.test/revoke?tenant=test') {
                self::assertContains($request['token'], ['refresh-alpha', 'personal-alpha']);

                return Http::response('', 200);
            }
            self::assertSame(self::ENDPOINT, $request->url());
            $wire = json_decode($request->body());
            if (! $request->hasHeader('Authorization')) {
                self::assertSame('server/discover', $wire->method);

                return Http::response([], 401, ['WWW-Authenticate' => 'Bearer resource_metadata="https://peer.example.test/.well-known/oauth-protected-resource/mcp", scope="read"']);
            }
            $token = $request->header('Authorization')[0];
            self::assertContains($token, ['Bearer personal-alpha', 'Bearer personal-beta']);
            $calls[] = [$wire->method, $token];
            if ($scopeRequired && $wire->method === 'tools/call') {
                return Http::response([], 403, ['WWW-Authenticate' => 'Bearer error="insufficient_scope", scope="write"']);
            }
            $result = match ($wire->method) {
                'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => (object) ['tools' => (object) []]],
                'tools/list' => ['tools' => [['name' => 'echo', 'inputSchema' => ['type' => 'object']]]],
                'tools/call' => ['content' => [], 'structuredContent' => ['owner' => substr($token, strlen('Bearer personal-')), 'secret' => $token]],
                default => throw new \LogicException('Unexpected test method.'),
            };

            return Http::response(['jsonrpc' => '2.0', 'id' => $wire->id, 'result' => [
                'resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result,
            ]]);
        });
        $base = '/admin/targets/personal-peer';
        $entry = $this->actingAs($owner)->get($base)->assertOk()->assertSee('Discover provider')->assertDontSee('Test connection');
        $this->withCookie(config('session.cookie'), $entry->getCookie(config('session.cookie'))->getValue());
        $discovery = $this->post($base.'/oauth-provider/discover')->assertRedirect();
        $reviewUrl = $discovery->headers->get('Location');
        parse_str((string) parse_url($reviewUrl, PHP_URL_QUERY), $params);
        $this->get($reviewUrl)->assertOk()->assertSee('Review discovered provider')->assertSee('Client ID Metadata Document')->assertDontSee('tenant=test');
        $this->post($base.'/oauth-provider/approve', [
            'review' => $params['review'], 'mode' => 'cimd', 'assertion_audience' => 'endpoint', 'current_password' => self::PASSWORD,
        ])->assertRedirect();
        $profile = DownstreamOAuthProfile::forTarget($target);
        self::assertSame('ready', $profile?->encrypted_profile['state']);
        self::assertSame(0, $target->credentials()->count());
        $this->get('/oauth/targets/callback/'.$key.'/client.json')->assertOk()
            ->assertJsonPath('client_id', DownstreamOAuthClientDocument::clientId($key))->assertJsonPath('token_endpoint_auth_method', 'none');
        $this->get($base)->assertOk()->assertSee('Your connection')->assertSee('Link account');

        foreach ([[$owner, 'alpha'], [$other, 'beta']] as [$actor, $code]) {
            $this->actingAs($actor)->withCookie(config('session.cookie'), Str::random(40));
            $handoff = $this->post($base.'/oauth-account/link')->assertRedirect()->headers->get('Location');
            $handoffPage = $this->get($handoff)->assertOk()->getContent();
            $dom = new \DOMDocument;
            $dom->loadHTML($handoffPage, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
            $href = (new \DOMXPath($dom))->evaluate('string(//a[contains(@href,"consent.example.test/authorize")]/@href)');
            parse_str((string) parse_url($href, PHP_URL_QUERY), $auth[$code]);
            self::assertSame(self::ENDPOINT, $auth[$code]['resource']);
            $callback = '/oauth/targets/callback/'.$key.'?'.http_build_query(['state' => $auth[$code]['state'], 'code' => $code]);
            // Wrong callback route cannot exchange a valid state.
            $wrongKey = str_repeat('0', 64);
            $this->get('/oauth/targets/callback/'.$wrongKey.'?'.http_build_query(['state' => $auth[$code]['state'], 'code' => $code]))->assertRedirect();
            $this->get($callback.'&iss[]=invalid')->assertRedirect();
            $this->get($callback.'&state=ambiguous')->assertRedirect();
            $this->get($callback)->assertRedirect()->assertHeader('Referrer-Policy', 'no-referrer');
            $this->get($base.'/oauth-account')->assertOk()->assertSee('Connected')->assertDontSee('personal-'.$code);
            $this->post($base.'/oauth-account/test')->assertRedirect();
            // Use local operation context here; HTTP/MCP client authority
            // remains separately verified in existing endpoint tests.
            request()->attributes->remove(VerifiedExecutionContext::REQUEST_ATTRIBUTE);
            $result = app(GenericMcpOperations::class)->execute($actor, 'personal-peer', 'echo');
            self::assertTrue($result['ok'], json_encode($result));
            self::assertSame($code, $result['result']->structuredContent->owner);
            self::assertSame('[redacted]', $result['result']->structuredContent->secret);
        }
        self::assertSame(2, $target->credentials()->count());
        self::assertNull(GenericMcpTargetConfig::credential($target));

        $scopeRequired = true;
        $result = app(GenericMcpOperations::class)->execute($other, 'personal-peer', 'echo');
        self::assertSame('oauth_scope_required', $result['error']);
        self::assertSame('unknown', $result['outcome']);
        self::assertFalse($result['retry_safe']);
        self::assertStringContainsString('/oauth-account', $result['account_connection_url']);
        $this->actingAs($other)->get($base.'/oauth-account')->assertOk()->assertSee('Additional permission required')->assertSee('write');
        $this->actingAs($owner)->post($base.'/oauth-account/disconnect', ['confirm_disconnect' => 'yes'])->assertRedirect();
        self::assertFalse(DownstreamOAuthGrantScope::forUser($target, $owner)->credentials(GenericMcpOAuth::PURPOSE)->exists());
        self::assertTrue(DownstreamOAuthGrantScope::forUser($target, $other)->credentials(GenericMcpOAuth::PURPOSE)->exists());
        $this->get($base.'/oauth-account')->assertOk()->assertSee('Not linked');
        self::assertNotEmpty($calls);
        // Withdrawal of Target access must not trap the user's own saved grant.
        // The cleanup-only route cannot send tokens or authorize new operations.
        $other->forceFill(['target_scope_mode' => 'selected'])->save();
        $sent = Http::recorded()->count();
        $this->actingAs($other->fresh())->get($base.'/oauth-account')->assertOk()
            ->assertSee('Local disconnect available')->assertDontSee('Test my connection');
        $this->post($base.'/oauth-account/link')->assertForbidden();
        $this->post($base.'/oauth-account/test')->assertForbidden();
        $response = $this->post($base.'/oauth-account/disconnect', ['confirm_disconnect' => 'yes'])->assertRedirect();
        self::assertSame('/admin', parse_url($response->headers->get('Location'), PHP_URL_PATH));
        self::assertFalse(DownstreamOAuthGrantScope::forUser($target, $other)->credentials(GenericMcpOAuth::PURPOSE)->exists());
        self::assertSame($sent, Http::recorded()->count());
        $this->get($base.'/oauth-account')->assertForbidden();
    }

    public function test_dynamic_registration_is_reused_and_unknown_response_is_not_replayed(): void
    {
        $target = $this->target();
        $oauth = app(GenericMcpOAuth::class);
        $guard = static fn (): bool => true;
        $register = 0;
        $bad = true;
        Http::fake(function (Request $request) use (&$register, &$bad) {
            $metadata = $this->providerResponse($request);
            if ($metadata !== null) {
                return $metadata;
            }
            if ($request->url() === 'https://token.example.test/register?tenant=test') {
                $register++;

                return $bad ? Http::response(['client_id' => 'uncertain'], 201) : Http::response([
                    'client_id' => 'confirmed', 'token_endpoint_auth_method' => 'none',
                    'redirect_uris' => $request['redirect_uris'],
                ], 201);
            }

            return Http::response([], 401);
        });
        $candidate = $oauth->discover($target, $guard);
        foreach (range(1, 2) as $attempt) {
            try {
                $oauth->approve($target, $guard, $candidate, 'dcr', 'none', null, null, 'endpoint');
                self::fail('Unconfirmed registration was accepted.');
            } catch (OutboundRequestException $exception) {
                self::assertSame('oauth_registration_unconfirmed', $exception->reason);
            }
            $candidate = $oauth->discover($target, $guard);
        }
        self::assertSame(1, $register);
        self::assertSame('registration_pending', DownstreamOAuthProfile::forTarget($target)?->encrypted_profile['state']);
        // Explicit recovered preregistration is available without repeating DCR.
        $oauth->approve($target, $guard, $candidate, 'pre_registered', 'none', 'recovered', null, 'endpoint');
        self::assertSame('ready', DownstreamOAuthProfile::forTarget($target)?->encrypted_profile['state']);
        self::assertSame(1, $register);
    }

    public function test_profile_route_change_fences_old_personal_binding(): void
    {
        $target = $this->target();
        $actor = $this->user('owner');
        $oauth = app(GenericMcpOAuth::class);
        $guard = static fn (): bool => true;
        Http::fake(fn (Request $request) => $this->providerResponse($request) ?? Http::response([], 401));
        $candidate = $oauth->discover($target, $guard);
        $oauth->approve($target, $guard, $candidate, 'pre_registered', 'none', 'test-client', null, 'endpoint');
        $binding = $oauth->binding($target, $actor, $guard);
        DB::table('targets')->where('id', $target->getKey())->update(['transport_revision' => 1]);
        try {
            $binding->assertCurrent();
            self::fail('The admitted request must not cross route epochs.');
        } catch (OutboundRequestException $e) {
            self::assertSame('target_changed', $e->reason);
        }
        $fresh = $target->fresh();
        $current = $oauth->binding($fresh, $actor, $guard);
        self::assertSame($binding->bindingHash, $current->bindingHash);
        $current->assertCurrent();
        self::assertTrue(DownstreamOAuthProfile::forTarget($fresh)->matches($fresh, GenericMcpTargetConfig::forTarget($fresh)->binding_id));
    }

    public function test_confirmed_dcr_and_unchanged_preregistered_client_are_reused(): void
    {
        $target = $this->target();
        $oauth = app(GenericMcpOAuth::class);
        $guard = static fn (): bool => true;
        $register = 0;
        Http::fake(function (Request $request) use (&$register) {
            if ($request->url() === 'https://token.example.test/register?tenant=test') {
                $register++;
                self::assertSame('web', $request['application_type']);

                return Http::response(['client_id' => 'dynamic-client', 'token_endpoint_auth_method' => 'none',
                    'redirect_uris' => $request['redirect_uris']], 201);
            }

            return $this->providerResponse($request) ?? Http::response([], 401);
        });
        $oauth->approve($target, $guard, $oauth->discover($target, $guard), 'dcr', 'none', null, null, 'endpoint');
        $profile = DownstreamOAuthProfile::forTarget($target);
        $oauth->approve($target, $guard, $oauth->discover($target, $guard), 'dcr', 'none', null, null, 'endpoint');
        self::assertSame(1, $register);
        self::assertSame($profile->revision, DownstreamOAuthProfile::forTarget($target)->revision);
        self::assertSame('dynamic-client', DownstreamOAuthProfile::forTarget($target)->encrypted_profile['registration']['client_id']);

        $candidate = $oauth->discover($target, $guard);
        $candidate['provider']['token_endpoint_auth_methods_supported'][] = 'client_secret_basic';
        $oauth->approve($target, $guard, $candidate, 'pre_registered', 'client_secret_basic', 'manual-client', 'fixture-secret', 'endpoint');
        $profile = DownstreamOAuthProfile::forTarget($target);
        $candidate = $oauth->discover($target, $guard);
        $candidate['provider']['token_endpoint_auth_methods_supported'][] = 'client_secret_basic';
        $oauth->approve($target, $guard, $candidate, 'pre_registered', 'client_secret_basic', 'manual-client', null, 'endpoint');
        $fresh = DownstreamOAuthProfile::forTarget($target);
        self::assertSame($profile->revision, $fresh->revision);
        self::assertSame('fixture-secret', $fresh->encrypted_profile['registration']['client_secret']);
        self::assertStringNotContainsString('fixture-secret', $fresh->getRawOriginal('encrypted_profile'));

        $candidate = $oauth->discover($target, $guard);
        $candidate['provider']['token_endpoint_auth_methods_supported'][] = 'client_secret_basic';
        $candidate['scopes'] = ['read', 'write'];
        $oauth->approve($target, $guard, $candidate, 'pre_registered', 'client_secret_basic', 'manual-client', null, 'endpoint');
        $changed = DownstreamOAuthProfile::forTarget($target);
        self::assertNotSame($fresh->revision, $changed->revision);
        self::assertSame($fresh->encrypted_profile['grant_binding'], $changed->encrypted_profile['grant_binding']);
    }
}
