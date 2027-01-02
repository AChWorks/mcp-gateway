<?php

namespace Tests\Feature\Mcp;

use App\Application\Access\VerifiedExecutionContext;
use App\Application\Discovery\CapabilityDiscovery;
use App\Application\Targets\GenericMcpOperations;
use App\Application\Targets\TargetTransportBinding;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpOAuth;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetAdapter;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetConfig;
use App\Infrastructure\Connectors\Relay\ConnectionRelay;
use App\Infrastructure\Http\DnsResolver;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\SafeHttpResponse;
use App\Infrastructure\OAuth\DownstreamOAuthClientDocument;
use App\Infrastructure\OAuth\DownstreamOAuthGrantScope;
use App\Infrastructure\OAuth\DownstreamOAuthLifecycle;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use App\Infrastructure\OAuth\OAuthBearerChallenge;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\TestCase;

final class GenericMcpUserOAuthTest extends TestCase
{
    use RefreshDatabase;

    private const ENDPOINT = 'https://peer.example.test/mcp';

    private string $endpoint = self::ENDPOINT;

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
            'mcp_endpoint_url' => $this->endpoint, 'mcp_auth_mode' => 'user_oauth',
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
                'resource' => $this->endpoint, 'authorization_servers' => [self::ISSUER], 'scopes_supported' => ['read'],
            ]),
            'https://auth.example.test/.well-known/oauth-authorization-server/tenant' => Http::response($this->metadata()),
            default => null,
        };
    }

    #[TestWith(['https://peer.example.test/mcp'])]
    #[TestWith(['https://peer.example.test/mcp?tenant=a%2fb&tag=one&tag=two'])]
    public function test_native_admin_review_callback_and_personal_dispatch_for_two_users(string $endpoint): void
    {
        $this->endpoint = $endpoint;
        $owner = $this->user('owner');
        $other = $this->user('other', 'operator');
        $target = $this->target();
        $key = DownstreamOAuthClientDocument::callbackKey((string) $target->getKey(), self::ISSUER);
        $calls = [];
        $auth = [];
        $scopeRequired = false;
        $refreshCalls = 0;
        Http::fake(function (Request $request) use ($key, &$calls, &$auth, &$scopeRequired, &$refreshCalls) {
            $metadata = $this->providerResponse($request);
            if ($metadata !== null) {
                self::assertFalse($request->hasHeader('Authorization'));

                return $metadata;
            }
            if ($request->url() === 'https://token.example.test/token?tenant=test') {
                self::assertSame(DownstreamOAuthClientDocument::clientId($key), $request['client_id']);
                self::assertSame($this->endpoint, $request['resource']);
                if ($request['grant_type'] === 'refresh_token') {
                    $refreshCalls++;
                    self::assertSame('refresh-alpha', $request['refresh_token']);

                    return Http::response(['token_type' => 'Bearer', 'access_token' => 'personal-alpha',
                        'refresh_token' => 'refresh-alpha-rotated', 'expires_in' => 3600]);
                }
                self::assertSame('authorization_code', $request['grant_type']);
                self::assertSame(DownstreamOAuthClientDocument::redirectUri($key), $request['redirect_uri']);
                $code = $request['code'];
                self::assertSame($auth[$code]['code_challenge'], rtrim(strtr(base64_encode(hash('sha256', $request['code_verifier'], true)), '+/', '-_'), '='));

                return Http::response(['token_type' => 'Bearer',
                    'access_token' => $code === 'alpha' ? 'expired-alpha' : 'personal-'.$code,
                    'refresh_token' => 'refresh-'.$code, 'expires_in' => $code === 'alpha' ? 0 : 3600]);
            }
            if ($request->url() === 'https://token.example.test/revoke?tenant=test') {
                self::assertContains($request['token'], ['refresh-alpha-rotated', 'personal-alpha']);

                return Http::response('', 200);
            }
            self::assertSame($this->endpoint, $request->url());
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
            self::assertSame($this->endpoint, $auth[$code]['resource']);
            $callback = '/oauth/targets/callback/'.$key.'?'.http_build_query(['state' => $auth[$code]['state'], 'code' => $code]);
            // Wrong callback route cannot exchange a valid state.
            $wrongKey = str_repeat('0', 64);
            $this->get('/oauth/targets/callback/'.$wrongKey.'?'.http_build_query(['state' => $auth[$code]['state'], 'code' => $code]))->assertRedirect();
            $this->get($callback.'&iss[]=invalid')->assertRedirect();
            $this->get($callback.'&state=ambiguous')->assertRedirect();
            $this->get($callback)->assertRedirect()->assertHeader('Referrer-Policy', 'no-referrer');
            $this->get($base.'/oauth-account')->assertOk()
                ->assertSee($code === 'alpha' ? 'Refresh available' : 'Connected')
                ->assertDontSee('personal-'.$code)->assertDontSee('expired-alpha');
            $this->post($base.'/oauth-account/test')->assertRedirect()->assertSessionHas('status');
            $this->get($base.'/oauth-account')->assertOk()->assertSee('Connected')->assertDontSee('personal-'.$code);
            // Use local operation context here; HTTP/MCP client authority
            // remains separately verified in existing endpoint tests.
            request()->attributes->remove(VerifiedExecutionContext::REQUEST_ATTRIBUTE);
            $result = app(GenericMcpOperations::class)->execute($actor, 'personal-peer', 'echo');
            self::assertTrue($result['ok'], json_encode($result));
            self::assertSame($code, $result['result']->structuredContent->owner);
            self::assertSame('[redacted]', $result['result']->structuredContent->secret);
        }
        self::assertSame(1, $refreshCalls);
        self::assertSame(2, $target->credentials()->count());
        self::assertNull(GenericMcpTargetConfig::credential($target));
        $discovery = app(CapabilityDiscovery::class);
        foreach ([$owner, $other] as $actor) {
            $page = $discovery->discover($actor, 'operations', targetId: 'personal-peer');
            self::assertTrue($page['coverage_complete']);
            self::assertSame(['echo'], array_column($page['items'], 'name'));
            self::assertTrue($discovery->detail($actor, 'personal-peer', $page['items'][0]['identity'])['ok']);
        }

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
        request()->attributes->remove(VerifiedExecutionContext::REQUEST_ATTRIBUTE);
        $unlinked = $discovery->discover($owner, 'operations', targetId: 'personal-peer');
        self::assertFalse($unlinked['coverage_complete']);
        self::assertSame('oauth_link_required', $unlinked['coverage'][0]['status']);
        self::assertStringContainsString('/oauth-account', $unlinked['coverage'][0]['evidence']['account_connection_url']);
        self::assertNotEmpty($unlinked['coverage'][0]['evidence']['next_step']);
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

    #[TestWith(['http://peer.example.test:4040', true])]
    #[TestWith(['https://peer.example.test:4040', false])]
    public function test_explicit_mcp_origin_spans_resource_discovery_approval_and_exchange(string $origin, bool $verifyTls): void
    {
        $this->endpoint = $origin.'/manage/mcp';
        $target = app(GenericMcpTargetAdapter::class)->register([
            'target_id' => 'web-peer', 'display_name' => 'Web MCP', 'mcp_verify_tls' => $verifyTls,
            'mcp_endpoint_url' => $this->endpoint, 'mcp_auth_mode' => 'user_oauth',
        ]);
        $actor = $this->user('web-owner');
        $guard = static fn (): bool => true;
        Http::fake(function (Request $request, array $options) use ($origin, $verifyTls) {
            self::assertSame($verifyTls, $options['verify']);

            return match ($request->url()) {
                $this->endpoint => Http::response([], 401, ['WWW-Authenticate' => 'Bearer resource_metadata="'.$origin.'/metadata"']),
                $origin.'/metadata' => Http::response(['resource' => $this->endpoint, 'authorization_servers' => [$origin]]),
                $origin.'/.well-known/oauth-authorization-server' => Http::response([
                    ...$this->metadata(), 'issuer' => $origin, 'authorization_endpoint' => $origin.'/authorize',
                    'token_endpoint' => $origin.'/token', 'revocation_endpoint' => $origin.'/revoke',
                ]),
                $origin.'/token' => Http::response(['token_type' => 'Bearer', 'access_token' => 'issued-token', 'expires_in' => 3600]),
            };
        });
        $oauth = app(GenericMcpOAuth::class);
        $oauth->approve($target, $guard, $oauth->discover($target, $guard), 'pre_registered', 'none', 'web-client', null, 'endpoint');
        $target->refresh();
        $url = $oauth->link($target, $actor, $guard, 'web-session');
        self::assertStringStartsWith($origin.'/authorize?', $url);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $params);
        $binding = $oauth->binding($target, $actor, $guard);
        $lifecycle = app(DownstreamOAuthLifecycle::class);
        $lifecycle->complete($binding, $params['state'], 'web-session', $binding->registration->redirectUri, 'test-code', null, null);
        self::assertSame('issued-token', $lifecycle->current($binding)->tokens->accessToken());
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

    public function test_material_route_round_trips_never_resurrect_either_users_grant(): void
    {
        $target = $this->target();
        $users = [$this->user('route-owner'), $this->user('route-other', 'operator')];
        $oauth = app(GenericMcpOAuth::class);
        $lifecycle = app(DownstreamOAuthLifecycle::class);
        $routes = app(TargetTransportBinding::class);
        $guard = static fn (): bool => true;
        foreach (['a', 'b'] as $name) {
            $relay = ConnectionRelay::query()->create([
                'relay_id' => 'fixture-'.$name, 'display_name' => 'Fixture '.$name,
                'control_host' => '1.1.1.1', 'control_port' => 22, 'control_user' => 'fixture',
                'control_host_key' => 'ssh-ed25519 '.base64_encode(pack('N', 11).'ssh-ed25519'.pack('N', 32).str_repeat($name, 32)),
                'local_socks_port' => $name === 'a' ? 46081 : 46082,
            ]);
            DB::table('connection_relays')->where('id', $relay->id)->update(['enabled' => true]);
        }
        $change = static function (?string $next) use ($target, $routes): void {
            $target->refresh();
            self::assertTrue($routes->change($target, $routes->revision($target), $next));
            $target->refresh();
        };
        $approve = static function () use ($target, $oauth, $guard): void {
            $oauth->approve($target, $guard, $oauth->discover($target, $guard), 'pre_registered', 'none', 'fixture-client', null, 'endpoint');
            $target->refresh();
        };
        $duringRefresh = null;
        Http::fake(function (Request $request) use (&$duringRefresh) {
            if (str_contains($request->url(), '/token?')) {
                if ($request['grant_type'] === 'refresh_token') {
                    self::assertNotNull($duringRefresh);
                    $duringRefresh();

                    return Http::response(['token_type' => 'Bearer', 'access_token' => 'stale-rotated', 'expires_in' => 3600]);
                }

                return Http::response(['token_type' => 'Bearer', 'access_token' => 'fixture-'.$request['code'], 'refresh_token' => 'fixture-refresh-'.$request['code'], 'expires_in' => 3600]);
            }

            return $this->providerResponse($request) ?? Http::response([], 401);
        });
        foreach ([[null, 'fixture-a'], ['fixture-a', 'fixture-b']] as [$start, $alternate]) {
            if ($start !== null) {
                $change($start);
            }
            $approve();
            $bindings = [];
            $pending = [];
            foreach ($users as $i => $user) {
                parse_str((string) parse_url($oauth->link($target, $user, $guard, 'session-'.$i), PHP_URL_QUERY), $params);
                $binding = $oauth->binding($target, $user, $guard);
                $lifecycle->complete($binding, $params['state'], 'session-'.$i, $binding->registration->redirectUri, 'code-'.$i, null, null);
                self::assertSame('fixture-code-'.$i, $lifecycle->ready($binding)->tokens->accessToken());
                $bindings[] = $oauth->binding($target->fresh(), $user, $guard);
                parse_str((string) parse_url($oauth->link($target, $user, $guard, 'session-'.$i), PHP_URL_QUERY), $pending[$i]);
            }
            $oldProfile = DownstreamOAuthProfile::forTarget($target);
            if ($start !== null) {
                foreach ([false, true] as $enabled) {
                    DB::transaction(function () use ($target, $routes, $enabled): void {
                        $locked = Target::query()->whereKey($target->id)->lockForUpdate()->firstOrFail();
                        DB::table('connection_relays')->where('id', $locked->relay_record_id)->update(['enabled' => $enabled]);
                        $routes->changeBoundTargetAvailability($locked, $enabled);
                    });
                    $target->refresh();
                }
                foreach ($users as $i => $user) {
                    $freshBinding = $oauth->binding($target, $user, $guard);
                    self::assertSame($bindings[$i]->bindingHash, $freshBinding->bindingHash);
                    self::assertSame('fixture-code-'.$i, $lifecycle->ready($freshBinding)->tokens->accessToken());
                }
            }
            // Complete a remote refresh after a material round trip. The
            // historical response must not overwrite even retained custody.
            $refreshBinding = $oauth->binding($target->fresh(), $users[0], $guard);
            $invalid = OAuthBearerChallenge::fromResponse(new SafeHttpResponse(401, ['WWW-Authenticate' => ['Bearer error="invalid_token"']], ''));
            self::assertNotNull($invalid);
            $lifecycle->observeChallenge($refreshBinding, $lifecycle->ready($refreshBinding), $invalid);
            $cipher = $refreshBinding->scope->credentials(GenericMcpOAuth::PURPOSE)->sole()->encrypted_payload;
            $duringRefresh = static function () use ($change, $alternate, $start): void {
                $change($alternate);
                $change($start);
            };
            try {
                $lifecycle->ready($refreshBinding);
                self::fail('A historical refresh response was adopted.');
            } catch (OutboundRequestException $error) {
                self::assertSame('target_changed', $error->reason);
            }
            self::assertSame($cipher, $refreshBinding->scope->credentials(GenericMcpOAuth::PURPOSE)->sole()->encrypted_payload);
            self::assertTrue($refreshBinding->scope->refreshIntents()->exists());
            self::assertFalse(DownstreamOAuthProfile::forTarget($target)->matches($target, GenericMcpTargetConfig::forTarget($target)->binding_id));
            foreach ($users as $user) {
                self::assertSame('provider_unavailable', $oauth->status($target, $user, $guard)['state']);
            }
            $approve();
            $fresh = DownstreamOAuthProfile::forTarget($target);
            self::assertSame($oldProfile->encrypted_profile['registration'], $fresh->encrypted_profile['registration']);
            self::assertNotSame($oldProfile->encrypted_profile['grant_binding'], $fresh->encrypted_profile['grant_binding']);
            $sent = Http::recorded()->count();
            foreach ($users as $i => $user) {
                $binding = $oauth->binding($target, $user, $guard);
                self::assertNull($lifecycle->current($binding));
                self::assertSame('reconnect_required', $oauth->status($target, $user, $guard)['state']);
                foreach ([
                    fn () => $bindings[$i]->assertCurrent(),
                    fn () => $lifecycle->ready($binding),
                    fn () => $lifecycle->complete($binding, $pending[$i]['state'], 'session-'.$i, $binding->registration->redirectUri, 'stale-code', null, null),
                ] as $index => $operation) {
                    try {
                        $operation();
                        self::fail('Historical OAuth authority was accepted.');
                    } catch (OutboundRequestException $error) {
                        self::assertSame(['target_changed', 'oauth_link_required', 'invalid_state'][$index], $error->reason);
                    }
                }
            }
            self::assertSame($sent, Http::recorded()->count());
        }
    }

    public function test_unknown_scope_challenge_has_recovery_state_without_disabling_current_access(): void
    {
        $target = $this->target();
        $users = [$this->user('scope-owner'), $this->user('scope-other', 'operator')];
        $oauth = app(GenericMcpOAuth::class);
        $lifecycle = app(DownstreamOAuthLifecycle::class);
        $guard = static fn (): bool => true;
        Http::fake(function (Request $request) {
            if (str_contains($request->url(), '/token?')) {
                return Http::response(['token_type' => 'Bearer', 'access_token' => 'fixture-access', 'refresh_token' => 'fixture-refresh', 'expires_in' => 3600, 'scope' => 'read']);
            }

            return $this->providerResponse($request) ?? Http::response([], 401);
        });
        $oauth->approve($target, $guard, $oauth->discover($target, $guard), 'pre_registered', 'none', 'fixture-client', null, 'endpoint');
        $target->refresh();
        foreach ($users as $i => $user) {
            parse_str((string) parse_url($oauth->link($target, $user, $guard, 'scope-session-'.$i), PHP_URL_QUERY), $params);
            $binding = $oauth->binding($target, $user, $guard);
            $lifecycle->complete($binding, $params['state'], 'scope-session-'.$i, $binding->registration->redirectUri, 'code-'.$i, null, null);
        }
        $binding = $oauth->binding($target, $users[0], $guard);
        $other = $oauth->binding($target, $users[1], $guard);
        $otherFingerprint = $lifecycle->ready($other)->credential->dispatchFingerprint();
        $sent = Http::recorded()->count();
        $challenge = OAuthBearerChallenge::fromResponse(new SafeHttpResponse(403, ['WWW-Authenticate' => ['Bearer error="insufficient_scope"']], ''));
        self::assertNotNull($challenge);
        $lifecycle->observeChallenge($binding, $lifecycle->ready($binding), $challenge);
        $grant = $lifecycle->ready($binding);
        self::assertTrue($grant->scopeDetailsUnknown);
        self::assertSame([], $grant->requiredScopes);
        self::assertSame(['read'], $grant->tokens->scopes);
        self::assertSame(['read'], $grant->requestedScopes);
        self::assertSame('additional_scope', $oauth->status($target, $users[0], $guard)['state']);
        self::assertSame('connected', $oauth->status($target, $users[1], $guard)['state']);
        self::assertSame($otherFingerprint, $lifecycle->ready($other)->credential->dispatchFingerprint());
        self::assertSame($sent, Http::recorded()->count());
        $this->actingAs($users[0])->get('/admin/targets/personal-peer/oauth-account')->assertOk()
            ->assertSee('Additional permission required')->assertSee('did not specify all required permissions');
        parse_str((string) parse_url($oauth->link($target, $users[0], $guard, 'scope-session-0'), PHP_URL_QUERY), $params);
        self::assertSame('read', $params['scope']);
        $lifecycle->complete($binding, $params['state'], 'scope-session-0', $binding->registration->redirectUri, 'code-new', null, null);
        self::assertFalse($lifecycle->ready($binding)->scopeDetailsUnknown);
        self::assertSame('connected', $oauth->status($target, $users[0], $guard)['state']);
        self::assertSame($otherFingerprint, $lifecycle->ready($other)->credential->dispatchFingerprint());
    }

    public function test_explicit_alternative_issuer_review_does_not_replace_authority_until_approval(): void
    {
        $target = $this->target();
        $users = [$this->user('issuer-owner'), $this->user('issuer-other', 'operator')];
        $oauth = app(GenericMcpOAuth::class);
        $lifecycle = app(DownstreamOAuthLifecycle::class);
        $guard = static fn (): bool => true;
        $alternate = 'https://auth.example.test/alternative';
        Http::fake(function (Request $request) use ($alternate) {
            if (str_contains($request->url(), '/oauth-protected-resource/')) {
                return Http::response(['resource' => self::ENDPOINT, 'authorization_servers' => [self::ISSUER, $alternate], 'scopes_supported' => ['read']]);
            }
            if (str_ends_with($request->url(), '/oauth-authorization-server/alternative')) {
                return Http::response([...$this->metadata(), 'issuer' => $alternate,
                    'authorization_endpoint' => 'https://auth.example.test/alternative/authorize',
                    'token_endpoint' => 'https://auth.example.test/alternative/token']);
            }
            if (str_contains($request->url(), '/token?')) {
                return Http::response(['token_type' => 'Bearer', 'access_token' => 'fixture-'.$request['code'], 'expires_in' => 3600]);
            }

            return $this->providerResponse($request) ?? Http::response([], 401);
        });
        $initial = $oauth->discover($target, $guard);
        self::assertSame([self::ISSUER, $alternate], $initial['issuers']);
        self::assertArrayNotHasKey('provider', $initial);
        $oauth->approve($target, $guard, $oauth->discover($target, $guard, self::ISSUER), 'cimd', 'none', null, null, 'endpoint');
        $target->refresh();
        foreach ($users as $i => $user) {
            parse_str((string) parse_url($oauth->link($target, $user, $guard, 'issuer-session-'.$i), PHP_URL_QUERY), $params);
            $binding = $oauth->binding($target, $user, $guard);
            $lifecycle->complete($binding, $params['state'], 'issuer-session-'.$i, $binding->registration->redirectUri, 'code-'.$i, null, null);
        }
        $old = DownstreamOAuthProfile::forTarget($target);
        self::assertSame(self::ISSUER, $oauth->discover($target, $guard)['issuer']);
        $candidate = $oauth->discover($target, $guard, $alternate);
        self::assertSame($alternate, $candidate['issuer']);
        self::assertSame($old->revision, DownstreamOAuthProfile::forTarget($target)->revision);
        foreach ($users as $i => $user) {
            self::assertSame('fixture-code-'.$i, $lifecycle->ready($oauth->binding($target, $user, $guard))->tokens->accessToken());
        }
        $oauth->approve($target, $guard, $candidate, 'cimd', 'none', null, null, 'endpoint');
        $target->refresh();
        $current = DownstreamOAuthProfile::forTarget($target);
        self::assertNotSame($old->encrypted_profile['grant_binding'], $current->encrypted_profile['grant_binding']);
        self::assertNotSame($old->callback_key, $current->callback_key);
        foreach ($users as $user) {
            self::assertNull($lifecycle->current($oauth->binding($target, $user, $guard)));
            self::assertSame('reconnect_required', $oauth->status($target, $user, $guard)['state']);
        }
        Http::assertNotSent(static fn (Request $request): bool => str_contains($request->url(), '/alternative/token'));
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
