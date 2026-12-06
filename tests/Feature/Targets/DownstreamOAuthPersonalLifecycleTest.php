<?php

namespace Tests\Feature\Targets;

use App\Domain\Targets\Target;
use App\Infrastructure\Http\DnsResolver;
use App\Infrastructure\Http\OutboundHttpBudget;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\OutboundTargetPolicy;
use App\Infrastructure\Http\SafeHttpResponse;
use App\Infrastructure\OAuth\DownstreamOAuthBinding;
use App\Infrastructure\OAuth\DownstreamOAuthLifecycle;
use App\Infrastructure\OAuth\DownstreamOAuthProvider;
use App\Infrastructure\OAuth\DownstreamOAuthRegistration;
use App\Infrastructure\OAuth\OAuthBearerChallenge;
use App\Models\User;
use Carbon\CarbonImmutable;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Tests\TestCase;

final class DownstreamOAuthPersonalLifecycleTest extends TestCase
{
    use RefreshDatabase;

    private const ISSUER = 'https://auth.example.test/issuer';

    private const RESOURCE = 'https://peer.example.test/mcp';

    private const CALLBACK = 'https://gateway.example.test/oauth/issuer/callback';

    protected function setUp(): void
    {
        parent::setUp();
        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return ['1.1.1.1'];
            }
        });
        Http::preventStrayRequests();
    }

    private function user(): User
    {
        return User::query()->create([
            'name' => 'OAuth fixture user', 'email' => Str::uuid().'@example.test',
            'password' => 'fixture-password', 'role' => 'operator',
        ]);
    }

    private function target(): Target
    {
        return Target::query()->create([
            'target_id' => 'delegated-peer', 'display_name' => 'Fixture', 'connector_type' => 'generic_mcp',
        ]);
    }

    private function binding(Target $target, User $actor, bool $revoke = true): DownstreamOAuthBinding
    {
        $provider = DownstreamOAuthProvider::fromMetadata(self::ISSUER, [
            'issuer' => self::ISSUER,
            'authorization_endpoint' => 'https://auth.example.test/authorize?tenant=test',
            'token_endpoint' => 'https://auth.example.test/token?tenant=test',
            ...($revoke ? ['revocation_endpoint' => 'https://auth.example.test/revoke?tenant=test'] : []),
            'response_types_supported' => ['code'],
            'code_challenge_methods_supported' => ['S256'],
            'grant_types_supported' => ['authorization_code', 'refresh_token'],
            'token_endpoint_auth_methods_supported' => ['client_secret_basic'],
            'revocation_endpoint_auth_methods_supported' => ['client_secret_basic'],
            'authorization_response_iss_parameter_supported' => true,
        ], app(OutboundTargetPolicy::class));
        $registration = DownstreamOAuthRegistration::preRegistered($provider, 'fixture:client', self::CALLBACK,
            'client_secret_basic', 'fixture+secret');

        return new DownstreamOAuthBinding($target, $actor, 'delegated_oauth', self::RESOURCE,
            hash('sha256', 'fixture-binding'), $provider, $registration, null,
            new OutboundHttpBudget(5, 15, 1048576), static fn () => null);
    }

    /** @return array<string,string> */
    private function start(DownstreamOAuthBinding $binding, string $session, bool $supersede = false): array
    {
        $url = app(DownstreamOAuthLifecycle::class)->start($binding, $session, ['read'], 600, $supersede);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $params);
        self::assertSame('test', $params['tenant']);
        self::assertSame(self::RESOURCE, $params['resource']);
        self::assertSame('S256', $params['code_challenge_method']);

        return $params;
    }

    public function test_two_users_link_refresh_and_disconnect_independently_without_remote_replay(): void
    {
        $target = $this->target();
        $a = $this->binding($target, $this->user());
        $b = $this->binding($target, $this->user());
        $lifecycle = app(DownstreamOAuthLifecycle::class);
        $pa = $this->start($a, 'session-a');
        $pb = $this->start($b, 'session-b');
        $calls = [];
        Http::fake(function (Request $request) use (&$calls, $pa, $pb) {
            self::assertTrue($request->hasHeader('Authorization', 'Basic '.base64_encode('fixture%3Aclient:fixture%2Bsecret')));
            $calls[] = $request->url();
            if (str_contains($request->url(), '/revoke?')) {
                self::assertContains($request['token'], ['refresh-a', 'access-a-rotated']);

                return Http::response('', 200);
            }
            self::assertSame(self::RESOURCE, $request['resource']);
            if ($request['grant_type'] === 'refresh_token') {
                self::assertSame('refresh-a', $request['refresh_token']);

                return Http::response(['token_type' => 'Bearer', 'access_token' => 'access-a-rotated', 'expires_in' => 3600]);
            }
            $isA = $request['code'] === 'code-a';
            $challenge = rtrim(strtr(base64_encode(hash('sha256', $request['code_verifier'], true)), '+/', '-_'), '=');
            self::assertSame($isA ? $pa['code_challenge'] : $pb['code_challenge'], $challenge);
            self::assertSame(self::CALLBACK, $request['redirect_uri']);

            return Http::response([
                'token_type' => 'bearer', 'access_token' => $isA ? 'access-a' : 'access-b',
                'refresh_token' => $isA ? 'refresh-a' : 'refresh-b', 'expires_in' => $isA ? 0 : 3600,
            ]);
        });
        foreach ([
            [$b, $pa['state'], 'session-b', self::ISSUER],
            [$a, $pa['state'], 'wrong-session', self::ISSUER],
            [$a, $pa['state'], 'session-a', 'https://other.example.test'],
            [$a, $pa['state'], 'session-a', null],
        ] as [$binding, $state, $session, $issuer]) {
            try {
                $lifecycle->complete($binding, $state, $session, self::CALLBACK, 'code-a', $issuer, null);
                self::fail('Mismatched callback was accepted.');
            } catch (OutboundRequestException $exception) {
                self::assertSame('invalid_state', $exception->reason);
            }
        }
        Http::assertNothingSent();
        $lifecycle->complete($a, $pa['state'], 'session-a', self::CALLBACK, 'code-a', self::ISSUER, null);
        $lifecycle->complete($b, $pb['state'], 'session-b', self::CALLBACK, 'code-b', self::ISSUER, null);
        $grantB = $lifecycle->ready($b);
        self::assertSame('access-b', $grantB->tokens->accessToken());
        $grantA = $lifecycle->ready($a);
        self::assertSame('access-a-rotated', $grantA->tokens->accessToken());
        self::assertSame('refresh-a', $grantA->tokens->refreshToken());
        self::assertSame(2, $grantA->generation);
        self::assertSame(1, $grantB->generation);
        self::assertSame('revoked', $lifecycle->disconnect($a));
        self::assertNull($lifecycle->current($a));
        self::assertSame($grantB->credential->dispatchFingerprint(), $lifecycle->ready($b)->credential->dispatchFingerprint());
        self::assertCount(5, $calls);
        try {
            $lifecycle->complete($a, $pa['state'], 'session-a', self::CALLBACK, 'code-a', self::ISSUER, null);
            self::fail('Consumed callback replayed.');
        } catch (OutboundRequestException $exception) {
            self::assertSame('invalid_state', $exception->reason);
        }
        Http::assertSentCount(5);
    }

    public function test_malformed_token_response_is_uncertain_and_never_reopens_consumed_callback(): void
    {
        $binding = $this->binding($this->target(), $this->user(), false);
        $lifecycle = app(DownstreamOAuthLifecycle::class);
        $params = $this->start($binding, 'fixture');
        Http::fake(['*' => Http::response(['token_type' => 'Bearer', 'access_token' => 'access-one', 'scope' => "read\nwrite"])]);
        try {
            $lifecycle->complete($binding, $params['state'], 'fixture', self::CALLBACK, 'code', self::ISSUER, null);
            self::fail('Invalid token response accepted.');
        } catch (OutboundRequestException $exception) {
            self::assertFalse($exception->preDispatch);
            self::assertNotNull($binding->scope->flows()->sole()->consumed_at);
        }
        try {
            $lifecycle->complete($binding, $params['state'], 'fixture', self::CALLBACK, 'code', self::ISSUER, null);
            self::fail('An uncertain consumed callback was replayed.');
        } catch (OutboundRequestException $exception) {
            self::assertSame('invalid_state', $exception->reason);
        }
        Http::assertSentCount(1);
        $new = $this->start($binding, 'fixture', true);
        self::assertNotSame($params['state'], $new['state']);
        self::assertNull($binding->scope->flows()->sole()->consumed_at);
    }

    public function test_optional_expiry_refresh_and_revocation_and_scope_challenge_are_truthful(): void
    {
        $binding = $this->binding($this->target(), $this->user(), false);
        $lifecycle = app(DownstreamOAuthLifecycle::class);
        $params = $this->start($binding, 'fixture');
        Http::fake(['*' => Http::response(['token_type' => 'Bearer', 'access_token' => 'access-one'])]);
        $lifecycle->complete($binding, $params['state'], 'fixture', self::CALLBACK, 'code', self::ISSUER, null);
        $grant = $lifecycle->ready($binding);
        self::assertNull($grant->tokens->accessExpiresAt);
        self::assertNull($grant->tokens->refreshToken());
        self::assertTrue($grant->tokens->accessUsable(CarbonImmutable::now()));
        $challenge = OAuthBearerChallenge::fromResponse(new SafeHttpResponse(403, [
            'WWW-Authenticate' => ['Bearer error="insufficient_scope", scope="write"'],
        ], ''));
        self::assertNotNull($challenge);
        $lifecycle->observeChallenge($binding, $grant, $challenge);
        self::assertSame(['write'], $lifecycle->current($binding)?->requiredScopes);
        self::assertSame([], $grant->requiredScopes);
        try {
            $lifecycle->assertGrant($binding, $grant);
            self::fail('A superseded dispatch snapshot acquired new material.');
        } catch (OutboundRequestException $exception) {
            self::assertSame('oauth_grant_changed', $exception->reason);
        }
        self::assertSame('local_only', $lifecycle->disconnect($binding));
        self::assertNull($lifecycle->current($binding));
        Http::assertSentCount(1);
    }

    public function test_scope_details_unknown_survives_refresh_without_preventing_valid_operations(): void
    {
        $binding = $this->binding($this->target(), $this->user(), false);
        $lifecycle = app(DownstreamOAuthLifecycle::class);
        $params = $this->start($binding, 'fixture');
        Http::fake(function (Request $request) {
            return $request['grant_type'] === 'refresh_token'
                ? Http::response(['token_type' => 'Bearer', 'access_token' => 'access-new', 'expires_in' => 3600])
                : Http::response(['token_type' => 'Bearer', 'access_token' => 'access-old', 'refresh_token' => 'refresh-old', 'expires_in' => 3600, 'scope' => 'read']);
        });
        $lifecycle->complete($binding, $params['state'], 'fixture', self::CALLBACK, 'code', self::ISSUER, null);
        $unknown = OAuthBearerChallenge::fromResponse(new SafeHttpResponse(403, ['WWW-Authenticate' => ['Bearer error="insufficient_scope"']], ''));
        $invalid = OAuthBearerChallenge::fromResponse(new SafeHttpResponse(401, ['WWW-Authenticate' => ['Bearer error="invalid_token"']], ''));
        self::assertNotNull($unknown);
        self::assertNotNull($invalid);
        $lifecycle->observeChallenge($binding, $lifecycle->ready($binding), $unknown);
        $grant = $lifecycle->ready($binding);
        self::assertTrue($grant->scopeDetailsUnknown);
        self::assertSame('access-old', $grant->tokens->accessToken());
        $lifecycle->observeChallenge($binding, $grant, $invalid);
        $refreshed = $lifecycle->ready($binding);
        self::assertSame('access-new', $refreshed->tokens->accessToken());
        self::assertTrue($refreshed->scopeDetailsUnknown);
        self::assertTrue($lifecycle->current($binding)->scopeDetailsUnknown);
        self::assertSame(['read'], $refreshed->tokens->scopes);
        Http::assertSentCount(2);
    }

    public function test_uncertain_refresh_is_not_automatically_replayed_and_other_user_stays_linked(): void
    {
        $target = $this->target();
        $a = $this->binding($target, $this->user(), false);
        $b = $this->binding($target, $this->user(), false);
        $lifecycle = app(DownstreamOAuthLifecycle::class);
        $pa = $this->start($a, 'a');
        $pb = $this->start($b, 'b');
        Http::fake(function (Request $request) {
            if ($request['grant_type'] === 'refresh_token') {
                return Http::response(['error' => 'temporarily_unavailable'], 503);
            }
            $isA = $request['code'] === 'a';

            return Http::response([
                'token_type' => 'Bearer', 'access_token' => $isA ? 'access-a' : 'access-b',
                'refresh_token' => $isA ? 'refresh-a' : 'refresh-b', 'expires_in' => $isA ? 0 : 3600,
            ]);
        });
        $lifecycle->complete($a, $pa['state'], 'a', self::CALLBACK, 'a', self::ISSUER, null);
        $lifecycle->complete($b, $pb['state'], 'b', self::CALLBACK, 'b', self::ISSUER, null);
        foreach (['oauth_token_exchange_unconfirmed', 'oauth_refresh_pending'] as $reason) {
            try {
                $lifecycle->ready($a);
                self::fail('An uncertain refresh was treated as usable.');
            } catch (OutboundRequestException $exception) {
                self::assertSame($reason, $exception->reason);
            }
        }
        $intent = $a->scope->refreshIntents()->sole();
        self::assertNull($intent->request_timeout_seconds);
        // Older personal claims may carry a numeric snapshot. Neither a
        // NULL nor a legacy value permits timed replay or a second exchange.
        $a->scope->refreshIntents()->where('id', $intent->id)->update(['request_timeout_seconds' => 15]);
        try {
            $lifecycle->ready($a);
            self::fail('A legacy personal refresh snapshot cannot authorize replay.');
        } catch (OutboundRequestException $exception) {
            self::assertSame('oauth_refresh_pending', $exception->reason);
        }
        self::assertSame($intent->id, $a->scope->refreshIntents()->sole()->id);
        self::assertFalse($b->scope->refreshIntents()->exists());
        self::assertSame('access-b', $lifecycle->ready($b)->tokens->accessToken());
        self::assertSame('local_only', $lifecycle->disconnect($a));
        self::assertFalse($a->scope->refreshIntents()->exists());
        self::assertNull($lifecycle->current($a));
        self::assertSame('access-b', $lifecycle->ready($b)->tokens->accessToken());
        Http::assertSentCount(3);
    }
}
