<?php

namespace Tests\Feature\Targets;

use App\Infrastructure\Http\DnsResolver;
use App\Infrastructure\Http\OAuthEndpoint;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\OutboundTargetPolicy;
use App\Infrastructure\Http\SafeHttpClient;
use App\Infrastructure\Http\SafeHttpResponse;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use App\Infrastructure\OAuth\DownstreamOAuthDiscovery;
use App\Infrastructure\OAuth\DownstreamOAuthProvider;
use App\Infrastructure\OAuth\OAuthBearerChallenge;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

final class DownstreamOAuthDiscoveryTest extends TestCase
{
    use RefreshDatabase;

    private const ENDPOINT = 'https://peer.example.test/mcp';

    private const ISSUER = 'https://login.example.test/tenant';

    protected function setUp(): void
    {
        parent::setUp();
        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return $host === 'private.example.test' ? ['127.0.0.1'] : ['1.1.1.1'];
            }
        });
        Http::preventStrayRequests();
    }

    /** @return array<string,mixed> */
    private function providerMetadata(): array
    {
        return [
            'issuer' => self::ISSUER,
            'authorization_endpoint' => 'https://auth.example.test/authorize?tenant=a%2Fb',
            'token_endpoint' => 'https://token.example.test/exchange?tenant=a%2Fb&mode=full',
            'response_types_supported' => ['code'],
            'code_challenge_methods_supported' => ['S256'],
            'client_id_metadata_document_supported' => true,
            'token_endpoint_auth_methods_supported' => ['none'],
            'authorization_response_iss_parameter_supported' => true,
        ];
    }

    public function test_challenge_and_metadata_select_exact_provider_without_requesting_unused_issuers(): void
    {
        $calls = [];
        $guardCalls = 0;
        $guard = static function () use (&$guardCalls): void {
            $guardCalls++;
        };
        Http::fake(function (Request $request) use (&$calls) {
            self::assertFalse($request->hasHeader('Authorization'));
            $calls[] = $request->url();

            return match ($request->url()) {
                'https://meta.example.test/resource?tenant=a%2Fb' => Http::response([
                    'resource' => self::ENDPOINT,
                    'authorization_servers' => [self::ISSUER, 'https://private.example.test/other'],
                    'scopes_supported' => ['read', 'admin'],
                ]),
                'https://login.example.test/.well-known/oauth-authorization-server/tenant' => Http::response([], 404),
                'https://login.example.test/.well-known/openid-configuration/tenant' => Http::response([], 404),
                'https://login.example.test/tenant/.well-known/openid-configuration' => Http::response($this->providerMetadata()),
                default => throw new \LogicException('Unexpected fixture request.'),
            };
        });
        $discovery = app(DownstreamOAuthDiscovery::class);
        $challenge = new SafeHttpResponse(401, [
            'WWW-Authenticate' => ['Basic realm="example, ignored", Bearer realm="fixture, scope=admin", resource_metadata="https://meta.example.test/resource?tenant=a%2Fb", scope="read write"'],
        ], '');
        $resource = $discovery->resource(self::ENDPOINT, $challenge, $guard);
        self::assertSame(['read', 'write'], $resource->scopes);
        self::assertSame(self::ENDPOINT, $resource->resource);
        $provider = $discovery->provider($resource, self::ISSUER, $guard);
        self::assertSame(self::ISSUER, $provider->issuer);
        self::assertSame('https://token.example.test/exchange?tenant=a%2Fb&mode=full', $provider->token->url);
        self::assertTrue($provider->cimd);
        self::assertFalse($provider->refreshAdvertised);
        self::assertNull($provider->revocation);
        self::assertCount(4, $calls);
        self::assertSame(4, $guardCalls);
    }

    public function test_root_fallback_is_an_explicitly_distinct_resource_candidate(): void
    {
        Http::fake([
            'https://peer.example.test/.well-known/oauth-protected-resource/mcp' => Http::response([], 404),
            'https://peer.example.test/.well-known/oauth-protected-resource' => Http::response([
                'resource' => 'https://peer.example.test',
                'authorization_servers' => [self::ISSUER],
            ]),
        ]);
        $resource = app(DownstreamOAuthDiscovery::class)->resource(self::ENDPOINT, null, static fn () => null);
        self::assertSame(self::ENDPOINT, $resource->endpoint);
        self::assertSame('https://peer.example.test', $resource->resource);
        self::assertNull($resource->scopes);
        Http::assertSentCount(2);
    }

    public function test_challenged_resource_mismatch_is_not_repaired_by_guessing_another_identity(): void
    {
        Http::fake([
            'https://meta.example.test/resource' => Http::response([
                'resource' => 'https://peer.example.test',
                'authorization_servers' => [self::ISSUER],
            ]),
        ]);
        try {
            app(DownstreamOAuthDiscovery::class)->resource(self::ENDPOINT, new SafeHttpResponse(401, [
                'WWW-Authenticate' => ['Bearer resource_metadata="https://meta.example.test/resource"'],
            ], ''), static fn () => null);
            self::fail('A mismatched resource was accepted.');
        } catch (OutboundRequestException $exception) {
            self::assertSame('oauth_resource_mismatch', $exception->reason);
            Http::assertSentCount(1);
        }
    }

    public function test_issuer_mismatch_and_missing_pkce_fail_before_credential_exchange(): void
    {
        foreach ([
            ['issuer' => 'https://different.example.test', 'reason' => 'oauth_issuer_mismatch'],
            ['code_challenge_methods_supported' => ['plain'], 'reason' => 'oauth_pkce_unavailable'],
        ] as $case) {
            try {
                DownstreamOAuthProvider::fromMetadata(self::ISSUER,
                    array_replace($this->providerMetadata(), $case), app(OutboundTargetPolicy::class));
                self::fail('Invalid metadata accepted.');
            } catch (OutboundRequestException $exception) {
                self::assertSame($case['reason'], $exception->reason);
            }
        }
        Http::assertNothingSent();
    }

    public function test_exact_query_is_preserved_only_for_oauth_requests_with_current_fence(): void
    {
        $endpoint = OAuthEndpoint::fromUrl('https://token.example.test/exchange?tenant=a%2Fb&mode=full');
        Http::fake(function (Request $request) {
            self::assertSame('https://token.example.test/exchange?tenant=a%2Fb&mode=full', $request->url());
            self::assertSame('authorization_code', $request['grant_type']);

            return Http::response(['ok' => true]);
        });
        $guard = 0;
        $http = app(SafeHttpClient::class);
        self::assertSame(200, $http->postOAuthForm($endpoint, ['grant_type' => 'authorization_code'], static function () use (&$guard): void {
            $guard++;
        })->status);
        self::assertSame(1, $guard);
        foreach ([
            fn () => $http->postForm($endpoint->url, ['grant_type' => 'authorization_code']),
            fn () => $http->postOAuthForm(OAuthEndpoint::fromUrl('https://private.example.test/endpoint?tenant=one'), [], static fn () => null),
            fn () => $http->postOAuthForm(OAuthEndpoint::fromUrl('https://token.example.test/exchange?grant_type=other'), ['grant_type' => 'authorization_code'], static fn () => null),
        ] as $call) {
            try {
                $call();
                self::fail('Unsafe or conflicting endpoint accepted.');
            } catch (UnsafeOutboundTarget) {
                Http::assertSentCount(1);
            }
        }
    }

    public function test_bearer_challenge_parser_does_not_confuse_quoted_text_or_other_schemes(): void
    {
        $challenge = OAuthBearerChallenge::fromResponse(new SafeHttpResponse(403, [
            'WWW-Authenticate' => [
                'Basic realm="Bearer scope=ignored"',
                'Bearer error="insufficient_scope", scope="read write", realm="a,\\"b"',
            ],
        ], ''));
        self::assertNotNull($challenge);
        self::assertSame(['read', 'write'], $challenge->scopes);
        self::assertSame('insufficient_scope', $challenge->error);
        self::assertNull($challenge->resourceMetadata);
        $this->expectException(OutboundRequestException::class);
        OAuthBearerChallenge::fromResponse(new SafeHttpResponse(401, [
            'WWW-Authenticate' => ['Bearer scope="read", scope="write"'],
        ], ''));
    }

    public function test_browser_authorization_keeps_provider_query_but_prevents_parameter_override(): void
    {
        $endpoint = OAuthEndpoint::fromUrl('https://auth.example.test/authorize?tenant=a%2Fb');
        self::assertSame('https://auth.example.test/authorize?tenant=a%2Fb&state=fixture&scope=read%20write',
            $endpoint->authorizationUrl(['state' => 'fixture', 'scope' => 'read write']));
        $this->expectException(UnsafeOutboundTarget::class);
        OAuthEndpoint::fromUrl('https://auth.example.test/authorize?client%5Fid%5B%5D=other')->authorizationUrl(['client_id' => 'fixture']);
    }
}
