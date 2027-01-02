<?php

namespace App\Infrastructure\OAuth;

use App\Infrastructure\Connectors\Relay\LocalSocks5Route;
use App\Infrastructure\Http\OAuthEndpoint;
use App\Infrastructure\Http\OutboundHttpBudget;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\OutboundTargetPolicy;
use App\Infrastructure\Http\SafeHttpClient;
use App\Infrastructure\Http\SafeHttpResponse;
use Closure;

/**
 * RFC 9728 / RFC 8414 / OIDC discovery, independent of MCP operation dispatch
 * and client registration. No credentials or automatic redirects are used.
 */
final readonly class DownstreamOAuthDiscovery
{
    public function __construct(private OutboundTargetPolicy $policy, private SafeHttpClient $http) {}

    public function forWebEndpoint(string $url, bool $verifyCertificate = true): self
    {
        return new self($this->policy->forWebEndpoint($url), $this->http->forWebEndpoint($url, $verifyCertificate));
    }

    private function endpoint(string $url): OAuthEndpoint
    {
        $endpoint = OAuthEndpoint::fromUrl($url, allowHttp: true);
        $this->policy->assertOAuthEndpointSyntax($endpoint);

        return $endpoint;
    }

    public function resource(string $endpoint, ?SafeHttpResponse $challengeResponse, Closure $guard,
        ?LocalSocks5Route $relay = null, ?OutboundHttpBudget $budget = null): DownstreamOAuthResource
    {
        // The supplied URL is the actual enrolled resource request identity.
        $resourceEndpoint = $this->endpoint($endpoint);
        $challenge = $challengeResponse?->status === 401 ? OAuthBearerChallenge::fromResponse($challengeResponse, allowHttp: true) : null;
        $origin = self::origin($resourceEndpoint);
        $path = (string) parse_url($resourceEndpoint->baseUrl, PHP_URL_PATH);
        $candidates = $challenge?->resourceMetadata !== null
            ? [[$challenge->resourceMetadata, $endpoint]]
            : [[$this->endpoint($origin.'/.well-known/oauth-protected-resource'.$path.
                ($resourceEndpoint->query === null ? '' : '?'.$resourceEndpoint->query)), $endpoint]];
        // MCP explicitly defines root discovery as a fallback. Its resource
        // identity is the origin, not the original path: the caller must
        // review that identity before adopting it, never widen an old grant.
        if ($challenge?->resourceMetadata === null && ($path !== '' || $resourceEndpoint->query !== null)) {
            $candidates[] = [$this->endpoint($origin.'/.well-known/oauth-protected-resource'), $origin];
        }
        foreach ($candidates as [$location, $expectedResource]) {
            $response = $this->http->getOAuth($location, $guard, relay: $relay, budget: $budget);
            if ($response->status !== 200) {
                continue;
            }
            $metadata = $response->json();
            if (($metadata['resource'] ?? null) !== $expectedResource) {
                throw new OutboundRequestException('oauth_resource_mismatch', 'Protected resource metadata does not identify the requested resource.', [], true);
            }
            $issuers = DownstreamOAuthProvider::strings($metadata, 'authorization_servers');
            if ($issuers === []) {
                throw new OutboundRequestException('oauth_issuer_unavailable', 'The resource does not advertise an authorization server.', [], true);
            }
            $bearerMethods = DownstreamOAuthProvider::strings($metadata, 'bearer_methods_supported', ['header']);
            if (! in_array('header', $bearerMethods, true) || ($metadata['dpop_bound_access_tokens_required'] ?? false) === true) {
                throw new OutboundRequestException('oauth_bearer_unavailable', 'The resource does not support ordinary header bearer tokens.', [], true);
            }
            foreach ($issuers as $issuer) {
                $this->issuerEndpoint($issuer);
            }
            $scopes = $challenge->scopes ?? (array_key_exists('scopes_supported', $metadata)
                ? OAuthScopeSet::fromList($metadata['scopes_supported']) : null);

            return new DownstreamOAuthResource($endpoint, $expectedResource, $location, $issuers, $scopes);
        }

        throw new OutboundRequestException('oauth_resource_metadata_unavailable', 'Protected resource metadata could not be discovered.', [], true);
    }

    public function provider(DownstreamOAuthResource $resource, string $issuer, Closure $guard,
        ?LocalSocks5Route $relay = null, ?OutboundHttpBudget $budget = null): DownstreamOAuthProvider
    {
        if (! in_array($issuer, $resource->issuers, true)) {
            throw new OutboundRequestException('oauth_issuer_mismatch', 'The selected issuer is not advertised by the resource.', [], true);
        }

        return DownstreamOAuthProvider::fromMetadata($issuer, $this->issuerMetadata($issuer, $guard, $relay, $budget), $this->policy);
    }

    /** Discover metadata for an explicitly enrolled issuer, independent of MCP resource discovery.
     * @return array<string,mixed>
     */
    public function issuerMetadata(string $issuer, Closure $guard,
        ?LocalSocks5Route $relay = null, ?OutboundHttpBudget $budget = null): array
    {
        $endpoint = $this->issuerEndpoint($issuer);
        $origin = self::origin($endpoint);
        $path = (string) parse_url($endpoint->baseUrl, PHP_URL_PATH);
        $paths = [
            $origin.'/.well-known/oauth-authorization-server'.$path,
            $origin.'/.well-known/openid-configuration'.$path,
            rtrim($issuer, '/').'/.well-known/openid-configuration',
        ];
        foreach (array_unique($paths) as $url) {
            $response = $this->http->getOAuth($this->endpoint($url), $guard, relay: $relay, budget: $budget);
            if ($response->status !== 200) {
                continue;
            }

            // A retrieved document with a different issuer is not a missing
            // document. Reject rather than falling through to another URL.
            $metadata = $response->json();
            if (($metadata['issuer'] ?? null) !== $issuer) {
                throw new OutboundRequestException('oauth_issuer_mismatch', 'Authorization server metadata issuer does not match the selected issuer.', [], true);
            }

            return $metadata;
        }

        throw new OutboundRequestException('oauth_server_metadata_unavailable', 'Authorization server metadata could not be discovered.', [], true);
    }

    private function issuerEndpoint(string $issuer): OAuthEndpoint
    {
        $endpoint = $this->endpoint($issuer);
        if ($endpoint->query !== null) {
            throw new OutboundRequestException('invalid_oauth_issuer', 'Authorization server issuer cannot contain a query.', [], true);
        }

        return $endpoint;
    }

    private static function origin(OAuthEndpoint $endpoint): string
    {
        $parts = parse_url($endpoint->baseUrl);
        if (! is_array($parts) || ! isset($parts['host'], $parts['scheme'])) {
            throw new \LogicException('Validated OAuth endpoint has no origin.');
        }

        return $parts['scheme'].'://'.$parts['host'].(isset($parts['port']) ? ':'.$parts['port'] : '');
    }
}
