<?php

namespace App\Infrastructure\OAuth;

use App\Infrastructure\Http\OAuthEndpoint;
use App\Infrastructure\Http\OutboundRequestException;

/** A distinct public client metadata identity per approved callback profile. */
final class DownstreamOAuthClientDocument
{
    public static function callbackKey(string $targetId, string $issuer): string
    {
        return hash('sha256', $targetId."\0".$issuer);
    }

    public static function redirectUri(string $key): string
    {
        return self::baseCallback().'/'.$key;
    }

    public static function clientId(string $key): string
    {
        return self::baseCallback().'/'.$key.'/client.json';
    }

    private static function baseCallback(): string
    {
        $url = OAuthEndpoint::fromUrl((string) config('bridge.client.redirect_uri'));
        if ($url->query !== null) {
            throw new OutboundRequestException('oauth_callback_unavailable', 'Configure the Gateway HTTPS callback URL.', [], true);
        }

        return rtrim($url->url, '/');
    }

    /** @return array<string,mixed> */
    public static function metadata(string $key, string $method, bool $refreshAdvertised): array
    {
        if (! in_array($method, ['none', 'private_key_jwt', 'client_secret_basic', 'client_secret_post'], true)) {
            throw new OutboundRequestException('oauth_registration_unavailable', 'Unsupported client authentication profile.', [], true);
        }

        return [
            'client_name' => (string) config('bridge.client.name', 'MCP Gateway'),
            'redirect_uris' => [self::redirectUri($key)],
            'grant_types' => ['authorization_code', ...($refreshAdvertised ? ['refresh_token'] : [])],
            'response_types' => ['code'],
            'token_endpoint_auth_method' => $method,
            ...($method === 'private_key_jwt' ? ['jwks_uri' => (string) config('bridge.client.jwks_uri')] : []),
        ];
    }
}
