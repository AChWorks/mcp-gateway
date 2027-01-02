<?php

namespace App\Infrastructure\OAuth;

use App\Infrastructure\Http\OAuthEndpoint;

/** Build the same exact registered client authentication for personal and service grants. */
final class DownstreamOAuthClientAuthentication
{
    /** @return array{form:array<string,scalar|null>,headers:array<string,string>} */
    public static function build(string $method, string $clientId, #[\SensitiveParameter] ?string $secret,
        string $issuer, string $audience, OAuthEndpoint $endpoint, GatewayBridgeClientIdentity $signer): array
    {
        return match ($method) {
            'none' => ['form' => ['client_id' => $clientId], 'headers' => []],
            'client_secret_basic' => ['form' => [], 'headers' => ['Authorization' => 'Basic '.base64_encode(urlencode($clientId).':'.urlencode((string) $secret))]],
            'client_secret_post' => ['form' => ['client_id' => $clientId, 'client_secret' => $secret], 'headers' => []],
            'private_key_jwt' => ['form' => ['client_id' => $clientId,
                'client_assertion_type' => GatewayBridgeClientIdentity::ASSERTION_TYPE,
                'client_assertion' => $signer->downstreamAssertion($clientId,
                    $audience === 'issuer' ? OAuthEndpoint::fromUrl($issuer, allowHttp: true) : $endpoint)], 'headers' => []],
            default => throw new \LogicException('Unreachable OAuth client authentication method.'),
        };
    }
}
