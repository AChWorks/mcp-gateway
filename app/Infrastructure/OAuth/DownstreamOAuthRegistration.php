<?php

namespace App\Infrastructure\OAuth;

use App\Infrastructure\Http\OAuthEndpoint;
use App\Infrastructure\Http\OutboundRequestException;

/** One explicitly selected, issuer-bound OAuth client registration. */
final readonly class DownstreamOAuthRegistration
{
    private function __construct(
        public string $issuer,
        public string $mode,
        public string $clientId,
        public string $redirectUri,
        public string $authMethod,
        private ?string $clientSecret,
        public ?int $secretExpiresAt,
        public string $assertionAudience,
    ) {}

    public static function preRegistered(DownstreamOAuthProvider $provider, string $clientId,
        string $redirectUri, string $authMethod, #[\SensitiveParameter] ?string $clientSecret,
        string $assertionAudience = 'endpoint'): self
    {
        $result = new self($provider->issuer, 'pre_registered', $clientId, $redirectUri, $authMethod, $clientSecret, null, $assertionAudience);
        $result->assertCompatible($provider);

        return $result;
    }

    public static function cimd(DownstreamOAuthProvider $provider, string $clientId,
        string $redirectUri, string $authMethod, string $assertionAudience = 'endpoint'): self
    {
        if (! $provider->cimd || ! in_array($authMethod, ['none', 'private_key_jwt'], true)) {
            self::invalid('The authorization server does not support the selected Client ID Metadata Document profile.');
        }
        $url = OAuthEndpoint::fromUrl($clientId);
        if ($url->query !== null || ! is_string(parse_url($url->baseUrl, PHP_URL_PATH))
            || parse_url($url->baseUrl, PHP_URL_PATH) === '/') {
            self::invalid('The Client ID Metadata Document URL is invalid.');
        }
        $result = new self($provider->issuer, 'cimd', $clientId, $redirectUri, $authMethod, null, null, $assertionAudience);
        $result->assertCompatible($provider);

        return $result;
    }

    /** @param array<string,mixed> $response */
    public static function fromDcrResponse(DownstreamOAuthProvider $provider, #[\SensitiveParameter] array $response,
        string $redirectUri, string $authMethod, string $assertionAudience = 'endpoint'): self
    {
        if ($provider->registration === null || ! is_string($response['client_id'] ?? null)
            || ($response['token_endpoint_auth_method'] ?? 'client_secret_basic') !== $authMethod
            || (array_key_exists('redirect_uris', $response) && $response['redirect_uris'] !== [$redirectUri])) {
            self::invalid('The dynamic registration response does not match the requested client profile.');
        }
        $secret = $response['client_secret'] ?? null;
        $expiry = $response['client_secret_expires_at'] ?? null;
        if (($secret !== null && ! is_string($secret)) || ($expiry !== null && (! is_int($expiry) || $expiry < 0))) {
            self::invalid('The dynamic registration response contains invalid client credentials.');
        }
        $result = new self($provider->issuer, 'dcr', $response['client_id'], $redirectUri, $authMethod,
            $secret, $expiry === 0 ? null : $expiry, $assertionAudience);
        $result->assertCompatible($provider);

        return $result;
    }

    /** @param array<string,mixed> $material */
    public static function fromMaterial(#[\SensitiveParameter] array $material, DownstreamOAuthProvider $provider): self
    {
        foreach (['issuer', 'mode', 'client_id', 'redirect_uri', 'auth_method', 'assertion_audience'] as $key) {
            if (! is_string($material[$key] ?? null)) {
                self::invalid('The stored OAuth client registration is invalid.');
            }
        }
        $secret = $material['client_secret'] ?? null;
        $expiry = $material['secret_expires_at'] ?? null;
        if (($secret !== null && ! is_string($secret)) || ($expiry !== null && ! is_int($expiry))) {
            self::invalid('The stored OAuth client registration is invalid.');
        }
        $result = new self($material['issuer'], $material['mode'], $material['client_id'],
            $material['redirect_uri'], $material['auth_method'], $secret, $expiry, $material['assertion_audience']);
        $result->assertCompatible($provider);

        return $result;
    }

    /** @return array<string,mixed> */
    public function __debugInfo(): array
    {
        return ['material' => '[redacted]'];
    }

    public function __serialize(): array
    {
        throw new \LogicException('OAuth credential material must not be serialized outside the encrypted vault.');
    }

    /** @return array<string,mixed> Only for encrypted registration storage. */
    public function material(): array
    {
        return [
            'issuer' => $this->issuer, 'mode' => $this->mode, 'client_id' => $this->clientId,
            'redirect_uri' => $this->redirectUri, 'auth_method' => $this->authMethod,
            'client_secret' => $this->clientSecret, 'secret_expires_at' => $this->secretExpiresAt,
            'assertion_audience' => $this->assertionAudience,
        ];
    }

    public function assertCompatible(DownstreamOAuthProvider $provider): void
    {
        if ($provider->issuer !== $this->issuer || $this->clientId === ''
            || ! in_array($this->mode, ['pre_registered', 'cimd', 'dcr'], true)
            || ! in_array($this->authMethod, ['none', 'client_secret_basic', 'client_secret_post', 'private_key_jwt'], true)
            || ! in_array($this->authMethod, $provider->tokenAuthMethods, true)
            || ! in_array($this->assertionAudience, ['issuer', 'endpoint'], true)
            || ($this->authMethod === 'private_key_jwt' && ! in_array('RS256', $provider->tokenSigningAlgorithms, true))
            || (str_starts_with($this->authMethod, 'client_secret_') && ($this->clientSecret === null || $this->clientSecret === ''))
            || ($this->secretExpiresAt !== null && $this->secretExpiresAt <= time())) {
            self::invalid('The stored client registration does not support the selected provider authentication profile.');
        }
        $redirect = OAuthEndpoint::fromUrl($this->redirectUri);
        if ($redirect->query !== null) {
            self::invalid('The registered Gateway callback URL is invalid.');
        }
    }

    /** @return array{form:array<string,scalar|null>,headers:array<string,string>} */
    public function authentication(DownstreamOAuthProvider $provider, OAuthEndpoint $endpoint,
        GatewayBridgeClientIdentity $signer, bool $revocation = false): array
    {
        $this->assertCompatible($provider);
        if ($revocation && ($provider->revocation?->url !== $endpoint->url
            || ! in_array($this->authMethod, $provider->revocationAuthMethods, true)
            || ($this->authMethod === 'private_key_jwt' && ! in_array('RS256', $provider->revocationSigningAlgorithms, true)))) {
            self::invalid('The provider does not advertise a compatible revocation authentication method.');
        }
        if (! $revocation && $provider->token->url !== $endpoint->url) {
            self::invalid('The token endpoint does not match the registered provider.');
        }

        return match ($this->authMethod) {
            'none' => ['form' => ['client_id' => $this->clientId], 'headers' => []],
            'client_secret_basic' => ['form' => [], 'headers' => ['Authorization' => 'Basic '.base64_encode(urlencode($this->clientId).':'.urlencode((string) $this->clientSecret))]],
            'client_secret_post' => ['form' => ['client_id' => $this->clientId, 'client_secret' => $this->clientSecret], 'headers' => []],
            'private_key_jwt' => ['form' => ['client_id' => $this->clientId,
                'client_assertion_type' => GatewayBridgeClientIdentity::ASSERTION_TYPE,
                'client_assertion' => $signer->downstreamAssertion($this->clientId,
                    $this->assertionAudience === 'issuer' ? OAuthEndpoint::fromUrl($this->issuer) : $endpoint)], 'headers' => []],
            default => throw new \LogicException('Unreachable OAuth client authentication method.'),
        };
    }

    private static function invalid(string $message): never
    {
        throw new OutboundRequestException('oauth_registration_unavailable', $message, [], true);
    }
}
