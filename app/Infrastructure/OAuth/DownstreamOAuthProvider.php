<?php

namespace App\Infrastructure\OAuth;

use App\Infrastructure\Http\OAuthEndpoint;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\OutboundTargetPolicy;

/** Validated protocol capabilities; the product owns enrollment and trust. */
final readonly class DownstreamOAuthProvider
{
    /**
     * @param  list<string>  $tokenAuthMethods
     * @param  list<string>  $tokenSigningAlgorithms
     * @param  list<string>  $revocationAuthMethods
     * @param  list<string>  $revocationSigningAlgorithms
     */
    private function __construct(
        public string $issuer,
        public OAuthEndpoint $authorization,
        public OAuthEndpoint $token,
        public ?OAuthEndpoint $registration,
        public ?OAuthEndpoint $revocation,
        public bool $cimd,
        public bool $issuerResponse,
        public bool $refreshAdvertised,
        public array $tokenAuthMethods,
        public array $tokenSigningAlgorithms,
        public array $revocationAuthMethods,
        public array $revocationSigningAlgorithms,
    ) {}

    /** @param array<string,mixed> $metadata */
    public static function fromMetadata(string $issuer, array $metadata, OutboundTargetPolicy $policy): self
    {
        if (($metadata['issuer'] ?? null) !== $issuer) {
            throw new OutboundRequestException('oauth_issuer_mismatch', 'Authorization server metadata issuer does not match the selected issuer.', [], true);
        }
        if (! in_array('S256', self::strings($metadata, 'code_challenge_methods_supported'), true)) {
            throw new OutboundRequestException('oauth_pkce_unavailable', 'Authorization server does not advertise PKCE S256.', [], true);
        }
        $grants = self::strings($metadata, 'grant_types_supported', ['authorization_code', 'implicit']);
        if (! in_array('authorization_code', $grants, true)
            || ! in_array('code', self::strings($metadata, 'response_types_supported'), true)) {
            throw new OutboundRequestException('oauth_code_grant_unavailable', 'Authorization server does not support the authorization code flow.', [], true);
        }

        return new self(
            $issuer, self::endpoint($metadata, 'authorization_endpoint', $policy)
                ?? throw new OutboundRequestException('invalid_oauth_metadata', 'Authorization endpoint is missing.', [], true),
            self::endpoint($metadata, 'token_endpoint', $policy)
                ?? throw new OutboundRequestException('invalid_oauth_metadata', 'Token endpoint is missing.', [], true),
            self::endpoint($metadata, 'registration_endpoint', $policy),
            self::endpoint($metadata, 'revocation_endpoint', $policy),
            self::flag($metadata, 'client_id_metadata_document_supported'),
            self::flag($metadata, 'authorization_response_iss_parameter_supported'),
            in_array('refresh_token', $grants, true),
            self::strings($metadata, 'token_endpoint_auth_methods_supported', ['client_secret_basic']),
            self::strings($metadata, 'token_endpoint_auth_signing_alg_values_supported'),
            self::strings($metadata, 'revocation_endpoint_auth_methods_supported', ['client_secret_basic']),
            self::strings($metadata, 'revocation_endpoint_auth_signing_alg_values_supported'),
        );
    }

    /** @return array<string,mixed> Approved provider metadata only. */
    public function material(): array
    {
        return [
            'issuer' => $this->issuer,
            'authorization_endpoint' => $this->authorization->url,
            'token_endpoint' => $this->token->url,
            ...($this->registration === null ? [] : ['registration_endpoint' => $this->registration->url]),
            ...($this->revocation === null ? [] : ['revocation_endpoint' => $this->revocation->url]),
            'client_id_metadata_document_supported' => $this->cimd,
            'authorization_response_iss_parameter_supported' => $this->issuerResponse,
            'grant_types_supported' => ['authorization_code', ...($this->refreshAdvertised ? ['refresh_token'] : [])],
            'response_types_supported' => ['code'],
            'code_challenge_methods_supported' => ['S256'],
            'token_endpoint_auth_methods_supported' => $this->tokenAuthMethods,
            'token_endpoint_auth_signing_alg_values_supported' => $this->tokenSigningAlgorithms,
            'revocation_endpoint_auth_methods_supported' => $this->revocationAuthMethods,
            'revocation_endpoint_auth_signing_alg_values_supported' => $this->revocationSigningAlgorithms,
        ];
    }

    /** @param array<string,mixed> $metadata
     * @param  list<string>  $default
     * @return list<string>
     */
    public static function strings(array $metadata, string $field, array $default = []): array
    {
        if (! array_key_exists($field, $metadata)) {
            return $default;
        }
        $values = $metadata[$field];
        if (! is_array($values) || ! array_is_list($values)) {
            self::invalid();
        }
        foreach ($values as $value) {
            if (! is_string($value) || $value === '') {
                self::invalid();
            }
        }

        return array_values(array_unique($values));
    }

    /** @param array<string,mixed> $metadata */
    private static function flag(array $metadata, string $field): bool
    {
        if (! array_key_exists($field, $metadata)) {
            return false;
        }
        if (! is_bool($metadata[$field])) {
            self::invalid();
        }

        return $metadata[$field];
    }

    /** @param array<string,mixed> $metadata */
    private static function endpoint(array $metadata, string $field, OutboundTargetPolicy $policy): ?OAuthEndpoint
    {
        if (! array_key_exists($field, $metadata)) {
            return null;
        }
        if (! is_string($metadata[$field])) {
            self::invalid();
        }
        $endpoint = OAuthEndpoint::fromUrl($metadata[$field], allowHttp: true);
        $policy->assertOAuthEndpointSyntax($endpoint);

        return $endpoint;
    }

    private static function invalid(): never
    {
        throw new OutboundRequestException('invalid_oauth_metadata', 'Authorization server metadata is malformed.', [], true);
    }
}
