<?php

namespace App\Infrastructure\OAuth;

use Psr\Http\Message\ServerRequestInterface;

final readonly class OAuthClientAuthenticator
{
    public function __construct(
        private ClientProfileRegistry $profiles,
        private PrivateKeyJwtClientAuthenticator $privateKeyJwt,
        private DcrClientSecretAuthenticator $dcrSecret,
    ) {}

    /** @param list<string> $allowedAudiences */
    public function validate(ServerRequestInterface $request, array $allowedAudiences): string
    {
        $parameters = $request->getParsedBody();
        $clientId = is_array($parameters) ? ($parameters['client_id'] ?? null) : null;
        $parameters = is_array($parameters) ? $parameters : [];
        $header = $request->getHeaderLine('Authorization');
        $basic = null;
        if (preg_match('/^Basic ([A-Za-z0-9+\/=]+)$/iD', $header, $match)) {
            $pair = explode(':', (string) base64_decode($match[1], true), 2);
            if (count($pair) !== 2 || array_key_exists('client_id', $parameters)) {
                throw OAuthClientAuthDiagnostic::invalidClient($request, 'client_auth_method', 'invalid_basic_credentials');
            }
            [$clientId, $basic] = array_map('urldecode', $pair);
        }
        if (! is_string($clientId) || $clientId === '' || strlen($clientId) > 255) {
            throw OAuthClientAuthDiagnostic::invalidClient($request, 'client_identity', 'client_id_missing_or_invalid');
        }

        try {
            $profile = $this->profiles->active($clientId);
        } catch (\Throwable $exception) {
            OAuthClientAuthDiagnostic::remember('client_profile', 'profile_lookup_failed', $exception);
            throw $exception;
        }
        if ($profile === null) {
            throw OAuthClientAuthDiagnostic::invalidClient($request, 'client_profile', 'client_profile_unavailable');
        }

        if (in_array($profile['strategy'], ['none', 'dcr_public', 'cimd_public', 'client_secret_basic', 'client_secret_post'], true)) {
            $expected = in_array($profile['strategy'], ['client_secret_basic', 'client_secret_post'], true)
                ? (RegisteredClients::profiles()[$profile['key']]['secret_sha256'] ?? null) : null;
            $post = $parameters['client_secret'] ?? null;
            $hasPost = array_key_exists('client_secret', $parameters);
            $valid = match ($profile['strategy']) {
                'none', 'dcr_public', 'cimd_public' => ! $hasPost && $header === '',
                'client_secret_basic' => ! $hasPost && is_string($basic) && is_string($expected) && hash_equals($expected, hash('sha256', $basic)),
                'client_secret_post' => $header === '' && is_string($post) && is_string($expected) && hash_equals($expected, hash('sha256', $post)),
            };
            if (! $valid || array_key_exists('client_assertion', $parameters) || array_key_exists('client_assertion_type', $parameters)) {
                throw OAuthClientAuthDiagnostic::invalidClient($request, 'client_auth_method', 'registered_client_credentials_invalid');
            }

            return $clientId;
        }

        return match ($profile['strategy']) {
            'cimd_private_key_jwt', 'pinned_private_key_jwt' => $this->privateKeyJwt->validate($request, $allowedAudiences),
            'dcr_client_secret_post' => $this->dcrSecret->validate($request, $clientId),
            default => throw OAuthClientAuthDiagnostic::invalidClient($request, 'client_profile', 'authentication_strategy_unsupported'),
        };
    }
}
