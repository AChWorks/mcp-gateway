<?php

namespace App\Http\Controllers\OAuth;

use App\Infrastructure\OAuth\ClientProfileRegistry;
use App\Infrastructure\OAuth\League\Entities\UserEntity;
use App\Infrastructure\OAuth\OAuthAuthorizationStore;
use App\Infrastructure\OAuth\OAuthClientApprovalUnavailable;
use App\Infrastructure\OAuth\OAuthClientMetadataUnavailable;
use App\Infrastructure\OAuth\OAuthHttpBridge;
use App\Infrastructure\OAuth\OAuthScopePolicy;
use App\Infrastructure\OAuth\OAuthServerManager;
use App\Infrastructure\OAuth\PublicCimdMetadata;
use App\Infrastructure\OAuth\RegisteredClients;
use App\Support\CorrelationId;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ServerRequestInterface;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

final readonly class AuthorizationController
{
    public function __construct(
        private OAuthServerManager $servers,
        private OAuthAuthorizationStore $authorizations,
        private OAuthHttpBridge $bridge,
        private OAuthScopePolicy $scopePolicy,
        private ClientProfileRegistry $profiles,
        private PublicCimdMetadata $publicCimd,
    ) {}

    public function show(Request $request): Response
    {
        if ($request->user() === null) {
            return $this->browserResponse(response()->view('oauth.authentication-required', status: 401));
        }
        if (! $request->user()->ai_access_enabled) {
            return $this->browserResponse(response()->view('oauth.ai-access-disabled', status: 403));
        }

        try {
            $parameters = $this->authorizationParameters($request->query());
            $this->assertAuthorizationBoundary($parameters);
            $psrRequest = $this->bridge->request($request)->withQueryParams($parameters);
            $authorization = $this->servers->authorizationServer()->validateAuthorizationRequest($psrRequest);

            $redirectUri = (string) $authorization->getRedirectUri();
            $profile = $this->authorizationProfile($psrRequest, $authorization->getClient()->getIdentifier(), $parameters['redirect_uri'] ?? null);

            return $this->browserResponse(response()->view('oauth.consent', [
                'parameters' => $parameters,
                'clientName' => $authorization->getClient()->getName(),
                'clientId' => $authorization->getClient()->getIdentifier(),
                'clientProfileKey' => $profile['key'],
                'redirectUri' => $redirectUri,
                'scope' => implode(' ', array_map(
                    static fn ($scope): string => $scope->getIdentifier(),
                    $authorization->getScopes(),
                )),
            ]), $redirectUri);
        } catch (OAuthServerException $exception) {
            return $this->bridge->error($exception);
        } catch (OAuthClientMetadataUnavailable $exception) {
            return $this->metadataUnavailableResponse($exception);
        }
    }

    public function complete(Request $request): Response
    {
        $user = $request->user();
        if ($user === null) {
            return $this->browserResponse(response()->view('oauth.authentication-required', status: 401));
        }
        if (! $request->user()->ai_access_enabled) {
            return $this->browserResponse(response()->view('oauth.ai-access-disabled', status: 403));
        }

        try {
            $parameters = $this->authorizationParameters($request->all());
            $this->assertAuthorizationBoundary($parameters);
            $psrRequest = $this->bridge->request($request)->withQueryParams($parameters);
            $authorization = $this->servers->authorizationServer()->validateAuthorizationRequest($psrRequest);
            $profile = $this->authorizationProfile($psrRequest, $authorization->getClient()->getIdentifier(), $parameters['redirect_uri'] ?? null);
            $request->attributes->set('oauth_client_profile_key', $profile['key']);
            $request->attributes->set('oauth_client_id', $profile['client_id']);
            $authorization->setUser(new UserEntity((string) $user->getAuthIdentifier()));

            $approved = hash_equals('approve', (string) $request->input('decision'));
            $authorization->setAuthorizationApproved($approved);

            $scopes = array_map(
                static fn ($scope): string => $scope->getIdentifier(),
                $authorization->getScopes(),
            );

            if ($approved) {
                try {
                    $this->authorizations->approve(
                        (int) $user->getAuthIdentifier(),
                        $authorization->getClient()->getIdentifier(),
                        (string) config('oauth.resource'),
                        $scopes,
                    );
                } catch (OAuthClientApprovalUnavailable) {
                    // Owner disabled/retired this client after the consent
                    // form was validated. Do not expose an internal 500 or
                    // issue a code for a stale registration/generation.
                    throw OAuthServerException::invalidClient($psrRequest);
                }
            }

            try {
                Log::info('OAuth authorization decision.', [
                    'correlation_id' => CorrelationId::current(),
                    'approved' => $approved,
                    'client_id_hash' => hash('sha256', $authorization->getClient()->getIdentifier()),
                    'client_profile_key' => $profile['key'],
                    'scopes' => $scopes,
                    'refresh_eligible' => $approved && in_array((string) config('oauth.scope'), $scopes, true),
                ]);
            } catch (Throwable) {
                // Diagnostics must never change the authorization outcome.
            }

            $psrResponse = $this->servers->authorizationServer()->completeAuthorizationRequest(
                $authorization,
                $this->bridge->response(),
            )->withHeader('Cache-Control', 'no-store');

            return $this->bridge->laravel($this->bridge->authorizationResponse($psrResponse));
        } catch (OAuthServerException $exception) {
            return $this->bridge->error($exception);
        } catch (OAuthClientMetadataUnavailable $exception) {
            return $this->metadataUnavailableResponse($exception);
        }
    }

    /** @return array<string,mixed> */
    private function authorizationProfile(ServerRequestInterface $request, string $id, ?string $redirect): array
    {
        // Check the document on consent display and submission. Refresh and
        // revocation of an existing public grant do not depend on remote I/O.
        $profile = $this->profiles->active($id);
        if ($profile === null || ($profile['strategy'] === 'cimd_public'
            && ! $this->publicCimd->accepts($profile, $redirect))) {
            throw OAuthServerException::invalidClient($request);
        }

        return $profile;
    }

    private function metadataUnavailableResponse(OAuthClientMetadataUnavailable $exception): Response
    {
        try {
            Log::warning('OAuth client identity metadata is unavailable.', [
                'correlation_id' => CorrelationId::current(),
                'upstream_status' => $exception->upstreamStatus,
            ]);
        } catch (Throwable) {
            // Diagnostics must not interfere with safe authorization failure.
        }

        return $this->browserResponse(
            response('OAuth client identity is temporarily unavailable. Retry later.', 503)
                ->header('Retry-After', '60'),
        );
    }

    private function browserResponse(Response $response, ?string $authorizedRedirectUri = null): Response
    {
        $formAction = "'self'";
        if ($authorizedRedirectUri !== null) {
            $redirectOrigin = $this->callbackOrigin($authorizedRedirectUri);
            if ($redirectOrigin !== null) {
                $formAction .= ' '.$redirectOrigin;
            }
        }

        $response->headers->set('Cache-Control', 'no-store');
        $response->headers->set('Pragma', 'no-cache');
        $response->headers->set('Referrer-Policy', 'no-referrer');
        $response->headers->set('X-Frame-Options', 'DENY');
        $response->headers->set('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action {$formAction}; frame-ancestors 'none'; base-uri 'none'");

        return $response;
    }

    private function callbackOrigin(string $url): ?string
    {
        $parts = parse_url($url);
        if (! is_array($parts)
            || (($parts['scheme'] ?? null) !== 'https' && ! RegisteredClients::loopback($url))
            || ! is_string($parts['host'] ?? null)
            || $parts['host'] === '') {
            return null;
        }

        $origin = $parts['scheme'].'://'.$parts['host'];
        if (isset($parts['port'])) {
            $origin .= ':'.$parts['port'];
        }

        return $origin;
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array<string, string>
     */
    private function authorizationParameters(array $input): array
    {
        $limits = [
            'response_type' => 32,
            'client_id' => 1024,
            'redirect_uri' => 2048,
            'scope' => 256,
            'state' => 4096,
            'code_challenge' => 128,
            'code_challenge_method' => 32,
            'resource' => 2048,
        ];

        $parameters = [];
        foreach ($limits as $key => $maxLength) {
            if (! array_key_exists($key, $input)) {
                continue;
            }
            $value = $input[$key];
            if (! is_string($value) || strlen($value) > $maxLength) {
                throw OAuthServerException::invalidRequest($key);
            }
            $parameters[$key] = $value;
        }

        return $parameters;
    }

    /** @param array<string, string> $parameters */
    private function assertAuthorizationBoundary(array $parameters): void
    {
        if (($parameters['resource'] ?? null) !== (string) config('oauth.resource')) {
            throw OAuthServerException::invalidRequest('resource', 'The MCP resource must match the canonical Gateway MCP URI.');
        }

        $this->scopePolicy->assertAllowed($parameters['scope'] ?? null);
    }
}
