<?php

namespace App\Http\Controllers\OAuth;

use App\Infrastructure\OAuth\OAuthClientAuthenticator;
use App\Infrastructure\OAuth\OAuthClientMetadataUnavailable;
use App\Infrastructure\OAuth\OAuthHttpBridge;
use App\Infrastructure\OAuth\OAuthTokenRevoker;
use App\Infrastructure\OAuth\OAuthVerifierUnavailable;
use Illuminate\Http\Request;
use League\OAuth2\Server\Exception\OAuthServerException;
use Symfony\Component\HttpFoundation\Response;

final readonly class RevocationController
{
    public function __construct(
        private OAuthClientAuthenticator $clientAuthenticator,
        private OAuthTokenRevoker $revoker,
        private OAuthHttpBridge $bridge,
    ) {}

    public function __invoke(Request $request): Response
    {
        try {
            $clientId = $this->clientAuthenticator->validate(
                $this->bridge->request($request),
                [
                    (string) config('oauth.issuer'),
                    rtrim((string) config('oauth.issuer'), '/').'/oauth/revoke',
                    rtrim((string) config('oauth.issuer'), '/').'/oauth/token',
                ],
            );

            $token = $request->input('token');
            if (! is_string($token) || $token === '' || strlen($token) > 32768) {
                throw OAuthServerException::invalidRequest('token');
            }

            $this->revoker->revoke($token, $clientId);

            return response('', 200)
                ->header('Cache-Control', 'no-store')
                ->header('Pragma', 'no-cache');
        } catch (OAuthServerException $exception) {
            $request->attributes->set('oauth_token_error_code', $exception->getErrorType());

            return $this->bridge->error($exception);
        } catch (OAuthClientMetadataUnavailable|OAuthVerifierUnavailable $failure) {
            $verificationFailed = $failure instanceof OAuthVerifierUnavailable;
            $request->attributes->set('oauth_token_error_code', $verificationFailed
                ? 'oauth_verifier_unavailable' : 'oauth_client_metadata_unavailable');

            // A provider or local key outage must not acknowledge a revocation.
            return response()->json([
                'error' => 'temporarily_unavailable',
                'error_description' => $verificationFailed ? 'Token verification is temporarily unavailable.' : 'OAuth client identity is temporarily unavailable.',
            ], 503)->header('Retry-After', '60')
                ->header('Cache-Control', 'no-store')
                ->header('Pragma', 'no-cache');
        }
    }
}
