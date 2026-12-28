<?php

namespace App\Infrastructure\OAuth\League\Grants;

use App\Infrastructure\OAuth\OAuthClientAuthenticator;
use DateInterval;
use Illuminate\Support\Facades\DB;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use Psr\Http\Message\ServerRequestInterface;

final class GatewayAuthorizationCodeGrant extends AuthCodeGrant
{
    use IssuesRefreshTokensForMcpAccess;

    private const VALIDATED_CLIENT_ATTRIBUTE = 'gateway.oauth.validated_client';

    public function __construct(
        AuthCodeRepositoryInterface $authCodeRepository,
        RefreshTokenRepositoryInterface $refreshTokenRepository,
        DateInterval $authCodeTTL,
        private readonly OAuthClientAuthenticator $clientAuthenticator,
    ) {
        parent::__construct($authCodeRepository, $refreshTokenRepository, $authCodeTTL);
    }

    public function respondToAccessTokenRequest(
        ServerRequestInterface $request,
        ResponseTypeInterface $responseType,
        DateInterval $accessTokenTTL,
    ): ResponseTypeInterface {
        $client = $this->authenticateClient($request);
        $validatedRequest = $request->withAttribute(self::VALIDATED_CLIENT_ATTRIBUTE, $client);

        return DB::transaction(
            fn (): ResponseTypeInterface => parent::respondToAccessTokenRequest(
                $validatedRequest,
                $responseType,
                $accessTokenTTL,
            ),
        );
    }

    protected function validateClient(ServerRequestInterface $request): ClientEntityInterface
    {
        $validatedClient = $request->getAttribute(self::VALIDATED_CLIENT_ATTRIBUTE);
        if ($validatedClient instanceof ClientEntityInterface) {
            return $validatedClient;
        }

        return $this->authenticateClient($request);
    }

    private function authenticateClient(ServerRequestInterface $request): ClientEntityInterface
    {
        $clientId = $this->clientAuthenticator->validate($request, [
            (string) config('oauth.issuer'),
            rtrim((string) config('oauth.issuer'), '/').'/oauth/token',
        ]);

        return $this->getClientEntityOrFail($clientId, $request);
    }

    protected function validateRedirectUri(string $redirectUri, ClientEntityInterface $client, ServerRequestInterface $request): void
    {
        // League normally ignores the loopback port. Use the exact approved
        // callback here, including the port shown on the consent page.
        if (! in_array($redirectUri, (array) $client->getRedirectUri(), true)) {
            throw OAuthServerException::invalidClient($request);
        }
    }

    public function validateAuthorizationRequest(ServerRequestInterface $request): AuthorizationRequestInterface
    {
        $query = $request->getQueryParams();
        if (($query['code_challenge_method'] ?? null) !== 'S256'
            || ! is_string($query['code_challenge'] ?? null)
            || (string) $query['code_challenge'] === '') {
            throw OAuthServerException::invalidRequest(
                'code_challenge_method',
                'PKCE with code_challenge_method=S256 is required.',
            );
        }

        return parent::validateAuthorizationRequest($request);
    }
}
