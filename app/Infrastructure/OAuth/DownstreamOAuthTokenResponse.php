<?php

namespace App\Infrastructure\OAuth;

use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\SafeHttpResponse;
use Carbon\CarbonImmutable;

/** A token exchange is distinct from an API operation; never reinterpret unknown responses as unsent. */
final class DownstreamOAuthTokenResponse
{
    /** @param list<string>|null $requestedScopes */
    public static function parse(SafeHttpResponse $response, ?array $requestedScopes, ?DownstreamOAuthTokens $previous = null): DownstreamOAuthTokens
    {
        $body = $response->json();
        if ($response->status !== 200) {
            $reason = $body['error'] ?? null;
            if (in_array($response->status, [400, 401], true) && is_string($reason) && self::definitiveTokenError('oauth_'.$reason)) {
                throw new OutboundRequestException('oauth_'.$reason, 'The provider rejected the OAuth token exchange.', [], false);
            }
            throw new OutboundRequestException('oauth_token_exchange_unconfirmed', 'The OAuth token exchange was not confirmed.', [], false);
        }

        try {
            return DownstreamOAuthTokens::fromResponse($body, CarbonImmutable::now(), $requestedScopes, $previous);
        } catch (OutboundRequestException $exception) {
            // A malformed token response is NOT a pre-dispatch failure:
            // the provider may already have consumed the code/refresh token.
            throw new OutboundRequestException($exception->reason, 'The provider token response could not be accepted.');
        }
    }

    public static function definitiveTokenError(string $reason): bool
    {
        return in_array($reason, ['oauth_invalid_grant', 'oauth_invalid_client', 'oauth_invalid_request',
            'oauth_unauthorized_client', 'oauth_unsupported_grant_type', 'oauth_invalid_scope'], true);
    }
}
