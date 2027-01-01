<?php

namespace App\Infrastructure\OAuth;

use Firebase\JWT\ExpiredException;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Illuminate\Support\Facades\DB;

final readonly class OAuthTokenRevoker
{
    public function __construct(private RefreshTokenInspector $refreshTokens) {}

    public function revoke(string $presentedToken, string $clientId): void
    {
        if ($presentedToken === '' || strlen($presentedToken) > 32768) {
            return;
        }

        $authorizationId = $this->authorizationFromAccessToken($presentedToken, $clientId)
            ?? $this->authorizationFromRefreshToken($presentedToken, $clientId);

        if ($authorizationId === null) {
            return;
        }

        DB::transaction(function () use ($authorizationId, $clientId): void {
            $authorization = DB::table('oauth_authorizations')
                ->where('id', $authorizationId)
                ->where('client_id', $clientId)
                ->lockForUpdate()
                ->first();

            if ($authorization === null || $authorization->revoked_at !== null) {
                return;
            }

            $now = now();
            DB::table('oauth_authorizations')->where('id', $authorizationId)->update([
                'revoked_at' => $now,
                'updated_at' => $now,
            ]);
        });
    }

    private function authorizationFromAccessToken(string $token, string $clientId): ?string
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return null;
        }

        // Public client IDs are not proof of possession. Verify the signed
        // access token before using its identifier to revoke a parent grant.
        try {
            $contents = file_get_contents((string) config('oauth.keys.public'));
            $key = is_string($contents) ? openssl_pkey_get_public($contents) : false;
            $details = $key === false ? false : openssl_pkey_get_details($key);
        } catch (\Throwable $failure) {
            throw new OAuthVerifierUnavailable('Access token verification key unavailable.', 0, $failure);
        }
        if ($key === false || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA || ($details['bits'] ?? 0) < 2048) {
            throw new OAuthVerifierUnavailable('Access token verification key invalid.');
        }

        try {
            $payload = JWT::decode($token, new Key($key, 'RS256'));
        } catch (ExpiredException $expired) {
            // Signature was verified. Preserve revocation after access expiry.
            $payload = $expired->getPayload();
        } catch (\Throwable) {
            return null;
        }

        $identifier = $payload->jti ?? null;
        if (! is_string($identifier) || $identifier === '') {
            return null;
        }

        $row = DB::table('oauth_access_tokens')
            ->where('id', $identifier)
            ->where('client_id', $clientId)
            ->first(['authorization_id']);

        return $row === null ? null : (string) $row->authorization_id;
    }

    private function authorizationFromRefreshToken(string $token, string $clientId): ?string
    {
        $payload = $this->refreshTokens->inspect($token);
        if ($payload === null || ($payload['client_id'] ?? null) !== $clientId) {
            return null;
        }

        $identifier = $payload['refresh_token_id'] ?? null;
        if (! is_string($identifier) || $identifier === '') {
            return null;
        }

        $row = DB::table('oauth_refresh_tokens')
            ->where('id', $identifier)
            ->where('client_id', $clientId)
            ->first(['authorization_id']);

        return $row === null ? null : (string) $row->authorization_id;
    }
}
