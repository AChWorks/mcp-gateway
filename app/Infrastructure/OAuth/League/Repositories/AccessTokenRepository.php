<?php

namespace App\Infrastructure\OAuth\League\Repositories;

use App\Infrastructure\OAuth\ClientProfileRegistry;
use App\Infrastructure\OAuth\League\Entities\AccessTokenEntity;
use App\Infrastructure\OAuth\OAuthAuthorizationStore;
use App\Infrastructure\OAuth\OAuthClientAuthDiagnostic;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\UniqueTokenIdentifierConstraintViolationException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;

final readonly class AccessTokenRepository implements AccessTokenRepositoryInterface
{
    public function __construct(private OAuthAuthorizationStore $authorizations, private ClientProfileRegistry $profiles) {}

    public function getNewToken(
        ClientEntityInterface $clientEntity,
        array $scopes,
        ?string $userIdentifier = null,
    ): AccessTokenEntityInterface {
        $token = new AccessTokenEntity;
        $token->setClient($clientEntity);

        if ($userIdentifier !== null) {
            $token->setUserIdentifier($userIdentifier);
        }

        foreach ($scopes as $scope) {
            $token->addScope($scope);
        }

        return $token;
    }

    public function persistNewAccessToken(AccessTokenEntityInterface $accessTokenEntity): void
    {
        $userIdentifier = $accessTokenEntity->getUserIdentifier();
        if ($userIdentifier === null) {
            throw new \RuntimeException('Access token is missing its user identifier.');
        }

        $this->persist($accessTokenEntity->getIdentifier(), $accessTokenEntity->getClient()->getIdentifier(),
            $userIdentifier, $this->scopeIdentifiers($accessTokenEntity->getScopes()), $accessTokenEntity->getExpiryDateTime());
    }

    public function persistPersonal(string $id, int $userId, string $scope, string $label, ?\DateTimeImmutable $expires): void
    {
        $this->persist($id, 'personal', (string) $userId, [$scope], $expires, $label);
    }

    /** @param list<string> $scopes */
    private function persist(string $id, string $clientId, string $userIdentifier, array $scopes, ?\DateTimeImmutable $expires, ?string $label = null): void
    {
        $resource = (string) config('oauth.resource');
        $authorizationId = $this->authorizations->activeId(
            $clientId,
            $userIdentifier,
            $resource,
            $scopes,
        );

        try {
            DB::table('oauth_access_tokens')->insert([
                'id' => $id,
                'authorization_id' => $authorizationId,
                'client_id' => $clientId,
                'user_id' => (int) $userIdentifier,
                'resource' => $resource,
                'scopes' => json_encode($scopes, JSON_THROW_ON_ERROR),
                'expires_at' => $expires,
                'personal_label' => $label,
                'revoked_at' => null,
                'created_at' => now(),
                'updated_at' => now(),
            ]);
        } catch (QueryException $exception) {
            if (in_array((string) $exception->getCode(), ['23000', '19'], true)) {
                throw UniqueTokenIdentifierConstraintViolationException::create();
            }

            throw $exception;
        }
    }

    public function revokeAccessToken(string $tokenId): void
    {
        DB::table('oauth_access_tokens')
            ->where('id', $tokenId)
            ->whereNull('revoked_at')
            ->update(['revoked_at' => now(), 'updated_at' => now()]);
    }

    /** @return array{user:int,scopes:array<mixed>}|null */
    public function personalIdentity(string $id): ?array
    {
        $row = $this->findToken($id);
        if ($row === null || $row->client_id !== 'personal' || $row->personal_label === null
            || $this->tokenRejectionReason($row) !== null) {
            return null;
        }

        $scopes = json_decode((string) $row->scopes, true);

        return is_array($scopes) ? ['user' => (int) $row->user_id, 'scopes' => $scopes] : null;
    }

    public function isAccessTokenRevoked(string $tokenId): bool
    {
        $reason = $this->tokenRejectionReason($this->findToken($tokenId));
        if ($reason !== null) {
            OAuthClientAuthDiagnostic::remember('resource_token', $reason);
        }

        return $reason !== null;
    }

    /**
     * Revalidate the exact bearer AND its parent consent at the final MCP
     * effect boundary. Identity is supplied only by the verified HTTP
     * middleware, never by MCP Tool arguments or caller-controlled metadata.
     */
    public function dispatchAuthorizationId(
        string $tokenId, int $userId, string $clientId, string $profileKey, int $profileGeneration,
    ): ?string {
        $row = $this->findToken($tokenId);
        $reason = $this->tokenRejectionReason($row);
        if ($row === null || $reason !== null) {
            OAuthClientAuthDiagnostic::remember('resource_token', $reason ?? 'token_record_unavailable');

            return null;
        }
        $reason = match (true) {
            (int) $row->user_id !== $userId || (int) $row->authorization_user_id !== $userId => 'token_user_mismatch',
            ! hash_equals((string) $row->client_id, $clientId) => 'token_client_mismatch',
            ! hash_equals((string) $row->client_profile_key, $profileKey)
                || (int) $row->client_profile_generation !== $profileGeneration => 'token_profile_mismatch',
            (string) $row->authorization_resource !== (string) config('oauth.resource')
                || ! hash_equals((string) $row->authorization_resource_hash, hash('sha256', (string) config('oauth.resource'))) => 'consent_resource_mismatch',
            default => null,
        };
        if ($reason !== null) {
            OAuthClientAuthDiagnostic::remember('resource_binding', $reason);

            return null;
        }

        $scope = (string) config('oauth.scope');
        $tokenScopes = json_decode((string) $row->scopes, true);
        $consentScopes = json_decode((string) $row->authorization_scopes, true);
        if (! is_array($tokenScopes) || ! in_array($scope, $tokenScopes, true)
            || ! is_array($consentScopes) || ! in_array($scope, $consentScopes, true)) {
            OAuthClientAuthDiagnostic::remember('resource_binding', 'token_or_consent_scope_mismatch');

            return null;
        }

        return (string) $row->authorization_id;
    }

    private function findToken(string $tokenId): ?object
    {
        return DB::table('oauth_access_tokens as tokens')
            ->join('oauth_authorizations as authorizations', 'authorizations.id', '=', 'tokens.authorization_id')
            ->join('users', 'users.id', '=', 'tokens.user_id')
            ->where('tokens.id', $tokenId)
            ->select([
                'tokens.user_id',
                'tokens.authorization_id',
                'tokens.client_id',
                'tokens.resource',
                'tokens.scopes',
                'tokens.expires_at',
                'tokens.personal_label',
                'tokens.revoked_at',
                'authorizations.user_id as authorization_user_id',
                'authorizations.client_id as authorization_client_id',
                'authorizations.client_profile_key',
                'authorizations.client_profile_generation',
                'authorizations.resource as authorization_resource',
                'authorizations.resource_hash as authorization_resource_hash',
                'authorizations.scopes as authorization_scopes',
                'authorizations.revoked_at as authorization_revoked_at',
                'users.access_enabled as user_access_enabled',
                'users.ai_access_enabled as user_ai_access_enabled',
            ])
            ->first();
    }

    private function tokenRejectionReason(?object $row): ?string
    {
        if ($row === null) {
            // The joined record can be absent for a missing token, consent
            // or user. Do not infer which record disappeared.
            return 'token_record_unavailable';
        }

        return match (true) {
            $row->revoked_at !== null => 'token_revoked',
            $row->authorization_revoked_at !== null => 'consent_revoked',
            ! (bool) $row->user_access_enabled => 'user_access_disabled',
            ! (bool) $row->user_ai_access_enabled => 'user_ai_access_disabled',
            (int) $row->user_id !== (int) $row->authorization_user_id => 'token_user_mismatch',
            ! hash_equals((string) $row->client_id, (string) $row->authorization_client_id) => 'token_client_mismatch',
            ! $this->profiles->authorizes(
                (string) $row->client_id,
                is_string($row->client_profile_key) ? $row->client_profile_key : null,
                $row->client_profile_generation === null ? null : (int) $row->client_profile_generation,
            ) => 'token_profile_unavailable',
            (string) $row->resource !== (string) config('oauth.resource') => 'token_resource_mismatch',
            $row->expires_at === null && ($row->client_id !== 'personal' || $row->personal_label === null) => 'token_expired',
            $row->expires_at !== null && now()->gte($row->expires_at) => 'token_expired',
            default => null,
        };
    }

    /** @param ScopeEntityInterface[] $scopes
     * @return list<string>
     */
    private function scopeIdentifiers(array $scopes): array
    {
        $identifiers = array_map(
            static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(),
            $scopes,
        );
        sort($identifiers, SORT_STRING);

        return array_values(array_unique($identifiers));
    }
}
