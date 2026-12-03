<?php

namespace App\Infrastructure\Connectors\WpAiBridge;

use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\OAuth\DownstreamOAuthGrantScope;
use App\Infrastructure\OAuth\DownstreamOAuthStore;
use App\Infrastructure\OAuth\DownstreamOAuthVault;
use DateTimeImmutable;
use DateTimeInterface;
use RuntimeException;

/**
 * Connector-owned encrypted custody, never the generic Target model.
 * The immutable local Target record and stable external slug are both AAD-like
 * authenticated fields within Laravel's authenticated encrypted envelope.
 */
final class WpAiBridgeTargetVault
{
    public const PURPOSE = 'wordpress_oauth';

    public function __construct(private readonly DownstreamOAuthVault $vault) {}

    /** @param array{client_id:string,redirect_uri:string,resource_url:string,issuer_url:string,token_url:string,revocation_url:string,code_verifier:string} $context */
    public function sealFlow(Target $target, string $stateHash, array $context, int $expiresAt): string
    {
        return $this->vault->seal($this->scope($target), [
            'state_hash' => $stateHash,
            'expires_at' => $expiresAt,
            ...$context,
        ]);
    }

    /**
     * @param  object  $flow  Database row from downstream_oauth_flows
     * @return array{client_id:string,redirect_uri:string,resource_url:string,issuer_url:string,token_url:string,revocation_url:string,code_verifier:string}
     */
    public function openFlow(Target $target, object $flow): array
    {
        $payload = $this->vault->open($this->scope($target), (string) $flow->encrypted_context);
        if (! $this->scope($target)->matchesJournal($flow)
            || ! hash_equals((string) $flow->state_hash, (string) ($payload['state_hash'] ?? ''))
            || (int) ($payload['expires_at'] ?? 0) !== (int) (new DateTimeImmutable((string) $flow->expires_at))->getTimestamp()) {
            throw new RuntimeException('OAuth flow Target/state binding is invalid.');
        }

        $result = [];
        foreach (['client_id', 'redirect_uri', 'resource_url', 'issuer_url', 'token_url', 'revocation_url', 'code_verifier'] as $key) {
            $value = $payload[$key] ?? null;
            if (! is_string($value) || $value === '' || strlen($value) > 2048) {
                throw new RuntimeException('OAuth flow context is incomplete.');
            }
            $result[$key] = $value;
        }

        return $result;
    }

    /** @param list<string> $scopes */
    public function sealCredential(
        Target $target,
        string $clientId,
        string $resourceUrl,
        string $accessToken,
        string $refreshToken,
        ?DateTimeInterface $expiresAt,
        array $scopes,
    ): string {
        if ($accessToken === '' || $refreshToken === '' || strlen($accessToken) > 8192 || strlen($refreshToken) > 8192) {
            throw new RuntimeException('OAuth credential material is invalid.');
        }

        return $this->vault->seal($this->scope($target), [
            'purpose' => self::PURPOSE,
            'client_id' => $clientId,
            'resource_url' => $resourceUrl,
            'access_token' => $accessToken,
            'refresh_token' => $refreshToken,
            'access_expires_at' => $expiresAt?->format(DATE_ATOM),
            'scopes' => array_values(array_unique($scopes)),
        ]);
    }

    /** @return array{client_id:string,resource_url:string,access_token:string,refresh_token:string,access_expires_at:?DateTimeImmutable,scopes:list<string>} */
    public function openCredential(Target $target, TargetCredential $credential): array
    {
        if (! $this->scope($target)->matchesCredential($credential) || $credential->purpose !== self::PURPOSE) {
            throw new RuntimeException('Credential ownership or purpose is invalid.');
        }

        $metadata = DownstreamOAuthStore::metadata()
            ->where('credential_id', $credential->getKey())->first();
        if ($metadata === null) {
            throw new RuntimeException('WordPress credential metadata is missing.');
        }

        $payload = $this->vault->open($this->scope($target), $credential->encrypted_payload);
        $clientId = (string) $metadata->client_id;
        $resourceUrl = (string) $metadata->resource_url;
        $binding = hash('sha256', (string) $target->getKey()."\0".$target->target_id."\0".$clientId."\0".$resourceUrl);
        if (($payload['purpose'] ?? null) !== self::PURPOSE
            || ! hash_equals($binding, (string) $metadata->binding_hash)
            || ! hash_equals($clientId, (string) ($payload['client_id'] ?? ''))
            || ! hash_equals($resourceUrl, (string) ($payload['resource_url'] ?? ''))) {
            throw new RuntimeException('WordPress credential binding is invalid.');
        }

        $accessToken = $payload['access_token'] ?? null;
        $refreshToken = $payload['refresh_token'] ?? null;
        $scopes = $payload['scopes'] ?? null;
        if (! is_string($accessToken) || $accessToken === '' || strlen($accessToken) > 8192
            || ! is_string($refreshToken) || $refreshToken === '' || strlen($refreshToken) > 8192
            || ! is_array($scopes)) {
            throw new RuntimeException('WordPress credential payload is invalid.');
        }
        $scopeValues = [];
        foreach ($scopes as $scope) {
            if (! is_string($scope) || $scope === '' || strlen($scope) > 128) {
                throw new RuntimeException('WordPress credential scope is invalid.');
            }
            $scopeValues[] = $scope;
        }
        $expiresAt = $payload['access_expires_at'] ?? null;
        if ($expiresAt !== null && (! is_string($expiresAt) || strlen($expiresAt) > 80)) {
            throw new RuntimeException('WordPress credential expiration is invalid.');
        }

        return [
            'client_id' => $clientId,
            'resource_url' => $resourceUrl,
            'access_token' => $accessToken,
            'refresh_token' => $refreshToken,
            'access_expires_at' => $expiresAt === null ? null : new DateTimeImmutable($expiresAt),
            'scopes' => $scopeValues,
        ];
    }

    private function scope(Target $target): DownstreamOAuthGrantScope
    {
        if ($target->connector_type !== 'wp_ai_bridge') {
            throw new RuntimeException('WordPress credential ownership is invalid.');
        }

        return DownstreamOAuthGrantScope::forTarget($target);
    }
}
