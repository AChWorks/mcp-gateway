<?php

namespace App\Infrastructure\OAuth;

use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Connectors\Relay\LocalSocks5Route;
use App\Infrastructure\Http\OAuthEndpoint;
use App\Infrastructure\Http\OutboundHttpBudget;
use App\Infrastructure\Http\OutboundRequestException;
use Carbon\CarbonImmutable;
use Closure;
use Illuminate\Cache\Lock;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;

/** Target-owned client_credentials acquisition and custody, not a personal grant. */
final readonly class DownstreamOAuthMachineGrant
{
    public const PURPOSE = 'client_credentials_oauth';

    public function __construct(
        private DownstreamOAuthVault $vault,
        private DownstreamOAuthExchange $exchange,
        private GatewayBridgeClientIdentity $signer,
    ) {}

    /** @param array<string,mixed> $profile
     * @param  Closure():void  $guard
     */
    public function ready(Target $target, string $binding, string $resource, #[\SensitiveParameter] array $profile,
        ?LocalSocks5Route $relay, OutboundHttpBudget $budget, Closure $guard): DownstreamOAuthGrant
    {
        $scope = DownstreamOAuthGrantScope::forTarget($target);
        $guard();
        $existing = $this->current($scope, $binding);
        if ($existing !== null && $existing->tokens->accessUsable(CarbonImmutable::now())) {
            return $existing;
        }

        // A client_credentials exchange can issue an additional token, but
        // never replays an API operation. Serialize acquisition per Target.
        $lock = Cache::lock('oauth-machine:'.$scope->targetRecordId, max($budget->requestSeconds, (int) ceil((($budget->deadlineNs ?? hrtime(true)) - hrtime(true)) / 1e9)) + 1);
        if (! $lock->get()) {
            throw new OutboundRequestException('oauth_token_acquisition_pending', 'A service token acquisition is already in progress.', [], true);
        }
        try {
            $guard();
            $existing = $this->current($scope, $binding);
            if ($existing !== null && $existing->tokens->accessUsable(CarbonImmutable::now())) {
                return $existing;
            }
            $endpoint = OAuthEndpoint::fromUrl($profile['token_endpoint']);
            $scopes = OAuthScopeSet::fromList($profile['scopes'] ?? []);
            $dispatch = static function () use ($guard, $lock): void {
                $guard();
                if (! $lock instanceof Lock || ! $lock->isOwnedByCurrentProcess()) {
                    throw new OutboundRequestException('oauth_profile_changed', 'The service token acquisition was superseded.', [], true);
                }
            };
            $response = $this->exchange->postForm($endpoint, [
                'grant_type' => 'client_credentials',
                ...($scopes === [] ? [] : ['scope' => implode(' ', $scopes)]),
                ...(($profile['resource_indicator'] ?? null) === null ? [] : ['resource' => $profile['resource_indicator']]),
            ], fn () => DownstreamOAuthClientAuthentication::build($profile['auth_method'], $profile['client_id'],
                $profile['client_secret'] ?? null, $profile['issuer'], $profile['assertion_audience'], $endpoint, $this->signer),
                $relay, $dispatch, 'Service client authentication is unavailable.', 'Service token destination is unavailable.', $budget);
            $tokens = DownstreamOAuthTokenResponse::parse($response, $scopes);
            // A service grant is reacquired, never treated as a personal
            // refresh flow. RFC 6749 says refresh should not be returned.
            $material = $tokens->material();
            $material['refresh_token'] = null;
            $material['refresh_expires_at'] = null;
            $tokens = DownstreamOAuthTokens::fromMaterial($material);

            return DB::transaction(function () use ($target, $scope, $binding, $resource, $profile, $tokens, $dispatch): DownstreamOAuthGrant {
                Target::query()->whereKey($target->getKey())->lockForUpdate()->firstOrFail();
                $dispatch();
                $scope->credentials(self::PURPOSE)->delete();
                $credential = DownstreamOAuthStore::createCredential($scope, self::PURPOSE,
                    $this->vault->seal($scope, ['binding_hash' => $binding, 'tokens' => $tokens->material()]), [
                        'client_id' => $profile['client_id'], 'resource_url' => $resource,
                        'binding_hash' => $binding, ...$tokens->expiryMetadata(),
                    ]);

                return new DownstreamOAuthGrant($credential, $tokens, 1, false, false, []);
            });
        } finally {
            $lock->release();
        }
    }

    private function current(DownstreamOAuthGrantScope $scope, string $binding): ?DownstreamOAuthGrant
    {
        $credential = $scope->credentials(self::PURPOSE)->first();
        if (! $credential instanceof TargetCredential) {
            return null;
        }
        $metadata = DownstreamOAuthStore::metadata()->where('credential_id', $credential->getKey())->first();
        if ($metadata === null || $metadata->binding_hash !== $binding) {
            return null;
        }
        $data = $this->vault->open($scope, $credential->encrypted_payload);
        if (($data['binding_hash'] ?? null) !== $binding || ! is_array($data['tokens'] ?? null)) {
            throw new OutboundRequestException('credential_unavailable', 'The service token binding is invalid.', [], true);
        }

        return new DownstreamOAuthGrant($credential, DownstreamOAuthTokens::fromMaterial($data['tokens']), (int) $metadata->generation, false, false, []);
    }

    /** @param Closure():void $guard */
    public function assertGrant(Target $target, string $binding, DownstreamOAuthGrant $grant, Closure $guard): void
    {
        $guard();
        $current = $this->current(DownstreamOAuthGrantScope::forTarget($target), $binding);
        if ($current === null || $current->credential->dispatchFingerprint() !== $grant->credential->dispatchFingerprint()
            || ! $current->tokens->accessUsable(CarbonImmutable::now())) {
            throw new OutboundRequestException('credential_changed', 'The service token changed before dispatch.', [], true);
        }
    }

    /** An explicit invalid_token response invalidates only the exact dispatched grant. */
    public function invalidate(Target $target, DownstreamOAuthGrant $grant): void
    {
        DB::transaction(function () use ($target, $grant): void {
            if (Target::query()->whereKey($target->getKey())->lockForUpdate()->first() === null) {
                return;
            }
            $query = DownstreamOAuthGrantScope::forTarget($target)->credentials(self::PURPOSE);
            $current = $query->first();
            if ($current?->dispatchFingerprint() === $grant->credential->dispatchFingerprint()) {
                $query->delete();
            }
        });
    }
}
