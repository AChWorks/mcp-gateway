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
        ?LocalSocks5Route $relay, OutboundHttpBudget $budget, Closure $guard, bool $verifyCertificate = true): DownstreamOAuthGrant
    {
        $scope = DownstreamOAuthGrantScope::forTarget($target);
        $guard();
        $existing = $this->current($scope, $binding);
        if ($existing !== null && $existing->tokens->accessUsable(CarbonImmutable::now())) {
            return $existing;
        }

        // Wait only within the original acquisition budget, not a new
        // budget for each competing worker. The resource API request has
        // not been dispatched and retains its separate transport budget.
        $startedNs = hrtime(true);
        if ($budget->requestSeconds > intdiv(PHP_INT_MAX - $startedNs, 1_000_000_000)) {
            throw new OutboundRequestException('runtime', 'Outbound request timeout configuration is invalid.', [], true);
        }
        if ($budget->deadlineNs === null) {
            $budget = new OutboundHttpBudget($budget->connectSeconds, $budget->requestSeconds,
                $budget->responseBytes, $startedNs + $budget->requestSeconds * 1_000_000_000);
        }
        $deadline = $budget->deadlineNs;
        $waited = false;
        while (true) {
            $remaining = self::remaining($deadline, $waited);
            // Preserve single-flight acquisition per Target. A finite lease
            // covers settlement as well as acquisition. Keep the existing
            // request-duration floor for the lease; it never extends this
            // caller's acquisition deadline.
            $leaseSeconds = max($budget->requestSeconds, intdiv($remaining - 1, 1_000_000_000) + 1) + 1;
            $lock = Cache::lock('oauth-machine:'.$scope->targetRecordId, $leaseSeconds);
            if ($lock->get()) {
                break;
            }
            $waited = true;

            // The holder may have committed before releasing its lock.
            // Reuse only a usable, matching committed grant, with current
            // authority rechecked before returning it to the caller.
            $existing = $this->current($scope, $binding);
            if ($existing !== null && $existing->tokens->accessUsable(CarbonImmutable::now())) {
                $guard();
                self::remaining($deadline, true);

                return $existing;
            }

            // Match Laravel's normal lock polling cadence, shortened at
            // the deadline. No new usage ceiling or additional service.
            usleep(min(250_000, max(1, intdiv(self::remaining($deadline, true), 1000))));
        }
        try {
            $guard();
            self::remaining($deadline, $waited);
            $existing = $this->current($scope, $binding);
            if ($existing !== null && $existing->tokens->accessUsable(CarbonImmutable::now())) {
                $grant = $existing;
            } else {
                $endpoint = OAuthEndpoint::fromUrl($profile['token_endpoint'], allowHttp: true);
                $scopes = OAuthScopeSet::fromList($profile['scopes'] ?? []);
                $dispatch = static function () use ($guard, $lock): void {
                    $guard();
                    if (! $lock instanceof Lock || ! $lock->isOwnedByCurrentProcess()) {
                        throw new OutboundRequestException('oauth_profile_changed', 'The service token acquisition was superseded.', [], true);
                    }
                };
                $beforeDispatch = static function () use ($dispatch, $deadline, $waited): void {
                    $dispatch();
                    self::remaining($deadline, $waited);
                };
                $response = $this->exchange->forWebEndpoint($resource, $verifyCertificate)->postForm($endpoint, [
                    'grant_type' => 'client_credentials',
                    ...($scopes === [] ? [] : ['scope' => implode(' ', $scopes)]),
                    ...(($profile['resource_indicator'] ?? null) === null ? [] : ['resource' => $profile['resource_indicator']]),
                ], fn () => DownstreamOAuthClientAuthentication::build($profile['auth_method'], $profile['client_id'],
                    $profile['client_secret'] ?? null, $profile['issuer'], $profile['assertion_audience'], $endpoint, $this->signer),
                    $relay, $beforeDispatch, 'Service client authentication is unavailable.', 'Service token destination is unavailable.', $budget);
                $tokens = DownstreamOAuthTokenResponse::parse($response, $scopes);
                // A service grant is reacquired, never treated as a personal
                // refresh flow. RFC 6749 says refresh should not be returned.
                $material = $tokens->material();
                $material['refresh_token'] = null;
                $material['refresh_expires_at'] = null;
                $tokens = DownstreamOAuthTokens::fromMaterial($material);

                $grant = DB::transaction(function () use ($target, $scope, $binding, $resource, $profile, $tokens, $dispatch): DownstreamOAuthGrant {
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
            }
        } finally {
            $lock->release();
        }
        // A received token can be retained for other requests even if
        // this caller's acquisition budget elapsed during settlement or
        // lock release. Never continue to a resource dispatch on timeout.
        self::remaining($deadline, $waited);

        return $grant;
    }

    private static function remaining(int $deadline, bool $waited): int
    {
        $now = hrtime(true);
        if ($deadline <= $now) {
            throw new OutboundRequestException(
                $waited ? 'oauth_token_acquisition_pending' : 'network_failure',
                'The service token acquisition deadline elapsed before the API request.',
                ['failure_origin' => 'gateway_admission', 'failure_stage' => 'deadline_before_dispatch'],
                true,
            );
        }

        return $deadline - $now;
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
