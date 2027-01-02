<?php

namespace App\Infrastructure\Connectors\GenericRest;

use App\Application\Targets\TargetCheckEvidence;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Http\Api\ApiHttpBudgets;
use App\Infrastructure\Http\OAuthEndpoint;
use App\Infrastructure\Http\OutboundHttpBudget;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\OutboundTargetPolicy;
use App\Infrastructure\Http\SafeHttpResponse;
use App\Infrastructure\OAuth\DownstreamOAuthBinding;
use App\Infrastructure\OAuth\DownstreamOAuthClientDocument;
use App\Infrastructure\OAuth\DownstreamOAuthDiscovery;
use App\Infrastructure\OAuth\DownstreamOAuthGrantScope;
use App\Infrastructure\OAuth\DownstreamOAuthLifecycle;
use App\Infrastructure\OAuth\DownstreamOAuthMachineGrant;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use App\Infrastructure\OAuth\DownstreamOAuthProvider;
use App\Infrastructure\OAuth\DownstreamOAuthRegistration;
use App\Infrastructure\OAuth\OAuthBearerChallenge;
use App\Infrastructure\OAuth\OAuthScopeSet;
use App\Models\User;
use App\Support\CorrelationId;
use Carbon\CarbonImmutable;
use Closure;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/** REST provider enrollment and exact resource authority; protocol and custody remain shared. */
final readonly class GenericRestOAuth
{
    public const PURPOSE = 'delegated_oauth';

    public function __construct(
        private RestTargetAuthority $authority,
        private ApiHttpBudgets $budgets,
        private OutboundTargetPolicy $policy,
        private DownstreamOAuthDiscovery $discovery,
        private DownstreamOAuthLifecycle $lifecycle,
        private DownstreamOAuthMachineGrant $machine,
        private ActivityRecorder $activity,
    ) {}

    public static function isOAuth(string $mode): bool
    {
        return in_array($mode, ['user_oauth', 'client_credentials'], true);
    }

    private function budget(): OutboundHttpBudget
    {
        return $this->budgets->restOAuth();
    }

    /** @return array<string,mixed> */
    public function discover(Target $target, Closure $authorize, string $issuer): array
    {
        $config = $this->authority->configuration($target);
        $route = $this->authority->route($target);
        if (! self::isOAuth($config->auth_mode)) {
            self::fail('oauth_target_unavailable', 'Select an OAuth authentication mode first.');
        }

        return $this->discovery->forWebEndpoint($config->base_url, $config->verify_tls)->issuerMetadata($issuer,
            $this->authority->guard($target, $config, $route, $authorize, allowPaused: true),
            $route, $this->budget());
    }

    public function revision(Target $target): string
    {
        $config = $this->authority->configuration($target);

        return hash('sha256', json_encode([$config->binding_id, $config->verify_tls, $target->transportAuthorityFingerprint(),
            DownstreamOAuthProfile::forTarget($target)?->revision], JSON_THROW_ON_ERROR));
    }

    /** Save explicitly reviewed metadata or operator-supplied provider endpoints.
     * @param  array<string,mixed>  $metadata
     * @param  list<string>  $scopes
     */
    public function configure(Target $target, Closure $authorize, string $revision, string $issuer, array $metadata,
        string $clientId, string $method, #[\SensitiveParameter] ?string $secret, array $scopes,
        ?string $resourceIndicator, string $audience = 'endpoint'): void
    {
        $config = $this->authority->configuration($target);
        if (! self::isOAuth($config->auth_mode) || $clientId === '' || ! in_array($audience, ['issuer', 'endpoint'], true)
            || ! in_array($method, ['none', 'client_secret_basic', 'client_secret_post', 'private_key_jwt'], true)
            || ($config->auth_mode === 'client_credentials' && $method === 'none')) {
            self::fail('oauth_registration_unavailable', 'The selected OAuth client configuration is invalid.');
        }
        if (! hash_equals($this->revision($target), $revision)) {
            self::fail('oauth_profile_changed', 'Reload the provider settings before saving.');
        }
        $route = $this->authority->route($target);
        $guard = $this->authority->guard($target, $config, $route, $authorize, allowPaused: true);
        $guard();
        $issuerEndpoint = OAuthEndpoint::fromUrl($issuer, allowHttp: true);
        $this->policy->forWebEndpoint($config->base_url, $config->verify_tls)->assertOAuthEndpointSyntax($issuerEndpoint);
        if ($issuerEndpoint->query !== null || ($metadata['issuer'] ?? null) !== $issuer) {
            self::fail('oauth_issuer_mismatch', 'The registered issuer must match the provider configuration.');
        }
        $scopes = OAuthScopeSet::fromList($scopes);
        if ($resourceIndicator !== null && (preg_match('/^[A-Za-z][A-Za-z0-9+.-]*:[^#\x00-\x20\x7f]+$/D', $resourceIndicator) !== 1)) {
            self::fail('invalid_input', 'The optional resource indicator must be an absolute URI without a fragment.');
        }
        $methods = DownstreamOAuthProvider::strings($metadata, 'token_endpoint_auth_methods_supported', ['client_secret_basic']);
        if (! in_array($method, $methods, true)
            || ($method === 'private_key_jwt' && ! in_array('RS256', DownstreamOAuthProvider::strings($metadata, 'token_endpoint_auth_signing_alg_values_supported'), true))) {
            self::fail('oauth_registration_unavailable', 'The selected client authentication is not supported by the provider configuration.');
        }
        $key = DownstreamOAuthClientDocument::callbackKey((string) $target->getKey(), $issuer);
        $old = DownstreamOAuthProfile::forTarget($target);
        $prior = $old->encrypted_profile ?? [];
        $oldClient = $prior['registration'] ?? [];
        if ($secret === null && $old !== null && $old->binding_id === $config->binding_id
            && ($prior['verify_tls'] ?? true) === $config->verify_tls
            && ($oldClient['client_id'] ?? null) === $clientId && ($oldClient['auth_method'] ?? null) === $method
            && ($oldClient['issuer'] ?? null) === $issuer && ($prior['provider']['token_endpoint'] ?? null) === ($metadata['token_endpoint'] ?? null)) {
            $secret = $oldClient['client_secret'] ?? null;
        }
        if (str_starts_with($method, 'client_secret_') && ($secret === null || $secret === '')) {
            self::fail('oauth_registration_unavailable', 'Enter the registered client secret.');
        }
        if (! str_starts_with($method, 'client_secret_')) {
            $secret = null;
        }
        $budget = $this->budget();
        if ($config->auth_mode === 'user_oauth') {
            $provider = DownstreamOAuthProvider::fromMetadata($issuer, $metadata, $this->policy->forWebEndpoint($config->base_url, $config->verify_tls));
            $registration = DownstreamOAuthRegistration::preRegistered($provider, $clientId,
                DownstreamOAuthClientDocument::redirectUri($key), $method, $secret, $audience);
            $providerMaterial = $provider->material();
            $registrationMaterial = $registration->material();
            $endpoints = [$provider->authorization, $provider->token, $provider->revocation];
        } else {
            if (! in_array('client_credentials', DownstreamOAuthProvider::strings($metadata, 'grant_types_supported'), true)
                || ! is_string($metadata['token_endpoint'] ?? null)) {
                self::fail('oauth_registration_unavailable', 'The provider configuration must support client_credentials.');
            }
            $token = OAuthEndpoint::fromUrl($metadata['token_endpoint'], allowHttp: true);
            $providerMaterial = ['issuer' => $issuer, 'token_endpoint' => $token->url,
                'grant_types_supported' => ['client_credentials'], 'token_endpoint_auth_methods_supported' => $methods];
            $registrationMaterial = ['issuer' => $issuer, 'client_id' => $clientId,
                'auth_method' => $method, 'client_secret' => $secret, 'assertion_audience' => $audience];
            $endpoints = [$token];
        }
        foreach ($endpoints as $endpoint) {
            if ($endpoint !== null) {
                $this->policy->forWebEndpoint($config->base_url, $config->verify_tls)->validateOAuthEndpoint($endpoint, $budget->deadlineNs);
            }
        }
        $material = ['state' => 'ready', 'mode' => $config->auth_mode, 'provider' => $providerMaterial,
            ...($config->verify_tls ? [] : ['verify_tls' => false]),
            'registration' => $registrationMaterial, 'scopes' => $scopes, 'resource_indicator' => $resourceIndicator];
        DB::transaction(function () use ($target, $config, $guard, $revision, $key, $material): void {
            $locked = Target::query()->whereKey($target->getKey())->lockForUpdate()->firstOrFail();
            $guard();
            if (! hash_equals($this->revision($locked), $revision)) {
                self::fail('oauth_profile_changed', 'The approved OAuth provider configuration changed.');
            }
            $old = DownstreamOAuthProfile::forTarget($locked);
            $oldMaterial = $old->encrypted_profile ?? [];
            if ($old !== null && $old->matches($locked, $config->binding_id)
                && array_diff_key($oldMaterial, ['grant_binding' => true]) === $material) {
                $this->activity->recordRequired(CorrelationId::current(), 'rest-provider-configure', 'success', $locked);

                return;
            }
            $material['grant_binding'] = hash('sha256', (string) Str::ulid());
            DownstreamOAuthProfile::query()->updateOrCreate(['target_record_id' => $locked->getKey()], [
                'revision' => hash('sha256', (string) Str::ulid()), 'callback_key' => $key,
                'binding_id' => $config->binding_id, 'route_hash' => DownstreamOAuthProfile::routeIdentity($locked),
                'encrypted_profile' => $material,
            ]);
            DownstreamOAuthGrantScope::forTarget($locked)->credentials(DownstreamOAuthMachineGrant::PURPOSE)->delete();
            TargetCheckEvidence::invalidateLocked($locked, TargetCheckEvidence::REST_AUTH);
            $locked->forceFill(['connection_state' => TargetConnectionState::Disconnected,
                'connected_at' => null, 'last_tested_at' => null, 'last_error_code' => null])->save();
            $this->activity->recordRequired(CorrelationId::current(), 'rest-provider-configure', 'success', $locked);
        });
    }

    private function profile(Target $target, GenericRestTargetConfig $config): DownstreamOAuthProfile
    {
        $profile = DownstreamOAuthProfile::forTarget($target);
        if ($profile === null || ! $profile->matches($target, $config->binding_id)
            || ($profile->encrypted_profile['state'] ?? null) !== 'ready'
            || ($profile->encrypted_profile['verify_tls'] ?? true) !== $config->verify_tls
            || ($profile->encrypted_profile['mode'] ?? null) !== $config->auth_mode) {
            self::fail('oauth_provider_required', 'Configure the registered OAuth provider first.');
        }

        return $profile;
    }

    /** @return Closure():void */
    private function profileGuard(DownstreamOAuthProfile $profile, Target $target, Closure $guard): Closure
    {
        return static function () use ($profile, $target, $guard): void {
            $guard();
            if (DownstreamOAuthProfile::forTarget($target)?->revision !== $profile->revision) {
                self::fail('oauth_profile_changed', 'The OAuth provider configuration changed before dispatch.');
            }
        };
    }

    public function binding(Target $target, User $user, Closure $authorize, bool $allowPaused = false): DownstreamOAuthBinding
    {
        $config = $this->authority->configuration($target);
        if ($config->auth_mode !== 'user_oauth') {
            self::fail('oauth_target_unavailable', 'This Target does not use personal OAuth.');
        }
        $profile = $this->profile($target, $config);
        $data = $profile->encrypted_profile;
        $provider = DownstreamOAuthProvider::fromMetadata($data['provider']['issuer'], $data['provider'], $this->policy->forWebEndpoint($config->base_url, $config->verify_tls));
        $registration = DownstreamOAuthRegistration::fromMaterial($data['registration'], $provider);
        if ($registration->redirectUri !== DownstreamOAuthClientDocument::redirectUri($profile->callback_key)) {
            self::fail('oauth_profile_changed', 'The Gateway callback URL changed. Review the provider registration.');
        }
        $route = $this->authority->route($target);
        $guard = $this->profileGuard($profile, $target,
            $this->authority->guard($target, $config, $route, $authorize, allowPaused: $allowPaused));

        return new DownstreamOAuthBinding($target, $user, self::PURPOSE, $config->base_url, $data['grant_binding'],
            $provider, $registration, $route, $this->budget(), $guard,
            sendResource: $data['resource_indicator'] !== null, resourceIndicator: $data['resource_indicator'],
            webEndpoint: $config->base_url, verifyCertificate: $config->verify_tls);
    }

    public function link(Target $target, User $user, Closure $authorize, string $session): string
    {
        $binding = $this->binding($target, $user, $authorize, true);
        $profile = DownstreamOAuthProfile::forTarget($target);
        if ($profile === null || ($profile->encrypted_profile['grant_binding'] ?? null) !== $binding->bindingHash) {
            self::fail('oauth_profile_changed', 'The approved OAuth provider configuration changed.');
        }
        $binding->assertCurrent();
        $scopes = $profile->encrypted_profile['scopes'];
        $grant = $this->lifecycle->current($binding);
        if ($grant !== null) {
            $scopes = OAuthScopeSet::union($scopes, $grant->tokens->scopes ?? [], $grant->requestedScopes, $grant->requiredScopes);
        }

        return $this->lifecycle->start($binding, $session, $scopes, (int) config('bridge.oauth.flow_ttl_seconds'), true);
    }

    public function hasPersonalState(Target $target, User $user): bool
    {
        $scope = DownstreamOAuthGrantScope::forUser($target, $user);

        return $scope->credentials(self::PURPOSE)->exists() || $scope->flows()->exists()
            || $scope->refreshIntents()->exists() || $scope->revocationIntents()->exists();
    }

    public function disconnectLocal(Target $target, User $user, Closure $authorize): void
    {
        $this->lifecycle->unlinkLocal(DownstreamOAuthGrantScope::forUser($target, $user), self::PURPOSE, static function () use ($authorize): void {
            if ($authorize() !== true) {
                self::fail('forbidden', 'Your current permission is unavailable.');
            }
        });
    }

    public function disconnect(Target $target, User $user, Closure $authorize): string
    {
        try {
            $binding = $this->binding($target, $user, $authorize, true);
        } catch (OutboundRequestException $exception) {
            if (! $authorize()) {
                throw $exception;
            }
            $this->disconnectLocal($target, $user, $authorize);

            return 'local_only';
        }

        return $this->lifecycle->disconnect($binding);
    }

    /** @return array<string,mixed> */
    public function status(Target $target, User $user, Closure $authorize): array
    {
        $scope = DownstreamOAuthGrantScope::forUser($target, $user);
        $linked = $scope->credentials(self::PURPOSE)->exists();
        $status = ['linked' => $linked, 'has_local_state' => $this->hasPersonalState($target, $user),
            'scopes' => [], 'scope_details_unknown' => false];
        if (! $authorize() || GenericRestTargetConfig::forTarget($target)?->auth_mode !== 'user_oauth') {
            return ['state' => 'local_cleanup_only', ...$status];
        }
        try {
            $binding = $this->binding($target, $user, $authorize, true);
            $binding->assertCurrent();
            $grant = $this->lifecycle->current($binding);
            if ($grant === null) {
                return ['state' => $linked ? 'reconnect_required' : 'not_linked', ...$status];
            }
            $state = match (true) {
                $scope->revocationIntents()->exists() => 'disconnect_pending',
                $scope->refreshIntents()->exists() => 'refresh_pending',
                $grant->reconnectRequired => 'reconnect_required',
                $grant->requiredScopes !== [] || $grant->scopeDetailsUnknown => 'additional_scope',
                $grant->refreshRequired || ! $grant->tokens->accessUsable(CarbonImmutable::now()) => $grant->tokens->refreshUsable(CarbonImmutable::now()) ? 'refresh_available' : 'reconnect_required',
                default => 'connected',
            };

            return ['state' => $state, ...$status, 'scopes' => $grant->requiredScopes, 'scope_details_unknown' => $grant->scopeDetailsUnknown];
        } catch (\Exception) {
            return ['state' => 'provider_unavailable', ...$status];
        }
    }

    /** Resolve one existing authorized account or Target-owned service grant. */
    public function prepare(Target $target, GenericRestTargetConfig $config, ?User $actor, Closure $authorize): RestOAuthAuthorization
    {
        $original = $this->authority->guard($target, $config, $this->authority->route($target), $authorize);
        $original();
        $profile = $this->profile($target, $config);
        $clientSecret = $profile->encrypted_profile['registration']['client_secret'] ?? null;
        if ($config->auth_mode === 'user_oauth') {
            if ($actor === null) {
                self::fail('oauth_personal_connection_required', 'Use Your connection to manage your own OAuth account.');
            }
            $binding = $this->binding($target, $actor, $authorize);
            $original();
            if ($binding->bindingHash !== $profile->encrypted_profile['grant_binding']) {
                self::fail('oauth_profile_changed', 'The OAuth provider configuration changed before dispatch.');
            }
            $grant = $this->lifecycle->ready($binding);
            $guard = function () use ($binding, $grant): void {
                $binding->assertCurrent();
                $this->lifecycle->assertGrant($binding, $grant);
            };
            $observe = function (SafeHttpResponse $response) use ($binding, $grant): void {
                if (in_array($response->status, [401, 403], true)) {
                    $challenge = OAuthBearerChallenge::fromResponse($response, allowHttp: str_starts_with($binding->resource, 'http://'));
                    if ($challenge !== null) {
                        $this->lifecycle->observeChallenge($binding, $grant, $challenge);
                    }
                }
            };
        } elseif ($config->auth_mode === 'client_credentials') {
            $profile = $this->profile($target, $config);
            $data = $profile->encrypted_profile;
            $route = $this->authority->route($target);
            $profileGuard = $this->profileGuard($profile, $target, $this->authority->guard($target, $config, $route, $authorize));
            $grant = $this->machine->ready($target, $data['grant_binding'], $config->base_url,
                [...$data['registration'], 'token_endpoint' => $data['provider']['token_endpoint'],
                    'scopes' => $data['scopes'], 'resource_indicator' => $data['resource_indicator']], $route, $this->budget(), $profileGuard, $config->verify_tls);
            $guard = fn () => $this->machine->assertGrant($target, $data['grant_binding'], $grant, $profileGuard);
            $observe = function (SafeHttpResponse $response) use ($target, $grant, $config): void {
                if ($response->status === 401 && OAuthBearerChallenge::fromResponse($response,
                    allowHttp: str_starts_with($config->base_url, 'http://'))?->error === 'invalid_token') {
                    $this->machine->invalidate($target, $grant);
                }
            };
        } else {
            self::fail('oauth_target_unavailable', 'This Target does not use OAuth.');
        }

        $secret = $grant->tokens->refreshToken();

        return new RestOAuthAuthorization(RestAuthentication::fromBindings([['mode' => 'bearer', 'secret' => $grant->tokens->accessToken()]]),
            array_values(array_filter([$secret, $clientSecret], 'is_string')), $guard, $observe);
    }

    private static function fail(string $code, string $message): never
    {
        throw new OutboundRequestException($code, $message, [], true);
    }
}
