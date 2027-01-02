<?php

namespace App\Infrastructure\Connectors\GenericMcp;

use App\Application\Targets\TargetOperationGate;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Infrastructure\Connectors\Relay\ConnectionRelayRoutes;
use App\Infrastructure\Http\OutboundHttpBudget;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\OutboundTargetPolicy;
use App\Infrastructure\Http\SafeHttpClient;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use App\Infrastructure\Mcp\OutboundMcpConnection;
use App\Infrastructure\Mcp\OutboundMcpTransport;
use App\Infrastructure\OAuth\DownstreamOAuthBinding;
use App\Infrastructure\OAuth\DownstreamOAuthClientDocument;
use App\Infrastructure\OAuth\DownstreamOAuthDiscovery;
use App\Infrastructure\OAuth\DownstreamOAuthGrantScope;
use App\Infrastructure\OAuth\DownstreamOAuthLifecycle;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use App\Infrastructure\OAuth\DownstreamOAuthProvider;
use App\Infrastructure\OAuth\DownstreamOAuthRegistration;
use App\Infrastructure\OAuth\OAuthScopeSet;
use App\Models\User;
use App\Support\CorrelationId;
use Carbon\CarbonImmutable;
use Closure;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/** Generic MCP owns resource discovery and admission; OAuth owns protocol and custody. */
final readonly class GenericMcpOAuth
{
    public const PURPOSE = 'delegated_oauth';

    public function __construct(
        private DownstreamOAuthDiscovery $discovery,
        private DownstreamOAuthLifecycle $lifecycle,
        private OutboundTargetPolicy $policy,
        private SafeHttpClient $http,
        private OutboundMcpTransport $transport,
        private ConnectionRelayRoutes $relays,
    ) {}

    public function budget(): OutboundHttpBudget
    {
        $connect = (int) config('generic_mcp.connect_timeout_seconds');
        $request = (int) config('generic_mcp.request_timeout_seconds');
        $duration = (int) config('generic_mcp.operation_timeout_seconds');
        $now = hrtime(true);
        if ($duration < 1 || $duration > intdiv(PHP_INT_MAX - $now, 1000000000)) {
            self::fail('invalid_configuration', 'The MCP HTTP budget is invalid.');
        }

        return new OutboundHttpBudget($connect, max($connect, $request),
            (int) config('generic_mcp.response_max_bytes'), $now + $duration * 1000000000);
    }

    public function configuration(Target $target): GenericMcpTargetConfig
    {
        $config = GenericMcpTargetConfig::forTarget($target);
        if ($config === null || $target->connector_type !== GenericMcpTargetConfig::TYPE
            || $config->auth_mode !== 'user_oauth' || $config->isPrivate() || $target->usesReverseRoute()) {
            self::fail('oauth_target_unavailable', 'User OAuth is available for a registered public HTTPS Generic MCP Target.');
        }

        return $config;
    }

    /** @return Closure():void */
    private function guard(Target $target, GenericMcpTargetConfig $config, Closure $authorize,
        ?string $profileRevision = null, bool $allowPaused = false): Closure
    {
        return function () use ($target, $config, $authorize, $profileRevision, $allowPaused): void {
            $fresh = Target::query()->find($target->getKey());
            $current = GenericMcpTargetConfig::forTarget($target);
            if (! $authorize() || $fresh === null || $fresh->connector_type !== GenericMcpTargetConfig::TYPE
                || $current === null || $current->auth_mode !== 'user_oauth' || $current->isPrivate()
                || $current->binding_id !== $config->binding_id || $current->endpoint_url !== $config->endpoint_url
                || $current->verify_tls !== $config->verify_tls
                || $fresh->transportAuthorityFingerprint() !== $target->transportAuthorityFingerprint()) {
                self::fail('target_changed', 'The Target configuration, route or current permission changed.');
            }
            if (! $allowPaused && TargetOperationGate::isPaused($fresh)) {
                self::fail('target_paused', 'Resume Target operations before starting authorization or using this account.');
            }
            if ($profileRevision !== null && DownstreamOAuthProfile::forTarget($fresh)?->revision !== $profileRevision) {
                self::fail('oauth_profile_changed', 'The approved OAuth provider configuration changed.');
            }
        };
    }

    /** @return array<string,mixed> Discovery evidence, never yet approved client credentials. */
    public function discover(Target $target, Closure $authorize, ?string $issuer = null): array
    {
        $config = $this->configuration($target);
        $relay = $this->relays->httpRouteForTarget($target);
        $budget = $this->budget();
        $existing = DownstreamOAuthProfile::forTarget($target);
        $binding = $this->guard($target, $config, $authorize, allowPaused: true);
        $guard = function () use ($target, $relay, $binding): void {
            $binding();
            $this->relays->httpRouteAtEpoch((string) $target->getKey(), (int) $target->transport_revision, $relay, true);
        };
        // Non-effectful protocol discovery obtains the actual resource's
        // 401 challenge. No credential or tool invocation is sent.
        $response = $this->transport->post(new OutboundMcpConnection($config->endpoint_url, null,
            CorrelationId::current(), $relay, httpBudget: $budget, verifyCertificate: $config->verify_tls), 'server/discover', [], bin2hex(random_bytes(8)), $guard);
        $discovery = $this->discovery->forWebEndpoint($config->endpoint_url, $config->verify_tls);
        $resource = $discovery->resource($config->endpoint_url, $response, $guard, $relay, $budget);
        $candidate = [
            'target_record_id' => (string) $target->getKey(), 'binding_id' => $config->binding_id,
            'route_hash' => $target->transportAuthorityFingerprint(),
            'resource' => $resource->resource, 'issuers' => $resource->issuers, 'scopes' => $resource->scopes,
            'previous_revision' => $existing?->revision,
        ];
        if ($issuer === null) {
            $savedIssuer = $existing->encrypted_profile['provider']['issuer'] ?? null;
            if (is_string($savedIssuer) && in_array($savedIssuer, $resource->issuers, true)) {
                $issuer = $savedIssuer;
            } elseif ($savedIssuer === null && count($resource->issuers) === 1) {
                $issuer = $resource->issuers[0];
            }
        }
        if ($issuer === null) {
            return $candidate;
        }
        $provider = $discovery->provider($resource, $issuer, $guard, $relay, $budget);
        $key = DownstreamOAuthClientDocument::callbackKey((string) $target->getKey(), $issuer);

        return [...$candidate, 'provider' => $provider->material(), 'issuer' => $issuer,
            'callback_key' => $key, 'redirect_uri' => DownstreamOAuthClientDocument::redirectUri($key)];
    }

    /**
     * Persist only reviewed, server-side discovery evidence. For a DCR
     * request the durable pending record precedes I/O and a lost response
     * must not cause a second registration.
     *
     * @param  array<string,mixed>  $candidate
     */
    public function approve(Target $target, Closure $authorize, array $candidate, string $mode,
        ?string $method, ?string $clientId, #[\SensitiveParameter] ?string $secret, string $audience): void
    {
        $config = $this->configuration($target);
        $guard = $this->guard($target, $config, $authorize, allowPaused: true);
        if (($candidate['target_record_id'] ?? null) !== (string) $target->getKey()
            || ($candidate['binding_id'] ?? null) !== $config->binding_id
            || ($candidate['route_hash'] ?? null) !== $target->transportAuthorityFingerprint()
            || ! is_string($candidate['issuer'] ?? null) || ! is_array($candidate['provider'] ?? null)
            || ! is_string($candidate['resource'] ?? null)) {
            self::fail('oauth_profile_changed', 'Discover and review the current provider before saving.');
        }
        $policy = $this->policy->forWebEndpoint($config->endpoint_url);
        $provider = DownstreamOAuthProvider::fromMetadata($candidate['issuer'], $candidate['provider'], $policy);
        $key = DownstreamOAuthClientDocument::callbackKey((string) $target->getKey(), $provider->issuer);
        $callback = DownstreamOAuthClientDocument::redirectUri($key);
        $saved = DownstreamOAuthProfile::forTarget($target);
        $previous = $saved?->revision === ($candidate['previous_revision'] ?? null)
            ? ($saved->encrypted_profile['registration'] ?? null) : null;
        if ($mode === 'pre_registered' && is_array($previous)
            && ($previous['mode'] ?? null) === $mode && ($previous['issuer'] ?? null) === $provider->issuer
            && ($previous['redirect_uri'] ?? null) === $callback && ($previous['client_id'] ?? null) === $clientId) {
            $method ??= $previous['auth_method'];
            if ($method === $previous['auth_method']) {
                $secret ??= $previous['client_secret'];
            }
        }
        $method ??= $this->preferredMethod($provider, $mode);
        $registration = match ($mode) {
            'pre_registered' => DownstreamOAuthRegistration::preRegistered($provider, $clientId ?? '', $callback, $method, $secret, $audience),
            'cimd' => DownstreamOAuthRegistration::cimd($provider, DownstreamOAuthClientDocument::clientId($key), $callback, $method, $audience),
            'dcr' => null,
            default => throw new OutboundRequestException('oauth_registration_unavailable', 'Select a supported registration method.', [], true),
        };
        if ($mode === 'dcr' && ($provider->registration === null || ! in_array($method, $provider->tokenAuthMethods, true)
            || ! in_array($method, ['none', 'client_secret_basic', 'client_secret_post', 'private_key_jwt'], true)
            || ($method === 'private_key_jwt' && ! in_array('RS256', $provider->tokenSigningAlgorithms, true)))) {
            self::fail('oauth_registration_unavailable', 'The provider does not advertise the selected dynamic registration profile.');
        }
        // Validate exact reviewed destinations before accepting registration.
        $budget = $this->budget();
        $relay = $this->relays->httpRouteForTarget($target);
        foreach ([$provider->authorization, $provider->token, ...($mode === 'dcr' ? [$provider->registration] : [])] as $endpoint) {
            $policy->validateOAuthEndpoint($endpoint, $budget->deadlineNs);
        }
        $dcrKey = hash('sha256', json_encode([$provider->issuer, $callback, $method], JSON_THROW_ON_ERROR));
        $material = [
            'provider' => $provider->material(), 'resource' => $candidate['resource'],
            'scopes' => $candidate['scopes'] ?? null, 'mode' => $mode, 'method' => $method,
            'registration' => $registration?->material(), 'state' => $mode === 'dcr' ? 'registration_pending' : 'ready',
        ];
        $profile = DB::transaction(function () use ($target, $config, $guard, $candidate, $key, $material, $dcrKey, $provider, $audience): DownstreamOAuthProfile {
            $locked = Target::query()->whereKey($target->getKey())->lockForUpdate()->firstOrFail();
            $guard();
            $existing = DownstreamOAuthProfile::forTarget($locked);
            if ($existing?->revision !== ($candidate['previous_revision'] ?? null)) {
                self::fail('oauth_profile_changed', 'The provider configuration changed; discover it again.');
            }
            $history = $existing->encrypted_profile['dcr_history'] ?? [];
            if ($material['mode'] === 'dcr') {
                $prior = $history[$dcrKey] ?? null;
                if (($prior['state'] ?? null) === 'registration_pending') {
                    self::fail('oauth_registration_unconfirmed', 'A previous dynamic registration is unconfirmed. Use its recovered client registration instead of registering it again.');
                }
                if (($prior['state'] ?? null) === 'ready') {
                    $previous = DownstreamOAuthRegistration::fromMaterial($prior['registration'], $provider);
                    if ($previous->assertionAudience !== $audience) {
                        self::fail('oauth_registration_unavailable', 'Review the existing client registration or enter its details manually.');
                    }
                    $material['registration'] = $previous->material();
                    $material['state'] = 'ready';
                }
                $history[$dcrKey] = ['state' => $material['state'], 'registration' => $material['registration']];
            }
            $material['dcr_history'] = $history;
            $material['dcr_key'] = $material['mode'] === 'dcr' ? $dcrKey : null;
            $old = $existing->encrypted_profile ?? [];
            $sameBinding = $existing !== null && $existing->matches($locked, $config->binding_id)
                && ($old['state'] ?? null) === 'ready' && $material['state'] === 'ready'
                && ($old['registration'] ?? null) === $material['registration']
                && ($old['resource'] ?? null) === $material['resource']
                && array_intersect_key($old['provider'], array_flip(['issuer', 'authorization_endpoint', 'token_endpoint', 'revocation_endpoint']))
                    === array_intersect_key($material['provider'], array_flip(['issuer', 'authorization_endpoint', 'token_endpoint', 'revocation_endpoint']));
            $material['grant_binding'] = $sameBinding ? ($old['grant_binding'] ?? $existing->revision)
                : hash('sha256', (string) Str::ulid());
            if ($existing !== null && $existing->matches($locked, $config->binding_id)
                && $existing->encrypted_profile === $material) {
                return $existing;
            }
            $profile = DownstreamOAuthProfile::query()->updateOrCreate(
                ['target_record_id' => $locked->getKey()],
                ['revision' => hash('sha256', (string) Str::ulid()), 'callback_key' => $key,
                    'binding_id' => $config->binding_id, 'route_hash' => DownstreamOAuthProfile::routeIdentity($locked),
                    'encrypted_profile' => $material]);
            $locked->forceFill(['connection_state' => TargetConnectionState::Disconnected,
                'last_tested_at' => null, 'last_error_code' => null, 'connected_at' => null])->save();

            return $profile;
        });
        if ($mode !== 'dcr' || $profile->encrypted_profile['state'] === 'ready') {
            return;
        }
        $endpoint = $provider->registration ?? throw new \LogicException('Missing approved DCR endpoint.');
        $dispatch = $this->guard($target, $config, $authorize, $profile->revision, true);
        $document = DownstreamOAuthClientDocument::metadata($key, $method, $provider->refreshAdvertised);
        $document['application_type'] = 'web';
        try {
            $response = $this->http->forWebEndpoint($config->endpoint_url, $config->verify_tls)->postOAuthJson($endpoint, $document, function () use ($dispatch, $target, $relay): void {
                $dispatch();
                $this->relays->httpRouteAtEpoch((string) $target->getKey(), (int) $target->transport_revision, $relay, true);
            }, relay: $relay, budget: $budget);
            if ($response->status !== 201) {
                self::fail('oauth_registration_unconfirmed', 'The dynamic registration did not return a confirmed client registration.', false);
            }
            try {
                $registration = DownstreamOAuthRegistration::fromDcrResponse($provider, $response->json(), $callback, $method, $audience);
            } catch (OutboundRequestException $exception) {
                throw new OutboundRequestException('oauth_registration_unconfirmed', 'The returned client registration could not be accepted.', [], false);
            }
        } catch (UnsafeOutboundTarget $exception) {
            $this->settleRegistration($target, $profile, ['state' => 'registration_not_sent']);
            throw $exception;
        } catch (OutboundRequestException $exception) {
            if ($exception->preDispatch) {
                $this->settleRegistration($target, $profile, ['state' => 'registration_not_sent']);
            }
            throw $exception;
        }
        $this->settleRegistration($target, $profile, ['state' => 'ready', 'registration' => $registration->material()]);
    }

    /** @param array<string,mixed> $result */
    private function settleRegistration(Target $target, DownstreamOAuthProfile $original, array $result): void
    {
        DB::transaction(function () use ($target, $original, $result): void {
            $locked = Target::query()->whereKey($target->getKey())->lockForUpdate()->first();
            $current = $locked === null ? null : DownstreamOAuthProfile::forTarget($locked);
            if ($current === null || $current->revision !== $original->revision
                || $current->encrypted_profile['state'] !== 'registration_pending') {
                self::fail('oauth_registration_unconfirmed', 'The registration returned after its local configuration was replaced.', false);
            }
            $data = $current->encrypted_profile;
            $data['dcr_history'][$data['dcr_key']] = ['state' => $result['state'], 'registration' => $result['registration'] ?? null];
            $current->forceFill(['encrypted_profile' => [...$data, ...$result]])->save();
        });
    }

    private function preferredMethod(DownstreamOAuthProvider $provider, string $mode): string
    {
        $methods = $mode === 'cimd' ? ['none', 'private_key_jwt']
            : ['none', 'private_key_jwt', 'client_secret_basic', 'client_secret_post'];
        foreach ($methods as $method) {
            if (in_array($method, $provider->tokenAuthMethods, true)
                && ($method !== 'private_key_jwt' || in_array('RS256', $provider->tokenSigningAlgorithms, true))) {
                return $method;
            }
        }
        self::fail('oauth_registration_unavailable', 'No compatible client authentication profile was advertised.');
    }

    public function binding(Target $target, User $user, Closure $authorize, bool $allowPaused = false): DownstreamOAuthBinding
    {
        $config = $this->configuration($target);
        $profile = DownstreamOAuthProfile::forTarget($target);
        if ($profile === null || ! $profile->matches($target, $config->binding_id)
            || ($profile->encrypted_profile['state'] ?? null) !== 'ready') {
            self::fail('oauth_provider_required', 'Discover and approve the current OAuth provider configuration first.');
        }
        $data = $profile->encrypted_profile;
        $provider = DownstreamOAuthProvider::fromMetadata($data['provider']['issuer'], $data['provider'], $this->policy->forWebEndpoint($config->endpoint_url));
        $registration = DownstreamOAuthRegistration::fromMaterial($data['registration'], $provider);
        if ($registration->redirectUri !== DownstreamOAuthClientDocument::redirectUri($profile->callback_key)) {
            self::fail('oauth_profile_changed', 'The Gateway callback URL changed. Review the provider registration again.');
        }
        $relay = $this->relays->httpRouteForTarget($target);
        $guard = $this->guard($target, $config, $authorize, $profile->revision, $allowPaused);

        return new DownstreamOAuthBinding($target, $user, self::PURPOSE, $data['resource'], $data['grant_binding'] ?? $profile->revision,
            $provider, $registration, $relay, $this->budget(),
            function () use ($target, $relay, $guard): void {
                $guard();
                $this->relays->httpRouteAtEpoch((string) $target->getKey(), (int) $target->transport_revision, $relay, true);
            }, webEndpoint: $config->endpoint_url, verifyCertificate: $config->verify_tls);
    }

    public function link(Target $target, User $actor, Closure $authorize, string $session): string
    {
        $binding = $this->binding($target, $actor, $authorize, true);
        $profile = DownstreamOAuthProfile::forTarget($target);
        if ($profile === null || ($profile->encrypted_profile['grant_binding'] ?? $profile->revision) !== $binding->bindingHash) {
            self::fail('oauth_profile_changed', 'The approved provider configuration changed.');
        }
        $binding->assertCurrent();
        $data = $profile->encrypted_profile;
        $scopes = $data['scopes'] ?? null;
        $grant = $this->lifecycle->current($binding);
        if ($grant !== null) {
            $scopes = OAuthScopeSet::union($scopes ?? [], $grant->tokens->scopes ?? [], $grant->requestedScopes, $grant->requiredScopes);
        }

        return $this->lifecycle->start($binding, $session, $scopes, (int) config('bridge.oauth.flow_ttl_seconds'), true);
    }

    /** Own state is visible and removable even after the operation grant is withdrawn. */
    public function hasPersonalState(Target $target, User $actor): bool
    {
        $scope = DownstreamOAuthGrantScope::forUser($target, $actor);

        return $scope->credentials(self::PURPOSE)->exists() || $scope->flows()->exists()
            || $scope->refreshIntents()->exists() || $scope->revocationIntents()->exists();
    }

    /** This recovery path never contacts a provider or restores operation authority. */
    public function disconnectLocal(Target $target, User $actor, Closure $authorize): void
    {
        $this->lifecycle->unlinkLocal(DownstreamOAuthGrantScope::forUser($target, $actor), self::PURPOSE,
            static function () use ($authorize): void {
                if ($authorize() !== true) {
                    self::fail('forbidden', 'Your current permission is unavailable.');
                }
            });
    }

    public function disconnect(Target $target, User $actor, Closure $authorize): string
    {
        try {
            $binding = $this->binding($target, $actor, $authorize, true);
        } catch (OutboundRequestException $exception) {
            if (! $authorize()) {
                throw $exception;
            }
            $this->disconnectLocal($target, $actor, $authorize);

            return 'local_only';
        }

        return $this->lifecycle->disconnect($binding);
    }

    /** @return array<string,mixed> Safe own-account status, without remote calls. */
    public function status(Target $target, User $actor, Closure $authorize): array
    {
        $scope = DownstreamOAuthGrantScope::forUser($target, $actor);
        $linked = $scope->credentials(self::PURPOSE)->exists();
        $pending = $scope->flows()->exists() || $scope->refreshIntents()->exists() || $scope->revocationIntents()->exists();
        $status = ['linked' => $linked, 'has_local_state' => $linked || $pending, 'scopes' => [], 'scope_details_unknown' => false];
        if (! $authorize() || GenericMcpTargetConfig::forTarget($target)?->auth_mode !== 'user_oauth') {
            return ['state' => 'local_cleanup_only', ...$status];
        }
        try {
            $binding = $this->binding($target, $actor, $authorize, true);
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

    private static function fail(string $reason, string $message, bool $preDispatch = true): never
    {
        throw new OutboundRequestException($reason, $message, [], $preDispatch);
    }
}
