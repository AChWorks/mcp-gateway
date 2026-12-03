<?php

namespace App\Infrastructure\OAuth;

use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\OutboundTargetPolicy;
use App\Infrastructure\Http\SafeHttpResponse;
use Carbon\CarbonImmutable;
use Closure;
use Illuminate\Support\Facades\DB;

/**
 * Provider-neutral personal authorization-code lifecycle. Connectors own
 * registration, current route/actor admission and the actual domain calls.
 * Short durable claims surround I/O, never hold database locks across it.
 */
final readonly class DownstreamOAuthLifecycle
{
    public function __construct(
        private DownstreamOAuthVault $vault,
        private DownstreamOAuthExchange $exchange,
        private GatewayBridgeClientIdentity $signer,
        private OutboundTargetPolicy $policy,
    ) {}

    /** @param list<string>|null $scopes */
    public function start(DownstreamOAuthBinding $binding, string $session, ?array $scopes, int $ttlSeconds,
        bool $supersedeConsumed): string
    {
        $binding->assertCurrent();
        // Browser redirect uses the exact reviewed endpoint, not a URL
        // inferred from an untrusted callback or the provider's error body.
        $this->policy->validateOAuthEndpoint($binding->provider->authorization, $binding->budget->deadlineNs);
        $pkce = DownstreamOAuthPkce::generate();
        $scopes = $scopes === null ? null : OAuthScopeSet::fromList($scopes);
        $parameters = [
            'response_type' => 'code', 'client_id' => $binding->registration->clientId,
            'redirect_uri' => $binding->registration->redirectUri, 'resource' => $binding->resource,
            'state' => $pkce->state, 'code_challenge' => $pkce->challenge, 'code_challenge_method' => 'S256',
            ...($scopes === null || $scopes === [] ? [] : ['scope' => implode(' ', $scopes)]),
        ];
        $url = $binding->provider->authorization->authorizationUrl($parameters);
        DB::transaction(function () use ($binding, $session, $pkce, $scopes, $ttlSeconds, $supersedeConsumed): void {
            $this->lock($binding);
            $existing = $binding->scope->credentials($binding->purpose)->lockForUpdate()->first();
            if ($binding->scope->revocationIntents()->exists()) {
                self::fail('oauth_disconnect_pending', 'A disconnect is being reconciled.');
            }
            if ($supersedeConsumed) {
                // A fresh, explicit browser authorization supersedes the
                // previous callback; never replay the old consumed code.
                $binding->scope->flows()->whereNotNull('consumed_at')->delete();
            }
            $saved = DownstreamOAuthStore::replaceFlow($binding->scope, hash('sha256', $pkce->state),
                $this->vault->seal($binding->scope, [
                    'binding_hash' => $binding->bindingHash, 'route' => $binding->target->transportAuthorityFingerprint(),
                    'session' => hash('sha256', $session),
                    'redirect_uri' => $binding->registration->redirectUri, 'verifier' => $pkce->verifier,
                    'scopes' => $scopes, 'prior_authority' => $existing?->authorityFingerprint(),
                ]), now()->addSeconds($ttlSeconds));
            if (! $saved) {
                self::fail('oauth_callback_pending', 'The previous authorization result is unconfirmed. Start an explicit new authorization to replace it.');
            }
        });

        return $url;
    }

    /** A stale browser handoff cannot send a superseded authorization request. */
    public function assertHandoff(DownstreamOAuthBinding $binding, string $state, string $session): void
    {
        $binding->assertCurrent();
        $flow = $binding->scope->flows()->where('state_hash', hash('sha256', $state))
            ->whereNull('consumed_at')->where('expires_at', '>', now())->first();
        if ($flow === null) {
            self::fail('invalid_state', 'The authorization handoff expired or was superseded.');
        }
        $context = $this->vault->open($binding->scope, $flow->encrypted_context);
        if (($context['binding_hash'] ?? null) !== $binding->bindingHash
            || ($context['route'] ?? null) !== $binding->target->transportAuthorityFingerprint()
            || ($context['session'] ?? null) !== hash('sha256', $session)
            || ($context['redirect_uri'] ?? null) !== $binding->registration->redirectUri
            || ! $this->samePriorAuthority($binding, $context)) {
            self::fail('invalid_state', 'The authorization handoff expired or was superseded.');
        }
    }

    public function complete(DownstreamOAuthBinding $binding, string $state, string $session, string $callbackUri,
        ?string $code, ?string $issuer, ?string $error): void
    {
        [$flow, $context] = DB::transaction(function () use ($binding, $state, $session, $callbackUri, $issuer): array {
            $this->lock($binding);
            $flow = $binding->scope->flows()->where('state_hash', hash('sha256', $state))->lockForUpdate()->first();
            if ($flow === null || $flow->consumed_at !== null) {
                self::fail('invalid_state', 'OAuth authorization state is unavailable or was already used.');
            }
            $context = $this->vault->open($binding->scope, $flow->encrypted_context);
            if (($context['binding_hash'] ?? null) !== $binding->bindingHash
            || ($context['route'] ?? null) !== $binding->target->transportAuthorityFingerprint()
                || ($context['session'] ?? null) !== hash('sha256', $session)
                || ($context['redirect_uri'] ?? null) !== $callbackUri
                || $binding->registration->redirectUri !== $callbackUri
                || ($issuer !== null && $issuer !== $binding->provider->issuer)
                || ($binding->provider->issuerResponse && $issuer === null)
                || ! is_string($context['verifier'] ?? null)
                || ! $this->samePriorAuthority($binding, $context)
                || $binding->scope->revocationIntents()->exists()
                || ! DownstreamOAuthStore::claimFlow($binding->scope, $flow)) {
                self::fail('invalid_state', 'OAuth callback does not match the initiating account, issuer, or registration.');
            }

            return [$flow, $context];
        });
        if ($error !== null || $code === null || $code === '') {
            $this->forgetFlow($binding, $flow);
            self::fail('oauth_authorization_not_completed', 'The provider did not complete account authorization.');
        }
        try {
            $response = $this->exchange->postForm($binding->provider->token, [
                'grant_type' => 'authorization_code', 'code' => $code,
                'redirect_uri' => $binding->registration->redirectUri, 'code_verifier' => $context['verifier'],
                'resource' => $binding->resource,
            ], fn () => $binding->registration->authentication($binding->provider, $binding->provider->token, $this->signer),
                $binding->relay, function () use ($binding, $flow, $context): void {
                    $binding->assertCurrent();
                    if (! $this->samePriorAuthority($binding, $context)
                        || ! $binding->scope->flows()->where('id', $flow->id)->whereNotNull('consumed_at')->exists()
                        || $binding->scope->revocationIntents()->exists()) {
                        self::fail('invalid_state', 'OAuth authorization was superseded before exchange.');
                    }
                }, 'OAuth client authentication is unavailable.', 'OAuth token destination is unavailable.', $binding->budget);
            $tokens = $this->tokenResponse($response, $context['scopes'] ?? null);
        } catch (OutboundRequestException $exception) {
            if ($exception->preDispatch) {
                DB::transaction(function () use ($binding, $flow): void {
                    $this->lock($binding);
                    DownstreamOAuthStore::reopenUnsentFlow($binding->scope, $flow);
                });
            } elseif (self::definitiveTokenError($exception->reason)) {
                $this->forgetFlow($binding, $flow);
            }
            throw $exception;
        }

        DB::transaction(function () use ($binding, $flow, $context, $tokens): void {
            $this->lock($binding);
            if (! $this->samePriorAuthority($binding, $context)
                || ! $binding->scope->flows()->where('id', $flow->id)->whereNotNull('consumed_at')->exists()
                || $binding->scope->revocationIntents()->exists()) {
                self::fail('oauth_authorization_superseded', 'The authorization completed remotely, but its local binding changed. No grant was adopted.', false);
            }
            // Explicit relinking replaces only the actor's own grant and
            // fences any old refresh settlement by record ID/authority.
            $binding->scope->credentials($binding->purpose)->delete();
            $binding->scope->refreshIntents()->delete();
            DownstreamOAuthStore::createCredential($binding->scope, $binding->purpose,
                $this->seal($binding, $tokens, requiredScopes: array_values(array_diff($context['scopes'] ?? [], $tokens->scopes ?? [])),
                    requestedScopes: $context['scopes'] ?? []), [
                        'client_id' => $binding->registration->clientId, 'resource_url' => $binding->resource,
                        'binding_hash' => $binding->bindingHash, ...$tokens->expiryMetadata(),
                    ]);
            $binding->scope->flows()->where('id', $flow->id)->delete();
        });
    }

    /** Read own current grant without any remote call. */
    public function current(DownstreamOAuthBinding $binding): ?DownstreamOAuthGrant
    {
        $credential = $binding->scope->credentials($binding->purpose)->first();
        if (! $credential instanceof TargetCredential) {
            return null;
        }
        $metadata = DownstreamOAuthStore::metadata()->where('credential_id', $credential->getKey())->first();
        if ($metadata === null || $metadata->binding_hash !== $binding->bindingHash
            || $metadata->client_id !== $binding->registration->clientId || $metadata->resource_url !== $binding->resource) {
            return null;
        }
        $material = $this->vault->open($binding->scope, $credential->encrypted_payload);
        if (($material['binding_hash'] ?? null) !== $binding->bindingHash || ! is_array($material['tokens'] ?? null)) {
            self::fail('oauth_grant_unavailable', 'Stored OAuth grant binding is unavailable.');
        }

        return new DownstreamOAuthGrant($credential, DownstreamOAuthTokens::fromMaterial($material['tokens']),
            (int) $metadata->generation, ($material['refresh_required'] ?? false) === true,
            ($material['reconnect_required'] ?? false) === true,
            OAuthScopeSet::fromList($material['required_scopes'] ?? []), OAuthScopeSet::fromList($material['requested_scopes'] ?? []), ($material['scope_details_unknown'] ?? false) === true);
    }

    /** Prepare one current grant; ordinary access never creates background refresh work. */
    public function ready(DownstreamOAuthBinding $binding): DownstreamOAuthGrant
    {
        [$grant, $refresh] = DB::transaction(function () use ($binding): array {
            $this->lock($binding);
            $grant = $this->current($binding);
            if ($grant === null) {
                self::fail('oauth_link_required', 'Link your account for this Target.');
            }
            if ($binding->scope->revocationIntents()->exists()) {
                self::fail('oauth_disconnect_pending', 'Your account disconnect is pending.');
            }
            if ($grant->reconnectRequired) {
                self::fail('oauth_reconnect_required', 'Reconnect your account.');
            }
            if ($binding->scope->refreshIntents()->exists()) {
                self::fail('oauth_refresh_pending', 'Your previous refresh is pending or unconfirmed. Check your connection or reconnect.');
            }
            if (! $grant->refreshRequired && $grant->tokens->accessUsable(CarbonImmutable::now())) {
                return [$grant, null];
            }
            if (! $grant->tokens->refreshUsable(CarbonImmutable::now())) {
                self::fail('oauth_reconnect_required', 'The provider did not supply a usable refresh token. Reconnect your account.');
            }
            $intent = DownstreamOAuthStore::beginRefresh($binding->scope, $grant->credential, $grant->generation, $binding->budget->requestSeconds);

            return [$grant, new DownstreamOAuthRefreshIdentity($binding->scope, $binding->target, $grant->credential, $intent, $grant->generation)];
        });
        if ($refresh === null) {
            return $grant;
        }

        try {
            $response = $this->exchange->postForm($binding->provider->token, [
                'grant_type' => 'refresh_token', 'refresh_token' => $grant->tokens->refreshToken(), 'resource' => $binding->resource,
            ], fn () => $binding->registration->authentication($binding->provider, $binding->provider->token, $this->signer),
                $binding->relay, function () use ($binding, $refresh, $grant): void {
                    $binding->assertCurrent();
                    $this->assertGrant($binding, $grant, true);
                    if (! $binding->scope->refreshIntents()->where('id', $refresh->intentId)->exists()) {
                        self::fail('oauth_grant_changed', 'The refresh claim was superseded.');
                    }
                }, 'OAuth client authentication is unavailable.', 'OAuth token destination is unavailable.', $binding->budget);
            $tokens = $this->tokenResponse($response, null, $grant->tokens);
        } catch (OutboundRequestException $exception) {
            if ($exception->preDispatch || self::definitiveTokenError($exception->reason)) {
                DB::transaction(function () use ($binding, $refresh, $grant, $exception): void {
                    $this->lock($binding);
                    $current = $this->current($binding);
                    if ($current === null || ! $refresh->matchesMaterial($current->credential)
                        || ! $binding->scope->refreshIntents()->where('id', $refresh->intentId)->exists()) {
                        return;
                    }
                    if (! $exception->preDispatch) {
                        $current->credential->forceFill(['encrypted_payload' => $this->seal($binding, $grant->tokens,
                            reconnectRequired: true, requiredScopes: $grant->requiredScopes, requestedScopes: $grant->requestedScopes, scopeDetailsUnknown: $grant->scopeDetailsUnknown)])->save();
                    }
                    $binding->scope->refreshIntents()->where('id', $refresh->intentId)->delete();
                });
            }
            throw $exception;
        }

        return DB::transaction(function () use ($binding, $refresh, $grant, $tokens): DownstreamOAuthGrant {
            $this->lock($binding);
            if (! DownstreamOAuthStore::settleRefresh($refresh, $grant->credential,
                $this->seal($binding, $tokens, requiredScopes: $grant->requiredScopes, requestedScopes: $grant->requestedScopes, scopeDetailsUnknown: $grant->scopeDetailsUnknown), $tokens->expiryMetadata())) {
                self::fail('oauth_grant_changed', 'The provider refreshed the token, but the local grant was superseded.', false);
            }

            return new DownstreamOAuthGrant($grant->credential, $tokens, $grant->generation + 1, false, false, $grant->requiredScopes, $grant->requestedScopes, $grant->scopeDetailsUnknown);
        });
    }

    /** Recheck exact principal, material and generation at every dispatch. */
    public function assertGrant(DownstreamOAuthBinding $binding, DownstreamOAuthGrant $grant, bool $refreshing = false): void
    {
        $binding->assertCurrent();
        $current = $binding->scope->credentials($binding->purpose)->first();
        if (! $current instanceof TargetCredential
            || ! hash_equals($grant->credential->dispatchFingerprint(), $current->dispatchFingerprint())
            || $binding->scope->revocationIntents()->exists()
            || (! $refreshing && $binding->scope->refreshIntents()->exists())
            || ! DownstreamOAuthStore::metadata()->where('credential_id', $current->getKey())
                ->where('generation', $grant->generation)->where('binding_hash', $binding->bindingHash)->exists()) {
            self::fail('oauth_grant_changed', 'The current account authorization was superseded.');
        }
    }

    /** Record a trustworthy auth challenge only against the exact dispatched grant; never replay a tool. */
    public function observeChallenge(DownstreamOAuthBinding $binding, DownstreamOAuthGrant $grant,
        OAuthBearerChallenge $challenge): void
    {
        if ($challenge->error !== 'invalid_token' && $challenge->error !== 'insufficient_scope') {
            return;
        }
        DB::transaction(function () use ($binding, $grant, $challenge): void {
            $this->lock($binding);
            $this->assertGrant($binding, $grant);
            $required = $challenge->error === 'insufficient_scope' && $challenge->scopes !== null
                ? OAuthScopeSet::union($grant->requiredScopes, $challenge->scopes) : $grant->requiredScopes;
            // Do not mutate the caller's admitted snapshot. A challenge may
            // supersede it, but the old dispatch must never acquire new material.
            $binding->scope->credentials($binding->purpose)->whereKey($grant->credential->getKey())->update([
                'encrypted_payload' => $this->seal($binding, $grant->tokens,
                    refreshRequired: $grant->refreshRequired || $challenge->error === 'invalid_token',
                    reconnectRequired: $grant->reconnectRequired, requiredScopes: $required, requestedScopes: $grant->requestedScopes,
                    scopeDetailsUnknown: $grant->scopeDetailsUnknown || ($challenge->error === 'insufficient_scope' && ($challenge->scopes ?? []) === [])),
            ]);
        });
    }

    /** Local disconnect is always truthful about remote revocation evidence. */
    public function disconnect(DownstreamOAuthBinding $binding): string
    {
        [$grant, $intent] = DB::transaction(function () use ($binding): array {
            $this->lock($binding);
            $grant = $this->current($binding);
            $binding->scope->flows()->delete();
            if ($grant === null || $binding->scope->refreshIntents()->exists() || $binding->scope->revocationIntents()->exists()
                || $binding->provider->revocation === null) {
                $binding->scope->credentials($binding->purpose)->delete();
                $binding->scope->refreshIntents()->delete();
                $binding->scope->revocationIntents()->delete();

                return [null, null];
            }
            $intent = DownstreamOAuthStore::beginRevocation($binding->scope, $grant->credential, $grant->generation,
                $grant->tokens->refreshToken() === null ? 1 : 2);

            return [$grant, $intent];
        });
        if ($grant === null || $intent === null) {
            return 'local_only';
        }
        $result = 'revoked';
        try {
            foreach (['refresh_token' => $grant->tokens->refreshToken(), 'access_token' => $grant->tokens->accessToken()] as $hint => $token) {
                if ($token === null) {
                    continue;
                }
                $endpoint = $binding->provider->revocation;
                if ($endpoint === null) {
                    self::fail('oauth_revocation_unavailable', 'Provider revocation is unavailable.');
                }
                $response = $this->exchange->postForm($endpoint, ['token' => $token, 'token_type_hint' => $hint],
                    fn () => $binding->registration->authentication($binding->provider, $endpoint, $this->signer, true),
                    $binding->relay, function () use ($binding, $grant, $intent): void {
                        $binding->assertCurrent();
                        $current = $binding->scope->credentials($binding->purpose)->first();
                        if ($current === null || $current->dispatchFingerprint() !== $grant->credential->dispatchFingerprint()
                            || ! $binding->scope->revocationIntents()->where('id', $intent)->exists()) {
                            self::fail('oauth_grant_changed', 'Disconnect was superseded.');
                        }
                    }, 'OAuth client authentication is unavailable.', 'OAuth revocation destination is unavailable.', $binding->budget);
                if ($response->status !== 200) {
                    $result = 'remote_unconfirmed';
                    break;
                }
                $binding->scope->revocationIntents()->where('id', $intent)->increment('token_confirmed');
            }
        } catch (OutboundRequestException $exception) {
            $result = $exception->preDispatch ? 'remote_unavailable' : 'remote_unconfirmed';
        } finally {
            // Do not delete a later independently linked credential, even if
            // the provider response or local authority changed in flight.
            DB::transaction(function () use ($binding, $grant, $intent): void {
                Target::query()->whereKey($binding->target->getKey())->lockForUpdate()->first();
                if ($binding->scope->revocationIntents()->where('id', $intent)->exists()) {
                    $binding->scope->credentials($binding->purpose)->whereKey($grant->credential->getKey())->delete();
                    $binding->scope->revocationIntents()->where('id', $intent)->delete();
                }
            });
        }

        return $result;
    }

    /** Explicit local-only cleanup for a stale or retired provider binding. */
    public function unlinkLocal(DownstreamOAuthGrantScope $scope, string $purpose, Closure $guard): void
    {
        DB::transaction(function () use ($scope, $purpose, $guard): void {
            Target::query()->whereKey($scope->targetRecordId)->lockForUpdate()->firstOrFail();
            $guard();
            $scope->flows()->delete();
            $scope->credentials($purpose)->delete();
            $scope->refreshIntents()->delete();
            $scope->revocationIntents()->delete();
        });
    }

    private function lock(DownstreamOAuthBinding $binding): void
    {
        if (Target::query()->whereKey($binding->target->getKey())->lockForUpdate()->first() === null) {
            self::fail('target_changed', 'The registered Target is unavailable.');
        }
        $binding->assertCurrent();
    }

    /** @param array<string,mixed> $context */
    private function samePriorAuthority(DownstreamOAuthBinding $binding, array $context): bool
    {
        $credential = $binding->scope->credentials($binding->purpose)->first();

        return ($context['prior_authority'] ?? null) === $credential?->authorityFingerprint();
    }

    private function forgetFlow(DownstreamOAuthBinding $binding, object $flow): void
    {
        DB::transaction(function () use ($binding, $flow): void {
            Target::query()->whereKey($binding->target->getKey())->lockForUpdate()->first();
            $binding->scope->flows()->where('id', $flow->id)->whereNotNull('consumed_at')->delete();
        });
    }

    /** @param list<string>|null $requestedScopes */
    private function tokenResponse(SafeHttpResponse $response, ?array $requestedScopes, ?DownstreamOAuthTokens $previous = null): DownstreamOAuthTokens
    {
        $body = $response->json();
        if ($response->status !== 200) {
            $reason = $body['error'] ?? null;
            if (in_array($response->status, [400, 401], true) && is_string($reason) && self::definitiveTokenError('oauth_'.$reason)) {
                self::fail('oauth_'.$reason, 'The provider rejected the OAuth token exchange.', false);
            }
            self::fail('oauth_token_exchange_unconfirmed', 'The OAuth token exchange was not confirmed.', false);
        }

        try {
            return DownstreamOAuthTokens::fromResponse($body, CarbonImmutable::now(), $requestedScopes, $previous);
        } catch (OutboundRequestException $exception) {
            // A malformed token response is NOT a pre-dispatch failure:
            // the provider may already have consumed the code/refresh token.
            throw new OutboundRequestException($exception->reason, 'The provider token response could not be accepted.');
        }
    }

    private static function definitiveTokenError(string $reason): bool
    {
        return in_array($reason, ['oauth_invalid_grant', 'oauth_invalid_client', 'oauth_invalid_request',
            'oauth_unauthorized_client', 'oauth_unsupported_grant_type', 'oauth_invalid_scope'], true);
    }

    /** @param list<string> $requiredScopes
     * @param  list<string>  $requestedScopes
     */
    private function seal(DownstreamOAuthBinding $binding, DownstreamOAuthTokens $tokens, bool $refreshRequired = false,
        bool $reconnectRequired = false, array $requiredScopes = [], array $requestedScopes = [], bool $scopeDetailsUnknown = false): string
    {
        return $this->vault->seal($binding->scope, [
            'binding_hash' => $binding->bindingHash, 'tokens' => $tokens->material(),
            'refresh_required' => $refreshRequired, 'reconnect_required' => $reconnectRequired, 'required_scopes' => $requiredScopes, 'requested_scopes' => $requestedScopes, 'scope_details_unknown' => $scopeDetailsUnknown,
        ]);
    }

    private static function fail(string $reason, string $message, bool $preDispatch = true): never
    {
        throw new OutboundRequestException($reason, $message, [], $preDispatch);
    }
}
