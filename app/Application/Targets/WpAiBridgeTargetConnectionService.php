<?php

namespace App\Application\Targets;

use App\Application\Operations\OperationalSettings;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Connectors\Relay\ConnectionRelayRoutes;
use App\Infrastructure\Connectors\Relay\LocalSocks5Route;
use App\Infrastructure\Connectors\WpAiBridge\BridgeDiscoveryException;
use App\Infrastructure\Connectors\WpAiBridge\WpAiBridgeDiscovery;
use App\Infrastructure\Connectors\WpAiBridge\WpAiBridgeTargetVault;
use App\Infrastructure\Http\OAuthEndpoint;
use App\Infrastructure\Http\OutboundHttpBudget;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\SafeHttpResponse;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use App\Infrastructure\OAuth\DownstreamOAuthExchange;
use App\Infrastructure\OAuth\DownstreamOAuthGrantScope;
use App\Infrastructure\OAuth\DownstreamOAuthPkce;
use App\Infrastructure\OAuth\DownstreamOAuthRefreshIdentity;
use App\Infrastructure\OAuth\DownstreamOAuthStore;
use App\Infrastructure\OAuth\GatewayBridgeClientIdentity;
use App\Support\CorrelationId;
use App\Support\OperationDiagnostics;
use App\Support\OperationTiming;
use Closure;
use DateTimeImmutable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Sleep;
use RuntimeException;

/** @phpstan-type RoutingSnapshot array{verify_tls:bool,resource_url:string,access_token:string,relay:?LocalSocks5Route,target_record_id:string,transport_revision:int,credential_dispatch:string,revocation_intent_id:?string} */
final readonly class WpAiBridgeTargetConnectionService
{
    // A confirmed pre-rotation Bridge client-auth failure can be retried on a
    // later request/cron tick; never spin or use the one-shot response recovery.
    private const CLIENT_AUTH_RETRY_BACKOFF_SECONDS = 60;

    public const RECOVERY_WINDOW = 900;

    // Seconds since the preceding dispatch claim. The first inline recovery
    // remains available; later attempts use the extension grant exclusively.
    private const DELAYED_RETRY = [1 => 90, 2 => 90, 3 => 180, 4 => 300];

    public function __construct(
        private WpAiBridgeDiscovery $discovery,
        private DownstreamOAuthExchange $oauthExchange,
        private GatewayBridgeClientIdentity $identity,
        private WpAiBridgeTargetVault $vault,
        private OperationalSettings $settings,
        private ActivityRecorder $activity,
        private ConnectionRelayRoutes $relays,
    ) {}

    public function begin(Target $target, ?Closure $authorize = null): string
    {
        $this->requireWordpress($target);
        $recordId = (string) $target->getKey();
        $configuration = $this->configuration($recordId);
        $routeEpoch = (int) $target->transport_revision;
        $attempt = $this->beginMetadataCheck($target, (string) $configuration->base_url, $authorize, false);

        // Discovery is untrusted remote I/O: never hold a database row lock.
        try {
            $discovery = $this->discovery->discover(
                $configuration->base_url, fn () => $this->relays->httpRouteAtEpoch($recordId, $routeEpoch),
                $this->discoveryGuard($target, $configuration, $authorize, false),
                (bool) $configuration->verify_tls,
            );
        } catch (OutboundRequestException $exception) {
            $this->recordDiscoveryFailure($target, $attempt, (string) $configuration->base_url, $exception->reason, true, $authorize);
            throw new WpAiBridgeTargetConnectionException('relay_unavailable',
                'The selected Connection Relay was not available for WordPress discovery.');
        } catch (BridgeDiscoveryException $exception) {
            $this->recordDiscoveryFailure($target, $attempt, (string) $configuration->base_url, $exception->reason, true, $authorize);
            throw new WpAiBridgeTargetConnectionException($exception->reason, 'WordPress metadata could not be verified safely.', $exception->diagnostics);
        }

        $clientId = $this->identity->clientId();
        $redirect = $this->identity->redirectUri();
        $pkce = DownstreamOAuthPkce::generate();
        $state = $pkce->state;
        $stateHash = hash('sha256', $state);
        $verifier = $pkce->verifier;
        $challenge = $pkce->challenge;
        $expiresAt = now()->addSeconds(max(60, (int) config('bridge.oauth.flow_ttl_seconds', 600)));

        $this->withLockedTarget((string) $target->getKey(), function (Target $locked) use (
            $configuration, $discovery, $clientId, $redirect, $stateHash, $verifier, $expiresAt, $routeEpoch, $authorize, $target, $attempt,
        ): void {
            if ($authorize !== null && ! $authorize()) {
                throw new WpAiBridgeTargetConnectionException('forbidden', 'WordPress control authority changed.');
            }
            $this->ensureReadyForConnect($locked);
            $current = $this->configuration((string) $locked->getKey());

            if ((int) ($locked->getAttribute('transport_revision') ?? 0) !== $routeEpoch
                || (bool) $current->verify_tls !== (bool) $configuration->verify_tls
                || (string) $current->base_url !== (string) $configuration->base_url
                || ! hash_equals((string) $current->base_url, $discovery->baseUrl)) {
                throw new WpAiBridgeTargetConnectionException('target_changed', 'The WordPress Target origin changed during discovery.');
            }

            $currentObservation = TargetCheckEvidence::isCurrentLocked($target, $locked, TargetCheckEvidence::WORDPRESS_METADATA, $attempt);
            DB::table('wp_ai_bridge_target_configs')->where('target_record_id', $locked->getKey())->update([
                'mcp_resource_url' => $discovery->resourceUrl,
                'oauth_issuer_url' => $discovery->issuerUrl,
                'oauth_authorization_url' => $discovery->authorizationUrl,
                'oauth_token_url' => $discovery->tokenUrl,
                'oauth_revocation_url' => $discovery->revocationUrl,
                ...($currentObservation ? ['metadata_checked_at' => now(), 'metadata_reachable' => true] : []),
                'updated_at' => now(),
            ]);

            if ($currentObservation) {
                TargetCheckEvidence::recordLocked($locked, TargetCheckEvidence::WORDPRESS_METADATA);
            }

            $scope = DownstreamOAuthGrantScope::forTarget($locked);
            $sealedFlow = $this->vault->sealFlow($locked, $stateHash, [
                'client_id' => $clientId,
                'redirect_uri' => $redirect,
                'resource_url' => $discovery->resourceUrl,
                'issuer_url' => $discovery->issuerUrl,
                'token_url' => $discovery->tokenUrl,
                'revocation_url' => $discovery->revocationUrl,
                'code_verifier' => $verifier,
            ], $expiresAt->getTimestamp());
            if (! DownstreamOAuthStore::replaceFlow($scope, $stateHash, $sealedFlow, $expiresAt)) {
                throw new WpAiBridgeTargetConnectionException('callback_pending', 'An OAuth callback is still being reconciled.');
            }
            $locked->forceFill([
                'connection_state' => TargetConnectionState::Pending,
                'last_error_code' => null,
                'last_error_check_kind' => null,
                ...($currentObservation ? ['last_tested_at' => now()] : []),
            ])->save();
        });

        return $discovery->authorizationUrl.'?'.http_build_query([
            'client_id' => $clientId,
            'redirect_uri' => $redirect,
            'response_type' => 'code',
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
            'resource' => $discovery->resourceUrl,
            'scope' => $this->requestedScope(),
            'state' => $state,
        ], '', '&', PHP_QUERY_RFC3986);
    }

    public function completeCallback(string $state, ?string $code, ?string $issuer, ?string $error): Target
    {
        if ($state === '' || strlen($state) > 512 || preg_match('/^[A-Za-z0-9_-]+$/D', $state) !== 1) {
            throw new WpAiBridgeTargetConnectionException('invalid_state', 'The OAuth callback state is invalid.');
        }

        $stateHash = hash('sha256', $state);
        $flow = DownstreamOAuthStore::targetFlows()->where('state_hash', $stateHash)->first();
        if ($flow === null || $flow->consumed_at !== null || now()->greaterThanOrEqualTo($flow->expires_at)) {
            throw new WpAiBridgeTargetConnectionException('invalid_state', 'The OAuth callback state has expired or was used.');
        }
        $recordId = (string) $flow->target_record_id;

        /** @var array{context:array{client_id:string,redirect_uri:string,resource_url:string,issuer_url:string,token_url:string,revocation_url:string,code_verifier:string},denied:bool,route_epoch?:int,flow_id?:string} $claim */
        $claim = $this->withLockedTarget($recordId, function (Target $locked) use ($stateHash, $issuer, $error, $code): array {
            $pending = DownstreamOAuthStore::targetFlows()
                ->where('target_record_id', $locked->getKey())
                ->where('state_hash', $stateHash)
                ->lockForUpdate()->first();

            if ($pending === null || $pending->consumed_at !== null || now()->greaterThanOrEqualTo($pending->expires_at)
                || $locked->getAttribute('connection_state') !== TargetConnectionState::Pending
                || $this->hasRevocationIntent($locked)) {
                throw new WpAiBridgeTargetConnectionException('invalid_state', 'The OAuth flow is no longer active.');
            }

            try {
                $context = $this->vault->openFlow($locked, $pending);
            } catch (RuntimeException) {
                throw new WpAiBridgeTargetConnectionException('invalid_state', 'OAuth flow binding cannot be verified.');
            }
            $config = $this->configuration((string) $locked->getKey());
            if (! hash_equals((string) $config->oauth_issuer_url, $context['issuer_url'])
                || ! hash_equals((string) $config->oauth_token_url, $context['token_url'])
                || ! hash_equals((string) $config->mcp_resource_url, $context['resource_url'])
                || ! is_string($issuer)
                || ! hash_equals($context['issuer_url'], rtrim($issuer, '/'))) {
                throw new WpAiBridgeTargetConnectionException('issuer_mismatch', 'OAuth callback issuer or stored connection metadata does not match.');
            }

            if (! DownstreamOAuthStore::claimFlow(DownstreamOAuthGrantScope::forTarget($locked), $pending)) {
                throw new WpAiBridgeTargetConnectionException('invalid_state', 'The OAuth flow is no longer active.');
            }

            if (($error !== null && $error !== '') || ! is_string($code) || $code === '' || strlen($code) > 1024) {
                DownstreamOAuthStore::targetFlows()->where('id', $pending->id)->delete();
                $reason = $error !== null && $error !== '' ? 'oauth_'.$this->safeError($error) : 'invalid_callback';
                $this->setFailure($locked, $reason, TargetConnectionState::Disconnected);

                return ['context' => $context, 'denied' => true];
            }

            return ['context' => $context, 'denied' => false, 'route_epoch' => (int) $locked->transport_revision, 'flow_id' => (string) $pending->id];
        });

        if ($claim['denied']) {
            throw new WpAiBridgeTargetConnectionException('authorization_denied', 'The WordPress authorization was not completed.');
        }

        // State is durably claimed before any outbound token exchange. Never
        // automatically retry an ambiguous authorization-code exchange.
        try {
            $relay = $this->relays->httpRouteAtEpoch($recordId, $claim['route_epoch']);
            $response = $this->postOAuthForm($recordId, $claim['context']['token_url'], [
                'grant_type' => 'authorization_code',
                'code' => $code,
                'client_id' => $claim['context']['client_id'],
                'redirect_uri' => $claim['context']['redirect_uri'],
                'code_verifier' => $claim['context']['code_verifier'],
                'resource' => $claim['context']['resource_url'],
            ], relay: $relay, beforeDispatch: function () use ($recordId, $stateHash, $claim, $relay): void {
                $this->relays->httpRouteAtEpoch($recordId, $claim['route_epoch'], $relay, true);
                $current = Target::query()->find($recordId);
                $pending = DownstreamOAuthStore::targetFlows()->where('id', $claim['flow_id'])
                    ->where('state_hash', $stateHash)->where('target_record_id', $recordId)->first();
                if (! $current instanceof Target || $current->getAttribute('connection_state') !== TargetConnectionState::Pending
                    || $pending === null || $pending->consumed_at === null || now()->gte($pending->expires_at)
                    || $this->hasRevocationIntent($current)) {
                    throw new OutboundRequestException('invalid_state', 'WordPress OAuth claim changed before dispatch.', [], true);
                }
                $config = $this->configuration($recordId);
                if (! hash_equals((string) $config->oauth_token_url, $claim['context']['token_url'])
                    || ! hash_equals((string) $config->mcp_resource_url, $claim['context']['resource_url'])) {
                    throw new OutboundRequestException('target_changed', 'WordPress OAuth binding changed before dispatch.', [], true);
                }
            });
            if ($response->status !== 200) {
                throw new WpAiBridgeTargetConnectionException('token_exchange_failed', 'WP AI Bridge rejected authorization.');
            }
            $token = $this->parseToken($response->json());
        } catch (OutboundRequestException $exception) {
            $this->failClaim($recordId, $stateHash, $exception->reason, $exception->preDispatch);
            throw new WpAiBridgeTargetConnectionException($exception->reason, 'WP AI Bridge token exchange could not complete safely.', [
                ...$exception->details,
                'pre_dispatch' => $exception->preDispatch,
            ]);
        } catch (WpAiBridgeTargetConnectionException $exception) {
            $this->failClaim($recordId, $stateHash, $exception->reason);
            throw $exception;
        }

        return $this->withLockedTarget($recordId, function (Target $locked) use ($stateHash, $claim, $token): Target {
            $pending = DownstreamOAuthStore::targetFlows()->where('target_record_id', $locked->getKey())
                ->where('state_hash', $stateHash)->lockForUpdate()->first();
            $config = $this->configuration((string) $locked->getKey());
            if ($pending === null || $pending->consumed_at === null
                || $locked->getAttribute('connection_state') !== TargetConnectionState::Pending
                || $this->hasRevocationIntent($locked)
                || ! hash_equals((string) $config->oauth_token_url, $claim['context']['token_url'])
                || ! hash_equals((string) $config->mcp_resource_url, $claim['context']['resource_url'])) {
                throw new WpAiBridgeTargetConnectionException('callback_conflict', 'Target state changed during the remote token exchange.');
            }

            if ($this->credential($locked) instanceof TargetCredential) {
                throw new WpAiBridgeTargetConnectionException('already_connected', 'This Target already holds an OAuth credential.');
            }

            $encrypted = $this->vault->sealCredential(
                $locked,
                $claim['context']['client_id'],
                $claim['context']['resource_url'],
                $token['access_token'],
                $token['refresh_token'],
                $token['expires_at'],
                $token['scopes'],
            );

            DownstreamOAuthStore::createCredential(DownstreamOAuthGrantScope::forTarget($locked),
                WpAiBridgeTargetVault::PURPOSE, $encrypted, [
                    'client_id' => $claim['context']['client_id'],
                    'resource_url' => $claim['context']['resource_url'],
                    'binding_hash' => hash('sha256', (string) $locked->getKey()."\0".$locked->target_id."\0".$claim['context']['client_id']."\0".$claim['context']['resource_url']),
                    'access_expires_at' => $token['expires_at'],
                    'refresh_expires_at' => $token['refresh_expires_at'],
                    'refresh_due_at' => $token['refresh_due_at'],
                ]);

            DownstreamOAuthStore::targetFlows()->where('id', $pending->id)->delete();
            $locked->forceFill([
                'connection_state' => TargetConnectionState::Connected,
                'last_error_code' => null,
                'last_error_check_kind' => null,
                'connected_at' => now(),
                'last_success_at' => now(),
            ])->save();

            return $locked->refresh();
        });
    }

    /**
     * Target-bound credential snapshot or a fenced refresh, never remote I/O
     * under the Target row lock. The remote WP issuer rotates refresh tokens.
     *
     * @return RoutingSnapshot
     */
    public function routingContext(Target $target, bool $renewIfDue = false, ?Closure $authorize = null, ?Closure $admitRemoteEffect = null): array
    {
        return $this->resolveRoutingContext($target, $renewIfDue, $authorize, admitRemoteEffect: $admitRemoteEffect);
    }

    private function operationId(DownstreamOAuthRefreshIdentity $identity, string $endpoint): string
    {
        return hash('sha256', implode("\0", [
            $identity->targetId, $identity->intentId, $identity->credentialId,
            (string) $identity->generation, (string) $identity->routeEpoch, $identity->dispatch, $endpoint,
        ]));
    }

    /** Scheduler selection is advisory. Admission is repeated under the Target lock. */
    public function recoverDelayed(Target $target, string $intentId): void
    {
        $this->resolveRoutingContext($target, false, null, delayedIntent: $intentId);
    }

    public static function delayedRetryDue(object $intent): bool
    {
        $delay = self::DELAYED_RETRY[(int) $intent->attempts] ?? null;
        $created = strtotime((string) $intent->created_at);
        $claimed = strtotime((string) $intent->updated_at);

        return $delay !== null && ! empty($intent->wp_operation_id) && $intent->request_timeout_seconds !== null
            && $created !== false && $claimed !== false && $claimed >= $created
            && time() - $claimed >= max($delay, (int) $intent->request_timeout_seconds + 5)
            && time() - $created < self::RECOVERY_WINDOW;
    }

    /**
     * Recovery and concurrent successor reads have a captured identity.
     * Neither mode may create ordinary new refresh work or claim a different
     * intent. The ordinary entry retains its own current admission callback.
     *
     * @return RoutingSnapshot
     */
    private function resolveRoutingContext(Target $target, bool $renewIfDue, ?Closure $authorize,
        ?DownstreamOAuthRefreshIdentity $expected = null, bool $successorOnly = false, ?Closure $admitRemoteEffect = null, ?string $delayedIntent = null): array
    {
        $recordId = (string) $target->getKey();
        /** @var array<string,mixed> $plan */
        $plan = $this->withLockedTarget($recordId, function (Target $locked) use ($target, $renewIfDue, $expected, $successorOnly, $authorize, $delayedIntent): array {
            $this->assertCurrentRoute($target, $locked);
            if ($this->hasRevocationIntent($locked)) {
                throw new WpAiBridgeTargetConnectionException('revocation_pending', 'Credential revocation is incomplete.');
            }
            $credential = $this->credential($locked);
            if (! $credential instanceof TargetCredential) {
                throw new WpAiBridgeTargetConnectionException('missing_credential', 'Target authorization has not been completed.');
            }
            try {
                $secret = $this->vault->openCredential($locked, $credential);
            } catch (RuntimeException) {
                throw new WpAiBridgeTargetConnectionException('credential_unavailable', 'The stored credential cannot be opened safely.');
            }

            $config = $this->configuration((string) $locked->getKey());
            if (! hash_equals((string) $config->mcp_resource_url, $secret['resource_url'])
                || ! hash_equals($this->identity->clientId(), $secret['client_id'])) {
                throw new WpAiBridgeTargetConnectionException('target_changed', 'WordPress credential binding has changed.');
            }
            $this->assertStoredSameOrigin($secret['resource_url'], (string) $config->base_url);
            $this->assertStoredSameOrigin((string) $config->oauth_token_url, (string) $config->base_url);

            $metadata = DownstreamOAuthStore::metadata()->where('credential_id', $credential->getKey())->first();
            if ($metadata === null) {
                throw new WpAiBridgeTargetConnectionException('credential_unavailable', 'WordPress credential metadata is unavailable.');
            }
            $generation = (int) $metadata->generation;
            $intent = DownstreamOAuthStore::targetRefreshIntents()
                ->where('target_record_id', $locked->getKey())->first();

            $delayed = $delayedIntent !== null;
            if ($delayed && ($intent === null || (string) $intent->id !== $delayedIntent
                || ! self::delayedRetryDue($intent) || $locked->operations_paused
                || $locked->last_error_code === 'refresh_rejected')) {
                throw new WpAiBridgeTargetConnectionException('refresh_pending', 'Delayed recovery is no longer eligible.');
            }

            // A read of an independently committed successor is not new
            // refresh authority. Prove it under the same lock as selection.
            if ($expected !== null) {
                if (! $expected->matchesGrant($locked, $credential)) {
                    throw new WpAiBridgeTargetConnectionException('refresh_conflict', 'WordPress refresh grant or route changed.');
                }
                if ($intent === null) {
                    if ($generation !== $expected->generation + 1
                        || $expected->matchesMaterial($credential)
                        || $locked->getAttribute('connection_state') !== TargetConnectionState::Connected
                        || $secret['access_expires_at'] === null
                        || $secret['access_expires_at']->getTimestamp() <= time() + 30) {
                        throw new WpAiBridgeTargetConnectionException('refresh_pending', 'No usable committed successor for the original refresh.');
                    }

                    if ($successorOnly && $authorize !== null && ! $authorize()) {
                        throw new WpAiBridgeTargetConnectionException('forbidden', 'WordPress operation authority changed while awaiting refresh.');
                    }

                    return [
                        'ready' => true, 'resource_url' => $secret['resource_url'], 'verify_tls' => (bool) $config->verify_tls,
                        'access_token' => $secret['access_token'],
                        'credential_dispatch' => $credential->dispatchFingerprint(),
                        'route_epoch' => (int) $locked->transport_revision,
                    ];
                }
                if ($successorOnly || ! $expected->matchesIntent($intent)
                    || $generation !== $expected->generation || ! $expected->matchesMaterial($credential)) {
                    throw new WpAiBridgeTargetConnectionException('refresh_pending', 'The original WordPress refresh intent or material changed.');
                }
            }

            if ($intent === null && $locked->getAttribute('connection_state') !== TargetConnectionState::Connected) {
                throw new WpAiBridgeTargetConnectionException('reconnect_required', 'The WordPress Target requires reconnection.');
            }
            $accessStillValid = $secret['access_expires_at'] !== null
                && $secret['access_expires_at']->getTimestamp() > time() + 30;
            $dueAt = $metadata->refresh_due_at === null ? null : strtotime((string) $metadata->refresh_due_at);
            if ($intent === null && $accessStillValid
                && (! $renewIfDue || ($dueAt !== null && $dueAt > time()))) {
                return [
                    'ready' => true, 'resource_url' => $secret['resource_url'], 'verify_tls' => (bool) $config->verify_tls,
                    'access_token' => $secret['access_token'],
                    'credential_dispatch' => $credential->dispatchFingerprint(),
                    'route_epoch' => (int) ($locked->getAttribute('transport_revision') ?? 0),
                ];
            }

            if ($intent === null && $metadata->refresh_expires_at !== null
                && strtotime((string) $metadata->refresh_expires_at) <= time()) {
                $this->setFailure($locked, 'refresh_expired', TargetConnectionState::Error);

                return ['expired' => true];
            }

            // When the Bridge definitively declined client authentication
            // before consuming a refresh token, delay only the next operation.
            if ($intent === null && ! $accessStillValid
                && $dueAt !== null && $dueAt > time()
                && (string) $locked->last_error_code === 'refresh_unavailable') {
                throw new WpAiBridgeTargetConnectionException('refresh_unavailable',
                    'WordPress client authentication is temporarily unavailable; retry after the bounded backoff.');
            }

            $network = $this->settings->httpTimeoutsSeconds();
            $timeout = $this->settings->refreshTimeoutSeconds($network);
            if ($intent !== null && $intent->request_timeout_seconds !== null) {
                $timeout = $this->refreshRequestTimeoutSeconds($intent);
            }
            $budget = new OutboundHttpBudget(min($network['connect'], $timeout), $timeout, $this->settings->responseLimitBytes(false));
            $isRecovery = $intent !== null;
            $refreshStartedAt = $intent === null
                ? time()
                : (new DateTimeImmutable((string) $intent->created_at))->getTimestamp();
            if ($intent === null) {
                // Freeze the request deadline when claiming a rotating token.
                $intentId = DownstreamOAuthStore::beginRefresh(DownstreamOAuthGrantScope::forTarget($locked),
                    $credential, $generation, $timeout);
                $identity = new DownstreamOAuthRefreshIdentity(DownstreamOAuthGrantScope::forTarget($locked), $locked, $credential, $intentId, $generation);
                $operation = $this->operationId($identity, (string) $config->oauth_token_url);
                // NULL denotes a legacy journal. An empty marker cannot authorize
                // either inline or delayed recovery after a pre-admission crash.
                DownstreamOAuthStore::targetRefreshIntents()->where('id', $intentId)->update(['wp_operation_id' => '']);
                $attempt = 1;
            } else {
                if ((string) $intent->credential_id !== (string) $credential->getKey()
                    || (int) $intent->generation !== $generation) {
                    throw new WpAiBridgeTargetConnectionException('refresh_conflict', 'Credential changed during refresh.');
                }
                // Ordinary requests retain the one-shot recovery contract.
                // Avoid overlapping an in-flight first request, and never
                // replay an already recovered or too-old exchange.
                $age = time() - (new DateTimeImmutable((string) $intent->created_at))->getTimestamp();
                $retryDelay = $this->refreshRecoveryMinimumAge($intent);
                if (! $delayed && ((int) $intent->attempts !== 1 || $age < $retryDelay || $age >= 45)) {
                    throw new WpAiBridgeTargetConnectionException(
                        'refresh_pending',
                        'The prior WordPress refresh is unresolved; do not reuse its credentials.',
                        refreshIdentity: new DownstreamOAuthRefreshIdentity(DownstreamOAuthGrantScope::forTarget($locked), $locked, $credential, (string) $intent->id, $generation),
                    );
                }
                $intentId = (string) $intent->id;
                $identity = new DownstreamOAuthRefreshIdentity(DownstreamOAuthGrantScope::forTarget($locked), $locked, $credential, $intentId, $generation);
                $operation = $intent->wp_operation_id;
                if ($operation === '') {
                    throw new WpAiBridgeTargetConnectionException('refresh_pending', 'No confirmed dispatch admission for this refresh.');
                }
                if ($operation !== null && ! hash_equals($this->operationId($identity, (string) $config->oauth_token_url), $operation)) {
                    throw new WpAiBridgeTargetConnectionException('refresh_conflict', 'Refresh operation binding changed.');
                }
                $attempt = (int) $intent->attempts + 1;
                if (! DownstreamOAuthStore::claimRefreshRecovery($identity, $credential, $attempt - 1)) {
                    throw new WpAiBridgeTargetConnectionException('refresh_pending', 'The original refresh intent changed.');
                }
            }

            return [
                'ready' => false, 'verify_tls' => (bool) $config->verify_tls,
                'identity' => $identity, 'budget' => $budget, 'attempt' => $attempt, 'operation' => $operation, 'delayed' => $delayed,
                'resource_url' => $secret['resource_url'],
                'refresh_token' => $secret['refresh_token'],
                'client_id' => $secret['client_id'],
                'scopes' => $secret['scopes'],
                'token_url' => (string) $config->oauth_token_url,
                'database_session_id' => $this->databaseSessionId(),
                'is_recovery' => $isRecovery,
                'refresh_started_at' => $refreshStartedAt,
            ];
        });

        if (($plan['expired'] ?? false) === true) {
            throw new WpAiBridgeTargetConnectionException('refresh_expired',
                'WordPress offline authorization has expired and requires fresh consent.');
        }
        if (($plan['ready'] ?? false) === true) {
            return [
                'verify_tls' => $plan['verify_tls'],
                'resource_url' => $plan['resource_url'], 'access_token' => $plan['access_token'],
                'credential_dispatch' => $plan['credential_dispatch'], 'revocation_intent_id' => null,
                'relay' => $this->relays->httpRouteAtEpoch($recordId, $plan['route_epoch']),
                'target_record_id' => $recordId,
                'transport_revision' => $plan['route_epoch'],
            ];
        }

        $context = $this->exchangeRefresh($recordId, $plan, $authorize, $admitRemoteEffect);

        return [
            ...$context,
            'verify_tls' => $plan['verify_tls'],
            'revocation_intent_id' => null,
            'relay' => $this->relays->httpRouteAtEpoch($recordId, $plan['identity']->routeEpoch),
            'target_record_id' => $recordId,
            'transport_revision' => $plan['identity']->routeEpoch,
        ];
    }

    /**
     * One coherent current credential/Target/intent observation. The
     * credential fingerprint comes from the exact material used to build
     * the bearer, never from a later lookup. No locks span remote I/O.
     *
     * @param  RoutingSnapshot  $routing
     */
    public function assertCurrentMcpCredential(array $routing, bool $cleanup = false): void
    {
        $credential = TargetCredential::query()->targetOwned()
            ->join('targets as t', 't.id', '=', 'target_credentials.target_record_id')
            ->join('wp_ai_bridge_target_configs as config', 'config.target_record_id', '=', 't.id')
            ->join('downstream_oauth_credential_metadata as meta', 'meta.credential_id', '=', 'target_credentials.id')
            ->leftJoin('downstream_oauth_revocation_intents as revoke', static function ($join): void {
                $join->on('revoke.target_record_id', '=', 't.id')->whereNull('revoke.owner_user_id')->where('revoke.owner_slot', 0);
            })
            ->leftJoin('downstream_oauth_refresh_intents as refresh', static function ($join): void {
                $join->on('refresh.target_record_id', '=', 't.id')->whereNull('refresh.owner_user_id')->where('refresh.owner_slot', 0);
            })
            ->where('target_credentials.target_record_id', $routing['target_record_id'])
            ->where('target_credentials.connector_type', 'wp_ai_bridge')
            ->where('target_credentials.purpose', WpAiBridgeTargetVault::PURPOSE)
            ->first(['target_credentials.*', 't.connection_state as current_state',
                't.operations_paused as current_pause', 't.transport_revision as current_route',
                'config.verify_tls as current_tls', 'config.mcp_resource_url as current_resource', 'meta.access_expires_at as current_expiry',
                'revoke.id as revoke_id', 'revoke.phase as revoke_phase', 'refresh.id as refresh_id']);
        if ($credential === null
            || (bool) $credential->getAttribute('current_tls') !== $routing['verify_tls']
            || (int) $credential->getAttribute('current_route') !== $routing['transport_revision']
            || ! hash_equals((string) $credential->getAttribute('current_resource'), $routing['resource_url'])) {
            throw new WpAiBridgeTargetConnectionException('target_changed', 'WordPress Target binding changed before dispatch.');
        }
        $recovery = $routing['revocation_intent_id'];
        if ($recovery === null) {
            if ($credential->getAttribute('revoke_id') !== null) {
                throw new WpAiBridgeTargetConnectionException('revocation_pending', 'Credential revocation is incomplete.');
            }
            if (! $cleanup && (bool) $credential->getAttribute('current_pause')) {
                throw new WpAiBridgeTargetConnectionException('target_paused', 'Gateway Target operations were paused before dispatch.');
            }
            if ($credential->getAttribute('current_state') !== TargetConnectionState::Connected->value) {
                throw new WpAiBridgeTargetConnectionException('reconnect_required', 'WordPress Target authorization is no longer connected.');
            }
        } elseif ($credential->getAttribute('revoke_id') !== $recovery
            || $credential->getAttribute('revoke_phase') !== 'verify_in_flight') {
            throw new WpAiBridgeTargetConnectionException('revocation_conflict', 'The exact disconnect verification intent changed.');
        }
        if ($credential->getAttribute('refresh_id') !== null
            || ! hash_equals($routing['credential_dispatch'], $credential->dispatchFingerprint())
            || strtotime((string) $credential->getAttribute('current_expiry')) <= time()) {
            throw new WpAiBridgeTargetConnectionException('target_changed', 'WordPress credential material changed or expired before dispatch.');
        }
    }

    /**
     * Operational WP OAuth path: one exact-bound recovery after an ambiguous
     * lost refresh response, with a fresh client assertion and no third replay.
     * This rare path may wait briefly; successful requests never sleep.
     *
     * @return RoutingSnapshot
     */
    public function routingContextWithRecovery(Target $target, bool $renewIfDue = false, ?Closure $authorize = null, ?Closure $admitRemoteEffect = null, ?int $deadlineNs = null): array
    {
        try {
            return $this->routingContext($target, $renewIfDue, $authorize, $admitRemoteEffect);
        } catch (WpAiBridgeTargetConnectionException $exception) {
            $identity = $exception->refreshIdentity;
            if ($identity === null) {
                throw $exception;
            }
            if ($exception->reason === 'refresh_pending') {
                return $this->awaitCommittedConcurrentRefresh($target, $identity, $authorize, $deadlineNs);
            }
            if ($exception->reason !== 'refresh_ambiguous') {
                throw $exception;
            }

            return $this->recoverAmbiguousRefresh($target, $identity);
        }
    }

    /**
     * Wait only for the identity observed at the original locked selection,
     * then prove its compatible committed successor under that same lock.
     *
     * @return RoutingSnapshot
     */
    private function awaitCommittedConcurrentRefresh(Target $target, DownstreamOAuthRefreshIdentity $identity, ?Closure $authorize, ?int $deadlineNs): array
    {
        // Translate durable wall-clock claim timestamps to one monotonic
        // timeline. A poll never starts a new waiting budget.
        $wallTime = microtime(true);
        $monotonic = hrtime(true);
        while ($deadlineNs === null || hrtime(true) < $deadlineNs) {
            $intent = $this->observeConcurrentRefresh($identity);
            if ($intent === null) {
                return $this->resolveRoutingContext($target, false, $authorize, $identity, successorOnly: true);
            }
            $settleUntil = $this->concurrentRefreshSettlementUntil($intent);
            if ($settleUntil === null) {
                break;
            }
            $remaining = $monotonic + (int) (($settleUntil - $wallTime) * 1_000_000_000) - hrtime(true);
            if ($deadlineNs !== null) {
                $remaining = min($remaining, $deadlineNs - hrtime(true));
            }
            if ($remaining <= 0) {
                break;
            }
            Sleep::usleep(min(250_000, (int) ceil($remaining / 1000)));
        }

        throw new WpAiBridgeTargetConnectionException('refresh_pending', 'The prior WordPress refresh is unresolved; do not reuse its credentials.');
    }

    /**
     * One indexed, non-locking observation per poll. Do not keep a DB lock
     * over sleep; the locked successor selection remains authoritative.
     */
    private function observeConcurrentRefresh(DownstreamOAuthRefreshIdentity $identity): ?object
    {
        $credential = TargetCredential::query()->targetOwned()
            ->join('targets as t', 't.id', '=', 'target_credentials.target_record_id')
            ->join('downstream_oauth_credential_metadata as meta', 'meta.credential_id', '=', 'target_credentials.id')
            ->leftJoin('downstream_oauth_revocation_intents as revoke', static function ($join): void {
                $join->on('revoke.target_record_id', '=', 't.id')->whereNull('revoke.owner_user_id')->where('revoke.owner_slot', 0);
            })
            ->leftJoin('downstream_oauth_refresh_intents as refresh', static function ($join): void {
                $join->on('refresh.target_record_id', '=', 't.id')->whereNull('refresh.owner_user_id')->where('refresh.owner_slot', 0);
            })
            ->where('target_credentials.id', $identity->credentialId)
            ->first(['target_credentials.*', 't.transport_revision as current_route',
                't.last_error_code as current_error',
                'meta.generation as current_generation', 'revoke.id as revoke_id',
                'refresh.id as refresh_id', 'refresh.credential_id as refresh_credential_id',
                'refresh.generation as refresh_generation', 'refresh.attempts as refresh_attempts',
                'refresh.created_at as refresh_created_at', 'refresh.updated_at as refresh_updated_at',
                'refresh.request_timeout_seconds as refresh_timeout']);
        if ($credential === null || ! $identity->scope->matchesCredential($credential)
            || ! hash_equals($identity->grant, $credential->authorityFingerprint())
            || (int) $credential->getAttribute('current_route') !== $identity->routeEpoch) {
            throw new WpAiBridgeTargetConnectionException('refresh_conflict', 'WordPress refresh grant or route changed.');
        }
        if ($credential->getAttribute('revoke_id') !== null) {
            throw new WpAiBridgeTargetConnectionException('revocation_pending', 'Credential revocation is incomplete.');
        }
        if ($credential->getAttribute('refresh_id') === null) {
            return null;
        }
        if ((string) $credential->getAttribute('refresh_id') !== $identity->intentId
            || (string) $credential->getAttribute('refresh_credential_id') !== $identity->credentialId
            || (int) $credential->getAttribute('refresh_generation') !== $identity->generation
            || (int) $credential->getAttribute('current_generation') !== $identity->generation
            || ! $identity->matchesMaterial($credential)) {
            throw new WpAiBridgeTargetConnectionException('refresh_pending', 'The original WordPress refresh intent or material changed.');
        }

        return (object) [
            'attempts' => (int) $credential->getAttribute('refresh_attempts'),
            'created_at' => $credential->getAttribute('refresh_created_at'),
            'updated_at' => $credential->getAttribute('refresh_updated_at'),
            'request_timeout_seconds' => $credential->getAttribute('refresh_timeout'),
            'error' => $credential->getAttribute('current_error'),
        ];
    }

    /** Scheduling only: never confer authority to dispatch or replay. */
    private function concurrentRefreshSettlementUntil(object $intent): ?int
    {
        $created = strtotime((string) $intent->created_at);
        if ($created === false || $created > time() || $intent->error === 'refresh_rejected') {
            return null;
        }
        if ($intent->attempts === 1) {
            return $created + $this->refreshRecoveryMinimumAge($intent);
        }
        if ($intent->attempts !== 2) {
            return null;
        }

        // A genuine second claim advances updated_at. A terminal first
        // rejection consumes the replay slot without claiming recovery;
        // its updated_at is the original created_at. Current-attempt
        // failure settlement preserves the real second-claim timestamp.
        // Neither timestamp proves native dispatch or remote success.
        $claimed = strtotime((string) $intent->updated_at);
        if ($claimed === false || $claimed <= $created || $claimed >= $created + 45 || $claimed > time()) {
            return null;
        }
        // An ambiguous observation cannot prove no late compatible
        // successor can commit. Keep the existing settlement envelope.

        // The first-attempt snapshot is immutable. Recovery has no separate
        // stored timeout; use the existing Owner policy envelope and source
        // defaults when observing older operations.
        // A committed second attempt can settle locally after admission ends.
        $request = max(
            $this->refreshRequestTimeoutSeconds($intent),
            OperationalSettings::allowed()['wp_request_timeout_seconds']['maximum'],
            $this->settings->httpTimeoutsSeconds()['request'],
            (int) config('bridge.http.connect_timeout_seconds', 2),
            (int) config('bridge.http.request_timeout_seconds', 5),
        );

        return $claimed + max(12, $request + 5);
    }

    /** Exact wait scheduling only; the locked selection is authoritative. */
    private function currentRefreshIntent(DownstreamOAuthRefreshIdentity $identity): ?object
    {
        $intent = DownstreamOAuthStore::targetRefreshIntents()->where('target_record_id', $identity->targetId)->first();
        if ($intent !== null && ! $identity->matchesIntent($intent)) {
            throw new WpAiBridgeTargetConnectionException('refresh_pending', 'The original WordPress refresh intent changed.');
        }

        return $intent;
    }

    /**
     * One exact old-token reconciliation, never an ordinary refresh. No
     * live inbound bearer or browser session is required for this recovery.
     *
     * @return RoutingSnapshot
     */
    public function recoverAmbiguousRefresh(Target $target, DownstreamOAuthRefreshIdentity $identity): array
    {
        $intent = $this->currentRefreshIntent($identity);
        if ($intent !== null) {
            $createdAt = strtotime((string) $intent->created_at);
            $age = $createdAt === false ? 45 : time() - $createdAt;
            $minimumAge = $this->refreshRecoveryMinimumAge($intent);
            if ((int) $intent->attempts !== 1
                || $createdAt === false || $age < 0 || $age >= 45 || $minimumAge >= 45) {
                throw new WpAiBridgeTargetConnectionException('refresh_pending',
                    'The uncertain WordPress refresh cannot be safely replayed.');
            }
            if ($age < $minimumAge) {
                Sleep::sleep($minimumAge - $age);
            }
        }

        // Recheck exact intent, generation, material, route and replay
        // window at the locked claim; an absent intent permits only a proven
        // usable successor. No generic routing fallback after waiting.
        return $this->resolveRoutingContext($target, false, null, $identity);
    }

    /** Snapshot-aware, one-shot recovery admission. No provider window is tunable. */
    public function refreshRecoveryMinimumAge(object $intent): int
    {
        return max(12, $this->refreshRequestTimeoutSeconds($intent) + 5);
    }

    private function refreshRequestTimeoutSeconds(object $intent): int
    {
        $snapshot = $intent->request_timeout_seconds ?? null;
        if ($snapshot !== null) {
            // An unexpected value fails closed: 60s + safety margin is past
            // the provider's 45s Gateway recovery admission boundary.
            if ((! is_int($snapshot) && (! is_string($snapshot) || ! ctype_digit($snapshot)))
                || (int) $snapshot < 1 || (int) $snapshot > 3600) {
                return 60;
            }

            return (int) $snapshot;
        }

        // Before this migration, total HTTP time was normalized to
        // max(source connect, source request). A NULL legacy intent has no
        // persisted timeout, so preserve BOTH original source components:
        // a later Owner override must never shorten its old-token replay
        // fence or the manual revocation settling interval.
        return max(
            1,
            (int) config('bridge.http.connect_timeout_seconds', 2),
            (int) config('bridge.http.request_timeout_seconds', 5),
            $this->settings->httpTimeoutsSeconds()['request'],
        );
    }

    public function accessToken(Target $target): string
    {
        return $this->routingContext($target)['access_token'];
    }

    /**
     * @param  array{identity:DownstreamOAuthRefreshIdentity,resource_url:string,refresh_token:string,client_id:string,scopes:list<string>,token_url:string,database_session_id:?int,is_recovery:bool,attempt:int,budget:OutboundHttpBudget,operation:?string,delayed:bool,refresh_started_at:int}  $plan
     * @return array{resource_url:string,access_token:string,credential_dispatch:string}
     */
    private function exchangeRefresh(string $recordId, array $plan, ?Closure $authorize, ?Closure $admitRemoteEffect): array
    {
        $timing = OperationTiming::forWordpress();
        try {
            // Exact old token + client + resource is the WP Bridge's bounded
            // legacy recovery identity. A late claim also requires the operation ID.
            $relay = $this->relays->httpRouteAtEpoch($recordId, $plan['identity']->routeEpoch);
            $response = $this->postOAuthForm($recordId, $plan['token_url'], [
                'grant_type' => $plan['delayed'] ? 'urn:wp-ai-bridge:grant:refresh-recovery' : 'refresh_token',
                ...($plan['operation'] === null ? [] : ['wpai_refresh_id' => $plan['operation']]),
                'refresh_token' => $plan['refresh_token'],
                'client_id' => $plan['client_id'],
                'resource' => $plan['resource_url'],
            ], relay: $relay, beforeDispatch: function () use ($recordId, $plan, $authorize, $relay, $admitRemoteEffect): void {
                $verify = function () use ($recordId, $plan, $authorize, $relay): void {
                    if (! $plan['is_recovery'] && $authorize !== null && ! $authorize()) {
                        throw new OutboundRequestException('forbidden', 'WordPress operation authority changed before refresh.', [], true);
                    }
                    $this->relays->httpRouteAtEpoch($recordId, $plan['identity']->routeEpoch, $relay, true);
                    $current = Target::query()->find($recordId);
                    $intent = DownstreamOAuthStore::targetRefreshIntents()->where('target_record_id', $recordId)->first();
                    $credential = $current instanceof Target ? $this->credential($current) : null;
                    if (! $current instanceof Target || ! $credential instanceof TargetCredential
                        || $intent === null || ! $plan['identity']->matchesIntent($intent)
                        || (int) $intent->attempts !== $plan['attempt']
                        || $intent->wp_operation_id !== ($plan['is_recovery'] ? $plan['operation'] : '')
                        || ($plan['delayed'] && $current->operations_paused)
                        || ! $plan['identity']->matchesGrant($current, $credential)
                        || ! $plan['identity']->matchesMaterial($credential)
                        || (int) DownstreamOAuthStore::metadata()
                            ->where('credential_id', $credential->getKey())->value('generation') !== $plan['identity']->generation
                        || $this->hasRevocationIntent($current)
                        || ! hash_equals((string) $this->configuration($recordId)->oauth_token_url, $plan['token_url'])) {
                        throw new OutboundRequestException('target_changed', 'WordPress refresh authority changed.', [], true);
                    }
                    if ($plan['is_recovery']
                        && time() - $plan['refresh_started_at'] >= ($plan['delayed'] ? self::RECOVERY_WINDOW : 45)) {
                        throw new OutboundRequestException('refresh_pending', 'WordPress refresh recovery window expired before dispatch.', [], true);
                    }
                    if (! $plan['is_recovery'] && $authorize !== null && $current->operations_paused) {
                        throw new OutboundRequestException('target_paused', 'WordPress Target operations were paused.', [], true);
                    }
                };
                // Exact old-token recovery is settlement of an already
                // admitted refresh, not authority for another operation.
                if ($plan['is_recovery'] || $admitRemoteEffect === null) {
                    $verify();
                } elseif (! $admitRemoteEffect($verify)) {
                    throw new OutboundRequestException('forbidden', 'WordPress durable attempt changed before refresh.', [], true);
                }
                // Admit settlement only after all dispatch checks (including
                // durable batch admission) have succeeded for this exact claim.
                if (! $plan['is_recovery'] && DownstreamOAuthStore::targetRefreshIntents()
                    ->where('id', $plan['identity']->intentId)->where('attempts', 1)
                    ->where('wp_operation_id', '')->update(['wp_operation_id' => $plan['operation']]) !== 1) {
                    throw new OutboundRequestException('target_changed', 'Refresh dispatch claim changed.', [], true);
                }
            }, timing: $timing, budget: $plan['budget']);
        } catch (OutboundRequestException $exception) {
            // Preserve the canonical safe cause. Dispatch certainty here is
            // about this attempt only, not the outcome of a prior rotation.
            $diagnostics = OperationDiagnostics::safeContext($exception->details);
            unset($diagnostics['request_not_sent'], $diagnostics['retry_safe'], $diagnostics['effect_unconfirmed']);
            $failureContext = [
                ...$diagnostics,
                ...($timing?->details(true) ?? []),
                'correlation_id' => CorrelationId::current(),
                'target_record_id' => $recordId,
                'cause_code' => $exception->reason,
                'failure_stage' => $diagnostics['failure_stage'] ?? 'unspecified',
                'request_not_sent' => $exception->preDispatch,
                'recovery_attempt' => $plan['is_recovery'], 'attempt' => $plan['attempt'],
            ];
            // DNS/pre-dispatch failures provably cannot rotate the remote
            // token on a FIRST attempt. Preserve the offline grant and defer,
            // just like a confirmed pre-rotation invalid_client response.
            // On recovery, a prior uncertain attempt may already have
            // rotated it: never clear that recovery intent.
            if ($exception->preDispatch && ! $plan['is_recovery']) {
                $denied = in_array($exception->reason, ['forbidden', 'target_paused'], true);
                $this->deferUnconsumedRefresh($recordId, $plan, $denied);
                if ($denied) {
                    throw new WpAiBridgeTargetConnectionException($exception->reason, 'WordPress refresh was not dispatched.');
                }
                Log::warning('WordPress OAuth refresh failed before dispatch.', $failureContext);
                throw new WpAiBridgeTargetConnectionException('refresh_unavailable',
                    'WordPress refresh request was not dispatched; retry after bounded backoff.', $diagnostics);
            }

            // A blocked recovery attempt does not resolve an earlier
            // ambiguous rotation. Keep its safe cause without retry flags.
            Log::warning('WordPress OAuth refresh transport outcome ambiguous.', $failureContext);
            $this->recordRefreshFailure($recordId, $plan, 'refresh_ambiguous');
            throw new WpAiBridgeTargetConnectionException('refresh_ambiguous',
                'The WordPress refresh outcome is unknown; do not retry an uncontrolled token rotation.',
                $diagnostics, refreshIdentity: $plan['identity']);
        }

        if ($response->status !== 200) {
            // Bridge emits HTTP 400 OAuth errors even for temporary dependency
            // failures before any refresh token was consumed. Only an exact
            // bounded provider error code can establish a definite rejection.
            $oauthError = null;
            if ($response->status === 400) {
                try {
                    $body = $response->json();
                    $oauthError = is_string($body['error'] ?? null) ? $body['error'] : null;
                } catch (OutboundRequestException) {
                    // Malformed errors prove neither pre-consumption nor a
                    // rejected grant; keep the uncertain-outcome fence.
                }
            }
            if ($oauthError === 'invalid_client' && ! $plan['is_recovery']) {
                // The pinned WP Bridge returns invalid_client before rotating.
                // A second attempt's invalid_client does NOT prove its first
                // ambiguous predecessor was unconsumed: never clear that intent.
                $this->deferUnconsumedRefresh($recordId, $plan);
                Log::warning('WordPress OAuth refresh client authentication unavailable.', [
                    'target_record_id' => $recordId,
                    'http_status' => $response->status,
                    'cause_code' => 'refresh_unavailable',
                ]);
                throw new WpAiBridgeTargetConnectionException('refresh_unavailable',
                    'WordPress client authentication failed before consuming the offline grant.');
            }
            // temporarily_unavailable can also occur after a staged/committed
            // successor; retain the strict bounded one-shot recovery policy.
            $terminal = $response->status === 400
                && in_array($oauthError, ['invalid_grant', 'invalid_scope', 'invalid_target', 'unsupported_grant_type'], true);
            $reason = $terminal ? 'refresh_rejected' : 'refresh_ambiguous';
            Log::warning('WordPress OAuth refresh request declined.', [
                'target_record_id' => $recordId,
                'http_status' => $response->status,
                'cause_code' => $reason,
                'oauth_error' => in_array($oauthError, [
                    'invalid_client', 'invalid_grant', 'invalid_scope',
                    'invalid_target', 'temporarily_unavailable',
                ], true) ? $oauthError : 'unclassified',
                'recovery_attempt' => $plan['is_recovery'], 'attempt' => $plan['attempt'],
            ]);
            $this->recordRefreshFailure($recordId, $plan, $reason, $terminal);
            throw new WpAiBridgeTargetConnectionException($reason,
                'WordPress did not confirm a usable refreshed credential.',
                refreshIdentity: $reason === 'refresh_ambiguous' ? $plan['identity'] : null);
        }

        try {
            // A recovered response repeats the ORIGINAL successor lifetimes.
            // Anchoring to the first attempt conservatively avoids extending
            // expiration when the original response is delivered late.
            $token = $this->parseToken($response->json(), $plan['refresh_started_at']);
            $oldScopes = $plan['scopes'];
            $newScopes = $token['scopes'];
            sort($oldScopes);
            sort($newScopes);
            if ($oldScopes !== $newScopes
                || hash_equals($plan['refresh_token'], $token['refresh_token'])) {
                throw new WpAiBridgeTargetConnectionException('invalid_token_response',
                    'WordPress returned an incorrectly scoped or unrotated credential.');
            }
        } catch (OutboundRequestException|WpAiBridgeTargetConnectionException $exception) {
            Log::warning('WordPress OAuth refresh response failed validation.', [
                'target_record_id' => $recordId,
                'cause_code' => $exception->reason,
            ]);
            $this->recordRefreshFailure($recordId, $plan, 'refresh_ambiguous');
            throw new WpAiBridgeTargetConnectionException('refresh_ambiguous',
                'WordPress returned an unusable response to a possibly completed token rotation.',
                refreshIdentity: $plan['identity']);
        }

        // A lost DB session between the remote rotation and final local write
        // is not authority to overwrite another credential generation.
        $this->assertDatabaseSessionId($plan['database_session_id']);

        return $this->withLockedTarget($recordId, function (Target $locked) use ($plan, $token): array {
            $intent = DownstreamOAuthStore::targetRefreshIntents()
                ->where('target_record_id', $locked->getKey())->first();
            $credential = $this->credential($locked);
            $metadata = $credential instanceof TargetCredential
                ? DownstreamOAuthStore::metadata()
                    ->where('credential_id', $credential->getKey())->first()
                : null;
            $config = $this->configuration((string) $locked->getKey());

            if ($intent === null || ! $plan['identity']->matchesIntent($intent)
                || $credential?->getKey() !== $plan['identity']->credentialId
                || ! $plan['identity']->matchesMaterial($credential)
                || $metadata === null || (int) $metadata->generation !== $plan['identity']->generation
                || $this->hasRevocationIntent($locked)
                || ! hash_equals((string) $config->mcp_resource_url, $plan['resource_url'])
                || ! hash_equals((string) $config->oauth_token_url, $plan['token_url'])) {
                throw new WpAiBridgeTargetConnectionException('refresh_conflict',
                    'WordPress Target or credential changed during refresh; reconciliation is required.');
            }

            try {
                $secret = $this->vault->openCredential($locked, $credential);
            } catch (RuntimeException) {
                throw new WpAiBridgeTargetConnectionException('credential_unavailable',
                    'WordPress credential binding was lost during refresh.');
            }
            if (! hash_equals($secret['refresh_token'], $plan['refresh_token'])) {
                throw new WpAiBridgeTargetConnectionException('refresh_conflict',
                    'WordPress credential changed during the rotating refresh.');
            }

            $ciphertext = $this->vault->sealCredential(
                $locked, $plan['client_id'], $plan['resource_url'],
                $token['access_token'], $token['refresh_token'], $token['expires_at'], $token['scopes'],
            );
            if (! DownstreamOAuthStore::settleRefresh($plan['identity'], $credential, $ciphertext, [
                'access_expires_at' => $token['expires_at'], 'refresh_expires_at' => $token['refresh_expires_at'],
                'refresh_due_at' => $token['refresh_due_at'],
            ])) {
                throw new WpAiBridgeTargetConnectionException('refresh_conflict',
                    'WordPress Target or credential changed during refresh; reconciliation is required.');
            }
            $locked->forceFill([
                'connection_state' => TargetConnectionState::Connected,
                'last_error_code' => null,
                'last_error_check_kind' => null,
                'last_success_at' => now(),
                'last_failure_code' => null,
            ])->save();

            return ['resource_url' => $plan['resource_url'], 'access_token' => $token['access_token'],
                'credential_dispatch' => $credential->dispatchFingerprint()];
        });
    }

    /**
     * HTTP 400 invalid_client from the pinned WordPress Bridge is returned
     * BEFORE any refresh exchange, including temporary JWKS/metadata outages.
     * Recheck every live binding before clearing only this unconsumed intent.
     *
     * @param  array{identity:DownstreamOAuthRefreshIdentity,resource_url:string,refresh_token:string,client_id:string,scopes:list<string>,token_url:string,database_session_id:?int,is_recovery:bool,attempt:int,budget:OutboundHttpBudget,operation:?string,delayed:bool,refresh_started_at:int}  $plan
     */
    private function deferUnconsumedRefresh(string $recordId, array $plan, bool $authorityDenied = false): void
    {
        $this->assertDatabaseSessionId($plan['database_session_id']);
        $this->withLockedTarget($recordId, function (Target $locked) use ($plan, $authorityDenied): void {
            $intent = DownstreamOAuthStore::targetRefreshIntents()
                ->where('target_record_id', $locked->getKey())->first();
            $credential = $this->credential($locked);
            $metadata = $credential instanceof TargetCredential
                ? DownstreamOAuthStore::metadata()
                    ->where('credential_id', $credential->getKey())->first()
                : null;
            $config = $this->configuration((string) $locked->getKey());
            if ($plan['is_recovery'] || $intent === null
                || ! $plan['identity']->matchesIntent($intent)
                || (int) $intent->attempts !== 1
                || $credential?->getKey() !== $plan['identity']->credentialId
                || ! $plan['identity']->matchesMaterial($credential)
                || $metadata === null || (int) $metadata->generation !== $plan['identity']->generation
                || $this->hasRevocationIntent($locked)
                || $locked->getAttribute('connection_state') !== TargetConnectionState::Connected
                || ! hash_equals((string) $config->mcp_resource_url, $plan['resource_url'])
                || ! hash_equals((string) $config->oauth_token_url, $plan['token_url'])
                || ! hash_equals($this->identity->clientId(), $plan['client_id'])) {
                throw new WpAiBridgeTargetConnectionException('refresh_conflict',
                    'WordPress Target or credential changed during refresh deferral.');
            }
            try {
                $secret = $this->vault->openCredential($locked, $credential);
            } catch (RuntimeException) {
                throw new WpAiBridgeTargetConnectionException('credential_unavailable',
                    'WordPress credential binding was lost during refresh.');
            }
            if (! hash_equals($secret['refresh_token'], $plan['refresh_token'])
                || ! hash_equals($secret['client_id'], $plan['client_id'])
                || ! hash_equals($secret['resource_url'], $plan['resource_url'])) {
                throw new WpAiBridgeTargetConnectionException('refresh_conflict',
                    'WordPress offline grant changed during refresh deferral.');
            }

            if ($authorityDenied) {
                DownstreamOAuthStore::targetRefreshIntents()->where('id', $intent->id)->delete();

                return;
            }

            // The refresh source was not consumed; pace only later requests
            // using the existing indexed due timestamp. Prefer a last safe
            // attempt before the known absolute refresh expiration.
            $delay = self::CLIENT_AUTH_RETRY_BACKOFF_SECONDS;
            if ($metadata->refresh_expires_at !== null) {
                $remaining = strtotime((string) $metadata->refresh_expires_at) - time();
                $delay = min($delay, max(1, $remaining - 5));
            }
            DownstreamOAuthStore::metadata()
                ->where('credential_id', $credential->getKey())
                ->update(['refresh_due_at' => now()->addSeconds($delay)]);
            DownstreamOAuthStore::targetRefreshIntents()->where('id', $intent->id)->delete();
            $locked->forceFill([
                'connection_state' => TargetConnectionState::Connected,
                'last_error_code' => 'refresh_unavailable',
                'last_error_check_kind' => null,
                'last_failure_at' => now(),
                'last_failure_code' => 'refresh_unavailable',
            ])->save();
        });
    }

    /** @param array{identity:DownstreamOAuthRefreshIdentity,resource_url:string,refresh_token:string,client_id:string,scopes:list<string>,token_url:string,database_session_id:?int,is_recovery:bool,attempt:int,budget:OutboundHttpBudget,operation:?string,delayed:bool,refresh_started_at:int} $plan */
    private function recordRefreshFailure(string $recordId, array $plan, string $reason, bool $terminal = false): void
    {
        $this->withLockedTarget($recordId, function (Target $locked) use ($plan, $reason, $terminal): void {
            $intent = DownstreamOAuthStore::targetRefreshIntents()
                ->where('target_record_id', $locked->getKey())->first();
            // Failure belongs to the exact admitted attempt, not just
            // the shared rotating-token intent. A slow earlier response
            // must not replace the current recovery's settlement evidence.
            if ($intent === null || ! $plan['identity']->matchesIntent($intent)
                || (int) $intent->attempts !== $plan['attempt']) {
                return;
            }
            if ($terminal) {
                DownstreamOAuthStore::targetRefreshIntents()->where('id', $intent->id)->update(['wp_operation_id' => null]);
            }
            if ($terminal && ! $plan['is_recovery']) {
                // Consume the one recovery slot without fabricating a
                // recovery claim. For an admitted second attempt keep its
                // actual claim timestamp; rejection lives in the existing
                // lifecycle diagnostic, atomically with the journal.
                DownstreamOAuthStore::targetRefreshIntents()->where('id', $intent->id)
                    ->update(['attempts' => 2, 'updated_at' => $intent->created_at]);
            }
            $locked->forceFill([
                'connection_state' => TargetConnectionState::Error,
                'last_error_code' => $reason,
                'last_error_check_kind' => null,
                'last_failure_at' => now(),
                'last_failure_code' => $reason,
            ])->save();
        });
    }

    /**
     * Local recovery is permitted only after an Owner independently confirms
     * that WordPress revoked the full Gateway client authorization (including
     * any unknown rotated successor). This action itself never revokes tokens
     * remotely and must never be presented as remote revocation evidence.
     *
     * The intent ID fences a stale Admin tab or a completed concurrent refresh.
     * All local changes and the required audit record share one Target lock.
     */
    public function reconcileRevokedRefresh(Target $target, string $intentId, callable $recordAudit, Closure $authorize): void
    {
        $this->withLockedTarget((string) $target->getKey(), function (Target $locked) use ($intentId, $recordAudit, $authorize): void {
            if (! $authorize()) {
                throw new WpAiBridgeTargetConnectionException('forbidden', 'WordPress control authority changed.');
            }
            $intent = DownstreamOAuthStore::targetRefreshIntents()
                ->where('target_record_id', $locked->getKey())->first();
            $credential = $this->credential($locked);
            $metadata = $credential instanceof TargetCredential
                ? DownstreamOAuthStore::metadata()
                    ->where('credential_id', $credential->getKey())->first()
                : null;

            if ($intent === null || ! hash_equals((string) $intent->id, $intentId)
                || $credential === null || $metadata === null
                || (string) $intent->credential_id !== (string) $credential->getKey()
                || (int) $intent->generation !== (int) $metadata->generation
                || $this->hasRevocationIntent($locked)
                || DownstreamOAuthStore::targetFlows()->where('target_record_id', $locked->getKey())->exists()) {
                throw new WpAiBridgeTargetConnectionException('refresh_conflict',
                    'The unresolved WordPress refresh changed. Review current state before reconciling.');
            }

            // Wait beyond the WordPress single-use recovery window and the
            // configured network timeout before accepting the *external*
            // revocation attestation. Still require WordPress-side evidence.
            $settleSeconds = max(75, 60 + $this->refreshRequestTimeoutSeconds($intent) + 15);
            $lateInFlight = (int) $intent->attempts > 1
                && strtotime((string) $intent->updated_at) >= strtotime((string) $intent->created_at) + 45
                && time() - (int) strtotime((string) $intent->updated_at) < $this->refreshRequestTimeoutSeconds($intent) + 15;
            if ($lateInFlight || time() - (new DateTimeImmutable((string) $intent->created_at))->getTimestamp() < $settleSeconds) {
                throw new WpAiBridgeTargetConnectionException('refresh_settling',
                    'An OAuth refresh might still be in flight. Wait before WordPress-side reconciliation.');
            }

            $credential->delete(); // Cascades to metadata and this exact refresh intent.
            $locked->forceFill([
                'connection_state' => TargetConnectionState::Disconnected,
                'last_error_code' => 'manual_revocation_attested',
                'last_error_check_kind' => null,
                'connected_at' => null,
                'last_failure_at' => now(),
                'last_failure_code' => 'manual_revocation_attested',
            ])->save();

            // A failed audit write must roll back the entire local recovery.
            $recordAudit($locked);
        });
    }

    /**
     * WordPress revoke is NOT assumed idempotent. An immutable intent fences
     * each remote token call before I/O, and its acknowledgment is committed
     * before the next token may be transmitted. Lost responses/DB writes and
     * all pre-upgrade intents require external reconciliation, not replay.
     */
    public function disconnect(Target $target, ?string $expectedIntentId = null, ?Closure $authorize = null): bool
    {
        $this->requireWordpress($target);
        $id = (string) $target->getKey();
        /** @var array{intent_id:?string,credential_id:?string,generation:?int,credential_dispatch:?string,tokens:list<string>,revocation_url:?string,confirmed:int,session_id:?int} $plan */
        $plan = $this->withLockedTarget($id, function (Target $locked) use ($expectedIntentId, $authorize): array {
            if ($authorize !== null && ! $authorize()) {
                throw new WpAiBridgeTargetConnectionException('forbidden', 'WordPress control authority changed.');
            }
            if ($this->hasRefreshIntent($locked)) {
                throw new WpAiBridgeTargetConnectionException('refresh_pending',
                    'Reconcile the possibly rotated WordPress token at WordPress before disconnecting.');
            }
            $flow = DownstreamOAuthStore::targetFlows()->where('target_record_id', $locked->getKey())->first();
            if ($flow !== null && $flow->consumed_at !== null) {
                throw new WpAiBridgeTargetConnectionException('callback_pending', 'An OAuth token exchange may still be running.');
            }

            $credential = $this->credential($locked);
            $tokens = [];
            $url = null;
            $generation = null;
            if ($credential instanceof TargetCredential) {
                try {
                    $secret = $this->vault->openCredential($locked, $credential);
                } catch (RuntimeException) {
                    throw new WpAiBridgeTargetConnectionException('credential_unavailable', 'The stored credential cannot be opened safely.');
                }
                $config = $this->configuration((string) $locked->getKey());
                if (! hash_equals((string) $config->mcp_resource_url, $secret['resource_url'])
                    || ! hash_equals($this->identity->clientId(), $secret['client_id'])) {
                    throw new WpAiBridgeTargetConnectionException('target_changed', 'WordPress credential binding changed.');
                }
                $url = (string) $config->oauth_revocation_url;
                $this->assertStoredSameOrigin($url, (string) $config->base_url);
                $tokens = array_values(array_unique([$secret['refresh_token'], $secret['access_token']]));
                $metadata = DownstreamOAuthStore::metadata()->where('credential_id', $credential->getKey())->first();
                if ($metadata === null) {
                    throw new WpAiBridgeTargetConnectionException('credential_unavailable', 'WordPress credential generation is missing.');
                }
                $generation = (int) $metadata->generation;
            }

            $intent = DownstreamOAuthStore::targetRevocationIntents()->where('target_record_id', $locked->getKey())->first();
            if ($intent === null && $expectedIntentId !== null) {
                throw new WpAiBridgeTargetConnectionException('revocation_conflict', 'The pending disconnect changed; reload Target details.');
            }
            if ($intent !== null) {
                if ($expectedIntentId === null || ! hash_equals((string) $intent->id, $expectedIntentId)
                    || $intent->kind !== 'disconnect' || $credential === null
                    || (string) $intent->credential_id !== (string) $credential->getKey()
                    || (int) $intent->generation !== $generation
                    || (int) $intent->token_total !== count($tokens)) {
                    throw new WpAiBridgeTargetConnectionException('revocation_conflict', 'The pending disconnect changed; reload Target details.');
                }
                if (! in_array($intent->phase, ['retryable', 'confirmed'], true)) {
                    throw new WpAiBridgeTargetConnectionException('revocation_uncertain',
                        'A prior revoke could have reached WordPress. Repeating it is not safe; use WordPress-side reconciliation.');
                }
                $confirmed = (int) $intent->token_confirmed;
                if ($confirmed < 0 || $confirmed > count($tokens)
                    || ($intent->phase === 'confirmed' && $confirmed !== count($tokens))
                    || ($intent->phase === 'retryable' && $confirmed === count($tokens))) {
                    throw new WpAiBridgeTargetConnectionException('revocation_conflict', 'Invalid persisted revocation progress.');
                }
                if ($intent->phase === 'retryable') {
                    DownstreamOAuthStore::targetRevocationIntents()->where('id', $intent->id)
                        ->update(['phase' => 'in_flight', 'updated_at' => now()]);
                }
            } elseif ($tokens === []) {
                // Unconsumed OAuth flow: no stored token can have been sent for
                // remote revocation. A consumed callback was fenced above.
                DownstreamOAuthStore::targetFlows()->where('target_record_id', $locked->getKey())->delete();
                $locked->forceFill([
                    'connection_state' => TargetConnectionState::Disconnected,
                    'last_error_code' => null,
                    'last_error_check_kind' => null,
                    'connected_at' => null,
                ])->save();

                return [
                    'intent_id' => null, 'credential_id' => null, 'generation' => null, 'credential_dispatch' => null,
                    'tokens' => [], 'revocation_url' => null, 'confirmed' => 0,
                    'session_id' => null,
                ];
            } else {
                // A committed local disconnect closes only this grant's
                // ordinary new-work authority; remote effect is not asserted.
                $intentId = DownstreamOAuthStore::beginRevocation(DownstreamOAuthGrantScope::forTarget($locked),
                    $credential, $generation, count($tokens));
                $intent = (object) ['id' => $intentId, 'token_confirmed' => 0];
                $confirmed = 0;
                // A failed required audit rolls back the intent before any
                // HTTP request can be sent.
                $this->activity->recordRequired(
                    CorrelationId::current(), 'wordpress-disconnect-intent', 'pending', $locked,
                );
            }

            DownstreamOAuthStore::targetFlows()->where('target_record_id', $locked->getKey())->delete();
            $locked->forceFill([
                'connection_state' => TargetConnectionState::Error,
                'last_error_code' => 'disconnect_pending',
                'last_error_check_kind' => null,
                'connected_at' => null,
            ])->save();

            return [
                'intent_id' => (string) $intent->id,
                'credential_id' => (string) $credential->getKey(),
                'credential_dispatch' => $credential->dispatchFingerprint(),
                'generation' => $generation,
                'tokens' => $tokens,
                'revocation_url' => $url,
                'confirmed' => $confirmed,
                'session_id' => $this->databaseSessionId(),
            ];
        });

        if ($plan['intent_id'] === null) {
            return false;
        }

        for ($index = $plan['confirmed']; $index < count($plan['tokens']); $index++) {
            try {
                $currentRoute = Target::query()->find($id);
                if (! $currentRoute instanceof Target) {
                    throw new OutboundRequestException('target_changed', 'WordPress Target was removed.', [], true);
                }
                $routeEpoch = (int) $currentRoute->transport_revision;
                $relay = $this->relays->httpRouteAtEpoch($id, $routeEpoch);
                $response = $this->postOAuthForm($id, (string) $plan['revocation_url'], [
                    'token' => $plan['tokens'][$index],
                ], relay: $relay, beforeDispatch: function () use ($id, $plan, $index, $authorize, $relay, $routeEpoch): void {
                    if ($authorize !== null && ! $authorize()) {
                        throw new OutboundRequestException('forbidden', 'WordPress control authority changed before revocation.', [], true);
                    }
                    $this->relays->httpRouteAtEpoch($id, $routeEpoch, $relay, true);
                    $current = Target::query()->find($id);
                    if (! $current instanceof Target) {
                        throw new OutboundRequestException('target_changed', 'WordPress Target was removed.', [], true);
                    }
                    try {
                        $intent = $this->matchingDisconnectIntent($current, $plan);
                    } catch (WpAiBridgeTargetConnectionException) {
                        throw new OutboundRequestException('revocation_conflict', 'WordPress revocation intent changed.', [], true);
                    }
                    $credential = $this->credential($current);
                    if ($intent->phase !== 'in_flight' || (int) $intent->token_confirmed !== $index
                        || $credential === null || ! hash_equals((string) $plan['credential_dispatch'], $credential->dispatchFingerprint())
                        || ! hash_equals((string) $plan['revocation_url'], (string) $this->configuration($id)->oauth_revocation_url)) {
                        throw new OutboundRequestException('revocation_conflict', 'WordPress revocation authority changed.', [], true);
                    }
                });
                if ($response->status !== 200) {
                    throw new WpAiBridgeTargetConnectionException('revocation_failed',
                        'WordPress did not confirm credential revocation.', ['http_status' => $response->status]);
                }
            } catch (OutboundRequestException $exception) {
                $this->markRevocationAttempt($id, $plan, $index,
                    $exception->preDispatch ? 'retryable' : 'unknown', $exception->reason);
                throw new WpAiBridgeTargetConnectionException($exception->reason,
                    'Remote credential revocation is incomplete.', [
                        ...$exception->details,
                        'pre_dispatch' => $exception->preDispatch,
                        'retry_safe' => $exception->preDispatch,
                    ]);
            } catch (WpAiBridgeTargetConnectionException $exception) {
                $this->markRevocationAttempt($id, $plan, $index, 'unknown', $exception->reason);
                throw $exception;
            }

            $this->assertDatabaseSessionId($plan['session_id']);
            // A failure to persist this acknowledgment intentionally leaves
            // phase=in_flight. Never replay an already-acknowledged token.
            $this->markRevocationAttempt($id, $plan, $index, 'acknowledged');
        }

        $this->assertDatabaseSessionId($plan['session_id']);
        $this->completeConfirmedDisconnect($id, $plan);

        return true;
    }

    /** @param array{intent_id:?string,credential_id:?string,generation:?int,credential_dispatch:?string,tokens:list<string>,revocation_url:?string,confirmed:int,session_id:?int} $plan */
    private function markRevocationAttempt(string $id, array $plan, int $index, string $result, ?string $failure = null): void
    {
        $this->withLockedTarget($id, function (Target $locked) use ($plan, $index, $result, $failure): void {
            $intent = $this->matchingDisconnectIntent($locked, $plan);
            if ($intent->phase !== 'in_flight' || (int) $intent->token_confirmed !== $index) {
                throw new WpAiBridgeTargetConnectionException('revocation_conflict', 'Another operation changed revocation progress.');
            }
            $next = $result === 'acknowledged' ? $index + 1 : $index;
            DownstreamOAuthStore::targetRevocationIntents()->where('id', $intent->id)->update([
                'phase' => $result === 'acknowledged'
                    ? ($next === (int) $intent->token_total ? 'confirmed' : 'in_flight')
                    : $result,
                'token_confirmed' => $next,
                'updated_at' => now(),
            ]);
            // The same intent owns the remote outcome, even after a route
            // change. A different authorization must never be overwritten.
            if ($failure !== null) {
                $this->setFailure($locked, $failure, TargetConnectionState::Error);
            }
        });
    }

    /** @param array{intent_id:?string,credential_id:?string,generation:?int,credential_dispatch:?string,tokens:list<string>,revocation_url:?string,confirmed:int,session_id:?int} $plan */
    private function matchingDisconnectIntent(Target $locked, array $plan): object
    {
        $intent = DownstreamOAuthStore::targetRevocationIntents()->where('target_record_id', $locked->getKey())->first();
        $credential = $this->credential($locked);
        $metadata = $credential === null ? null : DownstreamOAuthStore::metadata()
            ->where('credential_id', $credential->getKey())->first();
        if ($intent === null || $intent->kind !== 'disconnect'
            || ! hash_equals((string) $intent->id, (string) $plan['intent_id'])
            || $credential === null || (string) $credential->getKey() !== $plan['credential_id']
            || $metadata === null || (int) $metadata->generation !== $plan['generation']
            || (string) $intent->credential_id !== $plan['credential_id']
            || (int) $intent->generation !== $plan['generation']
            || (int) $intent->token_total !== count($plan['tokens'])
            || $this->hasRefreshIntent($locked)
            || DownstreamOAuthStore::targetFlows()->where('target_record_id', $locked->getKey())->exists()) {
            throw new WpAiBridgeTargetConnectionException('revocation_conflict', 'Credential or revocation intent changed.');
        }

        return $intent;
    }

    /** @param array{intent_id:?string,credential_id:?string,generation:?int,credential_dispatch:?string,tokens:list<string>,revocation_url:?string,confirmed:int,session_id:?int} $plan */
    private function completeConfirmedDisconnect(string $id, array $plan): void
    {
        $this->withLockedTarget($id, function (Target $locked) use ($plan): void {
            $intent = $this->matchingDisconnectIntent($locked, $plan);
            if ($intent->phase !== 'confirmed' || (int) $intent->token_confirmed !== (int) $intent->token_total) {
                throw new WpAiBridgeTargetConnectionException('revocation_uncertain', 'Remote token acknowledgments remain incomplete.');
            }
            // The local removal and required completion audit commit as one
            // unit; on DB failure phase=confirmed permits safe finalization
            // without resending a WordPress revoke request.
            $this->activity->recordRequired(
                CorrelationId::current(), 'wordpress-disconnect-confirmed', 'success', $locked,
            );
            $this->credential($locked)?->delete();
            DownstreamOAuthStore::targetRevocationIntents()->where('id', $intent->id)->delete();
            $locked->forceFill([
                'connection_state' => TargetConnectionState::Disconnected,
                'last_error_code' => null,
                'last_error_check_kind' => null,
                'connected_at' => null,
            ])->save();
        });
    }

    /**
     * Cancel is an authenticated live WordPress catalog verification, not a
     * blind revert. Only an exact no-dispatch proof for *all* tokens permits
     * the action. No rotation, revoke or network I/O occurs under row locks.
     *
     * @param  callable(RoutingSnapshot):void  $verifyCatalog
     * @param  callable(Target):void  $audit
     */
    public function cancelNeverSentDisconnect(Target $target, string $intentId, callable $verifyCatalog, callable $audit, Closure $authorize): void
    {
        $this->requireWordpress($target);
        $id = (string) $target->getKey();
        $snapshot = $this->withLockedTarget($id, function (Target $locked) use ($intentId, $authorize): array {
            if (! $authorize()) {
                throw new WpAiBridgeTargetConnectionException('forbidden', 'WordPress control authority changed.');
            }
            $intent = DownstreamOAuthStore::targetRevocationIntents()->where('target_record_id', $locked->getKey())->first();
            $credential = $this->credential($locked);
            $metadata = $credential === null ? null : DownstreamOAuthStore::metadata()
                ->where('credential_id', $credential->getKey())->first();
            if ($intent === null || $intent->kind !== 'disconnect'
                || ! hash_equals((string) $intent->id, $intentId)
                || $intent->phase !== 'retryable' || (int) $intent->token_confirmed !== 0
                || (int) $intent->token_total < 1
                || $credential === null || $metadata === null
                || (string) $intent->credential_id !== (string) $credential->getKey()
                || (int) $intent->generation !== (int) $metadata->generation
                || $this->hasRefreshIntent($locked)
                || DownstreamOAuthStore::targetFlows()->where('target_record_id', $locked->getKey())->exists()) {
                throw new WpAiBridgeTargetConnectionException('cancel_not_safe',
                    'Cancellation is only possible when every revoke is durably proven never sent.');
            }
            try {
                $secret = $this->vault->openCredential($locked, $credential);
            } catch (RuntimeException) {
                throw new WpAiBridgeTargetConnectionException('credential_unavailable', 'Stored credential is unavailable.');
            }
            $config = $this->configuration((string) $locked->getKey());
            if (! hash_equals((string) $config->mcp_resource_url, $secret['resource_url'])
                || ! hash_equals($this->identity->clientId(), $secret['client_id'])) {
                throw new WpAiBridgeTargetConnectionException('target_changed', 'WordPress credential binding changed.');
            }
            $this->assertStoredSameOrigin($secret['resource_url'], (string) $config->base_url);
            if ($secret['access_expires_at'] === null || $secret['access_expires_at']->getTimestamp() <= time() + 30) {
                throw new WpAiBridgeTargetConnectionException('cancel_verification_unavailable',
                    'The stored access token expired; finish disconnect and authorize again.');
            }
            DownstreamOAuthStore::targetRevocationIntents()->where('id', $intent->id)
                ->update(['phase' => 'verify_in_flight', 'updated_at' => now()]);

            return [
                'credential_id' => (string) $credential->getKey(),
                'generation' => (int) $metadata->generation,
                'verify_tls' => (bool) $config->verify_tls,
                'resource_url' => (string) $secret['resource_url'],
                'access_token' => (string) $secret['access_token'],
                'credential_dispatch' => $credential->dispatchFingerprint(),
                'route_epoch' => (int) ($locked->getAttribute('transport_revision') ?? 0),
            ];
        });

        try {
            $verifyCatalog([
                'verify_tls' => $snapshot['verify_tls'],
                'resource_url' => $snapshot['resource_url'],
                'access_token' => $snapshot['access_token'],
                'credential_dispatch' => $snapshot['credential_dispatch'], 'revocation_intent_id' => $intentId,
                'relay' => $this->relays->httpRouteAtEpoch($id, $snapshot['route_epoch']),
                'target_record_id' => $id,
                'transport_revision' => $snapshot['route_epoch'],
            ]);
        } catch (\Throwable $exception) {
            $this->withLockedTarget($id, function (Target $locked) use ($intentId): void {
                DownstreamOAuthStore::targetRevocationIntents()
                    ->where('target_record_id', $locked->getKey())->where('id', $intentId)
                    ->where('phase', 'verify_in_flight')
                    ->update(['phase' => 'retryable', 'updated_at' => now()]);
            });
            throw new WpAiBridgeTargetConnectionException('cancel_verification_failed',
                'Authenticated WordPress catalog verification did not succeed; disconnection remains pending.');
        }

        $restored = $this->withLockedTarget($id, function (Target $locked) use ($intentId, $snapshot, $audit, $authorize): bool {
            $authorized = $authorize();
            $intent = DownstreamOAuthStore::targetRevocationIntents()->where('target_record_id', $locked->getKey())->first();
            $credential = $this->credential($locked);
            $meta = $credential === null ? null : DownstreamOAuthStore::metadata()
                ->where('credential_id', $credential->getKey())->first();
            if ($intent === null || (string) $intent->id !== $intentId
                || $intent->phase !== 'verify_in_flight' || (int) $intent->token_confirmed !== 0
                || $credential === null || (string) $credential->getKey() !== $snapshot['credential_id']
                || $meta === null || (int) $meta->generation !== $snapshot['generation']
                || ! hash_equals($snapshot['credential_dispatch'], $credential->dispatchFingerprint())
                || $this->hasRefreshIntent($locked)
                || (int) ($locked->getAttribute('transport_revision') ?? 0) !== $snapshot['route_epoch']) {
                throw new WpAiBridgeTargetConnectionException('revocation_conflict', 'Authorization changed during verification.');
            }

            if (! $authorized) {
                // Catalog succeeded, but reopening local new-work authority
                // is a new protected effect. Preserve the original never-sent
                // proof and make this exact cancellation safely retryable.
                DownstreamOAuthStore::targetRevocationIntents()->where('id', $intent->id)
                    ->update(['phase' => 'retryable', 'updated_at' => now()]);

                return false;
            }

            $audit($locked); // Mandatory write; failed transaction leaves durable safety fence.
            DownstreamOAuthStore::targetRevocationIntents()->where('id', $intent->id)->delete();
            $locked->forceFill([
                'connection_state' => TargetConnectionState::Connected,
                'connected_at' => now(),
                'last_error_code' => null,
                'last_error_check_kind' => null,
                'last_success_at' => now(),
            ])->save();

            return true;
        });
        if (! $restored) {
            throw new WpAiBridgeTargetConnectionException('forbidden', 'WordPress control authority changed after catalog verification.', [
                'failure_origin' => 'gateway_admission', 'failure_stage' => 'admission',
                'source_error_code' => 'catalog_verified_authority_withdrawn',
            ]);
        }
    }

    /**
     * Explicit external full-client authorization removal, NOT a Gateway
     * claim of remotely verified revoke. Reuse the existing Owner/password
     * attestation model for unknown/legacy/partially dispatched outcomes.
     */
    public function reconcileRevokedDisconnect(Target $target, string $intentId, callable $audit, Closure $authorize): void
    {
        $this->requireWordpress($target);
        $this->withLockedTarget((string) $target->getKey(), function (Target $locked) use ($intentId, $audit, $authorize): void {
            if (! $authorize()) {
                throw new WpAiBridgeTargetConnectionException('forbidden', 'WordPress control authority changed.');
            }
            $intent = DownstreamOAuthStore::targetRevocationIntents()->where('target_record_id', $locked->getKey())->first();
            $credential = $this->credential($locked);
            $metadata = $credential === null ? null : DownstreamOAuthStore::metadata()
                ->where('credential_id', $credential->getKey())->first();
            if ($intent === null || $intent->kind !== 'disconnect'
                || ! hash_equals((string) $intent->id, $intentId)
                || ($intent->credential_id !== null && (
                    $credential === null || (string) $intent->credential_id !== (string) $credential->getKey()
                    || $metadata === null || (int) $intent->generation !== (int) $metadata->generation))
                || $this->hasRefreshIntent($locked)
                || DownstreamOAuthStore::targetFlows()->where('target_record_id', $locked->getKey())->exists()) {
                throw new WpAiBridgeTargetConnectionException('revocation_conflict', 'Pending disconnect changed.');
            }
            // Old/snapshot-free attempts may have used a longer previous timeout.
            $settleSeconds = max(120, 60 + $this->settings->httpTimeoutsSeconds()['request'] + 15);
            if (time() - (new DateTimeImmutable((string) $intent->updated_at))->getTimestamp() < $settleSeconds) {
                throw new WpAiBridgeTargetConnectionException('refresh_settling',
                    'A remote revoke might still be in flight. Wait before attestation.');
            }
            $audit($locked);
            $this->credential($locked)?->delete();
            DownstreamOAuthStore::targetRevocationIntents()->where('id', $intent->id)->delete();
            $locked->forceFill([
                'connection_state' => TargetConnectionState::Disconnected,
                'connected_at' => null,
                'last_error_code' => 'manual_revocation_attested',
                'last_error_check_kind' => null,
                'last_failure_at' => now(),
                'last_failure_code' => 'manual_revocation_attested',
            ])->save();
        });
    }

    public function testConnection(Target $target, ?Closure $authorize = null): void
    {
        $this->requireWordpress($target);
        $recordId = (string) $target->getKey();
        $configuration = $this->configuration($recordId);
        $routeEpoch = (int) $target->transport_revision;
        $attempt = $this->beginMetadataCheck($target, (string) $configuration->base_url, $authorize, true);
        try {
            $found = $this->discovery->discover(
                $configuration->base_url, fn () => $this->relays->httpRouteAtEpoch($recordId, $routeEpoch),
                $this->discoveryGuard($target, $configuration, $authorize, true),
                (bool) $configuration->verify_tls,
            );
            if (! hash_equals((string) $configuration->base_url, $found->baseUrl)) {
                throw new BridgeDiscoveryException('target_changed', 'Canonical WordPress origin changed.');
            }
        } catch (OutboundRequestException $exception) {
            $this->recordDiscoveryFailure($target, $attempt, (string) $configuration->base_url, $exception->reason, false, $authorize);
            throw new WpAiBridgeTargetConnectionException('relay_unavailable',
                'The selected Connection Relay was not available for WordPress discovery.');
        } catch (BridgeDiscoveryException $exception) {
            $this->recordDiscoveryFailure($target, $attempt, (string) $configuration->base_url, $exception->reason, false, $authorize);
            throw new WpAiBridgeTargetConnectionException($exception->reason, 'WordPress metadata check failed.', $exception->diagnostics);
        }

        $this->withLockedTarget($recordId, function (Target $locked) use ($configuration, $routeEpoch, $target, $attempt, $authorize): void {
            $current = $this->configuration((string) $locked->getKey());
            if ((int) ($locked->getAttribute('transport_revision') ?? 0) !== $routeEpoch
                || (bool) $current->verify_tls !== (bool) $configuration->verify_tls
                || $current->base_url !== $configuration->base_url
                || ($authorize !== null && ($locked->operations_paused || ! $authorize()))
                || ! TargetCheckEvidence::isCurrentLocked($target, $locked, TargetCheckEvidence::WORDPRESS_METADATA, $attempt)) {
                throw new WpAiBridgeTargetConnectionException('target_changed', 'WordPress Target changed during the test.');
            }
            // Discovery proof applies only to public metadata. The OAuth
            // credential and pending remote intents stay completely separate.
            DB::table('wp_ai_bridge_target_configs')->where('target_record_id', $locked->getKey())
                ->update(['metadata_checked_at' => now(), 'metadata_reachable' => true, 'updated_at' => now()]);
            TargetCheckEvidence::recordLocked($locked, TargetCheckEvidence::WORDPRESS_METADATA);
            $fields = [
                'last_tested_at' => now(),
                'last_success_at' => now(),
            ];

            // Only an explicitly attributed metadata diagnostic can be retired
            // by this observation. OAuth errors and intents are independent,
            // even if the provider and metadata check returned the same code.
            if ($locked->getAttribute('last_error_check_kind') === TargetCheckEvidence::WORDPRESS_METADATA
                && $this->metadataMayOwnDiagnostic($locked)) {
                if ($locked->getAttribute('connection_state') === TargetConnectionState::Error) {
                    $fields['connection_state'] = TargetConnectionState::Disconnected;
                }
                $fields['last_error_code'] = null;
                $fields['last_error_check_kind'] = null;
            }
            $locked->forceFill($fields)->save();
        });
    }

    /** @return Closure():void */
    private function discoveryGuard(Target $target, object $configuration, ?Closure $authorize, bool $test): Closure
    {
        return function () use ($target, $configuration, $authorize, $test): void {
            if ($authorize !== null && ! $authorize()) {
                throw new WpAiBridgeTargetConnectionException('forbidden', 'WordPress control authority changed.');
            }
            $current = Target::query()->find($target->getKey());
            $settings = $this->configuration((string) $target->getKey());
            if (! $current instanceof Target || $current->connector_type !== 'wp_ai_bridge'
                || (bool) $settings->verify_tls !== (bool) $configuration->verify_tls
                || ! hash_equals((string) $configuration->base_url, (string) $settings->base_url)) {
                throw new WpAiBridgeTargetConnectionException('target_changed', 'WordPress Target changed before discovery.');
            }
            $this->assertCurrentRoute($target, $current);
            if ($test && $authorize !== null && $current->operations_paused) {
                throw new WpAiBridgeTargetConnectionException('target_paused', 'WordPress Target operations were paused.');
            }
        };
    }

    private function assertCurrentRoute(Target $snapshot, Target $locked): void
    {
        if ((int) $snapshot->transport_revision !== (int) $locked->transport_revision) {
            throw new WpAiBridgeTargetConnectionException('target_changed', 'The WordPress Target route changed. Reload its current authorization.');
        }
    }

    private function ensureReadyForConnect(Target $target): void
    {
        if ($this->hasRefreshIntent($target)) {
            throw new WpAiBridgeTargetConnectionException('refresh_pending',
                'Reconcile the previous WordPress refresh before connecting.');
        }
        if ($this->hasRevocationIntent($target)) {
            throw new WpAiBridgeTargetConnectionException('revocation_pending', 'Finish revoking the prior credential first.');
        }
        if ($this->credential($target) instanceof TargetCredential) {
            throw new WpAiBridgeTargetConnectionException('already_connected', 'Disconnect the current credential before connecting again.');
        }
    }

    private function hasRefreshIntent(Target $target): bool
    {
        return DownstreamOAuthStore::targetRefreshIntents()
            ->where('target_record_id', $target->getKey())->exists();
    }

    private function hasRevocationIntent(Target $target): bool
    {
        return DownstreamOAuthStore::targetRevocationIntents()->where('target_record_id', $target->getKey())->exists();
    }

    private function credential(Target $target): ?TargetCredential
    {
        return DownstreamOAuthGrantScope::forTarget($target)->credentials(WpAiBridgeTargetVault::PURPOSE)->first();
    }

    private function configuration(string $targetRecordId): object
    {
        $configuration = DB::table('wp_ai_bridge_target_configs')->where('target_record_id', $targetRecordId)->first();
        if ($configuration === null) {
            throw new WpAiBridgeTargetConnectionException('target_not_configured', 'WordPress Target configuration is missing.');
        }

        return $configuration;
    }

    private function requireWordpress(Target $target): void
    {
        if ($target->connector_type !== 'wp_ai_bridge') {
            throw new WpAiBridgeTargetConnectionException('unsupported_connector', 'Only WordPress Target credentials can be paired here.');
        }
    }

    /**
     * Short row-level transaction only. In particular, no discovery, token,
     * refresh, callback or revocation HTTP calls under this closure.
     *
     * @template T
     *
     * @param  callable(Target): T  $callback
     * @return T
     */
    private function withLockedTarget(string $recordId, callable $callback): mixed
    {
        return DB::transaction(function () use ($recordId, $callback): mixed {
            $target = Target::query()->whereKey($recordId)->lockForUpdate()->first();
            if (! $target instanceof Target) {
                throw new WpAiBridgeTargetConnectionException('target_not_found', 'The WordPress Target no longer exists.');
            }
            $this->requireWordpress($target);

            return $callback($target);
        });
    }

    private function failClaim(string $targetRecordId, string $stateHash, string $reason, bool $notSent = false): void
    {
        $this->withLockedTarget($targetRecordId, function (Target $locked) use ($stateHash, $reason, $notSent): void {
            $flow = DownstreamOAuthStore::targetFlows()->where('target_record_id', $locked->getKey())
                ->where('state_hash', $stateHash)->first();
            if ($flow === null || $flow->consumed_at === null) {
                return;
            }
            if ($notSent && DownstreamOAuthStore::reopenUnsentFlow(DownstreamOAuthGrantScope::forTarget($locked), $flow)) {
                $this->setFailure($locked, $reason, TargetConnectionState::Pending);

                return;
            }
            DownstreamOAuthStore::targetFlows()->where('id', $flow->id)->delete();
            $this->setFailure($locked, $reason, TargetConnectionState::ReconnectRequired);
        });
    }

    private function beginMetadataCheck(Target $target, string $baseUrl, ?Closure $authorize, bool $test): string
    {
        return $this->withLockedTarget((string) $target->getKey(), function (Target $locked) use ($target, $baseUrl, $authorize, $test): string {
            if ($authorize !== null && ! $authorize()) {
                throw new WpAiBridgeTargetConnectionException('forbidden', 'WordPress control authority changed.');
            }
            if ($test && $authorize !== null && $locked->operations_paused) {
                throw new WpAiBridgeTargetConnectionException('target_paused', 'WordPress Target operations were paused.');
            }
            $this->assertCurrentRoute($target, $locked);
            if ($this->configuration((string) $locked->getKey())->base_url !== $baseUrl) {
                throw new WpAiBridgeTargetConnectionException('target_changed', 'WordPress Target origin changed.');
            }

            return TargetCheckEvidence::beginLocked($locked, TargetCheckEvidence::WORDPRESS_METADATA);
        });
    }

    private function recordDiscoveryFailure(Target $target, string $attempt, string $baseUrl, string $reason, bool $connecting, ?Closure $authorize): void
    {
        if (in_array($reason, ['forbidden', 'target_changed', 'target_paused', 'target_not_found'], true)) {
            return;
        }
        $this->withLockedTarget((string) $target->getKey(), function (Target $locked) use ($target, $attempt, $baseUrl, $reason, $connecting, $authorize): void {
            if (($authorize !== null && (! $authorize() || (! $connecting && $locked->operations_paused)))
                || ! TargetCheckEvidence::isCurrentLocked($target, $locked, TargetCheckEvidence::WORDPRESS_METADATA, $attempt)
                || (string) $this->configuration((string) $locked->getKey())->base_url !== $baseUrl) {
                return;
            }
            TargetCheckEvidence::recordLocked($locked, TargetCheckEvidence::WORDPRESS_METADATA, $reason);
            DB::table('wp_ai_bridge_target_configs')->where('target_record_id', $locked->getKey())
                ->update(['metadata_checked_at' => now(), 'metadata_reachable' => false, 'updated_at' => now()]);
            $fields = ['last_tested_at' => now()];
            if ($this->metadataMayOwnDiagnostic($locked)) {
                // Keep the existing primary diagnostic contract for metadata-
                // only setup/Test failures. The independent slot owns the
                // observation; the provenance identifies its local mirror.
                $reason = mb_substr($this->safeError($reason), 0, 64);
                $fields += [
                    'last_error_code' => $reason,
                    'last_error_check_kind' => TargetCheckEvidence::WORDPRESS_METADATA,
                    'last_failure_at' => now(),
                    'last_failure_code' => $reason,
                ];
                if ($connecting) {
                    $fields['connection_state'] = TargetConnectionState::Error;
                    $fields['connected_at'] = null;
                }
            } elseif ($locked->last_error_code === null) {
                // Retain generic last-failure history for a check without an
                // unresolved independent lifecycle diagnostic.
                $fields['last_failure_at'] = now();
                $fields['last_failure_code'] = mb_substr($this->safeError($reason), 0, 64);
            }
            $locked->forceFill($fields)->save();
        });
    }

    private function metadataMayOwnDiagnostic(Target $target): bool
    {
        $owned = $target->getAttribute('last_error_check_kind') === TargetCheckEvidence::WORDPRESS_METADATA;
        $state = $target->getAttribute('connection_state');
        if (! ($owned && in_array($state, [TargetConnectionState::Disconnected, TargetConnectionState::Error], true))
            && ! ($state === TargetConnectionState::Disconnected && $target->last_error_code === null)) {
            return false;
        }

        return ! $this->credential($target) instanceof TargetCredential
            && ! $this->hasRevocationIntent($target) && ! $this->hasRefreshIntent($target)
            && ! DownstreamOAuthStore::targetFlows()->where('target_record_id', $target->getKey())->exists();
    }

    private function setFailure(Target $target, string $reason, TargetConnectionState $state): void
    {
        $reason = mb_substr($this->safeError($reason), 0, 64);
        $target->forceFill([
            'connection_state' => $state,
            'last_error_code' => $reason,
            'last_error_check_kind' => null,
            'last_failure_at' => now(),
            'last_failure_code' => $reason,
            'connected_at' => null,
        ])->save();
    }

    /**
     * Prepare the downstream client assertion only after the caller has
     * durably claimed its exact operation. The assertion call is entirely
     * local (including JWT signing); outbound policy rejection is also
     * proven pre-dispatch. Other transport, storage and settlement failures
     * must retain their original certainty.
     *
     * @param  array<string, scalar|null>  $form
     */
    private function postOAuthForm(string $recordId, string $url, array $form, ?LocalSocks5Route $relay, Closure $beforeDispatch, ?OperationTiming $timing = null, ?OutboundHttpBudget $budget = null): SafeHttpResponse
    {
        try {
            $config = $this->configuration($recordId);
            $base = (string) $config->base_url;
            $this->assertStoredSameOrigin($url, $base);
            $endpoint = OAuthEndpoint::fromUrl($url, allowHttp: str_starts_with($base, 'http://'));
            $exchange = $this->oauthExchange->forWebEndpoint($base, (bool) $config->verify_tls);
        } catch (WpAiBridgeTargetConnectionException $exception) {
            throw new OutboundRequestException($exception->reason, 'WordPress OAuth binding changed.', [], true);
        } catch (UnsafeOutboundTarget $exception) {
            throw new OutboundRequestException('unsafe_target', 'WordPress OAuth endpoint failed outbound security policy.', $exception->diagnostics(), true);
        }

        return $exchange->postForm($endpoint, $form, fn (): array => [
            'form' => [
                'client_assertion_type' => GatewayBridgeClientIdentity::ASSERTION_TYPE,
                'client_assertion' => $this->identity->downstreamAssertion($this->identity->clientId(), $endpoint),
            ],
            'headers' => [],
        ], $relay, $beforeDispatch,
            'WordPress OAuth client assertion could not be prepared.',
            'WordPress OAuth endpoint failed outbound security policy.', budget: $budget, timing: $timing);
    }

    /** @param array<string,mixed> $document
     * @return array{access_token:string,refresh_token:string,expires_at:DateTimeImmutable,refresh_expires_at:?DateTimeImmutable,refresh_due_at:DateTimeImmutable,scopes:list<string>}
     */
    private function parseToken(array $document, ?int $issuedAt = null): array
    {
        $accessToken = $document['access_token'] ?? null;
        $refreshToken = $document['refresh_token'] ?? null;
        $tokenType = $document['token_type'] ?? null;
        $expiresIn = $document['expires_in'] ?? null;
        $scope = $document['scope'] ?? null;
        $refreshTtl = $document['refresh_token_expires_in'] ?? null;
        if ($refreshTtl !== null && (! is_int($refreshTtl) || $refreshTtl < 1 || $refreshTtl > 315360000)) {
            throw new WpAiBridgeTargetConnectionException('invalid_token_response',
                'WordPress returned an invalid refresh-token lifetime.');
        }

        if (! is_string($accessToken) || $accessToken === '' || strlen($accessToken) > 8192
            || ! is_string($refreshToken) || $refreshToken === '' || strlen($refreshToken) > 8192
            || ! is_string($tokenType) || strcasecmp($tokenType, 'Bearer') !== 0
            || ! is_numeric($expiresIn) || (int) $expiresIn < 1 || (int) $expiresIn > 86400
            || ! is_string($scope)) {
            throw new WpAiBridgeTargetConnectionException('invalid_token_response', 'WordPress OAuth returned an unusable token response.');
        }
        $scopes = array_values(array_filter(preg_split('/ +/', trim($scope)) ?: [],
            static fn (string $value): bool => $value !== ''));
        if (! in_array((string) config('bridge.oauth.scope', 'mcp:use'), $scopes, true)
            || ! in_array((string) config('bridge.oauth.offline_scope', 'offline_access'), $scopes, true)) {
            throw new WpAiBridgeTargetConnectionException('invalid_token_response', 'WordPress OAuth did not grant the required scopes.');
        }

        $issuedAt ??= time();
        // Only a refresh token's own finite lifetime determines when an
        // *idle* connected Target needs maintenance. Access tokens are renewed
        // on demand when used; using their 1h TTL here rotated a 30-day
        // offline grant every 30 minutes and amplified transient failures.
        // Older providers without the additive hint retain the conservative
        // access-half-life fallback instead of assuming endless offline use.
        $halfAccessTtl = max(1, intdiv((int) $expiresIn, 2));
        $idleRefreshDelay = $refreshTtl === null ? $halfAccessTtl : max(1, intdiv($refreshTtl, 2));

        return [
            'access_token' => $accessToken,
            'refresh_token' => $refreshToken,
            'expires_at' => new DateTimeImmutable('@'.($issuedAt + (int) $expiresIn)),
            'refresh_expires_at' => $refreshTtl === null ? null : new DateTimeImmutable('@'.($issuedAt + $refreshTtl)),
            'refresh_due_at' => new DateTimeImmutable('@'.($issuedAt + $idleRefreshDelay)),
            'scopes' => $scopes,
        ];
    }

    /**
     * Verify the previously discovered endpoint still belongs to its stored
     * canonical origin before we send any bearer credential. No DNS lookup or
     * remote I/O is performed while holding the Target row lock. SafeHttpClient
     * independently validates and pins the approved destination at send time.
     */
    private function assertStoredSameOrigin(string $endpoint, string $baseUrl): void
    {
        $url = parse_url($endpoint);
        $base = parse_url($baseUrl);
        $scheme = strtolower((string) ($base['scheme'] ?? ''));
        $defaultPort = $scheme === 'https' ? 443 : 80;
        if (! is_array($url) || ! is_array($base)
            || ! in_array($scheme, ['http', 'https'], true)
            || strtolower((string) ($url['scheme'] ?? '')) !== $scheme
            || (string) ($url['host'] ?? '') === ''
            || ! hash_equals(strtolower((string) $base['host']), strtolower((string) $url['host']))
            || (int) ($base['port'] ?? $defaultPort) !== (int) ($url['port'] ?? $defaultPort)
            || isset($url['user']) || isset($url['pass'])
            || isset($url['fragment'])) {
            throw new WpAiBridgeTargetConnectionException('target_changed', 'WordPress remote credential endpoint no longer matches its approved origin.');
        }
    }

    private function requestedScope(): string
    {
        return trim((string) config('bridge.oauth.scope', 'mcp:use').' '.(string) config('bridge.oauth.offline_scope', 'offline_access'));
    }

    private function safeError(string $value): string
    {
        $safe = strtolower(preg_replace('/[^A-Za-z0-9_.-]+/', '_', $value) ?? 'error');

        return trim($safe, '_') !== '' ? trim($safe, '_') : 'error';
    }

    private function databaseSessionId(): ?int
    {
        if (! in_array(DB::connection()->getDriverName(), ['mysql', 'mariadb'], true)) {
            return null;
        }
        $row = DB::selectOne('SELECT CONNECTION_ID() AS connection_id');
        $id = is_object($row) ? (int) ($row->connection_id ?? 0) : 0;
        if ($id < 1) {
            throw new RuntimeException('Cannot establish durable WordPress revocation fencing.');
        }

        return $id;
    }

    private function assertDatabaseSessionId(?int $expected): void
    {
        if ($expected !== null && $this->databaseSessionId() !== $expected) {
            throw new RuntimeException('The DB session changed after remote revocation; retain the intent for recovery.');
        }
    }
}
