<?php

namespace App\Infrastructure\Connectors\WpAiBridge;

use App\Application\Batch\TargetBatchBindingContributor;
use App\Application\Targets\TargetConnectorAdapter;
use App\Application\Targets\TargetConnectorFailure;
use App\Application\Targets\TargetConnectorResult;
use App\Application\Targets\TargetEndpointPreflight;
use App\Application\Targets\TargetEnrollmentPreflight;
use App\Application\Targets\TargetOAuthCallbackHandler;
use App\Application\Targets\TargetOAuthCallbackResult;
use App\Application\Targets\TargetPreflightResult;
use App\Application\Targets\TargetReviewContributor;
use App\Application\Targets\WpAiBridgeTargetConnectionException;
use App\Application\Targets\WpAiBridgeTargetConnectionService;
use App\Application\Targets\WpAiBridgeTargetReconfiguration;
use App\Application\Targets\WpAiBridgeTargetRegistration;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\Relay\ConnectionRelayUnavailable;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use App\Infrastructure\OAuth\DownstreamOAuthStore;
use App\Models\User;
use App\Support\OperationDiagnostics;
use Closure;
use Illuminate\Contracts\Container\Container;
use Illuminate\Database\Eloquent\Builder;
use InvalidArgumentException;

/** WordPress-specific work stays behind the common Target lifecycle boundary. */
final readonly class WpAiBridgeTargetAdapter implements TargetBatchBindingContributor, TargetConnectorAdapter, TargetEnrollmentPreflight, TargetOAuthCallbackHandler, TargetReviewContributor
{
    public function __construct(private Container $container) {}

    /** @param list<Target> $targets
     * @return array<string, list<string>|null>
     */
    public function batchBindingParts(array $targets): array
    {
        return $this->container->make(WpAiBridgeTargetAuthority::class)->parts($targets);
    }

    public function type(): string
    {
        return 'wp_ai_bridge';
    }

    /** @param Builder<Target> $query */
    public function constrainReview(Builder $query): void
    {
        $this->container->make(WpAiBridgeTargetReview::class)->constrain($query);
    }

    public function registrationRules(): array
    {
        return [
            'base_url' => ['required', 'string', 'url:http,https', 'max:2048'],
            'wp_verify_tls' => ['sometimes', 'boolean'],
        ];
    }

    public function preflightRules(): array
    {
        return [
            'base_url' => ['required', 'string', 'url:http,https', 'max:2048'],
            'wp_verify_tls' => ['sometimes', 'boolean'],
        ];
    }

    public function preflight(array $input): TargetPreflightResult
    {
        try {
            return $this->container->make(TargetEndpointPreflight::class)
                ->publicHttpsOrigin((string) $input['base_url']);
        } catch (UnsafeOutboundTarget $exception) {
            throw new TargetConnectorFailure(
                OperationDiagnostics::summary('unsafe_target', $exception->diagnostics()),
                'base_url', 'unsafe_target', $exception->diagnostics(),
            );
        } catch (OutboundRequestException $exception) {
            throw new TargetConnectorFailure(
                OperationDiagnostics::summary($exception->reason, $exception->details),
                'base_url', $exception->reason,
                [...$exception->details, 'pre_dispatch' => $exception->preDispatch],
            );
        }
    }

    public function register(array $input, ?User $creator = null, ?Closure $authorize = null): Target
    {
        try {
            return $this->container->make(WpAiBridgeTargetRegistration::class)->register(
                (string) $input['target_id'],
                (string) $input['display_name'],
                (string) $input['base_url'],
                $input['ai_guidance'] ?? null,
                $input['connection_relay_id'] ?? null,
                $creator,
                $authorize,
                (bool) ($input['wp_verify_tls'] ?? true),
            );
        } catch (ConnectionRelayUnavailable) {
            throw new TargetConnectorFailure(__('The selected Connection Relay is disabled or no longer exists.'), 'connection_relay_id', 'relay_unavailable');
        } catch (BridgeDiscoveryException $exception) {
            throw new TargetConnectorFailure(
                OperationDiagnostics::summary($exception->reason, $exception->diagnostics),
                'base_url',
                $exception->reason,
                $exception->diagnostics,
            );
        } catch (InvalidArgumentException) {
            throw new TargetConnectorFailure(
                __('The Target ID or WordPress endpoint is invalid or already registered.'),
                'target_id',
            );
        }
    }

    public function registrationRequiresPassword(array $input): bool
    {
        return false;
    }

    public function configurationRules(Target $target): array
    {
        return [
            'configuration_revision' => ['required', 'string', 'size:64', 'regex:/^[a-f0-9]{64}$/D'],
            'base_url' => ['required', 'string', 'url:http,https', 'max:2048'],
            'wp_verify_tls' => ['sometimes', 'boolean'],
        ];
    }

    public function configurationRevision(Target $target): string
    {
        return $this->container->make(WpAiBridgeTargetReconfiguration::class)->revision($target);
    }

    public function updateConfiguration(Target $target, array $input, ?Closure $authorize = null, ?User $actor = null): TargetConnectorResult
    {
        $changed = $this->container->make(WpAiBridgeTargetReconfiguration::class)->update($target, $input, $authorize);

        return new TargetConnectorResult(statusMessage: $changed
            ? __('WordPress origin updated after safe metadata discovery. Reauthorize this Target with WordPress OAuth before using it.')
            : __('No WordPress origin change was necessary.'));
    }

    public function connect(Target $target, ?Closure $authorize = null): TargetConnectorResult
    {
        try {
            return new TargetConnectorResult(
                redirectUrl: $this->container->make(WpAiBridgeTargetConnectionService::class)->begin($target, $authorize),
                authorizedOrigin: (string) WpAiBridgeTargetConfig::query()
                    ->where('target_record_id', $target->getKey())->value('base_url'),
            );
        } catch (WpAiBridgeTargetConnectionException $exception) {
            throw new TargetConnectorFailure($this->connectionFailureMessage($exception), null, $exception->reason, $exception->diagnostics);
        }
    }

    public function ownsOAuthState(string $stateHash): bool
    {
        return DownstreamOAuthStore::targetFlows()
            ->join('targets', 'targets.id', '=', 'downstream_oauth_flows.target_record_id')
            ->where('downstream_oauth_flows.state_hash', $stateHash)
            ->where('targets.connector_type', $this->type())
            ->exists();
    }

    public function completeOAuthCallback(string $state, ?string $code, ?string $issuer, ?string $error): TargetOAuthCallbackResult
    {
        try {
            $target = $this->container->make(WpAiBridgeTargetConnectionService::class)
                ->completeCallback($state, $code, $issuer, $error);

            return new TargetOAuthCallbackResult($target, __('WordPress Target authorization completed.'));
        } catch (WpAiBridgeTargetConnectionException $exception) {
            throw new TargetConnectorFailure($exception->getMessage(), reason: $exception->reason, diagnostics: $exception->diagnostics);
        }
    }

    public function oauthCallbackDiagnosticOperation(): string
    {
        return 'wordpress-oauth-callback';
    }

    public function reconnect(Target $target, ?Closure $authorize = null): TargetConnectorResult
    {
        try {
            $this->container->make(WpAiBridgeTargetConnectionService::class)->disconnect($target, authorize: $authorize);

            return new TargetConnectorResult(
                redirectUrl: $this->container->make(WpAiBridgeTargetConnectionService::class)->begin($target, $authorize),
                authorizedOrigin: (string) WpAiBridgeTargetConfig::query()
                    ->where('target_record_id', $target->getKey())->value('base_url'),
            );
        } catch (WpAiBridgeTargetConnectionException $exception) {
            throw new TargetConnectorFailure($this->connectionFailureMessage($exception), null, $exception->reason, $exception->diagnostics);
        }
    }

    public function disconnect(Target $target, ?Closure $authorize = null): TargetConnectorResult
    {
        try {
            $revoked = $this->container->make(WpAiBridgeTargetConnectionService::class)->disconnect($target, authorize: $authorize);

            return new TargetConnectorResult(statusMessage: $revoked
                ? __('WordPress Target disconnected after confirmed credential revocation.')
                : __('WordPress Target disconnected locally. No stored credential was sent for remote revocation.'));
        } catch (WpAiBridgeTargetConnectionException $exception) {
            throw new TargetConnectorFailure($this->connectionFailureMessage($exception), null, $exception->reason, $exception->diagnostics);
        }
    }

    public function test(Target $target, ?Closure $authorize = null): TargetConnectorResult
    {
        try {
            $this->container->make(WpAiBridgeTargetConnectionService::class)->testConnection($target, $authorize);

            return new TargetConnectorResult(statusMessage: __('WordPress metadata is reachable and compatible.'));
        } catch (WpAiBridgeTargetConnectionException $exception) {
            throw new TargetConnectorFailure($this->connectionFailureMessage($exception), null, $exception->reason, $exception->diagnostics);
        }
    }

    public function hasPendingDeletion(Target $target): bool
    {
        $id = $target->getKey();

        return DownstreamOAuthStore::targetFlows()->where('target_record_id', $id)->exists()
            || DownstreamOAuthStore::targetRefreshIntents()->where('target_record_id', $id)->exists()
            || DownstreamOAuthStore::targetRevocationIntents()->where('target_record_id', $id)->exists();
    }

    /** Used by the WordPress-only attested refresh-reconciliation workflow. */
    public function connectionFailureMessage(WpAiBridgeTargetConnectionException $exception): string
    {
        return match ($exception->reason) {
            'unsafe_target' => OperationDiagnostics::summary('unsafe_target', $exception->diagnostics),
            'missing_bridge', 'incompatible_metadata' => __('WordPress connector OAuth/MCP metadata is missing or incompatible.'),
            'already_connected' => __('Disconnect or reconnect the existing credential before starting a new authorization.'),
            'callback_pending' => __('An OAuth callback is being completed. Check its result before retrying.'),
            'revocation_pending', 'revocation_failed', 'revocation_conflict', 'revocation_uncertain' => __('WordPress disconnect is not confirmed. Open recovery details; only a proven never-sent revoke can be retried.'),
            'cancel_not_safe', 'cancel_verification_unavailable', 'cancel_verification_failed' => __('Cancellation was not verified. The existing authorization stays blocked; review the safe recovery options.'),
            'refresh_settling' => __('The refresh recovery window is still active. Wait before reconciling.'),
            'refresh_conflict' => __('The pending refresh changed. Reload Target details before any reconciliation.'),
            'credential_unavailable' => __('Stored credential cannot be verified. Restore the matching encryption key before retrying.'),
            'network_failure', 'tls_failure', 'remote_failure' => __('WordPress cannot be reached securely right now. Retry after checking connectivity.'),
            default => __('The WordPress Target operation could not be completed safely. Check its status and retry.'),
        };
    }
}
