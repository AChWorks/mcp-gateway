<?php

namespace App\Application\Targets;

use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Connectors\Relay\ConnectionRelayRoutes;
use App\Infrastructure\Connectors\WpAiBridge\BridgeDiscoveryException;
use App\Infrastructure\Connectors\WpAiBridge\WpAiBridgeDiscovery;
use App\Infrastructure\Connectors\WpAiBridge\WpAiBridgeTargetConfig;
use App\Infrastructure\Connectors\WpAiBridge\WpAiBridgeTargetVault;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\OutboundTargetPolicy;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use App\Support\CorrelationId;
use App\Support\OperationDiagnostics;
use Closure;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;

final readonly class WpAiBridgeTargetReconfiguration
{
    public function __construct(
        private WpAiBridgeDiscovery $discovery,
        private OutboundTargetPolicy $policy,
        private ActivityRecorder $activity,
        private ConnectionRelayRoutes $relays,
        private TargetTransportBinding $transportBindings,
    ) {}

    public function revision(Target $target): string
    {
        $config = WpAiBridgeTargetConfig::query()
            ->where('target_record_id', $target->getKey())->firstOrFail();

        return $this->configurationRevisionForSnapshot($target, $config, $this->credential($target));
    }

    /** @param array<string,mixed> $input */
    public function update(Target $target, array $input, ?Closure $authorize = null): bool
    {
        try {
            $base = (string) $input['base_url'];
            $url = $this->policy->forWebEndpoint($base)->canonicalBaseUrl($base);
        } catch (UnsafeOutboundTarget $exception) {
            throw new TargetConnectorFailure(
                OperationDiagnostics::summary('unsafe_target', $exception->diagnostics()),
                'base_url',
                'unsafe_target',
                $exception->diagnostics(),
            );
        }

        // This preflight is advisory; identical conditions are checked under
        // the Target row lock before any metadata changes.
        $current = WpAiBridgeTargetConfig::query()->where('target_record_id', $target->getKey())->firstOrFail();
        if ($target->connector_type !== 'wp_ai_bridge'
            || ! hash_equals((string) $input['configuration_revision'], $this->revision($target))) {
            throw new TargetConnectorFailure(__('The WordPress Target changed since this form was opened. Reload it.'), 'configuration_revision');
        }
        $verifyTls = str_starts_with($url, 'http://') || (bool) ($input['wp_verify_tls']
            ?? ($url === $current->base_url ? $current->verify_tls : true));
        if ($url === $current->base_url && $verifyTls === $current->verify_tls) {
            return false;
        }
        if (! $this->canChangeOrigin($target)) {
            throw new TargetConnectorFailure(
                __('Disconnect and finish WordPress OAuth token revocation/recovery before changing its origin. No existing authorization will be silently transferred.'),
                'base_url',
            );
        }

        // Public web metadata discovery deliberately happens without a DB
        // lock; the same strict SSRF, DNS and origin checks as registration.
        try {
            $discovered = $this->discovery->discover($url, fn () => $this->relays->httpRouteForTarget($target), function () use ($target, $input, $authorize): void {
                if ($authorize !== null && ! $authorize()) {
                    throw new TargetConnectorFailure(__('This action is unauthorized.'), null, 'forbidden');
                }
                $fresh = Target::query()->find($target->getKey());
                if (! $fresh instanceof Target || ! hash_equals((string) $input['configuration_revision'], $this->revision($fresh))
                    || ! $this->canChangeOrigin($fresh)) {
                    throw new TargetConnectorFailure(__('The WordPress Target changed during validation. Reload it.'), 'configuration_revision');
                }
            }, $verifyTls);
        } catch (OutboundRequestException $exception) {
            throw new TargetConnectorFailure(
                __('The selected Connection Relay is unavailable; no WordPress origin change was saved.'),
                'base_url', 'relay_unavailable',
            );
        } catch (BridgeDiscoveryException $exception) {
            throw new TargetConnectorFailure(
                OperationDiagnostics::summary($exception->reason, $exception->diagnostics),
                'base_url',
                $exception->reason,
                $exception->diagnostics,
            );
        }

        try {
            return DB::transaction(function () use ($target, $input, $discovered, $authorize, $verifyTls): bool {
                $locked = Target::query()->whereKey($target->getKey())->lockForUpdate()->firstOrFail();
                if ($authorize !== null && ! $authorize()) {
                    throw new TargetConnectorFailure(__('This action is unauthorized.'), null, 'forbidden');
                }
                $config = WpAiBridgeTargetConfig::query()
                    ->where('target_record_id', $locked->getKey())->lockForUpdate()->firstOrFail();
                $credential = $this->credential($locked, lock: true);
                if ($locked->connector_type !== 'wp_ai_bridge'
                    || ! hash_equals(
                        (string) $input['configuration_revision'],
                        $this->configurationRevisionForSnapshot($locked, $config, $credential),
                    )) {
                    throw new TargetConnectorFailure(__('The WordPress Target changed during validation. Reload it.'), 'configuration_revision');
                }
                if (! $this->originChangeStateAllows($locked)) {
                    throw new TargetConnectorFailure(__('Disconnect WordPress before changing its origin.'), 'base_url');
                }
                if ($credential instanceof TargetCredential || $this->hasPendingOauth($locked)) {
                    throw new TargetConnectorFailure(
                        __('An OAuth credential, callback, refresh or revocation is still active. Finish safe disconnect/recovery first.'),
                        'base_url',
                    );
                }

                $nextHash = hash('sha256', $discovered->baseUrl);
                if (DB::table('wp_ai_bridge_target_reservations')->where('target_hash', $nextHash)->exists()) {
                    throw new TargetConnectorFailure(__('This WordPress origin is being registered by another Target.'), 'base_url');
                }

                $config->forceFill([
                    'base_url' => $discovered->baseUrl,
                    'verify_tls' => $verifyTls,
                    'base_url_hash' => $nextHash,
                    'mcp_resource_url' => $discovered->resourceUrl,
                    'oauth_issuer_url' => $discovered->issuerUrl,
                    'oauth_authorization_url' => $discovered->authorizationUrl,
                    'oauth_token_url' => $discovered->tokenUrl,
                    'oauth_revocation_url' => $discovered->revocationUrl,
                    'metadata_checked_at' => now(),
                    'metadata_reachable' => true,
                ])->save();
                TargetCheckEvidence::recordLocked($locked, TargetCheckEvidence::WORDPRESS_METADATA);
                $locked->forceFill([
                    'connection_state' => TargetConnectionState::Disconnected,
                    'last_error_code' => null,
                    'last_error_check_kind' => null,
                    'last_tested_at' => null,
                    'connected_at' => null,
                    'last_success_at' => null,
                    'last_failure_at' => null,
                    'last_failure_code' => null,
                ])->save();
                $this->activity->recordRequired(
                    CorrelationId::current(), 'wordpress-origin-reconfigure', 'success', $locked,
                );

                return true;
            });
        } catch (UniqueConstraintViolationException) {
            throw new TargetConnectorFailure(__('That WordPress origin is already assigned to a Target.'), 'base_url');
        }
    }

    public function configurationRevisionForSnapshot(Target $target, WpAiBridgeTargetConfig $config, ?TargetCredential $credential): string
    {
        return TargetConfigurationRevision::make($target, [
            'base_url' => $config->base_url,
            'verify_tls' => $config->verify_tls,
            'mcp_resource_url' => $config->mcp_resource_url,
            'oauth_issuer_url' => $config->oauth_issuer_url,
            'oauth_authorization_url' => $config->oauth_authorization_url,
            'oauth_token_url' => $config->oauth_token_url,
            'oauth_revocation_url' => $config->oauth_revocation_url,
            // Origin discovery uses the selected network path. A lifecycle
            // transition that changes edit eligibility must also be fenced.
            'route' => $this->transportBindings->revision($target),
            'origin_change_state' => $this->originChangeStateAllows($target),
        ], $credential?->authorityFingerprint());
    }

    private function originChangeStateAllows(Target $target): bool
    {
        return in_array($target->getAttribute('connection_state'), [TargetConnectionState::Disconnected, TargetConnectionState::Error], true);
    }

    private function canChangeOrigin(Target $target): bool
    {
        return $this->originChangeStateAllows($target)
            && ! $this->credential($target) instanceof TargetCredential
            && ! $this->hasPendingOauth($target);
    }

    private function credential(Target $target, bool $lock = false): ?TargetCredential
    {
        $query = TargetCredential::query()->targetOwned()->where('target_record_id', $target->getKey())
            ->where('connector_type', 'wp_ai_bridge')->where('purpose', WpAiBridgeTargetVault::PURPOSE);

        return ($lock ? $query->lockForUpdate() : $query)->first();
    }

    private function hasPendingOauth(Target $target): bool
    {
        foreach ([
            'downstream_oauth_flows', 'downstream_oauth_refresh_intents', 'downstream_oauth_revocation_intents',
        ] as $table) {
            if (DB::table($table)->where('target_record_id', $target->getKey())->whereNull('owner_user_id')->where('owner_slot', 0)->exists()) {
                return true;
            }
        }

        return false;
    }
}
