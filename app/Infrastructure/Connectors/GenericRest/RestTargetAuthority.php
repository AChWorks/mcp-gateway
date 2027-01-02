<?php

namespace App\Infrastructure\Connectors\GenericRest;

use App\Application\Targets\TargetOperationGate;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Connectors\Relay\ConnectionRelayRoutes;
use App\Infrastructure\Connectors\Relay\ConnectionRelayUnavailable;
use App\Infrastructure\Connectors\Relay\LocalSocks5Route;
use App\Infrastructure\Http\OutboundRequestException;
use Closure;

/** One current Target/configuration/credential/route fence for all REST sends. */
final readonly class RestTargetAuthority
{
    public function __construct(private ConnectionRelayRoutes $relays) {}

    public function configuration(Target $target): GenericRestTargetConfig
    {
        $config = GenericRestTargetConfig::forTarget($target);
        if ($target->connector_type !== GenericRestTargetConfig::TYPE || $config === null) {
            throw new OutboundRequestException('target_changed', 'REST Target configuration is unavailable.', [], true);
        }

        return $config;
    }

    public function route(Target $target): ?LocalSocks5Route
    {
        try {
            return $this->relays->httpRouteForTarget($target);
        } catch (ConnectionRelayUnavailable) {
            throw new OutboundRequestException('relay_unavailable', 'The registered REST connection route is unavailable.', [], true);
        }
    }

    /** @param Closure():bool $authorize
     * @return Closure():void
     */
    public function guard(Target $snapshot, GenericRestTargetConfig $config, ?LocalSocks5Route $route,
        Closure $authorize, ?TargetCredential $credential = null, bool $checkCredential = false,
        bool $checkCatalog = false, bool $checkProbe = false, bool $allowPaused = false): Closure
    {
        return function () use ($snapshot, $config, $route, $authorize, $credential, $checkCredential, $checkCatalog, $checkProbe, $allowPaused): void {
            if (! $authorize()) {
                throw new OutboundRequestException('forbidden', 'REST operation authority changed before dispatch.', [], true);
            }
            $fresh = Target::query()->find($snapshot->getKey());
            $current = $fresh === null ? null : GenericRestTargetConfig::forTarget($fresh);
            if ($fresh === null || $fresh->connector_type !== GenericRestTargetConfig::TYPE || $current === null
                || $current->verify_tls !== $config->verify_tls || $current->binding_id !== $config->binding_id || $current->base_url !== $config->base_url
                || $current->auth_mode !== $config->auth_mode || $current->auth_options !== $config->auth_options
                || $fresh->transportAuthorityFingerprint() !== $snapshot->transportAuthorityFingerprint()
                || ($checkCatalog && $current->catalogRevision() !== $config->catalogRevision())
                || ($checkProbe && $current->probe_path !== $config->probe_path)) {
                throw new OutboundRequestException('target_changed', 'REST Target configuration or route changed before dispatch.', [], true);
            }
            if (! $allowPaused && TargetOperationGate::isPaused($fresh)) {
                throw new OutboundRequestException('target_paused', 'REST Target operations are paused.', [], true);
            }
            if ($checkCredential && GenericRestTargetConfig::credential($fresh)?->dispatchFingerprint() !== $credential?->dispatchFingerprint()) {
                throw new OutboundRequestException('target_changed', 'REST credential changed before dispatch.', [], true);
            }
            try {
                $this->relays->httpRouteAtEpoch((string) $fresh->getKey(), (int) $snapshot->transport_revision, $route, true);
            } catch (ConnectionRelayUnavailable) {
                throw new OutboundRequestException('relay_unavailable', 'The registered REST connection route changed.', [], true);
            }
        };
    }
}
