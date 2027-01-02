<?php

namespace App\Application\Targets;

use App\Domain\Targets\Target;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetConfig;
use App\Infrastructure\Connectors\Relay\ConnectionRelayRoutes;
use App\Infrastructure\Connectors\Relay\ConnectionRelayUnavailable;
use App\Infrastructure\Connectors\SshDirect\SshManagedReverseEnrollment;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use App\Support\CorrelationId;
use Illuminate\Database\Eloquent\Builder as EloquentBuilder;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;

/**
 * Only a scoped Target configuration/password-gated controller may change Target transport routes.
 * No outbound operations under a lock; all old SSH jobs become unreplayable.
 */
final readonly class TargetTransportBinding
{
    public function __construct(
        private ConnectionRelayRoutes $routes,
        private ActivityRecorder $activity,
    ) {}

    public function onRegistration(Target $target, ?string $relayId): void
    {
        $relay = $this->routes->selectedForBinding($relayId);
        if ($relay !== null) {
            $this->applyBinding($target, (string) $relay->getKey(), null, null, 1, 'target-relay-reconfigure');
        }
    }

    public function revision(Target $target): string
    {
        // A route edit is independent of credential rotation, OAuth flows
        // and connector health. Fence only the exact Target and route.
        return $target->transportAuthorityFingerprint();
    }

    public function change(Target $target, string $revision, ?string $relayId): bool
    {
        return DB::transaction(function () use ($target, $revision, $relayId): bool {
            // Match Disable's Relay->Target lock order. An enabled route
            // cannot be disabled between admission and binding commit.
            $relay = $this->routes->selectedForBinding($relayId, allowDisabled: true);
            $locked = Target::query()->whereKey($target->getKey())->lockForUpdate()->firstOrFail();
            if (! hash_equals($this->revision($locked), $revision)) {
                throw new TargetConnectorFailure(__('The Target route changed since this form was opened. Reload the current Target.'), 'route_revision');
            }

            $nextId = $relay?->getKey();
            if ($nextId !== null && $locked->connector_type === GenericMcpTargetConfig::TYPE
                && GenericMcpTargetConfig::forTarget($locked)?->isPrivate()) {
                throw new TargetConnectorFailure(__('Private MCP inherits its SSH Target route.'), 'connection_relay_id', 'private_mcp_route_conflict');
            }
            $currentId = $locked->getAttribute('relay_record_id');
            if ($nextId === $currentId) {
                return false;
            }

            if ($relay !== null && ! $relay->available()) {
                throw new ConnectionRelayUnavailable;
            }
            // A fixed local Reverse listener and a SOCKS intermediary are
            // alternative paths to the same endpoint, not stacked routes.
            // Inspect the actual configured path, never the Target type.
            if ($nextId !== null && $locked->usesReverseRoute() && SshManagedReverseEnrollment::query()
                ->where('target_record_id', $locked->getKey())
                ->where(static fn ($query) => $query->where('state', '!=', 'revoked')->orWhere('publication_pending', true))->exists()) {
                throw new TargetConnectorFailure(__('Revoke and reconcile the previous managed Reverse control route before switching. Target credentials are preserved.'), 'connection_relay_id');
            }

            $epoch = (int) ($locked->getAttribute('transport_revision') ?? 0);
            if ($epoch >= 4294967295) {
                throw new TargetConnectorFailure(__('The Target transport revision is exhausted. Do not reuse historical job identities.'), 'route_revision');
            }

            $this->applyBinding($locked, $nextId, null, null, $epoch + 1, 'target-relay-reconfigure');

            return true;
        }, 3);
    }

    /**
     * Caller holds the provider and Target locks. Both availability edges
     * fence old snapshots; Disable remains possible at the stored epoch limit.
     */
    public function changeBoundTargetAvailability(Target $locked, bool $enabled): void
    {
        $this->applyAvailabilityPage([$locked], $enabled);
        // Preserve the single-Target caller's existing refreshed-model contract.
        $locked->refresh();
    }

    /**
     * Keep the existing complete, ordered lock set under the provider's
     * transaction, but project metadata and write bounded pages. An availability
     * edge does not change route selection or invalidate configured OAuth routes.
     *
     * @param  EloquentBuilder<Target>  $query
     */
    public function changeBoundTargetsAvailability(EloquentBuilder $query, bool $enabled): void
    {
        $targets = $query->orderBy('id')->lockForUpdate()->get([
            'id', 'target_id', 'connector_type', 'transport_revision', 'reverse_listener_port',
        ]);
        // At 14 Activity fields, 64 rows stay below the portable 999 SQL
        // parameter budget. This is a write page, not a fleet size ceiling.
        foreach ($targets->chunk(64) as $page) {
            $this->applyAvailabilityPage($page->values()->all(), $enabled);
        }
    }

    /** @param list<Target> $targets */
    private function applyAvailabilityPage(array $targets, bool $enabled): void
    {
        $ids = [];
        $events = [];
        foreach ($targets as $target) {
            $reverse = $target->usesReverseRoute();
            if ($enabled && (int) $target->transport_revision >= 4294967295) {
                throw new TargetConnectorFailure(
                    __('Cannot enable this route while an assigned Target binding revision is exhausted.'),
                    $reverse ? 'enabled' : 'relay',
                );
            }
            $ids[] = $target->getKey();
            $events[] = [CorrelationId::current(),
                'target-'.($reverse ? 'reverse' : 'relay').($enabled ? '-enabled' : '-disabled'),
                'success', $target, null];
        }
        if ($ids === []) {
            return;
        }
        DB::table('targets')->whereIn('id', $ids)->update([
            'transport_revision' => DB::raw('CASE WHEN transport_revision < 4294967295 THEN transport_revision + 1 ELSE transport_revision END'),
            'last_tested_at' => null,
            'updated_at' => now(),
        ]);
        $this->activity->recordRequiredBatch($events);
    }

    /**
     * @param  list<string>|null  $claimedIds  Exact published claim receipts, or null for all bound routes.
     * @return EloquentBuilder<Target>
     */
    private function managedTargets(?array $claimedIds = null, bool $global = false): EloquentBuilder
    {
        return Target::query()->whereExists(static function (Builder $query) use ($claimedIds, $global): void {
            $query->selectRaw('1')->from((new SshManagedReverseEnrollment)->getTable())
                ->whereColumn('target_record_id', 'targets.id')
                ->whereColumn('listener_port', 'targets.reverse_listener_port')
                ->whereColumn('tunnel_identity', 'targets.reverse_tunnel_identity')
                ->where('state', '!=', 'revoked');
            if ($claimedIds !== null) {
                $query->where(static function (Builder $query) use ($claimedIds, $global): void {
                    $query->where(static fn (Builder $claimed) => $claimed
                        ->where('state', 'claimed')->where('publication_pending', true)->whereIn('id', $claimedIds));
                    if ($global) {
                        $query->orWhere('state', 'active');
                    }
                });
            }
        });
    }

    /** Called under the managed gateway row lock, before enabling intent. */
    public function assertManagedReverseCanEnable(): void
    {
        if ($this->managedTargets()->where('transport_revision', '>=', 4294967295)->exists()) {
            throw new TargetConnectorFailure(__('The Target transport revision is exhausted.'), 'enabled');
        }
    }

    /** Global Disable commits before external publication. */
    public function disableManagedReverse(): void
    {
        $this->changeBoundTargetsAvailability($this->managedTargets(), false);
    }

    /**
     * Only a verified publication receipt restores authority. A global
     * receipt opens active and newly claimed routes; an enrollment-only
     * receipt opens just its claimed routes. No-key pending routes stay closed.
     *
     * @param  list<string>  $claimedIds  Exact claims included in the publication receipt.
     */
    public function activateManagedReverse(bool $global, array $claimedIds): void
    {
        $this->changeBoundTargetsAvailability($this->managedTargets($claimedIds, $global), true);
    }

    /** Caller owns the Target lock and has validated/allocated the listener. */
    public function changeReverseLocked(Target $locked, ?int $port, ?string $identity, bool $forceFence = false): void
    {
        if (($port === null) !== ($identity === null)) {
            throw new TargetConnectorFailure(__('Conflicting network paths.'), 'ssh_route_mode');
        }
        if (! $forceFence && $port === $locked->reverse_listener_port && $identity === $locked->reverse_tunnel_identity) {
            return;
        }
        $epoch = (int) $locked->transport_revision;
        if ($epoch >= 4294967295 && ! $forceFence) {
            throw new TargetConnectorFailure(__('The Target transport revision is exhausted.'), 'route_revision');
        }
        $this->applyBinding($locked, $port !== null ? null : $locked->getAttribute('relay_record_id'), $port, $identity, min(4294967295, $epoch + 1), 'target-reverse-reconfigure');
    }

    private function applyBinding(Target $locked, ?string $relayId, ?int $port, ?string $identity, int $epoch, string $operation): void
    {
        // Shared transport mutation only. Authentication and the outcome of
        // already dispatched protocol operations belong to the Target, not
        // to the path they happened to use.
        // Availability-only transitions retain approved OAuth route identity.
        // A material selection change irreversibly invalidates the profile
        // until reviewed again, without deleting remote registration evidence.
        if ($locked->getAttribute('relay_record_id') !== $relayId
            || $locked->reverse_listener_port !== $port || $locked->reverse_tunnel_identity !== $identity) {
            DownstreamOAuthProfile::invalidateConfiguredRoute($locked);
        }
        DB::table('targets')->where('id', $locked->getKey())->update([
            'relay_record_id' => $relayId,
            'transport_revision' => $epoch,
            'reverse_listener_port' => $port,
            'reverse_tunnel_identity' => $identity,
            'last_tested_at' => null,
            'updated_at' => now(),
        ]);
        $this->activity->recordRequired(CorrelationId::current(),
            $operation, 'success', $locked);
        $locked->refresh();
    }
}
