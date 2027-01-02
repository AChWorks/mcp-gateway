<?php

namespace App\Application\Targets;

use App\Domain\Targets\Target;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Connectors\Relay\ConnectionRelay;
use App\Support\CorrelationId;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\ValidationException;

/** Serializes administrative availability changes with all bound Target epochs. */
final readonly class ConnectionRelayAdministration
{
    public function __construct(
        private TargetTransportBinding $bindings,
        private ActivityRecorder $activity,
    ) {}

    public function rename(ConnectionRelay $relay, int $revision, string $name): void
    {
        if ($revision === $relay->lifecycle_revision && $name === $relay->display_name) {
            return;
        }
        DB::transaction(function () use ($relay, $revision, $name): void {
            if ($revision >= 4294967295 || DB::table('connection_relays')->where('id', $relay->getKey())
                ->where('lifecycle_revision', $revision)->update(['display_name' => $name, 'lifecycle_revision' => $revision + 1, 'updated_at' => now()]) !== 1) {
                throw ValidationException::withMessages(['relay_revision' => __('Relay settings changed. Refresh and retry.')]);
            }
            $this->activity->recordRequired(CorrelationId::current(), 'connection-relay-rename', 'success');
        }, 3);
    }

    /** Resolve a proposed parent under row locks held through the save.
     * A concurrent edit or deletion must not invalidate the cycle check.
     */
    public static function parentFor(?string $id, ?string $self = null): ?ConnectionRelay
    {
        $parent = null;
        $seen = [];
        while ($id !== null) {
            $node = ConnectionRelay::query()->whereKey($id)->lockForUpdate()->first();
            if (! $node) {
                throw ValidationException::withMessages(['via_relay_id' => __('The selected Relay no longer exists. Choose an available route.')]);
            }
            // Compare the locked identity, including on case-insensitive databases.
            if ($node->id === $self || isset($seen[$node->id])) {
                throw ValidationException::withMessages(['via_relay_id' => __('Choose a different Relay. This path would form a loop.')]);
            }
            $seen[$node->id] = true;
            $parent ??= $node;
            $id = $node->via_relay_id;
        }

        return $parent;
    }

    /** Rotate only dependent paths. Preserve each child's own enabled choice.
     * Called in the same transaction as a toggle or upstream replacement.
     */
    public function refreshBindings(ConnectionRelay $root): void
    {
        $children = ConnectionRelay::query()->whereNotNull('via_relay_id')->orderBy('id')
            ->lockForUpdate()->get(['id', 'enabled', 'via_relay_id', 'via_generation'])->groupBy('via_relay_id');
        $queue = [$root];
        $seen = [];
        $available = $unavailable = [];
        for ($i = 0; $i < count($queue); $i++) {
            $node = $queue[$i];
            if (isset($seen[$node->id])) {
                throw new TargetConnectorFailure(__('Relay dependency loop detected.'), 'via_relay_id');
            }
            $seen[$node->id] = true;
            if ($node->available()) {
                $available[] = $node->id;
            } else {
                $unavailable[] = $node->id;
            }
            foreach ($children->get($node->id, []) as $child) {
                $child->via_generation = $node->available() ? bin2hex(random_bytes(16)) : null;
                DB::table('connection_relays')->where('id', $child->id)->update(['via_generation' => $child->via_generation]);
                if ($child->enabled) {
                    $queue[] = $child;
                }
            }
        }
        foreach ([$unavailable, $available] as $enabled => $ids) {
            if ($ids !== []) {
                $this->bindings->changeBoundTargetsAvailability(Target::query()->whereIn('relay_record_id', $ids), (bool) $enabled);
            }
        }
    }

    public function setEnabled(ConnectionRelay $relay, int $expectedRevision, bool $enabled): bool
    {
        return DB::transaction(function () use ($relay, $expectedRevision, $enabled): bool {
            $locked = ConnectionRelay::query()->whereKey($relay->getKey())->lockForUpdate()->firstOrFail();
            if ((int) $locked->lifecycle_revision !== $expectedRevision) {
                throw new TargetConnectorFailure(__('The Relay changed since this form was opened. Reload and review.'), 'relay_revision');
            }
            // Reconciled no-ops never advance provider or Target authority.
            if ((bool) $locked->enabled === $enabled) {
                return false;
            }
            if ((int) $locked->lifecycle_revision >= 4294967295) {
                throw new TargetConnectorFailure(__('The Relay revision is exhausted. Contact the operator before changing its state.'), 'relay_revision');
            }
            // Both availability edges supersede admitted route snapshots.
            DB::table('connection_relays')->where('id', $locked->getKey())->update([
                'enabled' => $enabled,
                'lifecycle_revision' => (int) $locked->lifecycle_revision + 1,
                'updated_at' => now(),
            ]);

            $this->refreshBindings($locked->refresh());
            $this->activity->recordRequired(CorrelationId::current(), $enabled ? 'connection-relay-enable' : 'connection-relay-disable', 'success');

            return true;
        }, 3);
    }
}
