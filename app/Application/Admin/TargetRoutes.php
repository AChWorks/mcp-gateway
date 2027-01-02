<?php

namespace App\Application\Admin;

use App\Application\Access\AccessControl;
use App\Application\Targets\TargetInventory;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\Relay\ConnectionRelay;
use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;

/** Build a path only for the already authorized page. Never load tunnel keys or configurations. */
final readonly class TargetRoutes
{
    public function __construct(private AccessControl $access) {}

    /** @param list<Target> $targets
     * @return array<string,array<string,mixed>>
     */
    public function present(User $user, array $targets): array
    {
        $items = collect($targets);
        $endpoints = [];
        foreach (TargetInventory::ADMIN_ENDPOINTS as $type => [$table,$column]) {
            $ids = $items->where('connector_type', $type)->pluck('id');
            if ($ids->isNotEmpty()) {
                $endpoints += DB::table($table)->whereIn('target_record_id', $ids)->pluck($column, 'target_record_id')->all();
            }
        }
        $reverse = $items->whereNotNull('reverse_listener_port')->pluck('id');
        $managed = $reverse->isEmpty() ? collect() : DB::table('ssh_reverse_managed_enrollments')
            ->whereIn('target_record_id', $reverse)->get(['target_record_id', 'target_id', 'listener_port', 'tunnel_identity', 'state'])->keyBy('target_record_id');
        $mcp = $items->where('connector_type', 'generic_mcp')->pluck('id');
        $private = $mcp->isEmpty() ? collect() : DB::table('generic_mcp_target_configs')->whereIn('target_record_id', $mcp)
            ->where('transport', '!=', 'https')->pluck('transport', 'target_record_id');
        $routed = $items->whereNotNull('relay_record_id');
        if ($routed->isNotEmpty() && ! Gate::allows(GatewayPermission::SecurityManage->value)) {
            $allowed = $this->access->scopeTargets(Target::query(), $user, GatewayPermission::TargetsConfigure)
                ->whereIn('id', $routed->pluck('id'))->pluck('id');
            $routed = $routed->whereIn('id', $allowed);
        }
        // One query per depth, even when many Targets share an upstream.
        $relays = [];
        $pending = $routed->pluck('relay_record_id')->unique()->all();
        while ($pending !== []) {
            $batch = ConnectionRelay::query()->whereIn('id', $pending)
                ->get(['id', 'via_relay_id', 'display_name', 'protocol', 'enabled', 'via_generation']);
            $pending = [];
            foreach ($batch as $relay) {
                $relays[$relay->id] = $relay;
                if ($relay->via_relay_id && ! isset($relays[$relay->via_relay_id])) {
                    $pending[$relay->via_relay_id] = $relay->via_relay_id;
                }
            }
        }

        $result = [];
        $visible = $routed->keyBy('id');
        foreach ($items as $target) {
            $kind = $private->has($target->id) ? 'private' : $target->transportKind();
            $label = match ($kind) {
                'relay' => __('Relay'), 'reverse' => __('Reverse SSH'),
                'private' => __('Private MCP via SSH'), default => __('Direct'),
            };
            $chain = [];
            $via = null;
            $mode = null;
            $incomplete = false;
            if ($kind === 'relay' && $visible->has($target->id)) {
                $id = $target->relay_record_id;
                while ($id !== null) {
                    if (isset($chain[$id]) || ! isset($relays[$id])) {
                        $incomplete = true;
                        break;
                    }
                    $hop = $relays[$id];
                    $chain[$id] = $hop;
                    $via ??= $hop;
                    $id = $hop->via_relay_id;
                }
                $chain = array_reverse(array_values($chain));
            } elseif ($kind === 'reverse') {
                $record = $managed->get($target->id);
                $mode = $record && $record->target_id === $target->target_id
                    && (int) $record->listener_port === (int) $target->reverse_listener_port
                    && $record->tunnel_identity === $target->reverse_tunnel_identity
                    ? __('Managed').' · '.__(ucfirst($record->state)) : ($record ? __('Unmatched enrollment') : __('Manual'));
            }
            $endpoint = $endpoints[$target->id] ?? null;
            $result[$target->target_id] = ['endpoint' => $endpoint] + compact('kind', 'label', 'chain', 'via', 'mode', 'incomplete');
        }

        return $result;
    }
}
