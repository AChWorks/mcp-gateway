<?php

namespace App\Application\Targets;

use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Connectors\Relay\ConnectionRelay;
use App\Infrastructure\Connectors\SshDirect\SshReverseRoutePolicy;
use App\Infrastructure\Connectors\SshDirect\SshTargetBinding;
use App\Infrastructure\Connectors\SshDirect\SshTargetConfig;
use App\Infrastructure\Connectors\SshDirect\SshTargetVault;
use Illuminate\Database\Eloquent\Builder as TargetQuery;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;

/**
 * Local administrative route evidence, not network liveness or admission.
 * The same bounded SQL predicate drives review and its explanation.
 */
final readonly class TargetRouteAvailability
{
    public function __construct(private SshReverseRoutePolicy $reverse) {}

    /**
     * Extra checks for the Admin route summary and its filters. A private
     * service delegates to an exact SSH binding, independent of the child's
     * transport revision. Scope first, then compare in batches. No decryption,
     * network probes or parent attributes returned to the view.
     *
     * @param  list<string>|TargetQuery<Target>  $scope
     */
    public function forInventory(array|TargetQuery $scope, bool $hasRelays = true, bool $hasMcp = true): Builder
    {
        $bindings = $hasMcp ? DB::table('generic_mcp_target_configs')->whereIn('target_record_id', $scope)
            ->where('transport', '!=', 'https')->get(['target_record_id', 'ssh_target_record_id', 'ssh_binding']) : collect();
        $invalid = [];
        $broken = $hasRelays || $bindings->isNotEmpty() ? ConnectionRelay::unavailablePaths(
            ConnectionRelay::query()->get(['id', 'enabled', 'via_relay_id', 'via_generation'])
        ) : [];

        foreach ($bindings->chunk(200) as $batch) {
            $ids = $batch->pluck('ssh_target_record_id')->unique();
            $parents = Target::query()->whereIn('id', $ids)->where('connector_type', 'ssh_direct')
                ->where('operations_paused', false)->where('connection_state', TargetConnectionState::Connected->value)
                ->whereNotIn('id', $this->unavailable())->get()->keyBy('id');
            $configs = SshTargetConfig::query()->whereIn('target_record_id', $ids)->get()->keyBy('target_record_id');
            $credentials = TargetCredential::query()->targetOwned()->whereIn('target_record_id', $ids)
                ->where('connector_type', 'ssh_direct')->where('purpose', SshTargetVault::PURPOSE)
                ->get(['id', 'target_record_id', 'connector_type', 'purpose', 'authority_revision', 'encrypted_payload'])->keyBy('target_record_id');
            foreach ($batch as $binding) {
                $id = $binding->ssh_target_record_id;
                $parent = $parents->get($id);
                $config = $configs->get($id);
                $credential = $credentials->get($id);
                if (! $parent || ! $config || ! $credential || isset($broken[$parent->relay_record_id])
                    || $binding->ssh_binding !== SshTargetBinding::executionFingerprint($parent, $config, $credential)) {
                    $invalid[] = $binding->target_record_id;
                }
            }
        }

        $query = $this->unavailable();
        if ($broken !== [] || $invalid !== []) {
            $query = DB::table('targets')->select('targets.id')->where(function (Builder $outer) use ($query, $broken, $invalid): void {
                $outer->whereIn('targets.id', $query)->orWhereIn('targets.relay_record_id', array_keys($broken))
                    ->orWhereIn('targets.id', $invalid);
            });
        }

        return $query;
    }

    public function unavailable(): Builder
    {
        $allowed = $this->reverse->approvedRoutes();

        return DB::table('targets')->select('targets.id')->where(function (Builder $query) use ($allowed): void {
            $query->where(function (Builder $relay): void {
                $relay->whereNotNull('targets.relay_record_id')->whereNotExists(
                    DB::table('connection_relays')->selectRaw('1')
                        ->whereColumn('connection_relays.id', 'targets.relay_record_id')->where('enabled', true)
                        ->where(fn (Builder $path) => $path->whereNull('via_relay_id')->orWhereNotNull('via_generation'))
                );
            })->orWhere(function (Builder $reverse) use ($allowed): void {
                $reverse->whereNotNull('targets.reverse_listener_port');
                if ($allowed === null) {
                    return;
                }
                // Exact manual ownership or an active/pending matching managed
                // enrollment. Ordinary initial pending setup is not a failure.
                // HEX compares the identity bytes on SQLite and MariaDB/MySQL,
                // independently of text collation. Target slugs are lowercase
                // by contract; keep their indexed lookup and the port predicate.
                $manual = DB::table('ssh_reverse_managed_enrollments')->selectRaw('1')
                    ->whereColumn('target_id', 'targets.target_id');
                $reverse->whereNot(function (Builder $available) use ($allowed, $manual): void {
                    $available->where(function (Builder $managed) use ($allowed): void {
                        $managed->whereNotIn('targets.target_id', array_keys($allowed))
                            ->whereNotIn('targets.reverse_listener_port', array_column($allowed, 'port'))
                            ->whereExists(DB::table('ssh_reverse_gateway_settings')->selectRaw('1')
                                ->where('id', 1)->where('enabled', true)->where('publication_pending', false))
                            ->whereExists(DB::table('ssh_reverse_managed_enrollments')->selectRaw('1')
                                ->whereRaw('HEX(ssh_reverse_managed_enrollments.target_record_id) = HEX(targets.id)')
                                ->whereColumn('target_id', 'targets.target_id')
                                ->whereColumn('listener_port', 'targets.reverse_listener_port')
                                ->whereRaw('HEX(ssh_reverse_managed_enrollments.tunnel_identity) = HEX(targets.reverse_tunnel_identity)')
                                ->whereNull('revoked_at')->where('publication_pending', false)
                                ->where(function (Builder $state): void {
                                    $state->where('state', 'pending')->orWhere(function (Builder $active): void {
                                        $active->where('state', 'active')->whereNotNull('control_public_key');
                                    });
                                }));
                    });
                    foreach ($allowed as $id => $route) {
                        $available->orWhere(function (Builder $exact) use ($id, $route, $manual): void {
                            $exact->where('targets.target_id', $id)->where('targets.reverse_listener_port', $route['port'])
                                ->whereRaw('HEX(targets.reverse_tunnel_identity) = HEX(?)', [$route['tunnel_identity']])
                                ->whereNotExists(clone $manual);
                        });
                    }
                });
            })->orWhere(function (Builder $missing): void {
                $missing->whereNull('targets.reverse_listener_port')->whereExists(
                    DB::table('ssh_reverse_managed_enrollments')->selectRaw('1')
                        ->whereColumn('target_id', 'targets.target_id')
                        ->where(function (Builder $enrollment): void {
                            $enrollment->where('state', '!=', 'revoked')->orWhereRaw('HEX(ssh_reverse_managed_enrollments.target_record_id) <> HEX(targets.id)');
                        })
                );
            });
        });
    }
}
