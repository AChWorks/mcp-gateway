<?php

namespace App\Application\Targets;

use App\Application\Access\AccessControl;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Infrastructure\Connectors\SshDirect\SshTargetConfig;
use App\Models\User;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use InvalidArgumentException;

final class TargetInventory
{
    public function __construct(
        private readonly AccessControl $access,
        private readonly TargetConnectorRegistry $connectors,
        private readonly TargetReview $review,
        private readonly TargetRouteAvailability $availability,
    ) {}

    public const ADMIN_PAGE_SIZE = 50;

    public const MCP_DEFAULT_LIMIT = 100;

    public const MCP_MAX_LIMIT = 100;

    public const ADMIN_ENDPOINTS = [
        'wp_ai_bridge' => ['wp_ai_bridge_target_configs', 'base_url'],
        'generic_rest' => ['generic_rest_target_configs', 'base_url'],
        'arvancloud' => ['arvan_api_target_configs', 'base_url'],
        'generic_mcp' => ['generic_mcp_target_configs', 'endpoint_url'],
    ];

    // Never select pinned host keys or credential payloads in lists.
    private const SSH_COLUMNS = [
        'sshc.host as ssh_cfg_host',
        'sshc.port as ssh_cfg_port',
        'sshc.username as ssh_cfg_username',
        'sshc.observed_peer_ip as ssh_cfg_peer',
        'sshc.observed_at as ssh_cfg_observed',
        'targets.relay_record_id',
        'targets.reverse_listener_port',
        'targets.reverse_tunnel_identity',
    ];

    /**
     * @return array{items:list<Target>,page:int,per_page:int,has_more:bool,total:?int}
     */
    public function adminPage(
        User $user,
        int $page = 1,
        ?string $search = null,
        ?string $connectionState = null,
        ?string $connectorType = null,
        bool $needsReview = false,
        ?string $route = null, ?string $check = null, ?int $pageSize = null,
    ): array {
        $page = max(1, $page);
        $search = $this->search($search);
        $connectionState = $this->connectionState($connectionState);
        $connectorType = $this->connectorType($connectorType);

        $query = $this->access->scopeTargets(
            Target::query()->select([
                'id',
                'target_id',
                'display_name',
            ]),
            $user,
            GatewayPermission::TargetsView,
        );

        $this->applyFilters($query, $search, $connectionState, $connectorType, $user);
        if ($route !== null) {
            $private = DB::table('generic_mcp_target_configs')->where('transport', '!=', 'https')->select('target_record_id');
            match ($route) {
                default => throw new InvalidArgumentException('Unknown route filter.'),
                'relay' => $query->whereNotNull('relay_record_id'),
                'reverse' => $query->whereNotNull('reverse_listener_port'),
                'private' => $query->whereIn('id', $private),
                'direct' => $query->whereNull('relay_record_id')->whereNull('reverse_listener_port')->whereNotIn('id', $private),
            };
        }
        if ($check !== null) {
            $unavailable = $this->availability->forInventory((clone $query)->select('targets.id'));
        }
        if ($check === 'unavailable') {
            $query->whereIn('targets.id', $unavailable);
        } elseif ($check !== null) {
            $query->whereNotIn('targets.id', $unavailable);
            $current = TargetCheckEvidence::currentObservations()
                ->where(fn ($slot) => $slot->where('kind', '!=', TargetCheckEvidence::REST_AUTH)
                    ->orWhereIn('target_record_id', DB::table('generic_rest_target_configs')->select('target_record_id')
                        ->where('auth_mode', '!=', 'user_oauth')->whereNotNull('probe_path')))
                ->where(fn ($slot) => $slot->where('kind', '!=', TargetCheckEvidence::ARVAN_AUTH)
                    ->orWhereIn('target_record_id', DB::table('arvan_api_target_configs')->select('target_record_id')->whereNotNull('probe_path')));
            match ($check) {
                default => throw new InvalidArgumentException('Unknown check filter.'),
                'failed' => $query->whereExists($current->whereNotNull('error_code')),
                'verified' => $query->whereNotExists((clone $current)->whereNotNull('error_code'))->whereExists($current),
                'unverified' => $query->whereNotExists($current),
            };
        }
        if ($needsReview) {
            $this->review->apply($query);
        }

        $perPage = $pageSize ?? self::ADMIN_PAGE_SIZE;
        $total = $pageSize !== null ? (clone $query)->count() : null;
        if ($total !== null) {
            $page = min($page, max(1, (int) ceil($total / $perPage)));
        }
        $rows = $query
            ->orderBy('display_name')
            ->orderBy('target_id')
            ->offset(($page - 1) * $perPage)
            ->limit($perPage + 1)
            ->get();
        $hasMore = $rows->count() > $perPage;
        $pageRows = $rows->take($perPage)->values();

        if ($pageRows->isEmpty()) {
            $items = [];
        } else {
            $detailQuery = Target::query()
                ->leftJoin('ssh_direct_target_configs as sshc', 'sshc.target_record_id', '=', 'targets.id')
                ->select([
                    'targets.id',
                    'targets.target_id',
                    'targets.display_name',
                    'targets.created_by_user_id',
                    'targets.connector_type',
                    'targets.connection_state',
                    'targets.operations_paused',
                    'targets.transport_revision',
                    'targets.last_error_code',
                    'targets.last_tested_at',
                    'targets.connected_at',
                    'targets.last_success_at',
                    'targets.last_failure_at',
                    'targets.last_failure_code',
                    ...self::SSH_COLUMNS,
                ]);
            $targetsById = $this->access
                ->scopeTargets($detailQuery, $user, GatewayPermission::TargetsView)
                ->whereIn('targets.id', $pageRows->pluck('id')->all())
                ->get()
                ->keyBy('id');

            $items = $pageRows
                ->map(static fn (Target $row): ?Target => $targetsById->get($row->id))
                ->filter(static fn (?Target $target): bool => $target instanceof Target)
                ->values()
                ->all();
            $this->bindProjectedSshConfig($items);
        }

        return [
            'items' => $items,
            'page' => $page, 'total' => $total,
            'per_page' => $perPage,
            'has_more' => $hasMore,
        ];
    }

    /**
     * @return array{items:list<Target>,limit:int,has_more:bool,next_cursor:?string}
     */
    public function mcpPage(
        User $user,
        ?string $cursor = null,
        int $limit = self::MCP_DEFAULT_LIMIT,
        ?string $search = null,
        ?string $connectionState = null,
        ?string $connectorType = null,
    ): array {
        if ($limit < 1 || $limit > self::MCP_MAX_LIMIT) {
            throw new InvalidArgumentException(sprintf(
                'limit must be between 1 and %d.',
                self::MCP_MAX_LIMIT,
            ));
        }

        $cursor = $this->cursor($cursor);
        $search = $this->search($search);
        $connectionState = $this->connectionState($connectionState);
        $connectorType = $this->connectorType($connectorType);

        $query = $this->access->scopeTargets(
            Target::query()
                ->leftJoin('ssh_direct_target_configs as sshc', 'sshc.target_record_id', '=', 'targets.id')
                ->select([
                    'targets.id',
                    'targets.target_id',
                    'targets.display_name',
                    'targets.ai_guidance',
                    'targets.connector_type',
                    'targets.connection_state',
                    'targets.operations_paused',
                    'targets.transport_revision',
                    'targets.last_tested_at',
                    'targets.last_error_code',
                    ...self::SSH_COLUMNS,
                ]),
            $user,
            GatewayPermission::TargetsView,
        );

        $this->applyFilters($query, $search, $connectionState, $connectorType);

        if ($cursor !== null) {
            $query->where('target_id', '>', $cursor);
        }

        $rows = $query
            ->orderBy('target_id')
            ->limit($limit + 1)
            ->get();
        $items = $rows->take($limit)->values();
        $this->bindProjectedSshConfig($items->all());
        $hasMore = $rows->count() > $limit;
        $last = $items->last();

        return [
            'items' => $items->all(),
            'limit' => $limit,
            'has_more' => $hasMore,
            'next_cursor' => $hasMore && $last instanceof Target ? $last->target_id : null,
        ];
    }

    /** @return list<string> */
    private function matchingRelays(string $search): array
    {
        $matches = DB::table('connection_relays')->where('display_name', 'like', '%'.$search.'%')->pluck('id')->all();
        $next = $matches;
        while ($next !== []) {
            $next = array_values(array_diff(DB::table('connection_relays')->whereIn('via_relay_id', $next)->pluck('id')->all(), $matches));
            array_push($matches, ...$next);
        }

        return $matches;
    }

    /** @return Builder<Target> A local, current-principal-scoped discovery query, without remote I/O. */
    public function discoveryQuery(User $user, ?string $search = null, ?string $connectorType = null): Builder
    {
        $query = $this->access->scopeTargets(Target::query(), $user, GatewayPermission::TargetsView);
        $this->applyFilters($query, $this->search($search), null, $this->connectorType($connectorType));

        return $query;
    }

    /** @param Builder<Target> $query */
    private function applyFilters(Builder $query, ?string $search, ?string $connectionState, ?string $connectorType, ?User $admin = null): void
    {
        if ($search !== null) {
            [$lookupHost, $lookupPort, $lookupUsername] = $this->sshLookup($search);
            $query->where(function (Builder $query) use ($search, $lookupHost, $lookupPort, $lookupUsername, $admin): void {
                if ($admin !== null) {
                    foreach (self::ADMIN_ENDPOINTS as [$table,$column]) {
                        $query->orWhereIn('targets.id', DB::table($table)->select('target_record_id')->where($column, 'like', '%'.$search.'%'));
                    }
                    $query->orWhere(function (Builder $paths) use ($admin, $search): void {
                        if (! Gate::allows(GatewayPermission::SecurityManage->value)) {
                            $paths->whereIn('targets.id', $this->access->scopeTargets(Target::query(), $admin, GatewayPermission::TargetsConfigure)->select('id'));
                        }
                        $paths->whereIn('relay_record_id', $this->matchingRelays($search));
                    });
                }
                $query
                    ->orWhere('display_name', 'like', '%'.$search.'%')
                    ->orWhere('target_id', 'like', '%'.$search.'%')
                    // An authorized local lookup, no DNS/network/credential access.
                    // Same-IP accounts remain distinct and require explicit target_id.
                    ->orWhereHas('sshConfig', static function (Builder $ssh) use ($lookupHost, $lookupPort, $lookupUsername): void {
                        $ssh->where(static function (Builder $addresses) use ($lookupHost): void {
                            $addresses->where('host', $lookupHost)->orWhere(static function (Builder $observed) use ($lookupHost): void {
                                $observed->where('observed_peer_ip', $lookupHost)
                                    ->where(static fn (Builder $current) => $current
                                        ->where('targets.transport_revision', 0)->orWhereNotNull('targets.last_tested_at'));
                            });
                        });
                        if ($lookupPort !== null) {
                            $ssh->where('port', $lookupPort);
                        }
                        if ($lookupUsername !== null) {
                            $ssh->where('username', $lookupUsername);
                        }
                    });
            });
        }

        if ($connectionState !== null) {
            $query->where('connection_state', $connectionState);
        }
        if ($connectorType !== null) {
            $query->where('connector_type', $connectorType);
        }
    }

    /**
     * Normalize local SSH host/IP/optional port and account search only.
     * A search term never selects the remote target for an action.
     *
     * @return array{string,?int,?string}
     */
    private function sshLookup(string $search): array
    {
        $host = strtolower($search);
        $username = null;
        if (str_contains($host, '@')) {
            [$username, $host] = explode('@', $host, 2);
        }

        $port = null;
        if (preg_match('/^\[([^\]]+)\]:(\d{1,5})$/D', $host, $matches) === 1
            || preg_match('/^([^:]+):(\d{1,5})$/D', $host, $matches) === 1) {
            $host = $matches[1];
            $port = (int) $matches[2];
            if ($port < 1 || $port > 65535) {
                return ['', null, null];
            }
        } elseif (preg_match('/^\[([^\]]+)\]$/D', $host, $matches) === 1) {
            $host = $matches[1];
        }

        $ip = @inet_pton($host);
        if ($ip !== false) {
            $host = (string) inet_ntop($ip);
        }

        return [$host, $port, $username];
    }

    /**
     * Hydrate a read-only SSH presentation relation from a unique indexed
     * left join. Inventory never fetches sensitive pin/credential material.
     *
     * @param  list<Target>  $targets
     */
    private function bindProjectedSshConfig(array $targets): void
    {
        foreach ($targets as $target) {
            $host = $target->getAttribute('ssh_cfg_host');
            $config = null;
            if (is_string($host) && $host !== '') {
                $config = new SshTargetConfig;
                $config->forceFill([
                    'host' => $host,
                    'port' => $target->getAttribute('ssh_cfg_port'),
                    'username' => $target->getAttribute('ssh_cfg_username'),
                    'observed_peer_ip' => $target->getAttribute('ssh_cfg_peer'),
                    'observed_at' => $target->getAttribute('ssh_cfg_observed'),
                ]);
            }
            $target->setRelation('sshConfig', $config);
            foreach (['ssh_cfg_host', 'ssh_cfg_port', 'ssh_cfg_username', 'ssh_cfg_peer', 'ssh_cfg_observed'] as $column) {
                $target->offsetUnset($column);
            }
        }
    }

    private function cursor(?string $value): ?string
    {
        $value = $this->nullableTrim($value);

        if ($value !== null && mb_strlen($value) > 64) {
            throw new InvalidArgumentException('cursor exceeds the supported target ID length.');
        }

        return $value;
    }

    private function search(?string $value): ?string
    {
        $value = $this->nullableTrim($value);

        if ($value !== null && mb_strlen($value) > 160) {
            throw new InvalidArgumentException('search exceeds the supported length.');
        }

        return $value;
    }

    private function connectionState(?string $value): ?string
    {
        $value = $this->nullableTrim($value);

        if ($value !== null && TargetConnectionState::tryFrom($value) === null) {
            throw new InvalidArgumentException('connection_state is not supported.');
        }

        return $value;
    }

    private function connectorType(?string $value): ?string
    {
        $value = $this->nullableTrim($value);
        if ($value !== null && ! in_array($value, $this->connectors->types(), true)) {
            throw new InvalidArgumentException('connector_type is not supported.');
        }

        return $value;
    }

    private function nullableTrim(?string $value): ?string
    {
        if ($value === null) {
            return null;
        }

        $value = trim($value);

        return $value === '' ? null : $value;
    }
}
