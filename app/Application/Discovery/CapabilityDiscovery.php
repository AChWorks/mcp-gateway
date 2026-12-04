<?php

namespace App\Application\Discovery;

use App\Application\Access\AccessControl;
use App\Application\Access\OperationAdmission;
use App\Application\Access\VerifiedExecutionContext;
use App\Application\Targets\TargetInventory;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\DiscoveryProfile;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Models\User;
use Closure;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\DB;
use InvalidArgumentException;

/**
 * One live, resumable traversal over the current principal's registered Targets.
 * One provider page per remote step; empty matches are not end-of-catalog.
 * The existing connector services own every outbound request and executor.
 */
final readonly class CapabilityDiscovery
{
    public function __construct(
        private AccessControl $access,
        private OperationAdmission $admission,
        private TargetInventory $inventory,
        private DiscoveryProfiles $profiles,
        private CapabilityCatalog $catalog,
    ) {}

    /**
     * @return array<string,mixed>
     */
    public function discover(User $user, string $view = 'index', ?string $query = null,
        ?string $targetId = null, ?string $connector = null, ?string $profileId = null,
        ?string $groupId = null, ?string $category = null, ?string $cursor = null, int $limit = 20): array
    {
        $context = $this->admission->capture($user);
        $actor = $this->actor($context, $user);
        if ($actor === null) {
            return $this->failure('forbidden');
        }
        if (! in_array($view, ['index', 'targets', 'operations'], true)
            || $limit < 1 || $limit > TargetInventory::MCP_MAX_LIMIT
            || ($connector !== null && ! isset($this->catalog->providers()[$connector]))) {
            return $this->failure('invalid_input');
        }
        $profile = $profileId === null ? null : $this->profiles->visible($actor)->whereKey($profileId)->first();
        if ($profileId !== null && $profile === null) {
            return $this->failure('profile_unavailable');
        }
        if ($groupId !== null && ! $this->profiles->visibleGroups($actor)->whereKey($groupId)->exists()) {
            return $this->failure('group_unavailable');
        }
        $scope = ['view' => $view, 'query' => $query, 'target_id' => $targetId, 'connector_type' => $connector,
            'profile_id' => $profileId, 'group_id' => $groupId, 'category' => $category, 'limit' => $limit];
        $binding = DiscoveryCursor::binding($context, $scope, $profile?->revision);
        $position = $cursor === null ? [] : DiscoveryCursor::decode($cursor, $binding);
        if ($position === null) {
            return $this->failure('cursor_restart_required');
        }
        try {
            $targets = $this->targets($actor, $scope, $profile);
        } catch (InvalidArgumentException) {
            return $this->failure('invalid_input');
        }

        if ($view === 'index') {
            return $this->index($actor, $targets, $scope, $binding, $position);
        }
        if ($view === 'targets') {
            $rows = $targets->where('target_id', '>', $position['after'] ?? '')
                ->orderBy('target_id')->limit($limit + 1)->get();
            $items = $rows->take($limit)->map($this->targetSummary(...))->values()->all();
            $next = $rows->count() > $limit ? DiscoveryCursor::encode($binding,
                ['after' => $rows[$limit - 1]->target_id]) : null;

            return ['ok' => true, 'scope' => $scope, 'targets' => $items, 'next_cursor' => $next,
                'catalog_io' => 'none', 'live' => true];
        }

        // Continuations of a provider page bind the immutable Target record,
        // not just its public slug (which could be removed and registered anew).
        $active = $position['active'] ?? null;
        if (is_array($active)) {
            $target = (clone $targets)->whereKey($active['id'])->first();
            if ($target === null) {
                return $this->failure('cursor_restart_required');
            }
        } else {
            $target = (clone $targets)->where('target_id', '>', $position['after'] ?? '')
                ->orderBy('target_id')->first();
        }
        if ($target === null && $targetId !== null && $position === []) {
            return $this->failure('target_not_found');
        }
        if ($target === null) {
            return ['ok' => true, 'scope' => $scope, 'items' => [], 'coverage' => [],
                'next_cursor' => null, 'traversal_complete' => true,
                'coverage_complete' => ! ($position['incomplete'] ?? false), 'live' => true,
                'snapshot' => false, 'execution_permission' => 'not_evaluated'];
        }
        $provider = $this->catalog->forTarget($target);
        if ($provider === null) {
            return $this->failure('catalog_unavailable');
        }
        $fingerprint = $this->catalog->fingerprint($actor, $target, $provider);
        if (is_array($active) && ! hash_equals($active['fingerprint'], $fingerprint)) {
            return $this->failure('cursor_restart_required');
        }
        $guard = $this->guard($context, $user, $target, $provider, $scope, $profile, $fingerprint);
        if (! $this->check($guard)) {
            return $this->failure('cursor_restart_required');
        }
        $pageCursor = $active['cursor'] ?? null;
        $matchesFilters = static fn (array $entry): bool => CapabilityEntry::matches($entry, $scope['query'], $scope['category'])
            && CapabilityEntry::matches($entry, $profile?->selection['query'] ?? null, $profile?->selection['category'] ?? null);
        $hasFilters = ($scope['query'] !== null && $scope['query'] !== '')
            || $scope['category'] !== null
            || ! in_array($profile?->selection['query'] ?? null, [null, ''], true)
            || ($profile?->selection['category'] ?? null) !== null;
        $page = $provider->page($actor, $target, $pageCursor, $limit, $guard, $hasFilters ? $matchesFilters : null);
        // Never disclose a result obtained for authority which disappeared
        // during a remote response or the provider's own refresh operation.
        if (! $this->check($guard)) {
            return $this->failure('cursor_restart_required');
        }
        $matches = array_values(array_filter($page->items, $matchesFilters));
        $offset = $active['offset'] ?? 0;
        $pageHash = hash('sha256', json_encode([$matches, $page->next, $page->complete, $page->status], JSON_THROW_ON_ERROR));
        if ($offset > 0 && ($active['page_hash'] ?? null) !== $pageHash) {
            return $this->failure('cursor_restart_required');
        }
        $items = array_map(fn (array $entry): array => [
            'target_id' => $target->target_id, 'connector_type' => $target->connector_type, ...$entry,
        ], array_slice($matches, $offset, $limit));
        $targetIncomplete = ($active['incomplete'] ?? false) || ! $page->complete;
        $incomplete = ($position['incomplete'] ?? false) || $targetIncomplete;
        $coverage = ['target_id' => $target->target_id, 'connector_type' => $target->connector_type,
            'status' => $page->status, 'page_complete' => $page->complete,
            'connection_state' => $this->targetSummary($target)['connection_state'],
            'operations_paused' => (bool) $target->operations_paused,
            'provider_has_more' => $page->next !== null, 'evidence' => $page->evidence];
        $nextPosition = null;
        $continuing = ['id' => (string) $target->getKey(), 'fingerprint' => $fingerprint,
            'cursor' => $pageCursor, 'cycle' => $active['cycle'] ?? [], 'incomplete' => $targetIncomplete];
        if ($offset + $limit < count($matches)) {
            // Generic MCP controls its own page size. Keep only a digest and
            // offset, then re-read and verify the exact page on continuation.
            $nextPosition = ['active' => [...$continuing, 'offset' => $offset + $limit, 'page_hash' => $pageHash]];
        } elseif ($page->next !== null) {
            $cycle = DiscoveryCursor::advance($pageCursor, $page->next, $continuing['cycle']);
            if ($cycle === null) {
                $coverage['status'] = 'catalog_cursor_cycle';
                $coverage['page_complete'] = false;
                $targetIncomplete = true;
                $incomplete = true;
            } else {
                $nextPosition = ['active' => [...$continuing, 'cursor' => $page->next, 'cycle' => $cycle, 'offset' => 0]];
            }
        }
        if ($nextPosition === null && (clone $targets)->where('target_id', '>', $target->target_id)->exists()) {
            $nextPosition = ['after' => $target->target_id];
        }
        $next = $nextPosition === null ? null : DiscoveryCursor::encode($binding, [...$nextPosition, 'incomplete' => $incomplete]);
        $coverage['target_range_complete'] = ! $targetIncomplete && ($nextPosition === null || ! isset($nextPosition['active']));

        return ['ok' => true, 'scope' => $scope, 'items' => $items, 'coverage' => [$coverage],
            'next_cursor' => $next, 'traversal_complete' => $next === null,
            'coverage_complete' => $next === null && ! $incomplete, 'live' => true,
            'snapshot' => false, 'execution_permission' => 'not_evaluated'];
    }

    /** @param array<string,mixed> $identity
     * @return array<string,mixed>
     */
    public function detail(User $user, string $targetId, array $identity): array
    {
        $context = $this->admission->capture($user);
        $actor = $this->actor($context, $user);
        if ($actor === null) {
            return $this->failure('forbidden');
        }
        $scope = ['view' => 'operations', 'query' => null, 'target_id' => $targetId, 'connector_type' => null, 'group_id' => null];
        $target = $this->targets($actor, $scope, null)->first();
        $provider = $target === null ? null : $this->catalog->forTarget($target);
        if ($target === null || $provider === null) {
            return $this->failure('target_not_found');
        }
        $fingerprint = $this->catalog->fingerprint($actor, $target, $provider);
        $guard = $this->guard($context, $user, $target, $provider, $scope, null, $fingerprint);
        if (! $this->check($guard)) {
            return $this->failure('target_not_found');
        }
        $result = $provider->detail($actor, $target, $identity, $guard);
        if (! $this->check($guard)) {
            return $this->failure('target_changed');
        }

        return [...$result, 'target_id' => $target->target_id, 'connector_type' => $target->connector_type,
            'execution_permission' => 'not_evaluated', 'live' => true,
            'connection_state' => $this->targetSummary($target)['connection_state'],
            'operations_paused' => (bool) $target->operations_paused];
    }

    /** @phpstan-impure Current authority deliberately is not memoized across remote I/O. */
    private function check(Closure $guard): bool
    {
        return $guard();
    }

    private function actor(VerifiedExecutionContext $context, User $user): ?User
    {
        $actor = $this->admission->currentActor($context, $user, $context->channel === 'mcp');

        return $actor !== null && $this->access->allows($actor, GatewayPermission::TargetsView) ? $actor : null;
    }

    /** @param array<string,mixed> $scope
     * @return Builder<Target>
     */
    private function targets(User $actor, array $scope, ?DiscoveryProfile $profile): Builder
    {
        $query = $this->inventory->discoveryQuery($actor, $scope['view'] === 'operations' ? null : $scope['query'], $scope['connector_type']);
        $this->catalog->scope($query, $actor, $scope['connector_type']);
        if ($scope['target_id'] !== null) {
            $query->where('target_id', $scope['target_id']);
        }
        if ($scope['group_id'] !== null) {
            $query->whereIn('targets.id', DB::table('target_group_targets')->where('target_group_id', $scope['group_id'])->select('target_record_id'));
        }
        if ($profile !== null) {
            $this->profiles->narrow($query, $profile);
        }

        return $query;
    }

    /** @param array<string,mixed> $scope
     * @return Closure():bool
     */
    private function guard(VerifiedExecutionContext $context, User $user, Target $target, CapabilityProvider $provider,
        array $scope, ?DiscoveryProfile $profile, string $fingerprint): Closure
    {
        return function () use ($context, $user, $target, $provider, $scope, $profile, $fingerprint): bool {
            $actor = $this->actor($context, $user);
            if ($actor === null) {
                return false;
            }
            $freshProfile = $profile === null ? null : $this->profiles->visible($actor)->whereKey($profile->id)->first();
            if ($profile !== null && $freshProfile?->revision !== $profile->revision) {
                return false;
            }
            if ($scope['group_id'] !== null && ! $this->profiles->visibleGroups($actor)->whereKey($scope['group_id'])->exists()) {
                return false;
            }
            // One exact record and existing per-Target rights, with the
            // current profile/group selection and provider binding.
            $fresh = $this->targets($actor, $scope, $freshProfile)->whereKey($target->getKey())->first();

            return $fresh !== null && hash_equals($fingerprint, $this->catalog->fingerprint($actor, $fresh, $provider));
        };
    }

    /** @return array<string,mixed> */
    private function targetSummary(Target $target): array
    {
        return ['target_id' => $target->target_id, 'display_name' => $target->display_name,
            'connector_type' => $target->connector_type, 'connection_state' => $target->getAttribute('connection_state') instanceof TargetConnectionState ? $target->getAttribute('connection_state')->value : 'error',
            'operations_paused' => (bool) $target->operations_paused, 'catalog_status' => 'not_scanned'];
    }

    /** @param Builder<Target> $targets
     * @param  array<string,mixed>  $scope
     * @param  array<string,mixed>  $position
     * @return array<string,mixed>
     */
    private function index(User $actor, Builder $targets, array $scope, string $binding, array $position): array
    {
        $limit = $scope['limit'];
        $counts = (clone $targets)->selectRaw('connector_type, count(*) as total')->groupBy('connector_type')->pluck('total', 'connector_type')->all();
        $profiles = ($position['profiles_done'] ?? false) ? collect() : $this->profiles->visible($actor)
            ->where('id', '>', $position['profile_after'] ?? '')->orderBy('id')->limit($limit + 1)->get();
        $groups = ($position['groups_done'] ?? false) ? collect() : $this->profiles->visibleGroups($actor)
            ->where('id', '>', $position['group_after'] ?? '')->orderBy('id')->limit($limit + 1)->get();
        $moreProfiles = $profiles->count() > $limit;
        $moreGroups = $groups->count() > $limit;
        $next = ! $moreProfiles && ! $moreGroups ? null : DiscoveryCursor::encode($binding, [
            'profiles_done' => ! $moreProfiles, 'groups_done' => ! $moreGroups,
            'profile_after' => $moreProfiles ? $profiles[$limit - 1]->id : null,
            'group_after' => $moreGroups ? $groups[$limit - 1]->id : null,
        ]);

        return ['ok' => true, 'scope' => $scope, 'connectors' => $counts, 'profiles' => $profiles->take($limit)
            ->map($this->profiles->summary(...))->values()->all(), 'groups' => $groups->take($limit)
            ->map(static fn ($group) => ['id' => $group->id, 'name' => $group->name])->values()->all(),
            'next_cursor' => $next, 'catalog_io' => 'none', 'live' => true, 'default_profile' => 'all_accessible'];
    }

    /** @return array<string,mixed> */
    private function failure(string $error): array
    {
        return ['ok' => false, 'error' => $error, 'next_cursor' => null,
            'coverage_complete' => false, 'restart_required' => $error === 'cursor_restart_required'];
    }
}
