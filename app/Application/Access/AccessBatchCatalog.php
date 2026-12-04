<?php

namespace App\Application\Access;

use App\Domain\Access\GatewayPermission;
use App\Domain\Access\TargetScopeMode;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetGroup;
use App\Models\User;
use DomainException;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Illuminate\Support\Facades\DB;

/** Bounded access-administration projections; these describe scope, not action grants. */
final readonly class AccessBatchCatalog
{
    public function __construct(private AccessControl $access) {}

    public function actor(User $actor): User
    {
        return AccessBatchGuard::actor($actor);
    }

    public function subject(AccessBatchContext $context, string $id): TargetGroup|User
    {
        return $context->subjectIsGroup()
            ? TargetGroup::query()->findOrFail($context->subjectId($id))
            : User::query()->findOrFail($context->subjectId($id));
    }

    /** @return array{id:string,name:string,detail:string,type:string,scope_mode:?string,unrestricted:bool,access_enabled:bool} */
    public function subjectData(TargetGroup|User $subject): array
    {
        if ($subject instanceof TargetGroup) {
            return [
                'id' => (string) $subject->getKey(), 'name' => (string) $subject->name,
                'detail' => __('Target group'), 'type' => 'group', 'scope_mode' => null,
                'unrestricted' => false, 'access_enabled' => true,
            ];
        }

        return [
            'id' => (string) $subject->getKey(), 'name' => (string) $subject->name,
            'detail' => (string) $subject->email, 'type' => 'user',
            'scope_mode' => (string) $subject->getRawOriginal('target_scope_mode'),
            'unrestricted' => AccessBatchGuard::isOwner($subject),
            'access_enabled' => (bool) $subject->access_enabled,
        ];
    }

    /** @param array<string,mixed> $filters
     * @param  array<mixed>  $selectedIds
     * @return array<string,mixed>
     */
    public function page(User $actor, string $contextValue, string $subjectId, array $filters = [], array $selectedIds = []): array
    {
        $actor = $this->actor($actor);
        $context = AccessBatchContext::parse($contextValue);
        $subject = $this->subject($context, $subjectId);
        $selected = $context->selection($selectedIds, true);
        $page = filter_var($filters['page'] ?? 1, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        $search = $filters['search'] ?? '';
        $membership = $filters['membership'] ?? 'members';
        $connector = $filters['connector_type'] ?? '';
        if ($page === false || ! is_string($search) || mb_strlen($search) > 160
            || ! is_string($connector) || strlen($connector) > 64
            || ! in_array($membership, ['members', 'available', 'all', 'selected'], true)) {
            throw new DomainException('batch_invalid_selection');
        }
        $search = trim($search);
        $connector = trim($connector);
        $offset = AccessBatchRows::offset($page);
        $selectedMore = false;
        $unavailable = [];
        if ($context->itemsAreTargets()) {
            $query = $this->access->scopeTargets(Target::query(), $actor, GatewayPermission::TargetsView);
            $base = clone $query;
            if ($search !== '') {
                $query->where(static fn (Builder $q) => $q->where('display_name', 'like', '%'.$search.'%')
                    ->orWhere('target_id', 'like', '%'.$search.'%'));
            }
            if ($connector !== '') {
                $query->where('connector_type', $connector);
            }
            if ($membership === 'members' || $membership === 'available') {
                $this->targetMembershipFilter($query, $context, $subject, $membership === 'members');
            }
            if ($membership === 'selected') {
                [$visible, $unavailable, $selectedMore] = $this->selectedPage($base, $search !== '' || $connector !== '' ? $query : null, 'targets.id', $selected, $offset);
                $query->whereIn('targets.id', $visible);
                $offset = 0;
            }
            $rows = $query->orderBy('display_name')->orderBy('target_id')
                ->offset($offset)
                ->limit(AccessBatchContext::PAGE_SIZE + 1)
                ->get(['targets.id', 'targets.target_id', 'targets.display_name', 'targets.connector_type', 'targets.created_by_user_id']);
            $hasMore = $rows->count() > AccessBatchContext::PAGE_SIZE;
            $models = $rows->take(AccessBatchContext::PAGE_SIZE)->values()->all();
            $items = $this->targetRows($context, $subject, $models);
        } elseif ($context === AccessBatchContext::GroupUsers) {
            $query = User::query();
            $base = clone $query;
            if ($search !== '') {
                $query->where(static fn (Builder $q) => $q->where('name', 'like', '%'.$search.'%')
                    ->orWhere('email', 'like', '%'.$search.'%'));
            }
            if ($membership === 'members' || $membership === 'available') {
                $query->whereExists(static fn (QueryBuilder $q) => $q->selectRaw('1')
                    ->from('target_group_users')->whereColumn('target_group_users.user_id', 'users.id')
                    ->where('target_group_id', $subject->getKey()), 'and', $membership === 'available');
            }
            if ($membership === 'selected') {
                [$visible, $unavailable, $selectedMore] = $this->selectedPage($base, $search !== '' ? $query : null, 'id', $selected, $offset);
                $query->whereIn('id', $visible);
                $offset = 0;
            }
            $rows = $query->orderBy('name')->orderBy('id')
                ->offset($offset)
                ->limit(AccessBatchContext::PAGE_SIZE + 1)
                ->get(['id', 'name', 'email', 'role', 'access_enabled', 'target_scope_mode']);
            $hasMore = $rows->count() > AccessBatchContext::PAGE_SIZE;
            $models = $rows->take(AccessBatchContext::PAGE_SIZE)->values();
            $members = DB::table('target_group_users')->where('target_group_id', $subject->getKey())
                ->whereIn('user_id', $models->pluck('id'))->pluck('user_id')->map(static fn ($id): string => (string) $id)->all();
            $items = $models->map(fn (User $user): array => $this->memberRow(
                (string) $user->getKey(), (string) $user->name, (string) $user->email,
                in_array((string) $user->getKey(), $members, true),
                ! AccessBatchGuard::isOwner($user),
                AccessBatchGuard::isOwner($user) ? __('Owners remain unrestricted.') : null,
            ))->all();
        } else {
            $query = TargetGroup::query();
            $base = clone $query;
            if ($search !== '') {
                $query->where('name', 'like', '%'.$search.'%');
            }
            if ($membership === 'members' || $membership === 'available') {
                $query->whereExists(static fn (QueryBuilder $q) => $q->selectRaw('1')
                    ->from('target_group_users')->whereColumn('target_group_users.target_group_id', 'target_groups.id')
                    ->where('user_id', $subject->getKey()), 'and', $membership === 'available');
            }
            if ($membership === 'selected') {
                [$visible, $unavailable, $selectedMore] = $this->selectedPage($base, $search !== '' ? $query : null, 'id', $selected, $offset);
                $query->whereIn('id', $visible);
                $offset = 0;
            }
            $rows = $query->orderBy('name')->orderBy('id')
                ->offset($offset)
                ->limit(AccessBatchContext::PAGE_SIZE + 1)->get(['id', 'name']);
            $hasMore = $rows->count() > AccessBatchContext::PAGE_SIZE;
            $models = $rows->take(AccessBatchContext::PAGE_SIZE)->values();
            $members = DB::table('target_group_users')->where('user_id', $subject->getKey())
                ->whereIn('target_group_id', $models->pluck('id'))->pluck('target_group_id')->all();
            $unrestricted = $subject instanceof User && AccessBatchGuard::isOwner($subject);
            $items = $models->map(fn (TargetGroup $group): array => $this->memberRow(
                (string) $group->getKey(), (string) $group->name, __('Target group'),
                in_array((string) $group->getKey(), $members, true), ! $unrestricted,
                $unrestricted ? __('Owners remain unrestricted.') : null,
            ))->all();
        }

        return [
            'context' => $context->value, 'subject' => $this->subjectData($subject),
            'items' => $items, 'page' => $page, 'per_page' => AccessBatchContext::PAGE_SIZE,
            'has_more' => $membership === 'selected' ? $selectedMore : $hasMore,
            'selected_count' => count($selected), 'unavailable_ids' => $unavailable,
        ];
    }

    /**
     * Selected-only pages use stable explicit identity order and page both
     * visible and missing selections, rather than rendering every missing ID.
     * Only identity projections are collected across the SQL working sets.
     *
     * @template T of Target|User|TargetGroup
     *
     * @param  Builder<T>  $base
     * @param  Builder<T>|null  $filtered
     * @param  list<string>  $selected
     * @return array{list<string>,list<string>,bool}
     */
    private function selectedPage(Builder $base, ?Builder $filtered, string $column, array $selected, int $offset): array
    {
        $size = AccessBatchContext::PAGE_SIZE;
        if ($filtered === null) {
            // Every explicitly selected identity, including a missing one,
            // occupies one slot. Slice first; do not scan the entire basket.
            $page = array_slice($selected, $offset, $size + 1);
            $more = count($page) > $size;
            $page = array_slice($page, 0, $size);
            $existing = $page === [] ? [] : array_fill_keys((clone $base)->whereIn($column, $page)->pluck($column)->all(), true);

            return [
                array_values(array_filter($page, static fn (string $id): bool => isset($existing[$id]))),
                array_values(array_filter($page, static fn (string $id): bool => ! isset($existing[$id]))),
                $more,
            ];
        }

        // With an actual filter, only examine as many bounded identity
        // working sets as needed to obtain this page and one lookahead.
        // Unavailable selections remain visible regardless of the filter.
        $visible = [];
        $unavailable = [];
        $found = 0;
        $total = count($selected);
        for ($cursor = 0; $cursor < $total; $cursor += AccessBatchRows::CHUNK_SIZE) {
            $chunk = array_slice($selected, $cursor, AccessBatchRows::CHUNK_SIZE);
            $existing = array_fill_keys((clone $base)->whereIn($column, $chunk)->pluck($column)->all(), true);
            $matches = array_fill_keys((clone $filtered)->whereIn($column, $chunk)->pluck($column)->all(), true);
            foreach ($chunk as $id) {
                if (isset($existing[$id]) && ! isset($matches[$id])) {
                    continue;
                }
                if ($offset > 0) {
                    $offset--;

                    continue;
                }
                if ($found === $size) {
                    return [$visible, $unavailable, true];
                }
                if (isset($existing[$id])) {
                    $visible[] = $id;
                } else {
                    $unavailable[] = $id;
                }
                $found++;
            }
        }

        return [$visible, $unavailable, false];
    }

    /** @param Builder<Target> $query */
    private function targetMembershipFilter(Builder $query, AccessBatchContext $context, TargetGroup|User $subject, bool $members): void
    {
        if ($context === AccessBatchContext::GroupTargets) {
            $query->whereExists(static fn (QueryBuilder $q) => $q->selectRaw('1')->from('target_group_targets')
                ->whereColumn('target_group_targets.target_record_id', 'targets.id')
                ->where('target_group_id', $subject->getKey()), 'and', ! $members);

            return;
        }
        if (! $subject instanceof User) {
            throw new DomainException('batch_invalid_context');
        }
        if ($subject->getRawOriginal('target_scope_mode') === TargetScopeMode::All->value || AccessBatchGuard::isOwner($subject)) {
            if (! $members) {
                $query->whereRaw('1 = 0');
            }

            return;
        }
        $query->where(function (Builder $q) use ($subject, $members): void {
            if ($members) {
                $q->whereExists(fn (QueryBuilder $sub) => $this->directScopeSubquery($sub, $subject))
                    ->orWhereExists(fn (QueryBuilder $sub) => $this->groupScopeSubquery($sub, $subject));
                if ($subject->self_created_target_access) {
                    $q->orWhere('targets.created_by_user_id', $subject->getKey());
                }
            } else {
                $q->whereNotExists(fn (QueryBuilder $sub) => $this->directScopeSubquery($sub, $subject)->where('allowed', true))
                    ->whereNotExists(fn (QueryBuilder $sub) => $this->groupScopeSubquery($sub, $subject));
                if ($subject->self_created_target_access) {
                    $q->where(static fn (Builder $q) => $q->whereNull('targets.created_by_user_id')
                        ->orWhere('targets.created_by_user_id', '!=', $subject->getKey()));
                }
            }
        });
    }

    private function directScopeSubquery(QueryBuilder $query, User $user): QueryBuilder
    {
        return $query->selectRaw('1')->from('user_target_access')
            ->whereColumn('user_target_access.target_record_id', 'targets.id')->where('user_id', $user->getKey());
    }

    private function groupScopeSubquery(QueryBuilder $query, User $user): QueryBuilder
    {
        return $query->selectRaw('1')->from('target_group_targets as group_targets')
            ->join('target_group_users as group_users', 'group_users.target_group_id', '=', 'group_targets.target_group_id')
            ->whereColumn('group_targets.target_record_id', 'targets.id')->where('group_users.user_id', $user->getKey());
    }

    /** @param list<Target> $targets
     * @return list<array<string,mixed>>
     */
    private function targetRows(AccessBatchContext $context, TargetGroup|User $subject, array $targets): array
    {
        $ids = array_map(static fn (Target $target): string => (string) $target->getKey(), $targets);
        if ($context === AccessBatchContext::GroupTargets) {
            $members = DB::table('target_group_targets')->where('target_group_id', $subject->getKey())
                ->whereIn('target_record_id', $ids)->pluck('target_record_id')->all();

            return array_map(fn (Target $target): array => [
                ...$this->memberRow((string) $target->getKey(), (string) $target->display_name, (string) $target->target_id,
                    in_array((string) $target->getKey(), $members, true)),
                'connector_type' => (string) $target->connector_type, 'target_id' => (string) $target->target_id,
            ], $targets);
        }
        if (! $subject instanceof User) {
            throw new DomainException('batch_invalid_context');
        }
        $rules = DB::table('user_target_access')->where('user_id', $subject->getKey())
            ->whereIn('target_record_id', $ids)->pluck('allowed', 'target_record_id');
        $denials = DB::table('user_target_permission_denials')->where('user_id', $subject->getKey())
            ->whereIn('target_record_id', $ids)->selectRaw('target_record_id, COUNT(*) as aggregate')
            ->groupBy('target_record_id')->pluck('aggregate', 'target_record_id');
        $groups = DB::table('target_group_targets as gt')
            ->join('target_group_users as gu', 'gu.target_group_id', '=', 'gt.target_group_id')
            ->where('gu.user_id', $subject->getKey())->whereIn('gt.target_record_id', $ids)
            ->selectRaw('gt.target_record_id, COUNT(*) as aggregate')
            ->groupBy('gt.target_record_id')->pluck('aggregate', 'target_record_id');
        $unrestricted = AccessBatchGuard::isOwner($subject);
        $all = $subject->getRawOriginal('target_scope_mode') === TargetScopeMode::All->value || $unrestricted;

        return array_map(function (Target $target) use ($rules, $denials, $groups, $subject, $unrestricted, $all): array {
            $id = (string) $target->getKey();
            $allowed = $rules->get($id);
            $rule = $allowed === null ? 'inherit' : ((bool) $allowed ? 'allow' : 'deny');
            $groupCount = (int) $groups->get($id, 0);
            $creatorSource = (bool) $subject->self_created_target_access
                && $target->created_by_user_id !== null
                && (string) $target->created_by_user_id === (string) $subject->getKey();
            $path = match (true) {
                $unrestricted => __('Owner recovery scope'),
                $rule === 'deny' => __('Explicitly blocked'),
                $all => __('All Targets scope'),
                $rule === 'allow' => __('Direct rule'),
                $groupCount > 0 => __('Group membership (:count)', ['count' => $groupCount]),
                $creatorSource => __('Self-created Target access'),
                default => __('Not assigned'),
            };

            return [
                ...$this->memberRow($id, (string) $target->display_name, (string) $target->target_id,
                    $rule !== 'inherit' || $all || $groupCount > 0 || $creatorSource, ! $unrestricted,
                    $unrestricted ? __('Owners remain unrestricted.') : null),
                'target_id' => (string) $target->target_id, 'connector_type' => (string) $target->connector_type,
                'access_rule' => $rule, 'scope_path' => $path, 'restriction_count' => (int) $denials->get($id, 0),
            ];
        }, $targets);
    }

    /** @return array<string,mixed> */
    private function memberRow(string $id, string $label, string $detail, bool $member, bool $eligible = true, ?string $reason = null): array
    {
        return [
            'id' => $id, 'label' => $label, 'detail' => $detail, 'connector_type' => null,
            'member' => $member, 'access_rule' => null, 'scope_path' => null, 'restriction_count' => 0,
            'eligible' => $eligible, 'unavailable_reason' => $reason, 'target_id' => null,
        ];
    }
}
