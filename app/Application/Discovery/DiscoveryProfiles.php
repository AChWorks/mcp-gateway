<?php

namespace App\Application\Discovery;

use App\Application\Access\AccessControl;
use App\Application\Access\OperationAdmission;
use App\Application\Access\VerifiedExecutionContext;
use App\Application\Targets\TargetConnectorRegistry;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\DiscoveryProfile;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetGroup;
use App\Models\User;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;

/** Saved filters use immutable records, not a copied tool or access catalog. */
final readonly class DiscoveryProfiles
{
    public function __construct(
        private AccessControl $access,
        private OperationAdmission $admission,
        private TargetConnectorRegistry $connectors,
    ) {}

    /** @return Builder<DiscoveryProfile> */
    public function visible(User $user): Builder
    {
        $query = DiscoveryProfile::query();
        if (! $this->access->allows($user, GatewayPermission::TargetsView)) {
            return $query->whereRaw('1 = 0');
        }

        return $query->where(static function (Builder $query) use ($user): void {
            $query->where('owner_user_id', $user->getKey())
                ->orWhere(static fn (Builder $shared) => $shared->whereNull('owner_user_id')
                    ->where(static fn (Builder $audience) => $audience->whereNull('audience')
                        ->orWhereJsonContains('audience', (int) $user->getKey())));
        });
    }

    /** @return Builder<DiscoveryProfile> */
    public function manageable(User $user): Builder
    {
        return DiscoveryProfile::query()->where(function (Builder $query) use ($user): void {
            $query->where('owner_user_id', $user->getKey());
            if ($this->access->allows($user, GatewayPermission::UsersManage)) {
                $query->orWhereNull('owner_user_id');
            }
        });
    }

    /** @return Builder<TargetGroup> */
    public function visibleGroups(User $user): Builder
    {
        // Group membership is an existing administrative relationship. Do
        // not reveal unrelated group names just because they overlap a Target.
        $query = TargetGroup::query();
        if (! $this->access->allows($user, GatewayPermission::UsersManage)) {
            $query->whereIn('target_groups.id', DB::table('target_group_users')
                ->where('user_id', $user->getKey())->select('target_group_id'));
        }

        return $query;
    }

    /** @return array{id:string,name:string,kind:string} */
    public function summary(DiscoveryProfile $profile): array
    {
        return ['id' => $profile->id, 'name' => $profile->name, 'kind' => $profile->owner_user_id === null ? 'workspace' : 'personal'];
    }

    /** @param Builder<Target> $query */
    public function narrow(Builder $query, DiscoveryProfile $profile): void
    {
        $selection = $profile->selection;
        $targets = $selection['targets'] ?? [];
        $groups = $selection['groups'] ?? [];
        // Explicit selected mode, including an empty or deleted selection,
        // never becomes "all accessible" merely through loss of membership.
        if (($selection['mode'] ?? 'all') === 'selected') {
            $query->where(static function (Builder $query) use ($targets, $groups): void {
                $query->whereIn('targets.id', $targets)
                    ->orWhereIn('targets.id', DB::table('target_group_targets')
                        ->whereIn('target_group_id', $groups)->select('target_record_id'));
            });
        }
        if (($selection['connectors'] ?? []) !== []) {
            $query->whereIn('connector_type', $selection['connectors']);
        }
    }

    /** @param array<string,mixed> $fields */
    public function save(User $user, array $fields, ?string $id = null): DiscoveryProfile
    {
        $context = $this->admission->capture($user);

        return DB::transaction(function () use ($user, $context, $fields, $id): DiscoveryProfile {
            $actor = $this->actor($context, $user);
            $profile = $id === null ? new DiscoveryProfile : $this->locked($actor, $id, (string) ($fields['revision'] ?? ''));
            $shared = $profile->exists ? $profile->owner_user_id === null : ($fields['kind'] ?? 'personal') === 'workspace';
            if ($shared && ! $this->access->allows($actor, GatewayPermission::UsersManage)) {
                abort(403);
            }

            $selection = $profile->exists ? $profile->selection : ['targets' => [], 'groups' => []];
            if (! $profile->exists) {
                $targets = array_values(array_unique($fields['targets'] ?? []));
                $groups = array_values(array_unique($fields['groups'] ?? []));
                $targetRecords = $this->access->scopeTargets(Target::query(), $actor, GatewayPermission::TargetsView)
                    ->whereIn('targets.id', $targets)->pluck('id')->all();
                if (count($targets) !== count($targetRecords) || $this->visibleGroups($actor)->whereIn('id', $groups)->count() !== count($groups)) {
                    throw ValidationException::withMessages(['name' => __('One or more selected Targets or groups are unavailable.')]);
                }
                $selection['targets'] = $targetRecords;
                $selection['groups'] = $groups;
            }
            $types = array_values(array_unique($fields['connectors'] ?? []));
            if (array_diff($types, $this->connectors->types()) !== []) {
                throw ValidationException::withMessages(['connectors' => __('Unknown connector type.')]);
            }
            $selection = [...$selection,
                'mode' => $fields['scope_mode'] ?? (($selection['targets'] ?? []) !== [] || ($selection['groups'] ?? []) !== [] ? 'selected' : 'all'),
                'connectors' => $types, 'query' => $fields['query'] ?? null, 'category' => $fields['category'] ?? null];
            $audience = $shared && ($fields['audience_mode'] ?? 'all') === 'selected'
                ? ($profile->exists ? ($profile->audience ?? []) : []) : null;
            $profile->fill([
                'name' => $fields['name'], 'revision' => (string) Str::ulid(),
                'owner_user_id' => $shared ? null : $actor->getKey(),
                'selection' => $selection, 'audience' => $audience,
            ])->save();

            return $profile;
        });
    }

    /**
     * Change an explicit bounded selection page without discarding off-page
     * or currently unavailable selections. Never touch group/user membership.
     *
     * @param  list<string>  $ids
     */
    public function changeMembers(User $user, string $id, string $revision, string $type, string $action, array $ids): void
    {
        $context = $this->admission->capture($user);
        DB::transaction(function () use ($context, $user, $id, $revision, $type, $action, $ids): void {
            $actor = $this->actor($context, $user);
            $profile = $this->locked($actor, $id, $revision);
            $selection = $profile->selection;
            $ids = array_values(array_unique($ids));
            if ($action !== 'clear' && $ids === []) {
                return;
            }
            if ($type === 'audience') {
                if ($profile->owner_user_id !== null || $profile->audience === null) {
                    throw ValidationException::withMessages(['selection' => __('Select the workspace audience mode first.')]);
                }
                $allowed = User::query()->whereIn('id', $ids)->pluck('id')->map(static fn ($value) => (int) $value)->all();
                $current = $profile->audience;
            } elseif ($type === 'targets') {
                $allowed = $this->access->scopeTargets(Target::query(), $actor, GatewayPermission::TargetsView)
                    ->whereIn('id', $ids)->pluck('id')->all();
                $current = $selection['targets'] ?? [];
            } elseif ($type === 'groups') {
                $allowed = $this->visibleGroups($actor)->whereIn('id', $ids)->pluck('id')->all();
                $current = $selection['groups'] ?? [];
            } else {
                abort(422);
            }
            if ($action === 'clear') {
                $members = [];
            } else {
                if (count($allowed) !== count($ids)) {
                    throw ValidationException::withMessages(['selection' => __('One or more selections are unavailable.')]);
                }
                $members = $action === 'add'
                    ? array_values(array_unique([...$current, ...$allowed]))
                    : array_values(array_diff($current, $allowed));
            }
            if ($type === 'audience') {
                $profile->audience = $members;
            } else {
                $selection[$type] = $members;
                $selection['mode'] = 'selected';
                $profile->selection = $selection;
            }
            $profile->revision = (string) Str::ulid();
            $profile->save();
        });
    }

    public function remove(User $user, string $id, string $revision): void
    {
        $context = $this->admission->capture($user);
        DB::transaction(function () use ($context, $user, $id, $revision): void {
            $actor = $this->actor($context, $user);
            $this->locked($actor, $id, $revision)->delete();
        });
    }

    private function actor(VerifiedExecutionContext $context, User $user): User
    {
        $actor = $this->admission->currentActor($context, $user);
        if ($actor === null || ! $this->access->allows($actor, GatewayPermission::TargetsView)) {
            abort(403);
        }

        return $actor;
    }

    private function locked(User $actor, string $id, string $revision): DiscoveryProfile
    {
        $profile = $this->manageable($actor)->whereKey($id)->lockForUpdate()->firstOrFail();
        if ($profile->revision !== $revision) {
            throw ValidationException::withMessages(['revision' => __('The profile changed. Reload it before saving.')]);
        }

        return $profile;
    }
}
