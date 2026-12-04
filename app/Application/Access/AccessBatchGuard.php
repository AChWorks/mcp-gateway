<?php

namespace App\Application\Access;

use App\Domain\Access\GatewayPermission;
use App\Domain\Access\GatewayRole;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetGroup;
use App\Models\User;
use DomainException;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Gate;

/** Bind batch authority and audit attribution to the same current authenticated actor. */
final class AccessBatchGuard
{
    public static function actor(User $actor): User
    {
        $requestUser = app()->bound('request') ? app('request')->user() : null;
        if (! $requestUser instanceof User
            || (string) $requestUser->getKey() !== (string) $actor->getKey()
            || (string) Auth::id() !== (string) $actor->getKey()) {
            throw new AuthorizationException;
        }
        $fresh = User::query()->findOrFail($actor->getKey());
        Gate::forUser($fresh)->authorize(GatewayPermission::UsersManage->value);

        return $fresh;
    }

    /**
     * Existing account updates lock enabled Owners before the managed User.
     * Keep that shared order even when an acting Owner has a larger ID.
     *
     * @param  list<string>  $ids
     * @return Collection<int|string,User>
     */
    public static function lockUsers(array $ids): Collection
    {
        User::query()->where('role', GatewayRole::Owner->value)->where('access_enabled', true)
            ->orderBy('id')->lockForUpdate()->get(['id']);

        usort($ids, static fn (string $a, string $b): int => (int) $a <=> (int) $b);

        return (new Collection(AccessBatchRows::read($ids, static fn (array $chunk) => User::query()
            ->whereIn('id', $chunk)->orderBy('id')->lockForUpdate()->get())->all()))->keyBy('id');
    }

    /**
     * @param  list<string>  $ids
     * @return Collection<int|string,TargetGroup>
     */
    public static function lockGroups(array $ids): Collection
    {
        sort($ids, SORT_STRING);

        return (new Collection(AccessBatchRows::read($ids, static fn (array $chunk) => TargetGroup::query()
            ->whereIn('id', $chunk)->orderBy('id')->lockForUpdate()->get())->all()))->keyBy('id');
    }

    /**
     * @param  list<string>  $ids
     * @return Collection<int|string,Target>
     */
    public static function lockTargets(array $ids): Collection
    {
        sort($ids, SORT_STRING);

        return (new Collection(AccessBatchRows::read($ids, static fn (array $chunk) => Target::query()
            ->whereIn('id', $chunk)->orderBy('id')->lockForUpdate()
            ->get(['id', 'target_id', 'display_name', 'connector_type', 'created_by_user_id']))->all()))->keyBy('id');
    }

    public static function isOwner(User $user): bool
    {
        return $user->getRawOriginal('role') === GatewayRole::Owner->value;
    }

    public static function ssh(User $actor, bool $impact, bool $reviewed): void
    {
        if (! $impact) {
            return;
        }
        Gate::forUser($actor)->authorize(GatewayPermission::SecurityManage->value);
        if (! $reviewed) {
            throw new DomainException('ssh_confirmation_required');
        }
    }
}
