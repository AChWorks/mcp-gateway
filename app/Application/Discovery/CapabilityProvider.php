<?php

namespace App\Application\Discovery;

use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Models\User;
use Closure;

/** Discovery-only adapter. The registered connector still owns every remote operation. */
interface CapabilityProvider
{
    public function connector(): string;

    public function permission(): GatewayPermission;

    /** Nonsecret digest input of the relevant configured provider/credential authority. */
    public function authority(User $user, Target $target): string;

    /**
     * Providers may apply the exact matcher before pagination when they own
     * the complete local catalog. Otherwise retain native provider pages.
     *
     * @param  Closure():bool  $guard
     * @param  (Closure(array<string,mixed>):bool)|null  $matches
     */
    public function page(User $user, Target $target, ?string $cursor, int $limit, Closure $guard, ?Closure $matches): CapabilityPage;

    /**
     * @param  array<string,mixed>  $identity
     * @param  Closure():bool  $guard
     * @return array<string,mixed>
     */
    public function detail(User $user, Target $target, array $identity, Closure $guard): array;
}
