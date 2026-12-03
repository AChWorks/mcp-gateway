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

    /** @param Closure():bool $guard */
    public function page(User $user, Target $target, ?string $cursor, int $limit, Closure $guard): CapabilityPage;

    /**
     * @param  array<string,mixed>  $identity
     * @param  Closure():bool  $guard
     * @return array<string,mixed>
     */
    public function detail(User $user, Target $target, array $identity, Closure $guard): array;
}
