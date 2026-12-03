<?php

namespace App\Application\Targets;

use App\Application\Access\OperationAdmission;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Models\User;
use Closure;

/** Linking is personal and never grants execution, Target management or AI consent. */
final readonly class RestOAuthAccess
{
    public function __construct(private OperationAdmission $admission) {}

    /** @return Closure():bool */
    public function guard(User $user, Target $target): Closure
    {
        $context = $this->admission->capture($user);

        return function () use ($context, $user, $target): bool {
            $fresh = Target::query()->find($target->getKey());
            if ($fresh === null || $fresh->connector_type !== 'generic_rest') {
                return false;
            }

            return in_array(true, $this->admission->permissions($context, $user, $fresh, [
                GatewayPermission::RestApiRead, GatewayPermission::RestApiWrite,
                GatewayPermission::RestApiDestructive, GatewayPermission::RestApiUnclassified,
                GatewayPermission::RestApiInspect,
            ]), true);
        };
    }
}
