<?php

namespace App\Application\Targets;

use App\Application\Access\OperationAdmission;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Models\User;
use Closure;

/** Personal linking never grants Target management or AI client consent. */
final readonly class GenericMcpOAuthAccess
{
    public function __construct(private OperationAdmission $admission) {}

    /** @return Closure():bool */
    public function guard(User $user, Target $target): Closure
    {
        $context = $this->admission->capture($user);

        return function () use ($context, $user, $target): bool {
            $fresh = Target::query()->find($target->getKey());
            if ($fresh === null || $fresh->connector_type !== 'generic_mcp') {
                return false;
            }
            $allowed = $this->admission->permissions($context, $user, $fresh,
                [GatewayPermission::GenericMcpInspect, GatewayPermission::GenericMcpExecute]);

            return in_array(true, $allowed, true);
        };
    }
}
