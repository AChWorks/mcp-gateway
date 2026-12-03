<?php

namespace App\Application\Targets;

use App\Domain\Targets\Target;
use Closure;

/** Independent unauthenticated reachability observation, not credential verification. */
interface TargetEndpointReachability
{
    public function checkReachability(Target $target, ?Closure $authorize = null): TargetConnectorResult;
}
