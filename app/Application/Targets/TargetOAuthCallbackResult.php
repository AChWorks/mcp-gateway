<?php

namespace App\Application\Targets;

use App\Domain\Targets\Target;

final readonly class TargetOAuthCallbackResult
{
    public function __construct(
        public Target $target,
        public string $statusMessage,
        public string $returnRoute = 'admin.targets.show',
        public ?string $failureReason = null,
    ) {}
}
