<?php

namespace App\Application\Batch;

use InvalidArgumentException;

/** A known local rejection, never an unexpected persistence/runtime error. */
final class BatchRequestRejection extends InvalidArgumentException
{
    public function __construct(public readonly string $reason, string $message)
    {
        parent::__construct($message);
    }
}
