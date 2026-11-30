<?php

namespace App\Application\Batch;

use RuntimeException;
use Throwable;

/** A halted worker with a retained diagnostic reference, not a settled child. */
final class BatchWorkerFailure extends RuntimeException
{
    public function __construct(public readonly string $reference, Throwable $cause)
    {
        parent::__construct('Batch worker halted; inspect the retained attempt and diagnostic reference.', 0, $cause);
    }
}
