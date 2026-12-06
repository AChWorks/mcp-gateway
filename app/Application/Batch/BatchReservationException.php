<?php

namespace App\Application\Batch;

use RuntimeException;
use Throwable;

/** Known provider/lease configuration failure before a child is claimed. */
final class BatchReservationException extends RuntimeException
{
    /** @param array<string,mixed> $diagnostics */
    public function __construct(public readonly array $diagnostics, ?Throwable $cause = null)
    {
        parent::__construct('Batch reservation cannot be represented safely.', 0, $cause);
    }
}
