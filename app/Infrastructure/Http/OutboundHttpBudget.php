<?php

namespace App\Infrastructure\Http;

use InvalidArgumentException;

/** Connector-selected request budget; not a credential or an admission grant. */
final readonly class OutboundHttpBudget
{
    public function __construct(
        public int $connectSeconds,
        public int $requestSeconds,
        public int $responseBytes,
        public ?int $deadlineNs = null,
    ) {
        if ($connectSeconds < 1 || $requestSeconds < $connectSeconds || $responseBytes < 1) {
            throw new InvalidArgumentException('Outbound HTTP budget is invalid.');
        }
    }
}
