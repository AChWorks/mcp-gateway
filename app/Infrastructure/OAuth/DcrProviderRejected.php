<?php

namespace App\Infrastructure\OAuth;

use InvalidArgumentException;

final class DcrProviderRejected extends InvalidArgumentException
{
    public function __construct(public readonly string $reason)
    {
        parent::__construct('Unsupported OAuth provider registration.');
    }
}
