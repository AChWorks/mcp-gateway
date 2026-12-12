<?php

namespace App\Infrastructure\Http\Api;

use JsonSerializable;

/** A JSON number that cannot be represented faithfully by the native scalar. */
final readonly class OpenApiDocumentNumber implements JsonSerializable
{
    public function __construct(public int|float $native, public string $exact) {}

    public function jsonSerialize(): string
    {
        return $this->exact;
    }
}
