<?php

namespace App\Infrastructure\Http\Api;

use JsonSerializable;

/** A JSON number projected as an exact string, with its original native control value. */
final readonly class OpenApiDocumentNumber implements JsonSerializable
{
    public function __construct(public int|float|string $native, public string $exact) {}

    public function jsonSerialize(): string
    {
        return $this->exact;
    }
}
