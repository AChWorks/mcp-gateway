<?php

namespace App\Infrastructure\Mcp;

use App\Support\JsonFidelity;
use InvalidArgumentException;
use stdClass;

/** An exact application object, not an RPC message or authorization source. */
final readonly class ExactMcpArguments
{
    private function __construct(
        public stdClass $native,
        public string $json,
        public stdClass $numericProjection,
    ) {}

    /**
     * Apply the established native object/depth validation before retaining
     * original numeric tokens. Ambiguous members are not forwarded anew.
     *
     * @return array{native:stdClass,exact:?self}
     */
    public static function parse(string $json, int $depth): array
    {
        $native = json_decode($json, false, $depth, JSON_THROW_ON_ERROR);
        if (! $native instanceof stdClass) {
            throw new InvalidArgumentException('arguments_json must contain one JSON object.');
        }
        $fidelity = JsonFidelity::inspect($json, $native);
        if (! $fidelity['inspection_complete'] || ! $fidelity['numeric_values_as_strings']
            || $fidelity['duplicate_members_omitted'] || ! $fidelity['value'] instanceof stdClass) {
            return ['native' => $native, 'exact' => null];
        }

        // Native JSON validation excludes literal CR/LF inside strings.
        // Remove only framing whitespace for the shared stdio line profile.
        return ['native' => $native, 'exact' => new self($native, str_replace(["\r", "\n"], '', trim($json)), $fidelity['value'])];
    }
}
