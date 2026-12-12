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
     * @return array{native:stdClass,exact:?self,input_projection:array<string,bool|string>}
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
            $loss = [];
            if (! $fidelity['inspection_complete'] || ! $fidelity['value'] instanceof stdClass) {
                $loss['json_inspection_incomplete'] = true;
            }
            if ($fidelity['duplicate_members_omitted']) {
                $loss['duplicate_members_omitted'] = true;
            }
            if ($fidelity['numeric_values_as_strings']) {
                $loss['numeric_fidelity_loss_detected'] = true;
            }

            return ['native' => $native, 'exact' => null,
                'input_projection' => $loss === [] ? [] : ['complete' => false, 'mode' => 'native_fallback', ...$loss]];
        }

        // Native JSON validation excludes literal CR/LF inside strings.
        // Remove only framing whitespace for the shared stdio line profile.
        return ['native' => $native, 'exact' => new self($native, str_replace(["\r", "\n"], '', trim($json)), $fidelity['value']),
            'input_projection' => []];
    }
}
