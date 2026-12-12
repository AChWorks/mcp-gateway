<?php

namespace App\Support;

use stdClass;

/** Inspect native-decoded, already validated JSON without changing its wire authority. */
final class JsonFidelity
{
    /**
     * Native JSON may round a number or collapse repeated object members.
     * Retain exact numeric lexemes as strings only in a projected value.
     * A metadata-only caller may skip the normalized tree allocation.
     * Never use the projection to interpret protocol/control fields.
     *
     * @return array{value:mixed,inspection_complete:bool,round_trips:bool,numeric_values_as_strings:bool,duplicate_members_omitted:bool}
     */
    public static function inspect(string $json, mixed $decoded, bool $normalize = true): array
    {
        $numberStrings = false;
        $native = json_encode($decoded);
        $roundTrips = $native === $json;
        // A JSON Unicode escape for colon is the only normalization that can
        // introduce a colon inside a string. In that case, or if native encoding
        // failed, count actual member separators instead of raw colon bytes.
        $wireMembers = ! $roundTrips && ($native === false || stripos($json, '\\u003a') !== false) ? 0 : null;
        $duplicateMembers = ! $roundTrips && $wireMembers === null && $native !== false
            && substr_count($json, ':') > substr_count($native, ':');
        unset($native);
        $numericJson = $roundTrips
            ? $json : self::inspectJsonTokens($json, $numberStrings, $wireMembers, $normalize);
        if ($wireMembers !== null && $numericJson !== null) {
            $duplicateMembers = $wireMembers > self::objectMemberCount($decoded);
        }
        if ($numericJson !== null && $numberStrings && $normalize) {
            $normalized = json_decode($numericJson, false, 512, JSON_BIGINT_AS_STRING);
            if (json_last_error() === JSON_ERROR_NONE) {
                $decoded = $normalized;
            } else {
                $numericJson = null;
            }
        }

        return ['value' => $decoded, 'inspection_complete' => $numericJson !== null,
            'round_trips' => $roundTrips, 'numeric_values_as_strings' => $numberStrings,
            'duplicate_members_omitted' => $duplicateMembers];
    }

    /**
     * Project validated JSON originally decoded into associative arrays.
     * Restore object shape and exact numeric tokens in one typed decode.
     * An exact native round trip already proves both shapes and values.
     *
     * @return array{value:mixed,inspection_complete:bool,round_trips:bool,numeric_values_as_strings:bool,duplicate_members_omitted:bool}
     */
    public static function inspectAssociative(string $json, mixed $native, int $depth): array
    {
        $roundTrips = json_encode($native) === $json;
        $numberStrings = false;
        $duplicateMembers = false;
        $complete = true;
        $value = $native;
        if (! $roundTrips) {
            // Count separators explicitly only when a string escape could
            // change their textual count. The typed decode restores map
            // shape, so ordinary colon counts can then detect lost members.
            $wireMembers = stripos($json, '\\u003a') !== false ? 0 : null;
            $numericJson = self::inspectJsonTokens($json, $numberStrings, $wireMembers, true);
            if ($numericJson === null) {
                $complete = false;
            } else {
                $typed = json_decode($numericJson, false, $depth, JSON_BIGINT_AS_STRING);
                if (json_last_error() === JSON_ERROR_NONE) {
                    $value = $typed;
                    if ($wireMembers !== null) {
                        $duplicateMembers = $wireMembers > self::objectMemberCount($typed);
                    } else {
                        $encoded = json_encode($typed);
                        if ($encoded === false) {
                            $complete = false;
                        } else {
                            $duplicateMembers = substr_count($numericJson, ':') > substr_count($encoded, ':');
                        }
                    }
                } else {
                    $complete = false;
                }
            }
        }

        return ['value' => $value, 'inspection_complete' => $complete,
            'round_trips' => $roundTrips, 'numeric_values_as_strings' => $numberStrings,
            'duplicate_members_omitted' => $duplicateMembers];
    }

    /**
     * Recover the exact object-valued member of an already validated root
     * object. Only used on a lossy representation; do not guess which
     * original member to return if that root name appears more than once.
     */
    public static function objectMemberJson(string $json, string $name): ?string
    {
        return self::containerMemberJson($json, $name, '{');
    }

    /** Recover a unique array-valued member of the validated root object. */
    public static function arrayMemberJson(string $json, string $name): ?string
    {
        return self::containerMemberJson($json, $name, '[');
    }

    private static function containerMemberJson(string $json, string $name, string $opening): ?string
    {
        if (($json[strspn($json, " \t\r\n")] ?? '') !== '{') {
            return null;
        }
        $depth = 0;
        $matches = 0;
        $pending = false;
        $start = null;
        $end = null;
        $tokens = ValidatedJsonTokens::scan($json, '{}[],');
        foreach ($tokens as $position => $offset) {
            $first = $json[$position];
            if ($first === '"') {
                if ($depth === 1 && ($json[$offset + strspn($json, " \t\r\n", $offset)] ?? '') === ':') {
                    $pending = json_decode(substr($json, $position, $offset - $position), false, 512, JSON_THROW_ON_ERROR) === $name;
                    if ($pending) {
                        $matches++;
                    }
                }
            } elseif ($first === '{' || $first === '[') {
                if ($depth === 1 && $pending && $first === $opening) {
                    $start = $position;
                }
                $depth++;
            } elseif ($first === '}' || $first === ']') {
                $depth--;
                if ($depth === 1 && $pending && $start !== null) {
                    $end = $offset;
                }
            } elseif ($depth === 1 && $first === ',') {
                $pending = false;
            }
        }

        return $tokens->getReturn() && $matches === 1 && $start !== null && $end !== null
            ? substr($json, $start, $end - $start) : null;
    }

    /**
     * Original slices of a validated root list, aligned with native indices.
     * Only needed for display evidence on a lossy catalog page. Scan the
     * complete list to establish alignment, but copy only requested entries.
     * Null indices retain the complete list; an empty selection retains none.
     *
     * @param  list<int>|null  $indices
     * @return array<int,string>|null
     */
    public static function arrayElementsJson(string $json, ?array $indices = null, ?int $expectedCount = null): ?array
    {
        if (($json[strspn($json, " \t\r\n")] ?? '') !== '[') {
            return null;
        }
        $depth = 0;
        $start = null;
        $index = 0;
        $wanted = $indices === null ? null : array_fill_keys($indices, true);
        $elements = [];
        $tokens = ValidatedJsonTokens::scan($json, '{}[],', strings: false);
        foreach ($tokens as $position => $offset) {
            $text = $json[$position];
            if ($text === '[' || $text === '{') {
                if ($depth === 0) {
                    if ($text !== '[') {
                        return null;
                    }
                    $start = $offset;
                }
                $depth++;
            } elseif ($text === ']' || $text === '}') {
                if ($depth === 1 && $text === ']' && $start !== null
                    && $start + strspn($json, " \t\r\n", $start, $position - $start) < $position) {
                    if ($wanted === null || isset($wanted[$index])) {
                        $elements[$index] = trim(substr($json, $start, $position - $start));
                    }
                    $index++;
                }
                $depth--;
            } elseif ($text === ',' && $depth === 1 && $start !== null) {
                if ($wanted === null || isset($wanted[$index])) {
                    $elements[$index] = trim(substr($json, $start, $position - $start));
                }
                $index++;
                $start = $offset;
            }
        }

        return $tokens->getReturn() && $start !== null && $depth === 0
            && ($expectedCount === null || $index === $expectedCount)
            && ($wanted === null || count($elements) === count($wanted)) ? $elements : null;
    }

    /**
     * The body has already passed native JSON validation. Scan number and
     * object-member separator tokens without copying large string tokens.
     * Compare decimal value (coefficient and exponent), not binary floats.
     * Build a normalized document only when a projection actually needs it.
     */
    private static function inspectJsonTokens(string $json, bool &$changed, ?int &$members, bool $normalize): ?string
    {
        $normalized = null;
        $copiedThrough = 0;
        $tokens = ValidatedJsonTokens::scan($json, $members === null ? '' : ':', strings: false, numbers: true);
        foreach ($tokens as $start => $end) {
            $first = $json[$start];
            if ($first === ':' && $members !== null) {
                $members++;
            }
            if (! str_contains('-0123456789', $first)) {
                continue;
            }
            $token = substr($json, $start, $end - $start);
            $value = json_decode($token, false, 512, JSON_BIGINT_AS_STRING);
            $encoded = json_encode($value);
            if ($encoded === $token) {
                continue;
            }
            if ((is_int($value) || is_float($value)) && $encoded !== false) {
                $original = self::decimalIdentity($token);
                if ($original !== null && $original === self::decimalIdentity($encoded)) {
                    continue;
                }
            }
            $changed = true;
            if ($normalize) {
                $normalized ??= '';
                $normalized .= substr($json, $copiedThrough, $start - $copiedThrough).'"'.$token.'"';
                $copiedThrough = $end;
            }
        }

        if (! $tokens->getReturn()) {
            return null;
        }

        return $normalized === null ? $json : $normalized.substr($json, $copiedThrough);
    }

    /**
     * Native decoding may produce a non-finite float even for valid JSON.
     * If exact token inspection was unavailable, keep other valid data;
     * null is an explicit unavailable-number placeholder, not an estimate.
     */
    public static function replaceNonFinite(mixed $value, int &$unavailable): mixed
    {
        if (is_float($value) && ! is_finite($value)) {
            $unavailable++;

            return null;
        }
        if ($value instanceof stdClass) {
            $object = new stdClass;
            foreach (get_object_vars($value) as $name => $child) {
                $object->{$name} = self::replaceNonFinite($child, $unavailable);
            }

            return $object;
        }
        if (is_array($value)) {
            foreach ($value as $index => $child) {
                $value[$index] = self::replaceNonFinite($child, $unavailable);
            }
        }

        return $value;
    }

    private static function objectMemberCount(mixed $value): int
    {
        if (! is_array($value) && ! $value instanceof stdClass) {
            return 0;
        }
        $count = 0;
        $object = $value instanceof stdClass;
        foreach ($value as $child) {
            if ($object) {
                $count++;
            }
            if (is_array($child) || $child instanceof stdClass) {
                $count += self::objectMemberCount($child);
            }
        }

        return $count;
    }

    /** @return array{string,int}|null Exact base-ten coefficient and power. */
    private static function decimalIdentity(string $token): ?array
    {
        $negative = str_starts_with($token, '-');
        $start = $negative ? 1 : 0;
        $exponentAt = $start + strcspn($token, 'eE', $start);
        $dot = strpos($token, '.', $start);
        $integer = substr($token, $start, ($dot === false ? $exponentAt : $dot) - $start);
        $fraction = $dot === false ? '' : substr($token, $dot + 1, $exponentAt - $dot - 1);
        $sign = $negative ? '-' : '';
        $coefficient = ltrim($integer.$fraction, '0');
        if ($coefficient === '') {
            // Keep the sign of zero if the native representation retains it.
            return [$sign.'0', 0];
        }
        $exponent = $exponentAt === strlen($token) ? '0' : substr($token, $exponentAt + 1);
        $magnitude = ltrim(ltrim($exponent, '+-'), '0');
        $exponentText = $magnitude === '' ? '0' : (str_starts_with($exponent, '-') ? '-' : '').$magnitude;
        $power = (int) $exponentText;
        if ((string) $power !== $exponentText) {
            return null;
        }
        $digits = rtrim($coefficient, '0');
        $adjustment = (strlen($coefficient) - strlen($digits)) - strlen($fraction);
        if (($adjustment > 0 && $power > PHP_INT_MAX - $adjustment)
            || ($adjustment < 0 && $power < PHP_INT_MIN - $adjustment)) {
            return null; // Exponent arithmetic cannot safely be represented.
        }

        return [$sign.$digits, $power + $adjustment];
    }
}
