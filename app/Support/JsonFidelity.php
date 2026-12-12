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
            ? $json : self::inspectJsonTokens($json, $numberStrings, $wireMembers);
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

    private const CONTAINER_TOKENS = <<<'REGEX'
~"(?:[^"\\]++|\\.)*+"|[{}\[\]:,]~s
REGEX;

    private static function containerMemberJson(string $json, string $name, string $opening): ?string
    {
        $offset = 0;
        $depth = 0;
        $matches = 0;
        $pending = false;
        $start = null;
        $end = null;
        while (($status = preg_match(self::CONTAINER_TOKENS, $json, $token, PREG_OFFSET_CAPTURE, $offset)) === 1) {
            [$text, $position] = $token[0];
            $offset = $position + strlen($text);
            if ($text[0] === '"') {
                if ($depth === 1 && ($json[$offset + strspn($json, " \t\r\n", $offset)] ?? '') === ':') {
                    $pending = json_decode($text, false, 512, JSON_THROW_ON_ERROR) === $name;
                    if ($pending) {
                        $matches++;
                    }
                }
            } elseif ($text === '{' || $text === '[') {
                if ($depth === 1 && $pending && $text === $opening) {
                    $start = $position;
                }
                $depth++;
            } elseif ($text === '}' || $text === ']') {
                $depth--;
                if ($depth === 1 && $pending && $start !== null) {
                    $end = $offset;
                }
            } elseif ($depth === 1 && $text === ',') {
                $pending = false;
            }
        }

        return $status === 0 && $matches === 1 && $start !== null && $end !== null
            ? substr($json, $start, $end - $start) : null;
    }

    /**
     * Original slices of a validated root list, aligned with native indices.
     * Only needed for display evidence on a lossy catalog page. A single
     * scan preserves nested objects, primitive entries and quoted delimiters.
     *
     * @return list<string>|null
     */
    public static function arrayElementsJson(string $json): ?array
    {
        $offset = 0;
        $depth = 0;
        $start = null;
        $elements = [];
        while (($status = preg_match(self::CONTAINER_TOKENS, $json, $token, PREG_OFFSET_CAPTURE, $offset)) === 1) {
            [$text, $position] = $token[0];
            $offset = $position + strlen($text);
            if ($text === '[' || $text === '{') {
                if ($depth === 0) {
                    if ($text !== '[') {
                        return null;
                    }
                    $start = $offset;
                }
                $depth++;
            } elseif ($text === ']' || $text === '}') {
                if ($depth === 1 && $text === ']' && $start !== null) {
                    $last = trim(substr($json, $start, $position - $start));
                    if ($last !== '') {
                        $elements[] = $last;
                    }
                }
                $depth--;
            } elseif ($text === ',' && $depth === 1 && $start !== null) {
                $elements[] = trim(substr($json, $start, $position - $start));
                $start = $offset;
            }
        }

        return $status === 0 && $start !== null && $depth === 0 ? $elements : null;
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

    /**
     * The body has already passed native JSON validation. Scan number and
     * object-member separator tokens without touching string tokens or
     * parsing a second JSON grammar.
     * Compare decimal value (coefficient and exponent), not binary floats.
     * If a token cannot round-trip as a JSON number, retain its exact text.
     */
    private static function inspectJsonTokens(string $json, bool &$changed, ?int &$members): ?string
    {
        $pattern = <<<'REGEX'
~"(?:[^"\\]++|\\.)*+"(*SKIP)(*F)|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?~s
REGEX;
        if ($members !== null) {
            $pattern = substr($pattern, 0, -2).'|:~s';
        }

        return preg_replace_callback($pattern, static function (array $match) use (&$changed, &$members): string {
            $token = $match[0];
            if ($token === ':') {
                $members = ($members ?? 0) + 1;

                return $token;
            }
            $value = json_decode($token, false, 512, JSON_BIGINT_AS_STRING);
            $encoded = json_encode($value);
            if ($encoded === $token) {
                return $token;
            }
            if ((is_int($value) || is_float($value)) && $encoded !== false) {
                $original = self::decimalIdentity($token);
                if ($original !== null && $original === self::decimalIdentity($encoded)) {
                    return $token;
                }
            }
            $changed = true;

            return '"'.$token.'"';
        }, $json);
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
        if (preg_match('/^(-?)([0-9]+)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$/D', $token, $parts, PREG_UNMATCHED_AS_NULL) !== 1) {
            return null;
        }
        $fraction = $parts[3] ?? '';
        $coefficient = ltrim($parts[2].$fraction, '0');
        if ($coefficient === '') {
            // Keep the sign of zero if the native representation retains it.
            return [$parts[1].'0', 0];
        }
        $exponent = $parts[4] ?? '0';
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

        return [$parts[1].$digits, $power + $adjustment];
    }
}
