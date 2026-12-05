<?php

namespace App\Infrastructure\Http\Api;

use App\Infrastructure\Http\SafeHttpResponse;
use stdClass;

/** Loss-aware application result. Exact wire bytes are preserved for binary data. */
final class ApiResponseProjection
{
    /**
     * @param  list<string>  $secrets
     * @return array<string,mixed>
     */
    public function project(SafeHttpResponse $response, array $secrets): array
    {
        $secrets = ApiCredentialEcho::matchKeys($secrets);
        $headers = [];
        $redactedHeaders = 0;
        foreach ($response->headers as $name => $values) {
            if (! ApiCredentialEcho::project($name, $secrets)['complete']) {
                $redactedHeaders++;

                continue;
            }
            $safe = [];
            foreach ($values as $value) {
                $projection = ApiCredentialEcho::project($value, $secrets);
                if (! $projection['complete'] || ! mb_check_encoding($projection['value'], 'UTF-8')) {
                    $redactedHeaders++;

                    continue;
                }
                $safe[] = $projection['value'];
            }
            if ($safe !== []) {
                $headers[$name] = $safe;
            }
        }
        $media = $response->header('Content-Type');
        if ($media !== null && ! ApiCredentialEcho::project($media, $secrets)['complete']) {
            $media = null;
        }
        $body = ApiCredentialEcho::project($response->body, $secrets);
        $numberStrings = false;
        if ($response->body === '') {
            $data = null;
            $format = 'empty';
        } else {
            $type = strtolower(trim(explode(';', $media ?? '')[0]));
            if ($type === 'application/json' || str_ends_with($type, '+json') || $type === '') {
                $decoded = json_decode($response->body, false, 512, JSON_BIGINT_AS_STRING);
                $valid = json_last_error() === JSON_ERROR_NONE;
            } else {
                $valid = false;
                $decoded = null;
            }
            if ($valid) {
                // Native JSON decoding can silently round a finite number
                // or turn an out-of-range integer into a string. Inspect
                // numeric tokens before redaction, preserving exact lexemes
                // as strings only when their native representation is lossy.
                $roundTrips = json_encode($decoded) === $response->body;
                $numericJson = $roundTrips
                    ? $response->body : $this->preserveNumbers($response->body, $numberStrings);
                if ($numericJson === null) {
                    // Inspection itself could not complete. Retain exact safe
                    // wire text, never an unchecked redacted representation.
                    $data = $body['complete'] ? $response->body : null;
                    $format = $body['complete'] ? 'text' : 'redacted';
                } else {
                    if ($numberStrings) {
                        $decoded = json_decode($numericJson, false, 512, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
                    }
                    $complete = true;
                    // A fresh decoded value needs no redaction traversal when
                    // there are no secrets. Preserve the numeric checks and
                    // final serialization/fallback behavior below.
                    $data = $secrets === [] ? $decoded : $this->jsonValue($decoded, $secrets, $complete);
                    $body['complete'] = $body['complete'] && $complete;
                    // Recheck the resulting representation when an echo was
                    // observed: a credential may span serialized boundaries.
                    // The unchanged secret-free tree was already encoded
                    // successfully if it round-tripped to the original bytes.
                    $serialized = $roundTrips && $secrets === [] ? $response->body : json_encode($data);
                    if ($serialized === false && $body['complete']) {
                        $data = $response->body;
                        $format = 'text';
                    } elseif ($serialized === false || ((! $body['complete'] || $serialized !== $response->body)
                        && ! ApiCredentialEcho::project($serialized, $secrets)['complete'])) {
                        $body['complete'] = false;
                        $data = null;
                        $format = 'redacted';
                    } elseif ($numberStrings && $body['complete']) {
                        // The original JSON text is lossless and safe. Do not
                        // present a rounded number or changed type as exact.
                        $data = $response->body;
                        $format = 'text';
                    } else {
                        $format = 'json';
                    }
                }
            } elseif (! $body['complete']) {
                $data = null;
                $format = 'redacted';
            } elseif (mb_check_encoding($response->body, 'UTF-8') && ($type === '' || str_starts_with($type, 'text/')
                || in_array($type, ['application/xml', 'application/yaml', 'application/javascript', 'application/json'], true)
                || str_ends_with($type, '+xml') || str_ends_with($type, '+json'))) {
                $data = $response->body;
                $format = 'text';
            } else {
                $data = base64_encode($response->body);
                $format = 'base64';
            }
        }

        $numericTypeChanged = $format === 'json' && $numberStrings;

        return ['http_status' => $response->status, 'media_type' => $media, 'headers' => $headers,
            'data_format' => $format, 'data' => $data,
            'projection' => ['complete' => $body['complete'] && $redactedHeaders === 0 && ! $numericTypeChanged,
                'body_redacted' => ! $body['complete'], 'omitted_header_values' => $redactedHeaders,
                ...($numericTypeChanged ? ['numeric_values_as_strings' => true] : [])]];
    }

    /**
     * The body has already passed native JSON validation. Scan its number
     * tokens without touching string tokens or parsing a second JSON grammar.
     * Compare decimal value (coefficient and exponent), not binary floats.
     * If a token cannot round-trip as a JSON number, retain its exact text.
     */
    private function preserveNumbers(string $json, bool &$changed): ?string
    {
        $pattern = <<<'REGEX'
~"(?:[^"\\]++|\\.)*+"(*SKIP)(*F)|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?~s
REGEX;

        return preg_replace_callback($pattern, static function (array $match) use (&$changed): string {
            $token = $match[0];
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

    /** @param list<string> $secrets */
    private function jsonValue(mixed $value, array $secrets, bool &$complete): mixed
    {
        if ($value instanceof stdClass) {
            $safe = new stdClass;
            foreach (get_object_vars($value) as $name => $child) {
                if (! ApiCredentialEcho::project((string) $name, $secrets)['complete']) {
                    $complete = false;

                    continue;
                }
                $safe->{$name} = $this->jsonValue($child, $secrets, $complete);
            }

            return $safe;
        }
        if (is_array($value)) {
            return array_map(function (mixed $child) use ($secrets, &$complete): mixed {
                return $this->jsonValue($child, $secrets, $complete);
            }, $value);
        }
        // JSON scalars can be numeric or boolean as well as strings. Preserve
        // their types except where their value itself echoes a credential.
        $encoded = is_string($value) ? $value : json_encode($value);
        if (is_string($encoded) && ! ApiCredentialEcho::project($encoded, $secrets)['complete']) {
            $complete = false;

            return null;
        }

        return $value;
    }
}
