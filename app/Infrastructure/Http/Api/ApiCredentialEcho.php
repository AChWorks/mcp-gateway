<?php

namespace App\Infrastructure\Http\Api;

use App\Support\ValidatedJsonTokens;

/**
 * Exact credential-echo detection for REST response and diagnostic fields.
 * Never changes a wire payload or interprets the provider as an authority.
 */
final class ApiCredentialEcho
{
    // Bound diagnostic-only decoding; opaque nested encodings fail closed.
    private const DIAGNOSTIC_URL_DECODE_PASSES = 8;

    private const DIAGNOSTIC_JSON_DEPTH = 64;

    public const CREDENTIAL_OVERLAP = 'credential_overlap';

    public const INSPECTION_INCOMPLETE = 'inspection_incomplete';

    /**
     * Bounded identity for operator reconciliation; secrets, body and query
     * are never retained. Hash lets the operator compare an unredacted known
     * request path if an opaque credential-like segment was masked.
     *
     * @return array{method:string,relative_path:string,path_sha256:string}
     */
    public static function apiIdentity(string $method, string $path, string $key): array
    {
        // URL paths are diagnostic data only. Never persist a segment that
        // can be URL-decoded (even repeatedly or partially) into this key.
        // Preserve unrelated path segments for reconciliation.
        $redacted = implode('/', array_map(
            fn (string $segment): string => self::urlInspectionFailure($segment, $key) !== null
                ? '[REDACTED]' : $segment,
            explode('/', $path),
        ));
        // A credential can itself contain a literal slash and span segments;
        // retain only the fingerprint if segment-level masking cannot cover it.
        if (self::urlInspectionFailure($redacted, $key) !== null) {
            $redacted = '/[REDACTED]';
        }

        return [
            'method' => $method,
            'relative_path' => $redacted,
            'path_sha256' => hash('sha256', $path),
        ];
    }

    /**
     * A URL-encoded echo might encode only one character, mix uppercase and
     * lowercase hex digits, encode '+' as space, or nest %25 several times.
     * URL decoding converges: each valid %XX reduces length, and '+' becomes
     * space at most once. Compare before each step to retain both meanings.
     */
    private static function urlInspectionFailure(string $text, string $key): ?string
    {
        // Without either URL escape introducer, both decoders are identity.
        // The literal match still applies, including an empty key.
        if (! str_contains($text, '%') && ! str_contains($text, '+')) {
            return str_contains($text, $key) ? self::CREDENTIAL_OVERLAP : null;
        }

        // The two decoders differ only for a literal plus, including one
        // produced by an earlier percent-decoding pass. If no such input
        // was seen along the raw path, the form path is identical.
        $formMayDiffer = false;
        foreach ([false, true] as $formEncoding) {
            if ($formEncoding && ! $formMayDiffer) {
                break;
            }
            $candidate = $text;
            for ($pass = 0; $pass < self::DIAGNOSTIC_URL_DECODE_PASSES; $pass++) {
                if (str_contains($candidate, $key)) {
                    return self::CREDENTIAL_OVERLAP;
                }
                if (! $formEncoding && str_contains($candidate, '+')) {
                    $formMayDiffer = true;
                }
                $next = $formEncoding ? urldecode($candidate) : rawurldecode($candidate);
                if ($next === $candidate) {
                    continue 2;
                }
                $candidate = $next;
            }
            // Deeply nested encodings are not reliably diagnosable. Mask the
            // field if another percent decoding could still change it.
            if (str_contains($candidate, $key)) {
                return self::CREDENTIAL_OVERLAP;
            }
            if (preg_match('/%[0-9a-f]{2}/i', $candidate) === 1) {
                return self::INSPECTION_INCOMPLETE;
            }
        }

        return null;
    }

    public static function redactCredentialEcho(string $text, string $key): string
    {
        // Provider IDs and response bodies are opaque. URL decoding alone
        // misses normal JSON string escapes (e.g. \/ and \u006d), which
        // become the original key on JSON decoding. Check both forms before
        // returning provider data or recording a persistent error excerpt.
        // Only this affected field is dropped; HTTP status, safe request ID,
        // method, path fingerprint and outcome evidence remain intact.
        return (self::urlInspectionFailure($text, $key)
            ?? self::jsonInspectionFailure($text, $key)) !== null
                ? '[REDACTED]' : $text;
    }

    /**
     * Inspect JSON documents and also escaped JSON-string content in opaque
     * provider headers. Recursive handling covers JSON embedded as a string
     * inside another JSON response, including encoded keys as well as values.
     * Fail closed if nested decoding cannot be safely exhausted.
     */
    private static function jsonInspectionFailure(string $text, string $key, int $depth = 0): ?string
    {
        if ($depth >= self::DIAGNOSTIC_JSON_DEPTH) {
            return self::INSPECTION_INCOMPLETE;
        }

        // No URL decoding can change this candidate. Still inspect its JSON
        // structure and escapes, including the existing recursive depth fence.
        if (! str_contains($text, '%') && ! str_contains($text, '+')) {
            return self::jsonCandidateInspectionFailure($text, $key, $depth);
        }

        // The entire provider field might itself have been URL-encoded.
        // Inspect JSON before and after each bounded URL decoding layer;
        // decoded JSON keys/values are checked for URL encodings in turn.
        // The two decoders differ only for a literal plus, including one
        // produced by an earlier percent-decoding pass. If no such input
        // was seen along the raw path, the form path is identical.
        $formMayDiffer = false;
        foreach ([false, true] as $formEncoding) {
            if ($formEncoding && ! $formMayDiffer) {
                break;
            }
            $candidate = $text;
            for ($pass = 0; $pass < self::DIAGNOSTIC_URL_DECODE_PASSES; $pass++) {
                if (($failure = self::jsonCandidateInspectionFailure($candidate, $key, $depth)) !== null) {
                    return $failure;
                }
                if (! $formEncoding && str_contains($candidate, '+')) {
                    $formMayDiffer = true;
                }
                $next = $formEncoding ? urldecode($candidate) : rawurldecode($candidate);
                if ($next === $candidate) {
                    break;
                }
                $candidate = $next;
            }
        }

        return null;
    }

    private static function jsonCandidateInspectionFailure(string $text, string $key, int $depth): ?string
    {
        // Without escapes, only JSON objects, arrays and strings can lead to
        // further key/value inspection. Other valid scalars or invalid text
        // cannot introduce an echo here. Do not skip the next-depth fence.
        if ($depth + 1 < self::DIAGNOSTIC_JSON_DEPTH && ! str_contains($text, '\\')) {
            $offset = strspn($text, " \t\r\n");
            if (! isset($text[$offset]) || ! str_contains('{["', $text[$offset])) {
                return null;
            }
        }

        $decoded = json_decode($text, true);
        $valid = json_last_error() === JSON_ERROR_NONE;

        // Inspect every serialized JSON string token before relying on
        // associative decoding, which can coerce numeric property names
        // or discard earlier duplicate properties. The shared byte scanner
        // cannot exhaust PCRE on large, valid escaped JSON strings.
        if (str_contains($text, '\\')) {
            if ($valid) {
                $tokens = ValidatedJsonTokens::scan($text);
                foreach ($tokens as $start => $end) {
                    if ($text[$start] === '"'
                        && ($failure = self::quotedTokenInspectionFailure(substr($text, $start, $end - $start), $key, $depth)) !== null) {
                        return $failure;
                    }
                }
                if (! $tokens->getReturn()) {
                    return self::INSPECTION_INCOMPLETE;
                }
            } else {
                // Opaque, non-JSON provider fields keep the established
                // conservative fragment inspection and fail-closed policy.
                $count = preg_match_all('/"(?:\\\\.|[^"\\\\])*"/s', $text, $tokens);
                if ($count === false) {
                    return self::INSPECTION_INCOMPLETE;
                }
                foreach ($tokens[0] as $token) {
                    if (($failure = self::quotedTokenInspectionFailure($token, $key, $depth)) !== null) {
                        return $failure;
                    }
                }
            }
        }

        if ($valid) {
            return self::jsonValueInspectionFailure($decoded, $key, $depth + 1);
        }

        // A request ID is not necessarily a JSON document, but can contain
        // JSON string escapes. Decode its contents as a quoted JSON string
        // without changing the actual upstream response or request URL.
        if (! str_contains($text, '\\')) {
            return null;
        }
        $unescaped = json_decode('"'.$text.'"', true);
        if (json_last_error() === JSON_ERROR_NONE && is_string($unescaped)) {
            return $unescaped !== $text
                ? (self::urlInspectionFailure($unescaped, $key)
                    ?? self::jsonInspectionFailure($unescaped, $key, $depth + 1))
                : null;
        }

        // Malformed/too-deep JSON or an invalid opaque string containing
        // recognizable JSON escape syntax cannot be safely inspected.
        return preg_match('/\\\\(?:u[0-9a-f]{4}|["\\\\\/bfnrt])/i', $text) === 1 ? self::INSPECTION_INCOMPLETE : null;
    }

    private static function quotedTokenInspectionFailure(string $token, string $key, int $depth): ?string
    {
        $string = json_decode($token, true);

        return json_last_error() === JSON_ERROR_NONE && is_string($string)
            ? (self::urlInspectionFailure($string, $key)
                ?? self::jsonInspectionFailure($string, $key, $depth + 1))
            : null;
    }

    private static function jsonValueInspectionFailure(mixed $value, string $key, int $depth): ?string
    {
        if ($depth >= self::DIAGNOSTIC_JSON_DEPTH) {
            return self::INSPECTION_INCOMPLETE;
        }
        if (is_array($value)) {
            foreach ($value as $name => $part) {
                if (is_string($name)
                    && ($failure = self::urlInspectionFailure($name, $key)
                        ?? self::jsonInspectionFailure($name, $key, $depth + 1)) !== null) {
                    return $failure;
                }
                if (($failure = self::jsonValueInspectionFailure($part, $key, $depth + 1)) !== null) {
                    return $failure;
                }
            }

            return null;
        }

        return is_string($value)
            ? (self::urlInspectionFailure($value, $key)
                ?? self::jsonInspectionFailure($value, $key, $depth + 1))
            : null;
    }

    /**
     * Minimal keys for this existence-only detector. A nonempty substring
     * detects every occurrence of a longer key in the same decoded candidate;
     * fail-closed decoding decisions are independent of the key. Keep the
     * original credential inventory for callers that need exact values.
     *
     * @param  list<string>  $secrets
     * @return list<string>
     */
    public static function matchKeys(array $secrets): array
    {
        $keys = [];
        foreach ($secrets as $secret) {
            if ($secret === '') {
                continue;
            }
            foreach ($keys as $index => $key) {
                if (str_contains($secret, $key)) {
                    continue 2;
                }
                if (str_contains($key, $secret)) {
                    unset($keys[$index]);
                }
            }
            $keys[] = $secret;
        }

        return array_values($keys);
    }

    /**
     * @param  list<string>  $secrets
     * @return array{value:string,complete:bool}
     */
    public static function project(string $value, array $secrets): array
    {
        return self::inspectionFailure($value, $secrets) !== null
            ? ['value' => '[REDACTED]', 'complete' => false]
            : ['value' => $value, 'complete' => true];
    }

    /**
     * The first observed protection failure, not proof that all checks ran.
     * Incomplete inspection never establishes absence of credential material.
     * Keep the existing short-circuit and fail-closed decisions; report only
     * a fixed reason, never matched values, locations or inspected bytes.
     *
     * @param  list<string>  $secrets
     */
    public static function inspectionFailure(string $value, array $secrets): ?string
    {
        foreach ($secrets as $secret) {
            if ($secret !== '' && ($failure = self::urlInspectionFailure($value, $secret)
                ?? self::jsonInspectionFailure($value, $secret)) !== null) {
                return $failure;
            }
        }

        return null;
    }
}
