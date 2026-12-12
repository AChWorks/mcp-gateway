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
            fn (string $segment): string => self::containsCredentialEcho($segment, $key)
                ? '[REDACTED]' : $segment,
            explode('/', $path),
        ));
        // A credential can itself contain a literal slash and span segments;
        // retain only the fingerprint if segment-level masking cannot cover it.
        if (self::containsCredentialEcho($redacted, $key)) {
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
    private static function containsCredentialEcho(string $text, string $key): bool
    {
        // Without either URL escape introducer, both decoders are identity.
        // The literal match still applies, including an empty key.
        if (! str_contains($text, '%') && ! str_contains($text, '+')) {
            return str_contains($text, $key);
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
                    return true;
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
            if (str_contains($candidate, $key) || preg_match('/%[0-9a-f]{2}/i', $candidate) === 1) {
                return true;
            }
        }

        return false;
    }

    public static function redactCredentialEcho(string $text, string $key): string
    {
        // Provider IDs and response bodies are opaque. URL decoding alone
        // misses normal JSON string escapes (e.g. \/ and \u006d), which
        // become the original key on JSON decoding. Check both forms before
        // returning provider data or recording a persistent error excerpt.
        // Only this affected field is dropped; HTTP status, safe request ID,
        // method, path fingerprint and outcome evidence remain intact.
        return self::containsCredentialEcho($text, $key)
            || self::jsonContainsCredentialEcho($text, $key)
                ? '[REDACTED]' : $text;
    }

    /**
     * Inspect JSON documents and also escaped JSON-string content in opaque
     * provider headers. Recursive handling covers JSON embedded as a string
     * inside another JSON response, including encoded keys as well as values.
     * Fail closed if nested decoding cannot be safely exhausted.
     */
    private static function jsonContainsCredentialEcho(string $text, string $key, int $depth = 0): bool
    {
        if ($depth >= self::DIAGNOSTIC_JSON_DEPTH) {
            return true;
        }

        // No URL decoding can change this candidate. Still inspect its JSON
        // structure and escapes, including the existing recursive depth fence.
        if (! str_contains($text, '%') && ! str_contains($text, '+')) {
            return self::jsonCandidateContainsCredentialEcho($text, $key, $depth);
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
                if (self::jsonCandidateContainsCredentialEcho($candidate, $key, $depth)) {
                    return true;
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

        return false;
    }

    private static function jsonCandidateContainsCredentialEcho(string $text, string $key, int $depth): bool
    {
        // Without escapes, only JSON objects, arrays and strings can lead to
        // further key/value inspection. Other valid scalars or invalid text
        // cannot introduce an echo here. Do not skip the next-depth fence.
        if ($depth + 1 < self::DIAGNOSTIC_JSON_DEPTH && ! str_contains($text, '\\')) {
            $offset = strspn($text, " \t\r\n");
            if (! isset($text[$offset]) || ! str_contains('{["', $text[$offset])) {
                return false;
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
                    if ($text[$start] === '"' && self::quotedTokenContainsCredentialEcho(substr($text, $start, $end - $start), $key, $depth)) {
                        return true;
                    }
                }
                if (! $tokens->getReturn()) {
                    return true;
                }
            } else {
                // Opaque, non-JSON provider fields keep the established
                // conservative fragment inspection and fail-closed policy.
                $count = preg_match_all('/"(?:\\\\.|[^"\\\\])*"/s', $text, $tokens);
                if ($count === false) {
                    return true;
                }
                foreach ($tokens[0] as $token) {
                    if (self::quotedTokenContainsCredentialEcho($token, $key, $depth)) {
                        return true;
                    }
                }
            }
        }

        if ($valid) {
            return self::jsonValueContainsCredentialEcho($decoded, $key, $depth + 1);
        }

        // A request ID is not necessarily a JSON document, but can contain
        // JSON string escapes. Decode its contents as a quoted JSON string
        // without changing the actual upstream response or request URL.
        if (! str_contains($text, '\\')) {
            return false;
        }
        $unescaped = json_decode('"'.$text.'"', true);
        if (json_last_error() === JSON_ERROR_NONE && is_string($unescaped)) {
            return $unescaped !== $text
                && (self::containsCredentialEcho($unescaped, $key)
                    || self::jsonContainsCredentialEcho($unescaped, $key, $depth + 1));
        }

        // Malformed/too-deep JSON or an invalid opaque string containing
        // recognizable JSON escape syntax cannot be safely inspected.
        return preg_match('/\\\\(?:u[0-9a-f]{4}|["\\\\\/bfnrt])/i', $text) === 1;
    }

    private static function quotedTokenContainsCredentialEcho(string $token, string $key, int $depth): bool
    {
        $string = json_decode($token, true);

        return json_last_error() === JSON_ERROR_NONE && is_string($string)
            && (self::containsCredentialEcho($string, $key)
                || self::jsonContainsCredentialEcho($string, $key, $depth + 1));
    }

    private static function jsonValueContainsCredentialEcho(mixed $value, string $key, int $depth): bool
    {
        if ($depth >= self::DIAGNOSTIC_JSON_DEPTH) {
            return true;
        }
        if (is_array($value)) {
            foreach ($value as $name => $part) {
                if (is_string($name)
                    && (self::containsCredentialEcho($name, $key)
                        || self::jsonContainsCredentialEcho($name, $key, $depth + 1))) {
                    return true;
                }
                if (self::jsonValueContainsCredentialEcho($part, $key, $depth + 1)) {
                    return true;
                }
            }

            return false;
        }

        return is_string($value)
            && (self::containsCredentialEcho($value, $key)
                || self::jsonContainsCredentialEcho($value, $key, $depth + 1));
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
        foreach ($secrets as $secret) {
            if ($secret !== '' && (self::containsCredentialEcho($value, $secret)
                || self::jsonContainsCredentialEcho($value, $secret))) {
                return ['value' => '[REDACTED]', 'complete' => false];
            }
        }

        return ['value' => $value, 'complete' => true];
    }
}
