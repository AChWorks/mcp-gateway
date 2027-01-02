<?php

namespace App\Support;

use Illuminate\Http\Request;

/**
 * Only allowlisted, non-secret form values may be restored after a redirect.
 * A URL containing opaque credentials or signed components must not enter
 * session old input, including when a connector reports a policy rejection.
 */
final class TargetFormInput
{
    private const TLS_FIELDS = [
        'base_url' => 'wp_verify_tls',
        'api_base_url' => 'api_verify_tls',
        'api_spec_url' => 'api_spec_verify_tls',
        'rest_base_url' => 'rest_verify_tls',
        'rest_spec_url' => 'rest_spec_verify_tls',
        'mcp_endpoint_url' => 'mcp_verify_tls',
    ];

    public static function originKey(mixed $url): string
    {
        $parts = is_string($url) ? parse_url($url) : false;
        if (! isset($parts['scheme'], $parts['host']) || strtolower($parts['scheme']) !== 'https') {
            return '';
        }

        return hash('sha256', strtolower($parts['host']).':'.($parts['port'] ?? 443));
    }

    // Native submissions can carry an unchanged, unchecked box to a new host.
    public static function resetMovedPreferences(Request $request): void
    {
        foreach (self::TLS_FIELDS as $url => $field) {
            $marker = $request->input($field.'_origin');
            if ($marker !== null && $marker !== self::originKey($request->input($url))) {
                $request->merge([$field => '1']);
            }
        }
    }

    /** @param list<string> $fields
     * @return array<string, mixed>
     */
    public static function replayable(Request $request, array $fields): array
    {
        $input = $request->only($fields);
        foreach ($input as $field => $value) {
            if (($field === 'url' || str_ends_with($field, '_url')) && ! self::safeUrl($value, isset(self::TLS_FIELDS[$field]))) {
                unset($input[$field]);
            } elseif (in_array($field, ['rest_probe_path', 'api_probe_path'], true)
                && (! is_string($value) || strpbrk($value, '?#') !== false)) {
                unset($input[$field]);
            }
        }

        foreach (self::TLS_FIELDS as $url => $field) {
            if (! isset($input[$url])) {
                unset($input[$field]);
            }
        }

        return $input;
    }

    private static function safeUrl(mixed $url, bool $allowHttp = false): bool
    {
        if (! is_string($url) || $url === '' || preg_match('/[\\x00-\\x20\\x7f]/', $url) === 1) {
            return false;
        }

        $parts = parse_url($url);

        return is_array($parts)
            && in_array(strtolower((string) ($parts['scheme'] ?? '')), $allowHttp ? ['https', 'http'] : ['https'], true)
            && is_string($parts['host'] ?? null) && $parts['host'] !== ''
            && ! isset($parts['user']) && ! isset($parts['pass'])
            && ! isset($parts['query']) && ! isset($parts['fragment']);
    }
}
