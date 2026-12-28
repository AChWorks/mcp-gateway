<?php

namespace App\Infrastructure\OAuth;

use RuntimeException;

final class RegisteredClients
{
    /** @return array<string,array<string,mixed>> */
    public static function profiles(): array
    {
        $entries = json_decode((string) config('oauth.registered_clients', '{}'), true, flags: JSON_THROW_ON_ERROR);
        if (! is_array($entries)) {
            throw new RuntimeException('Expected a map of registered OAuth clients.');
        }
        $profiles = [];
        foreach ($entries as $key => $entry) {
            $method = $entry['method'] ?? null;
            $callbacks = $entry['redirect_uris'] ?? null;
            $hash = $entry['secret_sha256'] ?? null;
            if (! is_string($key) || ! preg_match('/^[a-z][a-z0-9_-]{0,39}$/D', $key)
                || ! is_array($entry) || array_diff(array_keys($entry), ['name', 'method', 'redirect_uris', 'secret_sha256'])
                || ! in_array($method, ['none', 'client_secret_post', 'client_secret_basic'], true)
                || ! is_array($callbacks) || ! array_is_list($callbacks) || $callbacks === []
                || ($method === 'none' ? array_key_exists('secret_sha256', $entry) : ! is_string($hash) || ! preg_match('/^[a-f0-9]{64}$/D', $hash))) {
                throw new RuntimeException('Invalid registered OAuth client settings.');
            }
            foreach ($callbacks as $uri) {
                if (! is_string($uri) || ! self::validCallback($uri)) {
                    throw new RuntimeException('Invalid registered OAuth callback.');
                }
            }
            $profiles['app_'.$key] = [
                'client_id' => 'app_'.$key, 'display_name' => $entry['name'] ?? null,
                'strategy' => $method, 'enabled' => true, 'redirect_uris' => $callbacks,
                'secret_sha256' => $hash,
            ];
        }

        return $profiles;
    }

    private static function validCallback(string $uri): bool
    {
        if (strlen($uri) > 2048 || ! filter_var($uri, FILTER_VALIDATE_URL)
            || strpbrk($uri, '\\#*') !== false) {
            return false;
        }
        $parts = parse_url($uri);
        if (! is_array($parts) || isset($parts['user']) || isset($parts['pass']) || ($parts['port'] ?? 1) < 1) {
            return false;
        }

        return ($parts['scheme'] ?? '') === 'https' || self::loopback($uri);
    }

    public static function loopback(string $uri): bool
    {
        return preg_match('~^http://(?:127\.0\.0\.1|localhost|\[::1\]):[1-9][0-9]{0,4}/~D', $uri) === 1;
    }
}
