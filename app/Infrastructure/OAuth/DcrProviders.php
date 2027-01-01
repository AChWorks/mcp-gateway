<?php

namespace App\Infrastructure\OAuth;

use RuntimeException;

/** Admission policy only. Existing registrations keep immutable callbacks and credentials. */
final class DcrProviders
{
    public const STRATEGIES = ['none' => 'dcr_public', 'client_secret_post' => 'dcr_client_secret_post'];

    private const CLAUDE = 'https://claude.ai/api/mcp/auth_callback';

    public static function chatGptCallback(string $uri): bool
    {
        return $uri === 'https://chatgpt.com/connector_platform_oauth_redirect'
            || preg_match('~^https://chatgpt[.]com/connector/oauth/[A-Za-z0-9_-]{1,128}$~D', $uri) === 1;
    }

    /** @return array<string,array{name:string,method:string}> */
    public static function callbacks(): array
    {
        $entries = json_decode((string) config('oauth.dcr.providers', '[]'));
        if (! is_array($entries)) {
            throw new RuntimeException('Expected a JSON list of OAuth DCR providers.');
        }

        $callbacks = [self::CLAUDE => ['name' => 'Claude', 'method' => 'none']];
        $names = ['chatgpt', 'claude'];
        foreach ($entries as $entry) {
            $name = $entry->name ?? null;
            $method = $entry->method ?? null;
            $uris = $entry->redirect_uris ?? null;
            if (! is_object($entry) || array_diff(array_keys((array) $entry), ['name', 'method', 'redirect_uris'])
                || ! is_string($name) || $name === '' || trim($name) !== $name || mb_strlen($name.' (DCR)') > 160
                || preg_match('/\p{C}/u', $name) || in_array(mb_strtolower($name), $names, true)
                || ! is_string($method) || ! isset(self::STRATEGIES[$method])
                || ! is_array($uris) || $uris === []) {
                throw new RuntimeException('Invalid or conflicting OAuth DCR provider settings.');
            }
            $names[] = mb_strtolower($name);
            foreach ($uris as $uri) {
                if (! is_string($uri) || ! str_starts_with($uri, 'https://') || ! RegisteredClients::validCallback($uri)
                    || self::chatGptCallback($uri) || isset($callbacks[$uri])) {
                    throw new RuntimeException('Invalid or conflicting OAuth DCR callback.');
                }
                $callbacks[$uri] = ['name' => $name, 'method' => $method];
            }
        }

        return $callbacks;
    }

    /**
     * @param  non-empty-list<mixed>  $uris
     * @return array{name:string,method:string}
     */
    public static function resolve(array $uris, mixed $requestedMethod): array
    {
        $callbacks = self::callbacks();
        $provider = null;
        foreach ($uris as $uri) {
            if (! is_string($uri) || strlen($uri) > 2048) {
                throw new DcrProviderRejected('invalid_callback');
            }
            $match = self::chatGptCallback($uri)
                ? ['name' => 'ChatGPT', 'method' => 'client_secret_post']
                : ($callbacks[$uri] ?? null);
            if ($match === null || ($provider !== null && $provider !== $match)) {
                throw new DcrProviderRejected($match === null ? 'callback_not_allowed' : 'mixed_providers');
            }
            $provider = $match;
        }
        if ($requestedMethod !== null && $provider['method'] !== $requestedMethod) {
            throw new DcrProviderRejected('method_mismatch');
        }

        return $provider;
    }
}
