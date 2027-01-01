<?php

namespace App\Infrastructure\OAuth;

use App\Infrastructure\Http\OAuthEndpoint;
use App\Infrastructure\Http\OutboundTargetPolicy;
use RuntimeException;

final class PublicCimdProviders
{
    public const CLAUDE_CALLBACK = 'https://claude.ai/api/mcp/auth_callback';

    /** @return array<string,array<string,mixed>> */
    public static function profiles(): array
    {
        $entries = json_decode((string) config('oauth.cimd_providers', '{}'));
        if (! is_object($entries) || property_exists($entries, 'claude')) {
            throw new RuntimeException('Expected a map of additional public CIMD providers.');
        }
        $profiles = [];
        $entries = ['claude' => (object) [
            'name' => 'Claude',
            'client_id' => 'https://claude.ai/oauth/mcp-oauth-client-metadata',
            'redirect_uris' => [self::CLAUDE_CALLBACK],
        ]] + (array) $entries;
        $names = ['chatgpt'];
        foreach ($entries as $key => $entry) {
            $name = $entry->name ?? null;
            $id = $entry->client_id ?? null;
            $uris = $entry->redirect_uris ?? null;
            if (! is_string($key) || ! preg_match('/^[a-z][a-z0-9_-]{0,42}$/D', $key) || ! is_object($entry)
                || array_diff(array_keys((array) $entry), ['name', 'client_id', 'redirect_uris'])
                || ! is_string($name) || trim($name) !== $name || $name === '' || mb_strlen($name.' (CIMD)') > 160
                || preg_match('/\p{C}/u', $name) || in_array(mb_strtolower($name), $names, true)
                || ! is_string($id) || ! str_starts_with($id, 'https://') || strlen($id) > 255
                || ! filter_var($id, FILTER_VALIDATE_URL) || trim((string) parse_url($id, PHP_URL_PATH), '/') === ''
                || ! is_array($uris) || $uris === []) {
                throw new RuntimeException('Invalid or conflicting public CIMD provider settings.');
            }
            $endpoint = OAuthEndpoint::fromUrl($id);
            app(OutboundTargetPolicy::class)->assertOAuthEndpointSyntax($endpoint);
            foreach ($uris as $uri) {
                if (! is_string($uri) || ! str_starts_with($uri, 'https://') || ! RegisteredClients::validCallback($uri)) {
                    throw new RuntimeException('Invalid public CIMD callback.');
                }
            }
            $names[] = mb_strtolower($name);
            $profiles['cimd_'.$key] = [
                'client_id' => $id, 'display_name' => $name.' (CIMD)', 'strategy' => 'cimd_public',
                'enabled' => true, 'redirect_uris' => $uris,
            ];
        }

        return $profiles;
    }
}
