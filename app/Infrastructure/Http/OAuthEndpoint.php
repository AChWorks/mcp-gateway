<?php

namespace App\Infrastructure\Http;

/**
 * Exact OAuth metadata or registered endpoint, including an opaque query.
 *
 * This value establishes URL syntax, not authority. The caller must bind it
 * to the selected issuer/resource/registration and supply a current send
 * fence. DNS, public-address, TLS and redirect policy still apply on send.
 */
final readonly class OAuthEndpoint
{
    private function __construct(public string $url, public string $baseUrl, public ?string $query) {}

    public static function fromUrl(string $url, bool $allowHttp = false): self
    {
        // Use the existing ordinary endpoint budget. Reject ambiguous URI
        // syntax before splitting the query; never normalize issuer identity.
        if ($url === '' || strlen($url) > 2048 || preg_match('/[\x00-\x20\x7f\\\\]/', $url) === 1
            || preg_match('/%(?![a-fA-F0-9]{2})/', $url) === 1) {
            throw new UnsafeOutboundTarget('OAuth endpoint URL is invalid.', 'invalid_url');
        }
        $parts = parse_url($url);
        if (! is_array($parts) || ! in_array(strtolower((string) ($parts['scheme'] ?? '')), $allowHttp ? ['https', 'http'] : ['https'], true)
            || ! is_string($parts['host'] ?? null) || $parts['host'] === ''
            || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])) {
            throw new UnsafeOutboundTarget('OAuth endpoint must be an exact HTTPS URL.', 'unsupported_url_components');
        }
        $query = $parts['query'] ?? null;
        $baseUrl = explode('?', $url, 2)[0];

        return new self($url, $baseUrl, $query);
    }

    /** Keep the existing query bytes and append only newly encoded parameters.
     *
     * @param  array<string,string>  $parameters
     */
    public function authorizationUrl(array $parameters): string
    {
        // A provider may require a fixed query (e.g. tenant routing). It may
        // not override the OAuth request's client, redirect, state, or other
        // protocol parameters by supplying duplicate names.
        $reserved = ['response_type', 'client_id', 'redirect_uri', 'scope', 'state', 'resource',
            'code_challenge', 'code_challenge_method', 'response_mode', 'request', 'request_uri'];
        $this->assertNoConflictingQuery(array_merge($reserved, array_keys($parameters)));

        return $this->baseUrl.'?'.($this->query === null || $this->query === '' ? '' : $this->query.'&')
            .http_build_query($parameters, '', '&', PHP_QUERY_RFC3986);
    }

    /** @param list<string> $names */
    public function assertNoConflictingQuery(array $names): void
    {
        foreach (preg_split('/[&;]/', $this->query ?? '') ?: [] as $field) {
            $name = urldecode(explode('=', $field, 2)[0]);
            // Also reject array-shaped variants used by some form parsers.
            $name = explode('[', $name, 2)[0];
            if (in_array($name, $names, true)) {
                throw new UnsafeOutboundTarget('OAuth endpoint contains a conflicting parameter.', 'invalid_oauth_endpoint');
            }
        }
    }
}
