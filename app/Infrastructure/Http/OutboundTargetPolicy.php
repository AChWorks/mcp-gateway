<?php

namespace App\Infrastructure\Http;

final class OutboundTargetPolicy
{
    public function __construct(
        private readonly DnsResolver $dns,
        private readonly PublicIpAddressPolicy $ipPolicy,
        private readonly ?string $webEndpoint = null,
        private readonly bool $verifyCertificate = true,
    ) {}

    /** Bind transport choices to one operator-supplied URL, never to discovered links. */
    public function forWebEndpoint(string $url, bool $verifyCertificate = true): self
    {
        $base = explode('?', trim($url), 2)[0];
        $parts = $this->parseWebUrl($base, 2048, true);
        $parts['path'] = '';

        return new self($this->dns, $this->ipPolicy, $this->buildUrl($parts, false), $verifyCertificate);
    }

    public function verifiesCertificate(string $url): bool
    {
        if ($this->verifyCertificate || $this->webEndpoint === null) {
            return true;
        }

        $parts = $this->parseWebUrl(explode('?', $url, 2)[0], null);
        $parts['path'] = '';

        return $this->buildUrl($parts, false) !== $this->webEndpoint;
    }

    public function canonicalBaseUrl(string $url): string
    {
        $parts = $this->parseWebUrl($url, 1024);
        $canonical = $this->buildUrl($parts, true);
        $this->resolvePublicAddresses($parts['host']);

        return $canonical;
    }

    /**
     * Narrow exception for a ChatGPT-issued expiring file download URL.
     *
     * General remote endpoint validation deliberately prohibits queries.
     * Here, query parameters are opaque bearer-like tokens and MUST remain
     * private and unmodified. Only one exact trusted file origin is eligible;
     * the existing DNS/public-IP pinning, TLS and no-redirect rules still apply.
     */
    public function validateChatgptFileUrl(string $url, ?int $deadlineNs = null): ValidatedOutboundUrl
    {
        if ($url === '' || strlen($url) > 8192 || preg_match('/[\x00-\x20\x7f]/', $url) === 1) {
            throw new UnsafeOutboundTarget('Private file URL is invalid.', 'invalid_url');
        }
        $parts = parse_url($url);
        if (! is_array($parts)
            || strtolower((string) ($parts['scheme'] ?? '')) !== 'https'
            || strtolower((string) ($parts['host'] ?? '')) !== 'files.oaiusercontent.com'
            || ! is_string($parts['path'] ?? null) || $parts['path'] === ''
            || isset($parts['port']) || isset($parts['user']) || isset($parts['pass'])
            || isset($parts['fragment'])) {
            throw new UnsafeOutboundTarget('Private file URL origin is not allowed.', 'origin_not_allowed');
        }
        // Reuse the normal strict path/canonical-host and DNS checks, without
        // interpreting signed query bytes as a new origin, or logging them.
        $base = $this->validate('https://files.oaiusercontent.com'.$parts['path'], 8192, $deadlineNs);

        return new ValidatedOutboundUrl(
            $base->url.(isset($parts['query']) ? '?'.$parts['query'] : ''),
            $base->host, $base->port, $base->addresses,
        );
    }

    /** Syntax only: discovery must not depend on DNS for unselected issuers or optional endpoints. */
    public function assertOAuthEndpointSyntax(OAuthEndpoint $endpoint): void
    {
        $this->parseWebUrl($endpoint->baseUrl, 2048);
    }

    /** Narrow OAuth-only query support; ordinary connector URL rules are unchanged. */
    public function validateOAuthEndpoint(OAuthEndpoint $endpoint, ?int $deadlineNs = null): ValidatedOutboundUrl
    {
        $base = $this->validate($endpoint->baseUrl, 2048, $deadlineNs);

        return new ValidatedOutboundUrl(
            $base->url.($endpoint->query === null ? '' : '?'.$endpoint->query),
            $base->host, $base->port, $base->addresses,
        );
    }

    /**
     * An explicitly registered API description is an exact resource URL, not
     * an API base. Keep its routing query intact; destination validation is
     * identical to the ordinary HTTPS policy.
     */
    public function validateApiDocumentUrl(string $url, int $maxLength = 2048, ?int $deadlineNs = null): ValidatedOutboundUrl
    {
        return $this->validateRegisteredEndpointUrl($url, $maxLength, $deadlineNs);
    }

    /** Exact, connector-owned resource URL; ordinary base URL policy stays unchanged. */
    public function validateRegisteredEndpointUrl(string $url, int $maxLength = 2048, ?int $deadlineNs = null): ValidatedOutboundUrl
    {
        $url = trim($url);
        if (! str_contains($url, '?')) {
            return $this->validate($url, $maxLength, $deadlineNs);
        }
        $parts = parse_url($url);
        if (strlen($url) > $maxLength || preg_match('/[\x00-\x20\x7f\\\\]/', $url) === 1
            || ! is_array($parts) || isset($parts['fragment']) || ! isset($parts['query'])
            || ! RegisteredEndpointQuery::valid($parts['query'])) {
            throw new UnsafeOutboundTarget('Registered endpoint URL is invalid.', 'invalid_url');
        }
        $base = $this->validate(explode('?', $url, 2)[0], $maxLength, $deadlineNs);

        // PSR-7 transports serialize an empty query without its delimiter.
        // Use that same identity for enrollment, fetching and local refs.
        return new ValidatedOutboundUrl(
            $base->url.($parts['query'] === '' ? '' : '?'.$parts['query']),
            $base->host, $base->port, $base->addresses,
        );
    }

    public function validate(string $url, int $maxLength = 2048, ?int $deadlineNs = null): ValidatedOutboundUrl
    {
        return $this->validateWebUrl($url, $maxLength, $deadlineNs);
    }

    /**
     * Ordinary registered API operations carry a dynamic path, not a
     * persisted endpoint identity. The incoming request budget and actual
     * HTTP/provider capacity still apply; all destination checks are shared.
     */
    public function validateApiOperationUrl(string $url, ?int $deadlineNs = null): ValidatedOutboundUrl
    {
        return $this->validateWebUrl($url, null, $deadlineNs);
    }

    private function validateWebUrl(string $url, ?int $maxLength, ?int $deadlineNs): ValidatedOutboundUrl
    {
        $parts = $this->parseWebUrl($url, $maxLength);
        $canonical = $this->buildUrl($parts, false);
        $addresses = $this->resolvePublicAddresses($parts['host'], $deadlineNs);

        return new ValidatedOutboundUrl(
            $canonical,
            $parts['host'],
            $parts['port'],
            $addresses,
        );
    }

    public function appendPath(string $canonicalBaseUrl, string $absolutePath): string
    {
        if ($absolutePath === '' || $absolutePath[0] !== '/' || str_contains($absolutePath, '?') || str_contains($absolutePath, '#')) {
            throw new UnsafeOutboundTarget('Outbound metadata path is invalid.', 'invalid_path');
        }

        $parts = $this->parseWebUrl($canonicalBaseUrl, 1024);
        $basePath = rtrim($parts['path'], '/');
        $parts['path'] = $basePath.$absolutePath;

        return $this->buildUrl($parts, false);
    }

    public function assertSameOrigin(string $url, string $canonicalBaseUrl, bool $registeredEndpoint = false): ValidatedOutboundUrl
    {
        $candidate = $registeredEndpoint ? $this->validateRegisteredEndpointUrl($url) : $this->validate($url);
        $base = $this->parseWebUrl($canonicalBaseUrl, 1024);
        $basePort = $base['port'];

        if ($base['scheme'] !== parse_url($candidate->url, PHP_URL_SCHEME) || ! hash_equals($base['host'], $candidate->host) || $basePort !== $candidate->port) {
            throw new UnsafeOutboundTarget('Outbound metadata points to a different origin.', 'origin_mismatch');
        }

        return $candidate;
    }

    /**
     * @return array{scheme:string,host:string,port:int,path:string}
     */
    private function parseWebUrl(string $url, ?int $maxLength, bool $registering = false): array
    {
        $url = trim($url);
        if ($url === '' || ($maxLength !== null && strlen($url) > $maxLength) || preg_match('/[\x00-\x20\x7f]/', $url) === 1) {
            throw new UnsafeOutboundTarget('Outbound target URL is invalid.', 'invalid_url');
        }

        $parts = parse_url($url);
        if (! is_array($parts)) {
            throw new UnsafeOutboundTarget('Outbound target URL is malformed.', 'invalid_url');
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        if ($scheme !== 'https' && ($scheme !== 'http' || (! $registering && $this->webEndpoint === null))) {
            throw new UnsafeOutboundTarget('Outbound targets must use HTTPS.', 'https_required');
        }
        if (isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])) {
            throw new UnsafeOutboundTarget('Outbound target URL contains unsupported components.', 'unsupported_url_components');
        }

        $host = strtolower(trim((string) ($parts['host'] ?? ''), '[]'));
        if ($host === '' || strlen($host) > 253 || preg_match('/[^\x20-\x7e]/', $host) === 1) {
            throw new UnsafeOutboundTarget('Outbound target host is invalid.', 'invalid_host');
        }

        if (filter_var($host, FILTER_VALIDATE_IP) === false) {
            $host = rtrim($host, '.');
            if ($host === '' || ! $this->validDnsName($host)) {
                throw new UnsafeOutboundTarget('Outbound target host is invalid.', 'invalid_host');
            }
        }

        $port = $parts['port'] ?? ($scheme === 'http' ? 80 : 443);
        if ($port < 1) {
            throw new UnsafeOutboundTarget('Outbound target port is invalid.');
        }

        $path = (string) ($parts['path'] ?? '');
        if ($path !== '') {
            $decodedPath = rawurldecode($path);
            if (str_contains($decodedPath, '\\') || preg_match('~(?:^|/)\.{1,2}(?:/|$)~', $decodedPath) === 1) {
                throw new UnsafeOutboundTarget('Outbound target path is ambiguous.', 'invalid_path');
            }
            if ($path[0] !== '/') {
                throw new UnsafeOutboundTarget('Outbound target path is invalid.', 'invalid_path');
            }
        }

        $parsed = compact('scheme', 'host', 'port', 'path');
        if ($scheme === 'http' && ! $registering && $this->buildUrl([...$parsed, 'path' => ''], false) !== $this->webEndpoint) {
            throw new UnsafeOutboundTarget('HTTP origin differs from the registered destination.', 'origin_mismatch');
        }

        return $parsed;
    }

    private function validDnsName(string $host): bool
    {
        $labels = explode('.', $host);
        if (count($labels) < 2) {
            return false;
        }

        foreach ($labels as $label) {
            if ($label === '' || strlen($label) > 63 || preg_match('/^(?!-)[a-z0-9-]+(?<!-)$/', $label) !== 1) {
                return false;
            }
        }

        return true;
    }

    /** @param array{scheme:string,host:string,port:int,path:string} $parts */
    private function buildUrl(array $parts, bool $base): string
    {
        $host = str_contains($parts['host'], ':') ? '['.$parts['host'].']' : $parts['host'];
        $port = $parts['port'] !== ($parts['scheme'] === 'http' ? 80 : 443) ? ':'.$parts['port'] : '';
        $path = $parts['path'];
        if ($base) {
            $path = rtrim($path, '/');
        }

        return $parts['scheme'].'://'.$host.$port.$path;
    }

    /** @return list<string> */
    private function resolvePublicAddresses(string $host, ?int $deadlineNs = null): array
    {
        // Numeric literals are already the destination: never ascribe their
        // policy rejection to a DNS lookup, nor consult an external resolver.
        $literal = filter_var($host, FILTER_VALIDATE_IP) !== false;
        $addresses = $literal ? [$host] : $this->dns->resolve($host, $deadlineNs);
        if ($addresses === []) {
            throw new UnsafeOutboundTarget('Outbound target host did not resolve to an address.', 'dns_no_address');
        }

        foreach ($addresses as $address) {
            if (! $this->ipPolicy->isPublic($address)) {
                throw new UnsafeOutboundTarget('Outbound target contains a non-public address.', 'dns_non_public', $address, $literal ? 'literal' : 'dns');
            }
        }

        return $addresses;
    }
}
