<?php

namespace App\Infrastructure\Connectors\GenericRest;

use App\Infrastructure\Http\Api\ApiWireParameters;
use App\Infrastructure\Http\OutboundRequestException;

/**
 * Request-local authentication slots from the exact bound credential, not
 * from OpenAPI or the MCP client. Provider headers and cookies may be
 * supplied by the operator without creating a new connector implementation.
 */
final readonly class RestAuthentication
{
    /**
     * @param  list<array{location:string,name:string,value:string}>  $slots
     * @param  list<string>  $secrets
     */
    private function __construct(private array $slots, private array $secrets) {}

    /** @param array<array-key,mixed> $bindings */
    public static function fromBindings(#[\SensitiveParameter] array $bindings): self
    {
        $slots = [];
        $secrets = [];
        foreach ($bindings as $binding) {
            if (! is_array($binding) || ! is_string($binding['mode'] ?? null)) {
                self::invalid('Invalid API authentication configuration.');
            }
            $mode = $binding['mode'];
            if ($mode === 'none') {
                continue;
            }
            $secret = $binding['secret'] ?? null;
            if (! is_string($secret) || $secret === '' || preg_match('/[\x00-\x1f\x7f]/', $secret) === 1) {
                self::invalid('API credential is missing or malformed.');
            }
            $secrets[] = $secret;
            if ($mode === 'bearer') {
                if (preg_match('/^[A-Za-z0-9._~+\/-]+={0,}$/D', $secret) !== 1) {
                    self::invalid('Bearer token format is invalid.');
                }
                $slot = ['location' => 'header', 'name' => 'Authorization', 'value' => 'Bearer '.$secret];
            } elseif ($mode === 'basic') {
                $user = $binding['username'] ?? null;
                if (! is_string($user) || str_contains($user, ':') || preg_match('/[\x00-\x1f\x7f]/', $user) === 1) {
                    self::invalid('Basic authentication username is invalid.');
                }
                $encoded = base64_encode($user.':'.$secret);
                $secrets[] = $encoded;
                $slot = ['location' => 'header', 'name' => 'Authorization', 'value' => 'Basic '.$encoded];
            } elseif ($mode === 'api_key') {
                $location = $binding['location'] ?? null;
                $name = $binding['name'] ?? null;
                if (! is_string($name) || $name === '' || ! in_array($location, ['header', 'query', 'cookie'], true)) {
                    self::invalid('API key location or name is invalid.');
                }
                if ($location === 'header') {
                    self::validateHeader($name, $secret, true);
                } elseif ($location === 'cookie') {
                    self::validateCookie($name, $secret);
                } elseif (preg_match('/[\x00-\x1f\x7f]/', $name) === 1) {
                    self::invalid('API key query name is invalid.');
                }
                $slot = ['location' => $location, 'name' => $name, 'value' => $secret];
            } else {
                self::invalid('Unsupported API authentication binding.');
            }
            foreach ($slots as $existing) {
                if ($existing['location'] === $slot['location']
                    && ($slot['location'] === 'header'
                        ? strcasecmp($existing['name'], $slot['name']) === 0
                        : $existing['name'] === $slot['name'])) {
                    self::invalid('API authentication has conflicting credential slots.');
                }
            }
            $slots[] = $slot;
            $secrets[] = $slot['value'];
        }

        return new self($slots, array_values(array_unique($secrets)));
    }

    /**
     * @param  array<array-key,mixed>  $headers
     * @param  array<array-key,mixed>  $cookies
     * @return array{headers:array<string,string>,query:ApiWireParameters}
     */
    public function apply(ApiWireParameters $query, array $headers = [], array $cookies = []): array
    {
        $safeHeaders = [];
        $headerNames = [];
        foreach ($headers as $name => $value) {
            if (! is_string($name) || ! is_string($value)) {
                self::invalid('API header name or value is invalid.');
            }
            self::validateHeader($name, $value);
            $lower = strtolower($name);
            if (isset($headerNames[$lower])) {
                self::invalid('Duplicate API header names are ambiguous.');
            }
            $headerNames[$lower] = true;
            $safeHeaders[$name] = $value;
        }
        $cookieParts = [];
        $cookieNames = [];
        foreach ($cookies as $cookie) {
            if (! is_array($cookie) || ! is_string($cookie['name'] ?? null) || ! is_string($cookie['value'] ?? null)) {
                self::invalid('API cookie name or value is invalid.');
            }
            self::validateCookie($cookie['name'], $cookie['value']);
            $cookieNames[$cookie['name']] = true;
            $cookieParts[] = $cookie['name'].'='.$cookie['value'];
        }
        foreach ($this->slots as $slot) {
            $name = $slot['name'];
            $value = $slot['value'];
            if ($slot['location'] === 'query') {
                if ($query->hasName($name)) {
                    self::invalid('A request parameter conflicts with the configured authentication slot.');
                }
                $query = $query->append(ApiWireParameters::fromPairs([['name' => $name, 'value' => $value]]));
            } elseif ($slot['location'] === 'cookie') {
                if (isset($cookieNames[$name])) {
                    self::invalid('A request cookie conflicts with the configured authentication slot.');
                }
                $cookieParts[] = $name.'='.$value;
            } else {
                if (isset($headerNames[strtolower($name)])) {
                    self::invalid('A request header conflicts with the configured authentication slot.');
                }
                $safeHeaders[$name] = $value;
            }
        }
        if ($cookieParts !== []) {
            $safeHeaders['Cookie'] = implode('; ', $cookieParts);
        }

        return ['headers' => $safeHeaders, 'query' => $query];
    }

    /** @return list<string> */
    public function secrets(): array
    {
        return $this->secrets;
    }

    private static function validateHeader(string $name, string $value, bool $configuredAuth = false): void
    {
        // Connection framing is owned by the transport, not a provider
        // schema or client. Authentication and body media are explicit slots.
        $owned = ['host', 'connection', 'content-length', 'transfer-encoding', 'upgrade', 'te',
            'trailer', 'proxy-authorization', 'proxy-connection', 'expect', 'cookie', 'content-type'];
        if (! $configuredAuth) {
            $owned[] = 'authorization';
        }
        if (preg_match("/^[!#\\$%&'*+.^_\x60|~0-9A-Za-z-]+$/D", $name) !== 1
            || preg_match('/[\x00-\x08\x0a-\x1f\x7f]/', $value) === 1
            || in_array(strtolower($name), $owned, true)) {
            self::invalid('API header conflicts with HTTP framing or configured authentication.');
        }
    }

    private static function validateCookie(string $name, string $value): void
    {
        if (preg_match("/^[!#\\$%&'*+.^_\x60|~0-9A-Za-z-]+$/D", $name) !== 1
            || preg_match('/^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]*$/D', $value) !== 1) {
            self::invalid('Cookie name or value is not valid HTTP cookie syntax.');
        }
    }

    private static function invalid(string $message): never
    {
        throw new OutboundRequestException('invalid_input', $message, [], true);
    }

    public function __debugInfo(): array
    {
        return ['authentication' => '[redacted]'];
    }

    public function __serialize(): array
    {
        throw new \LogicException('Request-local REST authentication may not be serialized.');
    }
}
