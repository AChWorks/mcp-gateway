<?php

namespace App\Infrastructure\OAuth;

use App\Infrastructure\Http\OAuthEndpoint;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\SafeHttpResponse;

/** Parse the Bearer challenge rather than scanning untrusted header text for URLs. */
final readonly class OAuthBearerChallenge
{
    /** @param list<string>|null $scopes */
    private function __construct(public ?OAuthEndpoint $resourceMetadata, public ?array $scopes, public ?string $error) {}

    public static function fromResponse(SafeHttpResponse $response, bool $allowHttp = false): ?self
    {
        $selected = null;
        foreach ($response->headers as $header => $values) {
            if (strcasecmp($header, 'WWW-Authenticate') !== 0) {
                continue;
            }
            foreach ($values as $value) {
                foreach (self::challenges($value) as $challenge) {
                    $metadata = isset($challenge['resource_metadata']) ? OAuthEndpoint::fromUrl($challenge['resource_metadata'], $allowHttp) : null;
                    $scopes = isset($challenge['scope']) ? OAuthScopeSet::fromString($challenge['scope']) : null;
                    $error = match ($challenge['error'] ?? null) {
                        'invalid_token', 'invalid_request', 'insufficient_scope' => $challenge['error'],
                        default => null,
                    };
                    $current = new self($metadata, $scopes, $error);
                    if ($selected !== null && ($selected->resourceMetadata?->url !== $current->resourceMetadata?->url
                        || $selected->scopes !== $current->scopes || $selected->error !== $current->error)) {
                        self::invalid();
                    }
                    $selected = $current;
                }
            }
        }

        return $selected;
    }

    /** @return list<array<string,string>> */
    private static function challenges(string $value): array
    {
        $segments = [];
        $start = 0;
        $quoted = false;
        $escaped = false;
        for ($i = 0, $length = strlen($value); $i < $length; $i++) {
            $character = $value[$i];
            if ($escaped) {
                $escaped = false;
            } elseif ($quoted && $character === '\\') {
                $escaped = true;
            } elseif ($character === '"') {
                $quoted = ! $quoted;
            } elseif (! $quoted && $character === ',') {
                $segments[] = trim(substr($value, $start, $i - $start));
                $start = $i + 1;
            }
        }
        if ($quoted || $escaped) {
            self::invalid();
        }
        $segments[] = trim(substr($value, $start));

        $bearer = false;
        $result = [];
        $params = [];
        $token = "[!#$%&'*+.^_\x60|~0-9A-Za-z-]+";
        foreach ($segments as $segment) {
            if ($segment === '') {
                continue; // HTTP list grammar permits empty list elements.
            }
            if (preg_match('/^('.$token.')\s*=/D', $segment) !== 1) {
                if ($bearer) {
                    $result[] = $params;
                }
                $params = [];
                if (preg_match('/^('.$token.')(?:[ \t]+(.*))?$/D', $segment, $matches) !== 1) {
                    self::invalid();
                }
                $bearer = strcasecmp($matches[1], 'Bearer') === 0;
                $segment = $matches[2] ?? '';
                if ($segment === '') {
                    continue;
                }
            }
            if (! $bearer) {
                continue;
            }
            if (preg_match('/^('.$token.')[ \t]*=[ \t]*(?:("((?:[^"\\\\\x00-\x1f\x7f]|\\\\[\x20-\x7e])*)")|('.$token.'))$/D', $segment, $matches) !== 1) {
                self::invalid();
            }
            $name = strtolower($matches[1]);
            if (array_key_exists($name, $params)) {
                self::invalid();
            }
            $params[$name] = ($matches[2] ?? '') !== ''
                ? (string) preg_replace('/\\\\(.)/s', '$1', $matches[3])
                : ($matches[4] ?? '');
        }
        if ($bearer) {
            $result[] = $params;
        }

        return $result;
    }

    private static function invalid(): never
    {
        throw new OutboundRequestException('invalid_oauth_challenge', 'The resource returned an ambiguous or malformed Bearer challenge.', [], true);
    }
}
