<?php

namespace App\Infrastructure\OAuth;

/** OAuth authorization state and RFC 7636 S256 challenge. */
final readonly class DownstreamOAuthPkce
{
    private function __construct(public string $state, public string $verifier, public string $challenge) {}

    public static function generate(): self
    {
        $state = self::base64Url(random_bytes(32));
        $verifier = self::base64Url(random_bytes(64));

        return new self($state, $verifier, self::base64Url(hash('sha256', $verifier, true)));
    }

    private static function base64Url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
