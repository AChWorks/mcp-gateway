<?php

namespace App\Infrastructure\OAuth;

use App\Infrastructure\Http\OutboundRequestException;
use Carbon\CarbonImmutable;
use DateTimeInterface;

/**
 * Token response and encrypted material policy shared by delegated HTTP
 * connectors. No JWT decoding, account inference or assumed token lifetime.
 */
final readonly class DownstreamOAuthTokens
{
    /** @param list<string>|null $scopes */
    private function __construct(
        private string $accessToken,
        private ?string $refreshToken,
        public ?CarbonImmutable $accessExpiresAt,
        public ?CarbonImmutable $refreshExpiresAt,
        public ?array $scopes,
    ) {}

    /** @param array<string,mixed> $response
     * @param  list<string>|null  $requestedScopes
     */
    public static function fromResponse(#[\SensitiveParameter] array $response, CarbonImmutable $now,
        ?array $requestedScopes, ?self $previous = null): self
    {
        if (! is_string($response['token_type'] ?? null) || strcasecmp($response['token_type'], 'Bearer') !== 0) {
            self::invalid();
        }
        $access = $response['access_token'] ?? null;
        if (! is_string($access) || preg_match('~^[A-Za-z0-9._+/\x7e-]+=*$~D', $access) !== 1) {
            self::invalid();
        }
        $rotated = array_key_exists('refresh_token', $response);
        $refresh = $rotated ? $response['refresh_token'] : $previous?->refreshToken;
        if ($refresh !== null && (! is_string($refresh) || $refresh === '' || preg_match('/[\x00-\x1f\x7f]/', $refresh) === 1)) {
            self::invalid();
        }
        if ($rotated && $refresh === null) {
            self::invalid();
        }
        $scopes = $previous->scopes ?? $requestedScopes;
        if (array_key_exists('scope', $response)) {
            if (! is_string($response['scope'])) {
                self::invalid();
            }
            $scopes = OAuthScopeSet::fromString($response['scope']);
        }
        $accessExpiry = self::expiry($response, 'expires_in', $now);
        $refreshExpiry = array_key_exists('refresh_expires_in', $response)
            ? self::expiry($response, 'refresh_expires_in', $now)
            : ($rotated && $refresh !== $previous?->refreshToken ? null : $previous?->refreshExpiresAt);

        return new self($access, $refresh, $accessExpiry, $refreshExpiry, $scopes);
    }

    /** @param array<string,mixed> $material */
    public static function fromMaterial(#[\SensitiveParameter] array $material): self
    {
        $access = $material['access_token'] ?? null;
        $refresh = $material['refresh_token'] ?? null;
        if (! is_string($access) || preg_match('~^[A-Za-z0-9._+/\x7e-]+=*$~D', $access) !== 1
            || ($refresh !== null && (! is_string($refresh) || $refresh === '' || preg_match('/[\x00-\x1f\x7f]/', $refresh) === 1))) {
            self::invalid();
        }
        $scopes = ($material['scopes'] ?? null) === null ? null : OAuthScopeSet::fromList($material['scopes']);

        return new self($access, $refresh, self::storedExpiry($material['access_expires_at'] ?? null),
            self::storedExpiry($material['refresh_expires_at'] ?? null), $scopes);
    }

    /** @return array<string,mixed> */
    public function __debugInfo(): array
    {
        return ['material' => '[redacted]'];
    }

    public function __serialize(): array
    {
        throw new \LogicException('OAuth credential material must not be serialized outside the encrypted vault.');
    }

    /** @return array<string,mixed> Only for authenticated encrypted custody. */
    public function material(): array
    {
        return [
            'access_token' => $this->accessToken, 'refresh_token' => $this->refreshToken,
            'access_expires_at' => $this->accessExpiresAt?->toIso8601String(),
            'refresh_expires_at' => $this->refreshExpiresAt?->toIso8601String(),
            'scopes' => $this->scopes,
        ];
    }

    /** @return array{access_expires_at:?DateTimeInterface,refresh_expires_at:?DateTimeInterface,refresh_due_at:?DateTimeInterface} */
    public function expiryMetadata(): array
    {
        return ['access_expires_at' => $this->accessExpiresAt, 'refresh_expires_at' => $this->refreshExpiresAt,
            'refresh_due_at' => $this->refreshToken !== null ? $this->accessExpiresAt : null];
    }

    public function accessToken(): string
    {
        return $this->accessToken;
    }

    public function refreshToken(): ?string
    {
        return $this->refreshToken;
    }

    public function accessUsable(CarbonImmutable $now): bool
    {
        return $this->accessExpiresAt === null || $this->accessExpiresAt->isAfter($now);
    }

    public function refreshUsable(CarbonImmutable $now): bool
    {
        return $this->refreshToken !== null && ($this->refreshExpiresAt === null || $this->refreshExpiresAt->isAfter($now));
    }

    /** @param array<string,mixed> $response */
    private static function expiry(array $response, string $key, CarbonImmutable $now): ?CarbonImmutable
    {
        if (! array_key_exists($key, $response)) {
            return null;
        }
        $value = $response[$key];
        // Accept common decimal-string representation without a guessed TTL.
        // Reject overflow and dates outside the existing SQL datetime domain.
        $maximum = CarbonImmutable::parse('9999-12-31T23:59:59Z')->getTimestamp() - $now->getTimestamp();
        if ((! is_int($value) && (! is_string($value) || ! ctype_digit($value)))
            || (float) $value < 0 || (float) $value > $maximum) {
            self::invalid();
        }

        return $now->addSeconds((int) $value);
    }

    private static function storedExpiry(mixed $value): ?CarbonImmutable
    {
        if ($value === null) {
            return null;
        }
        if (! is_string($value)) {
            self::invalid();
        }
        try {
            return CarbonImmutable::parse($value);
        } catch (\Exception) {
            self::invalid();
        }
    }

    private static function invalid(): never
    {
        throw new OutboundRequestException('invalid_oauth_token_response', 'The provider returned unusable OAuth token material.');
    }
}
