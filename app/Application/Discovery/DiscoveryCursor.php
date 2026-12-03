<?php

namespace App\Application\Discovery;

use App\Application\Access\VerifiedExecutionContext;
use Illuminate\Support\Facades\Crypt;
use Throwable;

/** Authenticated opaque continuation; no persisted cache or bearer in the token. */
final class DiscoveryCursor
{
    /** @param array<string,mixed> $scope */
    public static function binding(VerifiedExecutionContext $context, array $scope, ?string $revision): string
    {
        return hash('sha256', json_encode(['discovery-v1', $context->actorId, $context->channel,
            $context->authorizationId, $context->clientId, $context->profileKey, $context->profileGeneration,
            $scope, $revision], JSON_THROW_ON_ERROR));
    }

    /** @param array<string,mixed> $position */
    public static function encode(string $binding, array $position): string
    {
        return Crypt::encryptString(json_encode(['version' => 1, 'binding' => $binding, 'position' => $position], JSON_THROW_ON_ERROR));
    }

    /** @return array<string,mixed>|null */
    public static function decode(string $token, string $binding): ?array
    {
        try {
            $data = json_decode(Crypt::decryptString($token), true, 32, JSON_THROW_ON_ERROR);
            if (($data['version'] ?? null) === 1 && is_string($data['binding'] ?? null)
                && hash_equals($binding, $data['binding']) && is_array($data['position'] ?? null)) {
                return $data['position'];
            }
        } catch (Throwable) {
            // Never disclose token contents, cryptographic or parse diagnostics.
        }

        return null;
    }

    /**
     * Brent cycle detection retains constant-size evidence as provider pages
     * advance; no arbitrary total page cap or unbounded history in the cursor.
     *
     * @param  array<string,mixed>  $state
     * @return array<string,mixed>|null Null denotes a detected cycle.
     */
    public static function advance(?string $current, string $next, array $state): ?array
    {
        $a = hash('sha256', json_encode($current, JSON_THROW_ON_ERROR));
        $b = hash('sha256', json_encode($next, JSON_THROW_ON_ERROR));
        $anchor = $state['anchor'] ?? $a;
        $power = $state['power'] ?? 1;
        $distance = ($state['distance'] ?? 0) + 1;
        if ($a === $b || $anchor === $b) {
            return null;
        }
        if ($distance === $power) {
            $anchor = $b;
            $power = $power <= intdiv(PHP_INT_MAX, 2) ? $power * 2 : PHP_INT_MAX;
            $distance = 0;
        }

        return ['anchor' => $anchor, 'power' => $power, 'distance' => $distance];
    }
}
