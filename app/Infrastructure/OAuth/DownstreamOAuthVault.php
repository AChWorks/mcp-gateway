<?php

namespace App\Infrastructure\OAuth;

use Illuminate\Support\Facades\Crypt;
use RuntimeException;
use Throwable;

/** Authenticated encrypted material bound to the immutable local grant owner. */
final class DownstreamOAuthVault
{
    /** @param array<string,mixed> $material */
    public function seal(DownstreamOAuthGrantScope $scope, array $material): string
    {
        // The caller cannot override the common identity or format version.
        return Crypt::encryptString(json_encode([
            ...$material, 'v' => 1, ...$scope->envelopeIdentity(),
            'owner_user_id' => $scope->ownerUserId,
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
    }

    /** @return array<string,mixed> */
    public function open(DownstreamOAuthGrantScope $scope, string $encrypted): array
    {
        try {
            $payload = json_decode(Crypt::decryptString($encrypted), true, 32, JSON_THROW_ON_ERROR);
            if (! is_array($payload) || ($payload['v'] ?? null) !== 1 || ! $scope->matchesEnvelope($payload)) {
                throw new RuntimeException('OAuth grant envelope binding is invalid.');
            }

            return $payload;
        } catch (Throwable $exception) {
            throw new RuntimeException('Encrypted downstream OAuth material cannot be opened safely.', previous: $exception);
        }
    }
}
