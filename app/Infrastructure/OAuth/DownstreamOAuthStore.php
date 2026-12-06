<?php

namespace App\Infrastructure\OAuth;

use App\Domain\Targets\TargetCredential;
use DateTimeInterface;
use DomainException;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/** Shared journal storage; provider code owns protocol-specific policy. */
final class DownstreamOAuthStore
{
    public const FLOWS = 'downstream_oauth_flows';

    public const METADATA = 'downstream_oauth_credential_metadata';

    public const REFRESH_INTENTS = 'downstream_oauth_refresh_intents';

    public const REVOCATION_INTENTS = 'downstream_oauth_revocation_intents';

    /** Target-owned callback routing / administration across Targets. */
    public static function targetFlows(): Builder
    {
        return self::targetOwned(self::FLOWS);
    }

    public static function targetRefreshIntents(): Builder
    {
        return self::targetOwned(self::REFRESH_INTENTS);
    }

    public static function targetRevocationIntents(): Builder
    {
        return self::targetOwned(self::REVOCATION_INTENTS);
    }

    public static function metadata(): Builder
    {
        return DB::table(self::METADATA);
    }

    /**
     * Replace only an unconsumed browser flow under the caller's grant lock.
     * A consumed claim may still have a remote code exchange in flight.
     */
    public static function replaceFlow(DownstreamOAuthGrantScope $scope, string $stateHash,
        string $encryptedContext, DateTimeInterface $expiresAt): bool
    {
        self::requireTransaction();
        $existing = $scope->flows()->lockForUpdate()->first();
        if ($existing !== null && $existing->consumed_at !== null) {
            return false;
        }
        $scope->flows()->delete();
        DB::table(self::FLOWS)->insert([
            ...$scope->attributes(), 'id' => (string) Str::ulid(),
            'state_hash' => $stateHash, 'encrypted_context' => $encryptedContext,
            'expires_at' => $expiresAt, 'consumed_at' => null,
            'created_at' => now(), 'updated_at' => now(),
        ]);

        return true;
    }

    /** Claim exactly the inspected callback, once, before any token exchange. */
    public static function claimFlow(DownstreamOAuthGrantScope $scope, object $flow): bool
    {
        self::requireTransaction();

        return $scope->matchesJournal($flow)
            && $scope->flows()->where('id', $flow->id)->where('state_hash', $flow->state_hash)
                ->whereNull('consumed_at')->where('expires_at', '>', now())
                ->update(['consumed_at' => now(), 'updated_at' => now()]) === 1;
    }

    /**
     * Only the caller's proven pre-dispatch failure permits reusing this
     * callback. Unknown remote outcomes cannot reopen a consumed claim.
     */
    public static function reopenUnsentFlow(DownstreamOAuthGrantScope $scope, object $flow): bool
    {
        self::requireTransaction();

        return $scope->matchesJournal($flow)
            && $scope->flows()->where('id', $flow->id)->where('state_hash', $flow->state_hash)
                ->whereNotNull('consumed_at')->where('expires_at', '>', now())
                ->update(['consumed_at' => null, 'updated_at' => now()]) === 1;
    }

    /**
     * Create encrypted custody and its public binding metadata together.
     * Provider-specific metadata must not reassign the credential identity.
     *
     * @param  array<string,mixed>  $metadata
     */
    public static function createCredential(DownstreamOAuthGrantScope $scope, string $purpose,
        string $ciphertext, array $metadata): TargetCredential
    {
        self::requireTransaction();
        $credential = TargetCredential::query()->create([
            'target_record_id' => $scope->targetRecordId, 'connector_type' => $scope->connectorType,
            'owner_user_id' => $scope->ownerUserId, 'purpose' => $purpose, 'encrypted_payload' => $ciphertext,
        ]);
        self::metadata()->insert([...$metadata, 'credential_id' => $credential->getKey(), 'generation' => 1]);

        return $credential;
    }

    /**
     * Claim rotating material before dispatch. Only providers with timed
     * recovery need a persisted request-timeout snapshot (WordPress).
     * Personal OAuth retains the claim until settlement or explicit recovery,
     * independently of the request budget's representation.
     */
    public static function beginRefresh(DownstreamOAuthGrantScope $scope, TargetCredential $credential,
        int $generation, ?int $requestTimeoutSeconds): string
    {
        self::requireTransaction();
        if (! self::currentCredential($scope, $credential, $generation) || $scope->revocationIntents()->exists()) {
            throw new DomainException('OAuth refresh grant changed before claim.');
        }
        $id = (string) Str::ulid();
        DB::table(self::REFRESH_INTENTS)->insert([
            ...$scope->attributes(), 'id' => $id,
            'credential_id' => $credential->getKey(), 'generation' => $generation, 'attempts' => 1,
            'request_timeout_seconds' => $requestTimeoutSeconds, 'created_at' => now(), 'updated_at' => now(),
        ]);

        return $id;
    }

    /**
     * Provider-authorized recovery only. Compare the original intent and
     * attempt; this primitive never decides whether a remote retry is safe.
     */
    public static function claimRefreshRecovery(DownstreamOAuthRefreshIdentity $identity,
        TargetCredential $credential, int $previousAttempt): bool
    {
        self::requireTransaction();
        $scope = $identity->scope;
        if (! $identity->matchesMaterial($credential) || ! self::currentCredential($scope, $credential, $identity->generation)
            || $scope->revocationIntents()->exists()) {
            return false;
        }

        return $scope->refreshIntents()->where('id', $identity->intentId)->where('credential_id', $identity->credentialId)
            ->where('generation', $identity->generation)->where('attempts', $previousAttempt)
            ->update(['attempts' => $previousAttempt + 1, 'updated_at' => now()]) === 1;
    }

    /**
     * Settle only the exact rotating material and generation in the original
     * claim. The provider verifies its token response and current bindings
     * before invoking this within the same local transaction.
     *
     * @param  array<string,mixed>  $expiry
     */
    public static function settleRefresh(DownstreamOAuthRefreshIdentity $identity, TargetCredential $credential,
        string $ciphertext, array $expiry): bool
    {
        self::requireTransaction();
        $scope = $identity->scope;
        if (! $identity->matchesMaterial($credential) || ! self::currentCredential($scope, $credential, $identity->generation)
            || $scope->revocationIntents()->exists()) {
            return false;
        }
        $intent = $scope->refreshIntents()->where('id', $identity->intentId)->lockForUpdate()->first();
        if ($intent === null || ! $identity->matchesIntent($intent)) {
            return false;
        }
        $updated = self::metadata()->where('credential_id', $credential->getKey())
            ->where('generation', $identity->generation)->update([
                'access_expires_at' => $expiry['access_expires_at'],
                'refresh_expires_at' => $expiry['refresh_expires_at'],
                'refresh_due_at' => $expiry['refresh_due_at'],
                'generation' => $identity->generation + 1,
            ]);
        if ($updated !== 1) {
            return false;
        }
        $credential->forceFill(['encrypted_payload' => $ciphertext])->save();
        $scope->refreshIntents()->where('id', $identity->intentId)->delete();

        return true;
    }

    /**
     * Supersede ordinary new-work authority when a remote disconnect is
     * claimed, not when the provider eventually acknowledges it.
     */
    public static function beginRevocation(DownstreamOAuthGrantScope $scope, TargetCredential $credential,
        int $generation, int $tokenTotal): string
    {
        self::requireTransaction();
        if (! self::currentCredential($scope, $credential, $generation)
            || $scope->refreshIntents()->exists() || $scope->revocationIntents()->exists()) {
            throw new DomainException('OAuth revocation grant changed before claim.');
        }
        $id = (string) Str::ulid();
        $credential->supersedeAuthority();
        DB::table(self::REVOCATION_INTENTS)->insert([
            ...$scope->attributes(), 'id' => $id, 'kind' => 'disconnect', 'phase' => 'in_flight',
            'credential_id' => $credential->getKey(), 'generation' => $generation,
            'token_total' => $tokenTotal, 'token_confirmed' => 0,
            'created_at' => now(), 'updated_at' => now(),
        ]);

        return $id;
    }

    /**
     * Lock the current material and generation, not merely the snapshot a
     * caller happened to hold. These are short local locks; never span I/O.
     */
    private static function currentCredential(DownstreamOAuthGrantScope $scope, TargetCredential $credential,
        int $generation): bool
    {
        if (! $scope->matchesCredential($credential)) {
            return false;
        }
        $current = $scope->credentials($credential->purpose)->whereKey($credential->getKey())->lockForUpdate()->first();
        if (! $current instanceof TargetCredential || ! hash_equals($credential->dispatchFingerprint(), $current->dispatchFingerprint())) {
            return false;
        }

        return self::metadata()->where('credential_id', $credential->getKey())
            ->where('generation', $generation)->lockForUpdate()->first() !== null;
    }

    private static function requireTransaction(): void
    {
        if (DB::transactionLevel() < 1) {
            throw new DomainException('OAuth lifecycle mutations require the current grant transaction.');
        }
    }

    private static function targetOwned(string $table): Builder
    {
        return DB::table($table)->whereNull($table.'.owner_user_id')->where($table.'.owner_slot', 0);
    }
}
