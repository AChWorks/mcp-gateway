<?php

namespace App\Infrastructure\OAuth;

use App\Application\Operations\OperationalSettings;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\RateLimiter;
use InvalidArgumentException;
use RuntimeException;

final class DcrClientRegistration
{
    private const MAX_REDIRECT_URIS = 4;

    // Count successful admissions globally, not invalid or malformed requests.
    // With 24-hour orphan reclamation this bounds distributed pre-consent abuse.
    private const MAX_ADMISSIONS_PER_HOUR = 15;

    private const GLOBAL_ADMISSION_KEY = 'oauth-dcr:successful-registrations:global';

    private const UNCONSENTED_GRACE_HOURS = 24;

    private const RECLAIM_BATCH_SIZE = 8;

    private const RECLAIM_SNAPSHOT_MAX_ATTEMPTS = 3;

    public function __construct(private OperationalSettings $settings) {}

    /**
     * RFC 7591 registration of a public or confidential PKCE-required client.
     * The registration endpoint does not grant access to any Gateway account.
     *
     * @param  array<string, mixed>  $metadata
     * @return array<string, mixed>
     */
    public function register(array $metadata): array
    {
        if (config('oauth.dcr.registration_enabled') !== true) {
            throw new InvalidArgumentException('Dynamic client registration is disabled.');
        }

        $redirectUris = $metadata['redirect_uris'] ?? null;
        if (! is_array($redirectUris) || ! array_is_list($redirectUris)
            || $redirectUris === [] || count($redirectUris) > self::MAX_REDIRECT_URIS) {
            throw new InvalidArgumentException('Unsupported OAuth redirect URIs.');
        }

        $provider = DcrProviders::resolve($redirectUris, $metadata['token_endpoint_auth_method'] ?? null);
        $method = $provider['method'];
        $strategy = DcrProviders::STRATEGIES[$method];
        if (count(array_unique($redirectUris)) !== count($redirectUris)) {
            throw new InvalidArgumentException('Duplicate OAuth redirect URI.');
        }

        if (! $this->permittedSet($metadata['grant_types'] ?? null, ['authorization_code', 'refresh_token'])) {
            throw new InvalidArgumentException('Unsupported OAuth grant types.');
        }
        if (! $this->permittedSet($metadata['response_types'] ?? null, ['code'])) {
            throw new InvalidArgumentException('Unsupported OAuth response types.');
        }

        $requestedName = $metadata['client_name'] ?? $provider['name'];
        if (! is_string($requestedName) || trim($requestedName) === ''
            || mb_strlen($requestedName) > 160) {
            throw new InvalidArgumentException('Invalid OAuth client name.');
        }

        // The requesting client cannot choose its own consent label.
        $name = $provider['name'].' (DCR)';

        // Cheap preliminary rejection keeps already-exhausted distributed
        // traffic off the MariaDB admission lock. The *authoritative* repeat
        // under that lock is still required to prevent quota races.
        $this->assertGlobalAdmissionAvailable();
        $clientId = 'dcr_'.bin2hex(random_bytes(24));
        $profileKey = 'dcr_'.bin2hex(random_bytes(16));
        $secret = $method === 'none' ? null : rtrim(strtr(base64_encode(random_bytes(48)), '+/', '-_'), '=');

        // MariaDB 11.8+/12.3 may reject a FOR UPDATE after concurrent consent
        // with ER_CHECKREAD (1020) instead of returning the refreshed row.
        // Roll back the whole admission attempt and retry from a new snapshot
        // ONLY when the reclaim read explicitly identifies this error. Earlier
        // retirement writes are transactional; no limiter hit, new identity,
        // or external effect has occurred at this point.
        for ($attempt = 1; $attempt <= self::RECLAIM_SNAPSHOT_MAX_ATTEMPTS; $attempt++) {
            try {
                DB::transaction(function () use ($clientId, $profileKey, $secret, $redirectUris, $name, $strategy): void {
                    // Serialize registrations using one existing durable row on MariaDB.
                    // This makes the global admission limit meaningful under concurrency.
                    $anchor = DB::table('oauth_client_profiles')->where('profile_key', 'chatgpt')
                        ->lockForUpdate()->first(['profile_key']);
                    if ($anchor === null) {
                        throw new RuntimeException('OAuth client registration capacity is unavailable.');
                    }

                    // Check the shared success budget *before* any capacity-recovery
                    // effects. Rate-rejected requests must never retire even an orphan.
                    // The admission anchor serializes the check and subsequent hit.
                    $this->assertGlobalAdmissionAvailable();

                    $capacity = $this->settings->dcrRegistrationCapacity();
                    if (DB::table('oauth_dcr_clients')->whereNull('retired_at')->count() >= $capacity) {
                        $this->reclaimExpiredNeverAuthorizedRegistrations();
                    }

                    if (DB::table('oauth_dcr_clients')->whereNull('retired_at')->count() >= $capacity) {
                        throw new RuntimeException('OAuth client registration capacity is unavailable.');
                    }

                    DB::table('oauth_client_profiles')->insert([
                        'profile_key' => $profileKey,
                        'client_id' => $clientId,
                        'auth_strategy' => $strategy,
                        'generation' => 1,
                        'disabled_at' => null,
                        'created_at' => now(),
                        'updated_at' => now(),
                    ]);
                    DB::table('oauth_dcr_clients')->insert([
                        'client_id' => $clientId,
                        'profile_key' => $profileKey,
                        // Public clients have no credential. Keep the existing NOT NULL column
                        // unusable for secret authentication without a schema migration.
                        'secret_hash' => $secret === null ? '' : hash('sha256', $secret),
                        'redirect_uris' => json_encode($redirectUris, JSON_THROW_ON_ERROR),
                        'display_name' => trim($name),
                        'ever_authorized_at' => null,
                        'auto_retirement_eligible' => true,
                        'retired_at' => null,
                        'created_at' => now(),
                        'updated_at' => now(),
                    ]);

                    // A rare DB commit failure may conservatively charge an attempt.
                    // Never admit uncounted registrations if the limiter store fails.
                    RateLimiter::hit(self::GLOBAL_ADMISSION_KEY, 3600);
                });
                break;
            } catch (DcrConcurrentReclaimRead $exception) {
                if ($attempt === self::RECLAIM_SNAPSHOT_MAX_ATTEMPTS) {
                    throw $exception;
                }

                // A committed consent invalidated the snapshot. A fresh
                // attempt re-checks the quota and current authorization
                // witness before any orphan can be retired.
            }
        }

        return [
            'client_id' => $clientId,
            'client_id_issued_at' => time(),
            ...($secret === null ? [] : ['client_secret' => $secret, 'client_secret_expires_at' => 0]),
            'client_name' => trim($name),
            'redirect_uris' => $redirectUris,
            'grant_types' => ['authorization_code', 'refresh_token'],
            'response_types' => ['code'],
            'token_endpoint_auth_method' => $method,
        ];
    }

    private function assertGlobalAdmissionAvailable(): void
    {
        if (RateLimiter::tooManyAttempts(self::GLOBAL_ADMISSION_KEY, self::MAX_ADMISSIONS_PER_HOUR)) {
            throw new DcrRegistrationRateLimited(max(
                1, RateLimiter::availableIn(self::GLOBAL_ADMISSION_KEY),
            ));
        }
    }

    /**
     * Capacity-pressure recovery only: an old registration that has NEVER
     * obtained any authorization can be retired without revoking a consent.
     *
     * Keep the exact admission -> profile -> DCR lock order. OAuth consent
     * locks profile -> DCR; after waiting for that lock, use a CURRENT
     * (FOR UPDATE) grant read, not the earlier MariaDB repeatable-read
     * snapshot, before permanently fencing the pending identity.
     */
    private function reclaimExpiredNeverAuthorizedRegistrations(): void
    {
        $cutoff = now()->subHours(self::UNCONSENTED_GRACE_HOURS);
        $candidates = DB::table('oauth_dcr_clients as clients')
            ->whereNull('clients.retired_at')
            ->where('clients.auto_retirement_eligible', true)
            ->whereNull('clients.ever_authorized_at')
            ->where('clients.created_at', '<=', $cutoff)
            ->whereNotExists(static function ($query): void {
                $query->selectRaw('1')->from('oauth_authorizations as grants')
                    ->whereColumn('grants.client_id', 'clients.client_id');
            })
            ->orderBy('clients.created_at')
            ->limit(self::RECLAIM_BATCH_SIZE)
            ->get(['clients.client_id', 'clients.profile_key']);

        foreach ($candidates as $candidate) {
            $profile = DB::table('oauth_client_profiles')
                ->where('profile_key', $candidate->profile_key)
                ->lockForUpdate()->first(['client_id', 'auth_strategy', 'generation', 'disabled_at']);
            try {
                $client = DB::table('oauth_dcr_clients')
                    ->where('profile_key', $candidate->profile_key)
                    ->where('created_at', '<=', $cutoff)
                    ->lockForUpdate()->first(['client_id', 'retired_at', 'ever_authorized_at', 'auto_retirement_eligible']);
            } catch (QueryException $exception) {
                if ((int) ($exception->errorInfo[1] ?? 0) !== 1020) {
                    throw $exception;
                }

                // Only this read, before any admission or limiter mutation,
                // may restart the complete transaction with a fresh snapshot.
                throw new DcrConcurrentReclaimRead('DCR reclaim snapshot changed.', 0, $exception);
            }

            if ($profile === null || $client === null
                || ! in_array($profile->auth_strategy, DcrProviders::STRATEGIES, true)
                || $profile->client_id !== $candidate->client_id
                || $client->client_id !== $candidate->client_id
                || $client->retired_at !== null
                || $client->ever_authorized_at !== null
                || ! (bool) $client->auto_retirement_eligible
                || DB::table('oauth_authorizations')->where('client_id', $candidate->client_id)
                    ->lockForUpdate()->first(['id']) !== null) {
                continue;
            }

            if ($profile->disabled_at === null) {
                DB::table('oauth_client_profiles')->where('profile_key', $candidate->profile_key)
                    ->update([
                        'generation' => (int) $profile->generation + 1,
                        'disabled_at' => now(),
                        'updated_at' => now(),
                    ]);
            }

            // Keep the immutable client/secret digest and audit histories.
            // Retired client IDs cannot ever be reused or re-enabled.
            DB::table('oauth_dcr_clients')->where('profile_key', $candidate->profile_key)
                ->whereNull('retired_at')
                ->update(['retired_at' => now(), 'auto_retirement_eligible' => false, 'updated_at' => now()]);
        }
    }

    /** @param list<string> $allowed */
    private function permittedSet(mixed $value, array $allowed): bool
    {
        return $value === null
            || (is_array($value) && array_is_list($value) && $value !== []
                && count(array_filter($value, 'is_string')) === count($value)
                && count($value) <= count($allowed)
                && count(array_unique($value, SORT_REGULAR)) === count($value)
                && array_diff($value, $allowed) === []);
    }
}
