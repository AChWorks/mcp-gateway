<?php

namespace Tests\Feature\OAuth;

use App\Application\Operations\OperationalSettings;
use App\Infrastructure\OAuth\ClientProfileRegistry;
use App\Infrastructure\OAuth\DcrClientRegistration;
use App\Infrastructure\OAuth\DcrRegistrationRateLimited;
use App\Infrastructure\OAuth\OAuthAuthorizationStore;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\RateLimiter;
use PHPUnit\Framework\Attributes\Group;
use Tests\TestCase;

final class DcrRegistrationAbuseTest extends TestCase
{
    use RefreshDatabase;

    private const CALLBACK = 'https://chatgpt.com/connector_platform_oauth_redirect';

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('oauth.dcr.registration_enabled', true);
        // This fixture exercises reclaim pressure at the historical 512 setting;
        // a separate test below proves the independent 1024 default boundary.
        DB::table('operational_settings')->where('id', 1)->update(['dcr_registration_capacity' => 512]);
    }

    public function test_new_default_registration_capacity_exact_boundary_and_override(): void
    {
        DB::table('operational_settings')->where('id', 1)->update(['dcr_registration_capacity' => null]);
        self::assertSame(1024, app(OperationalSettings::class)->dcrRegistrationCapacity());
        $this->seedRegisteredClients(1023);
        app(DcrClientRegistration::class)->register($this->registrationMetadata());
        self::assertSame(1024, DB::table('oauth_dcr_clients')->whereNull('retired_at')->count());
        try {
            app(DcrClientRegistration::class)->register($this->registrationMetadata());
            self::fail('A 1025th active DCR registration must be rejected.');
        } catch (\RuntimeException $exception) {
            self::assertStringContainsString('capacity is unavailable', $exception->getMessage());
        }
        self::assertSame(1024, DB::table('oauth_dcr_clients')->whereNull('retired_at')->count());
    }

    public function test_global_success_budget_blocks_distributed_registrations_without_spending_on_invalid_metadata(): void
    {
        for ($i = 1; $i <= 20; $i++) {
            $this->withServerVariables(['REMOTE_ADDR' => '192.0.2.'.$i])
                ->postJson('/oauth/register', ['redirect_uris' => ['https://evil.example.invalid/callback']])
                ->assertBadRequest();
        }
        self::assertSame(0, DB::table('oauth_dcr_clients')->count());

        for ($i = 1; $i <= 15; $i++) {
            $this->withServerVariables(['REMOTE_ADDR' => '198.51.100.'.$i])
                ->postJson('/oauth/register', $this->registrationMetadata())->assertCreated();
        }

        $limited = $this->withServerVariables(['REMOTE_ADDR' => '198.51.100.16'])
            ->postJson('/oauth/register', $this->registrationMetadata())
            ->assertTooManyRequests()
            ->assertHeader('Retry-After')
            ->assertJsonPath('error', 'slow_down');
        self::assertGreaterThan(0, (int) $limited->headers->get('Retry-After'));
        self::assertSame(15, DB::table('oauth_dcr_clients')->count());
    }

    public function test_admission_reclaims_only_expired_never_authorized_registrations(): void
    {
        // 512 durable identities, two old: one never consented and one with
        // a real (now revoked) grant. A former grant must never be auto-retired.
        $this->seedRegisteredClients(512);
        $expired = $this->client(0);
        $historical = $this->client(1);
        $old = now()->subHours(25);
        DB::table('oauth_dcr_clients')->whereIn('client_id', [$expired['id'], $historical['id']])
            ->update(['created_at' => $old, 'updated_at' => $old]);

        $user = User::query()->create([
            'name' => 'Gateway Tester',
            'email' => 'existing-grant@example.test',
            'password' => 'CorrectHorse!234',
            'ai_access_enabled' => true,
        ]);
        $resource = (string) config('oauth.resource');
        // Use the real transactional consent path to persist the witness,
        // then revoke the grant without undoing prior consent.
        app(OAuthAuthorizationStore::class)->approve(
            (int) $user->id, $historical['id'], $resource, ['mcp'],
        );
        DB::table('oauth_authorizations')->where('client_id', $historical['id'])
            ->update(['revoked_at' => now()->subMinutes(30)]);

        $registered = app(DcrClientRegistration::class)->register($this->registrationMetadata());

        self::assertSame(513, DB::table('oauth_dcr_clients')->count());
        self::assertSame(512, DB::table('oauth_dcr_clients')->whereNull('retired_at')->count());
        self::assertNotNull(DB::table('oauth_dcr_clients')->where('client_id', $expired['id'])->value('retired_at'));
        self::assertNotNull(DB::table('oauth_client_profiles')->where('profile_key', $expired['profile'])->value('disabled_at'));
        self::assertSame(2, (int) DB::table('oauth_client_profiles')->where('profile_key', $expired['profile'])->value('generation'));
        self::assertNull(app(ClientProfileRegistry::class)->active($expired['id']));

        self::assertNull(DB::table('oauth_dcr_clients')->where('client_id', $historical['id'])->value('retired_at'));
        self::assertNotNull(app(ClientProfileRegistry::class)->active($historical['id']));
        self::assertNotNull(app(ClientProfileRegistry::class)->active((string) $registered['client_id']));
        self::assertSame(1, DB::table('oauth_authorizations')->where('client_id', $historical['id'])->count());
    }

    #[Group('database-concurrency')]
    public function test_real_consent_witness_survives_user_deletion_and_protects_client_at_capacity(): void
    {
        $authorized = app(DcrClientRegistration::class)->register($this->registrationMetadata());
        $authorizedId = (string) $authorized['client_id'];
        $user = User::query()->create([
            'name' => 'Deleted authorized user',
            'email' => 'deleted-dcr@example.test',
            'password' => 'CorrectHorse!234',
            'ai_access_enabled' => true,
        ]);

        app(OAuthAuthorizationStore::class)->approve(
            (int) $user->id, $authorizedId, (string) config('oauth.resource'), ['mcp'],
        );
        self::assertNotNull(DB::table('oauth_dcr_clients')->where('client_id', $authorizedId)->value('ever_authorized_at'));
        self::assertFalse((bool) DB::table('oauth_dcr_clients')->where('client_id', $authorizedId)->value('auto_retirement_eligible'));

        // Cascading user deletion erases grants but not the independent DCR
        // witness. A never-authorized older identity should be retired instead.
        DB::table('oauth_authorizations')->where('client_id', $authorizedId)
            ->update(['revoked_at' => now()]);
        $user->delete();
        self::assertSame(0, DB::table('oauth_authorizations')->where('client_id', $authorizedId)->count());

        $this->seedRegisteredClients(511);
        $neverAuthorized = $this->client(0);
        DB::table('oauth_dcr_clients')->where('client_id', $authorizedId)
            ->update(['created_at' => now()->subHours(29)]);
        DB::table('oauth_dcr_clients')->where('client_id', $neverAuthorized['id'])
            ->update(['created_at' => now()->subHours(28)]);

        app(DcrClientRegistration::class)->register($this->registrationMetadata());

        self::assertNull(DB::table('oauth_dcr_clients')->where('client_id', $authorizedId)->value('retired_at'));
        self::assertNotNull(app(ClientProfileRegistry::class)->active($authorizedId));
        self::assertNotNull(DB::table('oauth_dcr_clients')->where('client_id', $neverAuthorized['id'])->value('retired_at'));
    }

    public function test_unknown_legacy_history_is_not_assumed_never_authorized(): void
    {
        $this->seedRegisteredClients(512);
        $legacy = $this->client(0);
        DB::table('oauth_dcr_clients')->where('client_id', $legacy['id'])->update([
            'created_at' => now()->subDays(30),
            'auto_retirement_eligible' => false,
            'ever_authorized_at' => null,
        ]);

        try {
            app(DcrClientRegistration::class)->register($this->registrationMetadata());
            self::fail('Old unknown DCR histories cannot be automatically retired.');
        } catch (\RuntimeException $exception) {
            self::assertStringContainsString('capacity is unavailable', $exception->getMessage());
        }

        self::assertNull(DB::table('oauth_dcr_clients')->where('client_id', $legacy['id'])->value('retired_at'));
    }

    public function test_rate_rejected_registration_never_retires_even_an_expired_orphan(): void
    {
        $this->seedRegisteredClients(512);
        $candidate = $this->client(0);
        DB::table('oauth_dcr_clients')->where('client_id', $candidate['id'])
            ->update(['created_at' => now()->subHours(25)]);

        $budget = 'oauth-dcr:successful-registrations:global';
        for ($i = 0; $i < 15; $i++) {
            RateLimiter::hit($budget, 3600);
        }

        try {
            app(DcrClientRegistration::class)->register($this->registrationMetadata());
            self::fail('Exhausted global budget must reject before database side effects.');
        } catch (DcrRegistrationRateLimited $exception) {
            self::assertGreaterThan(0, $exception->retryAfterSeconds);
        }

        self::assertNull(DB::table('oauth_dcr_clients')->where('client_id', $candidate['id'])->value('retired_at'));
        self::assertNull(DB::table('oauth_client_profiles')->where('profile_key', $candidate['profile'])->value('disabled_at'));
        self::assertSame(512, DB::table('oauth_dcr_clients')->whereNull('retired_at')->count());
    }

    public function test_young_unconsented_clients_are_not_retired_under_capacity_pressure(): void
    {
        $this->seedRegisteredClients(512);
        try {
            app(DcrClientRegistration::class)->register($this->registrationMetadata());
            self::fail('Young pending registrations must not be retired.');
        } catch (\RuntimeException $exception) {
            self::assertNotInstanceOf(DcrRegistrationRateLimited::class, $exception);
            self::assertStringContainsString('capacity is unavailable', $exception->getMessage());
        }

        self::assertSame(512, DB::table('oauth_dcr_clients')->whereNull('retired_at')->count());
        self::assertSame(0, DB::table('oauth_dcr_clients')->whereNotNull('retired_at')->count());
    }

    public function test_registered_dcr_profile_with_consent_survives_closing_public_registration(): void
    {
        $client = app(DcrClientRegistration::class)->register($this->registrationMetadata());
        config()->set('oauth.dcr.registration_enabled', false);

        self::assertNotNull(app(ClientProfileRegistry::class)->active((string) $client['client_id']));
        $this->postJson('/oauth/register', $this->registrationMetadata())->assertNotFound();
    }

    public function test_active_dcr_reads_exact_current_profile_in_one_metadata_query_without_secret_hash(): void
    {
        $registration = app(DcrClientRegistration::class)->register($this->registrationMetadata());
        $id = (string) $registration['client_id'];
        $registry = app(ClientProfileRegistry::class);
        $key = DB::table('oauth_dcr_clients')->where('client_id', $id)->value('profile_key');
        DB::flushQueryLog();
        DB::enableQueryLog();
        try {
            $profile = $registry->active($id);
            $queries = DB::getQueryLog();
        } finally {
            DB::disableQueryLog();
            DB::flushQueryLog();
        }
        self::assertNotNull($profile);
        self::assertSame($key, $profile['key']);
        self::assertSame($id, $profile['client_id']);
        self::assertSame([self::CALLBACK], $profile['redirect_uris']);
        self::assertCount(1, $queries);
        self::assertStringNotContainsString('secret_hash', $queries[0]['query']);
        self::assertStringNotContainsString('select *', strtolower($queries[0]['query']));
        self::assertTrue($registry->authorizes($id, $key, $profile['generation']));
        DB::table('oauth_client_profiles')->where('profile_key', $key)->update([
            'generation' => $profile['generation'] + 1,
        ]);
        self::assertFalse($registry->authorizes($id, $key, $profile['generation']));
        self::assertTrue($registry->authorizes($id, $key, $profile['generation'] + 1));
        DB::table('oauth_client_profiles')->where('profile_key', $key)->update(['disabled_at' => now()]);
        self::assertNull($registry->active($id));
        DB::table('oauth_client_profiles')->where('profile_key', $key)->update(['disabled_at' => null]);
        DB::table('oauth_dcr_clients')->where('client_id', $id)->update(['redirect_uris' => '[]']);
        self::assertNull($registry->active($id));
        DB::table('oauth_dcr_clients')->where('client_id', $id)->update([
            'redirect_uris' => json_encode([self::CALLBACK], JSON_THROW_ON_ERROR), 'retired_at' => now(),
        ]);
        self::assertNull($registry->active($id));
    }

    /** @return array{profile:string,id:string} */
    private function client(int $index): array
    {
        return [
            'profile' => 'dcr_'.str_pad(dechex($index), 32, '0', STR_PAD_LEFT),
            'id' => 'dcr_'.str_pad(dechex($index), 48, '0', STR_PAD_LEFT),
        ];
    }

    private function seedRegisteredClients(int $count): void
    {
        $profiles = [];
        $registrations = [];
        for ($i = 0; $i < $count; $i++) {
            $client = $this->client($i);
            $profiles[] = [
                'profile_key' => $client['profile'],
                'client_id' => $client['id'],
                'auth_strategy' => 'dcr_client_secret_post',
                'generation' => 1,
                'disabled_at' => null,
                'created_at' => now(),
                'updated_at' => now(),
            ];
            $registrations[] = [
                'client_id' => $client['id'],
                'profile_key' => $client['profile'],
                'secret_hash' => hash('sha256', $client['id']),
                'redirect_uris' => json_encode([self::CALLBACK], JSON_THROW_ON_ERROR),
                'display_name' => 'ChatGPT (DCR)',
                'auto_retirement_eligible' => true,
                'ever_authorized_at' => null,
                'retired_at' => null,
                'created_at' => now(),
                'updated_at' => now(),
            ];
        }
        foreach (array_chunk($profiles, 50) as $chunk) {
            DB::table('oauth_client_profiles')->insert($chunk);
        }
        foreach (array_chunk($registrations, 50) as $chunk) {
            DB::table('oauth_dcr_clients')->insert($chunk);
        }
    }

    /** @return array<string, mixed> */
    private function registrationMetadata(): array
    {
        return [
            'client_name' => 'ChatGPT',
            'redirect_uris' => [self::CALLBACK],
            'grant_types' => ['authorization_code', 'refresh_token'],
            'response_types' => ['code'],
            'token_endpoint_auth_method' => 'client_secret_post',
        ];
    }
}
