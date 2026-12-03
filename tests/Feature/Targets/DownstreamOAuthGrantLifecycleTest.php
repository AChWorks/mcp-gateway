<?php

namespace Tests\Feature\Targets;

use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\OAuth\DownstreamOAuthGrantScope;
use App\Infrastructure\OAuth\DownstreamOAuthRefreshIdentity;
use App\Infrastructure\OAuth\DownstreamOAuthStore;
use App\Infrastructure\OAuth\DownstreamOAuthVault;
use App\Models\User;
use DomainException;
use Illuminate\Database\QueryException;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use RuntimeException;
use Tests\TestCase;

final class DownstreamOAuthGrantLifecycleTest extends TestCase
{
    use RefreshDatabase;

    private function target(string $slug): Target
    {
        return Target::query()->create([
            'target_id' => $slug, 'display_name' => $slug, 'connector_type' => 'generic_mcp',
        ]);
    }

    private function user(): User
    {
        return User::query()->create([
            'name' => 'OAuth fixture user', 'email' => Str::uuid().'@example.test',
            'password' => 'fixture-password', 'role' => 'operator',
        ]);
    }

    private function credential(DownstreamOAuthGrantScope $scope, string $material): TargetCredential
    {
        return DB::transaction(fn () => DownstreamOAuthStore::createCredential($scope, 'delegated_oauth',
            app(DownstreamOAuthVault::class)->seal($scope, ['access_token' => $material]), [
                'client_id' => 'https://client.example.test/'.str_repeat('a', 400),
                'resource_url' => 'https://resource.example.test/'.str_repeat('r', 1100),
                'binding_hash' => hash('sha256', 'fixture-'.$material),
                'access_expires_at' => now()->addHour(),
                'refresh_expires_at' => null, 'refresh_due_at' => null,
            ]));
    }

    public function test_shared_journal_has_independent_personal_and_target_owned_grants(): void
    {
        $target = $this->target('delegated-target');
        $a = DownstreamOAuthGrantScope::forUser($target, $this->user());
        $b = DownstreamOAuthGrantScope::forUser($target, $this->user());
        $service = DownstreamOAuthGrantScope::forTarget($target);
        $vault = app(DownstreamOAuthVault::class);
        $first = $this->credential($a, 'fixture-a');
        $second = $this->credential($b, 'fixture-b');
        $third = $this->credential($service, 'fixture-service');

        self::assertSame($first->id, $a->credentials('delegated_oauth')->sole()->id);
        self::assertSame($second->id, $b->credentials('delegated_oauth')->sole()->id);
        self::assertSame($third->id, TargetCredential::query()->targetOwned()->sole()->id);
        self::assertSame('fixture-a', $vault->open($a, $first->encrypted_payload)['access_token']);
        foreach ([$b, $service, DownstreamOAuthGrantScope::forTarget($this->target('different-target'))] as $other) {
            try {
                $vault->open($other, $first->encrypted_payload);
                self::fail('A different grant could open encrypted material.');
            } catch (RuntimeException) {
                self::assertFalse($other->matchesCredential($first));
            }
        }

        DB::transaction(function () use ($a, $b, $service, $vault): void {
            foreach ([$a, $b, $service] as $i => $scope) {
                self::assertTrue(DownstreamOAuthStore::replaceFlow($scope, hash('sha256', 'state-'.$i),
                    $vault->seal($scope, ['code_verifier' => 'fixture-'.$i]), now()->addMinutes(10)));
            }
            $flowA = $a->flows()->sole();
            $flowB = $b->flows()->sole();
            self::assertFalse(DownstreamOAuthStore::claimFlow($b, $flowA));
            self::assertTrue(DownstreamOAuthStore::claimFlow($a, $flowA));
            self::assertFalse(DownstreamOAuthStore::claimFlow($a, $flowA));
            self::assertFalse(DownstreamOAuthStore::replaceFlow($a, hash('sha256', 'replacement'), 'cipher', now()->addMinutes(10)));
            self::assertNull($b->flows()->sole()->consumed_at);
            self::assertTrue(DownstreamOAuthStore::claimFlow($b, $flowB));
            self::assertNull(DownstreamOAuthStore::targetFlows()->sole()->consumed_at);
            self::assertTrue(DownstreamOAuthStore::reopenUnsentFlow($a, $a->flows()->sole()));
            self::assertNotNull($b->flows()->sole()->consumed_at);
            self::assertNull($a->flows()->sole()->consumed_at);
        });
    }

    public function test_refresh_and_revocation_fences_preserve_the_other_grants(): void
    {
        $target = $this->target('oauth-rotation');
        $a = DownstreamOAuthGrantScope::forUser($target, $this->user());
        $b = DownstreamOAuthGrantScope::forUser($target, $this->user());
        $first = $this->credential($a, 'fixture-a');
        $second = $this->credential($b, 'fixture-b');
        $originalA = $first->authorityFingerprint();
        $originalB = $second->dispatchFingerprint();

        DB::transaction(function () use ($a, $b, $target, $first, $second, $originalA, $originalB): void {
            $idA = DownstreamOAuthStore::beginRefresh($a, $first, 1, 25);
            $idB = DownstreamOAuthStore::beginRefresh($b, $second, 1, 25);
            $identityA = new DownstreamOAuthRefreshIdentity($a, $target, $first, $idA, 1);
            self::assertTrue($identityA->matchesIntent($a->refreshIntents()->sole()));
            self::assertFalse($identityA->matchesIntent($b->refreshIntents()->sole()));
            self::assertFalse(DownstreamOAuthStore::claimRefreshRecovery($identityA, $second, 1));
            self::assertTrue(DownstreamOAuthStore::claimRefreshRecovery($identityA, $first, 1));
            self::assertFalse(DownstreamOAuthStore::claimRefreshRecovery($identityA, $first, 1));
            self::assertSame(1, (int) $b->refreshIntents()->sole()->attempts);

            $rotated = app(DownstreamOAuthVault::class)->seal($a, ['access_token' => 'fixture-a-new']);
            $expiry = ['access_expires_at' => now()->addHour(), 'refresh_expires_at' => null, 'refresh_due_at' => null];
            self::assertFalse(DownstreamOAuthStore::settleRefresh($identityA, $second, $rotated, $expiry));
            self::assertTrue(DownstreamOAuthStore::settleRefresh($identityA, $first, $rotated, $expiry));
            self::assertSame($originalA, $first->authorityFingerprint());
            self::assertSame(2, (int) DownstreamOAuthStore::metadata()->where('credential_id', $first->id)->value('generation'));
            self::assertFalse($a->refreshIntents()->exists());
            self::assertSame($idB, $b->refreshIntents()->sole()->id);
            self::assertSame($originalB, $second->fresh()->dispatchFingerprint());
            self::assertFalse(DownstreamOAuthStore::settleRefresh($identityA, $first, $rotated, $expiry));

            $revoke = DownstreamOAuthStore::beginRevocation($a, $first, 2, 2);
            self::assertSame($revoke, $a->revocationIntents()->sole()->id);
            self::assertNotSame($originalA, $first->authorityFingerprint());
            self::assertFalse($b->revocationIntents()->exists());
            self::assertSame($originalB, $second->fresh()->dispatchFingerprint());
            self::assertSame($idB, $b->refreshIntents()->sole()->id);
        });
    }

    public function test_scope_and_database_prevent_owner_aliasing_or_duplicate_grants(): void
    {
        $target = $this->target('scope-bound');
        $owner = $this->user();
        $other = $this->user();
        $scope = DownstreamOAuthGrantScope::forUser($target, $owner);
        $credential = $this->credential($scope, 'fixture-a');
        try {
            $credential->forceFill(['owner_user_id' => $other->id])->save();
            self::fail('Owner reassignment accepted.');
        } catch (DomainException) {
            self::assertSame($owner->id, $credential->fresh()->owner_user_id);
        }
        foreach ([
            ['owner_user_id' => $owner->id, 'owner_slot' => $owner->id],
            ['owner_user_id' => $other->id, 'owner_slot' => 0],
        ] as $bad) {
            try {
                DB::transaction(fn () => DB::table('target_credentials')->insert([
                    'id' => (string) Str::ulid(), 'target_record_id' => $target->id,
                    'connector_type' => $target->connector_type, 'purpose' => 'delegated_oauth',
                    'encrypted_payload' => 'test-only', ...$bad,
                ]));
                self::fail('Invalid grant ownership was persisted.');
            } catch (QueryException) {
                self::assertSame(1, $scope->credentials('delegated_oauth')->count());
            }
        }
        self::assertSame(1, TargetCredential::query()->count());
    }

    public function test_database_enforces_all_owned_journal_constraints_and_user_cascade(): void
    {
        $target = $this->target('database-owner-boundary');
        $owner = $this->user();
        $other = $this->user();
        $scopes = [
            DownstreamOAuthGrantScope::forUser($target, $owner),
            DownstreamOAuthGrantScope::forUser($target, $other),
            DownstreamOAuthGrantScope::forTarget($target),
        ];
        $credentials = [];
        foreach ($scopes as $index => $scope) {
            $credentials[] = $this->credential($scope, 'fixture-'.$index);
            $credential = $credentials[$index];
            // Exercise all four physical ownership constraints directly.
            // Synthetic journals are not evidence of a provider accepting
            // concurrent refresh and revocation for the same grant.
            DB::table(DownstreamOAuthStore::FLOWS)->insert([
                ...$scope->attributes(), 'id' => (string) Str::ulid(),
                'state_hash' => hash('sha256', 'database-flow-'.$index),
                'encrypted_context' => 'fixture', 'expires_at' => now()->addHour(),
            ]);
            DB::table(DownstreamOAuthStore::REFRESH_INTENTS)->insert([
                ...$scope->attributes(), 'id' => (string) Str::ulid(),
                'credential_id' => $credential->id, 'generation' => 1,
                'attempts' => 1, 'request_timeout_seconds' => 25,
            ]);
            DB::table(DownstreamOAuthStore::REVOCATION_INTENTS)->insert([
                ...$scope->attributes(), 'id' => (string) Str::ulid(),
                'credential_id' => $credential->id, 'generation' => 1,
                'kind' => 'disconnect', 'phase' => 'uncertain',
                'token_total' => 2, 'token_confirmed' => 1,
            ]);
        }

        foreach (['target_credentials', DownstreamOAuthStore::FLOWS,
            DownstreamOAuthStore::REFRESH_INTENTS, DownstreamOAuthStore::REVOCATION_INTENTS] as $table) {
            $rows = DB::table($table)->where('target_record_id', $target->id);
            self::assertSame(3, $rows->count(), $table);
            $personal = (array) (clone $rows)->where('owner_user_id', $owner->id)->sole();
            $shared = (array) (clone $rows)->whereNull('owner_user_id')->sole();

            foreach ([$personal, $shared] as $row) {
                $row['id'] = (string) Str::ulid();
                if ($table === DownstreamOAuthStore::FLOWS) {
                    $row['state_hash'] = hash('sha256', $row['id']);
                }
                // Keep all other constraints valid: only the grant identity
                // duplicates; the row ID and OAuth callback state are new.
                $this->assertDatabaseRejects($table, 'unique', fn () => DB::table($table)->insert($row));
            }

            // Update an existing valid record to an unused slot (so the
            // ownership CHECK, not a coincidental UNIQUE violation, rejects).
            $this->assertDatabaseRejects($table, 'check', fn () => DB::table($table)
                ->where('id', $personal['id'])->update(['owner_slot' => $other->id + 10000]));
            $this->assertDatabaseRejects($table, 'check', fn () => DB::table($table)
                ->where('id', $shared['id'])->update(['owner_slot' => $other->id + 10000]));
            // Matching slot + nonexistent owner violates only the owner FK.
            $this->assertDatabaseRejects($table, 'foreign', fn () => DB::table($table)
                ->where('id', $personal['id'])->update([
                    'owner_user_id' => $other->id + 10000, 'owner_slot' => $other->id + 10000,
                ]));
            self::assertSame(3, $rows->count(), $table);
        }

        $owner->delete();
        foreach (['target_credentials', DownstreamOAuthStore::FLOWS,
            DownstreamOAuthStore::REFRESH_INTENTS, DownstreamOAuthStore::REVOCATION_INTENTS] as $table) {
            self::assertSame(2, DB::table($table)->where('target_record_id', $target->id)->count(), $table);
            self::assertFalse(DB::table($table)->where('owner_user_id', $owner->id)->exists(), $table);
            self::assertTrue(DB::table($table)->where('owner_user_id', $other->id)->exists(), $table);
            self::assertTrue(DB::table($table)->whereNull('owner_user_id')->exists(), $table);
        }
        self::assertFalse(DownstreamOAuthStore::metadata()->where('credential_id', $credentials[0]->id)->exists());
        self::assertTrue(DownstreamOAuthStore::metadata()->where('credential_id', $credentials[1]->id)->exists());
        self::assertTrue(DownstreamOAuthStore::metadata()->where('credential_id', $credentials[2]->id)->exists());
    }

    private function assertDatabaseRejects(string $table, string $constraint, callable $write): void
    {
        try {
            DB::transaction($write);
            self::fail($table.' accepted an invalid '.$constraint.' write.');
        } catch (QueryException $exception) {
            $message = strtolower($exception->getMessage());
            $expected = match ($constraint) {
                'unique' => ['unique constraint', 'duplicate entry'],
                'check' => ['check constraint', 'constraint `'.$table.'_owner_slot_check` failed'],
                'foreign' => ['foreign key constraint'],
            };
            self::assertTrue(collect($expected)->contains(fn (string $phrase): bool => str_contains($message, $phrase)),
                $table.' did not reject the intended '.$constraint.' invariant: '.$exception->getMessage());
        }
    }

    public function test_old_target_owned_ciphertext_is_not_a_personal_grant(): void
    {
        $target = $this->target('old-envelope');
        $scope = DownstreamOAuthGrantScope::forTarget($target);
        $user = DownstreamOAuthGrantScope::forUser($target, $this->user());
        $legacy = Crypt::encryptString(json_encode([
            'v' => 1, 'target_record_id' => $target->id, 'target_id' => $target->target_id,
            'connector_type' => $target->connector_type, 'access_token' => 'old-fixture',
        ], JSON_THROW_ON_ERROR));
        self::assertSame('old-fixture', app(DownstreamOAuthVault::class)->open($scope, $legacy)['access_token']);
        $this->expectException(RuntimeException::class);
        app(DownstreamOAuthVault::class)->open($user, $legacy);
    }
}
