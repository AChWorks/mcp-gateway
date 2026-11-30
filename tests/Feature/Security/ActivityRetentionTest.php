<?php

namespace Tests\Feature\Security;

use App\Infrastructure\Activity\ActivityRecorder;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Tests\TestCase;

final class ActivityRetentionTest extends TestCase
{
    use RefreshDatabase;

    public function test_operator_prune_enforces_age_and_row_cap_without_recording_new_activity(): void
    {
        config()->set('activity.retention_days', 30);
        config()->set('activity.max_rows', 3);

        $this->insertActivity('expired-1', now()->subDays(31));
        $this->insertActivity('expired-2', now()->subDays(45));

        for ($index = 1; $index <= 5; $index++) {
            $this->insertActivity('recent-'.$index, now()->subMinutes(5 - $index));
        }

        $this->artisan('activity:prune')
            ->expectsOutput('Activity retention pruned: expired=2 overflow=2 remaining=3')
            ->assertSuccessful();

        self::assertSame(3, DB::table('activity_events')->count());
        self::assertSame(
            ['recent-3', 'recent-4', 'recent-5'],
            DB::table('activity_events')->orderBy('created_at')->pluck('target_id')->all(),
        );
    }

    public function test_operator_prune_is_idempotent_when_policy_is_already_satisfied(): void
    {
        config()->set('activity.retention_days', 30);
        config()->set('activity.max_rows', 3);

        $this->insertActivity('recent', now());

        $this->artisan('activity:prune')
            ->expectsOutput('Activity retention pruned: expired=0 overflow=0 remaining=1')
            ->assertSuccessful();

        self::assertDatabaseHas('activity_events', ['target_id' => 'recent']);
    }

    public function test_routine_budget_and_overflow_preserve_individually_correlated_operational_evidence(): void
    {
        config()->set('activity.max_rows', 384);
        $recorder = app(ActivityRecorder::class);
        Log::spy();
        $important = (string) Str::uuid();
        $recorder->record($important, 'ssh-command-run', 'unknown', null, 'outcome_unknown', ['effect_unconfirmed' => true]);
        $this->travel(1)->minutes();
        foreach (range(0, 9) as $index) {
            $recorder->recordRoutine((string) Str::uuid(), 'mcp-protocol', 'success', null, [
                'mcp_boundary' => ['method' => 'tools/list', 'result_kind' => 'inventory', 'inventory_sha256' => hash('sha256', (string) $index)],
            ]);
            self::assertSame($index === 0 ? 'retained' : 'omitted_routine_budget',
                request()->attributes->get(ActivityRecorder::ROUTINE_STATE_ATTRIBUTE));
        }
        self::assertSame(1, DB::table('activity_events')->where('operation', 'mcp-protocol')->count());
        $this->travel(61)->minutes();
        $recorder->recordRoutine((string) Str::uuid(), 'mcp-protocol', 'success', null, [
            'mcp_boundary' => ['method' => 'tools/list', 'result_kind' => 'inventory', 'inventory_sha256' => hash('sha256', 'new-hour')],
        ]);
        self::assertSame('retained', request()->attributes->get(ActivityRecorder::ROUTINE_STATE_ATTRIBUTE));
        config()->set('activity.max_rows', 1);
        $this->artisan('activity:prune')->assertSuccessful();
        self::assertSame([$important], DB::table('activity_events')->pluck('correlation_id')->all());
        Log::shouldHaveReceived('warning')->once();
        $this->travelBack();
    }

    private function insertActivity(string $siteId, mixed $createdAt): void
    {
        DB::table('activity_events')->insert([
            'id' => (string) Str::ulid(),
            'correlation_id' => (string) Str::uuid(),
            'actor_type' => 'system',
            'actor_id' => null,
            'client_id_hash' => null,
            'target_id' => $siteId,
            'operation' => 'retention-test',
            'outcome' => 'success',
            'error_code' => null,
            'created_at' => $createdAt,
        ]);
    }
}
