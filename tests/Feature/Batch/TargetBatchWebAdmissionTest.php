<?php

namespace Tests\Feature\Batch;

use App\Application\Targets\SshTargetRegistration;
use App\Domain\Targets\TargetConnectionState;
use App\Models\User;
use App\Support\CorrelationId;
use Illuminate\Database\QueryException;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Tests\TestCase;

final class TargetBatchWebAdmissionTest extends TestCase
{
    use RefreshDatabase;

    public function test_browser_requires_authenticated_local_session_before_preview_or_create(): void
    {
        $this->postJson('/admin/target-batches/preview', [
            'capability' => 'ssh.command.run', 'target_ids' => ['never-known'],
            'arguments' => ['command' => 'id', 'timeout_seconds' => 10],
        ])->assertUnauthorized();
        $this->postJson('/admin/target-batches', [
            'capability' => 'ssh.command.run', 'target_ids' => ['never-known'],
            'arguments' => ['command' => 'id', 'timeout_seconds' => 10],
            'request_id' => (string) Str::uuid(), 'preview_token' => '1.aaa',
        ])->assertUnauthorized();
    }

    public function test_session_preview_run_status_cancel_are_bound_to_same_human_and_target(): void
    {
        $owner = $this->user('owner');
        $target = $this->target();
        $plan = [
            'capability' => 'ssh.command.run', 'target_ids' => [$target],
            'arguments' => ['command' => 'printf BatchWeb', 'timeout_seconds' => 10],
            'execution_mode' => 'rolling', 'parallelism' => 1,
        ];
        $this->actingAs($owner);
        $preview = $this->postJson('/admin/target-batches/preview', $plan)
            ->assertOk()->assertJsonPath('eligible_count', 1);
        $token = $preview->json('preview_token');
        self::assertIsString($token);
        $request = (string) Str::uuid();
        $created = $this->postJson('/admin/target-batches', [...$plan,
            'request_id' => $request, 'preview_token' => $token,
        ])->assertOk()->assertJsonPath('status', 'queued');
        $id = $created->json('batch_id');
        self::assertIsString($id);
        $this->postJson('/admin/target-batches', [...$plan,
            'request_id' => $request, 'preview_token' => $token,
        ])->assertJsonPath('batch_id', $id);
        $this->getJson('/admin/target-batches/'.$id)->assertOk()
            ->assertJsonPath('items.0.target_id', $target);
        $this->getJson('/admin/target-batches')->assertOk()
            ->assertJsonPath('batches.0.batch_id', $id);

        $other = $this->user('operator');
        $this->actingAs($other);
        $this->getJson('/admin/target-batches/'.$id)->assertUnprocessable();
        $this->postJson('/admin/target-batches/'.$id.'/cancel')->assertUnprocessable();
        $this->getJson('/admin/target-batches')->assertJsonCount(0, 'batches');
        $this->actingAs($owner);
        $this->postJson('/admin/target-batches/'.$id.'/cancel')
            ->assertOk()->assertJsonPath('status', 'canceled');
        $this->getJson('/admin/target-batches/'.$id)->assertJsonPath('items.0.status', 'canceled');
    }

    public function test_browser_rejects_forged_origins_unsupported_wordpress_publish_and_stale_preview(): void
    {
        $this->actingAs($this->user('owner'));
        $this->postJson('/admin/target-batches/preview', [
            'capability' => 'wordpress.content.publish', 'target_ids' => ['no-target'],
            'arguments' => ['post' => ['title' => 'not permitted']],
        ])->assertUnprocessable();
        $this->postJson('/admin/target-batches/preview', [
            'capability' => 'ssh.command.run', 'target_ids' => ['no-target'],
            'arguments' => ['command' => 'id', 'timeout_seconds' => 10],
            'source_channel' => 'mcp', 'client_id' => 'forged-client',
        ])->assertOk()->assertJsonPath('items.0.status', 'blocked');
        $target = $this->target();
        $plan = [
            'capability' => 'ssh.command.run', 'target_ids' => [$target],
            'arguments' => ['command' => 'id', 'timeout_seconds' => 10],
        ];
        $preview = $this->postJson('/admin/target-batches/preview', $plan)->assertOk();
        $this->postJson('/admin/target-batches', [...$plan,
            'arguments' => ['command' => 'different', 'timeout_seconds' => 10],
            'request_id' => (string) Str::uuid(),
            'preview_token' => $preview->json('preview_token'),
        ])->assertUnprocessable()->assertJsonPath('error.code', 'batch_not_admitted');
    }

    public function test_database_failure_is_not_admission_denial_and_has_correlated_safe_evidence(): void
    {
        $this->actingAs($this->user('owner'));
        if (DB::getDriverName() !== 'sqlite') {
            $this->markTestSkipped('Isolated SQLite trigger fixture.');
        }
        $plan = [
            'capability' => 'ssh.command.run', 'target_ids' => [$this->target()],
            'arguments' => ['command' => 'fixture-command-not-for-diagnostics', 'timeout_seconds' => 10],
        ];
        $preview = $this->postJson('/admin/target-batches/preview', $plan)->assertOk();
        $requestId = (string) Str::uuid();
        $input = [...$plan, 'request_id' => $requestId, 'preview_token' => $preview->json('preview_token')];
        $denied = $this->postJson('/admin/target-batches', [...$input, 'arguments' => ['command' => 'other', 'timeout_seconds' => 10]])
            ->assertUnprocessable()->assertJsonPath('error.code', 'batch_not_admitted');
        $deniedRef = $denied->json('error.diagnostic_reference');
        self::assertSame($denied->headers->get(CorrelationId::HEADER), $deniedRef);
        $deniedContext = json_decode((string) DB::table('activity_events')->where('correlation_id', $deniedRef)->sole()->diagnostic_context, true, flags: JSON_THROW_ON_ERROR);
        self::assertSame('preview_invalid_or_stale', $deniedContext['source_error_code']);
        self::assertTrue($deniedContext['request_not_sent']);

        DB::unprepared("CREATE TEMP TRIGGER reject_batch_insert BEFORE INSERT ON target_batches BEGIN SELECT RAISE(ABORT, 'fixture-private-db-detail'); END");
        try {
            $failed = $this->postJson('/admin/target-batches', $input)->assertStatus(500)
                ->assertJsonPath('error.code', 'batch_request_unconfirmed')
                ->assertDontSee('fixture-private-db-detail')->assertDontSee('fixture-command-not-for-diagnostics');
        } finally {
            DB::unprepared('DROP TRIGGER reject_batch_insert');
        }
        $reference = $failed->json('error.diagnostic_reference');
        self::assertSame($failed->headers->get(CorrelationId::HEADER), $reference);
        $row = DB::table('activity_events')->where('correlation_id', $reference)->sole();
        $details = json_decode((string) $row->diagnostic_context, true, flags: JSON_THROW_ON_ERROR);
        self::assertSame('target-batch-create', $row->operation);
        self::assertSame('batch_request_unconfirmed', $row->error_code);
        self::assertSame(QueryException::class, $details['exception_class']);
        self::assertArrayHasKey('source_error_code', $details);
        self::assertTrue($details['exception_message_omitted']);
        self::assertFalse($details['retry_safe']);
        self::assertArrayNotHasKey('request_not_sent', $details);
        self::assertStringNotContainsString('fixture-private-db-detail', (string) $row->diagnostic_context);
        self::assertStringNotContainsString('fixture-command-not-for-diagnostics', (string) $row->diagnostic_context);
        self::assertSame(0, DB::table('target_batches')->count());
        $recovered = $this->postJson('/admin/target-batches', $input)->assertOk()->assertJsonPath('status', 'queued');
        $this->postJson('/admin/target-batches', $input)->assertOk()->assertJsonPath('batch_id', $recovered->json('batch_id'));
        self::assertSame(1, DB::table('target_batches')->count());
    }

    private function user(string $role): User
    {
        return User::query()->create([
            'name' => 'Batch '.$role, 'email' => uniqid('batch-web-', true).'@example.test',
            'password' => 'StrongPassword!234', 'role' => $role,
            'target_scope_mode' => $role === 'owner' ? 'all' : 'selected',
            'access_enabled' => true, 'ai_access_enabled' => true,
        ]);
    }

    private function target(): string
    {
        $pin = 'ssh-ed25519 '.base64_encode(pack('N', 11).'ssh-ed25519'.pack('N', 32).str_repeat(chr(57), 32));
        $target = app(SshTargetRegistration::class)->register(
            'batch-web-host', 'Batch Web Host', 'web.example.test', 22,
            'batch', $pin, 'password', 'fixture-only', null,
        );
        $target->forceFill(['connection_state' => TargetConnectionState::Connected])->save();

        return $target->target_id;
    }
}
