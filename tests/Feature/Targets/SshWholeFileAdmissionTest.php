<?php

namespace Tests\Feature\Targets;

use App\Application\Operations\OperationalSettings;
use App\Application\Targets\SshTargetConnectionException;
use App\Domain\Targets\Target;
use App\Http\Controllers\Mcp\SshWholeFileController;
use App\Infrastructure\Connectors\SshDirect\SshCommandAdmission;
use App\Infrastructure\Connectors\SshDirect\SshFileAdmission;
use App\Infrastructure\Connectors\SshDirect\SshLogicalOperation;
use App\Infrastructure\Connectors\SshDirect\SshRateLane;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\RateLimiter;
use Tests\TestCase;

/**
 * Verify the EXISTING shared Target file admission used by whole-file calls;
 * new binary routes must not introduce separate/unmetered concurrency.
 */
final class SshWholeFileAdmissionTest extends TestCase
{
    use RefreshDatabase;

    public function test_same_target_admission_remains_independent_of_publication_coordination(): void
    {
        $admission = app(SshFileAdmission::class);
        $target = 'whole-file-'.bin2hex(random_bytes(8));
        $lease = $admission->acquireReplacement($target, hrtime(true) + 30_000_000_000);
        try {
            self::assertTrue($admission->run($target, static fn (): bool => true));
            self::assertSame('other-target-independent', $admission->run($target.'-other',
                static fn (): string => 'other-target-independent'));
        } finally {
            $admission->releaseReplacement($lease);
        }
    }

    public function test_binary_sidecar_maps_existing_admission_failures_to_actionable_http_codes(): void
    {
        $controller = app(SshWholeFileController::class);
        $failure = new \ReflectionMethod($controller, 'failure');
        $busy = $failure->invoke($controller, 'connection_busy');
        self::assertSame(409, $busy->getStatusCode());
        $unavailable = $failure->invoke($controller, 'admission_unavailable');
        self::assertSame(503, $unavailable->getStatusCode());
        $target = 'actual-countdown';
        $admission = app(SshFileAdmission::class);
        $this->freezeTime();
        for ($i = 0; $i < 30; $i++) {
            $admission->run($target, static fn (): bool => true);
        }
        $this->travel(19)->seconds();
        try {
            $admission->run($target, static fn (): bool => true);
            self::fail('Expected an observed countdown.');
        } catch (SshTargetConnectionException $exception) {
            $limited = $failure->invoke($controller, $exception->reason, $exception->diagnostics);
        }
        self::assertSame(429, $limited->getStatusCode());
        self::assertSame('41', $limited->headers->get('Retry-After'));
        $error = json_decode((string) $limited->getContent(), true)['error'];
        self::assertSame('rate_limited', $error['code']);
        self::assertSame(41, $error['retry_after_seconds']);
        $unknown = $failure->invoke($controller, 'rate_limited');
        self::assertFalse($unknown->headers->has('Retry-After'));
        $invalid = $failure->invoke($controller, 'rate_limited', ['retry_after_seconds' => 'secret']);
        self::assertFalse($invalid->headers->has('Retry-After'));
        $this->travelBack();
    }

    public function test_independent_configured_rates_use_the_same_existing_counters(): void
    {
        $owner = User::query()->create([
            'name' => 'Rate policy fixture', 'email' => 'rate-policy@example.test',
            'password' => 'FixtureRate!234', 'role' => 'owner',
            'target_scope_mode' => 'all', 'access_enabled' => true,
        ]);
        $settings = app(OperationalSettings::class);
        $settings->save($owner, [
            'ssh_command_operations_per_minute' => 2,
            'ssh_file_operations_per_minute' => 45,
        ], 0);
        $file = app(SshFileAdmission::class);
        $command = app(SshCommandAdmission::class);
        $id = 'rate-policy-target';
        $fileKey = 'ssh-file:'.hash('sha256', $id).':rate';
        $commandKey = 'ssh-command:'.hash('sha256', $id).':rate';
        $this->freezeTime();
        $rejected = static function (callable $run, int $seconds): void {
            try {
                $run();
                self::fail('Expected the active configured budget.');
            } catch (SshTargetConnectionException $exception) {
                self::assertSame('rate_limited', $exception->reason);
                self::assertSame($seconds, $exception->diagnostics['retry_after_seconds']);
                self::assertTrue($exception->diagnostics['request_not_sent']);
            }
        };
        try {
            for ($i = 0; $i < 2; $i++) {
                $command->run($id, static fn (): bool => true);
            }
            for ($i = 0; $i < 45; $i++) {
                $file->run($id, static fn (): bool => true);
            }
            $this->travel(12)->seconds();
            $rejected(fn () => $command->run($id, static fn (): bool => false), 48);
            $rejected(fn () => $file->run($id, static fn (): bool => false), 48);
            self::assertSame(2, RateLimiter::attempts($commandKey));
            self::assertSame(45, RateLimiter::attempts($fileKey));

            // Owner raises one budget without resetting the active window or
            // disturbing the other budget. Existing counters remain authoritative.
            $settings->save($owner, ['ssh_command_operations_per_minute' => 3], 1);
            self::assertTrue($command->run($id, static fn (): bool => true));
            $rejected(fn () => $command->run($id, static fn (): bool => false), 48);
            $rejected(fn () => $file->run($id, static fn (): bool => false), 48);

            $settings->save($owner, ['ssh_file_operations_per_minute' => null], 2);
            $rejected(fn () => $file->run($id, static fn (): bool => false), 48);
            self::assertTrue($file->run($id.'-other', static fn (): bool => true));
            self::assertTrue($command->run($id.'-other', static fn (): bool => true));
            $this->travel(49)->seconds();
            self::assertTrue($file->run($id, static fn (): bool => true));
            self::assertTrue($command->run($id, static fn (): bool => true));
            self::assertSame(1, RateLimiter::attempts($fileKey));
            self::assertSame(1, RateLimiter::attempts($commandKey));
        } finally {
            $this->travelBack();
        }
    }

    public function test_compound_scope_is_explicit_actor_target_lane_and_invocation_bound(): void
    {
        $owner = User::query()->create([
            'name' => 'Compound rate fixture', 'email' => 'compound-rate@example.test',
            'password' => 'FixtureRate!234', 'role' => 'owner',
            'target_scope_mode' => 'all', 'access_enabled' => true,
        ]);
        $settings = app(OperationalSettings::class);
        $settings->save($owner, [
            'ssh_command_operations_per_minute' => 1,
            'ssh_file_operations_per_minute' => 1,
        ], 0);
        $target = (new Target)->forceFill(['id' => 'logical-target']);
        $actorId = (string) $owner->getKey();
        $targetId = (string) $target->getKey();
        $command = app(SshCommandAdmission::class);
        $file = app(SshFileAdmission::class);
        $denied = static function (callable $operation, string $reason): void {
            try {
                $operation();
                self::fail('Unexpected rate scope admission.');
            } catch (SshTargetConnectionException $exception) {
                self::assertSame($reason, $exception->reason);
            }
        };
        $dispatch = static fn (): bool => true;
        $this->freezeTime();
        $closed = SshLogicalOperation::run($owner, $target, [SshRateLane::Command, SshRateLane::File],
            function (SshLogicalOperation $rate) use ($settings, $actorId, $targetId, $command, $file, $dispatch, $denied): SshLogicalOperation {
                $rate->reserve($actorId, $targetId, [SshRateLane::Command, SshRateLane::File], $settings);
                for ($i = 0; $i < 3; $i++) {
                    self::assertTrue($command->run($targetId, $dispatch, rate: $rate, actorId: $actorId));
                    self::assertTrue($file->run($targetId, $dispatch, rate: $rate, actorId: $actorId));
                }
                $denied(fn () => $command->run($targetId, $dispatch), 'rate_limited');
                $denied(fn () => $file->run($targetId, $dispatch), 'rate_limited');
                $denied(fn () => $command->run($targetId, $dispatch, rate: $rate, actorId: 'other'), 'admission_unavailable');
                $denied(fn () => $file->run($targetId.'-other', $dispatch, rate: $rate, actorId: $actorId), 'admission_unavailable');
                self::assertTrue($file->run($targetId.'-other', $dispatch));
                self::assertSame(1, RateLimiter::attempts(SshRateLane::Command->key($targetId)));
                self::assertSame(1, RateLimiter::attempts(SshRateLane::File->key($targetId)));
                $this->travel(60)->seconds();
                // Internal completion may cross a rate window, but does not
                // become a new invocation or acquire an ambient exemption.
                self::assertTrue($command->run($targetId, $dispatch, rate: $rate, actorId: $actorId));
                self::assertSame(0, RateLimiter::attempts(SshRateLane::Command->key($targetId)));
                self::assertTrue($command->run($targetId, $dispatch));

                return $rate;
            });
        $denied(fn () => $file->run($targetId, $dispatch, rate: $closed, actorId: $actorId), 'admission_unavailable');
        SshLogicalOperation::run($owner, $target, [SshRateLane::File],
            function (SshLogicalOperation $rate) use ($command, $file, $targetId, $actorId, $dispatch, $denied): void {
                $denied(fn () => $command->run($targetId, $dispatch, rate: $rate, actorId: $actorId), 'admission_unavailable');
                self::assertTrue($file->run($targetId, $dispatch, rate: $rate, actorId: $actorId));
                $denied(fn () => $file->run($targetId, $dispatch), 'rate_limited');
            });
    }

    public function test_source_sftp_admission_limit_is_not_bypassed_by_new_binary_routes(): void
    {
        $admission = app(SshFileAdmission::class);
        $target = 'whole-file-rate-'.bin2hex(random_bytes(8));

        for ($index = 0; $index < 30; $index++) {
            self::assertSame($index, $admission->run($target, static fn (): int => $index));
        }

        try {
            $admission->run($target, static fn (): bool => true);
            self::fail('The existing 30-operations/minute SFTP budget must remain enforced.');
        } catch (SshTargetConnectionException $exception) {
            self::assertSame('rate_limited', $exception->reason);
        }
    }
}
