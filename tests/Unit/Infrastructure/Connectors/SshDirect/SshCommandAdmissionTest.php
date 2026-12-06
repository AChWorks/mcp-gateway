<?php

namespace Tests\Unit\Infrastructure\Connectors\SshDirect;

use App\Application\Targets\SshTargetConnectionException;
use App\Infrastructure\Connectors\SshDirect\SshCommandAdmission;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Str;
use RuntimeException;
use Tests\TestCase;

final class SshCommandAdmissionTest extends TestCase
{
    public function test_command_budget_is_finite_and_scoped_per_target(): void
    {
        $admission = app(SshCommandAdmission::class);
        $target = 'rate-'.Str::random(16);
        for ($i = 0; $i < 30; $i++) {
            self::assertSame('ok', $admission->run($target, static fn (): string => 'ok'));
        }

        try {
            $admission->run($target, static fn (): string => 'wrong');
            self::fail('Target should be rate limited.');
        } catch (SshTargetConnectionException $exception) {
            self::assertSame('rate_limited', $exception->reason);
        }

        self::assertSame('other', $admission->run('other-'.Str::random(16), static fn (): string => 'other'));
    }

    public function test_selected_command_timeout_does_not_create_target_execution_lease(): void
    {
        $admission = app(SshCommandAdmission::class);
        foreach ([15, 35, 95, 360, 600] as $commandSeconds) {
            $target = 'parallel-command-'.Str::random(12);
            $key = 'ssh-command:'.hash('sha256', $target).':lease';
            $admission->run($target, static function () use ($key): void {
                self::assertArrayNotHasKey($key, Cache::getStore()->locks);
            }, $commandSeconds);
        }

        try {
            $admission->run('invalid-lease', static fn (): string => 'wrong', 601);
            self::fail('Over-range timeout must fail before admission.');
        } catch (SshTargetConnectionException $exception) {
            self::assertSame('invalid_input', $exception->reason);
        }
    }

    public function test_per_target_reentry_is_independent_and_failure_does_not_block_next_operation(): void
    {
        $admission = app(SshCommandAdmission::class);
        $target = 'lease-'.Str::random(16);
        $admission->run($target, static function () use ($target, $admission): void {
            self::assertSame('overlap', $admission->run($target, static fn (): string => 'overlap'));
        });

        try {
            $admission->run($target, static function (): never {
                throw new RuntimeException('fixture-dispatch-failed');
            });
            self::fail('Expected fixture failure.');
        } catch (RuntimeException $exception) {
            self::assertSame('fixture-dispatch-failed', $exception->getMessage());
        }

        self::assertSame('recovered', $admission->run($target, static fn (): string => 'recovered'));
    }
}
