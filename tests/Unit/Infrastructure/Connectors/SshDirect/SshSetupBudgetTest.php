<?php

namespace Tests\Unit\Infrastructure\Connectors\SshDirect;

use App\Application\Batch\SshCommandBatchProvider;
use App\Application\Targets\SshTargetConnectionException;
use App\Infrastructure\Connectors\SshDirect\SshSetupBudget;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

final class SshSetupBudgetTest extends TestCase
{
    public function test_defaults_and_smaller_values_preserve_legacy_reservations(): void
    {
        $budget = SshSetupBudget::configured();
        self::assertSame(5, $budget->connectSeconds);
        self::assertSame(8, $budget->handshakeSeconds);
        self::assertSame(0, $budget->additionalReservationSeconds());
        self::assertSame(10, app(SshCommandBatchProvider::class)->remoteTimeoutSeconds(['timeout_seconds' => 10]));

        config()->set(['ssh.setup.connect_seconds' => '0002', 'ssh.setup.handshake_seconds' => 3]);
        $budget = SshSetupBudget::configured();
        self::assertSame(2, $budget->connectSeconds);
        self::assertSame(3, $budget->handshakeSeconds);
        self::assertSame(0, $budget->additionalReservationSeconds());
    }

    public function test_operator_selected_larger_budget_extends_only_its_reservation_contribution(): void
    {
        config()->set(['ssh.setup.connect_seconds' => '60', 'ssh.setup.handshake_seconds' => 90]);
        $budget = SshSetupBudget::configured();
        self::assertSame(60, $budget->connectSeconds);
        self::assertSame(90, $budget->handshakeSeconds);
        self::assertSame(219, $budget->additionalReservationSeconds());
        self::assertSame(229, app(SshCommandBatchProvider::class)->remoteTimeoutSeconds(['timeout_seconds' => 10]));

        config()->set(['ssh.setup.connect_seconds' => '65536', 'ssh.setup.handshake_seconds' => '65536']);
        self::assertSame(196587, SshSetupBudget::configured()->additionalReservationSeconds());
    }

    public static function invalidValues(): array
    {
        return [
            [0, 8], [-1, 8], ['1.5', 8], ['1e3', 8], [true, 8],
            ['999999999999999999999999', 8], [5, PHP_INT_MAX],
        ];
    }

    #[DataProvider('invalidValues')]
    public function test_invalid_setup_config_is_diagnosed_without_truncation(mixed $connect, mixed $handshake): void
    {
        config()->set(['ssh.setup.connect_seconds' => $connect, 'ssh.setup.handshake_seconds' => $handshake]);
        try {
            SshSetupBudget::configured();
            self::fail('Invalid setup budget was accepted.');
        } catch (SshTargetConnectionException $exception) {
            self::assertSame('admission_unavailable', $exception->reason);
            self::assertSame('ssh_setup_budget_invalid', $exception->diagnostics['source_error_code']);
            self::assertTrue($exception->diagnostics['request_not_sent']);
        }
    }
}
