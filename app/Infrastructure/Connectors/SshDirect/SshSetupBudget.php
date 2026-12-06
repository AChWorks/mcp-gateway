<?php

namespace App\Infrastructure\Connectors\SshDirect;

use App\Application\Targets\SshTargetConnectionException;

/**
 * Deployment policy only for SSH sessions WITHOUT a caller-owned aggregate.
 * Keep the legacy nominal setup allowance in existing reservations. A larger
 * selected policy needs extra time, not a shorter recovery/cleanup margin.
 */
final readonly class SshSetupBudget
{
    private const LEGACY_CONNECT = 5;

    private const LEGACY_HANDSHAKE = 8;

    private function __construct(public int $connectSeconds, public int $handshakeSeconds) {}

    public static function configured(): self
    {
        $connect = self::seconds(config('ssh.setup.connect_seconds', self::LEGACY_CONNECT));
        $handshake = self::seconds(config('ssh.setup.handshake_seconds', self::LEGACY_HANDSHAKE));

        // A relay uses monotonic nanoseconds; validate the complete nominal
        // setup sum before arithmetic, without inventing an operational cap.
        $maximum = intdiv(PHP_INT_MAX - hrtime(true), 1_000_000_000);
        if ($connect > $maximum || $handshake > intdiv($maximum - $connect, 2)) {
            self::invalid();
        }

        return new self($connect, $handshake);
    }

    /** Additional nominal allowance per independently authenticated session. */
    public function additionalReservationSeconds(): int
    {
        return max(0, $this->connectSeconds + 2 * $this->handshakeSeconds
            - self::LEGACY_CONNECT - 2 * self::LEGACY_HANDSHAKE);
    }

    private static function seconds(mixed $value): int
    {
        if (is_int($value) && $value > 0) {
            return $value;
        }
        if (is_string($value) && ctype_digit($value)) {
            $number = (int) $value;
            if ($number > 0 && (string) $number === ltrim($value, '0')) {
                return $number;
            }
        }

        self::invalid();
    }

    private static function invalid(): never
    {
        throw new SshTargetConnectionException('admission_unavailable', [
            'failure_origin' => 'gateway_admission',
            'failure_stage' => 'connection_setup',
            'source_error_code' => 'ssh_setup_budget_invalid',
            'request_not_sent' => true,
        ]);
    }
}
