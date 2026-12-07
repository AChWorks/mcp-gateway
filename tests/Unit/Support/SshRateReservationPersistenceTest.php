<?php

namespace Tests\Unit\Support;

use App\Application\Operations\OperationalSettings;
use App\Application\Targets\SshTargetConnectionException;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\SshDirect\SshCommandAdmission;
use App\Infrastructure\Connectors\SshDirect\SshFileAdmission;
use App\Infrastructure\Connectors\SshDirect\SshLogicalOperation;
use App\Infrastructure\Connectors\SshDirect\SshRateLane;
use App\Models\User;
use App\Support\AtomicFileRateLimiter;
use Illuminate\Cache\FileStore;
use Illuminate\Cache\Repository;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Facades\RateLimiter;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

final class SshRateReservationPersistenceTest extends TestCase
{
    private string $directory;

    private ReservationFaultFileStore $store;

    private AtomicFileRateLimiter $limiter;

    protected function setUp(): void
    {
        parent::setUp();
        $this->directory = sys_get_temp_dir().'/ssh-rate-persistence-'.bin2hex(random_bytes(12));
        $this->store = new ReservationFaultFileStore(new Filesystem, $this->directory);
        $this->limiter = new AtomicFileRateLimiter(new Repository($this->store));
        RateLimiter::swap($this->limiter);
        $this->freezeTime();
    }

    protected function tearDown(): void
    {
        $this->travelBack();
        (new Filesystem)->deleteDirectory($this->directory);
        parent::tearDown();
    }

    /** @return array<string,array{bool,string,string,bool}> */
    public static function failedReservations(): array
    {
        return [
            'timer initialization rejected' => [false, 'timer', 'write', false],
            'timer initialization falsely acknowledged' => [false, 'timer', 'write', true],
            'first counter rejected' => [false, 'counter', 'write', false],
            'first counter falsely acknowledged' => [false, 'counter', 'write', true],
            'active counter update rejected' => [true, 'counter', 'write', false],
            'active counter update falsely acknowledged' => [true, 'counter', 'write', true],
            'active timer read masked as missing' => [true, 'timer', 'read', false],
            'active counter read masked as missing' => [true, 'counter', 'read', false],
            'both active reads masked as missing' => [true, 'both', 'read', false],
            'active timer disappeared' => [true, 'timer', 'forget', false],
            'active counter disappeared' => [true, 'counter', 'forget', false],
        ];
    }

    #[DataProvider('failedReservations')]
    public function test_uncertain_reservation_never_invokes_command_or_file_callback(
        bool $existing, string $part, string $failure, bool $acknowledge,
    ): void {
        foreach (['ssh-command' => app(SshCommandAdmission::class), 'ssh-file' => app(SshFileAdmission::class)] as $family => $admission) {
            $target = 'persistence-fixture';
            $key = $family.':'.hash('sha256', $target).':rate';
            $timerKey = $key.':timer';
            if ($existing) {
                // Seed the legacy Laravel counter format and active window.
                self::assertSame(1, $this->limiter->hit($key, 60));
                self::assertSame(2, $this->limiter->hit($key, 60));
            }
            $keys = match ($part) {
                'timer' => [$timerKey],
                'counter' => [$key],
                default => [$key, $timerKey],
            };
            $beforeTimer = $this->store->get($timerKey);
            foreach ($keys as $faultKey) {
                if ($failure === 'write') {
                    $this->store->failedWrites[$faultKey] = $acknowledge;
                } elseif ($failure === 'read') {
                    $this->store->hiddenReads[$faultKey] = true;
                } else {
                    self::assertTrue($this->store->forget($faultKey));
                }
            }

            $dispatched = false;
            try {
                $admission->run($target, static function () use (&$dispatched): void {
                    $dispatched = true;
                });
                self::fail('Unconfirmed reservation was accepted.');
            } catch (SshTargetConnectionException $exception) {
                self::assertSame('admission_unavailable', $exception->reason);
            } finally {
                $this->store->failedWrites = [];
                $this->store->hiddenReads = [];
            }
            self::assertFalse($dispatched);

            if ($existing && ! ($failure === 'forget' && $part === 'counter')) {
                self::assertSame(2, $this->store->get($key), 'An active counter must not be reset or advanced by the failed reservation.');
            }
            if ($existing && ! ($failure === 'forget' && $part === 'timer')) {
                self::assertSame($beforeTimer, $this->store->get($timerKey), 'An active timer must not be replaced.');
            }
        }
    }

    public function test_required_lanes_are_checked_before_charging_either_counter(): void
    {
        $target = 'paired-reservation-fixture';
        $command = 'ssh-command:'.hash('sha256', $target).':rate';
        $file = 'ssh-file:'.hash('sha256', $target).':rate';
        self::assertNull($this->limiter->reserve($file, 1, 60));
        $this->travel(12)->seconds();
        self::assertSame(48, $this->limiter->reserveMany([$command => 1, $file => 1], 60));
        self::assertNull($this->store->get($command));
        self::assertNull($this->store->get($command.':timer'));
        self::assertSame(1, $this->limiter->attempts($file));
        self::assertNull($this->limiter->reserve($command, 1, 60));
        // Both lanes are full, but their existing windows end at different
        // times; retrying when only the first expires cannot admit the pair.
        self::assertSame(60, $this->limiter->reserveMany([$file => 1, $command => 1], 60));
        $this->travel(48)->seconds();
        self::assertSame(12, $this->limiter->reserveMany([$file => 1, $command => 1], 60));
        self::assertSame(0, $this->limiter->attempts($file));
        $this->travel(12)->seconds();
        self::assertNull($this->limiter->reserveMany([$file => 1, $command => 1], 60));
        self::assertSame(1, $this->limiter->attempts($command));
        self::assertSame(1, $this->limiter->attempts($file));
    }

    public function test_unconfirmed_second_lane_preserves_first_reservation_without_dispatch(): void
    {
        $target = 'paired-persistence-fixture';
        $command = 'ssh-command:'.hash('sha256', $target).':rate';
        $file = 'ssh-file:'.hash('sha256', $target).':rate';
        $actor = (new User)->forceFill(['id' => 1]);
        $record = (new Target)->forceFill(['id' => $target]);
        $settings = app(OperationalSettings::class);
        SshLogicalOperation::run($actor, $record, [SshRateLane::Command, SshRateLane::File],
            function (SshLogicalOperation $rate) use ($target, $command, $file, $settings): void {
                $this->store->failedWrites[$file] = true;
                try {
                    $rate->reserve('1', $target, [SshRateLane::Command, SshRateLane::File], $settings);
                    self::fail('A false acknowledgement of the second counter must deny the pair.');
                } catch (SshTargetConnectionException $exception) {
                    self::assertSame('admission_unavailable', $exception->reason);
                    self::assertTrue($exception->diagnostics['request_not_sent']);
                } finally {
                    $this->store->failedWrites = [];
                }
                // Even after the backend recovers, a stage cannot infer its
                // lane was granted or charge it again in this invocation.
                $dispatched = false;
                try {
                    app(SshCommandAdmission::class)->run($target, static function () use (&$dispatched): void {
                        $dispatched = true;
                    }, rate: $rate, actorId: '1');
                    self::fail('Unconfirmed pair must not grant an internal command.');
                } catch (SshTargetConnectionException $exception) {
                    self::assertSame('admission_unavailable', $exception->reason);
                }
                self::assertFalse($dispatched);
                self::assertSame(1, $this->limiter->attempts($command));
            });
        self::assertSame(1, $this->limiter->attempts($command));
        self::assertNotNull($this->store->get($command.':timer'));
        self::assertNotNull($this->store->get($file.':timer'));
        self::assertNull($this->store->get($file));
        // A different invocation cannot infer the incomplete pair was free.
        try {
            $this->limiter->reserveMany([$command => 30, $file => 30], 60);
            self::fail('Incomplete second lane must deny dispatch.');
        } catch (\RuntimeException) {
            self::assertSame(1, $this->limiter->attempts($command));
        }
        $this->travel(60)->seconds();
        self::assertNull($this->limiter->reserveMany([$command => 30, $file => 30], 60));
    }

    public function test_existing_window_survives_budget_changes_and_renews_after_expiry(): void
    {
        $key = 'ssh:legacy-window';
        self::assertSame(1, $this->limiter->hit($key, 60));
        self::assertSame(2, $this->limiter->hit($key, 60));
        $timer = $this->store->get($key.':timer');

        $this->travel(23)->seconds();
        self::assertSame(37, $this->limiter->reserve($key, 2, 60));
        self::assertSame(37, $this->limiter->reserve($key, 1, 60));
        self::assertNull($this->limiter->reserve($key, 3, 60));
        self::assertSame(3, $this->limiter->attempts($key));
        self::assertSame($timer, $this->store->get($key.':timer'));
        self::assertSame(37, $this->limiter->availableIn($key));

        $this->travel(37)->seconds();
        self::assertNull($this->limiter->reserve($key, 1, 60));
        self::assertSame(1, $this->limiter->attempts($key));
        self::assertSame($timer + 60, $this->store->get($key.':timer'));
        self::assertSame(60, $this->limiter->reserve($key, 1, 60));
    }

    public function test_missing_timer_does_not_reset_an_exhausted_counter(): void
    {
        $key = 'ssh:exhausted-window';
        self::assertNull($this->limiter->reserve($key, 1, 60));
        $timer = $this->store->get($key.':timer');
        $this->store->hiddenReads[$key.':timer'] = true;

        try {
            $this->limiter->reserve($key, 1, 60);
            self::fail('A missing timer must not clear an exhausted counter.');
        } catch (\RuntimeException) {
            self::assertSame(1, $this->store->get($key));
        } finally {
            $this->store->hiddenReads = [];
        }

        self::assertSame($timer, $this->store->get($key.':timer'));
        self::assertSame(60, $this->limiter->reserve($key, 1, 60));
    }

    public function test_logically_expired_timer_renews_even_if_backend_keys_are_still_readable(): void
    {
        $key = 'ssh:expiry-skew';
        // Simulate backend physical expiry lagging the logical timer.
        self::assertTrue($this->store->put($key, 7, 61));
        self::assertTrue($this->store->put($key.':timer', now()->timestamp + 60, 61));
        $this->travel(60)->seconds();

        self::assertSame(7, $this->store->get($key));
        self::assertNull($this->limiter->reserve($key, 1, 60));
        self::assertSame(1, $this->limiter->attempts($key));
        self::assertSame(now()->timestamp + 60, $this->store->get($key.':timer'));
        self::assertSame(60, $this->limiter->reserve($key, 1, 60));
    }

    /** @return array<string,array{string,bool}> */
    public static function failedRenewals(): array
    {
        return [
            'timer rejected' => ['timer', false],
            'timer falsely acknowledged' => ['timer', true],
            'counter rejected' => ['counter', false],
            'counter falsely acknowledged' => ['counter', true],
        ];
    }

    #[DataProvider('failedRenewals')]
    public function test_expired_count_of_one_is_not_proof_of_a_new_window(string $part, bool $acknowledge): void
    {
        $target = 'renewal-fixture';
        $key = 'ssh-command:'.hash('sha256', $target).':rate';
        // The same count as the first hit of a new window is still
        // readable from the old window; it must not pass as readback.
        self::assertTrue($this->store->put($key, 1, 61));
        self::assertTrue($this->store->put($key.':timer', now()->timestamp + 60, 61));
        $this->travel(60)->seconds();
        $this->store->failedWrites[$part === 'timer' ? $key.':timer' : $key] = $acknowledge;

        $dispatched = false;
        try {
            app(SshCommandAdmission::class)->run($target, static function () use (&$dispatched): void {
                $dispatched = true;
            });
            self::fail('A failed renewal must not grant.');
        } catch (SshTargetConnectionException $exception) {
            self::assertSame('admission_unavailable', $exception->reason);
        } finally {
            $this->store->failedWrites = [];
        }
        self::assertFalse($dispatched);

        // Ordinary expiry clears any partial initialization.
        $this->travel(60)->seconds();
        self::assertNull($this->limiter->reserve($key, 30, 60));
        self::assertSame(1, $this->limiter->attempts($key));
    }

    public function test_incomplete_new_window_does_not_grant_until_expiry_and_recovers(): void
    {
        $key = 'ssh:incomplete-window';
        $this->store->failedWrites[$key] = false;
        try {
            $this->limiter->reserve($key, 5, 60);
            self::fail('Failed counter initialization must not grant.');
        } catch (\RuntimeException) {
            self::assertNotNull($this->store->get($key.':timer'));
        } finally {
            $this->store->failedWrites = [];
        }

        try {
            $this->limiter->reserve($key, 5, 60);
            self::fail('An incomplete active pair must not be interpreted as an empty counter.');
        } catch (\RuntimeException) {
            self::assertNull($this->store->get($key));
        }

        $this->travel(60)->seconds();
        self::assertNull($this->limiter->reserve($key, 5, 60));
        self::assertSame(1, $this->limiter->attempts($key));
    }
}

/** Real FileStore with narrowly injected failures on the selected rate keys only. */
final class ReservationFaultFileStore extends FileStore
{
    /** @var array<string,bool> */
    public array $failedWrites = [];

    /** @var array<string,bool> */
    public array $hiddenReads = [];

    public function add($key, $value, $seconds)
    {
        return array_key_exists($key, $this->failedWrites)
            ? $this->failedWrites[$key] : parent::add($key, $value, $seconds);
    }

    public function put($key, $value, $seconds)
    {
        return array_key_exists($key, $this->failedWrites)
            ? $this->failedWrites[$key] : parent::put($key, $value, $seconds);
    }

    public function get($key)
    {
        return isset($this->hiddenReads[$key]) ? null : parent::get($key);
    }
}
