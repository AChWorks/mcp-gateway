<?php

namespace Tests\Feature\Mcp;

use App\Application\Files\ChatGptFileCapacity;
use App\Application\Files\ChatGptFileCapacityLease;
use App\Application\Files\ChatGptFileIngress;
use App\Application\Files\VerifiedTransferSpool;
use App\Infrastructure\Http\DnsResolver;
use App\Infrastructure\Http\OutboundRequestException;
use GuzzleHttp\Promise\PromiseInterface;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Tests\Support\PrivatePhpTempSpoolInspector;
use Tests\TestCase;

final class ChatGptFileCapacityTest extends TestCase
{
    use RefreshDatabase;

    private const FILE = [
        'download_url' => 'https://files.oaiusercontent.com/private/test?sig=not-published',
        'file_id' => 'test_file_param',
    ];

    protected function setUp(): void
    {
        parent::setUp();
        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return $host === 'files.oaiusercontent.com' ? ['1.1.1.1'] : [];
            }
        });
        Http::preventStrayRequests();
    }

    /** @return array{stream:resource,bytes:int,sha256:string,capacity_lease:ChatGptFileCapacityLease} */
    private function download(int $maxBytes, int $timeoutSeconds, string $mode, ?int $deadlineNs = null): array
    {
        return app(ChatGptFileIngress::class)->download(self::FILE, $maxBytes, $timeoutSeconds, $mode,
            $deadlineNs ?? hrtime(true) + $timeoutSeconds * 1_000_000_000);
    }

    public function test_signed_get_uses_only_the_remaining_original_deadline_in_both_modes(): void
    {
        $timeouts = [];
        Http::globalMiddleware(static function (callable $handler) use (&$timeouts): callable {
            return static function ($request, array $options) use ($handler, &$timeouts) {
                $timeouts[] = [$options['timeout'], $options['connect_timeout']];

                return $handler($request, $options);
            };
        });
        Http::fake(static fn () => Http::response('bounded', 200, ['Content-Length' => '7']));
        foreach (['ssh', 'wordpress'] as $mode) {
            // Model an already partly consumed original 30-second operation.
            $received = $this->download(1048576, 30, $mode, hrtime(true) + 5_000_000_000);
            try {
                self::assertSame(7, $received['bytes']);
                [$request, $connect] = end($timeouts);
                self::assertGreaterThan(0, $request);
                self::assertLessThanOrEqual(5, $request);
                self::assertGreaterThan(0, $connect);
                self::assertLessThanOrEqual($request, $connect);
            } finally {
                fclose($received['stream']);
                $received['capacity_lease']->release();
            }
        }
        self::assertCount(2, $timeouts);
        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());
    }

    public function test_late_successful_source_response_cannot_escape_the_original_deadline(): void
    {
        Http::fake(static function () {
            // The synthetic handler deliberately ignores the supplied HTTP
            // timeout; the application must still discard a late receipt.
            usleep(1_100_000);

            return Http::response('late', 200, ['Content-Length' => '4']);
        });
        try {
            $this->download(1048576, 1, 'wordpress');
            self::fail('A late source receipt cannot authorize provider staging.');
        } catch (OutboundRequestException $exception) {
            self::assertSame('file_transfer_timed_out', $exception->reason);
        }
        Http::assertSentCount(1);
        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());
    }

    public function test_held_concurrent_slots_reject_before_signed_get_and_release_after_success(): void
    {
        config()->set('bridge.file_input.capacity.max_active', 2);
        config()->set('bridge.file_input.capacity.wordpress_max_active', 2);
        $capacity = app(ChatGptFileCapacity::class);
        $one = $capacity->reserve('wordpress', 1048576, 30);
        $two = $capacity->reserve('wordpress', 1048576, 30);

        self::assertSame(2, DB::table('chatgpt_file_admission_leases')->count());
        self::assertSame(2097152, (int) DB::table('chatgpt_file_admission_leases')->sum('reserved_bytes'));
        try {
            $this->download(1048576, 30, 'wordpress');
            self::fail('No third capacity lease or signed GET is allowed.');
        } catch (OutboundRequestException $error) {
            self::assertSame('file_capacity_exceeded', $error->reason);
        }
        Http::assertNothingSent();

        $one->release();
        $one->release();
        Http::fake(static fn (Request $request) => Http::response("BINARY\x00\xff", 200, [
            'Content-Length' => '8',
        ]));
        $download = $this->download(1048576, 30, 'wordpress');
        self::assertSame(8, $download['bytes']);
        self::assertSame(hash('sha256', "BINARY\x00\xff"), $download['sha256']);
        self::assertSame(2, DB::table('chatgpt_file_admission_leases')->count());
        fclose($download['stream']);
        $download['capacity_lease']->release();
        $two->release();
        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());
        Http::assertSentCount(1);
    }

    public function test_shared_byte_budget_accounts_for_double_ssh_spool_and_mode_slots(): void
    {
        config()->set('bridge.file_input.capacity.max_active', 4);
        config()->set('bridge.file_input.capacity.wordpress_max_active', 1);
        config()->set('bridge.file_input.capacity.ssh_max_active', 2);
        config()->set('bridge.file_input.capacity.max_reserved_bytes', 2097152);
        $capacity = app(ChatGptFileCapacity::class);

        $wp = $capacity->reserve('wordpress', 700000, 30);
        try {
            $capacity->reserve('wordpress', 100000, 30);
            self::fail('WordPress mode must enforce its own active-slot limit.');
        } catch (OutboundRequestException $error) {
            self::assertSame('file_capacity_exceeded', $error->reason);
        }
        // 700 KB WordPress + 2 x 700 KB SSH > 2 MiB total,
        // although both transfers individually meet their mode byte ceilings.
        try {
            $this->download(700000, 30, 'ssh');
            self::fail('No admission for two physical SSH spools above remaining space.');
        } catch (OutboundRequestException $error) {
            self::assertSame('file_capacity_exceeded', $error->reason);
        }
        Http::assertNothingSent();

        $ssh = $capacity->reserve('ssh', 600000, 30);
        self::assertSame(1900000, (int) DB::table('chatgpt_file_admission_leases')->sum('reserved_bytes'));
        $ssh->release();
        $wp->release();
        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());
    }

    public function test_real_one_megabyte_wordpress_spool_fits_one_megabyte_capacity_and_denies_second_get(): void
    {
        // The actual physical spill is inspected while the private source
        // remains open, not inferred from admission-only ledger arithmetic.
        $max = 1048576;
        config()->set('bridge.file_input.capacity.max_active', 2);
        config()->set('bridge.file_input.capacity.wordpress_max_active', 2);
        config()->set('bridge.file_input.capacity.max_reserved_bytes', $max);

        $payload = str_repeat("WP\x00\xff", 209715); // Over 64 KiB but below the 1 MiB admission limit.
        self::assertLessThanOrEqual($max, strlen($payload));
        $baseline = PrivatePhpTempSpoolInspector::openDiskSpools();
        Http::fake(static fn (Request $request) => Http::response($payload, 200, [
            'Content-Length' => (string) strlen($payload),
        ]));
        $received = $this->download($max, 30, 'wordpress');
        try {
            self::assertSame(strlen($payload), $received['bytes']);
            self::assertSame(hash('sha256', $payload), $received['sha256']);
            self::assertSame($max, (int) DB::table('chatgpt_file_admission_leases')->sum('reserved_bytes'));
            $actual = PrivatePhpTempSpoolInspector::additionalSince($baseline);
            self::assertCount(1, $actual, 'WP must hold only its one charged private disk spool.');
            self::assertSame(strlen($payload), array_sum($actual));

            try {
                $this->download(1, 30, 'wordpress');
                self::fail('The ledger may not oversubscribe the source buffer once capacity is reserved.');
            } catch (OutboundRequestException $error) {
                self::assertSame('file_capacity_exceeded', $error->reason);
            }
            Http::assertSentCount(1);
        } finally {
            fclose($received['stream']);
            $received['capacity_lease']->release();
        }

        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());
        self::assertSame($baseline, PrivatePhpTempSpoolInspector::openDiskSpools());
    }

    public function test_real_ssh_download_and_verification_spools_fit_two_times_reservation(): void
    {
        $max = 500000;
        config()->set('bridge.file_input.capacity.max_active', 3);
        config()->set('bridge.file_input.capacity.max_reserved_bytes', 1048576);

        $payload = str_repeat("SSH\x00\xff", 45000); // Over the spill threshold.
        $baseline = PrivatePhpTempSpoolInspector::openDiskSpools();
        Http::fake(static fn (Request $request) => Http::response($payload, 200, [
            'Content-Length' => (string) strlen($payload),
        ]));
        $received = $this->download($max, 30, 'ssh');
        $verification = null;
        try {
            self::assertSame(2 * $max, (int) DB::table('chatgpt_file_admission_leases')->sum('reserved_bytes'));
            self::assertCount(1, PrivatePhpTempSpoolInspector::additionalSince($baseline),
                'SSH download first holds only the signed-source spool.');
            $verification = VerifiedTransferSpool::capture(
                $received['stream'], $received['bytes'], $received['sha256'],
                $max, hrtime(true) + 15 * 1000000000,
            );
            $actual = PrivatePhpTempSpoolInspector::additionalSince($baseline);
            self::assertCount(2, $actual, 'SSH holds exactly two local spools during source verification.');
            self::assertSame(2 * strlen($payload), array_sum($actual));
            self::assertLessThanOrEqual(2 * $max, array_sum($actual));

            try {
                $this->download(100000, 30, 'wordpress');
                self::fail('The shared disk budget must reject the third simultaneous spool.');
            } catch (OutboundRequestException $error) {
                self::assertSame('file_capacity_exceeded', $error->reason);
            }
            Http::assertSentCount(1);
        } finally {
            if (is_resource($verification)) {
                fclose($verification);
            }
            fclose($received['stream']);
            $received['capacity_lease']->release();
        }

        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());
        self::assertSame($baseline, PrivatePhpTempSpoolInspector::openDiskSpools());
    }

    public function test_large_truncated_signed_file_drops_private_spool_and_releases_reserved_capacity(): void
    {
        $payload = str_repeat('x', 200000);
        $baseline = PrivatePhpTempSpoolInspector::openDiskSpools();
        Http::fake(static fn (Request $request) => Http::response($payload, 200, [
            'Content-Length' => (string) (strlen($payload) + 1),
        ]));
        try {
            $this->download(500000, 30, 'wordpress');
            self::fail('The incomplete signed file may never be committed to a Target.');
        } catch (OutboundRequestException $error) {
            self::assertSame('file_download_incomplete', $error->reason);
        }
        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());
        self::assertSame($baseline, PrivatePhpTempSpoolInspector::openDiskSpools());
    }

    public function test_download_failure_and_transport_abort_release_capacity(): void
    {
        $capacity = app(ChatGptFileCapacity::class);
        Http::fake(static fn (Request $request) => Http::response('signed link expired', 403));
        try {
            $this->download(1048576, 30, 'wordpress');
            self::fail('Expired source should be rejected.');
        } catch (OutboundRequestException $error) {
            self::assertNotSame('file_capacity_exceeded', $error->reason);
        }
        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());

        Http::fake(static function (Request $request): PromiseInterface {
            throw new ConnectionException('Simulated fixture transport timeout before response.');
        });
        try {
            $this->download(1048576, 30, 'ssh');
            self::fail('The transport timeout must never leave capacity allocated.');
        } catch (OutboundRequestException $error) {
            self::assertNotSame('file_capacity_exceeded', $error->reason);
        }
        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());

        // Both modes can reserve again after each failed download.
        $wp = $capacity->reserve('wordpress', 1048576, 30);
        $ssh = $capacity->reserve('ssh', 1048576, 30);
        $wp->release();
        $ssh->release();
    }

    public function test_orphaned_expired_lease_is_reclaimed_atomically_and_guard_absence_fails_closed(): void
    {
        config()->set('bridge.file_input.capacity.max_active', 1);
        DB::table('chatgpt_file_admission_leases')->insert([
            'id' => (string) Str::uuid(),
            'mode' => 'wordpress',
            'reserved_bytes' => 8388608,
            'created_at' => now()->subMinutes(3),
            'expires_at' => now()->subMinutes(1),
        ]);
        $capacity = app(ChatGptFileCapacity::class);
        $fresh = $capacity->reserve('wordpress', 1048576, 20);
        self::assertSame(1, DB::table('chatgpt_file_admission_leases')->count());
        self::assertSame(1048576, (int) DB::table('chatgpt_file_admission_leases')->sum('reserved_bytes'));
        $fresh->release();
        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());

        DB::table('chatgpt_file_admission_guard')->where('id', 1)->delete();
        try {
            $this->download(1048576, 30, 'wordpress');
            self::fail('A missing admission migration must fail closed.');
        } catch (OutboundRequestException $error) {
            self::assertSame('file_capacity_unavailable', $error->reason);
        }
        Http::assertNothingSent();
    }

    public function test_extended_ssh_reservation_keeps_wp_deadline_short_and_signed_get_bounded(): void
    {
        $capacity = app(ChatGptFileCapacity::class);
        $lease = $capacity->reserve('ssh', 1048576, 3600);
        try {
            $expiresAt = strtotime((string) DB::table('chatgpt_file_admission_leases')->value('expires_at'));
            self::assertIsInt($expiresAt);
            self::assertEqualsWithDelta(3630, $expiresAt - now()->timestamp, 2);
            foreach ([['wordpress', 121], ['ssh', 3601]] as [$mode, $seconds]) {
                try {
                    $capacity->reserve($mode, 1048576, $seconds);
                    self::fail('Exceeded '.$mode.' reservation deadline was allowed.');
                } catch (OutboundRequestException $exception) {
                    self::assertSame('file_capacity_unavailable', $exception->reason);
                }
            }
        } finally {
            $lease->release();
        }
        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());

        $sourceHttpTimeouts = [];
        Http::globalMiddleware(static function (callable $handler) use (&$sourceHttpTimeouts): callable {
            return static function ($request, array $options) use ($handler, &$sourceHttpTimeouts) {
                $sourceHttpTimeouts[] = $options['timeout'] ?? null;

                return $handler($request, $options);
            };
        });
        Http::fake(static fn (Request $request) => Http::response('bounded', 200, ['Content-Length' => '7']));
        $received = $this->download(1048576, 3600, 'ssh');
        try {
            self::assertSame(7, $received['bytes']);
            Http::assertSentCount(1);
            self::assertCount(1, $sourceHttpTimeouts);
            self::assertGreaterThan(0, $sourceHttpTimeouts[0]);
            self::assertLessThanOrEqual(120, $sourceHttpTimeouts[0]);
        } finally {
            fclose($received['stream']);
            $received['capacity_lease']->release();
        }
        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());
    }

    public function test_configured_capacity_above_old_ceilings_reserves_metadata_only_without_overflow(): void
    {
        config([
            'bridge.file_input.capacity.max_active' => 40,
            'bridge.file_input.capacity.wordpress_max_active' => 30,
            'bridge.file_input.capacity.ssh_max_active' => 30,
            'bridge.file_input.capacity.max_reserved_bytes' => 2147483648,
        ]);
        $capacity = app(ChatGptFileCapacity::class);
        $leases = [];
        try {
            // Reservation metadata only: no signed GET and no real disk allocation.
            for ($i = 0; $i < 20; $i++) {
                $leases[] = $capacity->reserve('wordpress', 33554432, 30);
            }
            $leases[] = $capacity->reserve('ssh', 100663296, 30);
            self::assertSame(21, DB::table('chatgpt_file_admission_leases')->count());
            self::assertSame(872415232, (int) DB::table('chatgpt_file_admission_leases')->sum('reserved_bytes'));
            // A tighter existing operator budget takes effect on NEW admissions;
            // no active reservation is removed or shortened.
            config(['bridge.file_input.capacity.max_reserved_bytes' => 800000000]);
            try {
                $capacity->reserve('ssh', 1, 30);
                self::fail('Existing reservations exceed the changed operator budget.');
            } catch (OutboundRequestException $e) {
                self::assertSame('file_capacity_exceeded', $e->reason);
            }
            self::assertSame(21, DB::table('chatgpt_file_admission_leases')->count());
        } finally {
            foreach ($leases as $lease) {
                $lease->release();
            }
        }
        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());

        // Test integer representation, not physical storage capacity.
        config(['bridge.file_input.capacity.max_reserved_bytes' => PHP_INT_MAX]);
        $lease = $capacity->reserve('ssh', intdiv(PHP_INT_MAX, 2), 30);
        try {
            $one = $capacity->reserve('wordpress', 1, 30);
            try {
                self::assertSame(PHP_INT_MAX, (int) DB::table('chatgpt_file_admission_leases')->sum('reserved_bytes'));
                try {
                    $capacity->reserve('wordpress', 1, 30);
                    self::fail('Aggregate capacity arithmetic overflowed.');
                } catch (OutboundRequestException $e) {
                    self::assertSame('file_capacity_exceeded', $e->reason);
                }
            } finally {
                $one->release();
            }
        } finally {
            $lease->release();
        }
        try {
            $capacity->reserve('ssh', intdiv(PHP_INT_MAX, 2) + 1, 30);
            self::fail('An unrepresentable reservation must not wrap.');
        } catch (OutboundRequestException $e) {
            self::assertSame('file_capacity_exceeded', $e->reason);
        }
        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());
        Http::assertNothingSent();
    }

    public function test_oversized_single_reservation_and_mode_budgets_are_bounded(): void
    {
        config()->set('bridge.file_input.capacity.max_reserved_bytes', 1048576);
        $capacity = app(ChatGptFileCapacity::class);
        self::assertSame(1048576, $capacity->limits()['max_reserved_bytes']);
        self::assertSame(2, $capacity->limits()['ssh_max_active']);

        try {
            $this->download(600000, 30, 'ssh');
            self::fail('One SSH transfer requires 2x the source maximum on local disk.');
        } catch (OutboundRequestException $error) {
            self::assertSame('file_capacity_exceeded', $error->reason);
        }
        Http::assertNothingSent();

        config()->set('bridge.file_input.capacity.max_reserved_bytes', PHP_INT_MAX);
        config()->set('bridge.file_input.capacity.max_active', PHP_INT_MAX);
        self::assertSame(PHP_INT_MAX, $capacity->limits()['max_reserved_bytes']);
        self::assertSame(PHP_INT_MAX, $capacity->limits()['max_active']);
    }
}
