<?php

namespace Tests\Feature\Targets;

use App\Application\Targets\SshTargetConnectionException;
use App\Infrastructure\Connectors\Relay\LocalSocks5Route;
use App\Infrastructure\Connectors\SshDirect\SshAlgorithmPolicy;
use App\Infrastructure\Connectors\SshDirect\SshDialAddressPolicy;
use App\Infrastructure\Connectors\SshDirect\SshHostKeyPin;
use App\Infrastructure\Connectors\SshDirect\SshRegisteredEndpoint;
use App\Infrastructure\Connectors\SshDirect\SshReverseRoute;
use App\Infrastructure\Connectors\SshDirect\SshVerifiedTransport;
use phpseclib4\Net\SFTP;
use phpseclib4\Net\SSH2;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

final class SshVerifiedTransportFixtureTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        if (getenv('SSH_FIXTURE_ENABLED') !== '1') {
            $this->markTestSkipped('Disposable OpenSSH fixture is not configured.');
        }
    }

    public function test_password_login_with_rsa_pin_uses_rsa_sha2_and_reports_actual_numeric_peer(): void
    {
        $peer = $this->transport()->authenticate(
            $this->endpoint('SSH_FIXTURE_PORT_MODERN'),
            $this->pin('SSH_FIXTURE_RSA_HOST_PUB'),
            'password',
            $this->env('SSH_FIXTURE_PASSWORD'),
            null,
        );

        self::assertSame('127.0.0.1', $peer);
    }

    public function test_encrypted_rsa_private_key_login_succeeds_with_pinned_ed25519_host_key(): void
    {
        $peer = $this->transport()->authenticate(
            $this->endpoint('SSH_FIXTURE_PORT_MODERN'),
            $this->pin('SSH_FIXTURE_ED25519_HOST_PUB'),
            'private_key',
            (string) file_get_contents($this->env('SSH_FIXTURE_RSA_LOGIN_KEY')),
            $this->env('SSH_FIXTURE_KEY_PASSPHRASE'),
        );

        self::assertSame('127.0.0.1', $peer);
    }

    public function test_wrong_password_fails_safely_without_secret_in_exception_or_server_log(): void
    {
        $log = $this->env('SSH_FIXTURE_LOG_MODERN');
        $offset = $this->logOffset($log);
        $secret = 'wrong-password-fixture-value';

        $exception = $this->expectConnectionFailure('authentication_failed', fn () => $this->transport()->authenticate(
            $this->endpoint('SSH_FIXTURE_PORT_MODERN'),
            $this->pin('SSH_FIXTURE_ED25519_HOST_PUB'),
            'password',
            $secret,
            null,
        ));

        self::assertStringNotContainsString($secret, $exception->getMessage());
        $tail = $this->logTail($log, $offset);
        self::assertMatchesRegularExpression('/Failed password/i', $tail);
        self::assertStringNotContainsString($secret, $tail);
    }

    public function test_wrong_host_key_is_rejected_before_any_authentication_event(): void
    {
        $log = $this->env('SSH_FIXTURE_LOG_MODERN');
        $offset = $this->logOffset($log);

        $this->expectConnectionFailure('host_key_mismatch', fn () => $this->transport()->authenticate(
            $this->endpoint('SSH_FIXTURE_PORT_MODERN'),
            $this->pin('SSH_FIXTURE_WRONG_ED25519_HOST_PUB'),
            'password',
            $this->env('SSH_FIXTURE_PASSWORD'),
            null,
        ));

        $this->assertNoAuthenticationEvent($this->logTail($log, $offset));
    }

    public function test_legacy_only_kex_cipher_mac_and_rsa_sha1_hosts_fail_before_authentication(): void
    {
        foreach ([
            ['SSH_FIXTURE_PORT_LEGACY_RSA', 'SSH_FIXTURE_RSA_HOST_PUB', 'SSH_FIXTURE_LOG_LEGACY_RSA'],
            ['SSH_FIXTURE_PORT_WEAK_KEX', 'SSH_FIXTURE_ED25519_HOST_PUB', 'SSH_FIXTURE_LOG_WEAK_KEX'],
            ['SSH_FIXTURE_PORT_WEAK_CIPHER', 'SSH_FIXTURE_ED25519_HOST_PUB', 'SSH_FIXTURE_LOG_WEAK_CIPHER'],
            ['SSH_FIXTURE_PORT_WEAK_MAC', 'SSH_FIXTURE_ED25519_HOST_PUB', 'SSH_FIXTURE_LOG_WEAK_MAC'],
        ] as [$port, $pin, $logName]) {
            $log = $this->env($logName);
            $offset = $this->logOffset($log);

            $this->expectConnectionFailure('ssh_handshake_failed', fn () => $this->transport()->authenticate(
                $this->endpoint($port),
                $this->pin($pin),
                'password',
                $this->env('SSH_FIXTURE_PASSWORD'),
                null,
            ));

            $this->assertNoAuthenticationEvent($this->logTail($log, $offset));
        }
    }

    public function test_delayed_authority_check_does_not_restart_authentication_budget(): void
    {
        if (! function_exists('pcntl_fork')) {
            $this->markTestSkipped('Disposable loopback forwarding fixture requires pcntl.');
        }

        // Forward the real pinned OpenSSH handshake. Stop forwarding only
        // after the verified host-key check, immediately before login.
        $listener = stream_socket_server('tcp://127.0.0.1:0');
        self::assertIsResource($listener);
        $listen = (string) stream_socket_get_name($listener, false);
        $port = (int) substr($listen, strrpos($listen, ':') + 1);
        $upstreamPort = (int) $this->env('SSH_FIXTURE_PORT_MODERN');
        $signal = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        self::assertIsArray($signal);
        [$control, $worker] = $signal;
        $child = pcntl_fork();
        self::assertNotSame(-1, $child);
        if ($child === 0) {
            fclose($control);
            $client = stream_socket_accept($listener, 3);
            $server = stream_socket_client('tcp://127.0.0.1:'.$upstreamPort, $errno, $errstr, 3);
            if (! is_resource($client) || ! is_resource($server)) {
                exit(2);
            }
            try {
                $until = hrtime(true) + 5_000_000_000;
                $paused = false;
                $loginBytesObserved = false;
                while (hrtime(true) < $until) {
                    $read = $paused ? [$client] : [$client, $server, $worker];
                    $write = $except = null;
                    if (@stream_select($read, $write, $except, 0, 100_000) === false) {
                        exit(3);
                    }
                    if (in_array($worker, $read, true)) {
                        if (fread($worker, 1) !== 'P') {
                            exit(4);
                        }
                        $paused = true;
                        fwrite($worker, 'A');
                    }
                    foreach ($read as $from) {
                        if ($from === $worker) {
                            continue;
                        }
                        $data = fread($from, 8192);
                        if ($data === false || feof($from)) {
                            exit(0);
                        }
                        if ($paused && $data !== '' && ! $loginBytesObserved) {
                            $loginBytesObserved = true;
                            fwrite($worker, 'D'); // Only presence, never encrypted payload or credential bytes.
                        }
                        if (! $paused && $data !== '') {
                            $destination = $from === $client ? $server : $client;
                            if (fwrite($destination, $data) !== strlen($data)) {
                                exit(5);
                            }
                        }
                    }
                }
            } finally {
                fclose($client);
                fclose($server);
                fclose($worker);
                fclose($listener);
            }
            exit(0);
        }
        fclose($listener);
        fclose($worker);
        stream_set_timeout($control, 2);
        $started = hrtime(true);
        $deadline = $started + 2_000_000_000;
        $guardCalled = false;
        $elapsed = 0.0;
        $reason = null;
        try {
            $this->transport()->withAuthenticatedSession(
                SshRegisteredEndpoint::fromInput('fixture.example.test', $port, $this->env('SSH_FIXTURE_USER')),
                $this->pin('SSH_FIXTURE_ED25519_HOST_PUB'), 'password', $this->env('SSH_FIXTURE_PASSWORD'), null,
                static fn () => self::fail('Stalled login must not reach command dispatch.'),
                beforeLogin: static function () use ($control, $deadline, &$guardCalled): void {
                    $guardCalled = true;
                    self::assertSame(1, fwrite($control, 'P'));
                    self::assertSame('A', fread($control, 1));
                    // Spend most of the original 2s on current authority.
                    $remaining = $deadline - hrtime(true) - 300_000_000;
                    self::assertGreaterThan(0, $remaining, 'Pinned handshake must finish before the deliberate delay.');
                    usleep(intdiv($remaining, 1000));
                    self::assertGreaterThan(0, $deadline - hrtime(true));
                }, deadlineNs: $deadline,
            );
            self::fail('Authentication unexpectedly completed.');
        } catch (SshTargetConnectionException $exception) {
            $reason = $exception->reason;
            $elapsed = (hrtime(true) - $started) / 1_000_000_000;
            self::assertSame('D', fread($control, 1), 'Actual post-guard authentication traffic must reach the stalled peer.');
        } finally {
            fclose($control);
            pcntl_waitpid($child, $status);
        }
        self::assertTrue($guardCalled);
        self::assertSame('transfer_timed_out', $reason);
        self::assertLessThan(2.6, $elapsed, 'Authentication must not reuse its old larger timeout.');
    }

    public static function setupBudgetCases(): array
    {
        return [
            'aggregate direct KEX and login' => ['direct', 9, 9, 26, 1, 1, null],
            'standalone reverse KEX and login' => ['reverse', 9, 9, null, 5, 12, null],
            'aggregate Relay CONNECT and SFTP' => ['relay', 6, 0, 18, 1, 1, null],
            'standalone Relay CONNECT' => ['relay', 6, 0, null, 10, 8, null],
            'original aggregate deadline exhausted' => ['direct', 2, 0, 1, 30, 30, 'transfer_timed_out'],
            'standalone Relay connect exhausted' => ['relay', 2, 0, null, 1, 30, 'relay_unavailable'],
        ];
    }

    #[DataProvider('setupBudgetCases')]
    public function test_real_pinned_setup_respects_its_budget_owner(
        string $kind, int $initialDelay, int $loginDelay, ?int $aggregate, int $connect, int $handshake, ?string $failure,
    ): void {
        if (! function_exists('pcntl_fork')) {
            $this->markTestSkipped('Disposable loopback forwarding fixture requires pcntl.');
        }
        config()->set(['ssh.setup.connect_seconds' => $connect, 'ssh.setup.handshake_seconds' => $handshake]);
        $fixtureUser = $this->env('SSH_FIXTURE_USER');
        $pin = $this->pin('SSH_FIXTURE_ED25519_HOST_PUB');
        $key = (string) file_get_contents($this->env('SSH_FIXTURE_RSA_LOGIN_KEY_PLAIN'));
        $upstreamPort = (int) $this->env('SSH_FIXTURE_PORT_MODERN');
        $listener = stream_socket_server('tcp://127.0.0.1:0');
        self::assertIsResource($listener);
        $listen = (string) stream_socket_get_name($listener, false);
        $port = (int) substr($listen, strrpos($listen, ':') + 1);
        $signal = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        self::assertIsArray($signal);
        [$control, $worker] = $signal;
        $child = pcntl_fork();
        self::assertNotSame(-1, $child);
        if ($child === 0) {
            fclose($control);
            $client = stream_socket_accept($listener, 3);
            if (! is_resource($client)) {
                exit(2);
            }
            $server = stream_socket_client('tcp://127.0.0.1:'.$upstreamPort, $errno, $errstr, 3);
            if (! is_resource($server)) {
                exit(3);
            }
            stream_set_timeout($client, 3);
            try {
                if ($kind === 'relay') {
                    // Synthetic SOCKS negotiation for exactly one disposable
                    // target. The subsequent pinned SSH/SFTP exchange is real.
                    if (stream_get_contents($client, 3) !== "\x05\x01\x00") {
                        exit(4);
                    }
                    fwrite($client, "\x05\x00");
                    if (stream_get_contents($client, 10) !== "\x05\x01\x00\x01\x7f\x00\x00\x01".pack('n', $upstreamPort)) {
                        exit(5);
                    }
                    sleep($initialDelay);
                    if (@fwrite($client, "\x05\x00\x00\x01\x7f\x00\x00\x01".pack('n', $upstreamPort)) === false) {
                        exit($failure === null ? 6 : 0);
                    }
                } else {
                    sleep($initialDelay);
                }
                $until = hrtime(true) + ($loginDelay + 12) * 1_000_000_000;
                while (hrtime(true) < $until) {
                    $read = [$client, $server, $worker];
                    $write = $except = null;
                    if (@stream_select($read, $write, $except, 0, 100_000) === false) {
                        exit(7);
                    }
                    if (in_array($worker, $read, true)) {
                        $message = fread($worker, 1);
                        if ($message === '' || $message === false) {
                            exit(0);
                        }
                        if ($message !== 'P') {
                            exit(8);
                        }
                        fwrite($worker, 'A');
                        // Pause the real encrypted login exchange, not
                        // the parent authority callback or a fake result.
                        sleep($loginDelay);
                    }
                    foreach ($read as $from) {
                        if ($from === $worker) {
                            continue;
                        }
                        $data = fread($from, 8192);
                        if ($data === false || feof($from)) {
                            exit(0);
                        }
                        if ($data !== '') {
                            $destination = $from === $client ? $server : $client;
                            if (@fwrite($destination, $data) !== strlen($data)) {
                                exit($failure === null ? 9 : 0);
                            }
                        }
                    }
                }
                exit(10);
            } finally {
                fclose($client);
                fclose($server);
                fclose($worker);
                fclose($listener);
            }
        }

        fclose($listener);
        fclose($worker);
        stream_set_timeout($control, 3);
        $route = $kind === 'reverse' ? SshReverseRoute::fromApprovedPolicy('fixture', $port, 'fixture-forward') : null;
        $relay = $kind === 'relay' ? LocalSocks5Route::fromApprovedBinding('fixture-relay', $port) : null;
        $endpoint = SshRegisteredEndpoint::fromInput(
            'fixture.example.test', $kind === 'direct' ? $port : $upstreamPort, $fixtureUser,
        );
        $started = hrtime(true);
        $deadline = $aggregate === null ? null : $started + $aggregate * 1_000_000_000;
        $guardCalls = 0;
        $effectCalls = 0;
        $beforeLogin = static function () use ($control, $loginDelay, &$guardCalls): void {
            $guardCalls++;
            if ($loginDelay > 0) {
                self::assertSame(1, fwrite($control, 'P'));
                self::assertSame('A', fread($control, 1));
            }
        };
        try {
            if ($kind === 'relay' && $aggregate !== null && $failure === null) {
                $result = $this->transport()->withAuthenticatedSftpSession(
                    $endpoint, $pin, 'private_key', $key, null,
                    static function (SFTP $sftp, string $peer) use (&$effectCalls): string {
                        $effectCalls++;
                        self::assertSame('', $peer);
                        $directory = $sftp->pwd();
                        self::assertIsString($directory);
                        self::assertNotSame('', $directory);

                        return 'setup-ok';
                    },
                    $deadline, $route, $relay, $beforeLogin,
                );
            } else {
                $result = $this->transport()->withAuthenticatedSession(
                    $endpoint, $pin, 'private_key', $key, null,
                    static function (SSH2 $ssh, string $peer) use ($kind, &$effectCalls): string {
                        $effectCalls++;
                        self::assertSame($kind === 'relay' ? '' : '127.0.0.1', $peer);
                        // This exec wait starts after setup, not before it.
                        $ssh->setTimeout(2);
                        $stdout = $ssh->exec('printf setup-ok');
                        self::assertSame(0, $ssh->getExitStatus());
                        self::assertSame('setup-ok', $stdout);

                        return $stdout;
                    },
                    $route, $relay, $beforeLogin, $deadline,
                );
            }
            self::assertNull($failure);
            self::assertSame('setup-ok', $result);
            self::assertSame(1, $guardCalls);
            self::assertSame(1, $effectCalls);
            self::assertGreaterThanOrEqual($initialDelay + $loginDelay - 0.1, (hrtime(true) - $started) / 1_000_000_000);
        } catch (SshTargetConnectionException $exception) {
            self::assertSame($failure, $exception->reason);
            self::assertSame(0, $guardCalls);
            self::assertSame(0, $effectCalls);
            if ($failure === 'relay_unavailable') {
                self::assertSame('relay_handshake_failed', $exception->diagnostics['source_error_code']);
            }
        } finally {
            fclose($control);
            pcntl_waitpid($child, $status);
        }
        self::assertTrue(pcntl_wifexited($status));
        self::assertSame(0, pcntl_wexitstatus($status));
    }

    private function transport(): SshVerifiedTransport
    {
        $policy = new class implements SshDialAddressPolicy
        {
            public function approvedDialAddresses(SshRegisteredEndpoint $endpoint, ?int $deadlineNs = null): array
            {
                return ['127.0.0.1'];
            }
        };

        return new SshVerifiedTransport($policy, new SshAlgorithmPolicy);
    }

    private function endpoint(string $portName): SshRegisteredEndpoint
    {
        return SshRegisteredEndpoint::fromInput(
            'fixture.example.test',
            (int) $this->env($portName),
            $this->env('SSH_FIXTURE_USER'),
        );
    }

    private function pin(string $pathName): SshHostKeyPin
    {
        return SshHostKeyPin::fromLine(trim((string) file_get_contents($this->env($pathName))));
    }

    private function expectConnectionFailure(string $reason, callable $operation): SshTargetConnectionException
    {
        try {
            $operation();
            self::fail('Expected SSH fixture failure: '.$reason);
        } catch (SshTargetConnectionException $exception) {
            self::assertSame($reason, $exception->reason);

            return $exception;
        }
    }

    private function assertNoAuthenticationEvent(string $log): void
    {
        self::assertDoesNotMatchRegularExpression(
            '/(?:Accepted|Failed) (?:password|publickey)|authentication failure/i',
            $log,
        );
    }

    private function logOffset(string $path): int
    {
        clearstatcache(true, $path);
        $size = filesize($path);

        return is_int($size) ? $size : 0;
    }

    private function logTail(string $path, int $offset): string
    {
        usleep(100000);
        $contents = (string) file_get_contents($path);

        return (string) substr($contents, $offset);
    }

    private function env(string $name): string
    {
        $value = getenv($name);
        self::assertIsString($value, 'Missing SSH fixture environment variable '.$name);
        self::assertNotSame('', $value, 'Empty SSH fixture environment variable '.$name);

        return $value;
    }
}
