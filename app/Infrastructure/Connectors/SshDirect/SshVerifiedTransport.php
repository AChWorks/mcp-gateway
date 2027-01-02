<?php

namespace App\Infrastructure\Connectors\SshDirect;

use App\Application\Targets\SshTargetConnectionException;
use App\Infrastructure\Connectors\Relay\LocalSocks5Route;
use App\Infrastructure\Connectors\Relay\Socks5NumericDialer;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use Closure;
use phpseclib4\Crypt\PublicKeyLoader;
use phpseclib4\Crypt\RSA;
use phpseclib4\Net\SFTP;
use phpseclib4\Net\SSH2;
use Throwable;

/**
 * Numeric-only TCP dial -> actual socket peer -> cryptographic host-key proof
 * -> independent pinned-key comparison -> credential login, in this order.
 * Never construct SSH2 with a hostname or caller-selected destination.
 */
final readonly class SshVerifiedTransport
{
    public function __construct(
        private SshDialAddressPolicy $policy,
        private SshAlgorithmPolicy $algorithms,
    ) {}

    public function authenticate(
        SshRegisteredEndpoint $endpoint, SshHostKeyPin $pin,
        string $authMethod, string $secret, ?string $passphrase,
        ?SshReverseRoute $route = null, ?LocalSocks5Route $relay = null, ?Closure $beforeLogin = null,
    ): string {
        return $this->withAuthenticatedSession(
            $endpoint, $pin, $authMethod, $secret, $passphrase,
            static fn (SSH2 $ssh, string $peerIp): string => $peerIp,
            $route, $relay, $beforeLogin,
        );
    }

    /**
     * Invoke one operation on a verified and authenticated connection. The
     * callback cannot bypass pin verification or select a different endpoint.
     * All socket/session cleanup remains owned by this transport.
     *
     * @param  Closure(SSH2,string):mixed  $operation
     */
    public function withAuthenticatedSession(
        SshRegisteredEndpoint $endpoint, SshHostKeyPin $pin,
        string $authMethod, string $secret, ?string $passphrase,
        Closure $operation, ?SshReverseRoute $route = null, ?LocalSocks5Route $relay = null, ?Closure $beforeLogin = null,
        ?int $deadlineNs = null,
    ): mixed {
        return $this->withAuthenticatedOperation(
            $endpoint, $pin, $authMethod, $secret, $passphrase, $operation, false,
            $deadlineNs, $route, $relay, $beforeLogin,
        );
    }

    /** @param Closure(SFTP,string):mixed $operation */
    public function withAuthenticatedSftpSession(
        SshRegisteredEndpoint $endpoint, SshHostKeyPin $pin,
        string $authMethod, string $secret, ?string $passphrase,
        Closure $operation, ?int $deadlineNs = null, ?SshReverseRoute $route = null,
        ?LocalSocks5Route $relay = null, ?Closure $beforeLogin = null,
    ): mixed {
        return $this->withAuthenticatedOperation(
            $endpoint, $pin, $authMethod, $secret, $passphrase,
            static function (SSH2 $ssh, string $peerIp) use ($operation): mixed {
                if (! $ssh instanceof SFTP) {
                    throw new SshTargetConnectionException('sftp_unavailable');
                }

                return $operation($ssh, $peerIp);
            },
            true, $deadlineNs, $route, $relay, $beforeLogin,
        );
    }

    /** @param Closure(SSH2,string):mixed $operation */
    private function withAuthenticatedOperation(
        SshRegisteredEndpoint $endpoint, SshHostKeyPin $pin,
        string $authMethod, string $secret, ?string $passphrase,
        Closure $operation, bool $requireSftp, ?int $deadlineNs = null,
        ?SshReverseRoute $route = null, ?LocalSocks5Route $relay = null, ?Closure $beforeLogin = null,
    ): mixed {
        if ($route !== null && $relay !== null) {
            throw new SshTargetConnectionException('egress_denied');
        }

        // Aggregate callers already own a finite end-to-end budget; do not
        // impose independent standalone setup waits on that budget.
        $setup = $deadlineNs === null ? SshSetupBudget::configured() : null;
        $privateKey = null;
        $rsaClientAuthentication = false;
        if ($authMethod === 'password') {
            if ($passphrase !== null) {
                throw new SshTargetConnectionException('credential_invalid');
            }
        } elseif ($authMethod === 'private_key') {
            try {
                $privateKey = PublicKeyLoader::loadPrivateKey($secret, $passphrase);
                $rsaClientAuthentication = $privateKey instanceof RSA;
            } catch (Throwable) {
                throw new SshTargetConnectionException('credential_invalid');
            }
        } else {
            throw new SshTargetConnectionException('credential_invalid');
        }

        $this->assertDeadline($deadlineNs);
        if ($route !== null) {
            // Only an independently owner/operator-approved route may dial
            // loopback. Never accept arbitrary local addresses or fallback
            // to the remote endpoint if the forward disappears.
            $approved = ['127.0.0.1'];
            $dialPort = $route->listenerPort;
        } else {
            try {
                $approved = $this->policy->approvedDialAddresses($endpoint, $deadlineNs);
            } catch (SshTargetConnectionException $exception) {
                throw $exception;
            } catch (UnsafeOutboundTarget $exception) {
                $this->assertDeadline($deadlineNs);

                throw new SshTargetConnectionException('egress_denied', $exception->diagnostics());
            } catch (Throwable) {
                $this->assertDeadline($deadlineNs);

                throw new SshTargetConnectionException('egress_denied');
            }
            $dialPort = $endpoint->port;
        }

        $this->assertDeadline($deadlineNs);

        // One approved numeric connection attempt, no fallback after key
        // mismatch or loss of a specific reverse listener.
        $ip = $approved[0] ?? null;
        if (! is_string($ip) || @inet_pton($ip) === false) {
            throw new SshTargetConnectionException('egress_denied');
        }
        $address = 'tcp://'.(str_contains($ip, ':') ? '['.$ip.']' : $ip).':'.$dialPort;
        $errno = 0;
        $error = '';
        if ($relay !== null) {
            try {
                $socket = (new Socks5NumericDialer)->connect(
                    $relay->loopbackPort, $ip, $endpoint->port,
                    $setup->connectSeconds ?? $this->remainingSeconds($deadlineNs), $deadlineNs, $relay->password(),
                );
            } catch (\RuntimeException $exception) {
                $this->assertDeadline($deadlineNs);
                $code = $exception->getMessage();
                throw new SshTargetConnectionException('relay_unavailable', [
                    'failure_origin' => 'gateway_transport',
                    'failure_stage' => 'relay_socks_connect',
                    'source_error_code' => in_array($code, [
                        'relay_endpoint_invalid', 'relay_unavailable', 'relay_peer_mismatch',
                        'relay_handshake_failed', 'relay_connect_denied',
                    ], true) ? $code : 'relay_handshake_failed',
                    'pre_dispatch' => true,
                ]);
            } catch (Throwable) {
                $this->assertDeadline($deadlineNs);
                throw new SshTargetConnectionException('relay_unavailable', [
                    'failure_origin' => 'gateway_transport',
                    'failure_stage' => 'relay_socks_connect',
                    'pre_dispatch' => true,
                ]);
            }
        } else {
            $socket = @stream_socket_client(
                $address, $errno, $error, $setup->connectSeconds ?? $this->remainingConnectTimeout($deadlineNs), STREAM_CLIENT_CONNECT,
            );
            if (! is_resource($socket)) {
                $this->assertDeadline($deadlineNs);
                throw new SshTargetConnectionException($route === null ? 'tcp_unreachable' : 'reverse_listener_unavailable');
            }
        }

        $ssh = null;
        try {
            $this->assertDeadline($deadlineNs);
            $peer = @stream_socket_get_name($socket, true);
            $peerHost = is_string($peer) ? parse_url('tcp://'.$peer, PHP_URL_HOST) : false;
            $peerPort = is_string($peer) ? parse_url('tcp://'.$peer, PHP_URL_PORT) : false;
            $peerIp = is_string($peerHost) ? trim($peerHost, '[]') : '';
            // The OS-visible TCP peer for SOCKS is local, not the end host.
            // The CONNECT reply is NOT an independently observed remote peer.
            // Validate the local tunnel endpoint and suppress remote peer
            // claims; the end-host's cryptographic pin is checked below.
            $expectedIp = $relay === null ? $ip : '127.0.0.1';
            $expectedPort = $relay === null ? $dialPort : $relay->loopbackPort;
            if ($peerPort !== $expectedPort || @inet_pton($peerIp) === false
                || ! hash_equals((string) inet_pton($expectedIp), (string) inet_pton($peerIp))) {
                throw new SshTargetConnectionException('tcp_peer_mismatch');
            }
            if ($relay !== null) {
                $peerIp = '';
            }

            $handshakeSeconds = $setup->handshakeSeconds ?? $this->remainingSeconds($deadlineNs);
            if ($deadlineNs !== null) {
                $socket = SshSocketDeadline::wrap($socket, $deadlineNs, $handshakeSeconds);
            } else {
                // Identification reads precede the SDK's
                // binary-packet timeout handling. Do not let an inherited
                // SOCKS timeout or PHP's shorter default truncate a selected
                // standalone handshake budget.
                stream_set_timeout($socket, max($handshakeSeconds, (int) ini_get('default_socket_timeout')));
            }

            try {
                $ssh = $requireSftp
                    ? new SshSubsystemOnlySftp($socket, $dialPort, $handshakeSeconds)
                    : new SSH2($socket, $dialPort, $handshakeSeconds);
                // Only the deadline-wrapped socket can enforce a fractional
                // budget. During identification the SDK otherwise selects
                // directly on the raw descriptor with a rounded-up timeout.
                // Let the wrapper own every handshake wait, then restore
                // the SDK timeout before login. Standalone sockets keep it.
                $ssh->setTimeout($deadlineNs === null ? $handshakeSeconds : 0);
                if ($ssh instanceof SshSubsystemOnlySftp && $deadlineNs !== null) {
                    $ssh->startOperationDeadline($deadlineNs);
                }
                $ssh->setPreferredAlgorithms(
                    $this->algorithms->preferredAlgorithms($pin, $rsaClientAuthentication),
                );
                $serverKey = $ssh->getServerPublicHostKey();
            } catch (SshTargetConnectionException $exception) {
                throw $exception;
            } catch (Throwable) {
                $this->assertDeadline($deadlineNs);
                throw new SshTargetConnectionException('ssh_handshake_failed');
            }
            $this->assertDeadline($deadlineNs);
            if (! is_string($serverKey) || ! $pin->matches($serverKey)) {
                throw new SshTargetConnectionException('host_key_mismatch');
            }

            // KEX and DNS are network boundaries. Never present stored
            // credentials after the originating authorization was retired.
            $beforeLogin?->__invoke();
            $this->assertDeadline($deadlineNs);
            try {
                // Standalone login receives its configured phase budget.
                // Aggregate login can only spend the ORIGINAL remaining time
                // after KEX, host-key verification and current authority.
                $ssh->setTimeout($setup->handshakeSeconds ?? $this->remainingSeconds($deadlineNs));
                $authenticated = $authMethod === 'password'
                    ? $ssh->login($endpoint->username, $secret)
                    : $ssh->login($endpoint->username, $privateKey);
            } catch (SshTargetConnectionException $exception) {
                throw $exception;
            } catch (Throwable) {
                $this->assertDeadline($deadlineNs);
                throw new SshTargetConnectionException('authentication_failed');
            }

            $this->assertDeadline($deadlineNs);
            if (! $authenticated) {
                throw new SshTargetConnectionException('authentication_failed');
            }

            return $operation($ssh, $peerIp);
        } finally {
            if ($ssh instanceof SSH2) {
                try {
                    $ssh->disconnect();
                } catch (Throwable) {
                    // Session/remote outcome is already known to the caller.
                    // Closing the underlying socket is the final safeguard.
                }
            }
            if (get_resource_type($socket) === 'stream') {
                fclose($socket);
            }
        }
    }

    private function assertDeadline(?int $deadlineNs): void
    {
        if ($deadlineNs !== null && hrtime(true) >= $deadlineNs) {
            throw new SshTargetConnectionException('transfer_timed_out');
        }
    }

    private function remainingConnectTimeout(?int $deadlineNs): float
    {
        // The standalone policy is selected before these helpers are used.
        $remaining = ($deadlineNs ?? 0) - hrtime(true);
        if ($remaining <= 0) {
            throw new SshTargetConnectionException('transfer_timed_out');
        }

        return max(0.000001, $remaining / 1_000_000_000);
    }

    private function remainingSeconds(?int $deadlineNs): int
    {
        return (int) ceil($this->remainingConnectTimeout($deadlineNs));
    }
}
