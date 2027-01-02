<?php

namespace App\Infrastructure\Connectors\GenericMcp;

use App\Application\Targets\SshTargetConnectionException;
use App\Infrastructure\Connectors\Relay\ConnectionRelayRoutes;
use App\Infrastructure\Connectors\SshDirect\SshAlgorithmPolicy;
use App\Infrastructure\Connectors\SshDirect\SshDialAddressPolicy;
use App\Infrastructure\Connectors\SshDirect\SshHostKeyPin;
use App\Infrastructure\Connectors\SshDirect\SshNativeProcess;
use App\Infrastructure\Connectors\SshDirect\SshReverseRoutePolicy;
use App\Infrastructure\Connectors\SshDirect\SshTargetVault;
use App\Infrastructure\Http\OutboundHttpBudget;
use App\Infrastructure\Http\SafeHttpClient;
use Closure;
use phpseclib4\Crypt\PublicKeyLoader;
use Throwable;

/**
 * Optional OpenSSH data plane for registered private MCP services.
 * Reuses the existing SSH parent login vault, pin, numeric dial and selected
 * route. No local shell for OpenSSH, no remote arbitrary request command,
 * no public listener, no long-lived worker, no silent route fallback.
 */
final readonly class PrivateMcpNativeTransport
{
    public function __construct(
        private SshTargetVault $vault,
        private SshDialAddressPolicy $addresses,
        private SshAlgorithmPolicy $algorithms,
        private SshReverseRoutePolicy $reverse,
        private ConnectionRelayRoutes $relays,
    ) {}

    public static function available(): bool
    {
        return self::availabilityProblem() === null;
    }

    /**
     * Optional, in-process preflight only; it does not prove SSH login or
     * transport execution. PHP filesystem probes may warn under open_basedir.
     * Treat those specific probe failures like other inaccessible paths, not
     * as Laravel exceptions. Keep the existing native runtime requirements.
     */
    public static function availabilityProblem(): ?string
    {
        // These functions are directly used by the request-local SSH
        // process and its private askpass socket, including cleanup.
        // Optional FIFO logging and separate CLI-helper capabilities are
        // deliberately not required of the web PHP process.
        $missing = [];
        foreach (['proc_open', 'proc_terminate', 'proc_get_status', 'proc_close',
            'stream_socket_server', 'stream_socket_accept', 'stream_select',
            'stream_set_blocking', 'stream_set_timeout'] as $function) {
            if (! function_exists($function)) {
                $missing[] = $function;
            }
        }
        if ($missing !== []) {
            return 'PHP native process or socket support is unavailable ('.implode(', ', $missing).'); check the effective disable_functions setting.';
        }
        $binary = (string) config('generic_mcp.openssh_binary');
        if (! str_starts_with($binary, '/') || ! @is_executable($binary)) {
            return 'The configured OpenSSH executable is not accessible and executable to PHP; check GATEWAY_MCP_OPENSSH_BINARY, filesystem permissions and effective open_basedir.';
        }
        if (! @is_executable(PHP_BINDIR.'/php')) {
            return 'PHP CLI at PHP_BINDIR/php is not accessible and executable to the current PHP runtime; check filesystem permissions and effective open_basedir.';
        }
        if (! @is_readable(base_path('app/Infrastructure/Connectors/SshDirect/Runtime/askpass.php'))
            || ! @is_readable(base_path('app/Infrastructure/Connectors/SshDirect/Runtime/proxy.php'))) {
            return 'Native OpenSSH runtime helpers are not readable by PHP; check the installed files, permissions and effective open_basedir.';
        }

        return null;
    }

    /**
     * @template T
     *
     * @param  Closure():void  $guard
     * @param  callable(SshNativeProcess,?string,list<string>):T  $operation
     * @return T
     */
    public function using(PrivateMcpParent $parent, PrivateMcpService $service,
        OutboundHttpBudget $budget, Closure $guard, callable $operation): mixed
    {
        if (($problem = self::availabilityProblem()) !== null) {
            throw new SshTargetConnectionException('native_ssh_unavailable', [
                'source_error_details' => ['native_runtime' => $problem],
            ]);
        }
        $deadline = $budget->deadlineNs;
        if ($deadline === null || $deadline <= hrtime(true)) {
            throw new SshTargetConnectionException('transfer_timed_out');
        }
        $guard();
        $endpoint = $parent->config->endpoint();
        $reverse = $this->reverse->forTarget($parent->target);
        $relay = $this->relays->sshRouteForTarget($parent->target);
        if ($reverse !== null && $relay !== null) {
            throw new SshTargetConnectionException('egress_denied');
        }
        $ip = $reverse !== null ? '127.0.0.1' : ($this->addresses->approvedDialAddresses($endpoint, $deadline)[0] ?? null);
        $port = $reverse === null ? $endpoint->port : $reverse->listenerPort;
        if (! is_string($ip) || @inet_pton($ip) === false) {
            throw new SshTargetConnectionException('egress_denied');
        }
        try {
            $pin = SshHostKeyPin::fromLine($parent->config->pinned_host_key);
            $material = $this->vault->open($parent->target, $parent->config, $parent->credential);
        } catch (Throwable) {
            throw new SshTargetConnectionException('credential_unavailable');
        }
        $directory = rtrim(sys_get_temp_dir(), '/').'/gwmcp-'.bin2hex(random_bytes(12));
        if (! @mkdir($directory, 0700) || (fileperms($directory) & 0777) !== 0700) {
            throw new SshTargetConnectionException('native_ssh_unavailable');
        }

        $process = null;
        $askpass = null;
        try {
            $guard();
            $this->writePrivate($directory.'/known_hosts', 'gw-private-mcp '.$pin->canonicalLine()."\n");
            $php = PHP_BINDIR.'/php';
            $askpassPath = $directory.'/askpass.sock';
            $askpass = @stream_socket_server('unix://'.$askpassPath, $errno, $error);
            if (! is_resource($askpass) || ! @chmod($askpassPath, 0600)) {
                throw new SshTargetConnectionException('native_ssh_unavailable');
            }
            $this->writePrivate($directory.'/askpass',
                "#!/bin/sh\nexec ".self::quote($php).' '.self::quote(base_path('app/Infrastructure/Connectors/SshDirect/Runtime/askpass.php')).' '.self::quote($askpassPath)."\n", 0700);

            $authMethod = $parent->config->auth_method;
            $auth = [];
            if ($authMethod === 'private_key') {
                // Re-encode the existing supported SSH key into an encrypted
                // OpenSSH file. The one-use random 256-bit passphrase is only
                // in request memory, handed over after the pin/auth fence.
                // A residual file after a hard crash contains no usable key.
                $unlock = bin2hex(random_bytes(32));
                try {
                    $key = PublicKeyLoader::loadPrivateKey($material['secret'], $material['passphrase']);
                    // The random secret has full entropy; a deliberately
                    // expensive password KDF adds no meaningful protection
                    // for this invocation-only encrypted copy.
                    $encrypted = $key->withPassword($unlock)->toString('OpenSSH', ['rounds' => 1]);
                    $this->writePrivate($directory.'/key', $encrypted);
                } catch (Throwable) {
                    throw new SshTargetConnectionException('native_ssh_key_unsupported');
                }
                $auth = ['-o', 'PreferredAuthentications=publickey', '-o', 'PasswordAuthentication=no',
                    '-o', 'PubkeyAuthentication=yes', '-i', $directory.'/key'];
            } elseif ($authMethod === 'password') {
                $unlock = $material['secret'];
                // Askpass is a line-based OpenSSH interface. Do not silently
                // truncate a password that cannot traverse that interface.
                if (str_contains($unlock, "\n") || str_contains($unlock, "\0")) {
                    throw new SshTargetConnectionException('native_ssh_password_unsupported');
                }
                $auth = ['-o', 'PreferredAuthentications=password', '-o', 'PasswordAuthentication=yes',
                    '-o', 'PubkeyAuthentication=no', '-o', 'IdentityFile=none'];
            } else {
                throw new SshTargetConnectionException('credential_invalid');
            }

            $policy = $this->algorithms->preferredAlgorithms($pin, false);
            $argv = [(string) config('generic_mcp.openssh_binary'), '-F', '/dev/null', '-T',
                '-o', 'BatchMode=no', '-o', 'NumberOfPasswordPrompts=1',
                '-o', 'KbdInteractiveAuthentication=no', '-o', 'GSSAPIAuthentication=no',
                '-o', 'StrictHostKeyChecking=yes', '-o', 'CheckHostIP=no', '-o', 'VerifyHostKeyDNS=no',
                '-o', 'HostKeyAlias=gw-private-mcp', '-o', 'UserKnownHostsFile='.$directory.'/known_hosts',
                '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'UpdateHostKeys=no',
                '-o', 'HostKeyAlgorithms='.implode(',', $policy['hostkey']),
                '-o', 'KexAlgorithms='.implode(',', $policy['kex']),
                '-o', 'Ciphers='.implode(',', $policy['client_to_server']['crypt']),
                '-o', 'MACs='.implode(',', $policy['client_to_server']['mac']),
                '-o', 'IdentityAgent=none', '-o', 'IdentitiesOnly=yes', '-o', 'ForwardAgent=no', '-o', 'ForwardX11=no',
                '-o', 'ControlMaster=no', '-o', 'ControlPath=none', '-o', 'PermitLocalCommand=no',
                '-o', 'CanonicalizeHostname=no', '-o', 'ConnectionAttempts=1', '-o', 'LogLevel=ERROR',
                '-o', 'ConnectTimeout='.$budget->connectSeconds,
                ...$auth, '-p', (string) $port, '-l', $endpoint->username];

            if ($relay !== null) {
                // Use the existing numeric SOCKS5 implementation, not an
                // extra mandatory netcat dependency or a shell-based route.
                if ($relay->generation !== null) {
                    $this->writePrivate($directory.'/relay.auth', (string) $relay->password());
                }
                $proxy = implode(' ', array_map(self::quote(...), [$php, base_path('app/Infrastructure/Connectors/SshDirect/Runtime/proxy.php'),
                    (string) $relay->loopbackPort, $ip, (string) $port, (string) $budget->connectSeconds, (string) $deadline, ...($relay->generation === null ? [] : [$directory.'/relay.auth'])]));
                // OpenSSH prepends its own shell exec directive. Adding another
                // exec produces "exec exec" and fails before opening SOCKS.
                // Percent expansion happens before the shell parses quoting.
                $argv = [...$argv, '-o', 'ProxyCommand='.str_replace('%', '%%', $proxy)];
            } else {
                $argv = [...$argv, '-o', 'ProxyCommand=none'];
            }
            $forward = null;
            if ($service->transport === 'ssh_http') {
                // Even remote TCP services get a private LOCAL Unix socket,
                // never a loopback/public TCP listener on the Gateway host.
                $forward = $directory.'/forward.sock';
                $argv = [...$argv, '-N', '-o', 'ExitOnForwardFailure=yes', '-o', 'StreamLocalBindMask=0177',
                    '-o', 'StreamLocalBindUnlink=no', '-L', $forward.':'.$service->forwardingDestination(), '--', $ip];
            } elseif ($service->transport === 'ssh_subsystem') {
                $argv = [...$argv, '-o', 'ClearAllForwardings=yes', '-s', '--', $ip, (string) $service->subsystem];
            } else {
                $argv = [...$argv, '-o', 'ClearAllForwardings=yes', '--', $ip, $service->launcher()];
            }
            $guard();
            if (hrtime(true) >= $deadline) {
                throw new SshTargetConnectionException('transfer_timed_out');
            }
            $process = new SshNativeProcess($argv, [
                'HOME' => $directory, 'PATH' => '/usr/bin:/bin', 'LANG' => 'C',
                'SSH_ASKPASS' => $directory.'/askpass', 'SSH_ASKPASS_REQUIRE' => 'force', 'DISPLAY' => 'gateway',
            ], $askpass, $unlock, $guard, $deadline,
                min($budget->responseBytes, SafeHttpClient::bufferedResponseCeilingBytes()), $directory, $endpoint->username.'@'.$ip);
            $askpass = null;
            unset($unlock);
            if ($forward !== null) {
                $process->awaitForwardSocket($forward);
                $guard();
            }

            return $operation($process, $forward, array_values(array_filter([$material['secret'], $material['passphrase']], static fn (?string $s): bool => $s !== null && $s !== '')));
        } finally {
            if ($process !== null) {
                $process->close();
            } else {
                if (is_resource($askpass)) {
                    fclose($askpass);
                }
                SshNativeProcess::cleanupDirectory($directory);
            }
        }
    }

    private function writePrivate(string $path, #[\SensitiveParameter] string $data, int $mode = 0600): void
    {
        $stream = @fopen($path, 'xb');
        if (! is_resource($stream)) {
            throw new SshTargetConnectionException('native_ssh_unavailable');
        }
        try {
            if (! @chmod($path, $mode) || fwrite($stream, $data) !== strlen($data)) {
                throw new SshTargetConnectionException('native_ssh_unavailable');
            }
        } finally {
            fclose($stream);
        }
    }

    private static function quote(string $argument): string
    {
        return "'".str_replace("'", "'\"'\"'", $argument)."'";
    }
}
