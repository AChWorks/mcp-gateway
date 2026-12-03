<?php

namespace App\Infrastructure\Connectors\SshDirect;

use App\Application\Targets\SshTargetConnectionException;
use Closure;
use Throwable;

/**
 * Request-local non-PTY native SSH process with independent stdout/stderr
 * drainage, one absolute deadline and a one-use private askpass socket.
 * The remote process may have executed before a channel failure; closing
 * the local process is never evidence of rollback.
 */
final class SshNativeProcess
{
    /** @var resource|null */
    private $process = null;

    /** @var array<int,resource> */
    private array $pipes = [];

    /** @var resource|null */
    private $askpass = null;

    private string $stdout = '';

    private int $stderrBytes = 0;

    private string $stderrTail = '';

    private ?int $exitCode = null;

    private bool $closed = false;

    private ?string $forwardPath = null;

    /** @var array{dev:int,ino:int}|null */
    private ?array $forwardIdentity = null;

    private const CHUNK_BYTES = 8192;

    // Diagnostic retention, not a limit on peer stderr output.
    private const STDERR_TAIL_BYTES = 8192;

    /**
     * @param  list<string>  $argv
     * @param  array<string,string>  $environment
     * @param  resource  $askpass
     * @param  Closure():void  $beforeCredential
     */
    public function __construct(
        array $argv,
        array $environment,
        mixed $askpass,
        #[\SensitiveParameter] private ?string $unlock,
        private readonly Closure $beforeCredential,
        private readonly int $deadlineNs,
        private readonly int $stdoutBudget,
        private readonly string $directory,
    ) {
        $this->askpass = $askpass;
        try {
            $process = @proc_open($argv, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes, $directory, $environment, ['bypass_shell' => true]);
            if (! is_resource($process)) {
                $this->fail('native_ssh_unavailable');
            }
            $this->process = $process;
            $this->pipes = $pipes;
            foreach ($pipes as $pipe) {
                if (! stream_set_blocking($pipe, false)) {
                    $this->fail('native_ssh_unavailable');
                }
            }
        } catch (Throwable $exception) {
            $this->close();

            throw $exception;
        }
    }

    public function write(#[\SensitiveParameter] string $bytes): void
    {
        if ($this->closed || ! isset($this->pipes[0])) {
            $this->fail('native_ssh_channel_closed');
        }
        $offset = 0;
        while ($offset < strlen($bytes)) {
            $ready = $this->pump(true);
            if (! $ready) {
                continue;
            }
            $written = @fwrite($this->pipes[0], substr($bytes, $offset, self::CHUNK_BYTES));
            if ($written === false || ($written === 0 && feof($this->pipes[0]))) {
                $this->fail('native_ssh_write_failed');
            }
            $offset += $written;
        }
    }

    public function read(): ?string
    {
        while ($this->stdout === '') {
            if ($this->closed || ! isset($this->pipes[1])) {
                return null;
            }
            $this->pump(false);
            if ($this->stdout === '' && feof($this->pipes[1])) {
                $this->fail('native_ssh_channel_closed');
            }
        }
        $bytes = substr($this->stdout, 0, self::CHUNK_BYTES);
        $this->stdout = substr($this->stdout, strlen($bytes));

        return $bytes;
    }

    /** The local Unix listener is created by OpenSSH only after authentication. */
    public function awaitForwardSocket(string $path): void
    {
        while (true) {
            $this->assertDeadline();
            if ($path !== $this->directory.'/forward.sock') {
                $this->fail('native_ssh_forward_unavailable');
            }
            clearstatcache(true, $path);
            $stat = @lstat($path);
            if (is_array($stat) && ($stat['mode'] & 0170000) === 0140000
                && ($stat['mode'] & 0077) === 0 && $this->running()) {
                $this->forwardPath = $path;
                $this->forwardIdentity = ['dev' => $stat['dev'], 'ino' => $stat['ino']];

                return;
            }
            $this->pump(false, 20_000_000);
        }
    }

    public function forwardPath(): string
    {
        $this->assertDeadline();
        $this->drainStderr();
        $path = $this->forwardPath;
        if ($this->closed || $path === null || ! $this->running()) {
            $this->fail('native_ssh_forward_unavailable');
        }
        clearstatcache(true, $path);
        $stat = @lstat($path);
        if (! is_array($stat) || ($stat['mode'] & 0170000) !== 0140000 || ($stat['mode'] & 0077) !== 0
            || $this->forwardIdentity !== ['dev' => $stat['dev'], 'ino' => $stat['ino']]) {
            $this->fail('native_ssh_forward_unavailable');
        }

        return $path;
    }

    /** @return array{native_ssh_stderr_bytes:int,native_ssh_exit_code:?int} */
    public function evidence(): array
    {
        // Never expose arbitrary stderr (it may contain remote secrets).
        return ['native_ssh_stderr_bytes' => $this->stderrBytes, 'native_ssh_exit_code' => $this->exitCode];
    }

    /**
     * Gracefully retire one local process; never wait indefinitely for a
     * remote peer or allow cleanup to replace a known operation result.
     */
    public function close(): void
    {
        if ($this->closed) {
            return;
        }
        $this->closed = true;
        $this->unlock = null;
        if (is_resource($this->askpass)) {
            fclose($this->askpass);
            $this->askpass = null;
        }
        if (isset($this->pipes[0]) && is_resource($this->pipes[0])) {
            fclose($this->pipes[0]);
            unset($this->pipes[0]);
        }
        // Closing stdin supplies EOF for stdio. A forwarding-only connection
        // need not react to EOF; its local process is explicitly terminated.
        $until = hrtime(true) + 100_000_000;
        while (is_resource($this->process) && $this->running() && hrtime(true) < $until) {
            $this->drainStderr();
            usleep(1000);
        }
        if (is_resource($this->process) && $this->running()) {
            @proc_terminate($this->process);
            $until = hrtime(true) + 100_000_000;
            while ($this->running() && hrtime(true) < $until) {
                $this->drainStderr();
                usleep(1000);
            }
            if ($this->running()) {
                @proc_terminate($this->process, 9);
            }
        }
        $this->drainStderr();
        foreach ($this->pipes as $pipe) {
            if (is_resource($pipe)) {
                fclose($pipe);
            }
        }
        $this->pipes = [];
        if (is_resource($this->process)) {
            $exit = proc_close($this->process);
            $this->exitCode ??= $exit >= 0 ? $exit : null;
        }
        $this->process = null;
        // Only this invocation's known private artifacts; no recursive
        // deletion of unrelated content or configurable filesystem paths.
        self::cleanupDirectory($this->directory);
    }

    public static function cleanupDirectory(string $directory): void
    {
        foreach (['askpass', 'askpass.sock', 'key', 'known_hosts', 'forward.sock'] as $name) {
            $path = $directory.'/'.$name;
            if (file_exists($path) || is_link($path) || @filetype($path) === 'socket') {
                @unlink($path);
            }
        }
        @rmdir($directory);
    }

    public function __destruct()
    {
        $this->close();
    }

    /** @phpstan-impure */
    private function pump(bool $writing, ?int $pollNs = null): bool
    {
        $this->assertDeadline();
        $read = [];
        if (isset($this->pipes[1]) && ! feof($this->pipes[1])) {
            $read[] = $this->pipes[1];
        }
        if (isset($this->pipes[2]) && ! feof($this->pipes[2])) {
            $read[] = $this->pipes[2];
        }
        if (is_resource($this->askpass)) {
            $read[] = $this->askpass;
        }
        $write = $writing ? [$this->pipes[0]] : [];
        if (! $this->running() && is_resource($this->askpass)) {
            $read = array_values(array_filter($read, fn ($stream): bool => $stream !== $this->askpass));
        }
        $remaining = min($this->deadlineNs - hrtime(true), $pollNs ?? PHP_INT_MAX);
        if ($remaining <= 0) {
            $this->fail('transfer_timed_out');
        }
        if ($read === [] && $write === []) {
            $this->fail('native_ssh_channel_closed');
        }
        $except = null;
        $micros = intdiv($remaining + 999, 1000);
        if (@stream_select($read, $write, $except, intdiv($micros, 1_000_000), $micros % 1_000_000) === false) {
            $this->fail('native_ssh_io_failed');
        }
        $this->assertDeadline();
        foreach ($read as $stream) {
            if ($stream === $this->askpass) {
                $this->answerPrompt();
            } elseif ($stream === ($this->pipes[2] ?? null)) {
                $this->drainStderr();
            } else {
                $chunk = @fread($stream, self::CHUNK_BYTES);
                if (! is_string($chunk)) {
                    $this->fail('native_ssh_read_failed');
                }
                $this->stdout .= $chunk;
                if (strlen($this->stdout) > $this->stdoutBudget + self::CHUNK_BYTES) {
                    $this->fail('response_too_large');
                }
            }
        }

        return $write !== [];
    }

    private function answerPrompt(): void
    {
        if (! is_resource($this->askpass) || $this->unlock === null) {
            $this->fail('native_ssh_authentication_failed');
        }
        $client = @stream_socket_accept($this->askpass, 0);
        if (! is_resource($client)) {
            $this->fail('native_ssh_authentication_failed');
        }
        try {
            // Host-key verification is performed by OpenSSH before it asks
            // for the password or the encrypted temporary key's passphrase.
            // Re-check current service + parent authority at the actual
            // credential handoff, not just before process creation.
            ($this->beforeCredential)();
            $this->assertDeadline();
            $secret = $this->unlock."\n";
            $this->unlock = null;
            $remaining = max(1, intdiv($this->deadlineNs - hrtime(true), 1000));
            stream_set_timeout($client, intdiv($remaining, 1_000_000), $remaining % 1_000_000);
            if (@fwrite($client, $secret) !== strlen($secret)) {
                $this->fail('native_ssh_authentication_failed');
            }
        } finally {
            fclose($client);
            fclose($this->askpass);
            $this->askpass = null;
            @unlink($this->directory.'/askpass.sock');
        }
    }

    private function drainStderr(): void
    {
        $stderr = $this->pipes[2] ?? null;
        if (! is_resource($stderr)) {
            return;
        }
        // One bounded read per pump so sustained stderr cannot starve
        // stdout, credential handoff or the operation deadline.
        $chunk = @fread($stderr, self::CHUNK_BYTES);
        if (is_string($chunk) && $chunk !== '') {
            $this->stderrBytes += strlen($chunk);
            $this->stderrTail = substr($this->stderrTail.$chunk, -self::STDERR_TAIL_BYTES);
        }
    }

    private function running(): bool
    {
        if (! is_resource($this->process)) {
            return false;
        }
        $status = proc_get_status($this->process);
        if (! $status['running'] && $status['exitcode'] >= 0) {
            $this->exitCode ??= $status['exitcode'];
        }

        return $status['running'];
    }

    private function assertDeadline(): void
    {
        if (hrtime(true) >= $this->deadlineNs) {
            $this->fail('transfer_timed_out');
        }
    }

    private function fail(string $reason): never
    {
        if ($reason === 'native_ssh_channel_closed' || $reason === 'native_ssh_read_failed' || $reason === 'native_ssh_write_failed') {
            $this->drainStderr();
            $reason = match (true) {
                str_contains($this->stderrTail, 'Host key verification failed'), str_contains($this->stderrTail, 'REMOTE HOST IDENTIFICATION HAS CHANGED') => 'host_key_mismatch',
                str_contains($this->stderrTail, 'Permission denied') => 'authentication_failed',
                str_contains($this->stderrTail, 'subsystem request failed') => 'native_ssh_subsystem_unavailable',
                str_contains($this->stderrTail, 'Gateway SSH Relay proxy failed') => 'relay_unavailable',
                default => $reason,
            };
        }
        throw new SshTargetConnectionException($reason, $this->evidence());
    }

    /** @return array<string,mixed> */
    public function __debugInfo(): array
    {
        return ['closed' => $this->closed, ...$this->evidence()];
    }

    public function __serialize(): array
    {
        throw new \LogicException('An SSH process cannot be serialized.');
    }
}
