<?php

namespace App\Infrastructure\Connectors\Relay;

use App\Infrastructure\Connectors\SshDirect\SshDeadlineDnsResolver;
use App\Infrastructure\Connectors\SshDirect\SshRegisteredEndpoint;
use Illuminate\Support\Facades\DB;
use RuntimeException;

/** Non-root OpenSSH ProxyCommand. Never dial the intermediary directly. */
final readonly class RelayBridge
{
    public function __construct(
        private Socks5NumericDialer $dialer,
        private SshDeadlineDnsResolver $dns,
        private RelayEngine $engine,
        private ConnectionRelayHostService $host,
    ) {}

    /** Bind a unit to this SSH configuration, without putting keys in argv. */
    public static function fingerprint(ConnectionRelay $relay): string
    {
        return hash('sha256', json_encode($relay->only([
            'id', 'via_relay_id', 'control_host', 'control_port', 'control_user',
            'control_host_key', 'local_socks_port', 'login_public_key',
        ]), JSON_THROW_ON_ERROR));
    }

    /** The kernel releases the exclusive lock even if the bridge is killed. */
    public static function active(string $id, ?string $generation): bool
    {
        if ($generation === null) {
            return false;
        }
        $handle = @fopen(self::path($id), 'rb');
        if (! $handle) {
            return false;
        }
        try {
            return ! flock($handle, LOCK_SH | LOCK_NB, $busy) && $busy
                && fread($handle, 64) === $generation;
        } finally {
            fclose($handle);
        }
    }

    public static function path(string $id, bool $pending = false): string
    {
        if (! preg_match('/^[a-z0-9]{26}$/iD', $id)) {
            throw new ConnectionRelayUnavailable;
        }

        return storage_path('framework/relay-via-'.$id.($pending ? '-pending' : '').'.lock');
    }

    /**
     * @param  list<string>  $addresses
     * @return resource
     */
    private function openThrough(LocalSocks5Route $route, array $addresses, int $port, int $deadline): mixed
    {
        // Vary the first choice on reconnect in case TCP works but SSH stalls.
        shuffle($addresses);
        foreach ($addresses as $i => $address) {
            $now = hrtime(true);
            if ($now >= $deadline) {
                break;
            }
            $until = $now + intdiv($deadline - $now, count($addresses) - $i);
            try {
                return $this->dialer->connect($route->loopbackPort, $address, $port, 15, $until, $route->password());
            } catch (RuntimeException) {
                // Only retry the initial CONNECT through the same parent.
            }
        }

        throw new ConnectionRelayUnavailable;
    }

    public function run(string $id, string $fingerprint): void
    {
        $relay = ConnectionRelay::query()->findOrFail($id);
        if (! $relay->via_generation || ! $relay->via_relay_id || $relay->imported()
            || ! hash_equals(self::fingerprint($relay), $fingerprint)) {
            throw new ConnectionRelayUnavailable;
        }
        $parent = ConnectionRelay::query()->findOrFail($relay->via_relay_id);
        if (! $parent->available() || ($parent->via_relay_id !== null && ! self::active($parent->id, $parent->via_generation))) {
            throw new ConnectionRelayUnavailable;
        }
        if (! $parent->imported() && $parent->via_relay_id === null && ! $this->host->parentRunning($parent)) {
            throw new ConnectionRelayUnavailable;
        }
        $route = LocalSocks5Route::fromApprovedBinding($parent->relay_id, $parent->local_socks_port, $parent->generation);
        $endpoint = SshRegisteredEndpoint::fromInput($relay->control_host, $relay->control_port, $relay->control_user);
        $deadline = hrtime(true) + 15_000_000_000;
        $addresses = $endpoint->configuredIp() === null
            ? $this->dns->resolveBeforeDeadline($endpoint->host.'.', $deadline)
            : [$endpoint->configuredIp()];
        if ($addresses === [] || ($parent->imported() && ! $this->engine->ready($route, $deadline))) {
            throw new ConnectionRelayUnavailable;
        }
        $socket = $this->openThrough($route, $addresses, $endpoint->port, $deadline);
        $check = static function () use ($id, $relay): void {
            $current = DB::table('connection_relays')->where('id', $id)->value('via_generation');
            DB::disconnect();
            if ($current !== $relay->via_generation) {
                throw new ConnectionRelayUnavailable;
            }
        };
        // LocalCommand atomically publishes this locked inode only after
        // successful SSH authentication and binding of the dynamic listener.
        $file = @fopen(self::path($id, true), 'c+b');
        try {
            $check();
            if (! $file || ! flock($file, LOCK_EX | LOCK_NB) || ! ftruncate($file, 0)
                || fwrite($file, $relay->via_generation) !== 32 || ! fflush($file)) {
                throw new RuntimeException('Cannot claim the selected Relay path.');
            }
            Socks5Stream::forward($socket, PHP_INT_MAX, $check);
        } finally {
            if (is_resource($file)) {
                fclose($file);
            }
            fclose($socket);
        }
    }
}
