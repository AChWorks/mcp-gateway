<?php

namespace App\Infrastructure\Connectors\Relay;

use Illuminate\Support\Facades\Crypt;
use RuntimeException;
use Throwable;

/** The web process never runs commands or writes an Xray configuration file. */
class RelayEngine
{
    public static function seal(string $id, string $generation, #[\SensitiveParameter] string $input): string
    {
        return Crypt::encryptString($id."\0".$generation."\0".$input);
    }

    public static function open(ConnectionRelay $relay): string
    {
        try {
            $value = Crypt::decryptString((string) $relay->configuration_encrypted);
            $prefix = $relay->getKey()."\0".$relay->generation."\0";
            if ($relay->imported() && $relay->generation && str_starts_with($value, $prefix)) {
                return substr($value, strlen($prefix));
            }
        } catch (Throwable) {
            // The original exception can include credential material.
        }
        throw new RuntimeException('The saved Relay configuration cannot be verified with this Gateway key.');
    }

    /** @return array{Code:string,Protocol:string,Name:string} */
    public function stage(string $generation, int $port, #[\SensitiveParameter] string $input, string $hint): array
    {
        return $this->call(['Action' => 'stage', 'Route' => $this->route($generation, $port, $input, $hint)]);
    }

    public function discard(string $generation): void
    {
        $this->call(['Action' => 'discard', 'Route' => ['Generation' => $generation]]);
    }

    /** Check the runtime identity without opening a connection to the upstream. */
    public function ready(LocalSocks5Route $route, int $deadlineNs): bool
    {
        return $this->call(['Action' => 'ready', 'Route' => [
            'Generation' => $route->generation, 'Port' => $route->loopbackPort,
        ]], $deadlineNs)['Code'] === 'ok';
    }

    public function test(ConnectionRelay $relay): string
    {
        return $this->call(['Action' => 'test', 'Route' => $this->route(
            (string) $relay->generation, $relay->local_socks_port, '', 'auto',
        )])['Code'];
    }

    /** Take the snapshot after acquiring the lock. Delayed refreshes cannot reinstall a previous generation. */
    public function sync(): bool
    {
        $lock = @fopen(storage_path('framework/relay-sync.lock'), 'cb');
        if (! $lock) {
            return false;
        }
        try {
            if (! flock($lock, LOCK_EX)) {
                return false;
            }
            $routes = [];
            $valid = true;
            foreach (ConnectionRelay::query()->whereNotNull('protocol')->where('enabled', true)->get() as $relay) {
                try {
                    $routes[] = $this->route((string) $relay->generation, $relay->local_socks_port, self::open($relay), in_array($relay->protocol, ['socks', 'http'], true) ? $relay->protocol : 'auto');
                } catch (RuntimeException) {
                    $valid = false;
                }
            }

            return $this->call(['Action' => 'sync', 'Routes' => $routes])['Code'] === 'ok' && $valid;
        } catch (Throwable) {
            return false;
        } finally {
            fclose($lock);
        }
    }

    /** @return array<string,string|int> */
    private function route(string $generation, int $port, #[\SensitiveParameter] string $input, string $hint): array
    {
        return ['Generation' => $generation, 'Port' => $port, 'Password' => LocalSocks5Route::passwordFor($generation),
            'Config' => $input, 'Hint' => $hint];
    }

    /** @return resource|false */
    private function openSocket(string $path, float $timeout): mixed
    {
        // Linux reserves one byte of sockaddr_un.sun_path for NUL. PHP can
        // otherwise silently connect to a different, truncated socket name.
        $cwd = null;
        if (strlen($path) > 107) {
            $cwd = getcwd();
            if ($cwd === false || ! @chdir(dirname($path))) {
                return false;
            }
            $path = basename($path);
        }
        try {
            return @stream_socket_client('unix://'.$path, $number, $message, $timeout);
        } finally {
            if ($cwd !== null) {
                chdir($cwd);
            }
        }
    }

    /** @param array<string,mixed> $request
     * @return array{Code:string,Protocol:string,Name:string}
     */
    private function call(#[\SensitiveParameter] array $request, ?int $deadlineNs = null): array
    {
        $offline = ['Code' => 'offline', 'Name' => '', 'Protocol' => ''];
        $path = storage_path('framework/relay.sock');
        if (@filetype($path) !== 'socket' || (fileperms($path) & 0077) !== 0) {
            return $offline;
        }
        $connect = $deadlineNs === null ? 2 : min(2, ($deadlineNs - hrtime(true)) / 1_000_000_000);
        if ($connect <= 0) {
            return $offline;
        }
        $socket = $this->openSocket($path, $connect);
        if (! is_resource($socket)) {
            return $offline;
        }
        try {
            $url = parse_url((string) config('relays.probe_url'));
            $endpoint = is_array($url) && ($url['scheme'] ?? null) === 'https';
            $data = json_encode($request + ['Host' => $endpoint ? trim($url['host'] ?? '', '[]') : '',
                'Port' => $endpoint ? ($url['port'] ?? 443) : 0], JSON_THROW_ON_ERROR)."\n";
            if ($deadlineNs === null) {
                stream_set_timeout($socket, 25);
            } else {
                $micros = min(2_000_000, intdiv($deadlineNs - hrtime(true), 1000));
                if ($micros <= 0) {
                    return $offline;
                }
                stream_set_timeout($socket, intdiv($micros, 1_000_000), $micros % 1_000_000);
            }
            for ($i = 0; $i < strlen($data); $i += $sent) {
                $sent = @fwrite($socket, substr($data, $i));
                if (! $sent) {
                    return $offline;
                }
            }
            $response = json_decode((string) @fgets($socket), true);
            if (is_array($response) && is_string($response['Code'] ?? null)
                && is_string($response['Name'] ?? null) && is_string($response['Protocol'] ?? null)) {
                return ['Code' => $response['Code'], 'Protocol' => $response['Protocol'], 'Name' => $response['Name']];
            }

            return $offline;
        } catch (Throwable) {
            return $offline;
        } finally {
            fclose($socket);
        }
    }
}
