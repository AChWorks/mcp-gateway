<?php

namespace App\Application\Targets;

use App\Domain\Targets\Target;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Connectors\Relay\ConnectionRelay;
use App\Infrastructure\Connectors\Relay\RelayEngine;
use App\Support\CorrelationId;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use RuntimeException;

final readonly class ImportedRelayService
{
    public function __construct(
        private RelayEngine $engine,
        private ConnectionRelayAdministration $administration,
        private TargetTransportBinding $bindings,
        private ActivityRecorder $activity,
    ) {}

    public function configuration(ConnectionRelay $relay): string
    {
        try {
            return RelayEngine::open($relay);
        } catch (RuntimeException $e) {
            throw ValidationException::withMessages(['relay' => $e->getMessage()]);
        }
    }

    public function test(ConnectionRelay $relay): string
    {
        if ($relay->enabled) {
            $code = $this->engine->test($relay);
            if ($code === 'missing') {
                // A service restart may still be restoring listeners. Use a
                // current snapshot and only recheck the original generation.
                $this->engine->sync();
                $code = $this->engine->test($relay);
            }
        } else {
            $generation = bin2hex(random_bytes(16));
            try {
                $code = $this->engine->stage($generation, $this->port(), $this->configuration($relay), $this->hint($relay->protocol))['Code'];
            } finally {
                $this->engine->discard($generation);
            }
        }
        if ($code !== 'ok') {
            throw ValidationException::withMessages(['relay' => self::reason($code)]);
        }

        return __('TLS probe passed through this Relay. Verify the actual Target separately.');
    }

    public function enable(ConnectionRelay $relay, int $revision): string
    {
        return $this->save($relay, $revision, $this->configuration($relay), $relay->protocol, $relay->display_name, true);
    }

    public function save(?ConnectionRelay $relay, int $revision, #[\SensitiveParameter] string $input, string $type, ?string $name, bool $enable = false): string
    {
        if ($relay && (! $relay->imported() || $relay->lifecycle_revision !== $revision)) {
            throw $this->stale();
        }
        if ($relay && ! $enable && ($type === 'auto' || $type === $relay->protocol)
            && hash_equals(str_replace("\r\n", "\n", $this->configuration($relay)), str_replace("\r\n", "\n", $input))) {
            if ($name === null || $name === $relay->display_name) {
                return __('No Relay settings changed.');
            }
            $this->administration->rename($relay, $revision, $name);

            return __('Relay name updated without interrupting its connection.');
        }
        $id = (string) ($relay?->getKey() ?? Str::ulid());
        $generation = bin2hex(random_bytes(16));
        $port = $this->port();
        $hint = $this->hint($type);

        // Stage on a fresh authenticated local port. No network I/O under a
        // DB lock. Old snapshots cannot pick up the replacement credentials.
        $result = $this->engine->stage($generation, $port, $input, $hint);
        $code = $result['Code'];
        $success = $code === 'ok';
        if (! $success && ($relay || ! in_array($code, ['tls', 'certificate', 'timeout', 'dns', 'connect', 'endpoint', 'start'], true) || ! $result['Protocol'])) {
            throw ValidationException::withMessages([$enable ? 'relay' : 'relay_configuration' => self::reason($code)]);
        }
        $enabled = $success && ($enable || ! $relay || $relay->enabled);
        $default = trim((string) preg_replace('/[\p{Cc}\p{Cf}]+/u', '', $result['Name']));
        $name = $name ?: ($relay->display_name ?? ($default === '' ? strtoupper($result['Protocol']).' '.substr($id, -6) : mb_substr($default, 0, 160)));
        $values = ['display_name' => $name, 'configuration_encrypted' => RelayEngine::seal($id, $generation, $input),
            'protocol' => $result['Protocol'], 'generation' => $generation, 'local_socks_port' => $port, 'enabled' => $enabled, 'updated_at' => now()];
        $committed = false;
        try {
            DB::transaction(function () use ($relay, $id, $revision, $values, $enabled, $enable): void {
                if (! $relay) {
                    DB::table('connection_relays')->insert($values + [
                        'id' => $id, 'relay_id' => 'relay-'.strtolower($id), 'created_at' => now(),
                    ]);
                } else {
                    $current = ConnectionRelay::query()->whereKey($id)->lockForUpdate()->firstOrFail();
                    if (! $current->imported() || $current->lifecycle_revision !== $revision || $revision >= 4294967295) {
                        throw $this->stale();
                    }
                    DB::table('connection_relays')->where('id', $id)->update($values + ['lifecycle_revision' => $revision + 1]);
                    $this->bindings->changeBoundTargetsAvailability(Target::query()->where('relay_record_id', $id), $enabled);
                }
                $this->activity->recordRequired(CorrelationId::current(), $enable ? 'connection-relay-enable' : ($relay ? 'connection-relay-update' : 'connection-relay-register'), 'success');
            }, 3);
            $committed = true;
        } catch (UniqueConstraintViolationException) {
            throw ValidationException::withMessages(['relay' => __('Another Relay took this port. Save again to allocate a new one.')]);
        } catch (TargetConnectorFailure $e) {
            throw ValidationException::withMessages(['relay' => $e->getMessage()]);
        } finally {
            if (! $committed || ! $enabled) {
                $this->engine->discard($generation);
            }
        }
        if (! $success) {
            return __('Saved disabled.').' '.self::reason($code);
        }
        if (! $this->engine->sync()) {
            return __('Saved. Runtime synchronization is incomplete. Check the Relay service and test again.');
        }

        return $enabled
            ? __('Relay saved and enabled. TLS probe passed. Verify the actual Target separately.')
            : __('Relay saved. TLS probe passed. Routing remains disabled.');
    }

    private function hint(string $type): string
    {
        return in_array($type, ['http', 'socks', 'wireguard', 'xray'], true) ? $type : 'auto';
    }

    private function port(): int
    {
        do {
            $listener = @stream_socket_server('tcp://127.0.0.1:0');
            if (! $listener) {
                throw ValidationException::withMessages(['relay' => __('The Gateway could not allocate a local Relay port.')]);
            }
            $port = (int) substr((string) stream_socket_get_name($listener, false), strlen('127.0.0.1:'));
            fclose($listener);
        } while (ConnectionRelay::query()->where('local_socks_port', $port)->exists());

        return $port;
    }

    private function stale(): ValidationException
    {
        return ValidationException::withMessages(['relay_revision' => __('Relay settings changed. Refresh and review the current configuration.')]);
    }

    private static function reason(string $code): string
    {
        return match ($code) {
            'missing' => __('The local Relay listener could not be restored. Refresh and check its port and service.'),
            'offline' => __('Relay service unavailable. Check the Gateway installation and socket permissions.'),
            'ambiguous' => __('Paste one connection or one proxy outbound at a time.'),
            'unsafe' => __('Import a standalone proxy outbound without local files, scripts or host routing directives.'),
            'mismatch' => __('The configuration does not match the selected type. Try Auto.'),
            'endpoint' => __('Configure an HTTPS probe endpoint on the Gateway.'),
            'dns' => __('The Gateway could not resolve its TLS probe host.'),
            'start' => __('The Relay could not start. Check the configuration and local port availability.'),
            'connect' => __('The local Relay did not accept the test connection. Check the Relay service.'),
            'timeout' => __('The Relay timed out. Test again when the connection recovers.'),
            'certificate' => __('The probe certificate could not be verified. Check the configured HTTPS host and its certificate.'),
            'tls' => __('The TLS probe through the Relay failed. Check upstream credentials and network access.'),
            default => __('Unsupported or malformed configuration. Check the link, JSON outbound or WireGuard profile.'),
        };
    }
}
