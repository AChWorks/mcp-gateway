<?php

namespace App\Infrastructure\Connectors\Relay;

use DomainException;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;

final class ConnectionRelay extends Model
{
    use HasUlids;

    /** @var list<string> */
    protected $fillable = [
        'relay_id', 'display_name', 'control_host', 'control_port',
        'control_user', 'control_host_key', 'local_socks_port', 'via_relay_id',
    ];

    /** @var list<string> */
    protected $hidden = ['login_private_key_encrypted', 'configuration_encrypted'];

    public function imported(): bool
    {
        return $this->protocol !== null;
    }

    public function protocolLabel(): string
    {
        return match ($this->protocol) {
            null => 'SSH', 'socks' => 'SOCKS5', 'hysteria' => 'Hysteria2',
            'wireguard' => 'WireGuard', 'vmess' => 'VMess', 'shadowsocks' => 'Shadowsocks',
            'trojan' => 'Trojan', default => strtoupper($this->protocol),
        };
    }

    /** @param array<string,true> $unavailable */
    public function routingStatus(array $unavailable = []): string
    {
        return ! $this->enabled ? 'disabled' : ($this->available() && ! isset($unavailable[$this->id]) ? 'enabled' : 'unavailable');
    }

    /**
     * Resolve stored upstream links without probing the network. A dangling
     * reference or cycle cannot be rescued by a stale generation marker.
     *
     * @param  iterable<self>  $relays
     * @return array<string,true>
     */
    public static function unavailablePaths(iterable $relays): array
    {
        $byId = collect($relays)->keyBy('id');
        $resolved = [];
        foreach ($byId as $relay) {
            $id = $relay->id;
            $seen = [];
            while ($id !== null && ! isset($resolved[$id]) && ! isset($seen[$id])) {
                $seen[$id] = true;
                $item = $byId->get($id);
                if (! $item?->available()) {
                    break;
                }
                $id = $item->via_relay_id;
            }
            $unavailable = $id !== null && ($resolved[$id] ?? true);
            foreach ($seen as $key => $_) {
                $resolved[$key] = $unavailable;
            }
        }

        return array_filter($resolved);
    }

    public function available(): bool
    {
        return $this->enabled && ($this->via_relay_id === null || $this->via_generation !== null);
    }

    protected function casts(): array
    {
        return [
            'control_port' => 'integer',
            'local_socks_port' => 'integer',
            'lifecycle_revision' => 'integer',
            'enabled' => 'boolean',
        ];
    }

    protected static function booted(): void
    {
        self::saving(static function (self $relay): void {
            // Only owner/password-gated service may modify a provisioned
            // routing identity, status or generation through a transaction.
            foreach ([
                'relay_id', 'control_host', 'control_port', 'control_user',
                'control_host_key', 'local_socks_port', 'via_relay_id', 'via_generation', 'enabled',
                'lifecycle_revision', 'protocol', 'configuration_encrypted', 'generation',
            ] as $field) {
                if ($relay->exists && $relay->isDirty($field)) {
                    throw new DomainException('Connection Relay settings require the Owner workflow.');
                }
            }
        });
    }
}
