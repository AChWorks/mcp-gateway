<?php

namespace App\Infrastructure\Connectors\Relay;

use InvalidArgumentException;

/**
 * Application-internal, Target-bound selected relay transport endpoint.
 *
 * Must be instantiated only after an authorized persisted Relay/Target
 * binding has been checked. Not an arbitrary caller-supplied proxy URL.
 */
final readonly class LocalSocks5Route
{
    private function __construct(
        public string $relayId,
        public int $loopbackPort,
        public ?string $generation,
    ) {}

    public static function fromApprovedBinding(string $relayId, int $loopbackPort, ?string $generation = null): self
    {
        if (preg_match('/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/D', $relayId) !== 1
            || $loopbackPort < 1024 || $loopbackPort > 65535) {
            throw new InvalidArgumentException('Invalid approved Relay binding.');
        }

        return new self($relayId, $loopbackPort, $generation);
    }

    public static function passwordFor(string $generation): string
    {
        return hash_hmac('sha256', 'gateway-relay:'.$generation, (string) config('app.key'));
    }

    public function password(): ?string
    {
        return $this->generation === null ? null : self::passwordFor($this->generation);
    }

    public function httpProxyUri(): string
    {
        // CURLOPT_RESOLVE selects the numeric destination. SOCKS5h would
        // instead ask the remote hop to re-resolve the untrusted hostname.
        $auth = $this->generation === null ? '' : 'gateway:'.$this->password().'@';

        return 'socks5://'.$auth.'127.0.0.1:'.$this->loopbackPort;
    }
}
