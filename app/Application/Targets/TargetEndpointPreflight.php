<?php

namespace App\Application\Targets;

use App\Infrastructure\Connectors\SshDirect\SshDialAddressPolicy;
use App\Infrastructure\Connectors\SshDirect\SshRegisteredEndpoint;
use App\Infrastructure\Http\OutboundTargetPolicy;

/**
 * One transport-aware read-only preflight used by implemented Target connectors.
 *
 * Never contacts the Target, stores credentials, certifies its remote identity,
 * or makes the resolved addresses a reusable dispatch grant.
 */
final readonly class TargetEndpointPreflight
{
    private const DNS_BUDGET_NS = 8_000_000_000;

    public function __construct(
        private OutboundTargetPolicy $https,
        private SshDialAddressPolicy $ssh,
    ) {}

    public function publicHttpsOrigin(string $url, int $maxLength = 1024, string $field = 'base_url', bool $registeredEndpoint = false): TargetPreflightResult
    {
        // One bounded policy lookup, not an unbounded preliminary DNS query.
        // The connector supplies the same URL length contract as registration.
        $deadline = hrtime(true) + self::DNS_BUDGET_NS;
        $policy = $this->https->forWebEndpoint($url);
        $checked = $registeredEndpoint
            ? $policy->validateRegisteredEndpointUrl($url, $maxLength, $deadline)
            : $policy->validate($url, $maxLength, $deadline);

        // Do not put opaque query bytes in flash input or preflight feedback.
        // A redacted field cannot be mistaken for an exact restored draft.
        $subject = str_contains($checked->url, '?') ? explode('?', $checked->url, 2)[0].'?[redacted]' : $checked->url;
        $checkedInput = str_contains($url, '?') ? explode('?', $url, 2)[0].'?[redacted]' : $url;

        return new TargetPreflightResult(
            __(str_starts_with($checked->url, 'http://')
                ? 'Gateway approved these public HTTP destination addresses under the outbound policy: :addresses.'
                : 'Gateway approved these public HTTPS destination addresses under the outbound policy: :addresses.', [
                    'addresses' => implode(', ', $checked->addresses),
                ]),
            __('Public-address policy only; DNS is checked for hostnames. This does not verify TLS, remote service identity, authentication, or a future connection. Registration and dispatch check again.'),
            $subject,
            [$field => $checkedInput],
        );
    }

    public function publicSshTcpEndpoint(string $host, int $port): TargetPreflightResult
    {
        // SshRegisteredEndpoint requires a syntactically valid OS username.
        // This non-secret placeholder is never used for authentication; the
        // result depends only on the host, port and actual SSH dial policy.
        $endpoint = SshRegisteredEndpoint::fromInput($host, $port, 'preflight');
        $addresses = $this->ssh->approvedDialAddresses($endpoint, hrtime(true) + self::DNS_BUDGET_NS);

        return new TargetPreflightResult(
            __('Gateway approved these public SSH TCP destination addresses: :addresses.', [
                'addresses' => implode(', ', $addresses),
            ]),
            __('DNS/TCP destination policy only. This does not connect, verify the SSH host key, authenticate, or grant trust. Every actual SSH connection rechecks and verifies its pinned host key.'),
            (str_contains($endpoint->host, ':') ? '['.$endpoint->host.']' : $endpoint->host).':'.$port,
            ['ssh_host' => $host, 'ssh_port' => (string) $port],
        );
    }
}
