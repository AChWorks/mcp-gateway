<?php

namespace Tests\Unit\Infrastructure\Connectors\SshDirect;

use App\Infrastructure\Connectors\SshDirect\SshRegisteredEndpoint;
use App\Infrastructure\Connectors\SshDirect\SshTcpAddressPolicy;
use App\Infrastructure\Http\DnsResolver;
use App\Infrastructure\Http\PublicIpAddressPolicy;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class SshTcpAddressPolicyTest extends TestCase
{
    public function test_registered_public_literal_never_triggers_a_dns_lookup(): void
    {
        $resolver = new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                throw new RuntimeException('Numeric registered endpoints must not be re-resolved.');
            }
        };

        $policy = new SshTcpAddressPolicy($resolver, new PublicIpAddressPolicy);

        self::assertSame(['8.8.8.8'],
            $policy->approvedDialAddresses(SshRegisteredEndpoint::fromInput('8.8.8.8', 22, 'deploy')));
        self::assertSame(['2606:4700:4700::1111'],
            $policy->approvedDialAddresses(SshRegisteredEndpoint::fromInput('[2606:4700:4700::1111]', 2222, 'root')));
    }

    public function test_hostname_resolves_to_bounded_public_numeric_candidates_only(): void
    {
        $policy = $this->policy([
            'prod.example.test.' => ['1.1.1.1', '8.8.8.8', '1.1.1.1'],
        ]);
        $endpoint = SshRegisteredEndpoint::fromInput('PROD.example.test', 2202, 'deploy');

        self::assertSame(['1.1.1.1', '8.8.8.8'], $policy->approvedDialAddresses($endpoint));
        self::assertNull($endpoint->configuredIp());
        self::assertSame('deploy@prod.example.test:2202', $endpoint->destinationLabel());
    }

    public function test_registered_dns_hostname_is_queried_as_absolute_fqdn_never_search_relative(): void
    {
        $resolver = new class implements DnsResolver
        {
            /** @var list<string> */
            public array $queries = [];

            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                $this->queries[] = $host;

                // A search-suffixed name could have another PUBLIC IP, so
                // testing only public/private resolution is not sufficient.
                return $host === 'prod.example.test.' ? ['1.1.1.1'] : ['8.8.8.8'];
            }
        };

        $endpoint = SshRegisteredEndpoint::fromInput('PROD.EXAMPLE.TEST.', 2202, 'deploy');
        self::assertSame('prod.example.test', $endpoint->host);

        $policy = new SshTcpAddressPolicy($resolver, new PublicIpAddressPolicy);
        self::assertSame(['1.1.1.1'], $policy->approvedDialAddresses($endpoint));
        self::assertSame(['prod.example.test.'], $resolver->queries);
    }

    public function test_mixed_public_and_private_dns_is_rejected_instead_of_partially_trusted(): void
    {
        foreach ([
            ['1.1.1.1', '127.0.0.1'],
            ['8.8.8.8', '10.1.2.3'],
            ['1.1.1.1', '::ffff:192.168.1.1'],
            ['1.1.1.1', 'fe80::1'],
            ['8.8.8.8', 'not-a-numeric-address'],
            ['1.1.1.1', '203.0.113.10'],
            ['1.1.1.1', '64:ff9b:1::1'],
            ['8.8.8.8', '100:0:0:1::1'],
            ['1.1.1.1', '3fff::1'],
            ['8.8.8.8', '5f00::1'],
        ] as $answers) {
            $this->expectUnsafe($this->policy(['prod.example.test.' => $answers]),
                SshRegisteredEndpoint::fromInput('prod.example.test', 22, 'deploy'));
        }
    }

    public function test_non_public_registered_literals_cannot_bypass_the_default_tcp_policy(): void
    {
        foreach ([
            '127.0.0.1', '10.0.0.1', '192.168.1.9', '::1', 'fd00::1', '203.0.113.10',
            '64:ff9b:1::1', '100:0:0:1::1', '3fff::1', '5f00::1',
        ] as $address) {
            $this->expectUnsafe($this->policy([]),
                SshRegisteredEndpoint::fromInput($address, 22, 'root'));
        }
    }

    public function test_complete_public_dns_answer_set_has_no_arbitrary_address_count_limit(): void
    {
        $endpoint = SshRegisteredEndpoint::fromInput('prod.example.test', 22, 'deploy');

        $this->expectUnsafe($this->policy(['prod.example.test.' => []]), $endpoint);
        $public = array_map(static fn (int $i): string => '1.1.1.'.$i, range(1, 64));
        $policy = $this->policy(['prod.example.test.' => [...$public, ...$public]]);
        self::assertSame($public, $policy->approvedDialAddresses($endpoint));
        // Even a private/invalid answer at the END of a large public set must
        // deny the entire result, not be hidden by truncation or selection.
        $this->expectUnsafe($this->policy(['prod.example.test.' => [...$public, '127.0.0.1']]), $endpoint);
        $this->expectUnsafe($this->policy(['prod.example.test.' => [...$public, 'invalid']]), $endpoint);
    }

    public function test_shared_diagnostics_reason_preserves_ssh_public_address_policy(): void
    {
        $endpoint = SshRegisteredEndpoint::fromInput('host.example.test', 22, 'deploy');
        foreach ([
            [['8.8.8.8', '127.0.0.1'], 'dns_non_public', '127.0.0.1'],
            [[], 'dns_no_address', null],
            [['NOT_AN_IP'], 'dns_invalid_address', null],
        ] as [$addresses, $reason, $blocked]) {
            try {
                $this->policy(['host.example.test.' => $addresses])->approvedDialAddresses($endpoint);
                self::fail('Unapproved address set passed the SSH policy.');
            } catch (UnsafeOutboundTarget $exception) {
                self::assertSame($reason, $exception->reason);
                self::assertSame($blocked, $exception->rejectedAddress);
                self::assertSame($reason, $exception->diagnostics()['outbound_rejection_reason']);
            }
        }
    }

    public function test_ssh_literal_vs_resolved_private_destination_provenance(): void
    {
        foreach ([
            ['127.0.0.1', 'literal', 'admission', '127.0.0.1'],
            ['10.1.2.3', 'literal', 'admission', '10.1.2.3'],
            ['blocked.example.test', 'dns', 'dns_lookup', '127.0.0.1'],
            ['mixed.example.test', 'dns', 'dns_lookup', '10.1.2.3'],
        ] as [$host, $source, $stage, $ip]) {
            $policy = $this->policy([
                'blocked.example.test.' => ['127.0.0.1'],
                'mixed.example.test.' => ['8.8.8.8', '10.1.2.3'],
            ]);
            try {
                $policy->approvedDialAddresses(SshRegisteredEndpoint::fromInput($host, 2222, 'root'));
                self::fail('Blocked SSH destination passed the policy.');
            } catch (UnsafeOutboundTarget $exception) {
                self::assertSame('dns_non_public', $exception->reason);
                self::assertSame($ip, $exception->rejectedAddress);
                self::assertSame($source, $exception->diagnostics()['outbound_address_source']);
                self::assertSame($stage, $exception->diagnostics()['failure_stage']);
            }
        }
    }

    /** @param array<string, list<string>> $answers */
    private function policy(array $answers): SshTcpAddressPolicy
    {
        $resolver = new class($answers) implements DnsResolver
        {
            /** @param array<string, list<string>> $answers */
            public function __construct(private readonly array $answers) {}

            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return $this->answers[$host] ?? [];
            }
        };

        return new SshTcpAddressPolicy($resolver, new PublicIpAddressPolicy);
    }

    private function expectUnsafe(SshTcpAddressPolicy $policy, SshRegisteredEndpoint $endpoint): void
    {
        try {
            $policy->approvedDialAddresses($endpoint);
            self::fail('An unsafe SSH TCP destination was approved.');
        } catch (RuntimeException) {
            self::assertTrue(true);
        }
    }
}
