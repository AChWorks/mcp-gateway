<?php

namespace Tests\Feature\Targets;

use App\Application\Access\AccessControl;
use App\Application\Access\UserAccessManager;
use App\Application\Targets\ConnectionRelayAdministration;
use App\Application\Targets\GenericMcpOperations;
use App\Application\Targets\SshTargetRegistration;
use App\Application\Targets\TargetConnectorFailure;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetAdapter;
use App\Infrastructure\Connectors\Relay\ConnectionRelay;
use App\Infrastructure\Connectors\SshDirect\SshDialAddressPolicy;
use App\Infrastructure\Connectors\SshDirect\SshRegisteredEndpoint;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/** The real disposable OpenSSH fixture owns all credentials and endpoints. */
final class SshPrivateMcpFixtureTest extends TestCase
{
    use RefreshDatabase;

    private User $owner;

    protected function setUp(): void
    {
        parent::setUp();
        if (getenv('SSH_FIXTURE_ENABLED') !== '1') {
            $this->markTestSkipped('Disposable OpenSSH fixture not configured.');
        }

        $this->owner = User::query()->create(['name' => 'Private MCP fixture owner',
            'email' => 'owner@example.test', 'password' => 'FixtureOwner!234', 'role' => 'owner',
            'target_scope_mode' => 'all', 'access_enabled' => true]);
        $this->app->instance(SshDialAddressPolicy::class, new class implements SshDialAddressPolicy
        {
            public function approvedDialAddresses(SshRegisteredEndpoint $endpoint, ?int $deadlineNs = null): array
            {
                if ($endpoint->host !== 'fixture.example.test'
                    || ! in_array($endpoint->port, [(int) getenv('SSH_FIXTURE_PORT_MODERN'), (int) getenv('SSH_FIXTURE_PRIVATE_MCP_PORT'), (int) getenv('SSH_FIXTURE_PRIVATE_MCP_UNIX_PORT')], true)) {
                    return [];
                }

                return ['127.0.0.1'];
            }
        });
        config()->set('generic_mcp.operation_timeout_seconds', 30);
    }

    private function env(string $name): string
    {
        $value = getenv($name);
        self::assertNotFalse($value, 'Missing fixture setting '.$name);

        return $value;
    }

    private function parentTarget(string $auth, string $route = 'direct', ?string $http = null, bool $wrongPin = false): Target
    {
        $this->actingAs($this->owner);
        $relay = null;
        if ($route === 'relay') {
            $relay = ConnectionRelay::query()->create([
                'relay_id' => 'private-mcp-relay', 'display_name' => 'Disposable Relay',
                'control_host' => 'primary-relay.example.test', 'control_port' => (int) $this->env('SSH_FIXTURE_RELAY_CONTROL_PORT'),
                'control_user' => $this->env('SSH_FIXTURE_USER'),
                'control_host_key' => trim((string) file_get_contents($this->env('SSH_FIXTURE_REVERSE_CONTROL_HOST_PUB'))),
                'local_socks_port' => (int) $this->env('SSH_FIXTURE_RELAY_SOCKS_PORT'),
            ]);
            self::assertTrue(app(ConnectionRelayAdministration::class)->setEnabled($relay, 1, true));
        }
        $reversePort = null;
        $identity = null;
        if ($route === 'reverse') {
            $reversePort = (int) $this->env('SSH_FIXTURE_REVERSE_PORT');
            $identity = 'test-private-mcp-forward';
            config()->set('ssh.reverse_approved_routes', json_encode([
                'parent' => ['port' => $reversePort, 'tunnel_identity' => $identity],
            ], JSON_THROW_ON_ERROR));
        }
        $target = app(SshTargetRegistration::class)->register('parent', 'Parent SSH', 'fixture.example.test',
            (int) $this->env(match ($http) {
                'unix' => 'SSH_FIXTURE_PRIVATE_MCP_UNIX_PORT',
                'tcp' => 'SSH_FIXTURE_PRIVATE_MCP_PORT',
                default => 'SSH_FIXTURE_PORT_MODERN',
            }),
            $this->env('SSH_FIXTURE_USER'),
            trim((string) file_get_contents($this->env($wrongPin ? 'SSH_FIXTURE_WRONG_ED25519_HOST_PUB' : 'SSH_FIXTURE_ED25519_HOST_PUB'))),
            $auth === 'password' ? 'password' : 'private_key',
            $auth === 'password' ? $this->env('SSH_FIXTURE_PASSWORD') : (string) file_get_contents($this->env($auth === 'encrypted' ? 'SSH_FIXTURE_RSA_LOGIN_KEY' : 'SSH_FIXTURE_RSA_LOGIN_KEY_PLAIN')),
            $auth === 'encrypted' ? $this->env('SSH_FIXTURE_KEY_PASSPHRASE') : null,
            routeMode: $route === 'reverse' ? 'reverse' : 'direct', reversePort: $reversePort, tunnelIdentity: $identity,
            connectionRelayId: $relay?->relay_id);
        // Qualification concerns the private connector's independent pin and
        // login check even when existing parent verification was once successful.
        $target->forceFill(['connection_state' => 'connected'])->save();

        return $target;
    }

    #[DataProvider('stdioCases')]
    public function test_real_native_stdio_through_inherited_route_and_credentials(string $auth, string $route, string $transport, string $version): void
    {
        $parent = $this->parentTarget($auth, $route);
        $fields = ['target_id' => 'private-service', 'display_name' => 'Private service', 'mcp_transport' => $transport,
            'mcp_ssh_target' => $parent->target_id];
        $argv = ['--noisy', '  literal spaces  ', "a'b", '$HOME'];
        if ($transport === 'ssh_stdio') {
            $fields = [...$fields, 'mcp_executable' => '/usr/bin/python3', 'mcp_arguments' => implode("\n", [
                $this->env('SSH_FIXTURE_PRIVATE_MCP_SCRIPT'), $version, ...$argv,
            ]), 'mcp_working_directory' => '/tmp'];
        } else {
            $fields['mcp_subsystem'] = 'mcp-fixture';
        }
        $adapter = app(GenericMcpTargetAdapter::class);
        $target = $adapter->register($fields, $this->owner);
        $adapter->test($target);
        $consumer = app(UserAccessManager::class)->create([
            'name' => 'Service consumer', 'email' => 'consumer@example.test', 'password' => 'FixtureConsumer!234',
            'role' => 'operator', 'target_scope_mode' => 'all', 'access_enabled' => true,
        ], ['ssh.command.run', 'ssh.file.read', 'ssh.file.write'], true, true);
        self::assertFalse(app(AccessControl::class)->allows($consumer, GatewayPermission::SshCommandRun, $parent));
        $ops = app(GenericMcpOperations::class);
        $list = $ops->catalog($consumer, $target->target_id);
        self::assertTrue($list['ok'], json_encode($list));
        self::assertSame('fixture.echo', $list['tools'][0]->name);
        self::assertSame($version === 'legacy' ? '2025-11-25' : '2026-07-28', $list['protocol']);
        $result = $ops->execute($consumer, $target->target_id, 'fixture.echo', '{"object":{},"array":[],"flag":false}');
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame('completed', $result['outcome']);
        self::assertSame('{"object":{},"array":[],"flag":false}', json_encode($result['result']->structuredContent->arguments));
        if ($transport === 'ssh_stdio') {
            self::assertSame($argv, $result['result']->structuredContent->argv);
            self::assertSame('/tmp', $result['result']->structuredContent->cwd);
        }
    }

    public static function stdioCases(): array
    {
        return [
            'password, subsystem' => ['password', 'direct', 'ssh_subsystem', 'stdio'],
            'encrypted key, literal argv, noisy stderr' => ['encrypted', 'direct', 'ssh_stdio', 'stdio'],
            'plain key, legacy, relay' => ['plain', 'relay', 'ssh_stdio', 'legacy'],
            'password, reverse' => ['password', 'reverse', 'ssh_subsystem', 'stdio'],
        ];
    }

    #[DataProvider('httpCases')]
    public function test_real_private_http_uses_the_exact_service_over_ssh(string $kind): void
    {
        $parent = $this->parentTarget('password', http: $kind);
        $adapter = app(GenericMcpTargetAdapter::class);
        $target = $adapter->register(['target_id' => 'private-http', 'display_name' => 'Private HTTP',
            'mcp_transport' => 'ssh_http', 'mcp_ssh_target' => $parent->target_id,
            'mcp_auth_mode' => 'none', 'mcp_socket_kind' => $kind,
            'mcp_endpoint_url' => $kind === 'unix' ? 'http://localhost/mcp' : 'http://127.0.0.1:'.$this->env('SSH_FIXTURE_PRIVATE_MCP_HTTP_PORT').'/mcp',
            'mcp_remote_socket' => $kind === 'unix' ? $this->env('SSH_FIXTURE_PRIVATE_MCP_SOCKET') : null], $this->owner);
        $adapter->test($target);
        $result = app(GenericMcpOperations::class)->execute($this->owner, $target->target_id, 'fixture.echo', '{"private":true}');
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame('{"private":true}', json_encode($result['result']->structuredContent->arguments));
    }

    public static function httpCases(): array
    {
        return [['tcp'], ['unix']];
    }

    public function test_real_private_http_bearer_is_bound_to_the_service_and_rejected_when_invalid(): void
    {
        $parent = $this->parentTarget('password', http: 'unix');
        $adapter = app(GenericMcpTargetAdapter::class);
        $fields = [
            'display_name' => 'Private HTTP bearer',
            'mcp_transport' => 'ssh_http', 'mcp_ssh_target' => $parent->target_id,
            'mcp_auth_mode' => 'bearer', 'mcp_socket_kind' => 'unix',
            'mcp_endpoint_url' => 'http://localhost/bearer',
            'mcp_remote_socket' => $this->env('SSH_FIXTURE_PRIVATE_MCP_SOCKET'),
        ];
        $target = $adapter->register([...$fields, 'target_id' => 'private-bearer',
            'mcp_bearer_token' => 'private-fixture-token'], $this->owner);
        $adapter->test($target);
        $result = app(GenericMcpOperations::class)->execute($this->owner, $target->target_id, 'fixture.echo', '{}');
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame('completed', $result['outcome']);
        self::assertStringNotContainsString('private-fixture-token', json_encode($result));

        $wrong = $adapter->register([...$fields, 'target_id' => 'private-bearer-wrong',
            'mcp_bearer_token' => 'fixture-wrong-token'], $this->owner);
        try {
            $adapter->test($wrong);
            self::fail('The independent private service accepted a wrong bearer.');
        } catch (TargetConnectorFailure $exception) {
            self::assertSame('downstream_unauthenticated', $exception->reason);
        }
    }

    public function test_wrong_pin_is_rejected_before_password_authentication(): void
    {
        $parent = $this->parentTarget('password', wrongPin: true);
        $target = app(GenericMcpTargetAdapter::class)->register(['target_id' => 'private-failure', 'display_name' => 'Private failure',
            'mcp_transport' => 'ssh_subsystem', 'mcp_ssh_target' => $parent->target_id, 'mcp_subsystem' => 'mcp-fixture'], $this->owner);
        $log = $this->env('SSH_FIXTURE_LOG_MODERN');
        clearstatcache(true, $log);
        $offset = (int) filesize($log);
        try {
            app(GenericMcpTargetAdapter::class)->test($target);
            self::fail('Wrong pin unexpectedly verified.');
        } catch (TargetConnectorFailure $failure) {
            self::assertSame('host_key_mismatch', $failure->reason);
        }
        usleep(100000);
        self::assertDoesNotMatchRegularExpression('/(?:Accepted|Failed) (?:password|publickey)|authentication failure/i',
            (string) file_get_contents($log, false, null, $offset));
    }
}
