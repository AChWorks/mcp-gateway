<?php

namespace Tests\Feature\Targets;

use App\Application\Access\AccessControl;
use App\Application\Access\UserAccessManager;
use App\Application\Access\VerifiedExecutionContext;
use App\Application\Mcp\OperationDiagnosticsMcpToolHandlers;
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
use App\Support\CorrelationId;
use App\Support\OperationDiagnostics;
use Closure;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use phpseclib4\Crypt\PublicKeyLoader;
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

    private function parentTarget(string $auth, string $route = 'direct', ?string $http = null, bool $wrongPin = false, ?string $loginSecret = null, ?string $keyPassphrase = null, ?int $relayPort = null): Target
    {
        $this->actingAs($this->owner);
        $relay = null;
        if ($route === 'relay') {
            $relay = ConnectionRelay::query()->create([
                'relay_id' => 'private-mcp-relay', 'display_name' => 'Disposable Relay',
                'control_host' => 'primary-relay.example.test', 'control_port' => (int) $this->env('SSH_FIXTURE_RELAY_CONTROL_PORT'),
                'control_user' => $this->env('SSH_FIXTURE_USER'),
                'control_host_key' => trim((string) file_get_contents($this->env('SSH_FIXTURE_REVERSE_CONTROL_HOST_PUB'))),
                'local_socks_port' => $relayPort ?? (int) $this->env('SSH_FIXTURE_RELAY_SOCKS_PORT'),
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
        $secret = $loginSecret ?? ($auth === 'password' ? $this->env('SSH_FIXTURE_PASSWORD') : (string) file_get_contents($this->env($auth === 'encrypted' ? 'SSH_FIXTURE_RSA_LOGIN_KEY' : 'SSH_FIXTURE_RSA_LOGIN_KEY_PLAIN')));
        $passphrase = $auth === 'encrypted' ? $this->env('SSH_FIXTURE_KEY_PASSPHRASE') : null;
        if ($keyPassphrase !== null) {
            $secret = PublicKeyLoader::loadPrivateKey($secret, $passphrase)->withPassword($keyPassphrase)->toString('OpenSSH');
            $passphrase = $keyPassphrase;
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
            $secret, $passphrase,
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
        if ($route === 'relay') {
            // A larger selected connect budget must still respect the
            // existing 30s absolute operation deadline in this fixture.
            config()->set('generic_mcp.connect_timeout_seconds', 180);
        }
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
    public function test_real_private_http_uses_the_exact_service_over_ssh(string $kind, string $uri): void
    {
        $parent = $this->parentTarget('password', http: $kind);
        $adapter = app(GenericMcpTargetAdapter::class);
        $target = $adapter->register(['target_id' => 'private-http', 'display_name' => 'Private HTTP',
            'mcp_transport' => 'ssh_http', 'mcp_ssh_target' => $parent->target_id,
            'mcp_auth_mode' => 'none', 'mcp_socket_kind' => $kind,
            'mcp_endpoint_url' => ($kind === 'unix' ? 'http://localhost' : 'http://127.0.0.1:'.$this->env('SSH_FIXTURE_PRIVATE_MCP_HTTP_PORT')).$uri,
            'mcp_remote_socket' => $kind === 'unix' ? $this->env('SSH_FIXTURE_PRIVATE_MCP_SOCKET') : null], $this->owner);
        $adapter->test($target);
        $result = app(GenericMcpOperations::class)->execute($this->owner, $target->target_id, 'fixture.echo', '{"private":true}');
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame('{"private":true}', json_encode($result['result']->structuredContent->arguments));
    }

    public static function httpCases(): array
    {
        return [
            'TCP path' => ['tcp', '/mcp'],
            'Unix path' => ['unix', '/mcp'],
            'TCP exact routing query' => ['tcp', '/routed-mcp?tenant=a%2fb&tag=one&tag=two'],
            'Unix exact routing query' => ['unix', '/routed-mcp?tenant=a%2fb&tag=one&tag=two'],
        ];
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

    /** @return array<string,mixed> */
    private function scenarioFields(Target $parent, string $mode = 'stdio'): array
    {
        return ['target_id' => 'scenario-service', 'display_name' => 'Private MCP scenario',
            'mcp_transport' => 'ssh_stdio', 'mcp_ssh_target' => $parent->target_id,
            'mcp_executable' => '/usr/bin/python3', 'mcp_arguments' => implode("\n", [
                $this->env('SSH_FIXTURE_PRIVATE_MCP_SCRIPT'), $mode, '--events='.$this->env('SSH_FIXTURE_PRIVATE_MCP_EVENTS'),
            ])];
    }

    private function httpScenario(Target $parent, bool $bearer): Target
    {
        return app(GenericMcpTargetAdapter::class)->register([
            'target_id' => 'scenario-service', 'display_name' => 'Private HTTP scenario',
            'mcp_transport' => 'ssh_http', 'mcp_ssh_target' => $parent->target_id,
            'mcp_auth_mode' => $bearer ? 'bearer' : 'none',
            'mcp_bearer_token' => $bearer ? 'private-fixture-token' : null,
            'mcp_socket_kind' => 'unix',
            'mcp_endpoint_url' => 'http://localhost/'.($bearer ? 'bearer' : 'mcp'),
            'mcp_remote_socket' => $this->env('SSH_FIXTURE_PRIVATE_MCP_SOCKET'),
        ], $this->owner);
    }

    private function eventCount(string $kind): int
    {
        $lines = file($this->env('SSH_FIXTURE_PRIVATE_MCP_EVENTS'), FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        self::assertIsArray($lines);

        return count(array_filter($lines, static fn (string $line): bool => $line === $kind));
    }

    /** @return list<string> */
    private function runtimeDirs(): array
    {
        $dirs = glob(rtrim(sys_get_temp_dir(), '/').'/gwmcp-*', GLOB_ONLYDIR);
        self::assertIsArray($dirs);
        sort($dirs);

        return $dirs;
    }

    private function runtimeProcessExists(string $directory): bool
    {
        // This fixture runs on a disposable Linux CI runner. Inspect only
        // processes owned by this test UID using the exact owned cwd,
        // including a surviving helper's deleted directory. Read no argv.
        foreach (glob('/proc/[0-9]*/cwd') ?: [] as $path) {
            if (@fileowner(dirname($path)) !== posix_geteuid()) {
                continue;
            }
            $cwd = @readlink($path);
            if ($cwd === $directory || $cwd === $directory.' (deleted)') {
                return true;
            }
        }

        return false;
    }

    /**
     * Observe real request-local state using the existing trusted admission
     * context; no production test hook, arbitrary remote process inspection
     * or assumption that local cleanup rolls back a remote effect.
     *
     * @return array<string,mixed>
     */
    private function executeObserved(User $actor, Target $target, string $tool, string $arguments = '{}',
        ?Closure $onGuard = null, bool $expectProcess = true, bool $expectForward = false): array
    {
        $before = $this->runtimeDirs();
        $seen = [];
        $processObserved = false;
        $forwardObserved = false;
        $this->actingAs($actor);
        $request = request();
        $previous = $request->attributes->get(VerifiedExecutionContext::REQUEST_ATTRIBUTE);
        $previousReference = $request->attributes->get(CorrelationId::ATTRIBUTE);
        $request->attributes->set(CorrelationId::ATTRIBUTE, (string) Str::uuid());
        $request->attributes->set(VerifiedExecutionContext::REQUEST_ATTRIBUTE, VerifiedExecutionContext::deferred($actor,
            function () use ($before, &$seen, &$processObserved, &$forwardObserved, $onGuard): bool {
                foreach (array_diff($this->runtimeDirs(), $before) as $dir) {
                    $seen[$dir] = true;
                    $processObserved = $processObserved || $this->runtimeProcessExists($dir);
                    $forwardObserved = $forwardObserved || @filetype($dir.'/forward.sock') === 'socket';
                }
                $onGuard?->__invoke();

                return true;
            }));
        try {
            $result = app(GenericMcpOperations::class)->execute($actor, $target->target_id, $tool, $arguments);
        } finally {
            if ($previous === null) {
                $request->attributes->remove(VerifiedExecutionContext::REQUEST_ATTRIBUTE);
            } else {
                $request->attributes->set(VerifiedExecutionContext::REQUEST_ATTRIBUTE, $previous);
            }
            if ($previousReference === null) {
                $request->attributes->remove(CorrelationId::ATTRIBUTE);
            } else {
                $request->attributes->set(CorrelationId::ATTRIBUTE, $previousReference);
            }
        }
        self::assertNotEmpty($seen, 'The real private runtime was entered.');
        if ($expectProcess) {
            self::assertTrue($processObserved, 'An owned native process was observed during admission.');
        }
        if ($expectForward) {
            self::assertTrue($forwardObserved, 'The actual request-local Unix forward was observed.');
        }
        self::assertSame($before, $this->runtimeDirs(), 'The operation retired its temporary directory and all socket/key artifacts.');
        foreach (array_keys($seen) as $dir) {
            self::assertFalse($this->runtimeProcessExists($dir), 'No local SSH or relay helper may survive this invocation.');
        }

        return $result;
    }

    /** @return array<string,mixed> */
    private function retainedDiagnostic(array $result): array
    {
        $lookup = app(OperationDiagnosticsMcpToolHandlers::class)->read($this->owner, $result['diagnostic_reference']);
        self::assertTrue($lookup['ok']);
        $event = $lookup['events'][0];
        self::assertSame($result['outcome'] === 'unknown' ? 'unknown' : 'failure', $event['outcome']);
        self::assertSame($result['error'], $event['error_code']);
        $stored = DB::table('activity_events')->where('correlation_id', $result['diagnostic_reference'])->value('diagnostic_context');
        self::assertIsString($stored);
        self::assertSame(json_decode($stored, true, flags: JSON_THROW_ON_ERROR), $event['diagnostics']);

        return $event['diagnostics'];
    }

    #[DataProvider('errorTransports')]
    public function test_real_private_result_retains_exact_large_integer(string $transport): void
    {
        $parent = $transport === 'stdio'
            ? $this->parentTarget('password')
            : $this->parentTarget('password', http: 'unix');
        $target = $transport === 'stdio'
            ? app(GenericMcpTargetAdapter::class)->register($this->scenarioFields($parent), $this->owner)
            : $this->httpScenario($parent, true);
        app(GenericMcpTargetAdapter::class)->test($target);

        $effects = $this->eventCount('effect');
        $result = $this->executeObserved($this->owner, $target, 'fixture.fidelity', expectForward: $transport === 'http');
        self::assertTrue($result['ok'], (string) ($result['error'] ?? ''));
        self::assertIsString(json_encode($result, JSON_THROW_ON_ERROR));
        self::assertSame('completed', $result['outcome']);
        self::assertFalse($result['projection']['complete']);
        self::assertTrue($result['projection']['numeric_values_as_strings']);
        self::assertTrue($result['projection']['exact_json_available']);
        self::assertArrayNotHasKey('json_inspection_incomplete', $result['projection']);
        $data = $result['result']->structuredContent;
        self::assertSame('9223372036854775809', $data->quantity);
        self::assertSame('1'.str_repeat('0', 400), $data->overflow);
        self::assertSame(42, $data->ordinary);
        self::assertSame(hash('sha256', str_repeat("line\n", 1_000_000)), hash('sha256', $data->text));
        self::assertSame('{}', json_encode($data->emptyObject, JSON_THROW_ON_ERROR));
        self::assertSame([], $data->emptyList);
        self::assertLessThan((int) config('generic_mcp.response_max_bytes'), strlen($result['result_json']));
        self::assertStringContainsString('"quantity": 9223372036854775809', $result['result_json']);
        $original = json_decode($result['result_json'], false, 64, JSON_THROW_ON_ERROR);
        self::assertSame(hash('sha256', $data->text), hash('sha256', $original->structuredContent->text));
        self::assertTrue(is_infinite($original->structuredContent->overflow));
        self::assertSame($effects + 1, $this->eventCount('effect'));

        // The peer's native Python integer is exact. Verify the original
        // input number survived the actual registered transport and the
        // return projection; a rounded JSON float cannot pass this echo.
        $echo = $this->executeObserved($this->owner, $target, 'fixture.echo',
            '{"quantity":9223372036854775809,"emptyObject":{},"emptyList":[]}', expectForward: $transport === 'http');
        self::assertTrue($echo['ok'], json_encode($echo, JSON_THROW_ON_ERROR));
        self::assertSame('9223372036854775809', $echo['result']->structuredContent->arguments->quantity);
        self::assertSame('{"quantity":"9223372036854775809","emptyObject":{},"emptyList":[]}',
            json_encode($echo['result']->structuredContent->arguments, JSON_THROW_ON_ERROR));
        self::assertTrue($echo['projection']['exact_json_available']);
        self::assertStringContainsString('"quantity": 9223372036854775809', $echo['result_json']);
        self::assertSame($effects + 2, $this->eventCount('effect'));
    }

    #[DataProvider('errorTransports')]
    public function test_real_private_rpc_error_preserves_numeric_diagnostics(string $transport): void
    {
        $parent = $transport === 'stdio'
            ? $this->parentTarget('password')
            : $this->parentTarget('password', http: 'unix');
        $target = $transport === 'stdio'
            ? app(GenericMcpTargetAdapter::class)->register($this->scenarioFields($parent), $this->owner)
            : $this->httpScenario($parent, true);
        app(GenericMcpTargetAdapter::class)->test($target);

        $effects = $this->eventCount('effect');
        $secret = $transport === 'http' ? 'private-fixture-token' : $this->env('SSH_FIXTURE_PASSWORD');
        $result = $this->executeObserved($this->owner, $target, 'fixture.rpc_error',
            json_encode(['echo' => $secret], JSON_THROW_ON_ERROR), expectForward: $transport === 'http');
        self::assertFalse($result['ok']);
        self::assertSame('downstream_rpc_error', $result['error']);
        self::assertSame('unknown', $result['outcome']);
        self::assertFalse($result['retry_safe']);
        self::assertSame($effects + 1, $this->eventCount('effect'));
        $diagnostic = $this->retainedDiagnostic($result);
        self::assertSame(-32000, $diagnostic['source_error_code']);
        self::assertSame(['numeric_values_as_strings' => true], $diagnostic['rpc_error_json_projection']);
        self::assertSame(['quantity' => '9223372036854775809', 'ordinary' => 42, 'echo' => '[redacted]'],
            $diagnostic['source_error_details']);
        self::assertSame($diagnostic['source_error_details'], $result['diagnostics']['source_error_details']);
        self::assertStringNotContainsString($secret, json_encode($result, JSON_THROW_ON_ERROR));
    }

    #[DataProvider('errorTransports')]
    public function test_private_error_redacts_known_secrets_before_truncation_and_activity(string $transport): void
    {
        config()->set('activity.diagnostic_details_max_bytes', 1024);
        // Only fixture login material; deliberately exercise characters
        // whose representation changes during diagnostic JSON serialization.
        $secret = $transport === 'stdio' ? 'fixture"escaped\\passphrase-tail' : $this->env('SSH_FIXTURE_PASSWORD');
        $bearer = $transport === 'http' ? 'private-fixture-token' : null;
        $parent = $transport === 'stdio'
            ? $this->parentTarget('encrypted', keyPassphrase: $secret)
            : $this->parentTarget('password', http: 'unix');
        $target = $transport === 'stdio'
            ? app(GenericMcpTargetAdapter::class)->register($this->scenarioFields($parent), $this->owner)
            : $this->httpScenario($parent, true);
        app(GenericMcpTargetAdapter::class)->test($target);

        $first = 'Useful diagnostic context '.$secret.($bearer === null ? '' : ' '.$bearer);
        $secondPrefix = str_repeat('x', 1018 - strlen(json_encode([$first], JSON_THROW_ON_ERROR)));
        $texts = [$first, $secondPrefix.$secret.' end of original diagnostic '.str_repeat('z', 128)];
        // Independently construct the expected safe evidence BEFORE the
        // configured 1 KiB boundary; the old order leaked an encoded or
        // partial unlabeled credential into the retained excerpt.
        $safeTexts = array_map(static fn (string $text): string => str_replace(
            $bearer === null ? [$secret] : [$secret, $bearer], '[redacted]', $text), $texts);
        $expected = OperationDiagnostics::safeContext(['source_error_details' => $safeTexts]);
        self::assertTrue($expected['source_error_details_truncated']);
        $effects = $this->eventCount('effect');
        $result = $this->executeObserved($this->owner, $target, 'fixture.error',
            json_encode(['texts' => $texts], JSON_THROW_ON_ERROR), expectForward: $transport === 'http');
        self::assertSame('unknown', $result['outcome']);
        self::assertFalse($result['retry_safe']);
        self::assertSame('downstream_tool_error', $result['error']);
        self::assertSame($effects + 1, $this->eventCount('effect'));
        self::assertSame($safeTexts, array_map(static fn ($block) => $block->text, $result['result']->content));
        $diagnostic = $this->retainedDiagnostic($result);
        self::assertSame($expected['source_error_details_excerpt'], $diagnostic['source_error_details_excerpt']);
        self::assertTrue($diagnostic['source_error_details_truncated']);
        self::assertStringContainsString('Useful diagnostic context [redacted]', $diagnostic['source_error_details_excerpt']);
        self::assertTrue($diagnostic['effect_unconfirmed']);
        self::assertFalse($diagnostic['retry_safe']);
    }

    public static function errorTransports(): array
    {
        return [['stdio'], ['http']];
    }

    #[DataProvider('launchFailures')]
    public function test_real_pre_dispatch_failure_has_truthful_stage_and_no_effect(string $scenario, string $expected): void
    {
        $parent = $this->parentTarget('password', loginSecret: $scenario === 'login' ? 'invalid-disposable-login' : null);
        $fields = $this->scenarioFields($parent, $scenario === 'application' ? 'permission-exit' : 'stdio');
        if ($scenario === 'launcher') {
            $fields['mcp_executable'] = '/nonexistent-private-mcp-fixture-launcher';
        } elseif ($scenario === 'subsystem') {
            $fields['mcp_transport'] = 'ssh_subsystem';
            $fields['mcp_subsystem'] = 'nonexistent-fixture-subsystem';
        }
        $target = app(GenericMcpTargetAdapter::class)->register($fields, $this->owner);
        // Model an earlier verified service that is no longer usable. The
        // real operation must independently establish login and discovery.
        $target->forceFill(['connection_state' => 'connected'])->save();
        $effects = $this->eventCount('effect');
        $log = $this->env('SSH_FIXTURE_LOG_MODERN');
        clearstatcache(true, $log);
        $offset = (int) filesize($log);
        $result = $this->executeObserved($this->owner, $target, 'fixture.echo');
        self::assertSame($expected, $result['error'], json_encode($result));
        self::assertSame('not_executed', $result['outcome']);
        self::assertTrue($result['retry_safe']);
        self::assertSame($effects, $this->eventCount('effect'));
        $diag = $this->retainedDiagnostic($result);
        self::assertSame('stdio_transport', $diag['failure_stage']);
        self::assertFalse($diag['native_ssh_channel_observed']);
        if ($scenario === 'application') {
            self::assertGreaterThan(0, $diag['native_ssh_stderr_bytes']);
            self::assertStringNotContainsString('Permission denied', json_encode($diag, JSON_THROW_ON_ERROR));
            self::assertStringContainsString('Accepted password', (string) file_get_contents($log, false, null, $offset));
        }
    }

    public static function launchFailures(): array
    {
        return [
            'rejected login' => ['login', 'authentication_failed'],
            'missing subsystem' => ['subsystem', 'native_ssh_subsystem_unavailable'],
            'missing executable' => ['launcher', 'native_ssh_channel_closed'],
            'authenticated application stderr' => ['application', 'native_ssh_channel_closed'],
        ];
    }

    public function test_real_lost_acknowledgement_is_one_effect_without_replay_and_fresh_recovery(): void
    {
        $parent = $this->parentTarget('password');
        $target = app(GenericMcpTargetAdapter::class)->register($this->scenarioFields($parent), $this->owner);
        app(GenericMcpTargetAdapter::class)->test($target);
        $effects = $this->eventCount('effect');
        $result = $this->executeObserved($this->owner, $target, 'fixture.lose_ack');
        self::assertSame('native_ssh_channel_closed', $result['error'], json_encode($result));
        self::assertSame('unknown', $result['outcome']);
        self::assertFalse($result['retry_safe']);
        self::assertSame($effects + 1, $this->eventCount('effect'));
        $diagnostic = $this->retainedDiagnostic($result);
        self::assertSame('stdio_transport', $diagnostic['failure_stage']);
        self::assertTrue($diagnostic['native_ssh_channel_observed']);
        self::assertTrue($diagnostic['effect_unconfirmed']);
        self::assertFalse($diagnostic['retry_safe']);
        self::assertTrue($this->executeObserved($this->owner, $target, 'fixture.echo')['ok']);
        self::assertSame($effects + 2, $this->eventCount('effect'));
    }

    #[DataProvider('errorTransports')]
    public function test_actual_deadline_retires_process_and_forward_after_single_effect(string $transport): void
    {
        $parent = $this->parentTarget('password', http: $transport === 'http' ? 'unix' : null);
        $target = $transport === 'http' ? $this->httpScenario($parent, false)
            : app(GenericMcpTargetAdapter::class)->register($this->scenarioFields($parent), $this->owner);
        app(GenericMcpTargetAdapter::class)->test($target);
        $effects = $this->eventCount('effect');
        config()->set('generic_mcp.operation_timeout_seconds', 4);
        $started = hrtime(true);
        $result = $this->executeObserved($this->owner, $target, 'fixture.wait', expectForward: $transport === 'http');
        $elapsed = (hrtime(true) - $started) / 1000000000;
        self::assertGreaterThanOrEqual(3.0, $elapsed);
        self::assertLessThan(10.0, $elapsed, 'The configured deadline must end the local operation before the peer replies.');
        self::assertSame('unknown', $result['outcome'], json_encode($result));
        self::assertFalse($result['retry_safe']);
        self::assertSame($effects + 1, $this->eventCount('effect'));
        $diag = $this->retainedDiagnostic($result);
        self::assertSame($transport === 'http' ? 'request_timeout' : 'stdio_transport', $diag['failure_stage']);
        self::assertTrue($diag['effect_unconfirmed']);
        config()->set('generic_mcp.operation_timeout_seconds', 30);
        self::assertTrue($this->executeObserved($this->owner, $target, 'fixture.echo', expectForward: $transport === 'http')['ok']);
        self::assertSame($effects + 2, $this->eventCount('effect'));
    }

    public function test_real_oversize_stdio_response_retires_channel_without_replaying_effect(): void
    {
        $parent = $this->parentTarget('password');
        $target = app(GenericMcpTargetAdapter::class)->register($this->scenarioFields($parent), $this->owner);
        app(GenericMcpTargetAdapter::class)->test($target);
        $effects = $this->eventCount('effect');
        config()->set('generic_mcp.response_max_bytes', 4096);
        $result = $this->executeObserved($this->owner, $target, 'fixture.echo', json_encode(['data' => str_repeat('x', 16384)], JSON_THROW_ON_ERROR));
        self::assertSame('response_too_large', $result['error']);
        self::assertSame('unknown', $result['outcome']);
        self::assertFalse($result['retry_safe']);
        self::assertSame($effects + 1, $this->eventCount('effect'));
        self::assertSame('stdio_response', $this->retainedDiagnostic($result)['failure_stage']);
        self::assertTrue($this->executeObserved($this->owner, $target, 'fixture.echo')['ok']);
        self::assertSame($effects + 2, $this->eventCount('effect'));
    }

    #[DataProvider('revocations')]
    public function test_live_catalog_cannot_authorize_a_tool_after_binding_or_grant_revocation(string $revocation): void
    {
        $parent = $this->parentTarget('password');
        $fields = $this->scenarioFields($parent);
        $adapter = app(GenericMcpTargetAdapter::class);
        $target = $adapter->register($fields, $this->owner);
        $adapter->test($target);
        $actor = app(UserAccessManager::class)->create([
            'name' => 'Fixture consumer', 'email' => 'fixture-consumer@example.test', 'password' => 'FixtureConsumer!234',
            'role' => 'operator', 'target_scope_mode' => 'all', 'access_enabled' => true,
        ], ['ssh.command.run'], true, true);
        $catalogs = $this->eventCount('catalog');
        $effects = $this->eventCount('effect');
        $revoked = false;
        $result = $this->executeObserved($actor, $target, 'fixture.echo', onGuard: function () use ($parent, $target, $actor, $revocation, $catalogs, &$revoked): void {
            if ($revoked || $this->eventCount('catalog') === $catalogs) {
                return;
            }
            $revoked = true;
            if ($revocation === 'binding') {
                DB::table('targets')->where('id', $parent->getKey())->increment('transport_revision');
            } else {
                DB::table('user_target_permission_denials')->insert([
                    'user_id' => $actor->getKey(), 'target_record_id' => $target->getKey(),
                    'permission' => GatewayPermission::GenericMcpExecute->value,
                ]);
            }
        });
        self::assertTrue($revoked, 'The revocation occurred after the independent peer observed the live catalog.');
        self::assertSame('not_executed', $result['outcome'], json_encode($result));
        self::assertTrue($result['retry_safe']);
        self::assertSame($revocation === 'binding' ? 'private_mcp_binding_changed' : 'forbidden', $result['error']);
        self::assertSame($effects, $this->eventCount('effect'));
        $diagnostic = $this->retainedDiagnostic($result);
        self::assertSame($revocation === 'binding' ? 'private_mcp_binding' : 'admission', $diagnostic['failure_stage']);
        self::assertTrue($diagnostic['request_not_sent']);
        if ($revocation === 'binding') {
            $this->actingAs($this->owner);
            $adapter->updateConfiguration($target, [...$fields, 'configuration_revision' => $adapter->configurationRevision($target)], actor: $this->owner);
            $adapter->test($target);
        } else {
            DB::table('user_target_permission_denials')->where('user_id', $actor->getKey())
                ->where('target_record_id', $target->getKey())->where('permission', GatewayPermission::GenericMcpExecute->value)->delete();
        }
        self::assertTrue($this->executeObserved($actor, $target, 'fixture.echo')['ok']);
        self::assertSame($effects + 1, $this->eventCount('effect'));
    }

    public static function revocations(): array
    {
        return [['binding'], ['grant']];
    }

    public function test_failed_selected_relay_never_attempts_the_available_direct_endpoint(): void
    {
        // Own an unused, non-listening port so the selected SOCKS connection
        // fails without changing or stopping the shared fixture Relay.
        $reservation = stream_socket_server('tcp://127.0.0.1:0', $errno, $error, STREAM_SERVER_BIND);
        self::assertIsResource($reservation);
        try {
            $address = stream_socket_get_name($reservation, false);
            self::assertIsString($address);
            $port = (int) substr(strrchr($address, ':'), 1);
            $parent = $this->parentTarget('password', 'relay', relayPort: $port);
            $target = app(GenericMcpTargetAdapter::class)->register($this->scenarioFields($parent), $this->owner);
            $target->forceFill(['connection_state' => 'connected'])->save();
            $effects = $this->eventCount('effect');
            $log = $this->env('SSH_FIXTURE_LOG_MODERN');
            clearstatcache(true, $log);
            $offset = (int) filesize($log);
            $result = $this->executeObserved($this->owner, $target, 'fixture.echo', expectProcess: false);
            self::assertSame('relay_unavailable', $result['error'], json_encode($result));
            self::assertSame('not_executed', $result['outcome']);
            self::assertSame($effects, $this->eventCount('effect'));
            self::assertSame('', (string) file_get_contents($log, false, null, $offset), 'No direct SSH connection was attempted.');
            self::assertSame('stdio_transport', $this->retainedDiagnostic($result)['failure_stage']);
        } finally {
            fclose($reservation);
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
            self::assertFalse($failure->diagnostics['native_ssh_channel_observed']);
            self::assertSame('stdio_transport', $failure->diagnostics['failure_stage']);
        }
        usleep(100000);
        self::assertDoesNotMatchRegularExpression('/(?:Accepted|Failed) (?:password|publickey)|authentication failure/i',
            (string) file_get_contents($log, false, null, $offset));
    }
}
