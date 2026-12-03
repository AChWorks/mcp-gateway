<?php

namespace Tests\Feature\Mcp;

use App\Application\Access\AccessControl;
use App\Application\Access\UserAccessManager;
use App\Application\Targets\GenericMcpOperations;
use App\Application\Targets\SshTargetRegistration;
use App\Application\Targets\TargetConnectorFailure;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetAdapter;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetConfig;
use App\Infrastructure\Connectors\GenericMcp\PrivateMcpBinding;
use App\Infrastructure\Connectors\GenericMcp\PrivateMcpService;
use App\Infrastructure\Connectors\SshDirect\SshTargetVault;
use App\Infrastructure\Mcp\OutboundMcpConnection;
use App\Infrastructure\Mcp\OutboundMcpFailure;
use App\Infrastructure\Mcp\OutboundMcpTransport;
use App\Models\User;
use App\Support\OperationDiagnostics;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

final class PrivateMcpBindingTest extends TestCase
{
    use RefreshDatabase;

    private function owner(): User
    {
        return User::query()->create(['name' => 'Fixture owner', 'email' => Str::random(12).'@example.test',
            'password' => 'Test-only-password-123!', 'role' => 'owner', 'target_scope_mode' => 'all',
            'access_enabled' => true, 'ai_access_enabled' => true]);
    }

    private function parent(): Target
    {
        $pin = 'ssh-ed25519 '.base64_encode(pack('N', 11).'ssh-ed25519'.pack('N', 32).str_repeat("\x33", 32));
        $target = app(SshTargetRegistration::class)->register('parent', 'Parent SSH', 'fixture.example.test', 22,
            'fixture', $pin, 'password', 'fixture-password', null);
        $target->forceFill(['connection_state' => 'connected'])->save();

        return $target;
    }

    /** @return array<string,mixed> */
    private function fields(): array
    {
        return ['target_id' => 'private-service', 'display_name' => 'Private service',
            'mcp_transport' => 'ssh_stdio', 'mcp_ssh_target' => 'parent',
            'mcp_executable' => '/opt/fixture', 'mcp_arguments' => "literal argument\n  leading spaces  \n", 'mcp_working_directory' => '/opt'];
    }

    public function test_explicit_delegation_is_bound_to_exact_existing_parent_and_does_not_grant_shell(): void
    {
        $owner = $this->owner();
        $parent = $this->parent();
        $adapter = app(GenericMcpTargetAdapter::class);
        $consumer = app(UserAccessManager::class)->create([
            'name' => 'MCP operator', 'email' => 'operator@example.test', 'password' => 'FixturePassword!234',
            'role' => 'operator', 'target_scope_mode' => 'all', 'access_enabled' => true,
        ], ['ssh.command.run', 'ssh.file.read', 'ssh.file.write'], true, true);

        try {
            $adapter->register($this->fields(), $consumer);
            self::fail('Consumer delegated an SSH login without shell/configure authority.');
        } catch (TargetConnectorFailure $exception) {
            self::assertSame('private_mcp_parent_not_admitted', $exception->reason);
        }
        self::assertSame(1, Target::query()->count());
        self::assertTrue(app(PrivateMcpBinding::class)->eligibleTargets($owner)->contains($parent));
        self::assertTrue(app(PrivateMcpBinding::class)->eligibleTargets($consumer)->isEmpty());

        $child = $adapter->register($this->fields(), $owner);
        $configuration = GenericMcpTargetConfig::forTarget($child);
        self::assertNotNull($configuration);
        self::assertSame((string) $parent->getKey(), $configuration->ssh_target_record_id);
        self::assertSame(['literal argument', '  leading spaces  '], $configuration->service()->arguments);
        self::assertStringNotContainsString('literal argument', $configuration->getRawOriginal('private_service'));
        self::assertStringNotContainsString('literal argument', $configuration->toJson());
        self::assertNull(GenericMcpTargetConfig::credential($child));
        self::assertSame($configuration->ssh_binding, app(PrivateMcpBinding::class)->current($configuration)->fingerprint());
        self::assertFalse(app(AccessControl::class)->allows($consumer, GatewayPermission::SshCommandRun, $parent));

        // Credential/route replacement must not silently move delegated authority.
        $child->forceFill(['connection_state' => 'connected'])->save();
        DB::table('targets')->where('id', $parent->getKey())->increment('transport_revision');
        $result = app(GenericMcpOperations::class)->catalog($owner, $child->target_id);
        self::assertSame('not_executed', $result['outcome']);
        self::assertSame('private_mcp_binding_changed', $result['error']);
    }

    public function test_private_parent_eligibility_requires_target_owned_ssh_credential(): void
    {
        $owner = $this->owner();
        $other = app(UserAccessManager::class)->create([
            'name' => 'Other fixture user', 'email' => 'other@example.test', 'password' => 'FixturePassword!234',
            'role' => 'viewer', 'target_scope_mode' => 'all', 'access_enabled' => true,
        ], []);
        $parent = $this->parent();
        $credential = $parent->credentials()->targetOwned()->sole();
        TargetCredential::query()->create([
            'target_record_id' => $parent->id, 'connector_type' => 'ssh_direct',
            'purpose' => SshTargetVault::PURPOSE, 'owner_user_id' => $other->id,
            'encrypted_payload' => 'synthetic-personal-material',
        ]);
        $binding = app(PrivateMcpBinding::class);
        self::assertTrue($binding->eligibleTargets($owner)->contains($parent));
        self::assertTrue($binding->eligibleTargets($other)->isEmpty());
        self::assertSame($credential->id, DB::transaction(fn () => $binding->enroll($owner, $parent->target_id))->credential->id);
        $credential->delete();
        self::assertFalse($binding->eligibleTargets($owner)->contains($parent));
        $this->expectException(OutboundMcpFailure::class);
        DB::transaction(fn () => $binding->enroll($owner, $parent->target_id));
    }

    public function test_paused_disconnected_and_deleted_parent_never_admit_an_operation(): void
    {
        $owner = $this->owner();
        $parent = $this->parent();
        $child = app(GenericMcpTargetAdapter::class)->register($this->fields(), $owner);
        $child->forceFill(['connection_state' => 'connected'])->save();
        $ops = app(GenericMcpOperations::class);

        $parent->forceFill(['operations_paused' => true])->save();
        self::assertSame('private_mcp_parent_paused', $ops->catalog($owner, $child->target_id)['error']);
        $parent->forceFill(['operations_paused' => false, 'connection_state' => 'disconnected'])->save();
        self::assertSame('private_mcp_parent_disconnected', $ops->catalog($owner, $child->target_id)['error']);
        $parent->delete();
        self::assertNull(GenericMcpTargetConfig::forTarget($child)?->ssh_target_record_id);
        self::assertSame('private_mcp_binding_unavailable', $ops->catalog($owner, $child->target_id)['error']);
    }

    public function test_private_service_admin_registration_retains_approved_literal_arguments_without_exposing_them_to_viewers(): void
    {
        $owner = $this->owner();
        $this->parent();
        $this->actingAs($owner);
        $this->get('/admin/targets/create?connector_type=generic_mcp')->assertOk()
            ->assertSee('SSH — Native stdio')->assertSee('Parent SSH');
        $fields = [...$this->fields(), 'connector_type' => 'generic_mcp', 'current_password' => 'Test-only-password-123!'];
        $this->post('/admin/targets', $fields)->assertAdminRedirect('/admin/targets/private-service');
        $configuration = GenericMcpTargetConfig::query()->sole();
        self::assertSame(['literal argument', '  leading spaces  '], $configuration->service()->arguments);
        $this->get('/admin/targets/private-service')->assertOk()->assertDontSee('literal argument');
    }

    public function test_connection_error_text_is_redacted_before_diagnostic_serialization_and_truncation(): void
    {
        config()->set('activity.diagnostic_details_max_bytes', 1024);
        $secret = 'synthetic"ssh\\credential-tail';
        $bearer = 'fixture-http-bearer';
        foreach ([null, 'Bearer '.$bearer] as $authorization) {
            $connection = new OutboundMcpConnection('fixture', $authorization, 'fixture',
                extraSecrets: [$secret]);
            $first = 'Useful diagnostic '.$secret.($authorization === null ? '' : ' '.$bearer);
            $text = [$first, str_repeat('x', 1018 - strlen(json_encode([$first], JSON_THROW_ON_ERROR))).$secret.str_repeat('z', 128)];
            $safe = array_map(static fn (string $value): string => str_replace([$secret, $bearer], '[redacted]', $value), $text);
            $expected = OperationDiagnostics::safeContext(['source_error_details' => $safe]);
            self::assertTrue($expected['source_error_details_truncated']);
            // Demonstrate why redacting the already-normalized excerpt
            // does not provide the same credential custody guarantee.
            self::assertNotSame($expected, $connection->redactSecrets(OperationDiagnostics::safeContext(['source_error_details' => $text])));
            $wire = ['isError' => true, 'content' => array_map(static fn (string $value): object => (object) ['type' => 'text', 'text' => $value], $text)];
            self::assertSame($expected, app(OutboundMcpTransport::class)->toolErrorEvidence($wire, $connection));
        }
    }

    public function test_optional_native_runtime_failure_preserves_private_ssh_stage(): void
    {
        $owner = $this->owner();
        $this->parent();
        $child = app(GenericMcpTargetAdapter::class)->register($this->fields(), $owner);
        $child->forceFill(['connection_state' => 'connected'])->save();
        config()->set('generic_mcp.openssh_binary', '/nonexistent-fixture-openssh');
        $result = app(GenericMcpOperations::class)->catalog($owner, $child->target_id);
        self::assertSame('native_ssh_unavailable', $result['error']);
        self::assertSame('not_executed', $result['outcome']);
        self::assertSame('private_mcp_ssh', $result['diagnostics']['failure_stage']);
        self::assertTrue($result['diagnostics']['request_not_sent']);
    }

    public function test_independent_relay_is_rejected_for_a_private_service(): void
    {
        $owner = $this->owner();
        $this->parent();
        $this->expectException(TargetConnectorFailure::class);
        app(GenericMcpTargetAdapter::class)->register([...$this->fields(), 'connection_relay_id' => 'another-relay'], $owner);
    }

    #[DataProvider('invalidEndpoints')]
    public function test_private_tcp_scope_does_not_admit_unregistered_remote_destinations(string $url): void
    {
        $this->expectException(InvalidArgumentException::class);
        PrivateMcpService::http($url, null);
    }

    public static function invalidEndpoints(): array
    {
        return [['http://10.0.0.1:1234/mcp'], ['http://example.test/mcp'], ['file:///etc/passwd'],
            ['http://localhost/mcp?x=1'], ['http://user:pass@127.0.0.1/mcp'], ['http://localhost/a/../mcp']];
    }

    public function test_private_service_preserves_literal_argv_and_registered_http_authority(): void
    {
        $service = PrivateMcpService::stdio('/usr/bin/fixture', ['a b', "a'b", '$HOME', '', '  '], '/tmp/fixture cwd');
        self::assertSame($service->toArray(), PrivateMcpService::fromArray($service->toArray())->toArray());
        self::assertSame("CDPATH= cd '/tmp/fixture cwd' && exec '/usr/bin/fixture' 'a b' 'a'\"'\"'b' '\$HOME' '' '  '", $service->launcher());
        self::assertSame('127.0.0.1:8123', PrivateMcpService::http('http://localhost:8123/mcp', null)->forwardingDestination());
        self::assertSame('[::1]:443', PrivateMcpService::http('https://[::1]/mcp', null)->forwardingDestination());
        self::assertSame('/run/fixture.sock', PrivateMcpService::http('http://fixture.test/mcp', '/run/fixture.sock')->forwardingDestination());
    }
}
