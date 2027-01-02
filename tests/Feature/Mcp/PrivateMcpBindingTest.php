<?php

namespace Tests\Feature\Mcp;

use App\Application\Access\AccessControl;
use App\Application\Access\UserAccessManager;
use App\Application\Targets\GenericMcpOperations;
use App\Application\Targets\SshTargetRegistration;
use App\Application\Targets\TargetCheckEvidence;
use App\Application\Targets\TargetConnectorFailure;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetAdapter;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetConfig;
use App\Infrastructure\Connectors\GenericMcp\PrivateMcpBinding;
use App\Infrastructure\Connectors\GenericMcp\PrivateMcpNativeTransport;
use App\Infrastructure\Connectors\GenericMcp\PrivateMcpService;
use App\Infrastructure\Connectors\SshDirect\SshTargetVault;
use App\Infrastructure\Mcp\OutboundMcpConnection;
use App\Infrastructure\Mcp\OutboundMcpFailure;
use App\Infrastructure\Mcp\OutboundMcpTransport;
use App\Models\User;
use App\Support\OperationDiagnostics;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use Symfony\Component\Process\Process;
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

        TargetCheckEvidence::recordLocked($child->refresh(), 'generic_mcp_catalog');
        $this->actingAs($owner)->get('/admin/targets?check=verified')->assertOk()->assertSee('Private service');
        // Credential/route replacement must not silently move delegated authority.
        $child->forceFill(['connection_state' => 'connected'])->save();
        DB::table('targets')->where('id', $parent->getKey())->increment('transport_revision');
        $this->get('/admin/targets?check=verified')->assertOk()->assertDontSee('Private service');
        $this->get('/admin/targets?check=unavailable')->assertOk()->assertSee('Private service');
        $this->get('/admin/targets/private-service')->assertOk()->assertSee('Historical check: Succeeded')
            ->assertSee('Route unavailable')->assertDontSee('fixture-password');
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

    #[RunInSeparateProcess]
    public function test_restricted_native_runtime_does_not_break_target_pages(): void
    {
        $owner = $this->owner();
        $parent = $this->parent();
        $child = app(GenericMcpTargetAdapter::class)->register($this->fields(), $owner);
        $this->actingAs($owner);
        config()->set('generic_mcp.openssh_binary', '/usr/bin/ssh');

        self::assertTrue(function_exists('proc_open'));
        self::assertTrue(function_exists('proc_terminate'));
        self::assertNotFalse(ini_set('open_basedir', base_path().PATH_SEPARATOR.sys_get_temp_dir()));

        $this->get('/admin/targets/create?connector_type=generic_mcp')->assertOk()
            ->assertSee('The optional native OpenSSH transport is not available');
        $this->get('/admin/targets/create?connector_type=ssh_direct')->assertOk();
        $this->get('/admin/targets/'.$parent->target_id)->assertOk();
        $this->get('/admin/targets/'.$parent->target_id.'/edit')->assertOk();
        $this->get('/admin/targets/'.$child->target_id)->assertOk()
            ->assertSee('native_ssh_unavailable');
        $this->get('/admin/targets/'.$child->target_id.'/edit')->assertOk()
            ->assertSee('The optional native OpenSSH transport is not available');
        $child->forceFill(['connection_state' => 'connected'])->save();
        $result = app(GenericMcpOperations::class)->catalog($owner, $child->target_id);
        self::assertSame('native_ssh_unavailable', $result['error']);
        self::assertSame('not_executed', $result['outcome']);
        self::assertTrue($result['diagnostics']['request_not_sent']);
        self::assertStringContainsString('open_basedir', $result['diagnostics']['source_error_details']['native_runtime']);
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
        self::assertStringContainsString('GATEWAY_MCP_OPENSSH_BINARY', $result['diagnostics']['source_error_details']['native_runtime']);
    }

    public function test_native_readiness_preserves_the_existing_file_requirements(): void
    {
        // An executable fixture is sufficient for this preflight; real SSH
        // execution is independently exercised by SshPrivateMcpFixtureTest.
        $file = tempnam(sys_get_temp_dir(), 'native-mcp-probe-');
        self::assertNotFalse($file);
        try {
            config()->set('generic_mcp.openssh_binary', $file);
            chmod($file, 0600);
            self::assertStringContainsString('OpenSSH executable', (string) PrivateMcpNativeTransport::availabilityProblem());
            chmod($file, 0700);
            self::assertNull(PrivateMcpNativeTransport::availabilityProblem());
            self::assertTrue(PrivateMcpNativeTransport::available());
            config()->set('generic_mcp.openssh_binary', basename($file));
            self::assertFalse(PrivateMcpNativeTransport::available());
        } finally {
            unlink($file);
        }
    }

    #[RunInSeparateProcess]
    public function test_php_cli_path_blocked_by_real_open_basedir_is_a_controlled_probe_failure(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'native-mcp-probe-');
        self::assertNotFalse($file);
        try {
            chmod($file, 0700);
            config()->set('generic_mcp.openssh_binary', $file);
            self::assertNull(PrivateMcpNativeTransport::availabilityProblem());
            self::assertNotFalse(ini_set('open_basedir', base_path().PATH_SEPARATOR.sys_get_temp_dir()));
            self::assertStringContainsString('PHP CLI', (string) PrivateMcpNativeTransport::availabilityProblem());
            self::assertFalse(PrivateMcpNativeTransport::available());
        } finally {
            unlink($file);
        }
    }

    public function test_native_helpers_missing_or_restricted_do_not_throw(): void
    {
        $base = base_path();
        $directory = sys_get_temp_dir().'/native-mcp-probe-'.bin2hex(random_bytes(8));
        $helpers = $directory.'/app/Infrastructure/Connectors/SshDirect/Runtime';
        self::assertTrue(mkdir($helpers, 0700, true));
        try {
            $app = $this->app;
            $app->setBasePath($directory);
            config()->set('generic_mcp.openssh_binary', PHP_BINDIR.'/php');
            self::assertStringContainsString('runtime helpers', (string) PrivateMcpNativeTransport::availabilityProblem());
            self::assertNotFalse(file_put_contents($helpers.'/askpass.php', '<?php'));
            self::assertStringContainsString('runtime helpers', (string) PrivateMcpNativeTransport::availabilityProblem());
            self::assertTrue(symlink('/etc/hosts', $helpers.'/proxy.php'));
            self::assertTrue(PrivateMcpNativeTransport::available());
            // Keep the restriction in a child PHP process so the fixture
            // owner can still unlink the blocked symlink during cleanup.
            $this->app->setBasePath($base);
            $script = <<<'PHP'
                require 'vendor/autoload.php';
                $app = require 'bootstrap/app.php';
                $app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
                $app->setBasePath($argv[1]);
                config()->set('generic_mcp.openssh_binary', PHP_BINDIR.'/php');
                if (ini_set('open_basedir', $argv[2]) === false) {
                    exit(1);
                }
                echo App\Infrastructure\Connectors\GenericMcp\PrivateMcpNativeTransport::availabilityProblem();
                PHP;
            $allowed = implode(PATH_SEPARATOR, [
                $base, sys_get_temp_dir(), PHP_BINDIR.'/php', (string) realpath(PHP_BINDIR.'/php'),
            ]);
            $process = new Process([PHP_BINARY, '-r', $script, '--', $directory, $allowed], $base);
            $process->mustRun();
            self::assertStringContainsString('runtime helpers', $process->getOutput());
        } finally {
            $this->app->setBasePath($base);
            @unlink($helpers.'/proxy.php');
            @unlink($helpers.'/askpass.php');
            for ($path = $helpers; $path !== dirname($directory); $path = dirname($path)) {
                @rmdir($path);
            }
        }
    }

    public function test_disabled_native_process_and_socket_functions_are_reported_before_dispatch(): void
    {
        // PHP 8 removes disabled functions at startup. Use an actual child
        // interpreter rather than mocking the availability probe.
        $script = <<<'PHP'
            putenv('APP_ENV=testing');
            putenv('COLUMNS');
            putenv('LINES');
            // Exercise both unset dimensions and an explicit operator value.
            if ($argv[1] === 'proc_close,stream_socket_accept') {
                putenv('COLUMNS=117');
            }
            $_ENV['APP_ENV'] = $_SERVER['APP_ENV'] = 'testing';
            require 'vendor/autoload.php';
            $app = require 'bootstrap/app.php';
            $app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
            config()->set([
                'database.default' => 'sqlite',
                'database.connections.sqlite.database' => ':memory:',
                'database.connections.sqlite.url' => null,
                'session.driver' => 'array',
                'cache.default' => 'array',
                'app.key' => 'base64:a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=',
                'hashing.bcrypt.rounds' => 4,
                'generic_mcp.openssh_binary' => PHP_BINDIR.'/php',
            ]);
            $native = App\Infrastructure\Connectors\GenericMcp\PrivateMcpNativeTransport::class;
            $functions = explode(',', $argv[1]);
            $missing = array_values(array_filter($functions, static fn ($function) => ! function_exists($function)));
            $problem = $native::availabilityProblem();
            if ($argv[1] === 'posix_mkfifo') {
                echo json_encode(['missing' => $missing, 'problem' => $problem, 'available' => $native::available()], JSON_THROW_ON_ERROR);
                exit(0);
            }

            $artisan = Illuminate\Support\Facades\Artisan::class;
            if ($artisan::call('migrate', ['--force' => true]) !== 0) {
                throw new RuntimeException('Disposable migration failed.');
            }
            $owner = App\Models\User::query()->create(['name' => 'Native capability fixture',
                'email' => 'native-capability@example.test', 'password' => 'Fixture-only-password-123!',
                'role' => 'owner', 'target_scope_mode' => 'all', 'access_enabled' => true, 'ai_access_enabled' => true]);
            // Explicit fixture web authority also permits running the
            // same probe under PHP-FPM, where CLI-local admission is absent.
            Illuminate\Support\Facades\Auth::guard('web')->setUser($owner);
            request()->setUserResolver(static fn () => $owner);
            request()->attributes->set(App\Application\Access\VerifiedExecutionContext::REQUEST_ATTRIBUTE,
                App\Application\Access\VerifiedExecutionContext::human($owner));
            $pin = 'ssh-ed25519 '.base64_encode(pack('N', 11).'ssh-ed25519'.pack('N', 32).str_repeat('3', 32));
            $parent = app(App\Application\Targets\SshTargetRegistration::class)->register(
                'parent', 'Parent SSH', 'fixture.example.test', 22, 'fixture', $pin, 'password', 'fixture-password', null);
            $parent->forceFill(['connection_state' => 'connected'])->save();
            $child = app(App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetAdapter::class)->register([
                'target_id' => 'private-service', 'display_name' => 'Private service', 'mcp_transport' => 'ssh_stdio',
                'mcp_ssh_target' => 'parent', 'mcp_executable' => '/opt/fixture',
            ], $owner);
            $child->forceFill(['connection_state' => 'connected'])->save();
            Illuminate\Support\Facades\Auth::guard('web')->setUser($owner);
            $kernel = $app->make(Illuminate\Contracts\Http\Kernel::class);
            $statuses = [];
            foreach (['/admin/targets/create?connector_type=generic_mcp', '/admin/targets/create?connector_type=ssh_direct',
                '/admin/targets/parent', '/admin/targets/parent/edit', '/admin/targets/private-service',
                '/admin/targets/private-service/edit'] as $path) {
                $request = Illuminate\Http\Request::create($path, 'GET');
                $response = $kernel->handle($request);
                $statuses[] = $response->getStatusCode();
                $kernel->terminate($request, $response);
            }
            $result = app(App\Application\Targets\GenericMcpOperations::class)->catalog($owner, $child->target_id);
            config()->set('database.default', 'mariadb');
            $exit = $artisan::call('gateway:check');
            echo json_encode(['missing' => $missing, 'problem' => $problem, 'available' => $native::available(),
                'statuses' => $statuses, 'error' => $result['error'], 'outcome' => $result['outcome'],
                'stage' => $result['diagnostics']['failure_stage'], 'not_sent' => $result['diagnostics']['request_not_sent'],
                'diagnostic' => $result['diagnostics']['source_error_details']['native_runtime'],
                'health_exit' => $exit, 'health_output' => $artisan::output(),
                'dimensions' => [getenv('COLUMNS'), getenv('LINES')]], JSON_THROW_ON_ERROR);
            PHP;
        // Generate fixture keys in the parent once; every child checks the
        // same valid required baseline without changing any installed host.
        self::assertSame(0, Artisan::call('gateway:oauth-keygen', ['--force' => true]));
        self::assertSame(0, Artisan::call('gateway:bridge-client-keygen', ['--force' => true]));
        $cases = ['proc_open', 'proc_terminate', 'proc_get_status', 'proc_close',
            'stream_socket_server', 'stream_socket_accept', 'stream_select', 'stream_set_blocking',
            'stream_set_timeout', 'proc_close,stream_socket_accept', 'posix_mkfifo'];
        foreach ($cases as $disabled) {
            $process = new Process([PHP_BINARY, '-d', 'disable_functions='.$disabled, '-r', $script, '--', $disabled], base_path());
            $process->mustRun();
            $result = json_decode($process->getOutput(), true, flags: JSON_THROW_ON_ERROR);
            self::assertSame(explode(',', $disabled), $result['missing'], $disabled);
            if ($disabled === 'posix_mkfifo') {
                self::assertNull($result['problem']);
                self::assertTrue($result['available']);

                continue;
            }
            self::assertFalse($result['available'], $disabled);
            self::assertStringContainsString('disable_functions', $result['problem'], $disabled);
            foreach (explode(',', $disabled) as $function) {
                self::assertStringContainsString($function, $result['problem']);
            }
            self::assertSame([200, 200, 200, 200, 200, 200], $result['statuses'], $disabled);
            self::assertSame('native_ssh_unavailable', $result['error'], $disabled);
            self::assertSame('not_executed', $result['outcome'], $disabled);
            self::assertSame('private_mcp_ssh', $result['stage'], $disabled);
            self::assertTrue($result['not_sent'], $disabled);
            self::assertSame($result['problem'], $result['diagnostic'], $disabled);
            self::assertSame(0, $result['health_exit'], $disabled.': '.$result['health_output']);
            self::assertStringContainsString('[INFO] Optional native OpenSSH unavailable', $result['health_output']);
            self::assertStringNotContainsString('[FAIL]', $result['health_output']);
            if ($disabled === 'proc_close') {
                self::assertSame(['80', '50'], $result['dimensions']);
            } elseif ($disabled === 'proc_close,stream_socket_accept') {
                self::assertSame(['117', '50'], $result['dimensions']);
            }
        }
    }

    public function test_gateway_environment_gate_does_not_require_optional_native_transport(): void
    {
        $database = config('database.default');
        try {
            config()->set('database.default', 'mariadb');
            config()->set('generic_mcp.openssh_binary', '/nonexistent-fixture-openssh');
            self::assertSame(0, Artisan::call('gateway:oauth-keygen', ['--force' => true]));
            self::assertSame(0, Artisan::call('gateway:bridge-client-keygen', ['--force' => true]));
            self::assertSame(0, Artisan::call('gateway:check'));
            self::assertStringContainsString('[INFO] Optional native OpenSSH unavailable', Artisan::output());
            self::assertStringNotContainsString('[FAIL]', Artisan::output());
        } finally {
            config()->set('database.default', $database);
        }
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
            ['http://localhost/mcp?x=%broken%'], ['http://localhost/mcp?x=1#fragment'], ['http://user:pass@127.0.0.1/mcp'], ['http://localhost/a/../mcp']];
    }

    public function test_private_service_preserves_literal_argv_and_registered_http_authority(): void
    {
        $service = PrivateMcpService::stdio('/usr/bin/fixture', ['a b', "a'b", '$HOME', '', '  '], '/tmp/fixture cwd');
        self::assertSame($service->toArray(), PrivateMcpService::fromArray($service->toArray())->toArray());
        self::assertSame("CDPATH= cd '/tmp/fixture cwd' && exec '/usr/bin/fixture' 'a b' 'a'\"'\"'b' '\$HOME' '' '  '", $service->launcher());
        $http = PrivateMcpService::http('http://localhost:8123/mcp?tenant=a%2fb&version=1', null);
        self::assertSame('127.0.0.1:8123', $http->forwardingDestination());
        self::assertSame('http://localhost:8123/mcp?tenant=a%2fb&version=1', $http->endpoint);
        self::assertSame($http->toArray(), PrivateMcpService::fromArray($http->toArray())->toArray());
        self::assertSame('[::1]:443', PrivateMcpService::http('https://[::1]/mcp', null)->forwardingDestination());
        self::assertSame('/run/fixture.sock', PrivateMcpService::http('http://fixture.test/mcp', '/run/fixture.sock')->forwardingDestination());
    }
}
