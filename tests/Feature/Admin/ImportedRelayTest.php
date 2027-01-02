<?php

namespace Tests\Feature\Admin;

use App\Application\Access\UserAccessManager;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\Relay\ConnectionRelay;
use App\Infrastructure\Connectors\Relay\ConnectionRelayRoutes;
use App\Infrastructure\Connectors\Relay\RelayEngine;
use App\Infrastructure\Http\OutboundRequestException;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Str;
use Symfony\Component\Process\Process;
use Tests\TestCase;

final class ImportedRelayTest extends TestCase
{
    use RefreshDatabase;

    private const PATH = '/admin/settings/connection-relays';

    private const PASSWORD = 'FixturePassword!42';

    private const CONFIG = 'http://demo:private-value@relay.example:8080#Fixture';

    private RelayEngine $runtime;

    protected function setUp(): void
    {
        parent::setUp();
        $this->runtime = new class extends RelayEngine
        {
            public string $code = 'ok';

            public int $started = 0;

            public int $discards = 0;

            public int $snapshots = 0;

            public int $probes = 0;

            public function stage(string $generation, int $port, string $input, string $hint): array
            {
                $this->started++;

                return ['Code' => $this->code, 'Protocol' => 'http', 'Name' => 'Fixture'];
            }

            public function sync(): bool
            {
                $this->snapshots++;

                return true;
            }

            public function discard(string $generation): void
            {
                $this->discards++;
            }

            public function test(ConnectionRelay $relay): string
            {
                $this->probes++;

                return $this->code;
            }
        };
        $this->app->instance(RelayEngine::class, $this->runtime);
        $this->actingAs($this->user('owner'));
    }

    private function user(string $role): User
    {
        return app(UserAccessManager::class)->create([
            'name' => ucfirst($role), 'email' => Str::random(12).'@example.test', 'password' => self::PASSWORD,
            'role' => $role, 'target_scope_mode' => $role === 'owner' ? 'all' : 'selected', 'access_enabled' => true,
        ], []);
    }

    private function create(): ConnectionRelay
    {
        $this->post(self::PATH.'/import', [
            'current_password' => self::PASSWORD, 'relay_type' => 'auto', 'relay_configuration' => self::CONFIG,
        ])->assertSessionHasNoErrors();

        return ConnectionRelay::query()->sole();
    }

    public function test_private_relay_socket_in_a_deep_installation_keeps_the_working_directory(): void
    {
        $cwd = getcwd();
        $storage = storage_path();
        $deep = $storage.'/framework/testing/'.Str::random(112);
        $dir = $deep.'/framework';
        File::ensureDirectoryExists($dir, 0700);
        $peer = new Process([PHP_BINARY, '-r', <<<'PHP'
umask(0077);
$server = stream_socket_server('unix://relay.sock');
echo "ready\n";
$client = stream_socket_accept($server, 5);
$request = json_decode(fgets($client), true, flags: JSON_THROW_ON_ERROR);
if ($request['Action'] !== 'sync') {
    exit(1);
}
fwrite($client, json_encode(['Code' => 'ok', 'Name' => '', 'Protocol' => ''])."\n");
PHP], $dir);
        try {
            $this->app->useStoragePath($deep);
            $peer->start();
            self::assertTrue($peer->waitUntil(fn ($type, $chunk) => str_contains($chunk, 'ready')));
            $runtime = new RelayEngine;
            self::assertTrue($runtime->sync());
            self::assertSame($cwd, getcwd());
            self::assertSame(0, $peer->wait());
            self::assertFalse($runtime->sync());
            self::assertSame($cwd, getcwd());
        } finally {
            $peer->stop();
            $this->app->useStoragePath($storage);
            File::deleteDirectory($deep);
        }
    }

    public function test_only_verified_owner_can_view_and_replace_original_text(): void
    {
        $relay = $this->create();
        $url = self::PATH.'/'.$relay->id.'/configuration';
        self::assertTrue($relay->enabled);
        self::assertNull($relay->login_private_key_encrypted);
        self::assertStringNotContainsString('private-value', $relay->configuration_encrypted);
        self::assertStringNotContainsString('configuration_encrypted', $relay->toJson());
        $this->get(self::PATH.'?manage='.$relay->id)->assertOk()->assertSee('View and edit configuration')->assertDontSee('private-value')->assertDontSee('Two-command Relay setup');
        $this->post($url, ['current_password' => 'incorrect'])->assertSessionHasErrors('current_password')->assertDontSee('private-value');
        $this->post($url, ['current_password' => self::PASSWORD])->assertOk()->assertSee(self::CONFIG)->assertHeader('Cache-Control', 'no-store, private');
        $this->post(self::PATH.'/'.$relay->id.'/prepare', ['current_password' => self::PASSWORD])->assertNotFound();
        $this->put(self::PATH.'/'.$relay->id, ['current_password' => self::PASSWORD])->assertNotFound();
        foreach (['administrator', 'operator', 'viewer'] as $role) {
            $this->actingAs($this->user($role));
            $this->post($url, ['current_password' => self::PASSWORD])->assertForbidden()->assertDontSee('private-value');
            $this->put($url, ['current_password' => self::PASSWORD])->assertForbidden();
            $this->post(self::PATH.'/import', ['current_password' => self::PASSWORD])->assertForbidden();
        }
        self::assertSame(1, $this->runtime->started);
    }

    public function test_replacement_is_staged_and_fences_only_affected_targets(): void
    {
        $relay = $this->create();
        $target = Target::query()->create(['target_id' => 'bound', 'display_name' => 'Bound', 'connector_type' => 'ssh_direct']);
        DB::table('targets')->where('id', $target->id)->update(['relay_record_id' => $relay->id, 'last_tested_at' => now()]);
        $target->refresh();
        $epoch = $target->transport_revision;
        $routes = app(ConnectionRelayRoutes::class);
        $before = $routes->httpRouteForTarget($target);
        self::assertNotNull($before->password());
        $url = self::PATH.'/'.$relay->id.'/configuration';
        $input = ['current_password' => self::PASSWORD, 'relay_revision' => 1, 'relay_type' => 'auto', 'relay_configuration' => self::CONFIG.'-new'];
        $this->put($url, ['relay_configuration' => self::CONFIG] + $input)->assertSessionHasNoErrors();
        self::assertSame(1, $this->runtime->started);
        self::assertSame($epoch, $target->fresh()->transport_revision);
        $this->runtime->code = 'tls';
        $this->put($url, ['current_password' => 'incorrect'] + $input)
            ->assertSessionHasErrors('current_password')->assertDontSee('private-value');
        $this->put($url, ['display_name' => 'Edited', 'relay_type' => 'http'] + $input)
            ->assertStatus(422)->assertHeader('Cache-Control', 'no-store, private')
            ->assertSee('The TLS probe through the Relay failed')->assertSee($input['relay_configuration'])
            ->assertSee('data-admin-restored-draft')->assertSee('value="Edited"', false)->assertSee('value="http" selected', false)
            ->assertDontSee(self::PASSWORD)->assertSessionMissing('_old_input.relay_configuration');
        $this->get(self::PATH)->assertDontSee('private-value');
        self::assertSame(self::CONFIG, RelayEngine::open($relay->refresh()));
        self::assertSame($before->password(), $routes->httpRouteForTarget($target)->password());
        $this->runtime->code = 'ok';
        $this->put($url, $input)->assertSessionHasNoErrors();
        self::assertSame($input['relay_configuration'], RelayEngine::open($relay->refresh()));
        self::assertSame($epoch + 1, $target->fresh()->transport_revision);
        self::assertNull($target->fresh()->last_tested_at);
        self::assertNotSame($before->password(), $routes->httpRouteForTarget($target->fresh())->password());
        $this->put($url, $input)->assertSessionHasErrors('relay_revision');
        self::assertSame(3, $this->runtime->started);
        $this->expectException(OutboundRequestException::class);
        $routes->httpRouteForTarget($target);
    }

    public function test_disabled_retry_and_offline_removal_preserve_permissions(): void
    {
        $this->runtime->code = 'tls';
        $relay = $this->create();
        self::assertFalse($relay->enabled);
        $url = self::PATH.'/'.$relay->id;
        $enable = ['current_password' => self::PASSWORD, 'enable' => '1', 'relay_revision' => 1];
        $this->post($url.'/toggle', $enable)->assertSessionHasErrors('relay');
        self::assertFalse($relay->refresh()->enabled);
        $this->runtime->code = 'ok';
        $this->post($url.'/toggle', $enable)->assertSessionHasNoErrors();
        self::assertTrue($relay->refresh()->enabled);
        $this->post($url.'/toggle', ['enable' => '0', 'relay_revision' => 2] + $enable)->assertSessionHasNoErrors();
        self::assertFalse($relay->refresh()->enabled);
        $this->post($url.'/test')->assertSessionHasNoErrors();
        self::assertFalse($relay->refresh()->enabled);
        $this->delete($url, ['confirm_relay_id' => $relay->relay_id, 'current_password' => self::PASSWORD, 'relay_revision' => 3])->assertSessionHasNoErrors();
        self::assertSame(0, ConnectionRelay::query()->count());
    }

    public function test_unreadable_configuration_reports_the_same_error_without_using_a_route(): void
    {
        $this->runtime->code = 'timeout';
        $relay = $this->create();
        $url = self::PATH.'/'.$relay->id;
        DB::table('connection_relays')->where('id', $relay->id)->update(['configuration_encrypted' => 'unreadable-blob']);
        foreach (['configuration', 'test', 'toggle'] as $action) {
            $this->post($url.'/'.$action, ['current_password' => self::PASSWORD, 'enable' => '1', 'relay_revision' => 1])
                ->assertSessionHasErrors('relay')->assertDontSee('unreadable-blob');
        }
        self::assertSame(1, $this->runtime->started);
        self::assertFalse($relay->refresh()->enabled);
    }

    public function test_only_a_missing_listener_triggers_one_restore_with_no_generation_change(): void
    {
        $relay = $this->create();
        $url = self::PATH.'/'.$relay->id.'/test';
        $generation = $relay->generation;
        $this->runtime->code = 'missing';
        $this->post($url)->assertSessionHasErrors('relay');
        self::assertSame(2, $this->runtime->probes);
        self::assertSame(2, $this->runtime->snapshots);
        foreach (['certificate', 'offline', 'timeout', 'dns', 'tls'] as $code) {
            $this->runtime->code = $code;
            $this->post($url)->assertSessionHasErrors('relay');
        }
        self::assertSame(7, $this->runtime->probes);
        self::assertSame(2, $this->runtime->snapshots);
        self::assertSame($generation, $relay->refresh()->generation);
        self::assertTrue($relay->enabled);
    }

    public function test_validation_never_flashes_configuration_or_password(): void
    {
        $this->post(self::PATH.'/import', ['relay_type' => 'auto', 'relay_configuration' => self::CONFIG, 'current_password' => 'incorrect'])
            ->assertSessionHasErrors('current_password')->assertSessionMissing('_old_input.relay_configuration')->assertSessionMissing('_old_input.current_password');
        self::assertSame(0, $this->runtime->started);
        $this->runtime->code = 'invalid';
        $this->post(self::PATH.'/import', ['relay_type' => 'auto', 'relay_configuration' => self::CONFIG, 'current_password' => self::PASSWORD])
            ->assertSessionHasErrors('relay_configuration')->assertSessionMissing('_old_input.relay_configuration');
        self::assertSame(0, ConnectionRelay::query()->count());
    }
}
