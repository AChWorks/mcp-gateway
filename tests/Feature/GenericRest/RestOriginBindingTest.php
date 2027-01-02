<?php

namespace Tests\Feature\GenericRest;

use App\Application\Targets\TargetConnectorFailure;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetAdapter;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetConfig;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetVault;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\TestCase;

final class RestOriginBindingTest extends TestCase
{
    use RefreshDatabase;

    private const BASE = ['target_id' => 'api', 'display_name' => 'API', 'rest_base_url' => 'https://1.1.1.1/v1'];

    #[TestWith(['http://1.1.1.1/v1'])]
    #[TestWith(['https://1.1.1.1:4040/v1'])]
    #[TestWith(['https://8.8.8.8/v1'])]
    public function test_primary_username_is_never_transferred_to_another_origin(string $destination): void
    {
        Http::preventStrayRequests();
        $adapter = app(GenericRestTargetAdapter::class);
        $input = [...self::BASE, 'rest_auth_mode' => 'basic', 'rest_auth_secret' => 'first'];
        $target = $adapter->register([...$input, 'rest_auth_username' => 'old-account']);
        $edit = [...$input, 'rest_auth_secret' => 'replacement', 'rest_base_url' => $destination,
            'configuration_revision' => $adapter->configurationRevision($target)];
        try {
            $adapter->updateConfiguration($target, $edit);
            self::fail('A saved username crossed origins.');
        } catch (TargetConnectorFailure $e) {
            self::assertSame('rest_auth_username', $e->field);
        }
        $adapter->updateConfiguration($target, [...$edit, 'rest_auth_username' => 'new-account']);
        $config = GenericRestTargetConfig::forTarget($target);
        self::assertSame($destination, $config->base_url);
        $bindings = app(GenericRestTargetVault::class)->bindings($target, $config, GenericRestTargetConfig::credential($target));
        self::assertSame('new-account', $bindings[0]['username']);
    }

    public function test_additional_basic_requires_explicit_rebinding_on_origin_change(): void
    {
        Http::preventStrayRequests();
        $adapter = app(GenericRestTargetAdapter::class);
        $input = [...self::BASE, 'rest_auth_mode' => 'api_key', 'rest_key_name' => 'X-Key',
            'rest_key_location' => 'header', 'rest_auth_secret' => 'key'];
        $target = $adapter->register([...$input, 'rest_extra_auth' => [
            ['mode' => 'basic', 'username' => 'old-account', 'secret' => 'old-password'],
        ]]);
        $edit = [...$input, 'rest_base_url' => 'http://1.1.1.1/v1', 'rest_auth_secret' => 'new-key',
            'configuration_revision' => $adapter->configurationRevision($target)];
        try {
            $adapter->updateConfiguration($target, [...$edit, 'rest_saved_auth' => [1 => ['secret' => 'replacement']]]);
            self::fail('An additional saved username crossed origins.');
        } catch (TargetConnectorFailure $e) {
            self::assertSame('rest_saved_auth', $e->field);
        }
        $adapter->updateConfiguration($target, [...$edit, 'rest_saved_auth' => [1 => ['remove' => '1']],
            'rest_extra_auth' => [['mode' => 'basic', 'username' => 'new-account', 'secret' => 'replacement']]]);
        $config = GenericRestTargetConfig::forTarget($target);
        $bindings = app(GenericRestTargetVault::class)->bindings($target, $config, GenericRestTargetConfig::credential($target));
        self::assertSame('new-account', $bindings[1]['username']);
    }

    #[TestWith(['user_oauth'])]
    #[TestWith(['client_credentials'])]
    public function test_tls_round_trip_cannot_restore_an_oauth_approval(string $mode): void
    {
        Http::preventStrayRequests();
        $adapter = app(GenericRestTargetAdapter::class);
        $input = [...self::BASE, 'rest_auth_mode' => $mode];
        $target = $adapter->register($input);
        $original = GenericRestTargetConfig::forTarget($target)->binding_id;
        DownstreamOAuthProfile::query()->create([
            'target_record_id' => $target->getKey(), 'revision' => (string) Str::ulid(),
            'callback_key' => (string) Str::ulid(), 'binding_id' => $original,
            'route_hash' => DownstreamOAuthProfile::routeIdentity($target), 'encrypted_profile' => ['mode' => $mode],
        ]);
        foreach (['0', '1'] as $verify) {
            $adapter->updateConfiguration($target, [...$input, 'rest_verify_tls' => $verify,
                'configuration_revision' => $adapter->configurationRevision($target)]);
            self::assertNotSame($original, GenericRestTargetConfig::forTarget($target)->binding_id);
            self::assertSame('', DownstreamOAuthProfile::forTarget($target)->route_hash);
        }
    }
}
