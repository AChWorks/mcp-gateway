<?php

namespace Tests\Feature\GenericRest;

use App\Application\Discovery\CapabilityDiscovery;
use App\Application\Targets\RestApiOperations;
use App\Application\Targets\TargetConnectorFailure;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetAdapter;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetConfig;
use App\Infrastructure\Http\DnsResolver;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Tests\TestCase;

final class RestApiConnectorTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return str_ends_with($host, '.example.test') ? ['1.1.1.1'] : [];
            }
        });
        Http::preventStrayRequests();
    }

    public function test_direct_request_without_catalog_preserves_wire_parameters_and_secret_binding(): void
    {
        [$target, $owner] = $this->fixture(['rest_auth_mode' => 'api_key', 'rest_auth_secret' => 'fixture-secret',
            'rest_key_location' => 'header', 'rest_key_name' => 'X-API-Key']);
        Http::fake(function (Request $request) {
            self::assertSame('https://api.example.test/v1/items?tag=a&tag=b&active=true', $request->url());
            self::assertTrue($request->hasHeader('X-API-Key', 'fixture-secret'));
            self::assertTrue($request->hasHeader('X-Request-Id', 'fixture-123'));

            return Http::response("\x00\xff", 200, ['Content-Type' => 'application/octet-stream']);
        });
        $operations = app(RestApiOperations::class);
        self::assertSame('catalog_unavailable', $operations->catalog($owner, $target->target_id)['error']['code']);
        $result = $operations->execute($owner, $target->target_id, 'GET', '/items', [
            'query_pairs' => [['name' => 'tag', 'value' => 'a'], ['name' => 'tag', 'value' => 'b'], ['name' => 'active', 'value' => true]],
            'headers' => ['X-Request-Id' => 'fixture-123'],
        ]);
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame('base64', $result['data_format']);
        self::assertSame("\x00\xff", base64_decode($result['data'], true));
        self::assertTrue($result['projection']['complete']);
        self::assertStringNotContainsString('fixture-secret', GenericRestTargetConfig::credential($target)->encrypted_payload);
        foreach ([
            ['GET', 'https://evil.example.test/items', []],
            ['GET', '/items', ['headers' => ['x-api-key' => 'replacement']]],
            ['GET', '/items', ['headers' => ['Host' => 'evil.example.test']]],
            ['GET', '/../items', []],
        ] as [$method, $path, $args]) {
            self::assertFalse($operations->execute($owner, $target->target_id, $method, $path, $args)['ok']);
        }
        Http::assertSentCount(1);
    }

    public function test_registered_catalog_is_optional_and_discovery_uses_shared_http_projection(): void
    {
        [$target, $owner] = $this->fixture(['rest_spec_source' => 'url',
            'rest_spec_url' => 'https://spec.example.test/api.json']);
        $document = ['openapi' => '3.1.0', 'info' => ['title' => 'Fixture', 'version' => '1'],
            'paths' => ['/items/{id}' => ['get' => ['operationId' => 'getItem',
                'parameters' => [['name' => 'id', 'in' => 'path', 'required' => true, 'schema' => ['type' => 'string']],
                    ['name' => 'tag', 'in' => 'query', 'style' => 'form', 'explode' => true, 'schema' => ['type' => 'array', 'items' => ['type' => 'string']]]],
                'responses' => ['200' => ['description' => 'OK']]]]]];
        Http::fake([
            'https://spec.example.test/api.json' => fn () => Http::response($document),
            'https://api.example.test/v1/items/alpha?tag=a&tag=b' => fn () => Http::response(['ok' => true]),
        ]);
        $operations = app(RestApiOperations::class);
        $catalog = $operations->catalog($owner, $target->target_id);
        self::assertTrue($catalog['ok'], json_encode($catalog));
        self::assertSame('form', $catalog['operations'][0]['parameters'][1]['style']);
        $summary = app(CapabilityDiscovery::class)->discover($owner, 'operations', targetId: $target->target_id);
        self::assertTrue($summary['ok'], json_encode($summary));
        self::assertNotEmpty($summary['items'], json_encode($summary));
        self::assertSame('http', $summary['items'][0]['identity']['kind']);
        $result = $operations->execute($owner, $target->target_id, 'GET', '/items/{id}', [
            'parameters' => ['path' => ['id' => 'alpha'], 'query' => ['tag' => ['a', 'b']]],
        ]);
        self::assertTrue($result['ok'], json_encode($result));
        Http::assertSent(fn (Request $r) => $r->url() === 'https://api.example.test/v1/items/alpha?tag=a&tag=b');
    }

    public function test_credential_rotation_requires_fresh_material_and_disconnect_does_not_send(): void
    {
        [$target] = $this->fixture(['rest_auth_mode' => 'bearer', 'rest_auth_secret' => 'fixture-token']);
        $adapter = app(GenericRestTargetAdapter::class);
        $input = $this->input(['rest_base_url' => 'https://other.example.test/api',
            'rest_auth_mode' => 'bearer', 'configuration_revision' => $adapter->configurationRevision($target)]);
        try {
            $adapter->updateConfiguration($target, $input);
            self::fail('Endpoint change without replacement credential was accepted.');
        } catch (TargetConnectorFailure $e) {
            self::assertSame('credential_unavailable', $e->reason);
        }
        self::assertSame('https://api.example.test/v1', GenericRestTargetConfig::forTarget($target)->base_url);
        $adapter->disconnect($target);
        self::assertNull(GenericRestTargetConfig::credential($target));
        Http::assertNothingSent();
    }

    /** @return array{Target,User} */
    private function fixture(array $overrides = []): array
    {
        $owner = User::query()->create(['name' => 'Owner', 'email' => Str::random(12).'@example.test',
            'password' => bcrypt('CorrectHorse!234'), 'role' => 'owner', 'target_scope_mode' => 'all',
            'access_enabled' => true, 'ai_access_enabled' => true]);
        $target = app(GenericRestTargetAdapter::class)->register($this->input($overrides), $owner);

        return [$target, $owner];
    }

    private function input(array $overrides = []): array
    {
        return array_replace(['target_id' => 'rest-fixture', 'display_name' => 'REST fixture',
            'rest_base_url' => 'https://api.example.test/v1', 'rest_auth_mode' => 'none', 'rest_spec_source' => 'none'], $overrides);
    }
}
