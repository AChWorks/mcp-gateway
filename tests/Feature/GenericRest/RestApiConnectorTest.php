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
use Illuminate\Http\UploadedFile;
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

    public function test_admin_native_enrollment_settings_and_separate_checks(): void
    {
        $owner = $this->owner();
        $this->actingAs($owner);
        $input = $this->input(['connector_type' => 'generic_rest', 'rest_auth_mode' => 'api_key',
            'rest_key_location' => 'header', 'rest_key_name' => 'X-API-Key',
            'rest_auth_secret' => 'never-reflect-this-primary', 'rest_probe_path' => '/health',
            'rest_extra_auth' => [['mode' => 'api_key', 'location' => 'query', 'name' => 'account', 'secret' => 'never-reflect-this-extra']],
            'current_password' => 'CorrectHorse!234']);
        $this->get('/admin/targets/create?connector_type=generic_rest')->assertOk()->assertSee('Generic REST API');
        $this->post('/admin/targets', $input)->assertAdminRedirect('/admin/targets/rest-fixture');
        $target = Target::query()->sole();
        $credential = GenericRestTargetConfig::credential($target);
        self::assertNotNull($credential);
        self::assertStringNotContainsString('never-reflect-this', $credential->encrypted_payload);
        $this->get('/admin/targets/rest-fixture')->assertOk()->assertSee('Check HTTPS endpoint (no credential)')
            ->assertSee('Verify configured GET request')->assertDontSee('never-reflect-this');
        $this->get('/admin/targets/rest-fixture/edit?section=api-connection')->assertOk()
            ->assertSee('Additional authentication bindings')->assertDontSee('never-reflect-this');
        Http::fake(function (Request $request) {
            if ($request->method() === 'HEAD') {
                self::assertFalse($request->hasHeader('X-API-Key'));
                self::assertSame('https://api.example.test/v1', $request->url());

                return Http::response('', 401);
            }
            self::assertSame('https://api.example.test/v1/health?account=never-reflect-this-extra', $request->url());
            self::assertTrue($request->hasHeader('X-API-Key', 'never-reflect-this-primary'));

            return Http::response(['status' => 'ok']);
        });
        $this->post('/admin/targets/rest-fixture/test', ['rest_check' => 'endpoint'])->assertAdminRedirect('/admin/targets/rest-fixture');
        self::assertSame('disconnected', $target->fresh()->getRawOriginal('connection_state'));
        $this->post('/admin/targets/rest-fixture/test', ['rest_check' => 'authenticated'])->assertAdminRedirect('/admin/targets/rest-fixture');
        self::assertSame('connected', $target->fresh()->getRawOriginal('connection_state'));
        $adapter = app(GenericRestTargetAdapter::class);
        $edit = [...$input, 'rest_auth_secret' => '', 'rest_extra_auth' => [['mode' => null, 'location' => 'header', 'secret' => null]],
            'configuration_revision' => $adapter->configurationRevision($target)];
        $this->put('/admin/targets/rest-fixture/configuration', $edit)->assertAdminRedirect('/admin/targets/rest-fixture');
        self::assertSame($credential->dispatchFingerprint(), GenericRestTargetConfig::credential($target)->dispatchFingerprint());
        $this->from('/admin/targets/rest-fixture/edit')->put('/admin/targets/rest-fixture/configuration', [
            ...$edit, 'configuration_revision' => $adapter->configurationRevision($target), 'rest_base_url' => 'https://new.example.test/v2',
            'rest_extra_auth' => [['mode' => 'api_key', 'location' => 'header', 'name' => 'X-Extra', 'secret' => 'never-reflect-failure']],
        ])->assertSessionHasErrors('rest_auth_secret');
        self::assertStringNotContainsString('never-reflect-failure', json_encode(session()->getOldInput()));
        Http::assertSentCount(2);
    }

    public function test_external_document_references_and_authentication_are_independent_of_api_authority(): void
    {
        [$target, $owner] = $this->fixture([
            'rest_auth_mode' => 'bearer', 'rest_auth_secret' => 'api-only-secret',
            'rest_spec_source' => 'url', 'rest_spec_url' => 'https://spec.example.test/v1/openapi.json',
            'rest_doc_auth_mode' => 'bearer', 'rest_doc_auth_secret' => 'doc-only-secret',
            'rest_reference_origins' => 'https://schema.example.test',
        ]);
        Http::fake(function (Request $request) {
            $url = $request->url();
            if (str_starts_with($url, 'https://spec.example.test/')) {
                self::assertTrue($request->hasHeader('Authorization', 'Bearer doc-only-secret'));
            } elseif (str_starts_with($url, 'https://schema.example.test/')) {
                self::assertFalse($request->hasHeader('Authorization'));
            } else {
                self::fail('Unexpected outbound document request: '.$url);
            }

            return match ($url) {
                'https://spec.example.test/v1/openapi.json' => Http::response([
                    'openapi' => '3.2.0', 'info' => ['title' => 'References', 'version' => '1'],
                    'paths' => [
                        '/items' => ['$ref' => 'paths/items.json'],
                        '/blocked' => ['$ref' => 'https://blocked.example.test/path.json'],
                        '/custom' => ['additionalOperations' => ['PROPFIND' => ['responses' => ['200' => ['description' => 'OK']]]]],
                    ],
                ]),
                'https://spec.example.test/v1/paths/items.json' => Http::response([
                    'get' => ['parameters' => [['$ref' => '../params.json#/tag']], 'responses' => ['200' => ['description' => 'OK']]],
                ]),
                'https://spec.example.test/v1/params.json' => Http::response([
                    'tag' => ['name' => 'tag', 'in' => 'query', 'schema' => ['$ref' => 'https://schema.example.test/types.json#/Tag']],
                ]),
                'https://schema.example.test/types.json' => Http::response(['Tag' => ['type' => 'string']]),
                default => Http::response([], 404),
            };
        });
        $operations = app(RestApiOperations::class);
        $detail = $operations->catalog($owner, $target->target_id, exactMethod: 'GET', exactPath: '/items');
        self::assertTrue($detail['ok'], json_encode($detail));
        self::assertTrue($detail['definition_projections'][0]['complete'], json_encode($detail));
        self::assertArrayHasKey('https://schema.example.test/types.json#/Tag', $detail['resolved_references']);
        self::assertStringNotContainsString('doc-only-secret', json_encode($detail));
        $custom = $operations->catalog($owner, $target->target_id, exactMethod: 'PROPFIND', exactPath: '/custom');
        self::assertSame(1, $custom['total'], json_encode($custom));
        Http::assertNotSent(fn (Request $r) => str_contains($r->url(), 'blocked.example.test'));
    }

    public function test_uploaded_bundle_resolves_relative_documents_without_network(): void
    {
        if (! class_exists(\ZipArchive::class)) {
            self::markTestSkipped('ZIP extension not installed.');
        }
        $path = tempnam(sys_get_temp_dir(), 'rest-spec-test');
        try {
            $zip = new \ZipArchive;
            self::assertTrue($zip->open($path, \ZipArchive::OVERWRITE));
            $zip->addFromString('api/openapi.json', json_encode([
                'openapi' => '3.1.0', 'info' => ['title' => 'Bundle', 'version' => '1'],
                'paths' => ['/items' => ['$ref' => '../paths/items.json']],
            ], JSON_THROW_ON_ERROR));
            $zip->addFromString('paths/items.json', json_encode([
                'get' => ['parameters' => [['name' => 'tag', 'in' => 'query', 'schema' => ['type' => 'string']]],
                    'responses' => ['200' => ['description' => 'OK']]],
            ], JSON_THROW_ON_ERROR));
            $zip->close();
            $file = new UploadedFile($path, 'bundle.zip', 'application/zip', null, true);
            [$target, $owner] = $this->fixture(['rest_spec_source' => 'upload', 'rest_spec_file' => $file]);
            $result = app(RestApiOperations::class)->catalog($owner, $target->target_id, exactMethod: 'GET', exactPath: '/items');
            self::assertTrue($result['ok'], json_encode($result));
            self::assertTrue($result['definition_projections'][0]['complete'], json_encode($result));
            self::assertSame('tag', $result['operations'][0]['parameters'][0]['name']);
            Http::assertNothingSent();
        } finally {
            @unlink($path);
        }
    }

    private function owner(): User
    {
        return User::query()->create(['name' => 'Owner', 'email' => Str::random(12).'@example.test',
            'password' => bcrypt('CorrectHorse!234'), 'role' => 'owner', 'target_scope_mode' => 'all',
            'access_enabled' => true, 'ai_access_enabled' => true]);
    }

    /** @return array{Target,User} */
    private function fixture(array $overrides = []): array
    {
        $owner = $this->owner();
        $target = app(GenericRestTargetAdapter::class)->register($this->input($overrides), $owner);

        return [$target, $owner];
    }

    private function input(array $overrides = []): array
    {
        return array_replace(['target_id' => 'rest-fixture', 'display_name' => 'REST fixture',
            'rest_base_url' => 'https://api.example.test/v1', 'rest_auth_mode' => 'none', 'rest_spec_source' => 'none'], $overrides);
    }
}
