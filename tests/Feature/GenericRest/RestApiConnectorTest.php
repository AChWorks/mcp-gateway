<?php

namespace Tests\Feature\GenericRest;

use App\Application\Access\VerifiedExecutionContext;
use App\Application\Discovery\CapabilityDiscovery;
use App\Application\Operations\OperationalSettings;
use App\Application\Targets\RestApiOperations;
use App\Application\Targets\TargetConnectorFailure;
use App\Application\Targets\TargetTransportBinding;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetGroup;
use App\Infrastructure\Connectors\GenericRest\GenericRestOAuth;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetAdapter;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetConfig;
use App\Infrastructure\Connectors\Relay\ConnectionRelay;
use App\Infrastructure\Http\Api\OpenApiOperationCatalog;
use App\Infrastructure\Http\DnsResolver;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\OAuth\DownstreamOAuthClientDocument;
use App\Infrastructure\OAuth\DownstreamOAuthGrantScope;
use App\Infrastructure\OAuth\DownstreamOAuthLifecycle;
use App\Infrastructure\OAuth\DownstreamOAuthMachineGrant;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use App\Models\User;
use Carbon\CarbonImmutable;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\Attributes\TestWith;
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

    public function test_connector_http_profiles_preserve_upgrade_fallback_and_detach_explicit_configuration(): void
    {
        config()->set([
            'bridge.http.connect_timeout_seconds' => 2,
            'bridge.http.request_timeout_seconds' => 7,
            'generic_mcp.operation_timeout_seconds' => 90,
            'api_http.api.connect_seconds' => null,
            'api_http.api.request_seconds' => null,
            'api_http.rest_operation.connect_seconds' => null,
            'api_http.rest_operation.request_seconds' => null,
            'api_http.rest_operation.aggregate_seconds' => null,
        ]);
        DB::table('operational_settings')->where('id', 1)->update([
            'wp_connect_timeout_seconds' => 3, 'wp_request_timeout_seconds' => 21,
        ]);
        $this->app->forgetInstance(OperationalSettings::class);
        [$target, $owner] = $this->fixture([
            'rest_spec_source' => 'url', 'rest_spec_url' => 'https://spec.example.test/root.json',
        ]);
        $oauthTarget = app(GenericRestTargetAdapter::class)->register($this->input([
            'target_id' => 'rest-oauth-budget-fixture', 'rest_auth_mode' => 'user_oauth',
        ]), $owner);
        $issuer = 'https://auth.example.test/issuer';
        $timeouts = [];
        Http::globalMiddleware(static function (callable $handler) use (&$timeouts): callable {
            return static function ($request, array $options) use ($handler, &$timeouts) {
                $timeouts[$request->getMethod().' '.(string) $request->getUri()][] = [$options['connect_timeout'], $options['timeout']];

                return $handler($request, $options);
            };
        });
        Http::fake(static fn (Request $request) => match ($request->url()) {
            'https://spec.example.test/root.json' => Http::response([
                'openapi' => '3.1.0', 'info' => ['title' => 'Budget', 'version' => '1'],
                'paths' => ['/items' => ['$ref' => 'items.json']],
            ]),
            'https://spec.example.test/items.json' => Http::response(['get' => ['responses' => ['200' => ['description' => 'OK']]]]),
            'https://auth.example.test/.well-known/oauth-authorization-server/issuer' => Http::response(['issuer' => $issuer]),
            default => Http::response(['ok' => true]),
        });
        foreach ([[3, 21, 2, 7], [4, 11, 6, 17], [4, 11, 6, 17]] as $index => [$apiConnect, $apiRequest, $restConnect, $restRequest]) {
            if ($index === 1) {
                config()->set([
                    'api_http.api.connect_seconds' => '4',
                    'api_http.api.request_seconds' => '11',
                    'api_http.rest_operation.connect_seconds' => '6',
                    'api_http.rest_operation.request_seconds' => '17',
                    'api_http.rest_operation.aggregate_seconds' => '42',
                ]);
            } elseif ($index === 2) {
                config()->set([
                    'bridge.http.connect_timeout_seconds' => 1,
                    'bridge.http.request_timeout_seconds' => 3,
                    'generic_mcp.operation_timeout_seconds' => 2,
                ]);
                DB::table('operational_settings')->where('id', 1)->update([
                    'wp_connect_timeout_seconds' => 1, 'wp_request_timeout_seconds' => 2,
                ]);
                $this->app->forgetInstance(OperationalSettings::class);
            }
            $timeouts = [];
            $ops = app(RestApiOperations::class);
            self::assertTrue($ops->execute($owner, $target->target_id, 'GET', '/items')['ok']);
            app(GenericRestTargetAdapter::class)->checkReachability($target->fresh());
            $catalog = $ops->catalog($owner, $target->target_id, exactMethod: 'GET', exactPath: '/items');
            self::assertTrue($catalog['ok'], json_encode($catalog));
            self::assertSame(1, $catalog['total']);
            self::assertSame($issuer, app(GenericRestOAuth::class)->discover($oauthTarget, static fn () => true, $issuer)['issuer']);
            foreach ([
                'GET https://api.example.test/v1/items' => [$apiConnect, $apiRequest],
                'HEAD https://api.example.test/v1' => [$apiConnect, $apiRequest],
                'GET https://spec.example.test/root.json' => [$restConnect, $index === 0 ? 60 : 42],
                'GET https://spec.example.test/items.json' => [$restConnect, $index === 0 ? 60 : 42],
                'GET https://auth.example.test/.well-known/oauth-authorization-server/issuer' => [$restConnect, $restRequest],
            ] as $key => [$connect, $request]) {
                self::assertCount(1, $timeouts[$key] ?? [], $key);
                self::assertEqualsWithDelta($connect, $timeouts[$key][0][0], 0.01, $key);
                self::assertLessThanOrEqual($request, $timeouts[$key][0][1], $key);
                self::assertGreaterThan($request - 1, $timeouts[$key][0][1], $key);
            }
        }
    }

    public function test_openapi_timeout_is_per_target_editable_and_resettable(): void
    {
        $input = $this->input(['rest_spec_source' => 'url', 'rest_spec_url' => 'https://spec.example.test/root.json',
            'connector_type' => 'generic_rest', 'current_password' => 'CorrectHorse!234']);
        $this->actingAs($this->owner());
        foreach (['0', '-1', '1.2', (string) PHP_INT_MAX] as $invalid) {
            $this->post('/admin/targets', [...$input, 'rest_spec_timeout' => $invalid])->assertSessionHasErrors('rest_spec_timeout');
        }
        $this->post('/admin/targets', [...$input, 'rest_spec_timeout' => '81'])->assertAdminRedirect('/admin/targets/rest-fixture');
        $target = Target::query()->sole();
        $adapter = app(GenericRestTargetAdapter::class);
        $revision = $adapter->configurationRevision($target);
        self::assertSame(81, GenericRestTargetConfig::forTarget($target)->openapi_timeout_seconds);
        foreach (['35', ''] as $value) {
            $this->put('/admin/targets/rest-fixture/configuration', [...$input, 'configuration_revision' => $revision,
                'rest_spec_timeout' => $value])->assertAdminRedirect('/admin/targets/rest-fixture');
            self::assertSame($value === '' ? null : 35, GenericRestTargetConfig::forTarget($target)->openapi_timeout_seconds);
            self::assertNotSame($revision, $adapter->configurationRevision($target));
            $revision = $adapter->configurationRevision($target);
        }
        Http::assertNothingSent();
    }

    #[TestWith([true])]
    #[TestWith([false])]
    public function test_openapi_transport_evidence_preserves_dispatch_and_never_echoes_remote_content(bool $timeout): void
    {
        [$target, $owner] = $this->fixture(['rest_spec_source' => 'url', 'rest_spec_url' => 'https://spec.example.test/root.json',
            'rest_spec_timeout' => 77]);
        $attempts = 0;
        Http::fake(static function () use ($timeout, &$attempts) {
            $attempts++;
            if ($timeout) {
                throw new ConnectionException('cURL error 28: timeout during download PRIVATE_MARKER for https://tls.example.test/spec');
            }

            return Http::response('PRIVATE_MARKER', 503);
        });
        $page = app(CapabilityDiscovery::class)->discover($owner, 'operations', targetId: $target->target_id);
        $coverage = $page['coverage'][0];
        $diagnostics = $coverage['evidence']['diagnostics'];
        self::assertSame($timeout ? 'network_failure' : 'catalog_unavailable', $coverage['status']);
        self::assertSame($timeout ? 'request_timeout' : 'remote_http', $diagnostics['failure_stage']);
        self::assertFalse($diagnostics['request_not_sent']);
        self::assertSame(77, $diagnostics['openapi_timeout_seconds']);
        self::assertSame($timeout ? null : 503, $diagnostics['remote_http_status'] ?? null);
        self::assertStringNotContainsString('PRIVATE_MARKER', json_encode($coverage));
        self::assertSame(1, $attempts);
    }

    public function test_rest_document_graph_consumes_one_explicit_aggregate_budget(): void
    {
        config()->set([
            'api_http.rest_operation.connect_seconds' => 5,
            'api_http.rest_operation.request_seconds' => 5,
            'api_http.rest_operation.aggregate_seconds' => 2,
        ]);
        [$target, $owner] = $this->fixture([
            'rest_spec_source' => 'url', 'rest_spec_url' => 'https://spec.example.test/root.json',
        ]);
        $timeouts = [];
        Http::globalMiddleware(static function (callable $handler) use (&$timeouts): callable {
            return static function ($request, array $options) use ($handler, &$timeouts) {
                $timeouts[] = [$options['connect_timeout'], $options['timeout']];

                return $handler($request, $options);
            };
        });
        Http::fake(static function (Request $request) {
            if (str_ends_with($request->url(), '/root.json')) {
                usleep(650_000);

                return Http::response([
                    'openapi' => '3.1.0', 'info' => ['title' => 'Budget', 'version' => '1'],
                    'paths' => ['/items' => ['$ref' => 'items.json']],
                ]);
            }

            return Http::response(['get' => ['responses' => ['200' => ['description' => 'OK']]]]);
        });
        $result = app(RestApiOperations::class)->catalog($owner, $target->target_id, exactMethod: 'GET', exactPath: '/items');
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame(1, $result['total']);
        self::assertCount(2, $timeouts);
        self::assertLessThanOrEqual(2, $timeouts[0][1]);
        self::assertLessThan($timeouts[0][1] - 0.6, $timeouts[1][1]);
        foreach ($timeouts as [$connect, $request]) {
            self::assertGreaterThan(0, $request);
            self::assertLessThanOrEqual($request, $connect);
        }
    }

    public function test_http_panel_and_same_origin_document_share_registered_transport(): void
    {
        $base = 'http://api.example.test:4040/manage';
        $owner = $this->owner();
        $this->actingAs($owner)->post('/admin/targets', $this->input([
            'connector_type' => 'generic_rest', 'rest_auth_mode' => 'bearer', 'rest_auth_secret' => 'fixture-only',
            'rest_base_url' => $base, 'rest_probe_path' => '/panel/api/server/status',
            'rest_spec_source' => 'url', 'rest_spec_url' => $base.'/panel/api/openapi.json',
            'rest_doc_auth_mode' => 'api_credentials', 'current_password' => 'CorrectHorse!234',
        ]))->assertAdminRedirect('/admin/targets/rest-fixture');
        $target = Target::query()->sole();
        Http::fake(function (Request $request) use ($base) {
            self::assertTrue($request->hasHeader('Authorization', 'Bearer fixture-only'));
            if ($request->url() === $base.'/panel/api/openapi.json') {
                return Http::response(['openapi' => '3.0.0', 'paths' => ['/panel/api/server/status' => ['get' => ['summary' => 'Status']]]]);
            }
            self::assertSame($base.'/panel/api/server/status', $request->url());

            return Http::response(['ok' => true]);
        });
        app(GenericRestTargetAdapter::class)->test($target);
        $ops = app(RestApiOperations::class);
        $catalog = $ops->catalog($owner, $target->target_id);
        self::assertTrue($catalog['ok'], json_encode($catalog));
        $result = $ops->execute($owner, $target->target_id, 'GET', '/panel/api/server/status');
        self::assertTrue($result['ok'], json_encode($result));
        Http::assertSentCount(3);
    }

    public function test_same_origin_openapi_inherits_tls_but_a_different_port_does_not(): void
    {
        $base = 'https://api.example.test:4040/manage';
        [$target] = $this->fixture(['rest_base_url' => $base, 'rest_verify_tls' => '0',
            'rest_spec_source' => 'url', 'rest_spec_url' => $base.'/panel/api/openapi.json']);
        $config = GenericRestTargetConfig::forTarget($target);
        self::assertFalse($config->verify_tls);
        self::assertFalse($config->spec_verify_tls);
        $adapter = app(GenericRestTargetAdapter::class);
        $adapter->updateConfiguration($target, $this->input(['configuration_revision' => $adapter->configurationRevision($target),
            'rest_base_url' => $base, 'rest_verify_tls' => '0', 'rest_spec_source' => 'url',
            'rest_spec_url' => 'https://api.example.test:4041/openapi.json']));
        $config->refresh();
        self::assertFalse($config->verify_tls);
        self::assertTrue($config->spec_verify_tls);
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

    public function test_method_roles_group_denials_and_pause_are_checked_before_wire_dispatch(): void
    {
        [$target, $owner] = $this->fixture();
        $operator = $this->owner();
        $operator->forceFill(['role' => 'operator', 'target_scope_mode' => 'selected'])->save();
        $viewer = $this->owner();
        $viewer->forceFill(['role' => 'viewer'])->save();
        $admin = $this->owner();
        $admin->forceFill(['role' => 'administrator'])->save();
        $group = TargetGroup::query()->create(['name' => 'REST fixture scope']);
        DB::table('target_group_users')->insert(['target_group_id' => $group->id, 'user_id' => $operator->id]);
        DB::table('target_group_targets')->insert(['target_group_id' => $group->id, 'target_record_id' => $target->id]);
        Http::fake(fn (Request $request) => Http::response(['method' => $request->method()]));
        $ops = app(RestApiOperations::class);
        $methods = ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE', 'PROPFIND'];
        $sent = 0;
        foreach ([[$viewer, 3], [$operator, 6], [$admin, 8], [$owner, 8]] as [$actor, $allowed]) {
            foreach ($methods as $index => $method) {
                $result = $ops->execute($actor, $target->target_id, $method, '/fixture');
                self::assertSame($index < $allowed, $result['ok'], $actor->role->value.' '.$method.' '.json_encode($result));
            }
            $sent += $allowed;
            Http::assertSentCount($sent);
        }
        DB::table('target_group_permission_denials')->insert(['target_group_id' => $group->id, 'permission' => 'rest.api.write']);
        self::assertFalse($ops->execute($operator, $target->target_id, 'POST', '/fixture')['ok']);
        DB::table('user_target_permission_denials')->insert(['user_id' => $operator->id, 'target_record_id' => $target->id, 'permission' => 'rest.api.read']);
        self::assertFalse($ops->execute($operator, $target->target_id, 'GET', '/fixture')['ok']);
        DB::table('user_permission_denials')->insert(['user_id' => $admin->id, 'permission' => 'rest.api.destructive']);
        self::assertFalse($ops->execute($admin, $target->target_id, 'DELETE', '/fixture')['ok']);
        $target->forceFill(['operations_paused' => true])->save();
        self::assertSame('target_paused', $ops->execute($owner, $target->target_id, 'GET', '/fixture')['error']['code']);
        self::assertSame('target_paused', $ops->catalog($owner, $target->target_id)['error']['code']);
        Http::assertSentCount($sent);
    }

    public function test_body_media_and_combined_auth_preserve_wire_bytes_and_never_override_registered_slots(): void
    {
        [$target, $owner] = $this->fixture([
            'rest_auth_mode' => 'basic', 'rest_auth_username' => 'fixture-user', 'rest_auth_secret' => 'fixture-password',
            'rest_extra_auth' => [
                ['mode' => 'api_key', 'location' => 'cookie', 'name' => 'key', 'secret' => 'fixture-cookie'],
                ['mode' => 'api_key', 'location' => 'query', 'name' => 'auth', 'secret' => 'fixture-query'],
            ],
        ]);
        $wire = [];
        Http::fake(function (Request $request) use (&$wire) {
            self::assertSame('https://api.example.test/v1/fixture?auth=fixture-query', $request->url());
            self::assertTrue($request->hasHeader('Authorization', 'Basic '.base64_encode('fixture-user:fixture-password')));
            self::assertTrue($request->hasHeader('Cookie', 'key=fixture-cookie'));
            $wire[] = [$request->header('Content-Type')[0], $request->body()];

            return Http::response(['safe' => 'ok', 'echo' => 'fixture-cookie'], 200, ['Content-Type' => 'application/json']);
        });
        $ops = app(RestApiOperations::class);
        $requests = [
            ['body_json' => 'null', 'content_type' => 'application/vnd.example+json'],
            ['body_text' => '<fixture/>', 'content_type' => 'application/xml'],
            ['form_pairs' => [['name' => 'tag', 'value' => 'a'], ['name' => 'tag', 'value' => 'b'], ['name' => 'enabled', 'value' => true]]],
            ['body_base64' => base64_encode("\x00\xff"), 'content_type' => 'application/octet-stream'],
            ['form_fields' => ['tag' => ['a', 'b']], 'form_files' => [['name' => 'blob', 'filename' => 'fixture.bin', 'content_base64' => base64_encode("\x00\xff")]]],
        ];
        foreach ($requests as $args) {
            $result = $ops->execute($owner, $target->target_id, 'POST', '/fixture', $args);
            self::assertTrue($result['ok'], json_encode($result));
            self::assertSame('ok', $result['data']->safe);
            self::assertNull($result['data']->echo);
            self::assertTrue($result['projection']['body_redacted']);
        }
        self::assertSame(['application/vnd.example+json', 'null'], $wire[0]);
        self::assertSame(['application/xml', '<fixture/>'], $wire[1]);
        self::assertSame(['application/x-www-form-urlencoded', 'tag=a&tag=b&enabled=true'], $wire[2]);
        self::assertSame(['application/octet-stream', "\x00\xff"], $wire[3]);
        self::assertStringStartsWith('multipart/form-data; boundary=', $wire[4][0]);
        self::assertSame(2, substr_count($wire[4][1], 'name="tag"'));
        self::assertStringContainsString('filename="fixture.bin"', $wire[4][1]);
        self::assertStringContainsString("\x00\xff", $wire[4][1]);
        foreach ([
            ['query' => ['auth' => 'wrong']],
            ['cookies' => [['name' => 'key', 'value' => 'wrong']]],
            ['headers' => ['Authorization' => 'wrong']],
            ['body_json' => '{}', 'body_base64' => 'AA=='],
        ] as $args) {
            self::assertFalse($ops->execute($owner, $target->target_id, 'POST', '/fixture', $args)['ok']);
        }
        Http::assertSentCount(5);
    }

    public function test_registered_api_operation_preserves_long_encoded_paths_and_provider_rejection(): void
    {
        [$target, $owner] = $this->fixture();
        $base = 'https://api.example.test/v1';
        $prefix = '/objects/';
        $paths = [];
        foreach ([2047, 2048, 2049] as $length) {
            $paths[] = $prefix.str_repeat('x', $length - strlen($base) - strlen($prefix));
        }
        $name = str_repeat("\u{4E2D}", 340).'.txt';
        self::assertSame(1024, strlen($name));
        $paths[] = $prefix.rawurlencode($name);
        $calls = [];
        Http::fake(function (Request $request) use (&$calls, $base, $paths) {
            $calls[] = $request->url();

            return $request->url() === $base.$paths[3].'/provider-limit'
                ? Http::response(['error' => 'provider URI limit'], 414)
                : Http::response(['ok' => true]);
        });
        $ops = app(RestApiOperations::class);
        foreach ($paths as $path) {
            $result = $ops->execute($owner, $target->target_id, 'GET', $path);
            self::assertTrue($result['ok'], json_encode($result));
        }
        $failure = $ops->execute($owner, $target->target_id, 'GET', $paths[3].'/provider-limit');
        self::assertFalse($failure['ok']);
        self::assertSame(414, $failure['http_status']);
        self::assertSame([...array_map(static fn (string $path): string => $base.$path, $paths), $base.$paths[3].'/provider-limit'], $calls);
        Http::assertSentCount(5);
    }

    public function test_api_query_capacity_is_configurable_and_reports_actual_encoded_boundaries(): void
    {
        [$target, $owner] = $this->fixture([
            'rest_auth_mode' => 'api_key', 'rest_key_location' => 'query',
            'rest_key_name' => 'auth', 'rest_auth_secret' => 'fixture-query-secret',
        ]);
        $calls = [];
        Http::fake(function (Request $request) use (&$calls) {
            $calls[] = $request->url();

            return Http::response(['ok' => true]);
        });
        $ops = app(RestApiOperations::class);
        config()->set('api_http.api.query_max_bytes', null);
        $large = $ops->execute($owner, $target->target_id, 'GET', '/fixture', [
            'query' => ['filter' => str_repeat('x', 40000)],
        ]);
        self::assertTrue($large['ok'], json_encode($large));
        self::assertCount(1, $calls);
        $size = strlen((string) parse_url($calls[0], PHP_URL_QUERY));
        self::assertGreaterThan(32768, $size);
        config()->set('api_http.api.query_max_bytes', $size);
        self::assertTrue($ops->execute($owner, $target->target_id, 'GET', '/fixture', [
            'query' => ['filter' => str_repeat('x', 40000)],
        ])['ok']);
        config()->set('api_http.api.query_max_bytes', $size - 1);
        $failure = $ops->execute($owner, $target->target_id, 'GET', '/fixture', [
            'query' => ['filter' => str_repeat('x', 40000)],
        ]);
        self::assertFalse($failure['ok']);
        self::assertSame('request_query_too_large', $failure['error']['code']);
        self::assertSame($size - 1, $failure['error']['diagnostics']['limit_bytes']);
        self::assertSame($size, $failure['error']['diagnostics']['observed_bytes']);
        self::assertTrue($failure['error']['diagnostics']['request_not_sent']);
        self::assertTrue($failure['retry_safe']);
        self::assertStringNotContainsString('fixture-query-secret', json_encode($failure, JSON_THROW_ON_ERROR));
        Http::assertSentCount(2);
    }

    public function test_api_response_capacity_failure_preserves_read_and_uncertain_write_outcomes(): void
    {
        [$target, $owner] = $this->fixture();
        config()->set(['bridge.http.api_response_max_bytes' => 1024, 'bridge.http.buffered_max_response_bytes' => 2048]);
        Http::fake(fn () => Http::response(str_repeat('x', 1025), 200, ['Content-Length' => '1025']));
        $ops = app(RestApiOperations::class);
        foreach (['GET' => 'response_too_large', 'POST' => 'outcome_unknown'] as $method => $code) {
            $result = $ops->execute($owner, $target->target_id, $method, '/fixture');
            self::assertFalse($result['ok']);
            self::assertSame($code, $result['error']['code']);
            self::assertSame(1024, $result['error']['diagnostics']['limit_bytes']);
            self::assertSame(1025, $result['error']['diagnostics']['observed_bytes']);
            self::assertSame('gateway_response', $result['error']['diagnostics']['failure_origin']);
            self::assertFalse($result['error']['diagnostics']['request_not_sent']);
            self::assertFalse($result['retry_safe']);
            self::assertArrayNotHasKey('data', $result);
        }
        Http::assertSentCount(2);
    }

    public function test_openapi_json_decoder_failure_survives_root_discovery_and_spec_assisted_request(): void
    {
        [$target, $owner] = $this->fixture(['rest_spec_source' => 'url',
            'rest_spec_url' => 'https://spec.example.test/api.json']);
        $root = '{"openapi":"3.1.0","paths":{},"x-example":'.str_repeat('[', 140).'0'.str_repeat(']', 140).'}';
        $calls = [];
        Http::fake(function (Request $request) use (&$calls, &$root) {
            $calls[] = $request->url();

            return Http::response($root, 200, ['Content-Type' => 'application/json']);
        });
        $ops = app(RestApiOperations::class);
        foreach ([JSON_ERROR_DEPTH, JSON_ERROR_SYNTAX] as $code) {
            if ($code === JSON_ERROR_SYNTAX) {
                $root = '{"openapi":';
            }
            $result = $ops->catalog($owner, $target->target_id);
            self::assertFalse($result['ok']);
            self::assertSame('catalog_unavailable', $result['error']['code']);
            $evidence = $result['error']['diagnostics'] ?? [];
            $representation = $evidence['representation_failure'] ?? [];
            self::assertSame('invalid_document_json', $representation['reason'] ?? null);
            self::assertSame($code, $representation['source_error_code']);
            self::assertSame($code === JSON_ERROR_DEPTH ? 128 : null, $representation['json_decode_max_depth'] ?? null);
            self::assertFalse($representation['request_not_sent']);
            $page = app(CapabilityDiscovery::class)->discover($owner, 'operations', targetId: $target->target_id);
            self::assertFalse($page['coverage_complete']);
            self::assertSame($evidence, $page['coverage'][0]['evidence']['diagnostics']);
            $failure = $ops->execute($owner, $target->target_id, 'GET', '/items', ['parameters' => []]);
            self::assertFalse($failure['ok']);
            self::assertSame('operation_definition_unavailable', $failure['error']['code']);
            self::assertTrue($failure['error']['api_request_not_sent']);
            self::assertSame('catalog_unavailable', $failure['error']['definition_evidence']['catalog_error_code']);
            self::assertSame($evidence, $failure['error']['definition_evidence']['diagnostics']);
        }
        self::assertSame(array_fill(0, 6, 'https://spec.example.test/api.json'), $calls);
    }

    public function test_document_protection_failure_preserves_safe_root_provenance(): void
    {
        [$target, $owner] = $this->fixture(['rest_auth_mode' => 'bearer',
            'rest_auth_secret' => 'fixture-catalog-secret', 'rest_spec_source' => 'url',
            'rest_spec_url' => 'https://spec.example.test/api.json']);
        $root = '';
        Http::fake(function (Request $request) use (&$root) {
            self::assertFalse($request->hasHeader('Authorization'));

            return Http::response($root, 200, ['Content-Type' => 'application/json']);
        });
        $ops = app(RestApiOperations::class);
        Log::spy();
        $benign = '{"openapi":"3.1.0","paths":{},"x-example":'.str_repeat('[', 80).'0'.str_repeat(']', 80).'}';
        self::assertSame('3.1.0', app(OpenApiOperationCatalog::class)->parse($benign)['openapi']);
        foreach ([
            'document_credential_overlap' => '{"openapi":"3.1.0","paths":{},"description":"fixture-catalog-secret"}',
            'document_protective_inspection_incomplete' => $benign,
        ] as $reason => $root) {
            $result = $ops->catalog($owner, $target->target_id);
            self::assertFalse($result['ok']);
            self::assertSame('catalog_unavailable', $result['error']['code']);
            $evidence = $result['error']['diagnostics'] ?? [];
            self::assertSame([
                'reason' => 'document_protective_inspection_withheld', 'failure_origin' => 'gateway_response',
                'failure_stage' => 'response_body', 'request_not_sent' => false,
            ], $evidence['representation_failure'] ?? null);
            $record = (string) DB::table('activity_events')->where('operation', 'rest-api-catalog')
                ->where('correlation_id', $result['error']['diagnostic_reference'])->orderByDesc('id')->value('diagnostic_context');
            self::assertSame($evidence['representation_failure'], json_decode($record, true, flags: JSON_THROW_ON_ERROR)['representation_failure']);
            self::assertStringNotContainsString('fixture-catalog-secret', $record);
            self::assertStringNotContainsString('fixture-catalog-secret', json_encode($result, JSON_THROW_ON_ERROR));
            $page = app(CapabilityDiscovery::class)->discover($owner, 'operations', targetId: $target->target_id);
            self::assertFalse($page['coverage_complete']);
            self::assertSame($evidence, $page['coverage'][0]['evidence']['diagnostics']);
            $failure = $ops->execute($owner, $target->target_id, 'GET', '/items', ['parameters' => []]);
            self::assertFalse($failure['ok']);
            self::assertTrue($failure['error']['api_request_not_sent']);
            self::assertSame($evidence, $failure['error']['definition_evidence']['diagnostics']);
            Log::shouldHaveReceived('warning')->withArgs(static function (string $message, array $context) use ($reason): bool {
                return ($context['operation'] ?? null) === 'rest-api-catalog'
                    && ($context['representation_failure']['reason'] ?? null) === $reason
                    && ! str_contains(json_encode($context, JSON_THROW_ON_ERROR), 'fixture-catalog-secret');
            })->times(3);
        }
        $root = '{"openapi":"3.1.0","paths":{"/available":{"get":{"operationId":"available"}}}}';
        self::assertSame(['available'], array_column($ops->catalog($owner, $target->target_id)['operations'], 'operation_id'));
        Http::assertSentCount(7);
    }

    public function test_local_document_protection_failure_has_no_remote_dispatch(): void
    {
        $document = '{"openapi":"3.1.0","paths":{},"x-example":'.str_repeat('[', 80).'0'.str_repeat(']', 80).'}';
        [$target, $owner] = $this->fixture(['rest_auth_mode' => 'bearer', 'rest_auth_secret' => 'fixture-catalog-secret',
            'rest_spec_source' => 'upload', 'rest_spec_file' => UploadedFile::fake()->createWithContent('openapi.json', $document)]);
        $result = app(RestApiOperations::class)->catalog($owner, $target->target_id);
        self::assertFalse($result['ok']);
        self::assertSame([
            'reason' => 'document_protective_inspection_withheld', 'failure_origin' => 'gateway_admission',
            'failure_stage' => 'admission', 'request_not_sent' => true,
        ], $result['error']['diagnostics']['representation_failure']);
        Http::assertNothingSent();
    }

    public function test_document_native_serialization_failure_is_not_a_decoder_or_transport_failure(): void
    {
        [$target, $owner] = $this->fixture(['rest_spec_source' => 'url', 'rest_spec_url' => 'https://spec.example.test/api.json']);
        $root = '{"openapi":"3.1.0","paths":{},"x-example":1e400}';
        self::assertSame('3.1.0', app(OpenApiOperationCatalog::class)->parse($root)['openapi']);
        Http::fake(fn () => Http::response($root, 200, ['Content-Type' => 'application/json']));
        $ops = app(RestApiOperations::class);
        $result = $ops->catalog($owner, $target->target_id);
        self::assertFalse($result['ok']);
        self::assertSame('catalog_unavailable', $result['error']['code']);
        $evidence = $result['error']['diagnostics']['representation_failure'];
        self::assertSame('document_serialization_failed', $evidence['reason']);
        self::assertSame(JSON_ERROR_INF_OR_NAN, $evidence['source_error_code']);
        self::assertSame('gateway_response', $evidence['failure_origin']);
        self::assertFalse($evidence['request_not_sent']);
        self::assertArrayNotHasKey('json_decode_max_depth', $evidence);
        $failure = $ops->execute($owner, $target->target_id, 'GET', '/items', ['parameters' => []]);
        self::assertTrue($failure['error']['api_request_not_sent']);
        self::assertSame($evidence, $failure['error']['definition_evidence']['diagnostics']['representation_failure']);
        Http::assertSentCount(2);
    }

    #[TestWith(['document_credential_overlap'])]
    #[TestWith(['document_protective_inspection_incomplete'])]
    #[TestWith(['document_serialization_failed'])]
    public function test_reference_protection_and_representation_failures_keep_usable_catalog_entries(string $reason): void
    {
        [$target, $owner] = $this->fixture(['rest_auth_mode' => 'bearer',
            'rest_auth_secret' => 'fixture-catalog-secret', 'rest_spec_source' => 'url',
            'rest_spec_url' => 'https://spec.example.test/api.json']);
        $root = json_encode(['openapi' => '3.1.0', 'paths' => [
            '/available' => ['get' => ['operationId' => 'available']],
            '/referenced' => ['$ref' => 'child.json'],
            '/alias' => ['$ref' => 'child.json'],
        ]], JSON_THROW_ON_ERROR);
        $child = match ($reason) {
            'document_credential_overlap' => '{"get":{"description":"fixture-catalog-secret"}}',
            'document_protective_inspection_incomplete' => '{"get":{"x-example":'.str_repeat('[', 80).'0'.str_repeat(']', 80).'}}',
            'document_serialization_failed' => '{"get":{"x-example":1e400}}',
        };
        $calls = [];
        Http::fake(function (Request $request) use (&$calls, $root, $child) {
            $calls[] = $request->url();

            return Http::response(str_ends_with($request->url(), 'api.json') ? $root : $child, 200, ['Content-Type' => 'application/json']);
        });
        Log::spy();
        $ops = app(RestApiOperations::class);
        $result = $ops->catalog($owner, $target->target_id);
        self::assertTrue($result['ok']);
        self::assertSame(['available'], array_column($result['operations'], 'operation_id'));
        self::assertFalse($result['catalog_projection']['complete']);
        self::assertArrayNotHasKey('reference_decode', $result);
        self::assertArrayNotHasKey('reference_capacity', $result);
        $inspection = $result['reference_inspection'];
        self::assertTrue(Str::isUuid($inspection['diagnostic_reference']));
        $reference = $inspection['diagnostic_reference'];
        unset($inspection['diagnostic_reference']);
        self::assertSame(1, $inspection['unavailable_documents']);
        self::assertSame($reason === 'document_serialization_failed' ? $reason : 'document_protective_inspection_withheld', $inspection['first_failure']['reason']);
        self::assertFalse($inspection['first_failure']['request_not_sent']);
        self::assertStringNotContainsString('fixture-catalog-secret', json_encode($result, JSON_THROW_ON_ERROR));
        $page = app(CapabilityDiscovery::class)->discover($owner, 'operations', targetId: $target->target_id);
        self::assertFalse($page['coverage_complete']);
        self::assertTrue(Str::isUuid($page['coverage'][0]['evidence']['reference_inspection']['diagnostic_reference']));
        self::assertSame($inspection, array_diff_key($page['coverage'][0]['evidence']['reference_inspection'], ['diagnostic_reference' => true]));
        $detail = app(CapabilityDiscovery::class)->detail($owner, $target->target_id,
            ['kind' => 'http', 'method' => 'GET', 'path' => '/referenced']);
        self::assertFalse($detail['ok']);
        self::assertSame('operation_unconfirmed', $detail['error']);
        self::assertTrue(Str::isUuid($detail['reference_inspection']['diagnostic_reference']));
        self::assertSame($inspection, array_diff_key($detail['reference_inspection'], ['diagnostic_reference' => true]));
        $failure = $ops->execute($owner, $target->target_id, 'GET', '/referenced', ['parameters' => []]);
        self::assertTrue($failure['error']['api_request_not_sent']);
        self::assertTrue(Str::isUuid($failure['error']['definition_evidence']['reference_inspection']['diagnostic_reference']));
        self::assertSame($inspection, array_diff_key($failure['error']['definition_evidence']['reference_inspection'], ['diagnostic_reference' => true]));
        Log::shouldHaveReceived('warning')->withArgs(static function (string $message, array $context) use ($reason, $reference): bool {
            return ($context['correlation_id'] ?? null) === $reference
                && ($context['representation_failure']['reason'] ?? null) === $reason;
        })->once();
        Log::shouldHaveReceived('warning')->withArgs(static function (string $message, array $context) use ($reason): bool {
            return ($context['operation'] ?? null) === 'rest-api-catalog'
                && ($context['error_code'] ?? null) === 'catalog_projection_incomplete'
                && ($context['representation_failure']['reason'] ?? null) === $reason
                && ! str_contains(json_encode($context, JSON_THROW_ON_ERROR), 'fixture-catalog-secret');
        })->times(4);
        self::assertSame(array_merge(...array_fill(0, 4, ['https://spec.example.test/api.json', 'https://spec.example.test/child.json'])), $calls);
    }

    public function test_reference_json_decoder_failure_keeps_other_operations_and_distinct_document_evidence(): void
    {
        [$target, $owner] = $this->fixture(['rest_spec_source' => 'url',
            'rest_spec_url' => 'https://spec.example.test/api.json']);
        $root = json_encode(['openapi' => '3.1.0', 'paths' => [
            '/available' => ['get' => ['operationId' => 'available']],
            '/referenced' => ['$ref' => 'child.json'],
            '/alias' => ['$ref' => 'child.json'],
        ]], JSON_THROW_ON_ERROR);
        $child = '{"get":{"operationId":"referenced","x-example":'.str_repeat('[', 140).'0'.str_repeat(']', 140).'}}';
        $calls = [];
        Http::fake(function (Request $request) use (&$calls, $root, $child) {
            $calls[] = $request->url();

            return Http::response(str_ends_with($request->url(), 'api.json') ? $root : $child, 200, ['Content-Type' => 'application/json']);
        });
        $ops = app(RestApiOperations::class);
        $result = $ops->catalog($owner, $target->target_id);
        self::assertTrue($result['ok']);
        self::assertSame(['available'], array_column($result['operations'], 'operation_id'));
        self::assertFalse($result['catalog_projection']['complete']);
        self::assertArrayNotHasKey('reference_capacity', $result);
        $decode = $result['reference_decode'] ?? [];
        self::assertSame(1, $decode['unavailable_documents'] ?? null);
        self::assertSame('invalid_document_json', $decode['first_failure']['reason']);
        self::assertSame(JSON_ERROR_DEPTH, $decode['first_failure']['source_error_code']);
        self::assertSame(128, $decode['first_failure']['json_decode_max_depth']);
        self::assertFalse($decode['first_failure']['request_not_sent']);
        $page = app(CapabilityDiscovery::class)->discover($owner, 'operations', targetId: $target->target_id);
        self::assertFalse($page['coverage_complete']);
        self::assertSame($decode, $page['coverage'][0]['evidence']['reference_decode']);
        $detail = app(CapabilityDiscovery::class)->detail($owner, $target->target_id,
            ['kind' => 'http', 'method' => 'GET', 'path' => '/referenced']);
        self::assertFalse($detail['ok']);
        self::assertSame('operation_unconfirmed', $detail['error']);
        self::assertSame($decode, $detail['reference_decode']);
        $failure = $ops->execute($owner, $target->target_id, 'GET', '/referenced', ['parameters' => []]);
        self::assertFalse($failure['ok']);
        self::assertTrue($failure['error']['api_request_not_sent']);
        self::assertSame($decode, $failure['error']['definition_evidence']['reference_decode']);
        self::assertSame(array_merge(...array_fill(0, 4, ['https://spec.example.test/api.json', 'https://spec.example.test/child.json'])), $calls);
    }

    public function test_root_document_capacity_failure_retains_numeric_evidence_and_incomplete_coverage(): void
    {
        [$target, $owner] = $this->fixture(['rest_spec_source' => 'url',
            'rest_spec_url' => 'https://spec.example.test/api.json']);
        config()->set(['bridge.http.api_document_max_bytes' => 1024, 'bridge.http.buffered_max_response_bytes' => 2048]);
        Http::fake(fn () => Http::response(str_repeat('x', 1025), 200, ['Content-Length' => '1025']));
        $result = app(RestApiOperations::class)->catalog($owner, $target->target_id);
        self::assertFalse($result['ok']);
        self::assertSame('response_too_large', $result['error']['code']);
        $evidence = $result['error']['diagnostics'];
        self::assertSame(1024, $evidence['limit_bytes']);
        self::assertSame(1025, $evidence['observed_bytes']);
        self::assertSame('gateway_response', $evidence['failure_origin']);
        self::assertFalse($evidence['request_not_sent']);
        self::assertStringContainsString('document', $result['error']['next_step']);
        $page = app(CapabilityDiscovery::class)->discover($owner, 'operations', targetId: $target->target_id);
        self::assertTrue($page['ok']);
        self::assertFalse($page['coverage_complete']);
        self::assertSame('response_too_large', $page['coverage'][0]['status']);
        self::assertSame($evidence, $page['coverage'][0]['evidence']['diagnostics']);
        Http::assertSentCount(2);
    }

    public function test_spec_assisted_request_preserves_document_capacity_evidence_without_api_dispatch(): void
    {
        [$target, $owner] = $this->fixture(['rest_spec_source' => 'url',
            'rest_spec_url' => 'https://spec.example.test/api.json']);
        config()->set(['bridge.http.api_document_max_bytes' => 1024, 'bridge.http.buffered_max_response_bytes' => 2048]);
        $requests = [];
        $root = str_repeat('x', 1025);
        Http::fake(function (Request $request) use (&$requests, &$root) {
            $requests[] = $request->url();

            return Http::response($root, 200, ['Content-Length' => (string) strlen($root)]);
        });
        $ops = app(RestApiOperations::class);
        $result = $ops->execute($owner, $target->target_id, 'GET', '/items', ['parameters' => []]);
        self::assertFalse($result['ok']);
        self::assertSame('operation_definition_unavailable', $result['error']['code']);
        self::assertTrue($result['error']['api_request_not_sent']);
        self::assertSame('response_too_large', $result['error']['definition_evidence']['catalog_error_code']);
        self::assertSame(1024, $result['error']['definition_evidence']['diagnostics']['limit_bytes']);
        self::assertSame(1025, $result['error']['definition_evidence']['diagnostics']['observed_bytes']);
        self::assertFalse($result['error']['definition_evidence']['diagnostics']['request_not_sent']);
        self::assertStringContainsString('document', $result['error']['next_step']);
        self::assertSame(['https://spec.example.test/api.json'], $requests);

        $requests = [];
        $root = str_pad(json_encode(['openapi' => '3.1.0', 'paths' => [
            '/items' => ['$ref' => 'child.json'],
        ]], JSON_THROW_ON_ERROR), 1024, ' ');
        $partial = $ops->execute($owner, $target->target_id, 'GET', '/items', ['parameters' => []]);
        self::assertFalse($partial['ok']);
        self::assertSame('operation_definition_unavailable', $partial['error']['code']);
        self::assertTrue($partial['error']['api_request_not_sent']);
        self::assertFalse($partial['error']['definition_evidence']['catalog_projection']['complete']);
        self::assertSame('document_graph_budget_exhausted', $partial['error']['definition_evidence']['reference_capacity']['first_failure']['reason']);
        self::assertSame(0, $partial['error']['definition_evidence']['reference_capacity']['first_failure']['limit_bytes']);
        self::assertSame(['https://spec.example.test/api.json'], $requests);
    }

    public function test_exhausted_document_graph_avoids_unusable_fetches_and_keeps_available_catalog_data(): void
    {
        [$target, $owner] = $this->fixture(['rest_spec_source' => 'url',
            'rest_spec_url' => 'https://spec.example.test/api.json']);
        $root = json_encode(['openapi' => '3.1.0', 'paths' => [
            '/available' => ['get' => ['operationId' => 'available']],
            '/referenced' => ['$ref' => 'child.json'],
            '/alias' => ['$ref' => 'child.json'],
        ]], JSON_THROW_ON_ERROR);
        $root = str_pad($root, 1024, ' ');
        $child = json_encode(['get' => ['operationId' => 'referenced']], JSON_THROW_ON_ERROR);
        config()->set(['bridge.http.api_document_max_bytes' => strlen($root), 'bridge.http.buffered_max_response_bytes' => 4096]);
        $calls = [];
        Http::fake(function (Request $request) use (&$calls, $root, &$child) {
            $calls[] = $request->url();

            return Http::response(str_ends_with($request->url(), 'api.json') ? $root : $child);
        });
        $api = app(RestApiOperations::class);
        $result = $api->catalog($owner, $target->target_id);
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame(['available'], array_column($result['operations'], 'operation_id'));
        self::assertFalse($result['catalog_projection']['complete']);
        self::assertSame(['https://spec.example.test/api.json'], $calls);
        self::assertSame(1, $result['reference_capacity']['unavailable_documents']);
        self::assertSame('document_graph_budget_exhausted', $result['reference_capacity']['first_failure']['reason']);
        self::assertSame(0, $result['reference_capacity']['first_failure']['limit_bytes']);
        self::assertTrue($result['reference_capacity']['first_failure']['request_not_sent']);

        $calls = [];
        $page = app(CapabilityDiscovery::class)->discover($owner, 'operations', targetId: $target->target_id);
        self::assertTrue($page['ok']);
        self::assertSame(['available'], array_column($page['items'], 'title'));
        self::assertFalse($page['coverage_complete']);
        self::assertSame($result['reference_capacity'], $page['coverage'][0]['evidence']['reference_capacity']);
        self::assertSame(['https://spec.example.test/api.json'], $calls);

        $calls = [];
        $detail = app(CapabilityDiscovery::class)->detail($owner, $target->target_id,
            ['kind' => 'http', 'method' => 'GET', 'path' => '/referenced']);
        self::assertFalse($detail['ok']);
        self::assertSame('operation_unconfirmed', $detail['error']);
        self::assertArrayNotHasKey('invocation', $detail);
        self::assertSame($result['reference_capacity'], $detail['reference_capacity']);
        self::assertSame(['https://spec.example.test/api.json'], $calls);

        // An available but too-small remaining decoded-document budget
        // cannot justify reporting absence or dropping the available items.
        $calls = [];
        config()->set('bridge.http.api_document_max_bytes', strlen($root) + 10);
        $partial = $api->catalog($owner, $target->target_id);
        self::assertTrue($partial['ok']);
        self::assertSame(['available'], array_column($partial['operations'], 'operation_id'));
        self::assertFalse($partial['catalog_projection']['complete']);
        self::assertSame(10, $partial['reference_capacity']['first_failure']['limit_bytes']);
        self::assertSame(strlen($child), $partial['reference_capacity']['first_failure']['observed_bytes']);
        self::assertFalse($partial['reference_capacity']['first_failure']['request_not_sent']);
        self::assertSame(['https://spec.example.test/api.json', 'https://spec.example.test/child.json'], $calls);

        $calls = [];
        config()->set('bridge.http.api_document_max_bytes', strlen($root) + strlen($child));
        $complete = $api->catalog($owner, $target->target_id);
        self::assertTrue($complete['ok']);
        self::assertSame(['available', 'referenced', 'referenced'], array_column($complete['operations'], 'operation_id'));
        self::assertTrue($complete['catalog_projection']['complete']);
        self::assertArrayNotHasKey('reference_capacity', $complete);
        self::assertSame(['https://spec.example.test/api.json', 'https://spec.example.test/child.json'], $calls);

        $calls = [];
        $child = str_pad($child, 3000, ' ');
        $oversized = $api->catalog($owner, $target->target_id);
        self::assertTrue($oversized['ok']);
        self::assertFalse($oversized['catalog_projection']['complete']);
        self::assertSame(['available'], array_column($oversized['operations'], 'operation_id'));
        self::assertSame(1, $oversized['reference_capacity']['unavailable_documents']);
        self::assertSame('response_too_large', $oversized['reference_capacity']['first_failure']['reason']);
        self::assertSame(strlen($root) + strlen(rtrim($child)), $oversized['reference_capacity']['first_failure']['limit_bytes']);
        self::assertSame(3000, $oversized['reference_capacity']['first_failure']['observed_bytes']);
        self::assertSame(['https://spec.example.test/api.json', 'https://spec.example.test/child.json'], $calls);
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
        $longId = str_repeat("\u{4E2D}", 340).'.txt';
        $longUrl = 'https://api.example.test/v1/items/'.rawurlencode($longId).'?tag=a&tag=b';
        Http::fake([
            'https://spec.example.test/api.json' => fn () => Http::response($document),
            'https://api.example.test/v1/items/alpha?tag=a&tag=b' => fn () => Http::response(['ok' => true]),
            $longUrl => fn () => Http::response(['ok' => true]),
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
        $longResult = $operations->execute($owner, $target->target_id, 'GET', '/items/{id}', [
            'parameters' => ['path' => ['id' => $longId], 'query' => ['tag' => ['a', 'b']]],
        ]);
        self::assertTrue($longResult['ok'], json_encode($longResult));
        Http::assertSent(fn (Request $r) => $r->url() === $longUrl);
    }

    public function test_openapi_components_maps_preserve_catalog_detail_and_native_request(): void
    {
        [$target, $owner] = $this->fixture(['rest_spec_source' => 'url',
            'rest_spec_url' => 'https://spec.example.test/api.json']);
        $documents = [
            ['{"openapi":"3.1.0","paths":{"/items":{"get":{"operationId":"items"}}},"components":{}}', []],
            ["openapi: 3.1.0\npaths: {/items: {get: {operationId: items}}}\ncomponents: {}", []],
            ['{"openapi":"3.1.0","paths":{"/items":{"get":{"operationId":"items"}}},"components":{"securitySchemes":{"token":{"type":"http","scheme":"bearer"}}}}',
                ['token' => ['type' => 'http', 'scheme' => 'bearer']]],
            ["openapi: 3.1.0\npaths: {/items: {get: {operationId: items}}}\ncomponents: {securitySchemes: {token: {type: http, scheme: bearer}}}",
                ['token' => ['type' => 'http', 'scheme' => 'bearer']]],
        ];
        $source = '';
        Http::fake(function (Request $request) use (&$source) {
            return match ($request->url()) {
                'https://spec.example.test/api.json' => Http::response($source),
                'https://api.example.test/v1/items' => Http::response(['ok' => true]),
                default => Http::response([], 404),
            };
        });
        $ops = app(RestApiOperations::class);
        $discovery = app(CapabilityDiscovery::class);
        foreach ($documents as [$source, $schemes]) {
            $page = $ops->catalog($owner, $target->target_id);
            self::assertTrue($page['ok'], json_encode($page));
            self::assertTrue($page['catalog_projection']['complete']);
            self::assertTrue($page['definition_projections'][0]['complete']);
            self::assertSame($schemes, $page['operations'][0]['security_schemes']);
            $detail = $discovery->detail($owner, $target->target_id, ['kind' => 'http', 'method' => 'GET', 'path' => '/items']);
            self::assertTrue($detail['definition_projection']['complete']);
            self::assertSame($page['operations'][0], $detail['operation']);
            $native = $ops->catalog($owner, $target->target_id, descriptive: false);
            self::assertSame($page['operations'], $native['operations']);
            self::assertSame($page['definition_projections'], $native['definition_projections']);
            self::assertTrue($ops->execute($owner, $target->target_id, 'GET', '/items', ['parameters' => []])['ok']);
        }
        Http::assertSentCount(20);
    }

    #[DataProvider('descriptiveReferenceDocuments')]
    public function test_openapi_descriptive_fidelity_across_root_references_discovery_and_native_request(string $child, string $tagPointer, string $filterPointer): void
    {
        [$target, $owner] = $this->fixture(['rest_spec_source' => 'url',
            'rest_spec_url' => 'https://spec.example.test/api.json']);
        $root = <<<'JSON'
{"openapi":"3.1.0","paths":{"/items":{"get":{"operationId":"items","parameters":[{"name":"count","in":"query","schema":{"type":"integer","default":18446744073709551615,"examples":[{},[]]}},{"$ref":"parameters.json#TAG_POINTER"},{"$ref":"parameters.json#FILTER_POINTER"}]}}}}
JSON;
        $root = str_replace(['TAG_POINTER', 'FILTER_POINTER'], [$tagPointer, $filterPointer], $root);
        $calls = [];
        Http::fake(function (Request $request) use ($root, $child, &$calls) {
            $calls[] = $request->url();

            return match ($request->url()) {
                'https://spec.example.test/api.json' => Http::response($root, 200, ['Content-Type' => 'application/json']),
                'https://spec.example.test/parameters.json' => Http::response($child, 200, ['Content-Type' => 'application/json']),
                'https://api.example.test/v1/items?count=7&tag=1.25' => Http::response(['ok' => true]),
                default => Http::response([], 404),
            };
        });
        $ops = app(RestApiOperations::class);
        $page = $ops->catalog($owner, $target->target_id);
        self::assertTrue($page['ok'], json_encode($page));
        self::assertTrue($page['definition_projections'][0]['complete']);
        self::assertSame([
            ['parameters', 0, 'schema', 'default'], ['parameters', 1, 'schema', 'default'],
        ], $page['definition_projections'][0]['representation']['numeric_paths']);
        $evidence = $page['document_representation'];
        self::assertSame(['numeric_precision_loss_detected' => true], $evidence['root']);
        self::assertSame(['affected_documents' => 1, 'numeric_precision_loss_detected' => 1], $evidence['references']);
        $reference = 'https://spec.example.test/parameters.json#'.$tagPointer;
        self::assertSame([[$reference, 'schema', 'default']], $evidence['resolved_references']['numeric_paths']);
        $wire = json_decode(json_encode($page, JSON_THROW_ON_ERROR), false, 512, JSON_THROW_ON_ERROR);
        $parameters = $wire->operations[0]->parameters;
        self::assertSame('18446744073709551615', $parameters[0]->schema->default);
        self::assertInstanceOf(\stdClass::class, $parameters[0]->schema->examples[0]);
        self::assertSame([], $parameters[0]->schema->examples[1]);
        self::assertSame('0.123456789012345678901', $parameters[1]->schema->default);
        self::assertInstanceOf(\stdClass::class, $parameters[1]->schema->example);
        self::assertSame('zero', $parameters[2]->schema->default->{'0'});
        self::assertSame('0.123456789012345678901', $wire->resolved_references->{$reference}->schema->default);
        self::assertSame(['https://spec.example.test/api.json', 'https://spec.example.test/parameters.json'], $calls);

        $discovery = app(CapabilityDiscovery::class);
        $summary = $discovery->discover($owner, 'operations', targetId: $target->target_id);
        self::assertTrue($summary['coverage_complete']);
        self::assertSame($evidence['root'], $summary['coverage'][0]['evidence']['document_representation']['root']);
        $detail = $discovery->detail($owner, $target->target_id, ['kind' => 'http', 'method' => 'GET', 'path' => '/items']);
        self::assertTrue($detail['definition_projection']['complete']);
        self::assertSame($evidence, $detail['document_representation']);
        self::assertSame(json_encode($page['operations'][0]), json_encode($detail['operation']));
        self::assertArrayHasKey('invocation', $detail);

        $result = $ops->execute($owner, $target->target_id, 'GET', '/items', [
            'parameters' => ['query' => ['count' => 7, 'tag' => 1.25]],
        ]);
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame('https://api.example.test/v1/items?count=7&tag=1.25', end($calls));
        self::assertCount(9, $calls);
    }

    public function test_yaml_scalar_fidelity_scope_is_disclosed_without_changing_native_dispatch(): void
    {
        [$target, $owner] = $this->fixture(['rest_spec_source' => 'url',
            'rest_spec_url' => 'https://spec.example.test/root.yaml']);
        $root = <<<'YAML'
openapi: 3.1.0
paths:
  /items:
    get:
      operationId: items
      parameters:
        - $ref: 'parameters.yaml#/Amount'
        - $ref: 'parameters.yaml#/Limit'
        - $ref: 'parameters.json#/Ratio'
YAML;
        $child = <<<'YAML'
Amount:
  name: amount
  in: query
  schema: {type: number, default: 0.123456789012345678901, examples: [{}, []]}
Limit:
  name: limit
  in: query
  schema: {type: integer, default: 18446744073709551615}
YAML;
        $json = '{"Ratio":{"name":"ratio","in":"query","schema":{"type":"number","default":0.123456789012345678901}}}';
        $calls = [];
        Http::fake(function (Request $request) use ($root, $child, $json, &$calls) {
            $calls[] = $request->url();

            return match ($request->url()) {
                'https://spec.example.test/root.yaml' => Http::response($root),
                'https://spec.example.test/parameters.yaml' => Http::response($child),
                'https://spec.example.test/parameters.json' => Http::response($json),
                'https://api.example.test/v1/items?amount=1.25&limit=2&ratio=0.125' => Http::response(['ok' => true]),
                default => Http::response([], 404),
            };
        });
        $ops = app(RestApiOperations::class);
        $page = $ops->catalog($owner, $target->target_id);
        self::assertTrue($page['ok'], json_encode($page));
        self::assertTrue($page['catalog_projection']['complete']);
        self::assertTrue($page['definition_projections'][0]['complete']);
        $evidence = $page['document_representation'] ?? [];
        self::assertSame(['yaml_scalar_fidelity_unverified' => true], $evidence['root'] ?? null);
        self::assertSame(['affected_documents' => 2, 'yaml_scalar_fidelity_unverified' => 1,
            'numeric_precision_loss_detected' => 1], $evidence['references']);
        self::assertSame([['parameters', 2, 'schema', 'default']], $page['definition_projections'][0]['representation']['numeric_paths']);
        self::assertSame([['https://spec.example.test/parameters.json#/Ratio', 'schema', 'default']], $evidence['resolved_references']['numeric_paths']);
        $params = $page['operations'][0]['parameters'];
        $native = $ops->catalog($owner, $target->target_id, descriptive: false);
        self::assertArrayNotHasKey('document_representation', $native);
        self::assertSame($native['operations'][0]['parameters'][0]['schema']['default'], $params[0]['schema']['default']);
        self::assertSame($native['operations'][0]['parameters'][1]['schema']['default'], $params[1]['schema']['default']);
        self::assertInstanceOf(\stdClass::class, $params[0]['schema']['examples'][0]);
        self::assertSame([], $params[0]['schema']['examples'][1]);
        self::assertSame('0.123456789012345678901', $params[2]['schema']['default']);
        $discovery = app(CapabilityDiscovery::class);
        $summary = $discovery->discover($owner, 'operations', targetId: $target->target_id);
        self::assertTrue($summary['coverage_complete']);
        self::assertSame($evidence['root'], $summary['coverage'][0]['evidence']['document_representation']['root']);
        self::assertSame($evidence['references'], $summary['coverage'][0]['evidence']['document_representation']['references']);
        $detail = $discovery->detail($owner, $target->target_id, ['kind' => 'http', 'method' => 'GET', 'path' => '/items']);
        self::assertTrue($detail['definition_projection']['complete']);
        self::assertSame($evidence, $detail['document_representation']);
        self::assertSame(json_encode($page['operations'][0]), json_encode($detail['operation']));
        self::assertArrayHasKey('invocation', $detail);
        self::assertTrue($ops->execute($owner, $target->target_id, 'GET', '/items', [
            'parameters' => ['query' => ['amount' => 1.25, 'limit' => 2, 'ratio' => 0.125]],
        ])['ok']);
        self::assertSame('https://api.example.test/v1/items?amount=1.25&limit=2&ratio=0.125', end($calls));
        self::assertCount(16, $calls);
    }

    public static function descriptiveReferenceDocuments(): array
    {
        $tag = '{"name":"tag","in":"query","schema":{"type":"number","default":0.123456789012345678901,"example":{}}}';
        $filter = '{"name":"filter","in":"query","schema":{"type":"object","default":{"0":"zero"}}}';

        return [
            'object root' => ['{"Tag":'.$tag.',"Filter":'.$filter.'}', '/Tag', '/Filter'],
            'array root' => ['['.$tag.','.$filter.']', '/0', '/1'],
        ];
    }

    public function test_authenticated_local_description_preserves_safe_typed_metadata(): void
    {
        $source = '{"openapi":"3.1.0","paths":{"/items":{"get":{"parameters":[{"name":"value","in":"query","schema":{"default":0.123456789012345678901,"examples":[{},[]]}}]}}}}';
        [$target, $owner] = $this->fixture(['rest_auth_mode' => 'bearer', 'rest_auth_secret' => 'fixture-catalog-secret',
            'rest_spec_source' => 'upload', 'rest_spec_file' => UploadedFile::fake()->createWithContent('openapi.json', $source)]);
        $result = app(RestApiOperations::class)->catalog($owner, $target->target_id);
        self::assertTrue($result['ok'], json_encode($result));
        self::assertTrue($result['definition_projections'][0]['complete']);
        self::assertSame([['parameters', 0, 'schema', 'default']], $result['definition_projections'][0]['representation']['numeric_paths']);
        $schema = json_decode(json_encode($result, JSON_THROW_ON_ERROR))->operations[0]->parameters[0]->schema;
        self::assertSame('0.123456789012345678901', $schema->default);
        self::assertInstanceOf(\stdClass::class, $schema->examples[0]);
        self::assertSame([], $schema->examples[1]);
        self::assertStringNotContainsString('fixture-catalog-secret', json_encode($result, JSON_THROW_ON_ERROR));
        Http::assertNothingSent();
    }

    public function test_swagger_and_openapi_query_defaults_preserve_exact_wire_bytes(): void
    {
        [$target, $owner] = $this->fixture(['rest_spec_source' => 'url',
            'rest_spec_url' => 'https://spec.example.test/api.json']);
        $parameters = [];
        foreach (['implicit' => null, 'csv' => 'csv', 'multi' => 'multi', 'ssv' => 'ssv', 'tsv' => 'tsv', 'pipes' => 'pipes'] as $name => $format) {
            $parameters[] = ['name' => $name, 'in' => 'query', 'type' => 'array', 'items' => ['type' => 'string'],
                ...($format === null ? [] : ['collectionFormat' => $format])];
        }
        $document = ['swagger' => '2.0', 'info' => ['title' => 'Fixture', 'version' => '1'],
            'paths' => ['/items' => ['get' => ['parameters' => $parameters, 'responses' => ['200' => ['description' => 'OK']]]]]];
        $urls = [];
        Http::fake(function (Request $request) use (&$document, &$urls) {
            if ($request->url() === 'https://spec.example.test/api.json') {
                return Http::response($document);
            }
            $urls[] = $request->url();

            return Http::response(['ok' => true]);
        });
        $ops = app(RestApiOperations::class);
        $values = array_fill_keys(array_column($parameters, 'name'), ['alpha', 'beta']);
        $result = $ops->execute($owner, $target->target_id, 'GET', '/items', ['parameters' => ['query' => $values]]);
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame('https://api.example.test/v1/items?implicit=alpha,beta&csv=alpha,beta&multi=alpha&multi=beta&ssv=alpha%20beta&tsv=alpha%09beta&pipes=alpha%7Cbeta', $urls[0]);

        $document = ['openapi' => '3.1.0', 'info' => ['title' => 'Fixture', 'version' => '1'],
            'paths' => ['/items' => ['get' => ['parameters' => [['name' => 'tag', 'in' => 'query', 'schema' => ['type' => 'array', 'items' => ['type' => 'string']]]],
                'responses' => ['200' => ['description' => 'OK']]]]]];
        $result = $ops->execute($owner, $target->target_id, 'GET', '/items', ['parameters' => ['query' => ['tag' => ['alpha', 'beta']]]]);
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame('https://api.example.test/v1/items?tag=alpha&tag=beta', $urls[1]);
        $result = $ops->execute($owner, $target->target_id, 'GET', '/items', ['query_pairs' => [
            ['name' => 'tag', 'value' => 'a,b'], ['name' => 'flag', 'value' => true], ['name' => 'tag', 'value' => 'beta'],
        ]]);
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame('https://api.example.test/v1/items?tag=a%2Cb&flag=true&tag=beta', $urls[2]);
        self::assertCount(3, $urls);
    }

    public function test_media_type_references_prove_exact_definitions_or_report_partial_without_blocking_direct(): void
    {
        [$target, $owner] = $this->fixture([
            'rest_spec_source' => 'url', 'rest_spec_url' => 'https://spec.example.test/openapi.json',
            'rest_auth_mode' => 'bearer', 'rest_auth_secret' => 'fixture-api-secret',
            'rest_doc_auth_mode' => 'bearer', 'rest_doc_auth_secret' => 'fixture-doc-secret',
            'rest_reference_origins' => 'https://schema.example.test',
        ]);
        $parameter = static fn (array $media): array => ['name' => 'filter', 'in' => 'query', 'content' => ['application/json' => $media]];
        $body = static fn (array $media): array => ['content' => ['application/json' => $media]];
        $local = ['$ref' => '#/components/mediaTypes/Payload'];
        $missing = ['$ref' => '#/components/mediaTypes/Missing'];
        $inline = ['schema' => ['type' => 'string']];
        $document = ['openapi' => '3.2.0', 'info' => ['title' => 'Fixture', 'version' => '1'],
            'paths' => [
                '/local' => ['post' => ['parameters' => [$parameter($local)], 'requestBody' => $body($local)]],
                '/external' => ['post' => ['parameters' => [$parameter(['$ref' => 'https://schema.example.test/media.json#/Payload'])], 'requestBody' => $body($inline)]],
                '/missing-param' => ['post' => ['parameters' => [$parameter($missing)], 'requestBody' => $body($inline)]],
                '/missing-body' => ['post' => ['parameters' => [$parameter($inline)], 'requestBody' => $body($missing)]],
                '/cycle' => ['post' => ['requestBody' => $body(['$ref' => '#/components/mediaTypes/Cycle'])]],
                '/bad-schema' => ['post' => ['requestBody' => $body(['$ref' => '#/components/mediaTypes/BadSchema'])]],
                '/bad-item-schema' => ['post' => ['requestBody' => ['content' => ['application/jsonl' => [
                    '$ref' => '#/components/mediaTypes/BadItemSchema',
                ]]]]],

                '/inline' => ['post' => ['parameters' => [$parameter($inline)], 'requestBody' => $body($inline)]],
                '/blocked' => ['post' => ['requestBody' => $body(['$ref' => 'https://blocked.example.test/media.json'])]],
            ],
            'components' => ['mediaTypes' => [
                'Payload' => ['schema' => ['$ref' => '#/components/schemas/Payload'], 'example' => ['value' => 'fixture']],
                'Cycle' => ['$ref' => '#/components/mediaTypes/Cycle'],
                'BadSchema' => ['schema' => ['$ref' => '#/components/schemas/Missing']],
                'BadItemSchema' => ['itemSchema' => ['$ref' => '#/components/schemas/Missing']],
            ], 'schemas' => ['Payload' => ['type' => 'object', 'properties' => ['value' => ['type' => 'string']]]]]];
        $dispatches = [];
        Http::fake(function (Request $request) use ($document, &$dispatches) {
            $url = $request->url();
            if ($url === 'https://spec.example.test/openapi.json') {
                self::assertTrue($request->hasHeader('Authorization', 'Bearer fixture-doc-secret'));

                return Http::response($document);
            }
            if (str_starts_with($url, 'https://schema.example.test/')) {
                self::assertFalse($request->hasHeader('Authorization'));

                return match ($url) {
                    'https://schema.example.test/media.json' => Http::response(['Payload' => ['schema' => ['$ref' => 'types.json#/Payload']]]),
                    'https://schema.example.test/types.json' => Http::response(['Payload' => ['type' => 'object']]),
                    default => Http::response([], 404),
                };
            }
            self::assertTrue(str_starts_with($url, 'https://api.example.test/v1/'));
            self::assertTrue($request->hasHeader('Authorization', 'Bearer fixture-api-secret'));
            $dispatches[] = $url;

            return Http::response(['ok' => true]);
        });
        $discovery = app(CapabilityDiscovery::class);
        $detail = static fn (string $path): array => $discovery->detail($owner, $target->target_id, ['kind' => 'http', 'method' => 'POST', 'path' => $path]);
        $localDetail = $detail('/local');
        self::assertTrue($localDetail['definition_projection']['complete'], json_encode($localDetail));
        self::assertArrayHasKey('invocation', $localDetail);
        self::assertSame(['value' => 'fixture'], $localDetail['operation']['parameters'][0]['content']['application/json']['example']);
        self::assertSame('object', $localDetail['operation']['request_body']['content']['application/json']['schema']['type']);
        self::assertArrayHasKey('https://spec.example.test/openapi.json#/components/mediaTypes/Payload', $localDetail['resolved_references']);
        self::assertArrayHasKey('https://spec.example.test/openapi.json#/components/schemas/Payload', $localDetail['resolved_references']);

        $external = $detail('/external');
        self::assertTrue($external['definition_projection']['complete'], json_encode($external));
        self::assertArrayHasKey('https://schema.example.test/media.json#/Payload', $external['resolved_references']);
        self::assertArrayHasKey('https://schema.example.test/types.json#/Payload', $external['resolved_references']);
        $inlineDetail = $detail('/inline');
        self::assertTrue($inlineDetail['definition_projection']['complete']);
        self::assertSame($inline, $inlineDetail['operation']['parameters'][0]['content']['application/json']);
        foreach (['/missing-param', '/missing-body', '/cycle', '/bad-schema', '/bad-item-schema', '/blocked'] as $path) {
            $partial = $detail($path);
            self::assertTrue($partial['ok'], json_encode($partial));
            self::assertFalse($partial['definition_projection']['complete'], $path);
            self::assertNotEmpty($partial['definition_projection']['issues']);
            self::assertArrayNotHasKey('invocation', $partial);
        }
        $ops = app(RestApiOperations::class);
        $rejected = $ops->execute($owner, $target->target_id, 'POST', '/missing-body', ['parameters' => ['query' => ['filter' => 'a']]]);
        self::assertSame('operation_definition_unavailable', $rejected['error']['code']);
        self::assertTrue($rejected['error']['api_request_not_sent']);
        self::assertFalse($rejected['error']['definition_evidence']['definition_projection']['complete']);
        self::assertArrayNotHasKey('reference_capacity', $rejected['error']['definition_evidence']);
        self::assertSame([], $dispatches);
        self::assertTrue($ops->execute($owner, $target->target_id, 'POST', '/missing-body', ['body_json' => '{}'])['ok']);
        self::assertSame(['https://api.example.test/v1/missing-body'], $dispatches);
        $wire = $ops->execute($owner, $target->target_id, 'POST', '/local', [
            'parameters' => ['query' => ['filter' => ['value' => 'fixture']]],
            'body_json' => '{"value":"fixture"}',
        ]);
        self::assertTrue($wire['ok'], json_encode($wire));
        self::assertSame('https://api.example.test/v1/local?filter=%7B%22value%22%3A%22fixture%22%7D', $dispatches[1]);
        Http::assertSent(fn (Request $r) => $r->url() === $dispatches[1]
            && $r->method() === 'POST' && $r->body() === '{"value":"fixture"}'
            && $r->hasHeader('Content-Type', 'application/json'));
        Http::assertNotSent(fn (Request $r) => str_contains($r->url(), 'blocked.example.test'));
    }

    public function test_successful_mutation_retains_known_outcome_with_incomplete_numeric_projection(): void
    {
        [$target, $owner] = $this->fixture(['rest_auth_mode' => 'bearer', 'rest_auth_secret' => 'fixture-token']);
        Http::fake(fn (Request $request) => Http::response(
            '{"amount":9007199254740993.0,"safe":true,"echo":"fixture-token"}', 201, ['Content-Type' => 'application/json']));
        $result = app(RestApiOperations::class)->execute($owner, $target->target_id, 'POST', '/items');
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame('completed', $result['outcome']);
        self::assertSame(201, $result['http_status']);
        self::assertSame('9007199254740993.0', $result['data']->amount);
        self::assertTrue($result['data']->safe);
        self::assertNull($result['data']->echo);
        self::assertFalse($result['projection']['complete']);
        self::assertTrue($result['projection']['numeric_values_as_strings']);
        self::assertFalse($result['retry_safe'] ?? false);
        Http::assertSentCount(1);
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

    public static function verificationUris(): array
    {
        return ['path' => ['/health'], 'fixed query' => ['/health?tenant=a%2fb&tag=one&tag=two']];
    }

    #[DataProvider('verificationUris')]
    public function test_admin_native_enrollment_settings_and_separate_checks(string $probe): void
    {
        $owner = $this->owner();
        $this->actingAs($owner);
        $input = $this->input(['connector_type' => 'generic_rest', 'rest_auth_mode' => 'api_key',
            'rest_key_location' => 'header', 'rest_key_name' => 'X-API-Key',
            'rest_auth_secret' => 'never-reflect-this-primary', 'rest_probe_path' => $probe,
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
        Http::fake(function (Request $request) use ($probe) {
            if ($request->method() === 'HEAD') {
                self::assertFalse($request->hasHeader('X-API-Key'));
                self::assertSame('https://api.example.test/v1', $request->url());

                return Http::response('', 401);
            }
            self::assertSame('https://api.example.test/v1'.$probe.(str_contains($probe, '?') ? '&' : '?').'account=never-reflect-this-extra', $request->url());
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
        // Native forms also submit inactive static inputs. Switching to
        // OAuth must neither reuse those credentials nor demand replacement.
        $this->put('/admin/targets/rest-fixture/configuration', [
            ...$edit, 'configuration_revision' => $adapter->configurationRevision($target),
            'rest_auth_mode' => 'user_oauth', 'rest_extra_auth' => [
                ['mode' => 'api_key', 'location' => 'header', 'name' => 'X-Inactive', 'secret' => null],
            ],
        ])->assertAdminRedirect('/admin/targets/rest-fixture');
        self::assertSame('user_oauth', GenericRestTargetConfig::forTarget($target)->auth_mode);
        self::assertNull(GenericRestTargetConfig::credential($target));
        Http::assertSentCount(2);
    }

    public function test_registered_probe_query_auth_conflict_does_not_dispatch(): void
    {
        [$target, $owner] = $this->fixture([
            'rest_auth_mode' => 'api_key', 'rest_key_location' => 'query', 'rest_key_name' => 'account',
            'rest_auth_secret' => 'fixture-credential-value', 'rest_probe_path' => '/health?account=fixture-routing-value',
        ]);
        Http::fake();
        $this->actingAs($owner)->post('/admin/targets/'.$target->target_id.'/test', ['rest_check' => 'authenticated'])
            ->assertSessionHasErrors('target')->assertSessionHas('diagnostic_code', 'probe_auth_query_conflict');
        self::assertNotSame('connected', $target->fresh()->getRawOriginal('connection_state'));
        Http::assertNothingSent();
    }

    public function test_configuration_revision_uses_the_rendered_configuration_snapshot(): void
    {
        [$target, $owner] = $this->fixture();
        $adapter = app(GenericRestTargetAdapter::class);
        $config = GenericRestTargetConfig::forTarget($target);
        $original = $adapter->configurationRevision($target);

        $this->actingAs($owner)->get('/admin/targets/rest-fixture/edit?section=api-connection')
            ->assertOk()->assertViewHas('configurationRevision', $original)
            ->assertViewHas('editConfigurationRevision', $original);

        // A later ordinary settings edit must not retroactively change the
        // revision of the configuration snapshot already rendered.
        GenericRestTargetConfig::query()->whereKey($target->getKey())->update(['probe_path' => '/health']);
        self::assertSame($original, $adapter->configurationRevisionForSnapshot($target, $config, null));
        self::assertNotSame($original, $adapter->configurationRevision($target));
    }

    public function test_configuration_recovery_does_not_overlay_a_stale_probe_draft_on_a_new_revision(): void
    {
        [$target, $owner] = $this->fixture();
        $adapter = app(GenericRestTargetAdapter::class);
        $path = '/admin/targets/rest-fixture/edit?section=api-connection';
        $page = $this->actingAs($owner)->get($path)->assertOk();
        $this->withCookie(config('session.cookie'), $page->getCookie(config('session.cookie'))->getValue());
        $original = $adapter->configurationRevision($target);

        // A newer, unrelated non-secret settings edit succeeds first.
        $adapter->updateConfiguration($target, $this->input([
            'configuration_revision' => $original, 'rest_probe_path' => '/current',
        ]));
        $current = $adapter->configurationRevision($target);
        self::assertNotSame($original, $current);
        $result = $this->from($path)->put('/admin/targets/rest-fixture/configuration', $this->input([
            'configuration_revision' => $original, 'rest_probe_path' => '/older-draft',
            'current_password' => 'CorrectHorse!234',
        ]))->assertAdminRedirect($path)->assertSessionHasErrors('configuration_revision');

        $this->get((string) $result->headers->get('Location'))->assertOk()
            ->assertViewHas('configurationRevision', $current)
            ->assertSee('value="/current"', false)
            ->assertDontSee('value="/older-draft"', false);
        self::assertSame('/current', GenericRestTargetConfig::forTarget($target)->probe_path);
        Http::assertNothingSent();
    }

    public function test_configuration_draft_recovery_checks_revision_even_after_early_validation_failure(): void
    {
        [$target, $owner] = $this->fixture();
        $adapter = app(GenericRestTargetAdapter::class);
        $path = '/admin/targets/rest-fixture/edit?section=api-connection';
        $page = $this->actingAs($owner)->get($path)->assertOk();
        $this->withCookie(config('session.cookie'), $page->getCookie(config('session.cookie'))->getValue());
        $original = $adapter->configurationRevision($target);

        $draft = $this->input([
            'configuration_revision' => $original, 'rest_probe_path' => '/draft',
            'rest_spec_source' => 'invalid', 'current_password' => 'CorrectHorse!234',
        ]);
        $reject = fn () => $this->from($path)->put('/admin/targets/rest-fixture/configuration', $draft)
            ->assertAdminRedirect($path)->assertSessionHasErrors('rest_spec_source');
        $same = $reject();
        $this->get((string) $same->headers->get('Location'))->assertOk()
            ->assertViewHas('configurationDraftStale', false)
            ->assertSee('value="/draft"', false);
        $later = $reject();

        // The rejected POST was current when sent, but a second tab saves
        // before the first tab claims its one-use validation feedback.
        $adapter->updateConfiguration($target, $this->input([
            'configuration_revision' => $original, 'rest_probe_path' => '/newer',
        ]));
        $this->get((string) $later->headers->get('Location'))->assertOk()
            ->assertViewHas('configurationDraftStale', true)
            ->assertSee('value="/newer"', false)
            ->assertSee('The previous draft was not applied.')
            ->assertDontSee('value="/draft"', false);
        Http::assertNothingSent();
    }

    public function test_separate_document_authentication_is_retained_on_unrelated_settings_edits(): void
    {
        [$target] = $this->fixture([
            'rest_spec_source' => 'url', 'rest_spec_url' => 'https://spec.example.test/openapi.json',
            'rest_doc_auth_mode' => 'bearer', 'rest_doc_auth_secret' => 'fixture-document-value',
        ]);
        $adapter = app(GenericRestTargetAdapter::class);
        $catalogRevision = GenericRestTargetConfig::forTarget($target)->catalogRevision();
        $edit = fn (array $fields) => $this->input([
            'configuration_revision' => $adapter->configurationRevision($target),
            'rest_spec_source' => 'url', 'rest_spec_url' => 'https://spec.example.test/openapi.json',
            ...$fields,
        ]);
        $adapter->updateConfiguration($target, $edit(['rest_probe_path' => '/health']));
        self::assertSame($catalogRevision, GenericRestTargetConfig::forTarget($target)->catalogRevision());
        $adapter->updateConfiguration($target, $edit([
            'rest_probe_path' => '/ready', 'rest_doc_auth_mode' => 'bearer', 'rest_doc_auth_secret' => '',
        ]));
        self::assertSame($catalogRevision, GenericRestTargetConfig::forTarget($target)->catalogRevision());
        $adapter->updateConfiguration($target, $edit(['rest_doc_auth_mode' => 'none']));
        self::assertNull(GenericRestTargetConfig::forTarget($target)->document_auth);
        self::assertNotSame($catalogRevision, GenericRestTargetConfig::forTarget($target)->catalogRevision());
        Http::assertNothingSent();
    }

    public function test_ordinary_rest_recovery_preserves_target_access_and_separate_catalog(): void
    {
        $fields = [
            'rest_auth_mode' => 'bearer', 'rest_probe_path' => '/health',
            'rest_spec_source' => 'url', 'rest_spec_url' => 'https://spec.example.test/openapi.json',
            'rest_reference_origins' => 'https://schema.example.test',
        ];
        [$target, $owner] = $this->fixture([
            ...$fields, 'rest_auth_secret' => 'fixture-original',
            'rest_doc_auth_mode' => 'bearer', 'rest_doc_auth_secret' => 'fixture-document',
            'ai_guidance' => 'Preserve this fixture guidance.',
        ]);
        $group = TargetGroup::query()->create(['name' => 'Recovery fixture scope']);
        DB::table('target_group_targets')->insert(['target_group_id' => $group->id, 'target_record_id' => $target->id]);
        $adapter = app(GenericRestTargetAdapter::class);
        $catalogRevision = GenericRestTargetConfig::forTarget($target)->catalogRevision();
        $route = $target->transportAuthorityFingerprint();
        $expected = 'fixture-original';
        Http::fake(function (Request $request) use (&$expected) {
            self::assertSame('https://api.example.test/v1/health', $request->url());
            self::assertTrue($request->hasHeader('Authorization', 'Bearer '.$expected));

            return Http::response(['accepted' => true]);
        });

        $this->actingAs($owner);
        $base = '/admin/targets/'.$target->target_id;
        $this->post($base.'/test', ['rest_check' => 'authenticated'])->assertAdminRedirect($base);
        self::assertSame('connected', $target->fresh()->getRawOriginal('connection_state'));
        $this->post($base.'/disconnect')->assertAdminRedirect($base);
        self::assertNull(GenericRestTargetConfig::credential($target));
        self::assertSame('disconnected', $target->fresh()->getRawOriginal('connection_state'));
        Http::assertSentCount(1);

        $this->get($base.'/edit?section=api-connection')->assertOk()->assertDontSee('fixture-original');
        $this->put($base.'/configuration', $this->input([
            ...$fields, 'configuration_revision' => $adapter->configurationRevision($target),
            'rest_auth_secret' => 'fixture-reconfigured', 'current_password' => 'CorrectHorse!234',
        ]))->assertAdminRedirect($base);
        self::assertNotNull(GenericRestTargetConfig::credential($target));
        self::assertSame('disconnected', $target->fresh()->getRawOriginal('connection_state'));
        self::assertSame($catalogRevision, GenericRestTargetConfig::forTarget($target)->catalogRevision());
        self::assertSame('/health', GenericRestTargetConfig::forTarget($target)->probe_path);
        self::assertSame($target->id, Target::query()->sole()->id);
        self::assertSame($target->target_id, $target->fresh()->target_id);
        self::assertSame($target->display_name, $target->fresh()->display_name);
        self::assertSame($target->ai_guidance, $target->fresh()->ai_guidance);
        self::assertSame($route, $target->fresh()->transportAuthorityFingerprint());
        $this->assertDatabaseHas('target_group_targets', ['target_group_id' => $group->id, 'target_record_id' => $target->id]);
        Http::assertSentCount(1);

        $expected = 'fixture-reconfigured';
        $this->post($base.'/test', ['rest_check' => 'authenticated'])->assertAdminRedirect($base);
        self::assertSame('connected', $target->fresh()->getRawOriginal('connection_state'));
        Http::assertSentCount(2);
    }

    public function test_primary_key_edit_retains_omitted_metadata_at_the_registered_binding(): void
    {
        [$target, $owner] = $this->fixture([
            'rest_auth_mode' => 'api_key', 'rest_key_location' => 'header',
            'rest_key_name' => 'X-Fixture', 'rest_auth_secret' => 'fixture-original',
        ]);
        $adapter = app(GenericRestTargetAdapter::class);
        $config = GenericRestTargetConfig::forTarget($target);
        $credential = GenericRestTargetConfig::credential($target);
        $edit = fn (array $changes = []) => $this->input([
            'rest_auth_mode' => 'api_key',
            'configuration_revision' => $adapter->configurationRevision($target),
            ...$changes,
        ]);

        $adapter->updateConfiguration($target, $edit(['rest_probe_path' => '/health']));
        $current = GenericRestTargetConfig::forTarget($target);
        self::assertSame($config->auth_options, $current->auth_options);
        self::assertSame($config->binding_id, $current->binding_id);
        self::assertSame('/health', $current->probe_path);
        self::assertSame($credential->dispatchFingerprint(), GenericRestTargetConfig::credential($target)->dispatchFingerprint());
        Http::assertNothingSent();

        $expected = 'fixture-original';
        Http::fake(function (Request $request) use (&$expected) {
            self::assertSame('https://api.example.test/v1/health', $request->url());
            self::assertTrue($request->hasHeader('X-Fixture', $expected));

            return Http::response(['accepted' => true]);
        });
        $ops = app(RestApiOperations::class);
        self::assertTrue($ops->execute($owner, $target->target_id, 'GET', '/health')['ok']);

        $adapter->updateConfiguration($target, $edit([
            'rest_probe_path' => '/health', 'rest_auth_secret' => 'fixture-replacement',
        ]));
        $current = GenericRestTargetConfig::forTarget($target);
        self::assertSame($config->auth_options, $current->auth_options);
        self::assertNotSame($credential->dispatchFingerprint(), GenericRestTargetConfig::credential($target)->dispatchFingerprint());
        self::assertSame($config->base_url, $current->base_url);
        Http::assertSentCount(1);

        $expected = 'fixture-replacement';
        self::assertTrue($ops->execute($owner, $target->target_id, 'GET', '/health')['ok']);
        Http::assertSentCount(2);
    }

    public function test_separate_document_key_edit_retains_omitted_metadata_and_validates_replacement(): void
    {
        $fields = [
            'rest_auth_mode' => 'bearer', 'rest_spec_source' => 'url',
            'rest_spec_url' => 'https://spec.example.test/openapi.json', 'rest_doc_auth_mode' => 'api_key',
        ];
        [$target, $owner] = $this->fixture([
            ...$fields, 'rest_auth_secret' => 'fixture-api-value',
            'rest_doc_key_location' => 'header', 'rest_doc_key_name' => 'X-Document',
            'rest_doc_auth_secret' => 'fixture-document-original',
        ]);
        $adapter = app(GenericRestTargetAdapter::class);
        $revision = GenericRestTargetConfig::forTarget($target)->catalogRevision();
        $apiFingerprint = GenericRestTargetConfig::credential($target)->dispatchFingerprint();
        $edit = fn (array $changes = []) => $this->input([
            ...$fields, 'configuration_revision' => $adapter->configurationRevision($target), ...$changes,
        ]);
        $name = 'X-Document';
        $value = 'fixture-document-original';
        Http::fake(function (Request $request) use (&$name, &$value) {
            self::assertSame('https://spec.example.test/openapi.json', $request->url());
            self::assertTrue($request->hasHeader($name, $value));
            self::assertFalse($request->hasHeader('Authorization'));

            return Http::response(['openapi' => '3.1.0', 'info' => ['title' => 'Fixture', 'version' => '1'],
                'paths' => ['/items' => ['get' => ['responses' => ['200' => ['description' => 'OK']]]]]]);
        });
        $check = fn () => self::assertTrue(app(RestApiOperations::class)->catalog($owner, $target->target_id)['ok']);

        $adapter->updateConfiguration($target, $edit());
        self::assertSame($revision, GenericRestTargetConfig::forTarget($target)->catalogRevision());
        $check();

        $adapter->updateConfiguration($target, $edit(['rest_doc_auth_secret' => 'fixture-document-rotated']));
        $value = 'fixture-document-rotated';
        $check();

        $revision = GenericRestTargetConfig::forTarget($target)->catalogRevision();
        try {
            $adapter->updateConfiguration($target, $edit(['rest_doc_key_name' => 'X-Document-Next']));
            self::fail('Changing a separate document binding without its replacement was accepted.');
        } catch (TargetConnectorFailure $exception) {
            self::assertSame('credential_unavailable', $exception->reason);
        }
        self::assertSame($revision, GenericRestTargetConfig::forTarget($target)->catalogRevision());
        $check();

        $adapter->updateConfiguration($target, $edit([
            'rest_doc_key_name' => 'X-Document-Next', 'rest_doc_auth_secret' => 'fixture-document-next',
        ]));
        $name = 'X-Document-Next';
        $value = 'fixture-document-next';
        $check();
        self::assertSame($apiFingerprint, GenericRestTargetConfig::credential($target)->dispatchFingerprint());
    }

    public function test_separate_document_edit_requires_its_own_owner_reuse_selection(): void
    {
        $fields = [
            'rest_auth_mode' => 'bearer', 'rest_spec_source' => 'url',
            'rest_spec_url' => 'https://spec.example.test/openapi.json', 'rest_doc_auth_mode' => 'api_key',
        ];
        [$target, $owner] = $this->fixture([
            ...$fields, 'rest_auth_secret' => 'fixture-api-value',
            'rest_doc_key_location' => 'header', 'rest_doc_key_name' => 'X-Document',
            'rest_doc_auth_secret' => 'fixture-document-value',
        ]);
        $adapter = app(GenericRestTargetAdapter::class);
        $config = GenericRestTargetConfig::forTarget($target);
        $original = $config->document_auth;
        $catalogRevision = $config->catalogRevision();
        $apiFingerprint = GenericRestTargetConfig::credential($target)->dispatchFingerprint();
        $revision = $adapter->configurationRevision($target);
        $edit = fn (array $changes = []) => $this->input([
            ...$fields, 'configuration_revision' => $revision,
            'rest_doc_key_name' => 'X-Document-Updated', ...$changes,
        ]);

        foreach ([
            [$edit(['reuse_saved_credential' => 'yes']), $owner],
            [$edit(['rest_doc_reuse_saved_credential' => 'yes']), null],
            [$edit(['rest_doc_reuse_saved_credential' => 'yes', 'rest_spec_url' => 'https://other.example.test/openapi.json']), $owner],
            [$edit(['rest_doc_reuse_saved_credential' => 'yes', 'rest_doc_auth_mode' => 'bearer']), $owner],
        ] as [$input, $actor]) {
            try {
                $adapter->updateConfiguration($target, $input, actor: $actor);
                self::fail('An incompatible or unapproved document edit was accepted.');
            } catch (TargetConnectorFailure $exception) {
                self::assertSame('credential_unavailable', $exception->reason);
            }
            self::assertSame($catalogRevision, GenericRestTargetConfig::forTarget($target)->catalogRevision());
        }

        // Ordinary same-binding save: no rotation or API change.
        $adapter->updateConfiguration($target, $edit([
            'rest_doc_key_name' => 'X-Document', 'rest_doc_reuse_saved_credential' => 'yes',
        ]), actor: $owner);
        self::assertSame($catalogRevision, GenericRestTargetConfig::forTarget($target)->catalogRevision());

        // Test the local Admin configuration transaction only. No provider
        // request or changed-binding dispatch is made by this fixture.
        $this->actingAs($owner)->put('/admin/targets/rest-fixture/configuration', $edit([
            'rest_doc_reuse_saved_credential' => 'yes', 'current_password' => 'wrong-fixture-password',
        ]))->assertSessionHasErrors('current_password');
        self::assertSame($catalogRevision, GenericRestTargetConfig::forTarget($target)->catalogRevision());
        $this->put('/admin/targets/rest-fixture/configuration', $edit([
            'rest_doc_reuse_saved_credential' => 'yes', 'current_password' => 'CorrectHorse!234',
        ]))->assertAdminRedirect('/admin/targets/rest-fixture');

        $current = GenericRestTargetConfig::forTarget($target);
        self::assertSame($config->spec_url, $current->spec_url);
        self::assertSame($original['origin'], $current->document_auth['origin']);
        self::assertSame('X-Document-Updated', $current->document_auth['bindings'][0]['name']);
        self::assertSame('header', $current->document_auth['bindings'][0]['location']);
        self::assertTrue(hash_equals($original['bindings'][0]['secret'], $current->document_auth['bindings'][0]['secret']));
        self::assertNotSame($catalogRevision, $current->catalogRevision());
        self::assertSame($apiFingerprint, GenericRestTargetConfig::credential($target)->dispatchFingerprint());
        self::assertSame($config->binding_id, $current->binding_id);
        $this->put('/admin/targets/rest-fixture/configuration', $edit([
            'rest_doc_reuse_saved_credential' => 'yes', 'current_password' => 'CorrectHorse!234',
        ]))->assertSessionHasErrors('configuration_revision');
        self::assertSame($current->catalogRevision(), GenericRestTargetConfig::forTarget($target)->catalogRevision());
        Http::assertNothingSent();
    }

    public function test_blank_basic_document_username_retains_the_existing_account_during_replacement(): void
    {
        $fields = [
            'rest_spec_source' => 'url', 'rest_spec_url' => 'https://spec.example.test/openapi.json',
            'rest_doc_auth_mode' => 'basic',
        ];
        [$target] = $this->fixture([
            ...$fields, 'rest_doc_auth_username' => 'fixture-document-user',
            'rest_doc_auth_secret' => 'fixture-original',
        ]);
        $adapter = app(GenericRestTargetAdapter::class);
        $config = GenericRestTargetConfig::forTarget($target);
        $adapter->updateConfiguration($target, $this->input([
            ...$fields, 'configuration_revision' => $adapter->configurationRevision($target),
            'rest_doc_auth_username' => null,
        ]));
        self::assertSame($config->catalogRevision(), GenericRestTargetConfig::forTarget($target)->catalogRevision());

        $adapter->updateConfiguration($target, $this->input([
            ...$fields, 'configuration_revision' => $adapter->configurationRevision($target),
            'rest_doc_auth_username' => null, 'rest_doc_auth_secret' => 'fixture-replacement',
        ]));
        $current = GenericRestTargetConfig::forTarget($target);
        self::assertSame($config->spec_url, $current->spec_url);
        self::assertSame('fixture-document-user', $current->document_auth['bindings'][0]['username']);
        self::assertNotSame($config->catalogRevision(), $current->catalogRevision());
        Http::assertNothingSent();
    }

    public function test_saved_credentials_can_be_edited_independently_without_reentering_other_bindings(): void
    {
        [$target, $owner] = $this->fixture([
            'rest_auth_mode' => 'basic', 'rest_auth_username' => 'fixture-user', 'rest_auth_secret' => 'fixture-initial',
            'rest_extra_auth' => [
                ['mode' => 'api_key', 'location' => 'header', 'name' => 'X-First', 'secret' => 'fixture-first'],
                ['mode' => 'api_key', 'location' => 'header', 'name' => 'X-Second', 'secret' => 'fixture-second'],
            ],
        ]);
        $adapter = app(GenericRestTargetAdapter::class);
        $edit = fn (array $fields = []) => $this->input([
            'rest_auth_mode' => 'basic', 'configuration_revision' => $adapter->configurationRevision($target), ...$fields,
        ]);
        $this->actingAs($owner)->get('/admin/targets/rest-fixture/edit?section=api-connection')
            ->assertOk()->assertSee('Saved additional credential 1')->assertSee('Saved additional credential 2')
            ->assertDontSee('fixture-initial')->assertDontSee('fixture-first')->assertDontSee('fixture-second')
            ->assertDontSee('fixture-user');
        $primary = 'fixture-initial';
        $first = 'fixture-first';
        $second = 'fixture-second';
        $third = null;
        Http::fake(function (Request $request) use (&$primary, &$first, &$second, &$third) {
            self::assertTrue($request->hasHeader('Authorization', 'Basic '.base64_encode('fixture-user:'.$primary)));
            foreach (['X-First' => $first, 'X-Second' => $second, 'X-Third' => $third] as $name => $value) {
                self::assertTrue($value === null ? ! $request->hasHeader($name) : $request->hasHeader($name, $value));
            }

            return Http::response(['accepted' => true]);
        });
        $ops = app(RestApiOperations::class);
        $check = fn () => self::assertTrue($ops->execute($owner, $target->target_id, 'GET', '/items')['ok']);
        $check();
        $original = GenericRestTargetConfig::credential($target)->dispatchFingerprint();
        $adapter->updateConfiguration($target, $edit());
        self::assertSame($original, GenericRestTargetConfig::credential($target)->dispatchFingerprint());
        $adapter->updateConfiguration($target, $edit(['rest_auth_secret' => 'fixture-primary-updated']));
        $primary = 'fixture-primary-updated';
        $check();
        $revision = $adapter->configurationRevision($target);
        $this->put('/admin/targets/rest-fixture/configuration', $edit([
            'current_password' => 'CorrectHorse!234',
            'rest_saved_auth' => [1 => ['secret' => 'fixture-first-updated']],
        ]))->assertAdminRedirect('/admin/targets/rest-fixture');
        $first = 'fixture-first-updated';
        $check();
        $this->put('/admin/targets/rest-fixture/configuration', $edit([
            'current_password' => 'CorrectHorse!234', 'configuration_revision' => $revision,
            'rest_saved_auth' => [1 => ['remove' => '1']],
        ]))->assertSessionHasErrors('configuration_revision');
        $check();
        $this->put('/admin/targets/rest-fixture/configuration', $edit([
            'current_password' => 'CorrectHorse!234',
            'rest_saved_auth' => [1 => ['remove' => '1', 'secret' => 'fixture-conflicting']],
        ]))->assertSessionHasErrors('rest_saved_auth');
        self::assertStringNotContainsString('fixture-conflicting', json_encode(session()->getOldInput()));
        $check();
        $adapter->updateConfiguration($target, $edit([
            'rest_saved_auth' => [2 => ['remove' => '1']],
            'rest_extra_auth' => [['mode' => 'api_key', 'location' => 'header', 'name' => 'X-Third', 'secret' => 'fixture-third']],
        ]));
        $second = null;
        $third = 'fixture-third';
        $check();
    }

    public function test_registered_query_description_supports_local_refs_and_current_api_credential_reuse(): void
    {
        $url = 'https://api.example.test/api.php?command=openapi&tag=a%2fb&tag=c+d';
        [$target, $owner] = $this->fixture([
            'rest_auth_mode' => 'api_key', 'rest_key_location' => 'query', 'rest_key_name' => 'access_key',
            'rest_auth_secret' => 'fixture-query-key',
            'rest_spec_source' => 'url', 'rest_spec_url' => $url, 'rest_doc_auth_mode' => 'api_credentials',
        ]);
        self::assertSame($url, GenericRestTargetConfig::forTarget($target)->spec_url);
        Http::fake(fn (Request $request) => match ($request->url()) {
            $url.'&access_key=fixture-query-key' => Http::response([
                'openapi' => '3.1.0', 'info' => ['title' => 'Fixture', 'version' => '1'],
                'paths' => [
                    '/items' => ['get' => [
                        'parameters' => [['$ref' => '#/components/parameters/Tag'], ['$ref' => 'external.json']],
                        'responses' => ['200' => ['description' => 'OK']],
                    ]],
                    '/unregistered-reference' => ['get' => [
                        'parameters' => [['$ref' => 'external.json?variant=other']],
                        'responses' => ['200' => ['description' => 'OK']],
                    ]],
                ],
                'components' => ['parameters' => ['Tag' => ['name' => 'tag', 'in' => 'query', 'schema' => ['type' => 'string']]]],
            ]),
            'https://api.example.test/external.json' => Http::response(['name' => 'limit', 'in' => 'query', 'schema' => ['type' => 'integer']]),
            default => Http::response([], 404),
        });
        $result = app(RestApiOperations::class)->catalog($owner, $target->target_id, exactMethod: 'GET', exactPath: '/items');
        self::assertTrue($result['ok'], json_encode($result));
        self::assertTrue($result['definition_projections'][0]['complete'], json_encode($result));
        self::assertArrayHasKey('#/components/parameters/Tag', $result['resolved_references']);
        self::assertArrayHasKey('https://api.example.test/external.json', $result['resolved_references']);
        self::assertStringNotContainsString('command=openapi', json_encode($result));
        self::assertStringNotContainsString('fixture-query-key', json_encode($result));
        Http::assertSentCount(2);
        Http::assertSent(fn (Request $request) => $request->url() === 'https://api.example.test/external.json');
        $unregistered = app(RestApiOperations::class)->catalog($owner, $target->target_id, exactMethod: 'GET', exactPath: '/unregistered-reference');
        self::assertTrue($unregistered['ok'], json_encode($unregistered));
        self::assertFalse($unregistered['definition_projections'][0]['complete']);
        Http::assertSentCount(3);
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), 'variant=other'));
        $adapter = app(GenericRestTargetAdapter::class);
        $this->actingAs($owner)->put('/admin/targets/rest-fixture/configuration', $this->input([
            'rest_auth_mode' => 'api_key', 'rest_key_location' => 'query', 'rest_key_name' => 'access_key',
            'rest_spec_source' => 'url', 'rest_spec_url' => $url.'&revision=2',
            'rest_doc_auth_mode' => 'api_credentials', 'current_password' => 'CorrectHorse!234',
            'configuration_revision' => $adapter->configurationRevision($target),
        ]))->assertSessionHasNoErrors();
        self::assertSame($url.'&revision=2', GenericRestTargetConfig::forTarget($target)->spec_url);
        self::assertTrue(GenericRestTargetConfig::forTarget($target)->usesApiDocumentAuth());
    }

    public function test_empty_description_query_has_one_root_identity_and_one_authenticated_fetch(): void
    {
        $url = 'https://api.example.test/api.php';
        [$target, $owner] = $this->fixture([
            'rest_auth_mode' => 'bearer', 'rest_auth_secret' => 'fixture-root-token',
            'rest_spec_source' => 'url', 'rest_spec_url' => $url.'?', 'rest_doc_auth_mode' => 'api_credentials',
        ]);
        self::assertSame($url, GenericRestTargetConfig::forTarget($target)->spec_url);
        Http::fake(function (Request $request) use ($url) {
            self::assertSame($url, $request->url());
            self::assertTrue($request->hasHeader('Authorization', 'Bearer fixture-root-token'));

            return Http::response([
                'openapi' => '3.1.0', 'info' => ['title' => 'Fixture', 'version' => '1'],
                'paths' => ['/items' => ['get' => ['parameters' => [['$ref' => '#/components/parameters/Tag']]]]],
                'components' => ['parameters' => ['Tag' => ['name' => 'tag', 'in' => 'query', 'schema' => ['type' => 'string']]]],
            ]);
        });
        $result = app(RestApiOperations::class)->catalog($owner, $target->target_id, exactMethod: 'GET', exactPath: '/items');
        self::assertTrue($result['ok'], json_encode($result));
        self::assertTrue($result['definition_projections'][0]['complete']);
        self::assertArrayHasKey($url.'#/components/parameters/Tag', $result['resolved_references']);
        Http::assertSentCount(1);
    }

    #[TestWith([true])]
    #[TestWith([false])]
    public function test_description_authentication_query_conflict_is_actionable_and_not_dispatched(bool $reuse): void
    {
        [$target, $owner] = $this->fixture([
            'rest_spec_source' => 'url', 'rest_spec_url' => 'https://api.example.test/api.php?command=openapi&access_key=fixture-private-routing-value',
            ...($reuse ? [
                'rest_auth_mode' => 'api_key', 'rest_key_location' => 'query', 'rest_key_name' => 'access_key',
                'rest_auth_secret' => 'fixture-credential-value', 'rest_doc_auth_mode' => 'api_credentials',
            ] : [
                'rest_doc_auth_mode' => 'api_key', 'rest_doc_key_location' => 'query', 'rest_doc_key_name' => 'access_key',
                'rest_doc_auth_secret' => 'fixture-credential-value',
            ]),
        ]);
        Http::fake();
        $result = app(RestApiOperations::class)->catalog($owner, $target->target_id);
        self::assertFalse($result['ok']);
        self::assertSame('document_auth_query_conflict', $result['error']['code']);
        self::assertStringContainsString('Description URL', $result['error']['next_step']);
        $event = DB::table('activity_events')->where('correlation_id', $result['error']['diagnostic_reference'])
            ->where('error_code', 'document_auth_query_conflict')->sole();
        $details = json_decode($event->diagnostic_context, true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($details['request_not_sent']);
        self::assertSame('gateway_admission', $details['failure_origin']);
        self::assertStringContainsString('conflicts', $details['source_error_message']);
        $evidence = json_encode([$result, $event], JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString('fixture-credential-value', $evidence);
        self::assertStringNotContainsString('fixture-private-routing-value', $evidence);
        Http::assertNothingSent();
    }

    #[TestWith(['https://api.example.test/openapi.json'])]
    #[TestWith(['https://api.example.test/openapi.json?command=openapi&tag=a%2fb&tag=c+d'])]
    public function test_live_description_reuses_current_api_authentication_without_forwarding_to_references(string $description): void
    {
        [$target, $owner] = $this->fixture([
            'rest_auth_mode' => 'bearer', 'rest_auth_secret' => 'fixture-current-token',
            'rest_spec_source' => 'url', 'rest_spec_url' => $description,
            'rest_doc_auth_mode' => 'api_credentials', 'rest_reference_origins' => 'https://schema.example.test',
        ]);
        $token = 'fixture-current-token';
        Http::fake(function (Request $request) use (&$token, $description) {
            $url = $request->url();
            if (in_array($url, [$description, 'https://api.example.test/v1/items'], true)) {
                self::assertTrue($request->hasHeader('Authorization', 'Bearer '.$token));
            } else {
                self::assertFalse($request->hasHeader('Authorization'));
            }

            return match ($url) {
                $description => Http::response([
                    'openapi' => '3.1.0', 'info' => ['title' => 'Fixture', 'version' => '1'],
                    'paths' => ['/items' => ['$ref' => 'items.json']],
                ]),
                'https://api.example.test/items.json' => Http::response([
                    'get' => ['parameters' => [['$ref' => 'https://schema.example.test/parameter.json']],
                        'responses' => ['200' => ['description' => 'OK']]],
                ]),
                'https://schema.example.test/parameter.json' => Http::response(['name' => 'optional', 'in' => 'query', 'schema' => ['type' => 'string']]),
                'https://api.example.test/v1/items' => Http::response(['accepted' => true]),
                default => Http::response([], 404),
            };
        });
        $ops = app(RestApiOperations::class);
        $check = function () use ($ops, $owner, $target, &$token): void {
            $result = $ops->catalog($owner, $target->target_id, exactMethod: 'GET', exactPath: '/items');
            self::assertTrue($result['ok'], json_encode($result));
            self::assertTrue($result['definition_projections'][0]['complete'], json_encode($result));
            self::assertStringNotContainsString($token, json_encode($result));
            self::assertTrue($ops->execute($owner, $target->target_id, 'GET', '/items', ['parameters' => []])['ok']);
        };
        $check();
        $adapter = app(GenericRestTargetAdapter::class);
        $edit = [
            'rest_auth_mode' => 'bearer', 'rest_spec_source' => 'url',
            'rest_spec_url' => $description,
            'rest_doc_auth_mode' => 'api_credentials', 'rest_reference_origins' => 'https://schema.example.test',
        ];
        $before = GenericRestTargetConfig::forTarget($target)->catalogRevision();
        $omitted = $edit;
        unset($omitted['rest_doc_auth_mode']);
        $adapter->updateConfiguration($target, $this->input([...$omitted, 'configuration_revision' => $adapter->configurationRevision($target)]));
        self::assertSame($before, GenericRestTargetConfig::forTarget($target)->catalogRevision());
        $adapter->updateConfiguration($target, $this->input([...$edit, 'configuration_revision' => $adapter->configurationRevision($target),
            'rest_auth_secret' => 'fixture-rotated-token']));
        $token = 'fixture-rotated-token';
        self::assertSame($before, GenericRestTargetConfig::forTarget($target)->catalogRevision());
        self::assertSame(['origin' => 'https://api.example.test', 'source' => 'api_credentials'], GenericRestTargetConfig::forTarget($target)->document_auth);
        $check();
        $this->actingAs($owner)->put('/admin/targets/rest-fixture/configuration', $this->input([
            ...$edit, 'rest_spec_url' => 'https://schema.example.test/other.json', 'current_password' => 'CorrectHorse!234',
            'configuration_revision' => $adapter->configurationRevision($target),
        ]))->assertSessionHasErrors('rest_doc_auth_mode');
        self::assertSame($before, GenericRestTargetConfig::forTarget($target)->catalogRevision());
    }

    public function test_service_oauth_document_reuse_observes_invalid_token_and_reacquires_without_reentry(): void
    {
        [$target, $owner] = $this->fixture([
            'rest_auth_mode' => 'client_credentials', 'rest_spec_source' => 'url',
            'rest_spec_url' => 'https://api.example.test/openapi.json', 'rest_doc_auth_mode' => 'api_credentials',
        ]);
        $oauth = app(GenericRestOAuth::class);
        $metadata = ['issuer' => 'https://auth.example.test', 'token_endpoint' => 'https://auth.example.test/token',
            'grant_types_supported' => ['client_credentials'], 'token_endpoint_auth_methods_supported' => ['client_secret_basic']];
        $oauth->configure($target, fn () => true, $oauth->revision($target), $metadata['issuer'], $metadata,
            'fixture-client', 'client_secret_basic', 'fixture-client-private', ['read'], null);
        $tokens = 0;
        $reject = false;
        Http::fake(function (Request $request) use (&$tokens, &$reject) {
            if ($request->url() === 'https://auth.example.test/token') {
                $tokens++;
                self::assertTrue($request->hasHeader('Authorization', 'Basic '.base64_encode('fixture-client:fixture-client-private')));

                return Http::response(['token_type' => 'Bearer', 'access_token' => 'fixture-service-'.$tokens, 'expires_in' => 3600]);
            }
            self::assertSame('https://api.example.test/openapi.json', $request->url());
            self::assertTrue($request->hasHeader('Authorization', 'Bearer fixture-service-'.$tokens));
            if ($reject) {
                return Http::response([], 401, ['WWW-Authenticate' => 'Bearer error="invalid_token"']);
            }

            return Http::response(['openapi' => '3.1.0', 'info' => ['title' => 'Fixture', 'version' => '1'],
                'paths' => ['/items' => ['get' => ['responses' => ['200' => ['description' => 'OK']]]]]]);
        });
        $ops = app(RestApiOperations::class);
        self::assertTrue($ops->catalog($owner, $target->target_id)['ok']);
        self::assertSame(1, $tokens);
        $reject = true;
        self::assertFalse($ops->catalog($owner, $target->target_id)['ok']);
        self::assertSame(1, $tokens);
        $reject = false;
        self::assertTrue($ops->catalog($owner, $target->target_id)['ok']);
        self::assertSame(2, $tokens);
        DownstreamOAuthProfile::invalidateConfiguredRoute($target);
        $oauth->configure($target, fn () => true, $oauth->revision($target), $metadata['issuer'], $metadata,
            'fixture-client', 'client_secret_basic', null, ['read'], null);
        self::assertTrue($ops->catalog($owner, $target->target_id)['ok']);
        self::assertSame(3, $tokens);
    }

    public function test_oauth_route_reapproval_preserves_registration_without_dispatch(): void
    {
        [$target, $owner] = $this->fixture(['rest_auth_mode' => 'client_credentials']);
        $oauth = app(GenericRestOAuth::class);
        $routes = app(TargetTransportBinding::class);
        $metadata = ['issuer' => 'https://auth.example.test', 'token_endpoint' => 'https://auth.example.test/token',
            'grant_types_supported' => ['client_credentials'], 'token_endpoint_auth_methods_supported' => ['client_secret_basic']];
        $guard = static fn (): bool => $owner->access_enabled;
        Http::fake();
        $oauth->configure($target, $guard, $oauth->revision($target), $metadata['issuer'], $metadata,
            'fixture-client', 'client_secret_basic', Str::random(32), ['read'], null);
        $initial = DownstreamOAuthProfile::forTarget($target);
        self::assertNotNull($initial);
        $registration = hash('sha256', json_encode($initial->encrypted_profile['registration'], JSON_THROW_ON_ERROR));
        $binding = GenericRestTargetConfig::forTarget($target)->binding_id;
        $targetId = $target->getKey();
        self::assertTrue($initial->matches($target, $binding));

        // A saved route record only: no listener, tunnel or remote provider.
        $relay = ConnectionRelay::query()->create([
            'relay_id' => 'metadata-fixture', 'display_name' => 'Metadata fixture',
            'control_host' => 'relay.example.test', 'control_port' => 22, 'control_user' => 'fixture',
            'control_host_key' => 'ssh-ed25519 '.base64_encode(pack('N', 11).'ssh-ed25519'.pack('N', 32).str_repeat('a', 32)),
            'local_socks_port' => 46081,
        ]);
        DB::table('connection_relays')->where('id', $relay->id)->update(['enabled' => true]);

        $previous = $initial;
        foreach ([$relay->relay_id, null] as $selection) {
            $target->refresh();
            self::assertTrue($routes->change($target, $routes->revision($target), $selection));
            $target->refresh();
            $unapproved = DownstreamOAuthProfile::forTarget($target);
            self::assertNotNull($unapproved);
            self::assertFalse($unapproved->matches($target, $binding));
            self::assertSame('', $unapproved->route_hash);
            self::assertSame($targetId, $target->getKey());
            self::assertSame($binding, GenericRestTargetConfig::forTarget($target)->binding_id);

            $oauth->configure($target, $guard, $oauth->revision($target), $metadata['issuer'], $metadata,
                'fixture-client', 'client_secret_basic', null, ['read'], null);
            $approved = DownstreamOAuthProfile::forTarget($target);
            self::assertNotNull($approved);
            self::assertTrue($approved->matches($target, $binding));
            self::assertNotSame($previous->revision, $approved->revision);
            self::assertSame($initial->callback_key, $approved->callback_key);
            self::assertNotSame($previous->encrypted_profile['grant_binding'], $approved->encrypted_profile['grant_binding']);
            self::assertTrue(hash_equals($registration, hash('sha256', json_encode(
                $approved->encrypted_profile['registration'], JSON_THROW_ON_ERROR))));
            $previous = $approved;
        }

        self::assertSame(1, DownstreamOAuthProfile::query()->whereKey($targetId)->count());
        self::assertSame(0, $target->credentials()->count());
        Http::assertNothingSent();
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

    #[DataProvider('verificationUris')]
    public function test_service_client_credentials_are_target_owned_cached_and_reacquired_without_api_replay(string $probe): void
    {
        [$target, $owner] = $this->fixture(['rest_auth_mode' => 'client_credentials', 'rest_probe_path' => $probe]);
        $oauth = app(GenericRestOAuth::class);
        $metadata = ['issuer' => 'https://auth.example.test', 'token_endpoint' => 'https://auth.example.test/token',
            'grant_types_supported' => ['client_credentials'], 'token_endpoint_auth_methods_supported' => ['client_secret_basic']];
        $oauth->configure($target, fn () => true, $oauth->revision($target), $metadata['issuer'], $metadata, 'client:rest',
            'client_secret_basic', 'client+private', ['read'], null);
        $tokenRequests = 0;
        $domainRequests = 0;
        $invalid = false;
        Http::fake(function (Request $request) use (&$tokenRequests, &$domainRequests, &$invalid, $probe) {
            if ($request->url() === 'https://auth.example.test/token') {
                $tokenRequests++;
                self::assertSame('client_credentials', $request['grant_type']);
                self::assertSame('read', $request['scope']);
                self::assertTrue($request->hasHeader('Authorization', 'Basic '.base64_encode('client%3Arest:client%2Bprivate')));
                self::assertArrayNotHasKey('resource', $request->data());

                return Http::response(['token_type' => 'Bearer', 'access_token' => 'service-token-'.$tokenRequests, 'expires_in' => 3600]);
            }
            self::assertContains($request->url(), ['https://api.example.test/v1/items', 'https://api.example.test/v1'.$probe]);
            if ($request->url() === 'https://api.example.test/v1'.$probe) {
                self::assertSame('GET', $request->method());
            }
            $domainRequests++;
            self::assertTrue($request->hasHeader('Authorization', 'Bearer service-token-'.$tokenRequests));
            if ($invalid) {
                return Http::response(['error' => 'expired'], 401, ['WWW-Authenticate' => 'Bearer error="invalid_token"']);
            }

            return Http::response(['count' => $domainRequests]);
        });
        $ops = app(RestApiOperations::class);
        for ($i = 0; $i < 2; $i++) {
            $result = $ops->execute($owner, $target->target_id, 'GET', '/items');
            self::assertTrue($result['ok'], json_encode($result));
        }
        self::assertSame(1, $tokenRequests);
        $grant = DownstreamOAuthGrantScope::forTarget($target)->credentials(DownstreamOAuthMachineGrant::PURPOSE)->sole();
        self::assertNull($grant->owner_user_id);
        self::assertStringNotContainsString('service-token', $grant->encrypted_payload);
        $invalid = true;
        $failed = $ops->execute($owner, $target->target_id, 'POST', '/items');
        self::assertFalse($failed['ok']);
        self::assertSame('unknown', $failed['outcome']);
        self::assertFalse($failed['retry_safe']);
        self::assertSame(3, $domainRequests);
        self::assertSame(1, $tokenRequests);
        $invalid = false;
        self::assertTrue($ops->execute($owner, $target->target_id, 'GET', '/items')['ok']);
        self::assertSame(2, $tokenRequests);
        self::assertSame(4, $domainRequests);
        $adapter = app(GenericRestTargetAdapter::class);
        $invalid = true;
        try {
            $adapter->test($target, fn () => true);
            self::fail('The rejected probe must remain a failure.');
        } catch (TargetConnectorFailure $failure) {
            self::assertSame('upstream_http_error', $failure->reason);
        }
        self::assertSame(5, $domainRequests);
        self::assertSame(2, $tokenRequests);
        self::assertFalse(DownstreamOAuthGrantScope::forTarget($target)->credentials(DownstreamOAuthMachineGrant::PURPOSE)->exists());
        $invalid = false;
        $adapter->test($target, fn () => true);
        self::assertSame(6, $domainRequests);
        self::assertSame(3, $tokenRequests);
        DownstreamOAuthProfile::invalidateConfiguredRoute($target);
        $this->actingAs($owner)->get('/admin/targets/'.$target->target_id)->assertOk()
            ->assertSee('Delete stored REST credentials')->assertDontSee('client+private');
        app(GenericRestTargetAdapter::class)->disconnect($target, fn () => true);
        $this->assertDatabaseHas('activity_events', ['target_id' => $target->target_id,
            'operation' => 'rest-provider-configure', 'outcome' => 'success']);
        $this->assertDatabaseHas('activity_events', ['target_id' => $target->target_id,
            'operation' => 'rest-target-disconnect', 'outcome' => 'success']);
        self::assertFalse(DownstreamOAuthGrantScope::forTarget($target)->credentials(DownstreamOAuthMachineGrant::PURPOSE)->exists());
        self::assertNull(DownstreamOAuthProfile::forTarget($target));
        self::assertFalse($ops->execute($owner, $target->target_id, 'GET', '/items')['ok']);
        self::assertSame(6, $domainRequests);
    }

    // The MariaDB group includes independent migration/race fixtures that
    // rebuild and commit outside RefreshDatabase. Do not seed the parent
    // process's migrated-schema cache before those fixtures run.
    #[Group('database-concurrency')]
    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function test_expired_personal_rest_grant_refreshes_with_request_budget_beyond_legacy_snapshot_capacity(): void
    {
        config()->set([
            'bridge.client.redirect_uri' => 'https://gateway.example.test/oauth/targets/callback',
            'api_http.rest_operation.connect_seconds' => 2,
            'api_http.rest_operation.request_seconds' => 5,
            'api_http.rest_operation.aggregate_seconds' => 180,
        ]);
        [$target, $owner] = $this->fixture(['rest_auth_mode' => 'user_oauth']);
        $oauth = app(GenericRestOAuth::class);
        $lifecycle = app(DownstreamOAuthLifecycle::class);
        $issuer = 'https://auth.example.test/issuer';
        $authorize = static fn () => true;
        $oauth->configure($target, $authorize, $oauth->revision($target), $issuer, [
            'issuer' => $issuer, 'authorization_endpoint' => 'https://auth.example.test/authorize',
            'token_endpoint' => 'https://auth.example.test/token',
            'grant_types_supported' => ['authorization_code', 'refresh_token'],
            'response_types_supported' => ['code'], 'code_challenge_methods_supported' => ['S256'],
            'token_endpoint_auth_methods_supported' => ['none'],
        ], 'personal-client', 'none', null, ['read'], null);
        $target->refresh();
        $binding = $oauth->binding($target, $owner, $authorize);
        $url = $oauth->link($target, $owner, $authorize, 'fixture-session');
        parse_str((string) parse_url($url, PHP_URL_QUERY), $params);
        $calls = [];
        $timeouts = [];
        $original = null;
        Http::globalMiddleware(static function (callable $handler) use (&$timeouts): callable {
            return static function ($request, array $options) use ($handler, &$timeouts) {
                if ((string) $request->getUri() === 'https://auth.example.test/token') {
                    $timeouts[] = [$options['connect_timeout'], $options['timeout']];
                }

                return $handler($request, $options);
            };
        });
        Http::fake(function (Request $request) use ($binding, $params, &$original, &$calls) {
            if ($request->url() === 'https://auth.example.test/token') {
                if ($request['grant_type'] === 'authorization_code') {
                    $calls[] = 'code';
                    self::assertSame($params['code_challenge'], rtrim(strtr(base64_encode(hash('sha256', $request['code_verifier'], true)), '+/', '-_'), '='));

                    return Http::response([
                        'token_type' => 'Bearer', 'access_token' => 'expired-access', 'refresh_token' => 'old-refresh', 'expires_in' => 0,
                    ]);
                }
                $calls[] = 'refresh';
                self::assertSame('refresh_token', $request['grant_type']);
                self::assertSame('old-refresh', $request['refresh_token']);
                $intent = $binding->scope->refreshIntents()->sole();
                self::assertSame($original->credential->id, $intent->credential_id);
                self::assertSame(1, (int) $intent->generation);
                self::assertSame(1, (int) $intent->attempts);
                self::assertNull($intent->request_timeout_seconds, 'Personal refresh does not use the WordPress recovery-time snapshot.');

                return Http::response([
                    'token_type' => 'Bearer', 'access_token' => 'rotated-access', 'refresh_token' => 'rotated-refresh', 'expires_in' => 3600,
                ]);
            }
            $calls[] = 'resource';
            self::assertSame('https://api.example.test/v1/items', $request->url());
            self::assertSame('POST', $request->method());
            self::assertTrue($request->hasHeader('Authorization', 'Bearer rotated-access'));
            self::assertFalse($binding->scope->refreshIntents()->exists());

            // A real authorization challenge must not replay this POST.
            return Http::response(['error' => 'expired'], 401, ['WWW-Authenticate' => 'Bearer error="invalid_token"']);
        });
        $lifecycle->complete($binding, $params['state'], 'fixture-session', $binding->registration->redirectUri, 'fixture-code', $issuer, null);
        $original = $lifecycle->current($binding);
        self::assertNotNull($original);
        self::assertSame(1, $original->generation);
        self::assertFalse($original->tokens->accessUsable(CarbonImmutable::now()));
        config()->set([
            'api_http.rest_operation.request_seconds' => 65536,
            'api_http.rest_operation.aggregate_seconds' => 3,
        ]);
        $result = app(RestApiOperations::class)->execute($owner, $target->target_id, 'POST', '/items');
        self::assertSame(['code', 'refresh', 'resource'], $calls, json_encode($result));
        Http::assertSentCount(3);
        self::assertCount(2, $timeouts);
        self::assertGreaterThan(0, $timeouts[1][1]);
        self::assertLessThanOrEqual(3, $timeouts[1][1]);
        self::assertLessThanOrEqual(min(2, $timeouts[1][1]), $timeouts[1][0]);
        self::assertFalse($result['ok']);
        self::assertSame(401, $result['http_status']);
        self::assertSame('unknown', $result['outcome']);
        self::assertFalse($result['retry_safe']);
        $settled = $lifecycle->current($oauth->binding($target, $owner, $authorize));
        self::assertNotNull($settled);
        self::assertSame($original->credential->id, $settled->credential->id);
        self::assertSame(2, $settled->generation);
        self::assertSame('rotated-access', $settled->tokens->accessToken());
        self::assertSame('rotated-refresh', $settled->tokens->refreshToken());
        self::assertTrue($settled->refreshRequired);
        self::assertFalse($binding->scope->refreshIntents()->exists());
    }

    #[DataProvider('verificationUris')]
    public function test_personal_oauth_native_admin_review_handoff_and_account_isolation(string $probe): void
    {
        config()->set('bridge.client.redirect_uri', 'https://gateway.example.test/oauth/targets/callback');
        [$target, $owner] = $this->fixture(['rest_auth_mode' => 'user_oauth', 'rest_probe_path' => $probe]);
        $other = $this->owner();
        $oauth = app(GenericRestOAuth::class);
        $issuer = 'https://auth.example.test/issuer';
        $metadata = ['issuer' => $issuer, 'authorization_endpoint' => 'https://auth.example.test/authorize',
            'token_endpoint' => 'https://auth.example.test/token', 'grant_types_supported' => ['authorization_code', 'refresh_token'],
            'response_types_supported' => ['code'], 'code_challenge_methods_supported' => ['S256'], 'token_endpoint_auth_methods_supported' => ['none']];
        $key = DownstreamOAuthClientDocument::callbackKey((string) $target->getKey(), $issuer);
        $params = [];
        $calls = [];
        Http::fake(function (Request $request) use ($metadata, &$params, &$calls, $probe) {
            if ($request->url() === 'https://auth.example.test/.well-known/oauth-authorization-server/issuer') {
                self::assertFalse($request->hasHeader('Authorization'));

                return Http::response($metadata);
            }
            if ($request->url() === 'https://auth.example.test/token') {
                self::assertArrayNotHasKey('resource', $request->data());
                if ($request['grant_type'] === 'refresh_token') {
                    self::assertSame('refresh-alpha', $request['refresh_token']);

                    return Http::response(['token_type' => 'Bearer', 'access_token' => 'personal-alpha-refreshed', 'expires_in' => 3600]);
                }
                $code = $request['code'];
                self::assertSame($params[$code]['code_challenge'], rtrim(strtr(base64_encode(hash('sha256', $request['code_verifier'], true)), '+/', '-_'), '='));

                return Http::response(['token_type' => 'Bearer', 'access_token' => 'personal-'.$code, 'refresh_token' => 'refresh-'.$code, 'expires_in' => $code === 'alpha' ? 0 : 3600]);
            }
            self::assertContains($request->url(), ['https://api.example.test/v1'.$probe, 'https://api.example.test/v1/health']);
            $calls[] = $request->header('Authorization')[0];

            return Http::response(['ok' => true]);
        });
        $base = '/admin/targets/'.$target->target_id;
        $page = $this->actingAs($owner)->get($base)->assertOk()->assertSee('OAuth provider settings')->assertSee('Your connection');
        $this->withCookie(config('session.cookie'), $page->getCookie(config('session.cookie'))->getValue());
        $reviewUrl = $this->post($base.'/rest-oauth-provider/discover', ['issuer' => $issuer])->assertRedirect()->headers->get('Location');
        parse_str((string) parse_url($reviewUrl, PHP_URL_QUERY), $review);
        $this->get($reviewUrl)->assertOk()->assertSee('Review discovered provider');
        $this->post($base.'/rest-oauth-provider/approve', ['revision' => $oauth->revision($target), 'review' => $review['review'],
            'issuer' => $issuer, 'client_id' => 'personal-client', 'client_auth_method' => 'none',
            'scopes' => 'read', 'assertion_audience' => 'endpoint', 'current_password' => 'CorrectHorse!234'])->assertAdminRedirect($base);
        self::assertSame('ready', DownstreamOAuthProfile::forTarget($target)?->encrypted_profile['state']);
        // An authentic provider denial returns to this account. An
        // unrelated state still follows the generic callback failure path.
        $handoff = $this->post($base.'/oauth-account/link')->assertRedirect()->headers->get('Location');
        $html = $this->get($handoff)->assertOk()->getContent();
        $dom = new \DOMDocument;
        $dom->loadHTML($html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        $href = (new \DOMXPath($dom))->evaluate('string(//a[contains(@href,"auth.example.test/authorize")]/@href)');
        parse_str((string) parse_url($href, PHP_URL_QUERY), $denialParams);
        $this->get('/oauth/targets/callback/'.$key.'?'.http_build_query([
            'state' => $denialParams['state'], 'error' => 'access_denied',
        ]))->assertAdminRedirect($base.'/oauth-account')->assertSessionHasErrors('target');
        $this->get('/oauth/targets/callback/'.$key.'?'.http_build_query([
            'state' => Str::random(64), 'error' => 'access_denied',
        ]))->assertAdminRedirect('/admin/targets');
        self::assertSame(0, $target->credentials()->count());
        Http::assertNotSent(fn (Request $r) => $r->url() === 'https://auth.example.test/token');
        foreach ([[$owner, 'alpha'], [$other, 'beta']] as [$actor, $code]) {
            $this->actingAs($actor)->withCookie(config('session.cookie'), Str::random(40));
            $handoff = $this->post($base.'/oauth-account/link')->assertRedirect()->headers->get('Location');
            $html = $this->get($handoff)->assertOk()->getContent();
            $dom = new \DOMDocument;
            $dom->loadHTML($html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
            $href = (new \DOMXPath($dom))->evaluate('string(//a[contains(@href,"auth.example.test/authorize")]/@href)');
            parse_str((string) parse_url($href, PHP_URL_QUERY), $params[$code]);
            self::assertArrayNotHasKey('resource', $params[$code]);
            $callback = '/oauth/targets/callback/'.$key.'?'.http_build_query(['state' => $params[$code]['state'], 'code' => $code]);
            $this->get($callback)->assertRedirect();
            $this->get($base.'/oauth-account')->assertOk()->assertDontSee('personal-'.$code);
            $this->post($base.'/oauth-account/test')->assertRedirect()->assertSessionHas('status');
            Http::assertSent(fn (Request $r) => $r->url() === 'https://api.example.test/v1'.$probe);
            request()->attributes->remove(VerifiedExecutionContext::REQUEST_ATTRIBUTE);
            $result = app(RestApiOperations::class)->execute($actor, $target->target_id, 'GET', '/health');
            self::assertTrue($result['ok'], json_encode($result));
        }
        self::assertContains('Bearer personal-alpha-refreshed', $calls);
        self::assertContains('Bearer personal-beta', $calls);
        self::assertSame(2, $target->credentials()->count());
        self::assertNull(GenericRestTargetConfig::credential($target));
        $this->actingAs($owner)->post($base.'/oauth-account/disconnect', ['confirm_disconnect' => 'yes'])->assertRedirect();
        self::assertFalse(DownstreamOAuthGrantScope::forUser($target, $owner)->credentials($oauth::PURPOSE)->exists());
        self::assertTrue(DownstreamOAuthGrantScope::forUser($target, $other)->credentials($oauth::PURPOSE)->exists());
    }

    private function owner(): User
    {
        return User::query()->create(['name' => 'Owner', 'email' => Str::random(12).'@example.test',
            'password' => bcrypt('CorrectHorse!234'), 'role' => 'owner', 'target_scope_mode' => 'all',
            'access_enabled' => true, 'ai_access_enabled' => true]);
    }

    public function test_rest_oauth_tls_change_invalidates_revision_and_profile(): void
    {
        [$target, $owner] = $this->fixture(['rest_auth_mode' => 'client_credentials']);
        $oauth = app(GenericRestOAuth::class);
        $guard = static fn () => true;
        $issuer = 'https://auth.example.test';
        $oauth->configure($target, $guard, $oauth->revision($target), $issuer, [
            'issuer' => $issuer, 'token_endpoint' => $issuer.'/token',
            'grant_types_supported' => ['client_credentials'], 'token_endpoint_auth_methods_supported' => ['client_secret_basic'],
        ], 'rest-client', 'client_secret_basic', 'fixture-secret', ['read'], null);
        $target->refresh();
        $revision = $oauth->revision($target);
        GenericRestTargetConfig::forTarget($target)->forceFill(['verify_tls' => false])->save();
        self::assertNotSame($revision, $oauth->revision($target));
        $this->expectException(OutboundRequestException::class);
        $oauth->prepare($target, GenericRestTargetConfig::forTarget($target), $owner, $guard);
    }

    #[TestWith(['user_oauth'])]
    #[TestWith(['client_credentials'])]
    public function test_rest_oauth_http_invalid_token_challenge_with_metadata_does_not_replay(string $mode): void
    {
        config()->set('bridge.client.redirect_uri', 'https://gateway.example.test/oauth/targets/callback');
        [$target, $owner] = $this->fixture(['rest_auth_mode' => $mode, 'rest_base_url' => 'http://api.example.test:4040/manage']);
        $oauth = app(GenericRestOAuth::class);
        $guard = static fn () => true;
        $issuer = 'https://auth.example.test';
        $oauth->configure($target, $guard, $oauth->revision($target), $issuer, [
            'issuer' => $issuer, 'authorization_endpoint' => $issuer.'/authorize', 'token_endpoint' => $issuer.'/token',
            'grant_types_supported' => ['authorization_code', 'refresh_token', 'client_credentials'],
            'response_types_supported' => ['code'], 'code_challenge_methods_supported' => ['S256'],
            'token_endpoint_auth_methods_supported' => ['client_secret_basic'],
        ], 'rest-client', 'client_secret_basic', 'fixture-secret', ['read'], null);
        $target->refresh();
        Http::fake(fn (Request $request) => $request->url() === $issuer.'/token'
            ? Http::response(['token_type' => 'Bearer', 'access_token' => 'fixture-access', 'expires_in' => 3600])
            : Http::response([], 401, ['WWW-Authenticate' => 'Bearer error="invalid_token", resource_metadata="http://api.example.test:4040/.well-known/oauth-protected-resource"']));
        if ($mode === 'user_oauth') {
            $binding = $oauth->binding($target, $owner, $guard);
            $url = $oauth->link($target, $owner, $guard, 'fixture-session');
            parse_str((string) parse_url($url, PHP_URL_QUERY), $params);
            $lifecycle = app(DownstreamOAuthLifecycle::class);
            $lifecycle->complete($binding, $params['state'], 'fixture-session', $binding->registration->redirectUri, 'fixture-code', $issuer, null);
        }
        $result = app(RestApiOperations::class)->execute($owner, $target->target_id, 'POST', '/items');
        self::assertSame(401, $result['http_status'], json_encode($result));
        Http::assertSentCount(2);
        if ($mode === 'user_oauth') {
            self::assertTrue($lifecycle->current($binding)->refreshRequired);
        } else {
            $oauth->prepare($target, GenericRestTargetConfig::forTarget($target), $owner, $guard);
            Http::assertSentCount(3);
        }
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
