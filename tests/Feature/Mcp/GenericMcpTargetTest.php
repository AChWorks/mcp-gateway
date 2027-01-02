<?php

namespace Tests\Feature\Mcp;

use App\Application\Access\UserAccessManager;
use App\Application\Discovery\CapabilityDiscovery;
use App\Application\Targets\GenericMcpOperations;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpClient;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetAdapter;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetConfig;
use App\Infrastructure\Http\DnsResolver;
use App\Infrastructure\Mcp\OutboundMcpConnection;
use App\Infrastructure\Mcp\OutboundMcpFailure;
use App\Infrastructure\Mcp\OutboundMcpLineChannel;
use App\Models\User;
use GuzzleHttp\Psr7\ServerRequest;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Mcp\Server;
use Mcp\Server\Session\InMemorySessionStore;
use Mcp\Server\Transport\Http\Middleware\CorsMiddleware;
use Mcp\Server\Transport\Http\Middleware\DnsRebindingProtectionMiddleware;
use Mcp\Server\Transport\StreamableHttpTransport;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

final class GenericMcpTargetTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return ['1.1.1.1'];
            }
        });
        Http::preventStrayRequests();
    }

    private function owner(): User
    {
        return User::query()->create(['name' => 'Fixture owner', 'email' => 'owner@example.test', 'password' => 'Test-only-password-123!', 'role' => 'owner', 'target_scope_mode' => 'all', 'access_enabled' => true, 'ai_access_enabled' => true]);
    }

    private function register(string $mode = 'bearer', string $token = 'fixture-secret-one', string $endpoint = 'https://peer.example.test/mcp/'): Target
    {
        return app(GenericMcpTargetAdapter::class)->register([
            'target_id' => 'mcp-demo',
            'display_name' => 'MCP demo',
            'mcp_endpoint_url' => $endpoint,
            'mcp_auth_mode' => $mode,
            'mcp_bearer_token' => $mode === 'bearer' ? $token : null,
        ]);
    }

    public function test_tls_choice_survives_reload_is_scoped_to_its_target_and_fences_old_bindings(): void
    {
        $adapter = app(GenericMcpTargetAdapter::class);
        $url = 'https://peer.example.test:4040/manage/mcp';
        $target = $adapter->register([
            'target_id' => 'tls-test', 'display_name' => 'TLS test', 'mcp_endpoint_url' => $url,
            'mcp_auth_mode' => 'none', 'mcp_verify_tls' => '0',
        ]);
        $config = GenericMcpTargetConfig::forTarget($target);
        self::assertFalse($config->verify_tls);
        self::assertTrue(GenericMcpTargetConfig::forTarget($this->register('none'))->verify_tls);
        $original = $adapter->configurationRevision($target);
        $input = ['mcp_endpoint_url' => $url, 'mcp_auth_mode' => 'none', 'configuration_revision' => $original];
        $adapter->updateConfiguration($target, $input);
        self::assertFalse($config->fresh()->verify_tls);
        $this->actingAs($this->owner());
        $this->get('/admin/targets/tls-test/edit')->assertOk()->assertSee('name="mcp_verify_tls"', false);
        $this->get('/admin/targets/tls-test')->assertOk()->assertSee('Public HTTPS (certificate verification off)');
        $this->put('/admin/targets/tls-test/configuration', [...$input, 'mcp_verify_tls' => '1',
            'current_password' => 'Test-only-password-123!',
        ])->assertSessionHasNoErrors();
        self::assertTrue($config->fresh()->verify_tls);
        self::assertNotSame($original, $adapter->configurationRevision($target));
        self::assertNotSame($config->binding_id, $config->fresh()->binding_id);
    }

    public static function endpointModes(): array
    {
        return [
            'path' => ['https://peer.example.test/mcp/'],
            'HTTP with explicit port' => ['http://peer.example.test:4040/manage/mcp?tenant=demo'],
            'fixed routing query' => ['https://peer.example.test/mcp/?tenant=a%2fb&tag=one&tag=two'],
        ];
    }

    #[DataProvider('endpointModes')]
    public function test_live_catalog_and_exact_call_preserve_json_and_credential_boundary(string $endpoint): void
    {
        $owner = $this->owner();
        $target = $this->register(endpoint: $endpoint);
        $adapter = app(GenericMcpTargetAdapter::class);
        $operations = app(GenericMcpOperations::class);
        $calls = 0;
        $secondPage = false;
        Http::fake(function (Request $request) use (&$calls, &$secondPage, $endpoint) {
            self::assertSame($endpoint, $request->url());
            self::assertTrue($request->hasHeader('Authorization', 'Bearer fixture-secret-one'));
            $json = json_decode($request->body());
            $result = match ($json->method) {
                'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => []]],
                'tools/list' => ($json->params->cursor ?? null) === 'cursor-two'
                    ? ['tools' => [['name' => 'new.echo', 'inputSchema' => ['type' => 'object', 'properties' => (object) []]]]]
                    : ['tools' => [['name' => 'first', 'inputSchema' => ['type' => 'object']]], 'nextCursor' => 'cursor-two'],
                'tools/call' => (function () use ($json, &$calls) {
                    $calls++;
                    self::assertSame('new.echo', $json->params->name);
                    self::assertSame('{"object":{},"array":[],"nested":{"flag":false}}', json_encode($json->params->arguments));

                    return ['content' => [], 'structuredContent' => ['object' => (object) [], 'array' => [], 'echo' => 'fixture-secret-one']];
                })(),
                default => throw new \LogicException('Unexpected method '.$json->method),
            };
            if ($json->method === 'tools/list' && ($json->params->cursor ?? null) === 'cursor-two') {
                $secondPage = true;
            }
            $body = json_encode(['jsonrpc' => '2.0', 'id' => $json->id, 'result' => ['resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result]], JSON_THROW_ON_ERROR);

            return $json->method === 'tools/call'
                ? Http::response('data: '.$body."\n\n", 200, ['Content-Type' => 'text/event-stream'])
                : Http::response($body, 200, ['Content-Type' => 'application/json']);
        });
        $adapter->test($target);
        self::assertSame('connected', $target->fresh()->getRawOriginal('connection_state'));
        self::assertSame(0, $calls);
        $list = $operations->catalog($owner, 'mcp-demo');
        self::assertTrue($list['ok'], json_encode($list));
        self::assertSame('cursor-two', $list['next_cursor']);
        self::assertTrue($list['projection']['complete']);
        self::assertSame('first', $list['tools'][0]->name);
        self::assertTrue($list['has_more']);
        self::assertFalse($list['catalog_complete']);
        $detail = $operations->detail($owner, 'mcp-demo', 'new.echo');
        self::assertTrue($detail['ok'], json_encode($detail));
        self::assertTrue($secondPage);
        self::assertTrue($detail['projection']['complete']);
        self::assertSame('new.echo', $detail['tool']->name);
        $result = $operations->execute($owner, 'mcp-demo', 'new.echo', '{"object":{},"array":[],"nested":{"flag":false}}');
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame('completed', $result['outcome']);
        self::assertSame('{"object":{},"array":[],"echo":"[redacted]"}', json_encode($result['result']->structuredContent));
        self::assertSame(['complete' => false, 'redacted_values' => 1, 'omitted_members' => 0], $result['projection']);
        self::assertSame(1, $calls);
        $adapter->disconnect($target);
        self::assertNull(GenericMcpTargetConfig::credential($target));
        $result = $operations->execute($owner, 'mcp-demo', 'new.echo');
        self::assertSame('not_executed', $result['outcome']);
        self::assertSame(1, $calls);
    }

    public function test_projection_reports_credential_overlap_without_renaming_identities_or_colliding_members(): void
    {
        $owner = $this->owner();
        $target = $this->register('bearer', 'test');
        $calls = 0;
        $schema = ['type' => 'object', 'properties' => (object) [
            'testArg' => ['type' => 'number'],
            '[redacted]Arg' => ['type' => 'string'],
            'safe' => ['type' => 'boolean'],
        ]];
        Http::fake(function (Request $request) use (&$calls, $schema) {
            self::assertTrue($request->hasHeader('Authorization', 'Bearer test'));
            $wire = json_decode($request->body());
            $result = match ($wire->method) {
                'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => (object) []]],
                'tools/list' => ['tools' => [
                    ['name' => 'test.echo', 'inputSchema' => ['type' => 'object']],
                    ['name' => 'echo', 'inputSchema' => $schema],
                    ['name' => 'normal', 'inputSchema' => ['type' => 'object']],
                ]],
                'tools/call' => (function () use ($wire, &$calls) {
                    $calls++;
                    self::assertSame($calls === 1 ? 'echo' : 'test.echo', $wire->params->name);
                    self::assertSame('{"testArg":42,"[redacted]Arg":"safe","obj":{},"arr":[]}', json_encode($wire->params->arguments));

                    return ['content' => [], 'structuredContent' => (object) [
                        '[redacted]Key' => 'keep this',
                        'testKey' => 'omit this',
                        'emptyObject' => (object) [],
                        'emptyList' => [],
                        'echo' => 'Bearer test',
                    ]];
                })(),
            };

            return Http::response(json_encode(['jsonrpc' => '2.0', 'id' => $wire->id, 'result' => [
                'resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result,
            ]], JSON_THROW_ON_ERROR), 200, ['Content-Type' => 'application/json']);
        });
        app(GenericMcpTargetAdapter::class)->test($target);
        $operations = app(GenericMcpOperations::class);
        $list = $operations->catalog($owner, 'mcp-demo');
        self::assertTrue($list['ok']);
        self::assertSame(['echo', 'normal'], array_map(static fn ($tool) => $tool->name, $list['tools']));
        self::assertSame(['complete' => false, 'redacted_values' => 1, 'omitted_members' => 1, 'omitted_tools' => 1], $list['projection']);
        self::assertSame(['redacted_tool_identity', 'redacted_tool_metadata'], array_column($list['catalog_issues'], 'reason'));
        self::assertArrayNotHasKey('name', $list['catalog_issues'][0]);
        self::assertSame('echo', $list['catalog_issues'][1]['name']);
        $discovery = app(CapabilityDiscovery::class);
        $page = $discovery->discover($owner, 'operations', targetId: 'mcp-demo');
        self::assertSame(['echo', 'normal'], array_column($page['items'], 'name'));
        self::assertFalse($page['coverage_complete']);
        self::assertFalse($page['items'][0]['detail_available']);
        self::assertTrue($page['items'][1]['detail_available']);
        self::assertSame($list['projection'], $page['coverage'][0]['evidence']['projection']);
        $projectedDetail = $discovery->detail($owner, 'mcp-demo', $page['items'][0]['identity']);
        self::assertFalse($projectedDetail['projection']['complete']);
        self::assertArrayNotHasKey('invocation', $projectedDetail);
        self::assertSame(0, $calls);
        $detail = $operations->detail($owner, 'mcp-demo', 'echo');
        self::assertTrue($detail['identity_available']);
        self::assertFalse($detail['projection']['complete']);
        self::assertSame('{"[redacted]Arg":{"type":"string"},"safe":{"type":"boolean"}}', json_encode($detail['tool']->inputSchema->properties));
        $hidden = $operations->detail($owner, 'mcp-demo', 'test.echo');
        self::assertTrue($hidden['ok']);
        self::assertFalse($hidden['identity_available']);
        self::assertFalse(property_exists($hidden['tool'], 'name'));
        self::assertFalse($hidden['projection']['complete']);
        self::assertStringNotContainsString('test.echo', json_encode([$list, $hidden]));
        self::assertStringNotContainsString('testArg', json_encode([$list, $detail]));
        foreach (['echo', 'test.echo'] as $name) {
            // Redaction applies only on return. A caller who legitimately
            // knows the exact identity may still use it and its raw arguments.
            $result = $operations->execute($owner, 'mcp-demo', $name, '{"testArg":42,"[redacted]Arg":"safe","obj":{},"arr":[]}');
            self::assertTrue($result['ok'], json_encode($result));
            self::assertSame('completed', $result['outcome']);
            self::assertSame(['complete' => false, 'redacted_values' => 1, 'omitted_members' => 1], $result['projection']);
            self::assertSame('{"[redacted]Key":"keep this","emptyObject":{},"emptyList":[],"echo":"[redacted]"}', json_encode($result['result']->structuredContent));
        }
        self::assertSame(2, $calls);
    }

    public function test_projection_reports_standard_member_name_overlap_without_disallowing_known_exact_call(): void
    {
        $owner = $this->owner();
        $target = $this->register('bearer', 'name');
        $calls = 0;
        Http::fake(function (Request $request) use (&$calls) {
            self::assertTrue($request->hasHeader('Authorization', 'Bearer name'));
            $wire = json_decode($request->body());
            if ($wire->method === 'tools/call') {
                self::assertSame('plain.echo', $wire->params->name);
                $calls++;
            }
            $result = match ($wire->method) {
                'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => (object) []]],
                'tools/list' => ['tools' => [['name' => 'plain.echo', 'inputSchema' => ['type' => 'object']]]],
                'tools/call' => ['content' => [], 'structuredContent' => ['value' => 'ok']],
            };

            return Http::response(['jsonrpc' => '2.0', 'id' => $wire->id, 'result' => [
                'resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result,
            ]], 200, ['Content-Type' => 'application/json']);
        });
        app(GenericMcpTargetAdapter::class)->test($target);
        $operations = app(GenericMcpOperations::class);
        $list = $operations->catalog($owner, 'mcp-demo');
        self::assertTrue($list['ok']);
        self::assertSame([], $list['tools']);
        self::assertSame(['complete' => false, 'redacted_values' => 0, 'omitted_members' => 1, 'omitted_tools' => 1], $list['projection']);
        self::assertSame('redacted_tool_identity', $list['catalog_issues'][0]['reason']);
        $detail = $operations->detail($owner, 'mcp-demo', 'plain.echo');
        self::assertFalse($detail['identity_available']);
        self::assertFalse($detail['projection']['complete']);
        self::assertSame('{"type":"object"}', json_encode($detail['tool']->inputSchema));
        $result = $operations->execute($owner, 'mcp-demo', 'plain.echo');
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame('completed', $result['outcome']);
        self::assertTrue($result['projection']['complete']);
        self::assertSame(1, $calls);
    }

    public static function peerProfiles(): array
    {
        return [
            'modern bearer' => [false, 'bearer'],
            'modern none' => [false, 'none'],
            'legacy bearer' => [true, 'bearer'],
            'legacy none' => [true, 'none'],
        ];
    }

    #[DataProvider('peerProfiles')]
    public function test_registered_target_interoperates_with_independent_sdk_peer(bool $legacy, string $auth): void
    {
        $owner = $this->owner();
        $target = $this->register($auth);
        $store = new InMemorySessionStore;
        $calls = 0;
        $deletes = 0;
        $builder = Server::builder()->setServerInfo('generic-fixture', '1.0')
            ->setSession($store)
            ->setHeaderValidator(true)
            ->addTool(handler: static function (string $subject, mixed $document) use (&$calls): array {
                $calls++;

                return ['subject' => $subject, 'document' => $document];
            }, name: 'fixture.inspect', description: 'Fixture tool', inputSchema: [
                'type' => 'object', 'properties' => ['subject' => ['type' => 'string', 'x-mcp-header' => 'Subject'], 'document' => ['type' => 'object']],
                'required' => ['subject', 'document'],
            ], outputSchema: ['type' => 'object', 'properties' => ['subject' => ['type' => 'string'], 'document' => ['type' => 'object']]]);
        if ($legacy) {
            $builder->withoutModernEra();
        }
        $server = $builder->build();
        Http::fake(function (Request $request) use ($server, $auth, &$deletes, $legacy) {
            self::assertSame($auth === 'bearer', $request->hasHeader('Authorization'));
            if ($auth === 'bearer') {
                self::assertTrue($request->hasHeader('Authorization', 'Bearer fixture-secret-one'));
            }
            $psr = new ServerRequest($request->method(), $request->url(), $request->headers(), $request->body());
            if ($request->method() === 'DELETE') {
                $deletes++;
            }
            if (! $legacy && ($request->data()['method'] ?? null) === 'tools/call') {
                self::assertTrue($request->hasHeader('Mcp-Param-Subject', 'hello'));
            }
            $response = $server->run(new StreamableHttpTransport($psr, middleware: [new CorsMiddleware, new DnsRebindingProtectionMiddleware(['peer.example.test'])]));

            return Http::response((string) $response->getBody(), $response->getStatusCode(), $response->getHeaders());
        });

        app(GenericMcpTargetAdapter::class)->test($target);
        self::assertSame(0, $calls);
        $operations = app(GenericMcpOperations::class);
        self::assertTrue($operations->catalog($owner, 'mcp-demo')['ok']);
        $document = ['rows' => [['id' => 7, 'amount' => 1.25, 'labels' => ['alpha', 'beta']]], 'active' => true];
        for ($level = 0; $level < 24; $level++) {
            $document = ['level' => $level, 'child' => $document];
        }
        $result = $operations->execute($owner, 'mcp-demo', 'fixture.inspect', json_encode(['subject' => 'hello', 'document' => $document], JSON_THROW_ON_ERROR));
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame(json_encode($document, JSON_THROW_ON_ERROR), json_encode($result['result']->structuredContent->document, JSON_THROW_ON_ERROR));
        self::assertTrue($result['projection']['complete']);
        self::assertSame(1, $calls);
        self::assertSame($legacy ? '2025-11-25' : '2026-07-28', $result['protocol']);
        self::assertSame('hello', $result['result']->structuredContent->subject);
        self::assertSame($legacy ? 3 : 0, $deletes);
    }

    public static function ordinaryAndPreciseArguments(): array
    {
        return [['{}'], ['{"amount":9223372036854775809}']];
    }

    #[DataProvider('ordinaryAndPreciseArguments')]
    public function test_credential_replacement_between_live_catalog_and_call_fences_old_effect(string $arguments): void
    {
        $owner = $this->owner();
        $target = $this->register();
        $adapter = app(GenericMcpTargetAdapter::class);
        $operations = app(GenericMcpOperations::class);
        $replace = false;
        $calls = 0;
        Http::fake(function (Request $request) use ($target, $adapter, &$replace, &$calls) {
            $wire = $request->data();
            $result = match ($wire['method']) {
                'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => (object) []]],
                'tools/list' => ['tools' => [['name' => 'fixture.write', 'inputSchema' => ['type' => 'object']]]],
                'tools/call' => ['content' => []],
            };
            if ($wire['method'] === 'tools/list' && $replace) {
                $replace = false;
                $adapter->updateConfiguration($target, [
                    'configuration_revision' => $adapter->configurationRevision($target),
                    'mcp_endpoint_url' => 'https://peer.example.test/mcp/',
                    'mcp_auth_mode' => 'bearer',
                    'mcp_bearer_token' => 'fixture-secret-two',
                ]);
            }
            if ($wire['method'] === 'tools/call') {
                $calls++;
                self::assertTrue($request->hasHeader('Authorization', 'Bearer fixture-secret-two'));
            }

            return Http::response(['jsonrpc' => '2.0', 'id' => $wire['id'], 'result' => [
                'resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result,
            ]], 200, ['Content-Type' => 'application/json']);
        });
        $adapter->test($target);
        $replace = true;
        $rejected = $operations->execute($owner, 'mcp-demo', 'fixture.write', $arguments);
        self::assertSame('not_executed', $rejected['outcome']);
        self::assertSame('target_changed', $rejected['error']);
        self::assertSame(0, $calls);
        self::assertSame('disconnected', $target->fresh()->getRawOriginal('connection_state'));
        $adapter->test($target->fresh());
        self::assertTrue($operations->execute($owner, 'mcp-demo', 'fixture.write', $arguments)['ok']);
        self::assertSame(1, $calls);
    }

    #[DataProvider('ordinaryAndPreciseArguments')]
    public function test_uncertain_effect_is_not_replayed_and_is_not_reported_as_a_safe_retry(string $arguments): void
    {
        $owner = $this->owner();
        $target = $this->register('none');
        $calls = 0;
        Http::fake(function (Request $request) use (&$calls) {
            $wire = $request->data();
            if ($wire['method'] === 'tools/call') {
                $calls++;
                // Simulate a lost acknowledgement after the fixture counts
                // the possible effect; no actual external action is taken.
                throw new ConnectionException('Synthetic response lost after dispatch');
            }
            $result = match ($wire['method']) {
                'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => (object) []]],
                'tools/list' => ['tools' => [['name' => 'fixture.write', 'inputSchema' => ['type' => 'object']]]],
            };

            return Http::response(['jsonrpc' => '2.0', 'id' => $wire['id'], 'result' => [
                'resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result,
            ]], 200, ['Content-Type' => 'application/json']);
        });
        app(GenericMcpTargetAdapter::class)->test($target);
        $result = app(GenericMcpOperations::class)->execute($owner, 'mcp-demo', 'fixture.write', $arguments);
        self::assertFalse($result['ok']);
        self::assertSame('unknown', $result['outcome']);
        self::assertSame('network_failure', $result['error']);
        self::assertFalse($result['retry_safe']);
        self::assertSame(1, $calls);
    }

    public function test_invalid_argument_json_preserves_parser_evidence_without_dispatching_tool_call(): void
    {
        $owner = $this->owner();
        $target = $this->register();
        $calls = 0;
        Http::fake(function (Request $request) use (&$calls) {
            $wire = json_decode($request->body());
            if ($wire->method === 'tools/call') {
                $calls++;
            }

            $result = match ($wire->method) {
                'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => []]],
                'tools/list' => ['tools' => [['name' => 'fixture', 'inputSchema' => ['type' => 'object']]]],
                default => throw new \LogicException('Unexpected method '.$wire->method),
            };

            return Http::response(json_encode(['jsonrpc' => '2.0', 'id' => $wire->id, 'result' => [
                'resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result,
            ]], JSON_THROW_ON_ERROR), 200, ['Content-Type' => 'application/json']);
        });
        app(GenericMcpTargetAdapter::class)->test($target);
        $result = app(GenericMcpOperations::class)->execute($owner, $target->target_id, 'fixture',
            '{"value":'.str_repeat('[', 80).'0'.str_repeat(']', 80).'}');
        self::assertFalse($result['ok']);
        self::assertSame('invalid_arguments', $result['error']);
        self::assertSame('not_executed', $result['outcome']);
        self::assertTrue($result['retry_safe']);
        self::assertSame(JSON_ERROR_DEPTH, $result['diagnostics']['source_error_code']);
        self::assertSame(64, $result['diagnostics']['json_decode_max_depth']);
        self::assertTrue($result['diagnostics']['request_not_sent']);
        self::assertSame(0, $calls);
    }

    public function test_new_permissions_are_not_implicitly_granted_to_other_roles(): void
    {
        $target = $this->register('none');
        $user = app(UserAccessManager::class)->create([
            'name' => 'Fixture operator', 'email' => 'operator@example.test',
            'password' => 'Test-only-password-123!', 'role' => 'operator', 'target_scope_mode' => 'all',
            'access_enabled' => true,
        ], []);
        $this->assertDatabaseHas('user_permission_denials', ['user_id' => $user->id, 'permission' => 'mcp.tools.inspect']);
        $this->assertDatabaseHas('user_permission_denials', ['user_id' => $user->id, 'permission' => 'mcp.tools.execute']);
        $target->forceFill(['connection_state' => 'connected'])->save();
        Http::fake();
        $result = app(GenericMcpOperations::class)->execute($user, 'mcp-demo', 'fixture.inspect');
        self::assertFalse($result['ok']);
        Http::assertNothingSent();
    }

    public function test_no_auth_modern_owned_result_preserves_both_provider_representations(): void
    {
        $owner = $this->owner();
        $target = $this->register('none');
        $data = (object) ['object' => (object) [], 'list' => [], '0' => (object) ['value' => 42], 'nested' => [false, null, (object) []]];
        $providerText = "independent provider text\nwith exact whitespace";
        $calls = 0;
        Http::fake(function (Request $request) use ($data, $providerText, &$calls) {
            self::assertFalse($request->hasHeader('Authorization'));
            $wire = json_decode($request->body());
            $result = match ($wire->method) {
                'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => (object) []]],
                'tools/list' => ['tools' => [['name' => 'fixture.read', 'inputSchema' => ['type' => 'object']]]],
                'tools/call' => (function () use ($data, $providerText, &$calls) {
                    $calls++;

                    return ['content' => [['type' => 'text', 'text' => $providerText]], 'structuredContent' => $data, 'isError' => false];
                })(),
            };

            return Http::response(json_encode(['jsonrpc' => '2.0', 'id' => $wire->id, 'result' => [
                'resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result,
            ]], JSON_THROW_ON_ERROR), 200, ['Content-Type' => 'application/json']);
        });
        app(GenericMcpTargetAdapter::class)->test($target);
        $result = app(GenericMcpOperations::class)->execute($owner, 'mcp-demo', 'fixture.read');
        self::assertTrue($result['ok'], json_encode($result, JSON_THROW_ON_ERROR));
        self::assertSame(1, $calls);
        self::assertSame('completed', $result['outcome']);
        self::assertSame($providerText, $result['result']->content[0]->text);
        self::assertSame(json_encode($data, JSON_THROW_ON_ERROR), json_encode($result['result']->structuredContent, JSON_THROW_ON_ERROR));
        self::assertSame(['complete' => true, 'redacted_values' => 0, 'omitted_members' => 0], $result['projection']);
    }

    public static function exactArgumentProfiles(): array
    {
        return [
            'modern unmirrored' => [false, false],
            'modern unaffected string mirror' => [false, true],
            'legacy HTTP' => [true, false],
            'large multiline arguments' => [false, false, true],
        ];
    }

    #[DataProvider('exactArgumentProfiles')]
    public function test_exact_application_numbers_reach_registered_http_peer_without_changing_routing(bool $legacy, bool $mirrored, bool $large = false): void
    {
        $owner = $this->owner();
        $endpoint = 'https://peer.example.test/mcp/?tenant=a%2fb&tag=one&tag=two';
        $target = $this->register(endpoint: $endpoint);
        $calls = 0;
        $text = $large ? str_repeat("line\n", 1_000_000) : "line\ntext";
        $arguments = '{ "quantity":9223372036854775809,"decimal":0.123456789012345678901,"overflow":1e400,'
            .'"label":"local-fixture","object":{},"list":[],"escaped":'.json_encode($text, JSON_THROW_ON_ERROR).' }';
        $schema = ['type' => 'object'];
        if ($mirrored) {
            $schema['properties'] = ['label' => ['type' => 'string', 'x-mcp-header' => 'Label']];
        }
        Http::fake(function (Request $request) use ($endpoint, $schema, $legacy, $mirrored, $arguments, $text, &$calls) {
            self::assertSame($endpoint, $request->url());
            self::assertTrue($request->hasHeader('Authorization', 'Bearer fixture-secret-one'));
            $wire = json_decode($request->body(), false, 512, JSON_THROW_ON_ERROR);
            if ($legacy && $wire->method === 'server/discover') {
                return Http::response(['jsonrpc' => '2.0', 'id' => $wire->id,
                    'error' => ['code' => -32601, 'message' => 'Method not found']], 200, ['Content-Type' => 'application/json']);
            }
            if ($wire->method === 'notifications/initialized') {
                return Http::response('', 202);
            }
            if ($wire->method === 'tools/call') {
                $calls++;
                self::assertSame('fixture.read', $wire->params->name);
                self::assertSame('2.0', $wire->jsonrpc);
                self::assertSame(! $legacy, $request->hasHeader('Mcp-Name', 'fixture.read'));
                self::assertSame($mirrored, $request->hasHeader('Mcp-Param-Label', 'local-fixture'));
                self::assertTrue(str_contains($request->body(), '"arguments":'.$arguments), 'The original argument object was transmitted.');
                self::assertSame('{}', json_encode($wire->params->arguments->object));
                self::assertSame('[]', json_encode($wire->params->arguments->list));
                self::assertSame(hash('sha256', $text), hash('sha256', $wire->params->arguments->escaped));
            }
            $result = match ($wire->method) {
                'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => (object) []]],
                'initialize' => ['protocolVersion' => '2025-11-25', 'capabilities' => (object) [], 'serverInfo' => ['name' => 'fixture', 'version' => '1']],
                'tools/list' => ['tools' => [['name' => 'fixture.read', 'inputSchema' => $schema]]],
                'tools/call' => ['content' => [], 'structuredContent' => ['received' => true]],
            };

            return Http::response(['jsonrpc' => '2.0', 'id' => $wire->id,
                'result' => $legacy ? $result : ['resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result]],
                200, ['Content-Type' => 'application/json']);
        });
        app(GenericMcpTargetAdapter::class)->test($target);
        $result = app(GenericMcpOperations::class)->execute($owner, 'mcp-demo', 'fixture.read', $arguments);
        self::assertTrue($result['ok'], json_encode($result, JSON_THROW_ON_ERROR));
        self::assertSame('completed', $result['outcome']);
        self::assertSame($legacy ? '2025-11-25' : '2026-07-28', $result['protocol']);
        self::assertSame(1, $calls);
    }

    public static function nativeSchemaProfiles(): array
    {
        return [
            'modern no mirror' => [false, null, true],
            'modern valid mirror' => [false, '"Label"', true],
            'modern invalid mirror' => [false, '42', false],
            'legacy no header obligation' => [true, null, true],
        ];
    }

    #[DataProvider('nativeSchemaProfiles')]
    public function test_native_schema_numeric_representation_does_not_remove_valid_operations(bool $legacy, ?string $annotation, bool $expected): void
    {
        $owner = $this->owner();
        $target = $this->register();
        $calls = 0;
        $schema = '{"type":"object","properties":{"quantity":{"type":"number","maximum":1e400},'
            .'"label":{"type":"string"'.($annotation === null ? '' : ',"x-mcp-header":'.$annotation).'}}}';
        Http::fake(function (Request $request) use ($legacy, $annotation, $schema, &$calls) {
            $wire = json_decode($request->body(), false, 64, JSON_THROW_ON_ERROR);
            if ($legacy && $wire->method === 'server/discover') {
                return Http::response(['jsonrpc' => '2.0', 'id' => $wire->id,
                    'error' => ['code' => -32601, 'message' => 'Method not found']], 200, ['Content-Type' => 'application/json']);
            }
            if ($wire->method === 'notifications/initialized') {
                return Http::response('', 202);
            }
            if ($wire->method === 'tools/list') {
                $result = '{"tools":[{"name":"fixture.read","inputSchema":'.$schema.'}]}';
            } elseif ($wire->method === 'tools/call') {
                $calls++;
                self::assertSame('fixture.read', $wire->params->name);
                self::assertSame(42, $wire->params->arguments->quantity);
                self::assertSame(! $legacy && $annotation === '"Label"', $request->hasHeader('Mcp-Param-Label', 'fixture'));
                $result = '{"content":[],"structuredContent":{"received":true}}';
            } else {
                $result = match ($wire->method) {
                    'server/discover' => '{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{}}}',
                    'initialize' => '{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"fixture","version":"1"}}',
                };
            }
            if (! $legacy) {
                $result = '{"resultType":"complete","cacheScope":"private","ttlMs":0,'.substr($result, 1);
            }

            return Http::response('{"jsonrpc":"2.0","id":'.json_encode($wire->id).',"result":'.$result.'}',
                200, ['Content-Type' => 'application/json']);
        });
        app(GenericMcpTargetAdapter::class)->test($target);
        $operations = app(GenericMcpOperations::class);
        $catalog = $operations->catalog($owner, 'mcp-demo');
        self::assertTrue($catalog['ok']);
        self::assertSame('1e400', $catalog['tools'][0]->inputSchema->properties->quantity->maximum);
        self::assertSame($expected ? [] : ['invalid_header_annotation'],
            array_values(array_intersect(array_column($catalog['catalog_issues'], 'reason'), ['invalid_header_annotation', 'schema_representation_unavailable'])));
        $result = $operations->execute($owner, 'mcp-demo', 'fixture.read', '{"quantity":42,"label":"fixture"}');
        self::assertSame($expected, $result['ok'], json_encode($result, JSON_THROW_ON_ERROR));
        self::assertSame($expected ? 'completed' : 'not_executed', $result['outcome']);
        self::assertSame($expected ? 1 : 0, $calls);
        if (! $expected) {
            self::assertSame('unsupported_tool_schema', $result['error']);
        }
    }

    public function test_unrepresentable_required_mirror_is_reported_without_sending_altered_application_data(): void
    {
        $owner = $this->owner();
        $target = $this->register();
        $schema = ['type' => 'object', 'properties' => ['quantity' => ['type' => 'integer', 'x-mcp-header' => 'Quantity']]];
        $calls = 0;
        Http::fake(function (Request $request) use ($schema, &$calls) {
            $wire = json_decode($request->body(), false, 64, JSON_THROW_ON_ERROR);
            if ($wire->method === 'tools/call') {
                $calls++;
                self::assertSame(42, $wire->params->arguments->quantity);
                self::assertTrue($request->hasHeader('Mcp-Param-Quantity', '42'));
            }
            $result = match ($wire->method) {
                'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => (object) []]],
                'tools/list' => ['tools' => [['name' => 'fixture.read', 'inputSchema' => $schema]]],
                'tools/call' => ['content' => []],
            };

            return Http::response(['jsonrpc' => '2.0', 'id' => $wire->id,
                'result' => ['resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result]],
                200, ['Content-Type' => 'application/json']);
        });
        app(GenericMcpTargetAdapter::class)->test($target);
        $operations = app(GenericMcpOperations::class);
        self::assertTrue($operations->execute($owner, 'mcp-demo', 'fixture.read', '{"quantity":42}')['ok']);
        self::assertSame(1, $calls);
        $failure = $operations->execute($owner, 'mcp-demo', 'fixture.read', '{"quantity":9223372036854775809}');
        self::assertFalse($failure['ok']);
        self::assertSame('unsupported_argument_representation', $failure['error']);
        self::assertSame('not_executed', $failure['outcome']);
        self::assertTrue($failure['diagnostics']['request_not_sent']);
        self::assertSame('gateway_admission', $failure['diagnostics']['failure_origin']);
        self::assertStringContainsString('current SDK', $failure['diagnostics']['source_error_message']);
        self::assertStringNotContainsString('9223372036854775809', json_encode($failure, JSON_THROW_ON_ERROR));
        self::assertSame(1, $calls);
    }

    public static function catalogFidelityProfiles(): array
    {
        return [
            'ordinary exact' => [false, false],
            'ordinary withheld' => [true, false],
            'large exact' => [false, true],
            'large withheld' => [true, true],
        ];
    }

    #[DataProvider('catalogFidelityProfiles')]
    public function test_catalog_and_detail_preserve_usable_metadata_and_safe_exact_selected_evidence(bool $secretEcho, bool $large): void
    {
        $owner = $this->owner();
        $target = $this->register();
        $text = $large ? str_repeat("line\n", 1_000_000) : 'ordinary metadata';
        $precise = '{"name":"precise","title":"Precise amounts","description":'
            .($secretEcho ? '"fixture-\\u0073ecret-one"' : '"first description"')
            .',"description":"safe description","inputSchema":{"type":"object","properties":'
            .'{"quantity":{"type":"integer","maximum":9223372036854775809},"decimal":{"type":"number","default":0.123456789012345678901}}},'
            .'"_meta":{"overflow":1e400,"empty":{},"list":[],"text":'.json_encode($text, JSON_THROW_ON_ERROR).'}}';
        $overflow = '{"name":"overflow-schema","inputSchema":{"type":"object","properties":{"amount":{"type":"number","maximum":1e400}}}}';
        $normal = '{"name":"normal","description":"distinct sibling marker","inputSchema":{"type":"object"}}';
        $calls = 0;
        Http::fake(function (Request $request) use ($precise, $overflow, $normal, &$calls) {
            $wire = json_decode($request->body(), false, 64, JSON_THROW_ON_ERROR);
            if ($wire->method === 'tools/call') {
                $calls++;
                $result = '{"content":[],"structuredContent":{"received":true}}';
            } elseif ($wire->method === 'server/discover') {
                $result = '{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{}}}';
            } else {
                self::assertSame('tools/list', $wire->method);
                $result = '{"tools":['.$normal.',42,'.$precise.','.$overflow.']}';
                self::assertLessThan((int) config('generic_mcp.response_max_bytes'), strlen($result));
            }

            return Http::response('{"jsonrpc":"2.0","id":'.json_encode($wire->id).',"result":'
                .'{"resultType":"complete","cacheScope":"private","ttlMs":0,'.substr($result, 1).'}',
                200, ['Content-Type' => 'application/json']);
        });
        app(GenericMcpTargetAdapter::class)->test($target);
        $operations = app(GenericMcpOperations::class);
        $list = $operations->catalog($owner, 'mcp-demo');
        self::assertTrue($list['ok'], json_encode($list, JSON_THROW_ON_ERROR));
        self::assertCount(4, $list['tools']);
        self::assertSame('normal', $list['tools'][0]->name);
        self::assertSame(42, $list['tools'][1]);
        self::assertSame('9223372036854775809', $list['tools'][2]->inputSchema->properties->quantity->maximum);
        self::assertSame('0.123456789012345678901', $list['tools'][2]->inputSchema->properties->decimal->default);
        self::assertSame('1e400', $list['tools'][2]->_meta->overflow);
        self::assertSame(hash('sha256', $text), hash('sha256', $list['tools'][2]->_meta->text));
        self::assertArrayNotHasKey('json_inspection_incomplete', $list['projection']);
        self::assertSame('safe description', $list['tools'][2]->description);
        self::assertSame('1e400', $list['tools'][3]->inputSchema->properties->amount->maximum);
        self::assertFalse($list['projection']['complete']);
        self::assertTrue($list['projection']['numeric_values_as_strings']);
        self::assertTrue($list['projection']['duplicate_members_omitted']);
        $byReason = array_values(array_filter($list['catalog_issues'], static fn (array $issue): bool => ($issue['name'] ?? null) === 'precise'));
        self::assertCount(1, $byReason);
        self::assertSame('json_fidelity_incomplete', $byReason[0]['reason']);
        self::assertSame(! $secretEcho, $byReason[0]['projection']['exact_json_available']);
        if ($secretEcho) {
            self::assertArrayNotHasKey('tool_json', $byReason[0]);
            self::assertSame('credential_protection', $byReason[0]['projection']['exact_json_unavailable_reason']);
        } else {
            self::assertSame(hash('sha256', $precise), hash('sha256', $byReason[0]['tool_json']));
        }
        $overflowIssue = array_values(array_filter($list['catalog_issues'], static fn (array $issue): bool => ($issue['name'] ?? null) === 'overflow-schema'));
        self::assertCount(1, $overflowIssue);
        self::assertSame('json_fidelity_incomplete', $overflowIssue[0]['reason']);
        self::assertTrue($overflowIssue[0]['projection']['numeric_values_as_strings']);
        self::assertSame($overflow, $overflowIssue[0]['tool_json']);
        self::assertStringNotContainsString('fixture-secret-one', json_encode($list, JSON_THROW_ON_ERROR));
        self::assertStringNotContainsString('fixture-\\u0073ecret-one', json_encode($list, JSON_THROW_ON_ERROR));

        $detail = $operations->detail($owner, 'mcp-demo', 'precise');
        self::assertTrue($detail['ok']);
        self::assertTrue($detail['identity_available']);
        self::assertFalse($detail['projection']['complete']);
        self::assertSame(! $secretEcho, $detail['projection']['exact_json_available']);
        self::assertEquals($list['tools'][2]->inputSchema, $detail['tool']->inputSchema);
        self::assertSame(hash('sha256', $text), hash('sha256', $detail['tool']->_meta->text));
        self::assertArrayNotHasKey('json_inspection_incomplete', $detail['projection']);
        if ($secretEcho) {
            self::assertArrayNotHasKey('tool_json', $detail);
        } else {
            self::assertSame(hash('sha256', $precise), hash('sha256', $detail['tool_json']));
        }
        self::assertStringNotContainsString('distinct sibling marker', json_encode($detail, JSON_THROW_ON_ERROR));
        $discovery = app(CapabilityDiscovery::class)->discover($owner, 'operations', targetId: 'mcp-demo');
        self::assertFalse($discovery['coverage_complete']);
        self::assertContains('normal', array_column($discovery['items'], 'name'));
        $discoveryIssues = $discovery['coverage'][0]['evidence']['catalog_issues'];
        foreach ($discoveryIssues as $issue) {
            self::assertArrayNotHasKey('tool_json', $issue);
            if (($issue['projection']['exact_json_available'] ?? false) === true) {
                self::assertSame('mcp-tool-detail', $issue['exact_json_location']);
            }
        }
        $filtered = $operations->catalog($owner, 'mcp-demo', search: 'normal');
        self::assertCount(1, $filtered['tools']);
        self::assertSame('normal', $filtered['tools'][0]->name);
        self::assertNotContains('tool_json', array_merge(...array_map('array_keys', $filtered['catalog_issues'])));

        // A representation issue in a neighbor does not prevent an
        // existing valid operation or change its native tool identity.
        self::assertTrue($operations->execute($owner, 'mcp-demo', 'normal')['ok']);
        self::assertSame(1, $calls);
    }

    public function test_filtered_catalog_preserves_whole_page_schema_diagnostics_and_selected_exact_evidence(): void
    {
        $owner = $this->owner();
        $target = $this->register();
        $selected = '{"name":"selected","title":"R\u00e9sum\u00e9","inputSchema":{"type":"object","properties":{"amount":{"type":"number","default":0.123456789012345678901}}}}';
        $entries = [
            '{"name":"fixture-secret-one.invalid","inputSchema":{"type":"string"}}',
            '{"name":"other","description":"unselected marker","inputSchema":{"type":"object"},"_meta":{"amount":18446744073709551615}}',
            $selected,
            '{"name":"malformed","inputSchema":{"type":"array"}}',
        ];
        $calls = [];
        Http::fake(function (Request $request) use ($entries, &$calls) {
            $wire = json_decode($request->body(), false, 64, JSON_THROW_ON_ERROR);
            $calls[] = $wire->method;
            $result = match ($wire->method) {
                'server/discover' => '{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{}}}',
                'tools/list' => '{"tools":['.implode(',', $entries).'],"nextCursor":"next-page"}',
                default => throw new \LogicException('Unexpected provider method'),
            };

            return Http::response('{"jsonrpc":"2.0","id":'.json_encode($wire->id).',"result":'
                .'{"resultType":"complete","cacheScope":"private","ttlMs":0,'.substr($result, 1).'}',
                200, ['Content-Type' => 'application/json']);
        });
        app(GenericMcpTargetAdapter::class)->test($target);
        $ops = app(GenericMcpOperations::class);
        $full = $ops->catalog($owner, 'mcp-demo');
        $filtered = $ops->catalog($owner, 'mcp-demo', search: "r\u{00E9}sum\u{00E9}");
        self::assertTrue($filtered['ok']);
        self::assertCount(1, $filtered['tools']);
        self::assertEquals($full['tools'][1], $filtered['tools'][0]);
        self::assertSame('selected', $filtered['tools'][0]->name);
        self::assertSame('0.123456789012345678901', $filtered['tools'][0]->inputSchema->properties->amount->default);
        self::assertSame([0, 2, 3], array_column($filtered['catalog_issues'], 'index'));
        self::assertSame(['invalid_tool_schema', 'json_fidelity_incomplete', 'invalid_tool_schema'], array_column($filtered['catalog_issues'], 'reason'));
        self::assertNull($filtered['catalog_issues'][0]['name']);
        self::assertSame('malformed', $filtered['catalog_issues'][2]['name']);
        self::assertSame($selected, $filtered['catalog_issues'][1]['tool_json']);
        self::assertSame(0, $filtered['projection']['redacted_values']);
        self::assertSame(0, $filtered['projection']['omitted_tools']);
        self::assertTrue($filtered['projection']['numeric_values_as_strings']);
        self::assertSame('next-page', $filtered['next_cursor']);
        self::assertTrue($filtered['page_complete']);
        self::assertFalse($filtered['catalog_complete']);

        $empty = $ops->catalog($owner, 'mcp-demo', search: 'no-match');
        self::assertSame([], $empty['tools']);
        self::assertTrue($empty['projection']['complete']);
        self::assertSame([$filtered['catalog_issues'][0], $filtered['catalog_issues'][2]], $empty['catalog_issues']);
        self::assertSame('next-page', $empty['next_cursor']);
        $detail = $ops->detail($owner, 'mcp-demo', 'selected');
        self::assertSame($selected, $detail['tool_json']);
        self::assertEquals($filtered['tools'][0], $detail['tool']);
        self::assertStringNotContainsString('fixture-secret-one', json_encode([$filtered, $empty, $detail], JSON_THROW_ON_ERROR));
        self::assertStringNotContainsString('unselected marker', json_encode([$filtered, $empty, $detail], JSON_THROW_ON_ERROR));
        self::assertNotContains('tools/call', $calls);
    }

    public static function resultFidelityProfiles(): array
    {
        return [
            'HTTP exact' => [false, false, false],
            'SSE exact' => [true, false, false],
            'HTTP withheld' => [false, true, false],
            'SSE withheld' => [true, true, false],
            'tool error retains outcome' => [false, false, true],
            'HTTP large multiline result' => [false, false, false, true],
            'SSE large multiline result' => [true, false, false, true],
            'HTTP large result with credential echo' => [false, true, false, true],
            'ambiguous original result' => [false, false, false, false, true],
        ];
    }

    #[DataProvider('resultFidelityProfiles')]
    public function test_lossy_result_retains_exact_data_without_changing_provider_outcome(bool $sse, bool $secretEcho, bool $toolError, bool $large = false, bool $ambiguous = false): void
    {
        $owner = $this->owner();
        $target = $this->register();
        $calls = 0;
        $first = $secretEcho ? '"fixture-\\u0073ecret-one"' : '"first"';
        $text = $large ? str_repeat("line\n", 1_000_000) : 'ordinary';
        $resultJson = '{"resultType":"complete","cacheScope":"private","ttlMs":0,"content":[],"isError":'
            .($toolError ? 'true' : 'false').',"structuredContent":{"quantity":9223372036854775809,'
            .'"decimal":0.123456789012345678901,"overflow":1e400,"label":'.$first.',"label":"second",'
            .'"result":{"object":{},"list":[]},"normal":42,"text":'.json_encode($text, JSON_THROW_ON_ERROR).'}}';
        Http::fake(function (Request $request) use (&$calls, $sse, $resultJson, $ambiguous) {
            $wire = json_decode($request->body());
            if ($wire->method === 'tools/call') {
                $calls++;
                $body = '{"jsonrpc":"2.0","id":'.json_encode($wire->id).($ambiguous ? ',"result":{}' : '').',"result":'.$resultJson.',"extension":"outer metadata"}';
                self::assertLessThan((int) config('generic_mcp.response_max_bytes'), strlen($body));

                return Http::response($sse ? 'data: '.$body."\n\n" : $body, 200,
                    ['Content-Type' => $sse ? 'text/event-stream' : 'application/json']);
            }
            $result = match ($wire->method) {
                'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => (object) []]],
                'tools/list' => ['tools' => [['name' => 'fixture.read', 'inputSchema' => ['type' => 'object']]]],
            };

            return Http::response(['jsonrpc' => '2.0', 'id' => $wire->id,
                'result' => ['resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result]],
                200, ['Content-Type' => 'application/json']);
        });
        app(GenericMcpTargetAdapter::class)->test($target);
        $result = app(GenericMcpOperations::class)->execute($owner, 'mcp-demo', 'fixture.read');
        self::assertSame(! $toolError, $result['ok'], json_encode($result, JSON_THROW_ON_ERROR));
        self::assertSame($toolError ? 'unknown' : 'completed', $result['outcome']);
        if ($toolError) {
            self::assertFalse($result['retry_safe']);
        }
        self::assertSame(1, $calls);
        self::assertFalse($result['projection']['complete']);
        self::assertIsString(json_encode($result, JSON_THROW_ON_ERROR));
        self::assertInstanceOf(\stdClass::class, $result['result']);
        $data = $result['result']->structuredContent;
        self::assertSame(hash('sha256', $text), hash('sha256', $data->text));
        self::assertSame(42, $data->normal);
        self::assertSame('{"object":{},"list":[]}', json_encode($data->result));
        if ($ambiguous) {
            self::assertTrue($result['projection']['json_inspection_incomplete']);
            self::assertFalse($result['projection']['exact_json_available']);
            self::assertSame('original_result_unavailable', $result['projection']['exact_json_unavailable_reason']);
            self::assertSame(1, $result['projection']['unavailable_number_values']);
            self::assertArrayNotHasKey('structured_result_unavailable', $result['projection']);
            self::assertNull($data->overflow);
            self::assertArrayNotHasKey('result_json', $result);

            return;
        }
        self::assertArrayNotHasKey('json_inspection_incomplete', $result['projection']);
        self::assertTrue($result['projection']['numeric_values_as_strings']);
        self::assertTrue($result['projection']['duplicate_members_omitted']);
        self::assertSame(! $secretEcho, $result['projection']['exact_json_available']);
        self::assertSame('9223372036854775809', $data->quantity);
        self::assertSame('0.123456789012345678901', $data->decimal);
        self::assertSame('1e400', $data->overflow);
        self::assertSame('second', $data->label);
        if ($secretEcho) {
            self::assertArrayNotHasKey('result_json', $result);
            self::assertSame('credential_protection', $result['projection']['exact_json_unavailable_reason']);
            self::assertStringNotContainsString('fixture-secret-one', json_encode($result));
            self::assertStringNotContainsString('\\u0073ecret-one', json_encode($result));
        } else {
            self::assertSame(hash('sha256', $resultJson), hash('sha256', $result['result_json']));
            self::assertStringNotContainsString('outer metadata', $result['result_json']);
        }
    }

    public function test_native_argument_fallback_reports_loss_without_changing_dispatch_or_effect_evidence(): void
    {
        $owner = $this->owner();
        $target = $this->register();
        $arguments = '{"label":"first","label":"second","amount":9223372036854775809,"note":"fixture-private-input"}';
        $seen = [];
        $reject = false;
        Http::fake(function (Request $request) use (&$seen, &$reject) {
            $wire = json_decode($request->body(), false, 64, JSON_THROW_ON_ERROR);
            if ($wire->method === 'tools/call') {
                $seen[] = $wire->params->arguments;
                if ($reject) {
                    return Http::response(['jsonrpc' => '2.0', 'id' => $wire->id,
                        'error' => ['code' => -32000, 'message' => 'Fixture rejection']], 200,
                        ['Content-Type' => 'application/json']);
                }
            }
            $result = match ($wire->method) {
                'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => (object) []]],
                'tools/list' => ['tools' => [['name' => 'fixture.read', 'inputSchema' => ['type' => 'object']]]],
                'tools/call' => ['content' => [], 'structuredContent' => ['observed' => true]],
            };

            return Http::response(['jsonrpc' => '2.0', 'id' => $wire->id,
                'result' => ['resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result]],
                200, ['Content-Type' => 'application/json']);
        });
        app(GenericMcpTargetAdapter::class)->test($target);
        $ops = app(GenericMcpOperations::class);
        $ordinary = $ops->execute($owner, 'mcp-demo', 'fixture.read', '{"amount":42}');
        self::assertTrue($ordinary['ok']);
        self::assertArrayNotHasKey('input_projection', $ordinary);

        $expected = ['complete' => false, 'mode' => 'native_fallback',
            'duplicate_members_omitted' => true, 'numeric_fidelity_loss_detected' => true];
        foreach ([false, true] as $reject) {
            $result = $ops->execute($owner, 'mcp-demo', 'fixture.read', $arguments);
            self::assertSame(! $reject, $result['ok']);
            self::assertSame($reject ? 'unknown' : 'completed', $result['outcome']);
            self::assertSame($expected, $result['input_projection'] ?? null);
            if ($reject) {
                self::assertFalse($result['retry_safe']);
            }
            $stored = DB::table('activity_events')->where('correlation_id', $result['diagnostic_reference'])->value('diagnostic_context');
            self::assertSame($expected, json_decode((string) $stored, true, 512, JSON_THROW_ON_ERROR)['input_projection']);
            self::assertStringNotContainsString('fixture-private-input', (string) $stored);
        }
        $missing = $ops->execute($owner, 'mcp-demo', 'missing.read', $arguments);
        self::assertSame('not_executed', $missing['outcome']);
        self::assertSame($expected, $missing['input_projection']);
        self::assertCount(3, $seen);
        self::assertEquals(json_decode($arguments), $seen[1]);
        self::assertEquals($seen[1], $seen[2]);
    }

    public function test_http_rejection_keeps_decode_evidence_separate_from_actual_outcome(): void
    {
        $owner = $this->owner();
        $target = $this->register();
        $calls = 0;
        $deep = true;
        Http::fake(function (Request $request) use (&$calls, &$deep) {
            $wire = json_decode($request->body(), false, 64, JSON_THROW_ON_ERROR);
            if ($wire->method === 'tools/call') {
                $calls++;
                $body = $deep
                    ? '{"jsonrpc":"2.0","id":'.json_encode($wire->id).',"error":{"code":-32000,"message":"Provider rejection","data":{"value":'.str_repeat('[', 80).'0'.str_repeat(']', 80).'}}}'
                    : '{"error":';

                return Http::response($body, 400, ['Content-Type' => 'application/json']);
            }
            $result = match ($wire->method) {
                'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => (object) []]],
                'tools/list' => ['tools' => [['name' => 'fixture.read', 'inputSchema' => ['type' => 'object']]]],
            };

            return Http::response(['jsonrpc' => '2.0', 'id' => $wire->id,
                'result' => ['resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result]],
                200, ['Content-Type' => 'application/json']);
        });
        app(GenericMcpTargetAdapter::class)->test($target);
        foreach ([true, false] as $deep) {
            $result = app(GenericMcpOperations::class)->execute($owner, 'mcp-demo', 'fixture.read');
            self::assertFalse($result['ok']);
            self::assertSame('downstream_protocol_rejected', $result['error']);
            self::assertSame('unknown', $result['outcome']);
            self::assertFalse($result['retry_safe']);
            $diagnostics = $result['diagnostics'];
            self::assertSame('downstream_http', $diagnostics['failure_origin']);
            self::assertSame(400, $diagnostics['remote_http_status']);
            self::assertArrayNotHasKey('rpc_code', $diagnostics);
            $representation = $diagnostics['representation_failure'] ?? [];
            self::assertSame('invalid_response_json', $representation['reason'] ?? null);
            self::assertSame($deep ? 'gateway_response' : 'downstream_mcp', $representation['failure_origin']);
            self::assertSame($deep ? JSON_ERROR_DEPTH : JSON_ERROR_SYNTAX, $representation['source_error_code']);
            self::assertSame($deep ? 64 : null, $representation['json_decode_max_depth'] ?? null);
            self::assertFalse($representation['request_not_sent']);
            $stored = DB::table('activity_events')->where('correlation_id', $result['diagnostic_reference'])->value('diagnostic_context');
            self::assertSame($representation, json_decode((string) $stored, true, 512, JSON_THROW_ON_ERROR)['representation_failure']);
        }
        self::assertSame(2, $calls);
    }

    public static function rpcErrorFidelityProfiles(): array
    {
        return [
            'HTTP JSON' => [false, 200],
            'completed SSE' => [true, 200],
            'HTTP rejection' => [false, 400],
            'large HTTP error with bounded diagnostics' => [false, 200, true],
        ];
    }

    #[DataProvider('rpcErrorFidelityProfiles')]
    public function test_rpc_error_retains_safe_numeric_evidence_without_changing_outcome(bool $sse, int $status, bool $large = false): void
    {
        $owner = $this->owner();
        $target = $this->register();
        $calls = 0;
        Http::fake(function (Request $request) use (&$calls, $sse, $status, $large) {
            $wire = json_decode($request->body(), false, 64, JSON_THROW_ON_ERROR);
            if ($wire->method === 'tools/call') {
                $calls++;
                $body = '{"jsonrpc":"2.0","id":'.json_encode($wire->id).',"error":'
                    .'{"code":-32000,"message":"Provider error","data":{"measurement":1e400,'
                    .'"quantity":9223372036854775809,"fraction":0.123456789012345678901,'
                    .'"label":"first","label":"second","ordinary":42,"echo":"fixture-secret-one"'
                    .($large ? ',"text":'.json_encode(str_repeat("line\n", 1_000_000), JSON_THROW_ON_ERROR) : '').'}}}';
                self::assertLessThan((int) config('generic_mcp.response_max_bytes'), strlen($body));

                return Http::response($sse ? 'data: '.$body."\n\n" : $body, $status,
                    ['Content-Type' => $sse ? 'text/event-stream' : 'application/json']);
            }
            $result = match ($wire->method) {
                'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => (object) []]],
                'tools/list' => ['tools' => [['name' => 'fixture.read', 'inputSchema' => ['type' => 'object']]]],
            };

            return Http::response(['jsonrpc' => '2.0', 'id' => $wire->id,
                'result' => ['resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result]],
                200, ['Content-Type' => 'application/json']);
        });
        app(GenericMcpTargetAdapter::class)->test($target);
        $result = app(GenericMcpOperations::class)->execute($owner, 'mcp-demo', 'fixture.read');
        self::assertFalse($result['ok']);
        self::assertSame('unknown', $result['outcome']);
        self::assertFalse($result['retry_safe']);
        self::assertSame($status === 200 ? 'downstream_rpc_error' : 'downstream_protocol_rejected', $result['error']);
        self::assertSame(1, $calls);
        $diagnostics = $result['diagnostics'];
        self::assertSame(-32000, $diagnostics['source_error_code']);
        self::assertSame('Provider error', $diagnostics['source_error_message']);
        self::assertSame(['numeric_values_as_strings' => true, 'duplicate_members_omitted' => true],
            $diagnostics['rpc_error_json_projection']);
        $expected = ['measurement' => '1e400', 'quantity' => '9223372036854775809',
            'fraction' => '0.123456789012345678901', 'label' => 'second', 'ordinary' => 42, 'echo' => '[redacted]'];
        if ($large) {
            self::assertTrue($diagnostics['source_error_details_truncated']);
            self::assertArrayNotHasKey('source_error_details', $diagnostics);
            $excerpt = $diagnostics['source_error_details_excerpt'];
            self::assertStringStartsWith(substr(json_encode($expected, JSON_THROW_ON_ERROR), 0, -1).',"text":', $excerpt);
            self::assertLessThanOrEqual((int) config('activity.diagnostic_details_max_bytes'), strlen($excerpt));
        } else {
            self::assertSame($expected, $diagnostics['source_error_details']);
        }
        self::assertStringNotContainsString('fixture-secret-one', json_encode($result, JSON_THROW_ON_ERROR));
        $stored = DB::table('activity_events')
            ->where('correlation_id', $result['diagnostic_reference'])->value('diagnostic_context');
        self::assertIsString($stored);
        $retained = json_decode($stored, true, 512, JSON_THROW_ON_ERROR);
        $detailField = $large ? 'source_error_details_excerpt' : 'source_error_details';
        self::assertSame($diagnostics[$detailField], $retained[$detailField]);
        self::assertSame($diagnostics['rpc_error_json_projection'], $retained['rpc_error_json_projection']);
        self::assertStringNotContainsString('fixture-secret-one', $stored);
    }

    public function test_stdio_rpc_error_uses_the_matching_native_frame_for_safe_diagnostics(): void
    {
        $reply = null;
        $writes = 0;
        $channel = new OutboundMcpLineChannel(
            static function (string $frame) use (&$reply, &$writes): void {
                $request = json_decode($frame, false, 64, JSON_THROW_ON_ERROR);
                $writes++;
                $reply = '{"jsonrpc":"2.0","id":'.json_encode($request->id).',"error":'
                    .'{"code":-32000,"message":"Provider error","data":{"quantity":9223372036854775809,'
                    .'"ordinary":42,"echo":"fixture-secret-one"}}}'."\n";
            },
            static function () use (&$reply): ?string {
                return $reply;
            }, 1024, hrtime(true) + 2_000_000_000,
        );
        $connection = new OutboundMcpConnection(
            'stdio://fixture', null, 'fixture', line: $channel, extraSecrets: ['fixture-secret-one'],
        );

        try {
            app(GenericMcpClient::class)->request(
                $connection, static fn () => null, 'tools/call', ['name' => 'fixture.read', 'arguments' => (object) []],
            );
            self::fail('A remote RPC error cannot be treated as success.');
        } catch (OutboundMcpFailure $failure) {
            self::assertSame('downstream_rpc_error', $failure->reason);
            self::assertSame('unknown', $failure->outcome);
            self::assertFalse($failure->details['request_not_sent']);
            self::assertSame(['numeric_values_as_strings' => true], $failure->details['rpc_error_json_projection']);
            self::assertSame(['quantity' => '9223372036854775809', 'ordinary' => 42, 'echo' => '[redacted]'],
                $failure->details['source_error_details']);
        }
        self::assertSame(1, $writes);
    }

    public function test_no_auth_is_explicit_and_disconnected_does_not_dispatch(): void
    {
        $owner = $this->owner();
        $target = $this->register('none');
        self::assertNull(GenericMcpTargetConfig::credential($target));
        Http::fake(function (Request $request) {
            self::assertFalse($request->hasHeader('Authorization'));
            $json = $request->data();

            return Http::response(['jsonrpc' => '2.0', 'id' => $json['id'], 'result' => [
                'resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0,
                ...($json['method'] === 'server/discover'
                    ? ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => []]]
                    : ['tools' => []]),
            ]], 200, ['Content-Type' => 'application/json']);
        });
        $operations = app(GenericMcpOperations::class);
        self::assertSame('not_executed', $operations->catalog($owner, 'mcp-demo')['outcome']);
        Http::assertNothingSent();
        app(GenericMcpTargetAdapter::class)->test($target);
        self::assertTrue($operations->catalog($owner, 'mcp-demo')['ok']);
        $target->forceFill(['operations_paused' => true])->save();
        $count = Http::recorded()->count();
        self::assertSame('not_executed', $operations->catalog($owner, 'mcp-demo')['outcome']);
        self::assertSame($count, Http::recorded()->count());
    }
}
