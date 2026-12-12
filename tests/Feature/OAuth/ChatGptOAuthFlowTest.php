<?php

namespace Tests\Feature\OAuth;

use App\Application\Access\UserAccessManager;
use App\Application\Access\VerifiedExecutionContext;
use App\Application\Batch\BatchProviderResolver;
use App\Application\Batch\TargetBatchOperationProvider;
use App\Application\Batch\TargetBatchWorker;
use App\Application\Discovery\CapabilityDiscovery;
use App\Application\Mcp\OperationDiagnosticsMcpToolHandlers;
use App\Application\Mcp\SshCommandMcpToolHandlers;
use App\Application\Mcp\SshFileMcpToolHandlers;
use App\Application\Mcp\SshJobMcpToolHandlers;
use App\Application\Mcp\SshOperatorMcpToolHandlers;
use App\Application\Mcp\TargetBatchMcpToolHandlers;
use App\Application\Mcp\TargetFileInputMcpToolHandlers;
use App\Application\Mcp\TargetMcpToolHandlers;
use App\Application\Mcp\WordpressFileInputMcpToolHandlers;
use App\Application\Mcp\WordpressTargetMcpToolHandlers;
use App\Application\Targets\ArvanApiOperations;
use App\Application\Targets\GenericMcpOperations;
use App\Application\Targets\RestApiOperations;
use App\Application\Targets\SshTargetConnectionException;
use App\Application\Targets\SshTargetRegistration;
use App\Domain\Access\GatewayPermission;
use App\Domain\Access\GatewayRole;
use App\Domain\Access\TargetScopeMode;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Infrastructure\Activity\ActivityAttribution;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetAdapter;
use App\Infrastructure\Connectors\SshDirect\SshDialAddressPolicy;
use App\Infrastructure\Connectors\SshDirect\SshRegisteredEndpoint;
use App\Infrastructure\Http\DnsResolver;
use App\Infrastructure\OAuth\ChatGptClientMetadata;
use App\Infrastructure\OAuth\ClientProfileRegistry;
use App\Infrastructure\OAuth\League\ResponseTypes\RecoverableBearerTokenResponse;
use App\Infrastructure\OAuth\RefreshTokenInspector;
use App\Models\User;
use App\Support\CorrelationId;
use Firebase\JWT\JWT;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use Illuminate\Database\QueryException;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Mcp\Exception\ToolNotFoundException;
use Tests\TestCase;

final class ChatGptOAuthFlowTest extends TestCase
{
    use RefreshDatabase;

    private const CLIENT_ID = 'https://chatgpt.com/oauth/client.json';

    private const REDIRECT_URI = 'https://chatgpt.com/connector_platform_oauth_redirect';

    private const CLIENT_KID = 'test-chatgpt-key';

    private string $clientPrivateKey;

    /** @var array<string, mixed> */
    private array $clientJwk;

    protected function setUp(): void
    {
        parent::setUp();

        // The signing files are shared by default across PHP processes.
        // Independent test runners can otherwise rotate a key after another
        // runner issues a token, producing intermittent invalid_token 401s.
        // Keep production paths untouched: isolate this fixture by test PID.
        $fixtureDirectory = storage_path('framework/testing/chatgpt-oauth-'.getmypid());
        config()->set('oauth.keys.private', $fixtureDirectory.'/private.key');
        config()->set('oauth.keys.public', $fixtureDirectory.'/public.key');
        Artisan::call('gateway:oauth-keygen', ['--force' => true]);
        [$this->clientPrivateKey, $this->clientJwk] = $this->newClientKeypair();
        $this->bindClientMetadataFixture();
    }

    public function test_authenticated_generic_mcp_tools_use_registered_target_and_current_consent(): void
    {
        $user = $this->operator();
        $user->forceFill(['target_scope_mode' => 'all'])->save();
        [, $bearer] = $this->issueRefreshableToken($user);
        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return ['1.1.1.1'];
            }
        });
        $adapter = app(GenericMcpTargetAdapter::class);
        $target = $adapter->register([
            'target_id' => 'generic-oauth-test', 'display_name' => 'Generic fixture',
            'mcp_endpoint_url' => 'https://peer.example.test/mcp', 'mcp_auth_mode' => 'bearer',
            'mcp_bearer_token' => 'fixture-downstream-only',
        ]);
        $calls = 0;
        $scenario = 'success';
        $lossyText = str_repeat("line\n", 1_000_000);
        $exactResult = '{"resultType":"complete","cacheScope":"private","ttlMs":0,"content":[],"structuredContent":{"amount":9223372036854775809,"label":"one","label":"two","overflow":1e400,"ordinary":42,"text":'
            .json_encode($lossyText, JSON_THROW_ON_ERROR).'}}';
        $authorizationId = DB::table('oauth_access_tokens')->where('id', $this->accessTokenIdentifier($bearer))->value('authorization_id');
        self::assertNotNull($authorizationId);
        Http::preventStrayRequests();
        Http::fake(function (Request $request) use (&$calls, &$scenario, $user, $authorizationId, $exactResult) {
            self::assertTrue($request->hasHeader('Authorization', 'Bearer fixture-downstream-only'));
            $json = json_decode($request->body());
            if ($json->method === 'tools/list' && $scenario === 'lossy-catalog') {
                $exactTool = '{"name":"new.inspect","inputSchema":{"type":"object","properties":{"amount":{"type":"integer","maximum":9223372036854775809}}},"_meta":{"threshold":0.123456789012345678901}}';
                $body = '{"jsonrpc":"2.0","id":'.json_encode($json->id).',"result":{"resultType":"complete","cacheScope":"private","ttlMs":0,"tools":['.$exactTool.',{"name":"other","description":"separate sibling","inputSchema":{"type":"object"}}]}}';

                return Http::response($body, 200, ['Content-Type' => 'application/json']);
            }
            if ($json->method === 'tools/list') {
                // Simulate a committed Owner decision while the live
                // catalog request is returning, before the effect dispatch.
                if ($scenario === 'revoke-grant') {
                    DB::table('user_permission_denials')->insert(['user_id' => $user->id, 'permission' => 'mcp.tools.execute']);
                } elseif ($scenario === 'revoke-consent') {
                    DB::table('oauth_authorizations')->where('id', $authorizationId)->update(['revoked_at' => now()]);
                }
            }
            if ($json->method === 'tools/call' && $scenario === 'lossy-data') {
                $calls++;

                return Http::response('{"jsonrpc":"2.0","id":'.json_encode($json->id).',"result":'.$exactResult.'}',
                    200, ['Content-Type' => 'application/json']);
            }
            if ($json->method === 'tools/call' && $scenario === 'rpc-error') {
                $calls++;

                return Http::response(['jsonrpc' => '2.0', 'id' => $json->id, 'error' => [
                    'code' => -32000, 'message' => 'Peer rejected after attempt: fixture-downstream-only',
                    'data' => ['detail' => 'retained context', 'echo' => 'fixture-downstream-only'],
                ]], 200, ['Content-Type' => 'application/json']);
            }
            $result = match ($json->method) {
                'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => []]],
                'tools/list' => ['tools' => [['name' => 'new.inspect', 'inputSchema' => ['type' => 'object']]]],
                'tools/call' => (function () use ($json, &$calls, &$scenario) {
                    $calls++;
                    self::assertSame('{"a":{},"b":[]}', json_encode($json->params->arguments));

                    if ($scenario === 'tool-error') {
                        return ['isError' => true, 'content' => [['type' => 'text', 'text' => 'Application failure after attempt: fixture-downstream-only']]];
                    }

                    return ['content' => [], 'structuredContent' => ['a' => (object) [], 'b' => []]];
                })(),
            };

            return Http::response([
                'jsonrpc' => '2.0', 'id' => $json->id, 'result' => ['resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result],
            ], 200, ['Content-Type' => 'application/json']);
        });
        $adapter->test($target);
        $request = fn (string $method, array $params) => $this->withHeaders([
            'Authorization' => 'Bearer '.$bearer,
            'Host' => (string) parse_url((string) config('oauth.resource'), PHP_URL_HOST),
            'MCP-Protocol-Version' => '2026-07-28', 'Mcp-Method' => $method,
            ...($method === 'tools/call' ? ['Mcp-Name' => $params['name']] : []),
        ])->postJson('/mcp', [
            'jsonrpc' => '2.0', 'id' => 21, 'method' => $method,
            'params' => [...$params, '_meta' => [
                'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
                'io.modelcontextprotocol/clientCapabilities' => (object) [],
                'io.modelcontextprotocol/clientInfo' => ['name' => 'generic-fixture', 'version' => '1.0'],
            ]],
        ]);
        $tools = $request('tools/list', [])->assertOk()->json('result.tools');
        foreach (['mcp-tools-list', 'mcp-tool-detail', 'mcp-tool-call'] as $name) {
            self::assertContains($name, array_column($tools, 'name'));
        }
        $scenario = 'lossy-catalog';
        $catalog = $request('tools/call', ['name' => 'mcp-tools-list', 'arguments' => ['target_id' => 'generic-oauth-test']])->assertOk()
            ->assertJsonPath('result.structuredContent.ok', true)
            ->assertJsonPath('result.structuredContent.projection.complete', false)
            ->assertJsonPath('result.structuredContent.tools.0.inputSchema.properties.amount.maximum', '9223372036854775809')
            ->assertJsonPath('result.structuredContent.tools.1.name', 'other')
            ->assertJsonPath('result.structuredContent.catalog_issues.0.projection.exact_json_available', true);
        $this->assertCompactResultMirror($catalog);
        $detail = $request('tools/call', ['name' => 'mcp-tool-detail', 'arguments' => ['target_id' => 'generic-oauth-test', 'name' => 'new.inspect']])->assertOk()
            ->assertJsonPath('result.structuredContent.projection.complete', false)
            ->assertJsonPath('result.structuredContent.tool._meta.threshold', '0.123456789012345678901');
        self::assertSame($catalog->json('result.structuredContent.catalog_issues.0.tool_json'), $detail->json('result.structuredContent.tool_json'));
        self::assertStringNotContainsString('separate sibling', $detail->streamedContent());
        $this->assertCompactResultMirror($detail);
        self::assertSame(0, $calls);
        $scenario = 'success';
        $arguments = ['target_id' => 'generic-oauth-test', 'name' => 'new.inspect', 'arguments_json' => '{"a":{},"b":[]}'];
        $response = $request('tools/call', ['name' => 'mcp-tool-call', 'arguments' => $arguments])->assertOk();
        $response->assertJsonPath('result.structuredContent.ok', true);
        $body = json_decode($response->streamedContent());
        self::assertSame('{"a":{},"b":[]}', json_encode($body->result->structuredContent->result->structuredContent));
        $this->assertCompactResultMirror($response);
        self::assertSame(1, $calls);
        $invoke = fn () => $request('tools/call', ['name' => 'mcp-tool-call', 'arguments' => $arguments])->assertOk();
        $observe = function (TestResponse $response, string $expectedError, string $expectedOutcome): array {
            $event = DB::table('activity_events')->where('operation', 'mcp-tool-call')
                ->where('correlation_id', $response->headers->get(CorrelationId::HEADER))->sole();
            self::assertSame($expectedError, $event->error_code);
            self::assertSame($expectedOutcome, $event->outcome);
            self::assertStringNotContainsString('fixture-downstream-only', (string) $event->diagnostic_context);
            self::assertStringNotContainsString('fixture-downstream-only', $response->streamedContent());
            $this->assertCompactResultMirror($response);

            return json_decode((string) $event->diagnostic_context, true, 512, JSON_THROW_ON_ERROR);
        };
        $scenario = 'lossy-data';
        $lossy = $invoke()->assertJsonPath('result.structuredContent.ok', true)
            ->assertJsonPath('result.structuredContent.outcome', 'completed')
            ->assertJsonPath('result.structuredContent.projection.complete', false)
            ->assertJsonPath('result.structuredContent.projection.numeric_values_as_strings', true)
            ->assertJsonPath('result.structuredContent.projection.duplicate_members_omitted', true)
            ->assertJsonPath('result.structuredContent.projection.exact_json_available', true)
            ->assertJsonPath('result.structuredContent.result.structuredContent.amount', '9223372036854775809')
            ->assertJsonPath('result.structuredContent.result.structuredContent.overflow', '1e400')
            ->assertJsonPath('result.structuredContent.result.structuredContent.ordinary', 42);
        self::assertSame(hash('sha256', $exactResult), hash('sha256', $lossy->json('result.structuredContent.result_json')));
        self::assertSame(hash('sha256', $lossyText), hash('sha256', $lossy->json('result.structuredContent.result.structuredContent.text')));
        $this->assertCompactResultMirror($lossy);
        self::assertSame(2, $calls);
        unset($lossy);
        $scenario = 'tool-error';
        $failed = $invoke()->assertJsonPath('result.structuredContent.ok', false)
            ->assertJsonPath('result.structuredContent.error', 'downstream_tool_error')
            ->assertJsonPath('result.structuredContent.outcome', 'unknown')
            ->assertJsonPath('result.structuredContent.retry_safe', false)
            ->assertJsonPath('result.structuredContent.result.isError', true)
            ->assertJsonPath('result.structuredContent.projection.complete', false);
        $details = $observe($failed, 'downstream_tool_error', 'unknown');
        self::assertFalse($details['request_not_sent']);
        self::assertTrue($details['effect_unconfirmed']);
        self::assertFalse($details['retry_safe']);
        self::assertStringContainsString('Application failure after attempt', json_encode($details['source_error_details']));
        self::assertSame(3, $calls);

        $scenario = 'rpc-error';
        $failed = $invoke()->assertJsonPath('result.structuredContent.ok', false)
            ->assertJsonPath('result.structuredContent.error', 'downstream_rpc_error')
            ->assertJsonPath('result.structuredContent.outcome', 'unknown')
            ->assertJsonPath('result.structuredContent.retry_safe', false)
            ->assertJsonPath('result.structuredContent.diagnostics.source_error_code', -32000);
        $details = $observe($failed, 'downstream_rpc_error', 'unknown');
        self::assertTrue($details['effect_unconfirmed']);
        self::assertFalse($details['retry_safe']);
        self::assertFalse($details['request_not_sent']);
        self::assertStringContainsString('retained context', json_encode($details['source_error_details']));
        self::assertSame(4, $calls);

        // Current per-send admission must notice a grant removed AFTER
        // discovery, not only on the next authenticated Gateway request.
        $scenario = 'revoke-grant';
        $blocked = $invoke()->assertJsonPath('result.structuredContent.error', 'forbidden')
            ->assertJsonPath('result.structuredContent.outcome', 'not_executed')
            ->assertJsonPath('result.structuredContent.retry_safe', true);
        $details = $observe($blocked, 'forbidden', 'failure');
        self::assertTrue($details['request_not_sent']);
        self::assertSame(4, $calls);
        $invoke()->assertJsonPath('result.structuredContent.ok', false);
        self::assertSame(4, $calls);

        DB::table('user_permission_denials')->where('user_id', $user->id)->where('permission', 'mcp.tools.execute')->delete();
        $scenario = 'revoke-consent';
        $blocked = $invoke()->assertJsonPath('result.structuredContent.error', 'forbidden')
            ->assertJsonPath('result.structuredContent.outcome', 'not_executed')
            ->assertJsonPath('result.structuredContent.retry_safe', true);
        $details = $observe($blocked, 'forbidden', 'failure');
        self::assertTrue($details['request_not_sent']);
        self::assertSame(4, $calls);
        $request('tools/call', ['name' => 'mcp-tool-call', 'arguments' => $arguments])->assertUnauthorized();
        self::assertSame(4, $calls);
    }

    private function assertCompactResultMirror(TestResponse $response): void
    {
        // Inspect actual decoded HTTP wire objects, not associative arrays
        // which erase distinctions between an empty object and a list.
        $result = json_decode($response->streamedContent(), false, 512, JSON_THROW_ON_ERROR)->result;
        self::assertCount(1, $result->content);
        self::assertSame('text', $result->content[0]->type);
        self::assertSame(json_encode($result->structuredContent, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR), $result->content[0]->text);
    }

    public function test_mcp_catalog_and_invalid_calls_do_not_construct_unused_execution_services(): void
    {
        $user = $this->operator();
        $user->forceFill(['target_scope_mode' => TargetScopeMode::Selected->value])->save();
        [, $bearer] = $this->issueRefreshableToken($user);
        $resolved = [];
        foreach ([
            TargetMcpToolHandlers::class,
            OperationDiagnosticsMcpToolHandlers::class,
            WordpressTargetMcpToolHandlers::class,
            ArvanApiOperations::class,
            RestApiOperations::class,
            GenericMcpOperations::class,
            WordpressFileInputMcpToolHandlers::class,
            TargetFileInputMcpToolHandlers::class,
            SshCommandMcpToolHandlers::class,
            SshFileMcpToolHandlers::class,
            SshJobMcpToolHandlers::class,
            SshOperatorMcpToolHandlers::class,
            TargetBatchMcpToolHandlers::class,
            CapabilityDiscovery::class,
        ] as $service) {
            $this->app->beforeResolving($service, static function () use (&$resolved, $service): void {
                $resolved[] = $service;
            });
        }
        $headers = [
            'Authorization' => 'Bearer '.$bearer,
            'Host' => (string) parse_url((string) config('oauth.resource'), PHP_URL_HOST),
            'MCP-Protocol-Version' => '2026-07-28',
        ];
        $meta = [
            'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
            'io.modelcontextprotocol/clientCapabilities' => (object) [],
            'io.modelcontextprotocol/clientInfo' => ['name' => 'lazy-registrar-test', 'version' => '1.0'],
        ];
        $modern = fn (string $method, array $params = []): TestResponse => $this->withHeaders([
            ...$headers, 'Mcp-Method' => $method,
            ...($method === 'tools/call' ? ['Mcp-Name' => $params['name']] : []),
        ])->postJson('/mcp', [
            'jsonrpc' => '2.0', 'id' => 1, 'method' => $method,
            'params' => [...$params, '_meta' => $meta],
        ]);

        $catalog = $modern('tools/list')->assertOk()->json('result.tools');
        self::assertContains('ssh-command-run', array_column($catalog, 'name'));
        self::assertContains('mcp-tool-call', array_column($catalog, 'name'));
        self::assertSame([], $resolved, 'Catalog registration must not construct operation executors.');

        $modern('tools/call', ['name' => 'target-context', 'arguments' => ['target_id' => []]])
            ->assertStatus(400)->assertJsonPath('error.code', -32602);
        self::assertSame([], $resolved, 'Schema validation precedes execution-service resolution.');

        $selected = $modern('tools/call', ['name' => 'targets-list', 'arguments' => (object) []])
            ->assertOk()->assertJsonPath('result.structuredContent.ok', true);
        $this->assertCompactResultMirror($selected);
        self::assertSame([TargetMcpToolHandlers::class], $resolved);
    }

    public function test_mcp_boundary_distinguishes_inventory_protocol_errors_and_rejected_consent_without_logging_inputs(): void
    {
        $user = $this->operator();
        $user->forceFill(['target_scope_mode' => TargetScopeMode::Selected->value])->save();
        [, $bearer] = $this->issueRefreshableToken($user);
        $headers = [
            'Authorization' => 'Bearer '.$bearer,
            'Host' => (string) parse_url((string) config('oauth.resource'), PHP_URL_HOST),
        ];
        $meta = [
            'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
            'io.modelcontextprotocol/clientCapabilities' => (object) [],
            'io.modelcontextprotocol/clientInfo' => ['name' => 'boundary-test', 'version' => '1.0'],
        ];
        $observe = static function (TestResponse $response, string $operation = 'mcp-protocol'): array {
            $row = DB::table('activity_events')->where('correlation_id', $response->headers->get(CorrelationId::HEADER))
                ->where('operation', $operation)->sole();
            $details = json_decode((string) $row->diagnostic_context, true, 512, JSON_THROW_ON_ERROR);

            return ['outcome' => $row->outcome, 'error_code' => $row->error_code, 'actor_type' => $row->actor_type, ...$details];
        };
        $modern = fn (string $method, array $params = [], ?string $headerMethod = null): TestResponse => $this->withHeaders([
            ...$headers, 'MCP-Protocol-Version' => '2026-07-28', 'Mcp-Method' => $headerMethod ?? $method,
            ...($method === 'tools/call' ? ['Mcp-Name' => $params['name']] : []),
        ])->postJson('/mcp', [
            'jsonrpc' => '2.0', 'id' => 21, 'method' => $method,
            'params' => [...$params, '_meta' => $meta],
        ]);

        $discovery = $modern('server/discover')->assertOk();
        self::assertSame('discovered', $observe($discovery)['mcp_boundary']['result_kind']);
        $list = $modern('tools/list')->assertOk();
        $inventory = $observe($list);
        self::assertSame('success', $inventory['outcome']);
        self::assertSame('oauth_user', $inventory['actor_type']);
        self::assertSame('2026-07-28', $inventory['mcp_boundary']['protocol_version']);
        self::assertSame(count($list->json('result.tools')), $inventory['mcp_boundary']['tool_count']);
        self::assertSame('inventory', $inventory['mcp_boundary']['result_kind']);
        self::assertSame(200, $inventory['mcp_boundary']['http_status']);

        $rejected = $modern('tools/list', [], 'tools/call')->assertStatus(400);
        $wire = $observe($rejected);
        self::assertSame('failure', $wire['outcome']);
        self::assertSame('wire_envelope', $wire['mcp_boundary']['observation']);
        self::assertSame($rejected->json('error.code'), $wire['mcp_boundary']['jsonrpc_code']);
        self::assertSame('tools/call', $wire['mcp_boundary']['requested_method']);
        $inventoryReference = $list->headers->get(CorrelationId::HEADER);
        $lookup = $modern('tools/call', ['name' => 'operation-diagnostics-read',
            'arguments' => ['diagnostic_reference' => $inventoryReference]])->assertOk();
        $lookup->assertJsonPath('result.structuredContent.events.0.diagnostics.mcp_boundary.inventory_sha256', $inventory['mcp_boundary']['inventory_sha256']);
        // A second browser/actor must not obtain the first client's rich evidence.
        $other = User::query()->create([
            'name' => 'Second boundary operator', 'email' => 'second-boundary@example.test',
            'password' => Hash::make('fixture-password'), 'role' => GatewayRole::Operator->value,
            'target_scope_mode' => TargetScopeMode::All->value, 'access_enabled' => true, 'ai_access_enabled' => true,
        ]);
        $deniedLookup = app(OperationDiagnosticsMcpToolHandlers::class)->read(
            $other, $inventoryReference, null, 1, self::CLIENT_ID, 'chatgpt',
        );
        self::assertSame('diagnostic_unavailable', $deniedLookup['error']['code']);

        $normal = $modern('tools/call', ['name' => 'targets-list', 'arguments' => (object) []])->assertOk();
        $this->assertCompactResultMirror($normal);
        self::assertSame(0, DB::table('activity_events')->where('correlation_id', $normal->headers->get(CorrelationId::HEADER))
            ->where('operation', 'mcp-protocol')->count());

        $this->withoutHeaders(['MCP-Protocol-Version', 'Mcp-Method', 'Mcp-Name']);
        $initialize = $this->withHeaders($headers)->postJson('/mcp', [
            'jsonrpc' => '2.0', 'id' => 1, 'method' => 'initialize',
            'params' => ['protocolVersion' => '2025-11-25', 'capabilities' => (object) [],
                'clientInfo' => ['name' => 'legacy-boundary-test', 'version' => '1.0']],
        ])->assertOk();
        self::assertSame('initialized', $observe($initialize)['mcp_boundary']['result_kind']);
        $session = $initialize->headers->get('Mcp-Session-Id');
        $legacyHeaders = [...$headers, 'Mcp-Session-Id' => $session, 'MCP-Protocol-Version' => '2025-11-25'];
        $legacyList = $this->withHeaders($legacyHeaders)->postJson('/mcp', [
            'jsonrpc' => '2.0', 'id' => 2, 'method' => 'tools/list',
        ])->assertOk();
        self::assertSame($inventory['mcp_boundary']['inventory_sha256'], $observe($legacyList)['mcp_boundary']['inventory_sha256']);
        $legacyResult = $this->withHeaders($legacyHeaders)->postJson('/mcp', [
            'jsonrpc' => '2.0', 'id' => 12, 'method' => 'tools/call',
            'params' => ['name' => 'targets-list', 'arguments' => (object) []],
        ])->assertOk();
        $this->assertCompactResultMirror($legacyResult);

        $secret = 'SECRET_BOUNDARY_SENTINEL';
        $schemaError = $this->withHeaders($legacyHeaders)->postJson('/mcp', [
            'jsonrpc' => '2.0', 'id' => 3, 'method' => 'tools/call',
            'params' => ['name' => 'target-context', 'arguments' => ['target_id' => [$secret]]],
        ])->assertOk();
        $error = $observe($schemaError);
        self::assertSame('failure', $error['outcome']);
        self::assertSame(-32602, $error['mcp_boundary']['jsonrpc_code']);
        self::assertSame('sdk_response', $error['mcp_boundary']['observation']);
        self::assertSame('tools/call', $error['mcp_boundary']['method']);
        self::assertTrue($error['mcp_boundary']['message_omitted']);
        self::assertSame('tool_arguments_invalid', $error['mcp_boundary']['reason']);
        $missingTool = $this->withHeaders($legacyHeaders)->postJson('/mcp', [
            'jsonrpc' => '2.0', 'id' => 8, 'method' => 'tools/call',
            'params' => ['name' => 'fixture-unregistered-'.$secret, 'arguments' => (object) []],
        ])->assertOk()->assertJsonPath('error.code', -32602);
        $missingEvidence = $observe($missingTool);
        self::assertSame('tool_not_registered', $missingEvidence['mcp_boundary']['reason']);
        self::assertSame(ToolNotFoundException::class, $missingEvidence['exception_class']);

        $this->actingAs($user)->get('/admin/activity?diagnostic_reference='.$schemaError->headers->get(CorrelationId::HEADER))
            ->assertOk()->assertSee('Mcp Boundary')->assertSee('jsonrpc_code')->assertSee('-32602')
            ->assertDontSee($secret);

        // A database read failure inside a real Tool is flattened by the
        // SDK to -32603; our request-local logger retains only typed cause.
        if (DB::getDriverName() === 'sqlite') {
            DB::unprepared('ALTER TABLE targets RENAME TO fixture_targets_unavailable');
            try {
                $internal = $this->withHeaders($legacyHeaders)->postJson('/mcp', [
                    'jsonrpc' => '2.0', 'id' => 5, 'method' => 'tools/call',
                    'params' => ['name' => 'targets-list', 'arguments' => (object) []],
                ])->assertOk()->assertJsonPath('error.code', -32603);
            } finally {
                DB::unprepared('ALTER TABLE fixture_targets_unavailable RENAME TO targets');
            }
            $internalEvidence = $observe($internal);
            self::assertSame('mcp_protocol_server_failure', $internalEvidence['error_code']);
            self::assertSame(QueryException::class, $internalEvidence['exception_class']);
            self::assertTrue($internalEvidence['exception_message_omitted']);

            DB::unprepared('ALTER TABLE oauth_access_tokens RENAME TO fixture_access_tokens_unavailable');
            try {
                $authFailure = $this->withHeaders($headers)->postJson('/mcp', [
                    'jsonrpc' => '2.0', 'id' => 6, 'method' => 'tools/list',
                ])->assertStatus(500);
            } finally {
                DB::unprepared('ALTER TABLE fixture_access_tokens_unavailable RENAME TO oauth_access_tokens');
            }
            $authEvidence = $observe($authFailure, 'mcp-access');
            self::assertSame('mcp_auth_server_failure', $authEvidence['error_code']);
            self::assertSame(QueryException::class, $authEvidence['exception_class']);
            self::assertTrue($authEvidence['request_not_sent']);
        }

        // Malformed JSON never reached a Tool handler. The SDK/HTTP
        // boundary owns the observed failure rather than a remote result.
        $malformed = $this->withHeaders($headers)->call('POST', '/mcp', [], [], [], [
            'CONTENT_TYPE' => 'application/json', 'HTTP_ACCEPT' => 'application/json',
            'HTTP_MCP_PROTOCOL_VERSION' => '2026-07-28', 'HTTP_MCP_METHOD' => 'tools/list',
            'HTTP_AUTHORIZATION' => 'Bearer '.$bearer, 'HTTP_HOST' => $headers['Host'],
        ], '{"jsonrpc":"2.0","method":')->assertStatus(400);
        $malformedEvidence = $observe($malformed);
        self::assertSame('failure', $malformedEvidence['outcome']);
        self::assertSame(400, $malformedEvidence['mcp_boundary']['http_status']);

        $segments = explode('.', $bearer);
        // Alter the fixture signature, never send a live or external token.
        $segments[2][0] = $segments[2][0] === 'A' ? 'B' : 'A';
        $invalid = $this->withHeaders([...$headers, 'Authorization' => 'Bearer '.implode('.', $segments)])->postJson('/mcp', [
            'jsonrpc' => '2.0', 'id' => 7, 'method' => 'tools/list',
        ])->assertUnauthorized();
        self::assertSame('bearer_signature_invalid', $observe($invalid, 'mcp-access')['oauth_failure_reason']);

        $authorizationId = DB::table('oauth_access_tokens')->where('id', $this->accessTokenIdentifier($bearer))->value('authorization_id');
        DB::table('oauth_authorizations')->where('id', $authorizationId)->update(['revoked_at' => now()]);
        $denied = $this->withHeaders($headers)->postJson('/mcp', [
            'jsonrpc' => '2.0', 'id' => 4, 'method' => 'tools/list',
        ])->assertUnauthorized();
        $auth = $observe($denied, 'mcp-access');
        self::assertSame('anonymous', $auth['actor_type']);
        self::assertSame('consent_revoked', $auth['oauth_failure_reason']);
        self::assertSame('resource_token', $auth['oauth_failure_stage']);
        self::assertTrue($auth['request_not_sent']);
        self::assertSame(401, $auth['mcp_boundary']['http_status']);
        $dump = (string) $this->databaseDump('activity_events');
        self::assertStringNotContainsString($secret, $dump);
        self::assertStringNotContainsString($bearer, $dump);
        self::assertStringNotContainsString((string) $session, $dump);
    }

    public function test_repeated_mcp_observations_keep_wire_results_and_bound_writes_and_storage_failure_logs(): void
    {
        $user = $this->operator();
        [, $bearer] = $this->issueRefreshableToken($user);
        $headers = [
            'Authorization' => 'Bearer '.$bearer,
            'Host' => (string) parse_url((string) config('oauth.resource'), PHP_URL_HOST),
            'MCP-Protocol-Version' => '2026-07-28', 'Mcp-Method' => 'tools/list',
        ];
        $payload = [
            'jsonrpc' => '2.0', 'id' => 21, 'method' => 'tools/list',
            'params' => ['_meta' => [
                'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
                'io.modelcontextprotocol/clientCapabilities' => (object) [],
                'io.modelcontextprotocol/clientInfo' => ['name' => 'bounded-observation-test', 'version' => '1.0'],
            ]],
        ];
        $header = ActivityRecorder::ROUTINE_STATE_HEADER;
        Log::spy();
        // A busy observation lock must not prevent successful discovery or
        // consume the reservation budget. The omitted response is explicit.
        $lock = Cache::store(config('cache.limiter'))->getStore()->lock('activity:routine:discovery:reserve', 5);
        self::assertTrue($lock->get());
        try {
            $omitted = $this->withHeaders($headers)->postJson('/mcp', $payload)->assertOk()
                ->assertHeader($header, 'omitted_observation_unavailable');
            self::assertSame(0, DB::table('activity_events')->where('operation', 'mcp-protocol')->count());
        } finally {
            $lock->release();
        }
        $first = $this->withHeaders($headers)->postJson('/mcp', $payload)->assertOk()->assertHeader($header, 'retained');
        $tools = $first->json('result.tools');
        self::assertSame($tools, $omitted->json('result.tools'));
        for ($i = 0; $i < 20; $i++) {
            $repeat = $this->withHeaders($headers)->postJson('/mcp', $payload)->assertOk()->assertHeader($header, 'omitted_routine_repeat');
            self::assertSame($tools, $repeat->json('result.tools'));
            self::assertNotSame($first->headers->get(CorrelationId::HEADER), $repeat->headers->get(CorrelationId::HEADER));
        }
        self::assertSame(1, DB::table('activity_events')->where('operation', 'mcp-protocol')->count());

        $invalid = [...$headers, 'Authorization' => 'Bearer fixture-invalid-token'];
        $this->withHeaders($invalid)->postJson('/mcp', $payload)->assertUnauthorized()->assertHeader($header, 'retained');
        for ($i = 0; $i < 20; $i++) {
            $this->withHeaders($invalid)->postJson('/mcp', $payload)->assertUnauthorized()->assertHeader($header, 'omitted_routine_repeat');
        }
        self::assertSame(1, DB::table('activity_events')->where('operation', 'mcp-access')->count());
        Log::shouldNotHaveReceived('warning');

        if (DB::getDriverName() === 'sqlite') {
            // New signature, not a replay of the earlier sampled record.
            $this->travel(61)->minutes();
            DB::unprepared("CREATE TEMP TRIGGER reject_routine_activity BEFORE INSERT ON activity_events BEGIN SELECT RAISE(ABORT, 'fixture-activity-unavailable'); END");
            try {
                $this->withHeaders($invalid)->postJson('/mcp', $payload)->assertUnauthorized()->assertHeader($header, 'omitted_storage_unavailable');
                for ($i = 0; $i < 20; $i++) {
                    $this->withHeaders($invalid)->postJson('/mcp', $payload)->assertUnauthorized()->assertHeader($header, 'omitted_routine_repeat');
                }
                Log::shouldHaveReceived('warning')->once()->withArgs(static function (string $message, array $context): bool {
                    return $message === 'Gateway activity persistence failed.'
                        && ($context['operation'] ?? null) === 'mcp-access';
                });
            } finally {
                DB::unprepared('DROP TRIGGER IF EXISTS reject_routine_activity');
                $this->travelBack();
            }
        }
    }

    public function test_mcp_batch_survives_access_expiry_but_not_revoked_client_consent(): void
    {
        $user = User::query()->create([
            'ai_access_enabled' => true, 'name' => 'Batch OAuth Owner',
            'email' => 'batch-oauth-owner@example.test',
            'password' => Hash::make('not-a-real-login'),
            'role' => GatewayRole::Owner->value,
            'target_scope_mode' => TargetScopeMode::All->value,
            'access_enabled' => true,
        ]);
        [, $bearer] = $this->issueRefreshableToken($user);
        $ids = [];
        for ($i = 0; $i < 2; $i++) {
            $pin = 'ssh-ed25519 '.base64_encode(pack('N', 11).'ssh-ed25519'.pack('N', 32).str_repeat(chr(60 + $i), 32));
            $target = app(SshTargetRegistration::class)->register(
                'oauth-batch-'.$i, 'OAuth Batch '.$i, 'fixture-'.$i.'.example.test', 22,
                'fixture-user', $pin, 'password', 'fixture-only', null,
            );
            $target->forceFill(['connection_state' => TargetConnectionState::Connected])->save();
            $ids[] = $target->target_id;
        }
        // The fake is a deterministic effect witness. Production uses the
        // registered real SSH provider instead of a caller-selected handler.
        $effects = new class implements TargetBatchOperationProvider
        {
            public array $targetIds = [];

            public function key(): string
            {
                return 'ssh.command.run';
            }

            public function connectorType(): string
            {
                return 'ssh_direct';
            }

            public function permission(): GatewayPermission
            {
                return GatewayPermission::SshCommandRun;
            }

            public function isEffectful(): bool
            {
                return true;
            }

            public function validArguments(array $arguments): bool
            {
                return $arguments === ['command' => 'witness', 'timeout_seconds' => 10];
            }

            public function remoteTimeoutSeconds(array $arguments): int
            {
                return 10;
            }

            public function execute(
                User $user, Target $target, array $arguments, \Closure $beforeRemoteEffect, bool $requiresAiAccess, \Closure $admitRemoteEffect, ActivityAttribution $attribution,
            ): array {
                if (! $beforeRemoteEffect() || ! $admitRemoteEffect(static function (): void {})) {
                    return ['ok' => false, 'status' => 'blocked', 'error_code' => 'authorization_revoked'];
                }
                $this->targetIds[] = $target->target_id;

                return ['ok' => true, 'status' => 'completed', 'result' => [
                    'target_id' => $target->target_id, 'exit_code' => 0,
                    'stdout' => str_repeat("fixture output line\n", 128),
                ]];
            }
        };
        $resolver = new class($effects) implements BatchProviderResolver
        {
            public function __construct(private TargetBatchOperationProvider $provider) {}

            public function find(string $key): ?TargetBatchOperationProvider
            {
                return $key === 'ssh.command.run' ? $this->provider : null;
            }
        };
        $this->app->instance(BatchProviderResolver::class, $resolver);
        $headers = [
            'Authorization' => 'Bearer '.$bearer,
            'Host' => (string) parse_url((string) config('oauth.resource'), PHP_URL_HOST),
            'MCP-Protocol-Version' => '2026-07-28',
            'Mcp-Method' => 'tools/call',
        ];
        $metadata = [
            'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
            'io.modelcontextprotocol/clientCapabilities' => (object) [],
            'io.modelcontextprotocol/clientInfo' => ['name' => 'batch-oauth-test', 'version' => '1.0.0'],
        ];
        $call = function (string $name, array $arguments) use (&$headers, $metadata): TestResponse {
            return $this->withHeaders([...$headers, 'Mcp-Name' => $name])->postJson('/mcp', [
                'jsonrpc' => '2.0', 'id' => 131, 'method' => 'tools/call',
                'params' => ['name' => $name, 'arguments' => $arguments, '_meta' => $metadata],
            ]);
        };
        $preview = $call('ssh-batch-preview', [
            'target_ids' => $ids, 'command' => 'witness', 'timeout_seconds' => 10,
        ])->assertOk()->assertJsonPath('result.structuredContent.eligible_count', 2);
        $token = $preview->json('result.structuredContent.preview_token');
        self::assertIsString($token);
        $requestId = (string) Str::uuid();
        $queued = $call('ssh-batch-run', [
            'request_id' => $requestId, 'target_ids' => $ids,
            'command' => 'witness', 'timeout_seconds' => 10,
            'preview_token' => $token,
        ])->assertOk()->assertJsonPath('result.structuredContent.status', 'queued');
        $batchId = $queued->json('result.structuredContent.batch_id');
        self::assertIsString($batchId);
        $parent = DB::table('target_batches')->where('id', $batchId)->first();
        self::assertNotNull($parent);
        // Expiring the short-lived bearer MUST NOT retroactively revoke the
        // approved durable Batch or require the operator to remain connected.
        DB::table('oauth_access_tokens')->where('authorization_id', $parent->authorization_id)
            ->update(['expires_at' => now()->subMinute()]);
        $this->withHeaders($headers)->postJson('/mcp', [
            'jsonrpc' => '2.0', 'id' => 132, 'method' => 'ping',
        ])->assertUnauthorized();
        $worker = app(TargetBatchWorker::class);
        self::assertSame('completed', $worker->workOnce()['status']);
        self::assertSame([$ids[0]], $effects->targetIds);
        // Real explicit consent revocation prevents the NEXT dispatch even
        // though the Batch was already queued under a previously valid token.
        DB::table('oauth_authorizations')->where('id', $parent->authorization_id)
            ->update(['revoked_at' => now()]);

        // Reconnect the SAME actual OAuth User/Client under new consent B.
        // Middleware verifies the fresh bearer and consent before these MCP
        // calls. Recovery may read the historical Batch; it must not revive
        // the original revoked A's authorization for queued remote effects.
        [, $newBearer] = $this->issueRefreshableToken($user);
        $newAuthorization = DB::table('oauth_access_tokens')
            ->where('id', $this->accessTokenIdentifier($newBearer))->value('authorization_id');
        self::assertNotSame($parent->authorization_id, $newAuthorization);
        self::assertIsString($newAuthorization);
        $headers['Authorization'] = 'Bearer '.$newBearer;
        $call('target-batch-status', ['batch_id' => $batchId])
            ->assertOk()->assertJsonPath('result.structuredContent.batch_id', $batchId);
        $call('target-batches-list', [])
            ->assertOk()->assertJsonPath('result.structuredContent.batches.0.batch_id', $batchId);
        $expiredPreview = (time() - 3600).'.'.str_repeat('0', 64);
        $call('ssh-batch-run', [
            'request_id' => $requestId, 'target_ids' => $ids,
            'command' => 'witness', 'timeout_seconds' => 10,
            'preview_token' => $expiredPreview,
        ])->assertOk()->assertJsonPath('result.structuredContent.batch_id', $batchId);
        self::assertSame(1, DB::table('target_batches')->count());
        self::assertSame($parent->authorization_id, DB::table('target_batches')
            ->where('id', $batchId)->value('authorization_id'));
        self::assertSame([$ids[0]], $effects->targetIds);

        $blocked = $worker->workOnce();
        self::assertSame('blocked', $blocked['status']);
        self::assertSame('authorization_revoked', $blocked['error_code']);
        self::assertSame([$ids[0]], $effects->targetIds);
        self::assertSame('partial', DB::table('target_batches')->where('id', $batchId)->value('status'));
        $fullResponse = $call('target-batch-status', ['batch_id' => $batchId])
            ->assertOk()->assertJsonPath('result.structuredContent.status', 'partial');
        $summaryResponse = $call('target-batch-status', ['batch_id' => $batchId, 'view' => 'summary'])
            ->assertOk()->assertJsonPath('result.structuredContent.view', 'summary')
            ->assertJsonPath('result.structuredContent.counts.completed', 1)
            ->assertJsonMissingPath('result.structuredContent.items');
        $itemsResponse = $call('target-batch-status', ['batch_id' => $batchId, 'view' => 'items', 'limit' => 1])
            ->assertOk()->assertJsonPath('result.structuredContent.view', 'items')
            ->assertJsonPath('result.structuredContent.items.0.result_state', 'retained_unchecked')
            ->assertJsonPath('result.structuredContent.next_offset', 1)
            ->assertJsonMissingPath('result.structuredContent.items.0.result');
        $metadataPage = $call('target-batch-status', ['batch_id' => $batchId, 'view' => 'items'])
            ->assertOk()->assertJsonCount(2, 'result.structuredContent.items');
        self::assertLessThan(strlen($fullResponse->streamedContent()), strlen($metadataPage->streamedContent()));
        foreach ([$fullResponse, $summaryResponse, $metadataPage, $itemsResponse] as $response) {
            self::assertSame($response->json('result.structuredContent'),
                json_decode((string) $response->json('result.content.0.text'), true, flags: JSON_THROW_ON_ERROR));
        }
        self::assertLessThan(strlen($fullResponse->streamedContent()), strlen($summaryResponse->streamedContent()));
        self::assertSame($fullResponse->json('result.structuredContent.counts'), $summaryResponse->json('result.structuredContent.counts'));

        // A deliberate profile disable + enable increments the generation
        // and invalidates B's token. C is new middleware-authenticated consent
        // for the unchanged User/Client identity, so historical read and
        // idempotent request recovery must still agree.
        app(ClientProfileRegistry::class)->disable('chatgpt');
        app(ClientProfileRegistry::class)->enable('chatgpt');
        self::assertSame(2, app(ClientProfileRegistry::class)->active(self::CLIENT_ID)['generation']);
        $this->withHeaders($headers)->postJson('/mcp', [
            'jsonrpc' => '2.0', 'id' => 134, 'method' => 'ping',
        ])->assertUnauthorized();
        [, $currentBearer] = $this->issueRefreshableToken($user);
        self::assertNotSame($newBearer, $currentBearer);
        $currentAuthorization = DB::table('oauth_access_tokens')
            ->where('id', $this->accessTokenIdentifier($currentBearer))->value('authorization_id');
        self::assertNotSame($newAuthorization, $currentAuthorization);
        $headers['Authorization'] = 'Bearer '.$currentBearer;
        $call('target-batch-status', ['batch_id' => $batchId])
            ->assertOk()->assertJsonPath('result.structuredContent.batch_id', $batchId);
        $call('ssh-batch-run', [
            'request_id' => $requestId, 'target_ids' => $ids,
            'command' => 'witness', 'timeout_seconds' => 10,
            'preview_token' => $expiredPreview,
        ])->assertOk()->assertJsonPath('result.structuredContent.batch_id', $batchId);
        self::assertSame(1, (int) DB::table('target_batches')
            ->where('id', $batchId)->value('client_profile_generation'));
        self::assertSame(1, DB::table('target_batches')->count());
        self::assertSame([$ids[0]], $effects->targetIds);
        $headers['Authorization'] = 'Bearer invalid-current-token';
        $this->withHeaders([...$headers, 'Mcp-Name' => 'target-batch-status'])->postJson('/mcp', [
            'jsonrpc' => '2.0', 'id' => 133, 'method' => 'tools/call',
            'params' => ['name' => 'target-batch-status',
                'arguments' => ['batch_id' => $batchId], '_meta' => $metadata],
        ])->assertUnauthorized();
        self::assertNull($worker->workOnce());
        self::assertSame(1, DB::table('target_batches')->count());
    }

    public function test_discovery_metadata_and_unauthenticated_mcp_challenge_are_resource_bound(): void
    {
        $resource = (string) config('oauth.resource');
        $issuer = (string) config('oauth.issuer');

        $this->getJson('/.well-known/oauth-protected-resource/mcp')
            ->assertOk()
            ->assertJson([
                'resource' => $resource,
                'authorization_servers' => [$issuer],
                'scopes_supported' => ['mcp', 'offline_access'],
                'bearer_methods_supported' => ['header'],
            ]);

        $this->getJson('/.well-known/oauth-authorization-server')
            ->assertOk()
            ->assertJson([
                'issuer' => $issuer,
                'authorization_endpoint' => $issuer.'/oauth/authorize',
                'token_endpoint' => $issuer.'/oauth/token',
                'revocation_endpoint' => $issuer.'/oauth/revoke',
                'grant_types_supported' => ['authorization_code', 'refresh_token'],
                'code_challenge_methods_supported' => ['S256'],
                'token_endpoint_auth_methods_supported' => ['private_key_jwt', 'client_secret_post'],
                'revocation_endpoint_auth_methods_supported' => ['private_key_jwt', 'client_secret_post'],
                'revocation_endpoint_auth_signing_alg_values_supported' => ['RS256'],
                'client_id_metadata_document_supported' => true,
                'authorization_response_iss_parameter_supported' => true,
                'protected_resources' => [$resource],
            ]);

        $this->postJson('/mcp', ['jsonrpc' => '2.0', 'id' => 1, 'method' => 'ping'])
            ->assertUnauthorized()
            ->assertHeader(
                'WWW-Authenticate',
                'Bearer resource_metadata="'.$issuer.'/.well-known/oauth-protected-resource/mcp", scope="mcp"',
            );
    }

    public function test_authorization_requires_an_existing_operator_session(): void
    {
        $this->get('/oauth/authorize?'.http_build_query($this->authorizationParameters()))
            ->assertStatus(401)
            ->assertSee('Administrator sign-in required')
            ->assertHeader('X-Frame-Options', 'DENY')
            ->assertHeader('Referrer-Policy', 'no-referrer')
            ->assertHeader(
                'Content-Security-Policy',
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
            );
    }

    public function test_cimd_outage_fails_closed_with_retriable_oauth_authorization_response(): void
    {
        $mock = new MockHandler([
            new Response(404, ['Content-Type' => 'text/plain'], ''),
            new Response(404, ['Content-Type' => 'text/plain'], ''),
        ]);
        $this->app->instance(ChatGptClientMetadata::class, new ChatGptClientMetadata(
            new Client(['handler' => HandlerStack::create($mock)]),
        ));
        $user = $this->operator();
        $parameters = $this->authorizationParameters();

        $this->actingAs($user)
            ->get('/oauth/authorize?'.http_build_query($parameters))
            ->assertStatus(503)
            ->assertHeader('Retry-After', '60')
            ->assertHeader('X-Frame-Options', 'DENY')
            ->assertDontSee(self::CLIENT_ID);

        $this->actingAs($user)
            ->post('/oauth/authorize', [...$parameters, 'decision' => 'approve'])
            ->assertStatus(503)
            ->assertHeader('Retry-After', '60');

        self::assertSame(0, DB::table('oauth_authorizations')->count());
        self::assertSame(0, DB::table('oauth_auth_codes')->count());
    }

    public function test_unavailable_chatgpt_jwks_reports_transient_token_failure_not_invalid_client(): void
    {
        $metadata = [
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => [self::REDIRECT_URI],
            'token_endpoint_auth_method' => 'private_key_jwt',
            'grant_types' => ['authorization_code', 'refresh_token'],
            'response_types' => ['code'],
            'client_name' => 'ChatGPT',
            'token_endpoint_auth_signing_alg' => 'RS256',
            'jwks_uri' => 'https://chatgpt.com/oauth/jwks.json',
        ];
        $mock = new MockHandler([
            new Response(200, ['Content-Type' => 'application/json'], json_encode($metadata, JSON_THROW_ON_ERROR)),
            new Response(404, ['Content-Type' => 'text/plain'], ''),
        ]);
        $this->app->instance(ChatGptClientMetadata::class, new ChatGptClientMetadata(
            new Client(['handler' => HandlerStack::create($mock)]),
        ));

        $payload = [
            'grant_type' => 'refresh_token',
            'client_id' => self::CLIENT_ID,
            'refresh_token' => 'fixture-token-unused-on-upstream-error',
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ];

        Log::spy();
        $response = $this->postJson('/oauth/token', $payload)
            ->assertStatus(503)
            ->assertHeader('Retry-After', '60')
            ->assertHeader(CorrelationId::HEADER)
            ->assertJsonPath('error', 'temporarily_unavailable');
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        $reference = (string) $response->headers->get(CorrelationId::HEADER);
        self::assertTrue(Str::isUuid($reference));
        $activity = DB::table('activity_events')->where('correlation_id', $reference)->first();
        self::assertNotNull($activity);
        self::assertSame('oauth_client_metadata_unavailable', $activity->error_code);
        $context = json_decode((string) $activity->diagnostic_context, true, flags: JSON_THROW_ON_ERROR);
        self::assertSame('metadata_temporarily_unavailable', $context['oauth_failure_reason'] ?? null);
        Log::shouldHaveReceived('warning')->once()->with(
            'Gateway operation failure.',
            \Mockery::on(static fn (array $context): bool => ($context['correlation_id'] ?? null) === $reference
                && ($context['error_code'] ?? null) === 'oauth_client_metadata_unavailable'),
        );
        Log::shouldHaveReceived('warning')->once();
        Log::shouldNotHaveReceived('info');

        $this->postJson('/oauth/token', [...$payload, 'client_id' => 'https://attacker.example/client.json'])
            ->assertUnauthorized();

        self::assertSame(0, DB::table('oauth_access_tokens')->count());
    }

    public function test_cimd_jwks_outage_during_revocation_returns_503_without_revoking_authority(): void
    {
        $metadata = [
            'client_id' => self::CLIENT_ID,
            'redirect_uris' => [self::REDIRECT_URI],
            'token_endpoint_auth_method' => 'private_key_jwt',
            'grant_types' => ['authorization_code', 'refresh_token'],
            'response_types' => ['code'],
            'client_name' => 'ChatGPT',
            'token_endpoint_auth_signing_alg' => 'RS256',
            'jwks_uri' => 'https://chatgpt.com/oauth/jwks.json',
        ];

        $mock = new MockHandler([
            new Response(200, ['Content-Type' => 'application/json'], json_encode($metadata, JSON_THROW_ON_ERROR)),
            new Response(404, ['Content-Type' => 'text/plain'], ''),
        ]);
        $this->app->instance(ChatGptClientMetadata::class, new ChatGptClientMetadata(
            new Client(['handler' => HandlerStack::create($mock)]),
        ));

        Log::spy();
        $failure = $this->postJson('/oauth/revoke', [
            'client_id' => self::CLIENT_ID,
            'token' => 'synthetic-revocation-fixture',
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/revoke'),
        ])
            ->assertStatus(503)
            ->assertHeader('Retry-After', '60')
            ->assertHeader(CorrelationId::HEADER)
            ->assertJsonPath('error', 'temporarily_unavailable');
        $reference = (string) $failure->headers->get(CorrelationId::HEADER);
        self::assertTrue(Str::isUuid($reference));
        $activity = DB::table('activity_events')->where('correlation_id', $reference)->first();
        self::assertNotNull($activity);
        self::assertSame('oauth-token-revoke', $activity->operation);
        self::assertSame('oauth_client_metadata_unavailable', $activity->error_code);
        Log::shouldHaveReceived('warning')->once()->with(
            'Gateway operation failure.',
            \Mockery::on(static fn (array $context): bool => ($context['correlation_id'] ?? null) === $reference
                && ($context['operation'] ?? null) === 'oauth-token-revoke'),
        );
        Log::shouldHaveReceived('warning')->once();
        Log::shouldNotHaveReceived('info');

        self::assertSame(0, DB::table('oauth_authorizations')->whereNotNull('revoked_at')->count());
    }

    public function test_authorization_rejects_wrong_resource_redirect_and_non_s256_pkce(): void
    {
        $user = $this->operator();

        $this->actingAs($user)
            ->get('/oauth/authorize?'.http_build_query($this->authorizationParameters([
                'resource' => 'https://wrong.example/mcp',
            ])))
            ->assertStatus(400);

        $this->actingAs($user)
            ->get('/oauth/authorize?'.http_build_query($this->authorizationParameters([
                'redirect_uri' => 'https://attacker.example/callback',
            ])))
            ->assertUnauthorized();

        $this->actingAs($user)
            ->get('/oauth/authorize?'.http_build_query($this->authorizationParameters([
                'code_challenge_method' => 'plain',
            ])))
            ->assertStatus(400);

        $this->actingAs($user)
            ->get('/oauth/authorize?'.http_build_query($this->authorizationParameters([
                'scope' => 'offline_access',
            ])))
            ->assertStatus(400);
    }

    public function test_ai_access_is_separate_from_operator_role_and_existing_bearer_cannot_revive(): void
    {
        $user = $this->operator();
        [$refreshToken, $accessToken] = $this->issueRefreshableToken($user);
        $headers = [
            'Authorization' => 'Bearer '.$accessToken,
            'Host' => (string) parse_url((string) config('oauth.resource'), PHP_URL_HOST),
            'MCP-Protocol-Version' => '2026-07-28',
            'Mcp-Method' => 'tools/list',
        ];
        $modernList = [
            'jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list',
            'params' => ['_meta' => [
                'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
                'io.modelcontextprotocol/clientCapabilities' => (object) [],
                'io.modelcontextprotocol/clientInfo' => ['name' => 'disabled-ai-test', 'version' => '1.0'],
            ]],
        ];
        $this->withHeaders($headers)->postJson('/mcp', $modernList)->assertOk();

        $manager = app(UserAccessManager::class);
        $attributes = [
            'name' => $user->name, 'email' => $user->email,
            'role' => GatewayRole::Operator->value, 'target_scope_mode' => 'selected',
            'access_enabled' => true, 'ai_access_enabled' => false,
        ];
        $manager->update($user, $attributes, []);
        self::assertTrue($user->fresh()->access_enabled);
        self::assertFalse($user->fresh()->ai_access_enabled);
        self::assertSame(1, DB::table('oauth_authorizations')
            ->where('user_id', $user->id)->whereNotNull('revoked_at')->count());
        $this->actingAs($user)->get(route('admin.dashboard'))->assertOk();
        $this->get('/oauth/authorize?'.http_build_query($this->authorizationParameters()))
            ->assertForbidden()->assertSee('AI connection not authorized');
        $this->post('/oauth/authorize', [
            ...$this->authorizationParameters(), 'decision' => 'approve',
        ])->assertForbidden();
        $this->withHeaders($headers)->postJson('/mcp', $modernList)->assertUnauthorized();
        $this->recoverOldRefreshToken($refreshToken)->assertStatus(400);

        // Re-enabling AI is a new permission to connect, NOT a resurrection
        // of the prior revoked consent, bearer or refresh token.
        $manager->update($user->fresh(), [
            ...$attributes, 'ai_access_enabled' => true,
        ], []);
        $this->withHeaders($headers)->postJson('/mcp', $modernList)->assertUnauthorized();
        $this->recoverOldRefreshToken($refreshToken)->assertStatus(400);
        self::assertTrue($user->fresh()->ai_access_enabled);
        $this->actingAs($user->fresh())->get('/oauth/authorize?'.http_build_query($this->authorizationParameters()))
            ->assertOk();
    }

    public function test_new_operator_has_no_ai_connection_without_explicit_owner_opt_in(): void
    {
        $user = User::query()->create([
            'name' => 'Human only', 'email' => 'human-only@example.test',
            'password' => 'CorrectHorse!234', 'role' => GatewayRole::Operator->value,
            'target_scope_mode' => TargetScopeMode::Selected->value,
            'access_enabled' => true,
        ]);
        self::assertFalse($user->ai_access_enabled);
        $this->actingAs($user)->get(route('admin.dashboard'))->assertOk();
        $this->get('/oauth/authorize?'.http_build_query($this->authorizationParameters()))
            ->assertForbidden();
        $this->post('/oauth/authorize', [
            ...$this->authorizationParameters(), 'decision' => 'approve',
        ])->assertForbidden();
        self::assertSame(0, DB::table('oauth_authorizations')->count());
    }

    public function test_full_oauth_refresh_mcp_and_revocation_flow(): void
    {
        $user = $this->operator();
        $verifier = str_repeat('v', 64);
        $parameters = $this->authorizationParameters([
            'code_challenge' => $this->s256($verifier),
            'scope' => 'mcp offline_access',
        ]);

        $this->actingAs($user)
            ->get('/oauth/authorize?'.http_build_query($parameters))
            ->assertOk()
            ->assertSee('Authorize ChatGPT')
            ->assertSee('remains authorized until revoked')
            ->assertSee(self::CLIENT_ID)
            ->assertHeader('X-Frame-Options', 'DENY')
            ->assertHeader('Referrer-Policy', 'no-referrer')
            ->assertHeader(
                'Content-Security-Policy',
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://chatgpt.com; frame-ancestors 'none'; base-uri 'none'",
            );

        $authorization = $this->actingAs($user)->post('/oauth/authorize', [
            ...$parameters,
            'decision' => 'approve',
        ]);
        $authorization->assertRedirect();
        $code = $this->authorizationCode((string) $authorization->headers->get('Location'));

        $tokenResponse = $this->post('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URI,
            'code' => $code,
            'code_verifier' => $verifier,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ]);
        $tokenResponse->assertOk()->assertJsonStructure([
            'token_type', 'expires_in', 'access_token', 'refresh_token',
        ]);
        $authorizationCodeCorrelationId = (string) $tokenResponse->headers->get(CorrelationId::HEADER);
        self::assertTrue(Str::isUuid($authorizationCodeCorrelationId));
        self::assertDatabaseHas('activity_events', [
            'correlation_id' => $authorizationCodeCorrelationId,
            'operation' => 'oauth-token-authorization-code',
            'outcome' => 'success',
            'error_code' => null,
        ]);

        $accessToken = (string) $tokenResponse->json('access_token');
        $refreshToken = (string) $tokenResponse->json('refresh_token');
        self::assertNotSame('', $accessToken);
        self::assertNotSame('', $refreshToken);
        self::assertStringNotContainsString($accessToken, (string) $this->databaseDump('oauth_access_tokens'));
        self::assertStringNotContainsString($refreshToken, (string) $this->databaseDump('oauth_refresh_tokens'));

        $mcpHeaders = [
            'Authorization' => 'Bearer '.$accessToken,
            'Host' => (string) parse_url((string) config('oauth.resource'), PHP_URL_HOST),
        ];

        $modernMeta = [
            'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
            'io.modelcontextprotocol/clientCapabilities' => (object) [],
            'io.modelcontextprotocol/clientInfo' => ['name' => 'oauth-flow-test', 'version' => '1.0.0'],
        ];
        $modernTools = $this->withHeaders([
            ...$mcpHeaders,
            'MCP-Protocol-Version' => '2026-07-28',
            'Mcp-Method' => 'tools/list',
        ])->postJson('/mcp', [
            'jsonrpc' => '2.0',
            'id' => 10,
            'method' => 'tools/list',
            'params' => ['_meta' => $modernMeta],
        ]);
        $modernTools->assertOk();
        self::assertFalse($modernTools->headers->has('Mcp-Session-Id'));
        self::assertSame([
            'targets-list',
            'target-context',
            'operation-diagnostics-read',
            'wordpress-abilities-read',
            'wordpress-content-publish-create',
            'wordpress-ability-execute',
            'arvan-api-catalog',
            'arvan-api-request',
            'rest-api-request',
            'mcp-tools-list',
            'mcp-tool-detail',
            'mcp-tool-call',
            'ssh-command-run',
            'ssh-script-run',
            'ssh-job-start',
            'ssh-jobs-list',
            'ssh-job-status',
            'ssh-job-output',
            'ssh-job-cancel',
            'ssh-file-stat',
            'ssh-file-list',
            'ssh-file-read',
            'ssh-file-write',
            'ssh-system-inspect',
            'ssh-network-diagnose',
            'ssh-logs-query',
            'ssh-file-patch',
            'ssh-change-verify',
            'ssh-batch-preview',
            'ssh-batch-run',
            'wordpress-bridge-batch-preview',
            'wordpress-bridge-batch-read',
            'target-batch-status',
            'target-batches-list',
            'target-batch-cancel',
            'capabilities-discover',
            'capability-detail',
        ], array_column((array) $modernTools->json('result.tools'), 'name'));
        $modernSchemas = array_column((array) $modernTools->json('result.tools'), 'inputSchema', 'name');
        self::assertSame(['type' => 'string'], $modernSchemas['arvan-api-catalog']['properties']['search']);
        self::assertSame(100, $modernSchemas['arvan-api-catalog']['properties']['limit']['maximum']);
        self::assertSame(['type' => 'string', 'minLength' => 1], $modernSchemas['arvan-api-request']['properties']['path']);
        foreach (['ssh-system-inspect', 'ssh-logs-query', 'ssh-change-verify'] as $name) {
            self::assertSame(255, $modernSchemas[$name]['properties']['service']['maxLength']);
        }

        $modernCall = $this->withHeaders([
            ...$mcpHeaders,
            'MCP-Protocol-Version' => '2026-07-28',
            'Mcp-Method' => 'tools/call',
            'Mcp-Name' => 'targets-list',
        ])->postJson('/mcp', [
            'jsonrpc' => '2.0',
            'id' => 11,
            'method' => 'tools/call',
            'params' => [
                'name' => 'targets-list',
                'arguments' => (object) [],
                '_meta' => $modernMeta,
            ],
        ]);
        $modernCall->assertOk()
            ->assertJsonPath('result.structuredContent.ok', true)
            ->assertJsonPath('result.structuredContent.targets', [])
            ->assertJsonPath('result.structuredContent.truncated', false);

        // The new registered API operation is callable through the SAME
        // authenticated MCP tool gateway; unknown Targets never reach a
        // downstream HTTP provider or leak another tenant's existence.
        $unassignedApi = $this->withHeaders([
            ...$mcpHeaders,
            'MCP-Protocol-Version' => '2026-07-28',
            'Mcp-Method' => 'tools/call',
            'Mcp-Name' => 'arvan-api-request',
        ])->postJson('/mcp', [
            'jsonrpc' => '2.0',
            'id' => 12,
            'method' => 'tools/call',
            'params' => [
                'name' => 'arvan-api-request',
                'arguments' => [
                    'target_id' => 'unassigned-arvan-cloud',
                    'method' => 'GET',
                    'path' => '/domains/'.str_repeat('x', 3072),
                ],
                '_meta' => $modernMeta,
            ],
        ]);
        $unassignedApi->assertOk()
            ->assertJsonPath('result.structuredContent.ok', false)
            ->assertJsonPath('result.structuredContent.error.code', 'target_not_found');

        // Real OAuth ingress must bind the verified client/profile to
        // diagnostic Activity records, not only check the Target grant.
        $diagnosticTarget = Target::query()->create([
            'target_id' => 'oauth-diagnostics',
            'display_name' => 'OAuth diagnostics',
            'connector_type' => 'wp_ai_bridge',
        ]);
        DB::table('user_target_access')->insert([
            'user_id' => $user->getKey(),
            'target_record_id' => $diagnosticTarget->getKey(),
            'allowed' => true,
        ]);

        $ownReference = (string) Str::uuid();
        $otherClientReference = (string) Str::uuid();
        // Seed distinct, already verified event origins. Raw request
        // attributes cannot replace the immutable execution context.
        request()->attributes->set(VerifiedExecutionContext::REQUEST_ATTRIBUTE,
            VerifiedExecutionContext::mcp($user, 'fixture-token', 'fixture-consent', self::CLIENT_ID, 'chatgpt', 1));
        app(ActivityRecorder::class)->record($ownReference, 'wordpress-ability-execute',
            'failure', $diagnosticTarget, 'downstream_rejected', [
                'source_error_message' => 'Readable authorized diagnostic at /srv/app/source.php',
            ]);

        request()->attributes->set(VerifiedExecutionContext::REQUEST_ATTRIBUTE,
            VerifiedExecutionContext::mcp($user, 'other-fixture-token', 'other-fixture-consent',
                'https://different.example.test/oauth/client.json', 'fixture', 1));
        app(ActivityRecorder::class)->record($otherClientReference, 'wordpress-ability-execute',
            'failure', $diagnosticTarget, 'downstream_rejected', [
                'source_error_message' => 'Foreign client diagnostic must not be read',
            ]);

        $diagnosticHeaders = [
            ...$mcpHeaders,
            'MCP-Protocol-Version' => '2026-07-28',
            'Mcp-Method' => 'tools/call',
            'Mcp-Name' => 'operation-diagnostics-read',
        ];
        $ownRead = $this->withHeaders($diagnosticHeaders)->postJson('/mcp', [
            'jsonrpc' => '2.0',
            'id' => 14,
            'method' => 'tools/call',
            'params' => [
                'name' => 'operation-diagnostics-read',
                'arguments' => ['diagnostic_reference' => $ownReference],
                '_meta' => $modernMeta,
            ],
        ]);
        $ownRead->assertOk()
            ->assertJsonPath('result.structuredContent.ok', true)
            ->assertJsonPath('result.structuredContent.events.0.diagnostic_reference', $ownReference);
        $this->withHeaders($diagnosticHeaders)->postJson('/mcp', [
            'jsonrpc' => '2.0',
            'id' => 15,
            'method' => 'tools/call',
            'params' => [
                'name' => 'operation-diagnostics-read',
                'arguments' => ['diagnostic_reference' => $otherClientReference],
                '_meta' => $modernMeta,
            ],
        ])->assertOk()
            ->assertJsonPath('result.structuredContent.error.code', 'diagnostic_unavailable');

        // Page traversal must reach retained evidence beyond page 50 even
        // before scheduled pruning, without widening client/actor visibility.
        config(['activity.max_rows' => 5]);
        $bulk = [];
        for ($i = 0; $i < 500; $i++) {
            $bulk[] = [
                'id' => (string) Str::ulid(), 'correlation_id' => (string) Str::uuid(),
                'actor_type' => 'oauth_user', 'actor_id' => (string) $user->getKey(),
                'client_id_hash' => hash('sha256', self::CLIENT_ID), 'client_profile_key' => 'chatgpt',
                'target_id' => $diagnosticTarget->target_id, 'target_record_id' => $diagnosticTarget->getKey(),
                'operation' => 'wordpress-ability-execute', 'outcome' => 'failure',
                'error_code' => 'downstream_rejected', 'created_at' => now()->subSeconds($i + 60),
            ];
        }
        foreach (array_chunk($bulk, 50) as $chunk) {
            DB::table('activity_events')->insert($chunk);
        }
        $this->withHeaders($diagnosticHeaders)->postJson('/mcp', [
            'jsonrpc' => '2.0', 'id' => 16, 'method' => 'tools/call',
            'params' => [
                'name' => 'operation-diagnostics-read',
                'arguments' => ['target_id' => $diagnosticTarget->target_id, 'page' => 51],
                '_meta' => $modernMeta,
            ],
        ])->assertOk()
            ->assertJsonPath('result.structuredContent.ok', true)
            ->assertJsonPath('result.structuredContent.page', 51)
            ->assertJsonPath('result.structuredContent.has_more', false)
            ->assertJsonCount(1, 'result.structuredContent.events')
            ->assertJsonPath('result.structuredContent.events.0.diagnostic_reference', $bulk[499]['correlation_id']);
        $this->withHeaders($diagnosticHeaders)->postJson('/mcp', [
            'jsonrpc' => '2.0', 'id' => 17, 'method' => 'tools/call',
            'params' => [
                'name' => 'operation-diagnostics-read',
                'arguments' => ['target_id' => $diagnosticTarget->target_id, 'page' => 52],
                '_meta' => $modernMeta,
            ],
        ])->assertOk()->assertJsonPath('result.structuredContent.error.code', 'diagnostic_unavailable');
        config(['activity.max_rows' => 5000]);

        // An OAuth-authenticated AI can invoke the same scoped diagnostics
        // lookup as Admin, not merely discover its Tool definition.
        $this->withHeaders([
            ...$mcpHeaders,
            'MCP-Protocol-Version' => '2026-07-28',
            'Mcp-Method' => 'tools/call',
            'Mcp-Name' => 'operation-diagnostics-read',
        ])->postJson('/mcp', [
            'jsonrpc' => '2.0',
            'id' => 13,
            'method' => 'tools/call',
            'params' => [
                'name' => 'operation-diagnostics-read',
                'arguments' => ['diagnostic_reference' => (string) Str::uuid()],
                '_meta' => $modernMeta,
            ],
        ])->assertOk()
            ->assertJsonPath('result.structuredContent.ok', false)
            ->assertJsonPath('result.structuredContent.error.code', 'diagnostic_unavailable');

        $this->withHeaders([
            ...$mcpHeaders,
            'MCP-Protocol-Version' => '2026-07-28',
            'Mcp-Method' => 'tools/call',
        ])->postJson('/mcp', [
            'jsonrpc' => '2.0',
            'id' => 12,
            'method' => 'tools/list',
            'params' => ['_meta' => $modernMeta],
        ])->assertStatus(400);

        // Legacy 2025-era clients remain supported on the same endpoint.
        $this->withoutHeaders(['MCP-Protocol-Version', 'Mcp-Method', 'Mcp-Name']);
        $initialize = $this->withHeaders($mcpHeaders)->postJson('/mcp', [
            'jsonrpc' => '2.0',
            'id' => 1,
            'method' => 'initialize',
            'params' => [
                'protocolVersion' => '2025-11-25',
                'capabilities' => (object) [],
                'clientInfo' => ['name' => 'oauth-flow-test', 'version' => '1.0.0'],
            ],
        ]);
        $initialize->assertOk()->assertJsonPath('result.protocolVersion', '2025-11-25');
        $sessionId = (string) $initialize->headers->get('Mcp-Session-Id');
        self::assertNotSame('', $sessionId);

        $sessionHeaders = [
            ...$mcpHeaders,
            'Mcp-Session-Id' => $sessionId,
            'Mcp-Protocol-Version' => '2025-11-25',
        ];
        $this->withHeaders($sessionHeaders)->postJson('/mcp', [
            'jsonrpc' => '2.0',
            'method' => 'notifications/initialized',
        ])->assertStatus(202);

        $tools = $this->withHeaders($sessionHeaders)->postJson('/mcp', [
            'jsonrpc' => '2.0',
            'id' => 2,
            'method' => 'tools/list',
        ]);
        $tools->assertOk();
        $toolNames = array_column((array) $tools->json('result.tools'), 'name');
        self::assertSame([
            'targets-list',
            'target-context',
            'operation-diagnostics-read',
            'wordpress-abilities-read',
            'wordpress-content-publish-create',
            'wordpress-ability-execute',
            'arvan-api-catalog',
            'arvan-api-request',
            'rest-api-request',
            'mcp-tools-list',
            'mcp-tool-detail',
            'mcp-tool-call',
            'ssh-command-run',
            'ssh-script-run',
            'ssh-job-start',
            'ssh-jobs-list',
            'ssh-job-status',
            'ssh-job-output',
            'ssh-job-cancel',
            'ssh-file-stat',
            'ssh-file-list',
            'ssh-file-read',
            'ssh-file-write',
            'ssh-system-inspect',
            'ssh-network-diagnose',
            'ssh-logs-query',
            'ssh-file-patch',
            'ssh-change-verify',
            'ssh-batch-preview',
            'ssh-batch-run',
            'wordpress-bridge-batch-preview',
            'wordpress-bridge-batch-read',
            'target-batch-status',
            'target-batches-list',
            'target-batch-cancel',
            'capabilities-discover',
            'capability-detail',
        ], $toolNames);
        $legacySchemas = array_column((array) $tools->json('result.tools'), 'inputSchema', 'name');
        self::assertSame(['type' => 'string'], $legacySchemas['arvan-api-catalog']['properties']['search']);
        self::assertSame(100, $legacySchemas['arvan-api-catalog']['properties']['limit']['maximum']);
        foreach (['ssh-system-inspect', 'ssh-logs-query', 'ssh-change-verify'] as $name) {
            self::assertSame($modernSchemas[$name]['properties']['service'], $legacySchemas[$name]['properties']['service']);
        }

        $refreshResponse = $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => self::CLIENT_ID,
            'refresh_token' => $refreshToken,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ]);
        $refreshResponse->assertOk()->assertJsonStructure(['access_token', 'refresh_token']);
        $refreshCorrelationId = (string) $refreshResponse->headers->get(CorrelationId::HEADER);
        self::assertTrue(Str::isUuid($refreshCorrelationId));
        self::assertDatabaseHas('activity_events', [
            'correlation_id' => $refreshCorrelationId,
            'operation' => 'oauth-token-refresh',
            'outcome' => 'success',
            'error_code' => null,
        ]);

        $refreshedAccessToken = (string) $refreshResponse->json('access_token');
        $refreshedRefreshToken = (string) $refreshResponse->json('refresh_token');
        self::assertNotSame($accessToken, $refreshedAccessToken);
        self::assertNotSame($refreshToken, $refreshedRefreshToken);

        $tokenRowsAfterRotation = [
            'access' => \DB::table('oauth_access_tokens')->count(),
            'refresh' => \DB::table('oauth_refresh_tokens')->count(),
        ];

        $recoveryResponse = $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => self::CLIENT_ID,
            'refresh_token' => $refreshToken,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ]);
        $recoveryResponse->assertOk();
        self::assertSame($refreshResponse->getContent(), $recoveryResponse->getContent());
        self::assertFalse($recoveryResponse->headers->has(RecoverableBearerTokenResponse::INTERNAL_RECOVERY_HEADER));
        self::assertSame($tokenRowsAfterRotation['access'], \DB::table('oauth_access_tokens')->count());
        self::assertSame($tokenRowsAfterRotation['refresh'], \DB::table('oauth_refresh_tokens')->count());
        self::assertSame(0, (int) \DB::table('oauth_refresh_recoveries')->value('uses_remaining'));

        $recoveryCorrelationId = (string) $recoveryResponse->headers->get(CorrelationId::HEADER);
        self::assertTrue(Str::isUuid($recoveryCorrelationId));
        self::assertDatabaseHas('activity_events', [
            'correlation_id' => $recoveryCorrelationId,
            'operation' => 'oauth-token-refresh-recovery',
            'outcome' => 'success',
            'error_code' => null,
        ]);

        $replayResponse = $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => self::CLIENT_ID,
            'refresh_token' => $refreshToken,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ]);
        $replayResponse->assertStatus(400);
        $replayCorrelationId = (string) $replayResponse->headers->get(CorrelationId::HEADER);
        self::assertTrue(Str::isUuid($replayCorrelationId));
        self::assertDatabaseHas('activity_events', [
            'correlation_id' => $replayCorrelationId,
            'operation' => 'oauth-token-refresh',
            'outcome' => 'failure',
            'error_code' => 'invalid_grant',
        ]);

        $recoveryStorage = json_encode(
            \DB::table('oauth_refresh_recoveries')->get()->all(),
            JSON_THROW_ON_ERROR,
        );
        self::assertStringNotContainsString($accessToken, $recoveryStorage);
        self::assertStringNotContainsString($refreshToken, $recoveryStorage);
        self::assertStringNotContainsString($refreshedAccessToken, $recoveryStorage);
        self::assertStringNotContainsString($refreshedRefreshToken, $recoveryStorage);

        $oauthActivity = json_encode(
            \DB::table('activity_events')->where('operation', 'like', 'oauth-token-%')->get()->all(),
            JSON_THROW_ON_ERROR,
        );
        self::assertStringNotContainsString($accessToken, $oauthActivity);
        self::assertStringNotContainsString($refreshToken, $oauthActivity);
        self::assertStringNotContainsString($refreshedAccessToken, $oauthActivity);
        self::assertStringNotContainsString($refreshedRefreshToken, $oauthActivity);

        $this->post('/oauth/revoke', [
            'client_id' => self::CLIENT_ID,
            'token' => $refreshedRefreshToken,
            'token_type_hint' => 'refresh_token',
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/revoke'),
        ])->assertOk();

        $this->withHeaders([
            'Authorization' => 'Bearer '.$refreshedAccessToken,
            'Host' => (string) parse_url((string) config('oauth.resource'), PHP_URL_HOST),
        ])->postJson('/mcp', [
            'jsonrpc' => '2.0',
            'id' => 3,
            'method' => 'tools/list',
        ])->assertUnauthorized();
    }

    public function test_refresh_recovery_requires_fresh_client_assertion_and_exact_bindings(): void
    {
        [$refreshToken] = $this->issueRefreshableToken();

        $rotationAssertion = $this->clientAssertion((string) config('oauth.issuer').'/oauth/token');
        $rotation = $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => self::CLIENT_ID,
            'refresh_token' => $refreshToken,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $rotationAssertion,
        ]);
        $rotation->assertOk();

        $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => self::CLIENT_ID,
            'refresh_token' => $refreshToken,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $rotationAssertion,
        ])->assertUnauthorized();

        self::assertSame(1, (int) \DB::table('oauth_refresh_recoveries')->value('uses_remaining'));

        $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => 'https://attacker.example/client.json',
            'refresh_token' => $refreshToken,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ])->assertUnauthorized();

        $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => self::CLIENT_ID,
            'refresh_token' => $refreshToken,
            'resource' => 'https://wrong.example/mcp',
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ])->assertStatus(400);

        $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => self::CLIENT_ID,
            'refresh_token' => $refreshToken,
            'scope' => 'mcp offline_access',
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ])->assertStatus(400);

        self::assertSame(1, (int) \DB::table('oauth_refresh_recoveries')->value('uses_remaining'));

        $recovered = $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => self::CLIENT_ID,
            'refresh_token' => $refreshToken,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ]);
        $recovered->assertOk();
        self::assertSame($rotation->getContent(), $recovered->getContent());
        self::assertSame(0, (int) \DB::table('oauth_refresh_recoveries')->value('uses_remaining'));
    }

    public function test_refresh_recovery_rejects_revoked_authorization_and_invalid_successors(): void
    {
        $user = $this->operator();
        [$refreshToken] = $this->issueRefreshableToken($user);
        $rotation = $this->rotateRefreshToken($refreshToken);
        $successorRefreshToken = (string) $rotation->json('refresh_token');

        $this->post('/oauth/revoke', [
            'client_id' => self::CLIENT_ID,
            'token' => $successorRefreshToken,
            'token_type_hint' => 'refresh_token',
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/revoke'),
        ])->assertOk();

        $this->recoverOldRefreshToken($refreshToken)->assertStatus(400);
        self::assertSame(1, (int) \DB::table('oauth_refresh_recoveries')->value('uses_remaining'));

        \DB::table('oauth_refresh_recoveries')->delete();

        [$refreshToken] = $this->issueRefreshableToken($user);
        $rotation = $this->rotateRefreshToken($refreshToken);
        $successorAccessId = $this->accessTokenIdentifier((string) $rotation->json('access_token'));
        \DB::table('oauth_access_tokens')->where('id', $successorAccessId)->update([
            'revoked_at' => now(),
            'updated_at' => now(),
        ]);

        $this->recoverOldRefreshToken($refreshToken)->assertStatus(400);

        \DB::table('oauth_refresh_recoveries')->delete();

        [$refreshToken] = $this->issueRefreshableToken($user);
        $rotation = $this->rotateRefreshToken($refreshToken);
        $successorRefreshPayload = app(RefreshTokenInspector::class)
            ->inspect((string) $rotation->json('refresh_token'));
        self::assertIsArray($successorRefreshPayload);
        self::assertIsString($successorRefreshPayload['refresh_token_id'] ?? null);

        \DB::table('oauth_refresh_tokens')
            ->where('id', $successorRefreshPayload['refresh_token_id'])
            ->update(['expires_at' => now()->subSecond(), 'updated_at' => now()]);

        $this->recoverOldRefreshToken($refreshToken)->assertStatus(400);
    }

    public function test_refresh_recovery_rejects_a_user_disabled_after_rotation(): void
    {
        $user = $this->operator();
        [$refreshToken] = $this->issueRefreshableToken($user);
        $this->rotateRefreshToken($refreshToken);

        $user->forceFill(['access_enabled' => false])->save();

        $this->recoverOldRefreshToken($refreshToken)->assertStatus(400);
        self::assertSame(1, (int) \DB::table('oauth_refresh_recoveries')->value('uses_remaining'));
    }

    public function test_refresh_recovery_window_expiry_restores_normal_replay_rejection(): void
    {
        [$refreshToken] = $this->issueRefreshableToken();
        $this->rotateRefreshToken($refreshToken);

        \DB::table('oauth_refresh_recoveries')->update([
            'recovery_expires_at' => now()->subSecond(),
            'updated_at' => now(),
        ]);

        $this->recoverOldRefreshToken($refreshToken)->assertStatus(400);
        self::assertSame(0, \DB::table('oauth_refresh_recoveries')->count());

        $oldPayload = app(RefreshTokenInspector::class)->inspect($refreshToken);
        self::assertIsArray($oldPayload);
        self::assertIsString($oldPayload['refresh_token_id'] ?? null);
        self::assertNotNull(
            \DB::table('oauth_refresh_tokens')
                ->where('id', $oldPayload['refresh_token_id'])
                ->value('revoked_at'),
        );
    }

    public function test_mcp_only_authorization_issues_refresh_token_and_can_rotate(): void
    {
        Log::spy();
        $user = $this->operator();
        [$code, $verifier] = $this->approvedAuthorizationCode($user);

        $response = $this->post('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URI,
            'code' => $code,
            'code_verifier' => $verifier,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ]);

        $response->assertOk()->assertJsonStructure(['access_token', 'refresh_token']);
        self::assertFalse($response->headers->has(RecoverableBearerTokenResponse::INTERNAL_REFRESH_TOKEN_ISSUED_HEADER));
        $this->assertOAuthTokenDiagnosticLogged('oauth-token-authorization-code', true, false);
        $refreshToken = (string) $response->json('refresh_token');
        self::assertNotSame('', $refreshToken);
        self::assertSame(['mcp'], json_decode((string) \DB::table('oauth_access_tokens')->value('scopes'), true, flags: JSON_THROW_ON_ERROR));
        self::assertSame(1, \DB::table('oauth_refresh_tokens')->count());

        $rotated = $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => self::CLIENT_ID,
            'refresh_token' => $refreshToken,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ]);

        $rotated->assertOk()->assertJsonStructure(['access_token', 'refresh_token']);
        self::assertFalse($rotated->headers->has(RecoverableBearerTokenResponse::INTERNAL_REFRESH_TOKEN_ISSUED_HEADER));
        $this->assertOAuthTokenDiagnosticLogged('oauth-token-refresh', true, false);
        self::assertNotSame($refreshToken, (string) $rotated->json('refresh_token'));
        self::assertSame(2, \DB::table('oauth_refresh_tokens')->count());
        self::assertSame(1, \DB::table('oauth_refresh_tokens')->whereNull('revoked_at')->count());
    }

    public function test_denied_authorization_response_is_issuer_stamped(): void
    {
        $user = $this->operator();
        $response = $this->actingAs($user)->post('/oauth/authorize', [
            ...$this->authorizationParameters(),
            'decision' => 'deny',
        ]);

        $response->assertRedirect();
        parse_str((string) parse_url((string) $response->headers->get('Location'), PHP_URL_QUERY), $query);
        self::assertSame('access_denied', $query['error'] ?? null);
        self::assertSame((string) config('oauth.issuer'), $query['iss'] ?? null);
    }

    public function test_cimd_client_assertion_does_not_accept_a_mixed_secret_method(): void
    {
        $user = $this->operator();
        [$code, $verifier] = $this->approvedAuthorizationCode($user);

        $request = [
            'grant_type' => 'authorization_code',
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URI,
            'code' => $code,
            'code_verifier' => $verifier,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ];

        $this->post('/oauth/token', [
            ...$request, 'client_secret' => 'mixed-secret-not-an-auth-method',
        ])->assertUnauthorized();

        // A rejected mixed-auth request must not consume the one-time code.
        $this->post('/oauth/token', $request)->assertOk();
    }

    public function test_client_assertion_audience_and_replay_are_rejected(): void
    {
        $user = $this->operator();
        [$code, $verifier] = $this->approvedAuthorizationCode($user);

        $wrongAudience = $this->clientAssertion('https://wrong.example/oauth/token');
        $this->post('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URI,
            'code' => $code,
            'code_verifier' => $verifier,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $wrongAudience,
        ])->assertUnauthorized();

        $assertion = $this->clientAssertion((string) config('oauth.issuer').'/oauth/token');
        $valid = $this->post('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URI,
            'code' => $code,
            'code_verifier' => $verifier,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $assertion,
        ]);
        $valid->assertOk();

        $this->post('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URI,
            'code' => $code,
            'code_verifier' => $verifier,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $assertion,
        ])->assertUnauthorized();
    }

    public function test_client_assertion_rejects_wrong_client_key_algorithm_key_id_and_expiry(): void
    {
        $user = $this->operator();
        [$code, $verifier] = $this->approvedAuthorizationCode($user);
        $tokenRequest = [
            'grant_type' => 'authorization_code',
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URI,
            'code' => $code,
            'code_verifier' => $verifier,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        ];
        $audience = (string) config('oauth.issuer').'/oauth/token';

        $this->post('/oauth/token', [
            ...$tokenRequest,
            'client_id' => 'https://attacker.example/client.json',
            'client_assertion' => $this->clientAssertion($audience),
        ])->assertUnauthorized();

        [$foreignPrivateKey] = $this->newClientKeypair();
        $this->post('/oauth/token', [
            ...$tokenRequest,
            'client_assertion' => $this->clientAssertion($audience, privateKey: $foreignPrivateKey),
        ])->assertUnauthorized();

        $this->post('/oauth/token', [
            ...$tokenRequest,
            'client_assertion' => $this->clientAssertion(
                $audience,
                privateKey: 'test-hmac-secret-that-is-at-least-32-bytes-long',
                algorithm: 'HS256',
            ),
        ])->assertUnauthorized();

        $this->post('/oauth/token', [
            ...$tokenRequest,
            'client_assertion' => $this->clientAssertion($audience, keyId: 'unknown-key-id'),
        ])->assertUnauthorized();

        $now = time();
        $this->post('/oauth/token', [
            ...$tokenRequest,
            'client_assertion' => $this->clientAssertion($audience, [
                'iat' => $now - 180,
                'exp' => $now - 60,
            ]),
        ])->assertUnauthorized();

        $this->post('/oauth/token', [
            ...$tokenRequest,
            'client_assertion' => $this->clientAssertion($audience, [
                'iat' => $now - 200,
                'exp' => $now + 200,
            ]),
        ])->assertUnauthorized();

        $this->post('/oauth/token', [
            ...$tokenRequest,
            'client_assertion' => $this->clientAssertion($audience),
        ])->assertOk();
    }

    public function test_invalid_client_diagnostics_identify_signature_and_audience_without_exposing_assertions(): void
    {
        $user = $this->operator();
        [$code, $verifier] = $this->approvedAuthorizationCode($user);
        $base = [
            'grant_type' => 'authorization_code',
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URI,
            'code' => $code,
            'code_verifier' => $verifier,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        ];

        [$foreignPrivateKey] = $this->newClientKeypair();
        $invalidSignature = $this->clientAssertion(
            (string) config('oauth.issuer').'/oauth/token',
            privateKey: $foreignPrivateKey,
        );
        $this->post('/oauth/token', [...$base, 'client_assertion' => $invalidSignature])
            ->assertUnauthorized()->assertJsonPath('error', 'invalid_client');
        $this->assertLatestClientAuthFailure('jwt_signature', 'assertion_signature_invalid', $invalidSignature);

        $invalidAudience = $this->clientAssertion('https://wrong.example/oauth/token');
        $this->post('/oauth/token', [...$base, 'client_assertion' => $invalidAudience])
            ->assertUnauthorized()->assertJsonPath('error', 'invalid_client');
        $this->assertLatestClientAuthFailure('jwt_audience', 'assertion_audience_invalid', $invalidAudience);

        // Diagnostic classification never consumes the original authorization code.
        $this->post('/oauth/token', [
            ...$base,
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ])->assertOk();
    }

    private function assertLatestClientAuthFailure(string $stage, string $reason, string $assertion): void
    {
        $event = DB::table('activity_events')
            ->where('error_code', 'invalid_client')
            ->orderByDesc('id')
            ->first();
        self::assertNotNull($event);
        $context = json_decode((string) $event->diagnostic_context, true, flags: JSON_THROW_ON_ERROR);
        self::assertSame($stage, $context['oauth_failure_stage'] ?? null);
        self::assertSame($reason, $context['oauth_failure_reason'] ?? null);
        self::assertStringNotContainsString($assertion, (string) $event->diagnostic_context);
    }

    public function test_refresh_scope_can_narrow_and_drops_refresh_authority(): void
    {
        Log::spy();
        $user = $this->operator();
        [$code, $verifier] = $this->approvedAuthorizationCode($user, 'mcp offline_access');
        $token = $this->post('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URI,
            'code' => $code,
            'code_verifier' => $verifier,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ]);
        $token->assertOk()->assertJsonStructure(['access_token', 'refresh_token']);
        $refreshToken = (string) $token->json('refresh_token');

        $refreshPayload = [
            'grant_type' => 'refresh_token',
            'client_id' => self::CLIENT_ID,
            'refresh_token' => $refreshToken,
            'scope' => 'mcp',
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        ];

        $narrowed = $this->post('/oauth/token', [
            ...$refreshPayload,
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ]);
        $narrowed->assertOk()->assertJsonStructure(['access_token'])->assertJsonMissingPath('refresh_token');
        self::assertFalse($narrowed->headers->has(RecoverableBearerTokenResponse::INTERNAL_REFRESH_TOKEN_ISSUED_HEADER));
        $this->assertOAuthTokenDiagnosticLogged('oauth-token-refresh', false, false);

        $accessTokenId = $this->accessTokenIdentifier((string) $narrowed->json('access_token'));
        self::assertSame(
            ['mcp'],
            json_decode((string) \DB::table('oauth_access_tokens')->where('id', $accessTokenId)->value('scopes'), true, flags: JSON_THROW_ON_ERROR),
        );
        self::assertSame(1, \DB::table('oauth_refresh_tokens')->count());
        self::assertNotNull(\DB::table('oauth_refresh_tokens')->value('revoked_at'));
        self::assertSame(1, \DB::table('oauth_refresh_recoveries')->count());
        self::assertNull(\DB::table('oauth_refresh_recoveries')->value('successor_refresh_token_id'));

        $recovered = $this->post('/oauth/token', [
            ...$refreshPayload,
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ]);
        $recovered->assertOk()->assertJsonMissingPath('refresh_token');
        self::assertFalse($recovered->headers->has(RecoverableBearerTokenResponse::INTERNAL_REFRESH_TOKEN_ISSUED_HEADER));
        $this->assertOAuthTokenDiagnosticLogged('oauth-token-refresh-recovery', false, true);
        self::assertSame($narrowed->getContent(), $recovered->getContent());
        self::assertSame(0, (int) \DB::table('oauth_refresh_recoveries')->value('uses_remaining'));

        $this->post('/oauth/token', [
            ...$refreshPayload,
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ])->assertStatus(400);
    }

    public function test_disabled_user_cannot_exchange_preexisting_authorization_code(): void
    {
        $user = $this->operator();
        [$code, $verifier] = $this->approvedAuthorizationCode($user);
        $user->forceFill(['access_enabled' => false])->save();

        $this->post('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URI,
            'code' => $code,
            'code_verifier' => $verifier,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ])
            ->assertStatus(400)
            ->assertJsonPath('error', 'invalid_grant');
    }

    public function test_disabled_user_cannot_rotate_preexisting_refresh_token(): void
    {
        $user = $this->operator();
        [$refreshToken] = $this->issueRefreshableToken($user);
        $user->forceFill(['access_enabled' => false])->save();

        $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => self::CLIENT_ID,
            'refresh_token' => $refreshToken,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ])
            ->assertStatus(400)
            ->assertJsonPath('error', 'invalid_grant');
    }

    public function test_expired_authorization_code_is_rejected(): void
    {
        config()->set('oauth.ttl.authorization_code_seconds', 1);
        $user = $this->operator();
        [$code, $verifier] = $this->approvedAuthorizationCode($user);
        sleep(2);

        $this->post('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URI,
            'code' => $code,
            'code_verifier' => $verifier,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ])->assertStatus(400);
    }

    public function test_code_exchange_rejects_wrong_resource_pkce_scope_and_code_reuse(): void
    {
        $user = $this->operator();

        $this->actingAs($user)
            ->get('/oauth/authorize?'.http_build_query($this->authorizationParameters(['scope' => 'admin'])))
            ->assertStatus(400);

        [$code, $verifier] = $this->approvedAuthorizationCode($user);
        $assertion = $this->clientAssertion((string) config('oauth.issuer').'/oauth/token');
        $base = [
            'grant_type' => 'authorization_code',
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URI,
            'code' => $code,
            'code_verifier' => $verifier,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $assertion,
        ];

        $this->post('/oauth/token', [
            ...$base,
            'resource' => 'https://wrong.example/mcp',
        ])->assertStatus(400);

        $this->post('/oauth/token', [
            ...$base,
            'code_verifier' => str_repeat('x', 64),
        ])->assertStatus(400);

        $valid = $this->post('/oauth/token', [
            ...$base,
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ]);
        $valid->assertOk();

        $this->post('/oauth/token', [
            ...$base,
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ])->assertStatus(400);
    }

    public function test_preexisting_oauth_bearer_respects_target_pause_and_denied_bearer_cannot_enumerate(): void
    {
        $owner = User::query()->create([
            'name' => 'Pause bearer Owner',
            'email' => 'pause-owner@example.test',
            'ai_access_enabled' => true,
            'password' => Hash::make('test-password-not-used-for-oauth'),
            'role' => GatewayRole::Owner->value,
            'target_scope_mode' => TargetScopeMode::All->value,
            'access_enabled' => true,
        ]);
        $other = $this->operator();
        $pinnedKey = 'ssh-ed25519 '.base64_encode(
            pack('N', 11).'ssh-ed25519'.pack('N', 32).str_repeat("\x52", 32),
        );
        $target = app(SshTargetRegistration::class)->register(
            'pause-bearer-ssh', 'Bearer Pause Target', 'fixture.example.test',
            22, 'fixture-user', $pinnedKey, 'password', 'fixture-secret', null,
        );
        $target->forceFill(['connection_state' => TargetConnectionState::Connected])->save();

        // Real issued and signed OAuth tokens, not direct Handler/User calls.
        [, $oldBearer] = $this->issueRefreshableToken($owner);
        [, $deniedBearer] = $this->issueRefreshableToken($other);
        $policy = new class implements SshDialAddressPolicy
        {
            public int $attempts = 0;

            public function approvedDialAddresses(SshRegisteredEndpoint $endpoint, ?int $deadlineNs = null): array
            {
                $this->attempts++;

                throw new SshTargetConnectionException('egress_denied');
            }
        };
        $this->app->instance(SshDialAddressPolicy::class, $policy);

        $host = (string) parse_url((string) config('oauth.resource'), PHP_URL_HOST);
        $call = function (string $bearer, string $targetId) use ($host): TestResponse {
            return $this->withHeaders([
                'Authorization' => 'Bearer '.$bearer,
                'Host' => $host,
                'MCP-Protocol-Version' => '2026-07-28',
                'Mcp-Method' => 'tools/call',
                'Mcp-Name' => 'ssh-command-run',
            ])->postJson('/mcp', [
                'jsonrpc' => '2.0',
                'id' => 501,
                'method' => 'tools/call',
                'params' => [
                    'name' => 'ssh-command-run',
                    'arguments' => ['target_id' => $targetId, 'command' => 'echo no-remote-exec'],
                    '_meta' => [
                        'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
                        'io.modelcontextprotocol/clientCapabilities' => (object) [],
                        'io.modelcontextprotocol/clientInfo' => [
                            'name' => 'pause-bearer-test', 'version' => '1.0.0',
                        ],
                    ],
                ],
            ]);
        };

        // Prior to pause this exact bearer has SSH permission and reaches the
        // fixture-only network denial. No real SSH command is dispatched.
        $call($oldBearer, $target->target_id)->assertOk()
            ->assertJsonPath('result.structuredContent.error.code', 'egress_denied');
        self::assertSame(1, $policy->attempts);

        $this->actingAs($owner)
            ->post(route('admin.targets.operations.update', ['target' => $target->target_id]), [
                'state' => 'paused',
            ])->assertRedirect();
        self::assertTrue($target->fresh()->operations_paused);

        // The exact pre-existing bearer is still cryptographically valid,
        // but a fresh Target gate now denies it before any network attempt.
        $call($oldBearer, $target->target_id)->assertOk()
            ->assertJsonPath('result.structuredContent.error.code', 'target_paused');
        $call($deniedBearer, $target->target_id)->assertOk()
            ->assertJsonPath('result.structuredContent.error.code', 'target_not_found');
        $call($deniedBearer, 'missing-target')->assertOk()
            ->assertJsonPath('result.structuredContent.error.code', 'target_not_found');
        self::assertSame(1, $policy->attempts, 'Paused or denied bearers must not reach SSH egress.');

        $this->actingAs($owner)
            ->post(route('admin.targets.operations.update', ['target' => $target->target_id]), [
                'state' => 'enabled',
            ])->assertRedirect();
        $call($oldBearer, $target->target_id)->assertOk()
            ->assertJsonPath('result.structuredContent.error.code', 'egress_denied');
        self::assertSame(2, $policy->attempts);
    }

    /** @return array{0:string,1:string} */
    public function test_existing_access_token_rechecks_current_user_and_target_scope(): void
    {
        $user = $this->operator();
        $siteRecordId = (string) Str::ulid();

        \DB::table('targets')->insert([
            'id' => $siteRecordId,
            'target_id' => 'alpha',
            'display_name' => 'Alpha',
            'connector_type' => 'wp_ai_bridge',
            'connection_state' => 'disconnected',
            'created_at' => now(),
            'updated_at' => now(),
        ]);
        \DB::table('user_target_access')->insert([
            'user_id' => $user->id,
            'target_record_id' => $siteRecordId,
            'allowed' => true,
            'created_at' => now(),
            'updated_at' => now(),
        ]);

        [, $accessToken] = $this->issueRefreshableToken($user);
        $headers = [
            'Authorization' => 'Bearer '.$accessToken,
            'Host' => (string) parse_url((string) config('oauth.resource'), PHP_URL_HOST),
            'MCP-Protocol-Version' => '2026-07-28',
            'Mcp-Method' => 'tools/call',
            'Mcp-Name' => 'targets-list',
        ];
        $payload = [
            'jsonrpc' => '2.0',
            'id' => 90,
            'method' => 'tools/call',
            'params' => [
                'name' => 'targets-list',
                'arguments' => (object) [],
                '_meta' => [
                    'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
                    'io.modelcontextprotocol/clientCapabilities' => (object) [],
                    'io.modelcontextprotocol/clientInfo' => ['name' => 'scope-test', 'version' => '1.0.0'],
                ],
            ],
        ];

        $this->withHeaders($headers)
            ->postJson('/mcp', $payload)
            ->assertOk()
            ->assertJsonPath('result.structuredContent.targets.0.target_id', 'alpha');

        \DB::table('user_target_access')
            ->where('user_id', $user->id)
            ->where('target_record_id', $siteRecordId)
            ->update(['allowed' => false, 'updated_at' => now()]);

        $this->withHeaders($headers)
            ->postJson('/mcp', $payload)
            ->assertOk()
            ->assertJsonPath('result.structuredContent.targets', []);

        $user->forceFill(['access_enabled' => false])->save();

        $this->withHeaders($headers)
            ->postJson('/mcp', $payload)
            ->assertUnauthorized()
            ->assertHeader(
                'WWW-Authenticate',
                'Bearer resource_metadata="'.rtrim((string) config('oauth.issuer'), '/').'/.well-known/oauth-protected-resource/mcp", scope="mcp", error="invalid_token"',
            );
    }

    private function issueRefreshableToken(?User $user = null): array
    {
        $user ??= $this->operator();
        [$code, $verifier] = $this->approvedAuthorizationCode($user);
        $response = $this->post('/oauth/token', [
            'grant_type' => 'authorization_code',
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URI,
            'code' => $code,
            'code_verifier' => $verifier,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ]);
        $response->assertOk()->assertJsonStructure(['access_token', 'refresh_token']);

        return [(string) $response->json('refresh_token'), (string) $response->json('access_token')];
    }

    private function rotateRefreshToken(string $refreshToken): TestResponse
    {
        $response = $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => self::CLIENT_ID,
            'refresh_token' => $refreshToken,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ]);
        $response->assertOk()->assertJsonStructure(['access_token', 'refresh_token']);

        return $response;
    }

    private function recoverOldRefreshToken(string $refreshToken): TestResponse
    {
        return $this->post('/oauth/token', [
            'grant_type' => 'refresh_token',
            'client_id' => self::CLIENT_ID,
            'refresh_token' => $refreshToken,
            'resource' => config('oauth.resource'),
            'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion' => $this->clientAssertion((string) config('oauth.issuer').'/oauth/token'),
        ]);
    }

    /** @return array<string, string> */
    private function authorizationParameters(array $overrides = []): array
    {
        $verifier = str_repeat('v', 64);

        return array_replace([
            'response_type' => 'code',
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URI,
            'scope' => 'mcp',
            'state' => 'state-'.Str::uuid(),
            'code_challenge' => $this->s256($verifier),
            'code_challenge_method' => 'S256',
            'resource' => (string) config('oauth.resource'),
        ], $overrides);
    }

    /** @return array{0: string, 1: string} */
    private function approvedAuthorizationCode(User $user, string $scope = 'mcp'): array
    {
        $verifier = str_repeat('v', 64);
        $parameters = $this->authorizationParameters([
            'code_challenge' => $this->s256($verifier),
            'scope' => $scope,
        ]);
        $response = $this->actingAs($user)->post('/oauth/authorize', [
            ...$parameters,
            'decision' => 'approve',
        ]);
        $response->assertRedirect();

        return [$this->authorizationCode((string) $response->headers->get('Location')), $verifier];
    }

    private function authorizationCode(string $redirect): string
    {
        parse_str((string) parse_url($redirect, PHP_URL_QUERY), $query);
        self::assertIsString($query['code'] ?? null);
        self::assertSame((string) config('oauth.issuer'), $query['iss'] ?? null);

        return $query['code'];
    }

    /** @param array<string, mixed> $claimOverrides */
    private function clientAssertion(
        string $audience,
        array $claimOverrides = [],
        ?string $privateKey = null,
        string $algorithm = 'RS256',
        ?string $keyId = self::CLIENT_KID,
    ): string {
        $now = time();
        $claims = array_replace([
            'iss' => self::CLIENT_ID,
            'sub' => self::CLIENT_ID,
            'aud' => $audience,
            'iat' => $now,
            'exp' => $now + 120,
            'jti' => (string) Str::uuid(),
        ], $claimOverrides);

        return JWT::encode($claims, $privateKey ?? $this->clientPrivateKey, $algorithm, $keyId);
    }

    private function accessTokenIdentifier(string $token): string
    {
        $parts = explode('.', $token);
        self::assertCount(3, $parts);
        $payload = json_decode(JWT::urlsafeB64Decode($parts[1]), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($payload);
        self::assertIsString($payload['jti'] ?? null);

        return $payload['jti'];
    }

    private function s256(string $verifier): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
    }

    private function operator(): User
    {
        return User::query()->create([
            'ai_access_enabled' => true,
            'name' => 'Gateway Operator',
            'email' => 'operator@example.test',
            'password' => Hash::make('test-password-not-used-for-oauth'),
            'role' => GatewayRole::Operator->value,
            'target_scope_mode' => TargetScopeMode::Selected->value,
            'access_enabled' => true,
        ]);
    }

    private function bindClientMetadataFixture(): void
    {
        $metadata = [
            'client_id' => self::CLIENT_ID,
            'client_uri' => 'https://chatgpt.com/',
            'redirect_uris' => [self::REDIRECT_URI],
            'token_endpoint_auth_method' => 'private_key_jwt',
            'grant_types' => ['authorization_code', 'refresh_token'],
            'response_types' => ['code'],
            'client_name' => 'ChatGPT',
            'token_endpoint_auth_signing_alg' => 'RS256',
            'jwks_uri' => 'https://chatgpt.com/oauth/jwks.json',
        ];
        $jwks = ['keys' => [$this->clientJwk]];
        $metadataJson = json_encode($metadata, JSON_THROW_ON_ERROR);
        $jwksJson = json_encode($jwks, JSON_THROW_ON_ERROR);
        $mock = new MockHandler([
            new Response(200, ['Content-Type' => 'application/json'], $metadataJson),
            new Response(200, ['Content-Type' => 'application/json'], $jwksJson),
            new Response(200, ['Content-Type' => 'application/json'], $metadataJson),
            new Response(200, ['Content-Type' => 'application/json'], $jwksJson),
        ]);
        $client = new Client(['handler' => HandlerStack::create($mock)]);

        $this->app->instance(ChatGptClientMetadata::class, new ChatGptClientMetadata($client));
    }

    /** @return array{0: string, 1: array<string, mixed>} */
    private function newClientKeypair(): array
    {
        $key = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        self::assertNotFalse($key);

        $privateKey = '';
        self::assertTrue(openssl_pkey_export($key, $privateKey));
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertIsArray($details['rsa'] ?? null);

        return [$privateKey, [
            'kty' => 'RSA',
            'use' => 'sig',
            'alg' => 'RS256',
            'kid' => self::CLIENT_KID,
            'n' => JWT::urlsafeB64Encode($details['rsa']['n']),
            'e' => JWT::urlsafeB64Encode($details['rsa']['e']),
        ]];
    }

    private function assertOAuthTokenDiagnosticLogged(
        string $operation,
        ?bool $refreshTokenIssued,
        bool $recovered,
    ): void {
        Log::shouldHaveReceived('info')
            ->withArgs(static function (string $message, array $context) use ($operation, $refreshTokenIssued, $recovered): bool {
                return $message === 'OAuth token exchange completed.'
                    && ($context['operation'] ?? null) === $operation
                    && ($context['outcome'] ?? null) === 'success'
                    && ($context['refresh_token_issued'] ?? null) === $refreshTokenIssued
                    && ($context['recovered'] ?? null) === $recovered;
            })
            ->once();
    }

    private function databaseDump(string $table): string
    {
        return json_encode(\DB::table($table)->get()->all(), JSON_THROW_ON_ERROR);
    }
}
