<?php

namespace Tests\Feature\Mcp;

use App\Application\Access\UserAccessManager;
use App\Application\Mcp\ChatGptFileToolAvailability;
use App\Application\Mcp\OperationDiagnosticsMcpToolHandlers;
use App\Application\Mcp\TargetFileInputMcpToolHandlers;
use App\Application\Mcp\WordpressFileInputMcpToolHandlers;
use App\Application\Mcp\WordpressTargetMcpToolHandlers;
use App\Application\Operations\OperationalSettings;
use App\Application\Targets\TargetTransportBinding;
use App\Application\Targets\WordpressTargetOperations;
use App\Application\Targets\WpAiBridgeTargetConnectionService;
use App\Application\Targets\WpAiBridgeTargetRegistration;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Domain\Targets\TargetGroup;
use App\Infrastructure\Connectors\Relay\ConnectionRelay;
use App\Infrastructure\Connectors\WpAiBridge\WpAiBridgeTargetVault;
use App\Infrastructure\Http\DnsResolver;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Mcp\GatewayMcpEndpoint;
use App\Infrastructure\Mcp\OutboundMcpProtocolObservation;
use App\Models\User;
use GuzzleHttp\Promise\PromiseInterface;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory as HttpClientFactory;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

final class WordpressTargetMcpRuntimeTest extends TestCase
{
    use RefreshDatabase;

    /** @var list<array{host:string,ability:string,authorization:string,transaction:int}> */
    private array $downstream = [];

    /** @var list<array{host:string,method:string,session:string}> */
    private array $sessionTraffic = [];

    private bool $pauseDuringCatalog = false;

    private bool $modernPeer = false;

    private bool $rejectModernCall = false;

    private ?string $rebindDuring = null;

    private ?string $chatFilePayload = null;

    /** @var array<string, mixed> */
    private array $syntheticPrivateLease = [];

    private bool $syntheticBuilderWriteEnabled = true;

    private bool $syntheticUploadFilesAllowed = true;

    /** @var array<string,mixed> */
    private array $syntheticBeginOverrides = [];

    /** @var array<string,mixed> */
    private array $syntheticVerifyOverrides = [];

    private int $syntheticBeginCount = 0;

    /** @var array<string,array<string,mixed>> */
    private array $syntheticLeases = [];

    /** @var array<string,array<string,mixed>> */
    private array $syntheticCommittedLeases = [];

    private bool $syntheticImportUnknown = false;

    private int $syntheticImportCalls = 0;

    /** @var list<string> */
    private array $syntheticTransferActions = [];

    protected function setUp(): void
    {
        parent::setUp();
        config()->set('bridge.client.id', 'https://gateway.example.test/oauth/client.json');
        config()->set('bridge.client.name', 'Gateway Test');
        config()->set('bridge.client.redirect_uri', 'https://gateway.example.test/oauth/targets/callback');
        config()->set('bridge.client.jwks_uri', 'https://gateway.example.test/oauth/jwks.json');
        Artisan::call('gateway:bridge-client-keygen', ['--force' => true]);

        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return str_ends_with($host, '.example.test') || $host === 'files.oaiusercontent.com'
                    ? ['1.1.1.1'] : [];
            }
        });
        Http::preventStrayRequests();
        Http::fake(fn (Request $request) => $this->bridgeResponse($request));
    }

    public function test_optional_wordpress_timing_tracks_success_with_existing_activity_permissions(): void
    {
        config()->set('bridge.timing.enabled', true);
        config()->set('bridge.timing.minimum_ms', 0);
        $owner = $this->user('owner');
        $this->pair('alpha');

        $result = app(WordpressTargetMcpToolHandlers::class)->execute($owner, 'alpha', 'demo/read', []);
        self::assertTrue($result['ok']);

        $stored = DB::table('activity_events')
            ->where('operation', 'wordpress-ability-execute')->first();
        self::assertNotNull($stored);
        $diagnostics = json_decode((string) $stored->diagnostic_context, true, 16, JSON_THROW_ON_ERROR);
        $timing = $diagnostics['timing'];
        self::assertSame(6, $timing['outbound_calls']);
        self::assertSame(0, $timing['curl_observed_calls'], 'Fake HTTP must not invent cURL handshake timings.');
        foreach (['total_ms', 'target_lookup_ms', 'authorization_ms', 'credential_ms',
            'mcp_initialize_ms', 'mcp_classification_ms', 'mcp_execute_ms',
            'mcp_close_ms', 'dns_policy_ms', 'http_transport_ms'] as $key) {
            self::assertArrayHasKey($key, $timing);
            self::assertIsInt($timing[$key]);
            self::assertGreaterThanOrEqual(0, $timing[$key]);
        }
        self::assertStringNotContainsString('alpha-access', (string) $stored->diagnostic_context);
        self::assertStringNotContainsString('example.test', (string) $stored->diagnostic_context);

        $lookup = app(OperationDiagnosticsMcpToolHandlers::class)->read(
            $owner, (string) $stored->correlation_id,
        );
        self::assertTrue($lookup['ok']);
        self::assertSame($timing, $lookup['events'][0]['diagnostics']['timing']);
        self::assertSame('success', $lookup['events'][0]['outcome']);
    }

    public function test_optional_wordpress_timing_is_off_or_below_threshold_without_new_activity_details(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        $handler = app(WordpressTargetMcpToolHandlers::class);

        config()->set('bridge.timing.enabled', false);
        self::assertTrue($handler->read($owner, 'alpha', 'demo/read')['ok']);
        config()->set('bridge.timing.enabled', true);
        config()->set('bridge.timing.minimum_ms', 1800000);
        self::assertTrue($handler->read($owner, 'alpha', 'demo/read')['ok']);

        $rows = DB::table('activity_events')->where('operation', 'wordpress-abilities-read')->get();
        self::assertCount(2, $rows);
        foreach ($rows as $row) {
            self::assertNull($row->diagnostic_context);
        }
    }

    public function test_optional_wordpress_timing_retains_failure_without_masking_pause_or_exposing_reference(): void
    {
        config()->set('bridge.timing.enabled', true);
        config()->set('bridge.timing.minimum_ms', 1800000);
        $owner = $this->user('owner');
        $this->pair('alpha');
        $this->pauseDuringCatalog = true;

        $result = app(WordpressTargetMcpToolHandlers::class)->execute($owner, 'alpha', 'demo/read', []);
        self::assertFalse($result['ok']);
        self::assertSame('target_paused', $result['error']['code']);
        self::assertArrayNotHasKey('diagnostic_reference', $result['error']);
        self::assertSame(['wp-ai-bridge/abilities-read'], array_column($this->downstream, 'ability'));
        self::assertSame('DELETE', $this->sessionTraffic[array_key_last($this->sessionTraffic)]['method']);

        $stored = DB::table('activity_events')
            ->where('operation', 'wordpress-ability-execute')->first();
        self::assertNotNull($stored);
        self::assertSame('target_paused', $stored->error_code);
        $diagnostics = json_decode((string) $stored->diagnostic_context, true, 16, JSON_THROW_ON_ERROR);
        self::assertSame(5, $diagnostics['timing']['outbound_calls']);
        self::assertArrayHasKey('mcp_classification_ms', $diagnostics['timing']);
        self::assertArrayHasKey('mcp_close_ms', $diagnostics['timing']);
        self::assertArrayNotHasKey('mcp_execute_ms', $diagnostics['timing']);
    }

    public function test_exact_target_inventory_read_and_readonly_execution_route_to_the_correct_bearer(): void
    {
        $owner = $this->user('owner');
        $alpha = $this->pair('alpha');
        $beta = $this->pair('beta');
        $baseline = DB::transactionLevel();
        $handlers = app(WordpressTargetMcpToolHandlers::class);

        $catalog = $handlers->read($owner, 'alpha', 'demo/read');
        self::assertTrue($catalog['ok']);
        self::assertSame('demo/read', $catalog['catalog']['items'][0]['name']);
        $readA = $handlers->execute($owner, 'alpha', 'demo/read', ['page' => 1]);
        $readB = $handlers->execute($owner, 'beta', 'demo/read', ['page' => 2]);
        self::assertTrue($readA['ok']);
        self::assertTrue($readB['ok']);
        self::assertSame('alpha.example.test', $readA['result']['host']);
        self::assertSame('beta.example.test', $readB['result']['host']);
        self::assertSame([$alpha->target_id, $beta->target_id], [$readA['target_id'], $readB['target_id']]);
        self::assertSame(['Bearer alpha-access', 'Bearer alpha-access', 'Bearer alpha-access', 'Bearer beta-access', 'Bearer beta-access'],
            array_column($this->downstream, 'authorization'));
        foreach ($this->downstream as $call) {
            self::assertSame($baseline, $call['transaction'], 'WordPress MCP transport ran under a database transaction.');
        }
    }

    public function test_pause_during_wordpress_classification_blocks_final_ability_dispatch(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        $this->pauseDuringCatalog = true;

        $result = app(WordpressTargetMcpToolHandlers::class)
            ->execute($owner, 'alpha', 'demo/read', []);

        self::assertFalse($result['ok']);
        self::assertSame('target_paused', $result['error']['code']);
        self::assertTrue(Target::query()->where('target_id', 'alpha')->firstOrFail()->operations_paused);
        self::assertSame(['wp-ai-bridge/abilities-read'], array_column($this->downstream, 'ability'));
        self::assertSame('DELETE', $this->sessionTraffic[array_key_last($this->sessionTraffic)]['method']);
    }

    public function test_route_change_during_initialize_or_classification_retires_the_entire_session(): void
    {
        $owner = $this->user('owner');
        $relay = ConnectionRelay::query()->create([
            'relay_id' => 'fixture-route', 'display_name' => 'Fixture',
            'control_host' => '192.0.2.2', 'control_port' => 22,
            'control_user' => 'fixture',
            'control_host_key' => 'ssh-ed25519 '.base64_encode(pack('N', 11).'ssh-ed25519'.pack('N', 32).str_repeat('c', 32)),
            'local_socks_port' => 46081,
        ]);
        DB::table('connection_relays')->where('id', $relay->getKey())->update(['enabled' => true]);

        foreach (['initialize', 'catalog'] as $phase) {
            $target = $this->pair($phase);
            $this->sessionTraffic = [];
            $this->downstream = [];
            $this->rebindDuring = $phase;
            $result = app(WordpressTargetMcpToolHandlers::class)->execute($owner, $phase, 'demo/read', []);
            self::assertFalse($result['ok']);
            self::assertSame('target_changed', $result['error']['code']);
            self::assertSame($phase === 'initialize' ? ['server/discover', 'initialize'] : ['server/discover', 'initialize', 'notifications/initialized', 'tools/call'],
                array_column($this->sessionTraffic, 'method'));
            self::assertSame($phase === 'initialize' ? [] : ['wp-ai-bridge/abilities-read'],
                array_column($this->downstream, 'ability'));
            self::assertSame(1, $target->fresh()->transport_revision);
            $this->assertDatabaseHas('target_credentials', ['target_record_id' => $target->getKey()]);
            self::assertTrue(app(WordpressTargetMcpToolHandlers::class)->execute($owner, $phase, 'demo/read', [])['ok']);
        }
    }

    private function rebindFixture(string $phase, string $host): void
    {
        if ($this->rebindDuring !== $phase) {
            return;
        }
        $this->rebindDuring = null;
        $target = Target::query()->where('target_id', explode('.', $host)[0])->firstOrFail();
        $bindings = app(TargetTransportBinding::class);
        self::assertTrue($bindings->change($target, $bindings->revision($target), 'fixture-route'));
    }

    public function test_execute_uses_one_legacy_session_for_classification_and_execution_then_closes_it(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        $this->sessionTraffic = [];

        $result = app(WordpressTargetMcpToolHandlers::class)->execute($owner, 'alpha', 'demo/read', []);
        self::assertTrue($result['ok']);
        self::assertSame(
            ['server/discover', 'initialize', 'notifications/initialized', 'tools/call', 'tools/call', 'DELETE'],
            array_column($this->sessionTraffic, 'method'),
        );
        self::assertSame(['', '', 'test-session', 'test-session', 'test-session', 'test-session'],
            array_column($this->sessionTraffic, 'session'));
        self::assertSame(['wp-ai-bridge/abilities-read', 'demo/read'],
            array_slice(array_column($this->downstream, 'ability'), -2));
    }

    public function test_modern_wordpress_negotiates_once_then_uses_only_fresh_classification_and_invocation(): void
    {
        $this->modernPeer = true;
        $owner = $this->user('owner');
        $this->pair('alpha');
        $this->sessionTraffic = [];
        $handlers = app(WordpressTargetMcpToolHandlers::class);

        self::assertTrue($handlers->execute($owner, 'alpha', 'demo/read', [])['ok']);
        self::assertSame(['server/discover', 'tools/call', 'tools/call'], array_column($this->sessionTraffic, 'method'));
        self::assertSame(['', '', ''], array_column($this->sessionTraffic, 'session'));

        $this->sessionTraffic = [];
        self::assertTrue($handlers->execute($owner, 'alpha', 'demo/read', [])['ok']);
        self::assertSame(['tools/call', 'tools/call'], array_column($this->sessionTraffic, 'method'));

        // A remote protocol failure after dispatch is not permission to
        // re-negotiate and replay an effect. A subsequent independently
        // authorized request can negotiate again.
        $this->sessionTraffic = [];
        $this->rejectModernCall = true;
        $result = $handlers->execute($owner, 'alpha', 'demo/write', []);
        self::assertFalse($result['ok']);
        self::assertSame('outcome_unknown', $result['error']['code']);
        self::assertSame(['tools/call', 'tools/call'], array_column($this->sessionTraffic, 'method'));

        $this->sessionTraffic = [];
        $this->rejectModernCall = false;
        self::assertTrue($handlers->execute($owner, 'alpha', 'demo/read', [])['ok']);
        self::assertSame(['server/discover', 'tools/call', 'tools/call'], array_column($this->sessionTraffic, 'method'));
    }

    public function test_successful_wordpress_projection_preserves_associative_data_and_redaction_in_both_profiles(): void
    {
        $owner = $this->user('owner');
        $handlers = app(WordpressTargetMcpToolHandlers::class);

        foreach (['alpha' => false, 'beta' => true] as $target => $modern) {
            $this->modernPeer = $modern;
            $this->pair($target);
            Http::swap(new HttpClientFactory);
            Http::preventStrayRequests();
            Http::fake(function (Request $request) use ($target, $modern): PromiseInterface {
                $rpc = $request->data();
                if (($rpc['params']['arguments']['ability_name'] ?? null) !== 'demo/read') {
                    return $this->bridgeResponse($request);
                }

                return Http::response([
                    'jsonrpc' => '2.0', 'id' => $rpc['id'],
                    'result' => [
                        ...($modern ? ['resultType' => 'complete'] : []),
                        'isError' => false,
                        'content' => [['type' => 'text', 'text' => 'Independent provider text '.$target.'-access']],
                        'structuredContent' => [
                            'success' => true,
                            'data' => (object) [
                                'empty_object' => (object) [],
                                'empty_list' => [],
                                'numeric' => (object) ['0' => 'zero', '3' => false],
                                'nested' => [(object) ['value' => null], [3, true, 0.125]],
                                'echo' => 'Bearer '.$target.'-access',
                                $target.'-access-field' => 'kept',
                            ],
                            'unused_metadata' => ['not_part_of_data' => true],
                        ],
                    ],
                ], 200);
            });
            $result = $handlers->execute($owner, $target, 'demo/read', []);
            self::assertTrue($result['ok'], json_encode($result, JSON_THROW_ON_ERROR));
            self::assertSame([
                'empty_object' => [],
                'empty_list' => [],
                'numeric' => [0 => 'zero', 3 => false],
                'nested' => [['value' => null], [3, true, 0.125]],
                'echo' => '[redacted]',
                '[redacted]-field' => 'kept',
            ], $result['result']);
            self::assertStringNotContainsString($target.'-access', json_encode($result, JSON_THROW_ON_ERROR));
        }
    }

    public function test_discovery_rejection_needs_explicit_profile_evidence_and_retains_observed_diagnostics(): void
    {
        $owner = $this->user('owner');
        $target = $this->pair('alpha');
        $handler = app(WordpressTargetMcpToolHandlers::class);
        $cases = [
            ['legacy-session', 400, -32600, 'Invalid Request: Missing Mcp-Session-Id header', null, true, ''],
            ['legacy-method', 200, -32601, 'Method not found', null, true, ''],
            ['legacy-version', 426, -32022, 'Unsupported protocol version', ['requested' => '2026-07-28', 'supported' => ['2025-11-25']], true, ''],
            ['unrelated-invalid', 400, -32600, 'Invalid Request: provider validation failed for alpha-access', null, false, 'protocol_error'],
            ['unrelated-internal', 200, -32603, 'Internal error on /srv/provider.php', null, false, 'protocol_error'],
            ['http-internal', 500, -32603, 'Internal error on /srv/provider.php', null, false, 'protocol_error'],
            ['unproven-version', 426, -32022, 'Unsupported protocol version', ['supported' => ['2025-11-25']], false, 'protocol_error'],
            ['auth-before-fallback', 401, -32600, 'Invalid Request: Missing Mcp-Session-Id header', null, false, 'downstream_auth'],
        ];
        foreach ($cases as [$name, $status, $code, $message, $data, $fallback, $publicCode]) {
            OutboundMcpProtocolObservation::retire((string) $target->getKey());
            $methods = [];
            Http::swap(new HttpClientFactory);
            Http::preventStrayRequests();
            Http::fake(function (Request $request) use (&$methods, $status, $code, $message, $data) {
                $rpc = $request->data();
                $methods[] = $request->method() === 'DELETE' ? 'DELETE' : $rpc['method'];
                if (($rpc['method'] ?? null) === 'server/discover') {
                    return Http::response([
                        'jsonrpc' => '2.0', 'id' => $rpc['id'],
                        'error' => ['code' => $code, 'message' => $message, ...($data === null ? [] : ['data' => $data])],
                    ], $status, ['Content-Type' => 'application/json', 'X-Request-ID' => 'provider-request-42']);
                }

                return $this->bridgeResponse($request);
            });
            $result = $handler->read($owner, 'alpha');
            self::assertSame($fallback, $result['ok'], $name);
            if ($fallback) {
                self::assertSame(['server/discover', 'initialize', 'notifications/initialized', 'tools/call', 'DELETE'], $methods, $name);

                continue;
            }
            self::assertSame(['server/discover'], $methods, $name);
            self::assertSame($publicCode, $result['error']['code'], $name);
            $event = $this->diagnosticEvent($owner, $result);
            self::assertSame('failure', $event['outcome']);
            $details = $event['diagnostics'];
            self::assertSame('discovery', $details['failure_stage'], $name);
            self::assertSame($status, $details['remote_http_status'], $name);
            self::assertSame($code, $details['source_error_code'], $name);
            self::assertSame(str_replace('alpha-access', '[redacted]', $message), $details['source_error_message'], $name);
            self::assertSame('provider-request-42', $details['upstream_request_id']);
            self::assertFalse($details['effect_unconfirmed']);
        }
    }

    public function test_initialize_error_and_incomplete_initialize_result_preserve_evidence_without_tool_dispatch(): void
    {
        $owner = $this->user('owner');
        $target = $this->pair('alpha');
        $handler = app(WordpressTargetMcpToolHandlers::class);
        foreach (['rpc-error', 'missing-server-info', 'wrong-capabilities'] as $case) {
            OutboundMcpProtocolObservation::retire((string) $target->getKey());
            $methods = [];
            Http::swap(new HttpClientFactory);
            Http::preventStrayRequests();
            Http::fake(function (Request $request) use (&$methods, $case) {
                $rpc = $request->data();
                $methods[] = $request->method() === 'DELETE' ? 'DELETE' : $rpc['method'];
                if (($rpc['method'] ?? null) === 'initialize') {
                    $payload = $case === 'rpc-error'
                        ? ['error' => ['code' => -32603, 'message' => 'Provider initialize failed: alpha-access / test-session /srv/plugin.php']]
                        : ['result' => [
                            'protocolVersion' => '2025-11-25',
                            'capabilities' => $case === 'wrong-capabilities' ? [] : (object) [],
                            ...($case === 'missing-server-info' ? [] : ['serverInfo' => ['name' => 'fixture', 'version' => '1']]),
                        ]];

                    return Http::response(['jsonrpc' => '2.0', 'id' => $rpc['id'], ...$payload], 200,
                        ['Content-Type' => 'application/json', 'Mcp-Session-Id' => 'test-session']);
                }

                return $this->bridgeResponse($request);
            });
            $result = $handler->read($owner, 'alpha');
            self::assertFalse($result['ok']);
            self::assertSame('protocol_error', $result['error']['code']);
            self::assertSame($case === 'rpc-error' ? ['server/discover', 'initialize'] : ['server/discover', 'initialize', 'DELETE'], $methods);
            $details = $this->diagnosticEvent($owner, $result)['diagnostics'];
            self::assertSame('initialize', $details['failure_stage']);
            self::assertSame(200, $details['remote_http_status']);
            self::assertSame($case === 'rpc-error' ? -32603 : 'invalid_initialize', $details['source_error_code']);
            if ($case === 'rpc-error') {
                self::assertSame('Provider initialize failed: [redacted] / [redacted] /srv/plugin.php', $details['source_error_message']);
            }
        }
    }

    public function test_cold_and_warm_outbound_rejections_retain_proven_no_send_and_policy_evidence(): void
    {
        $owner = $this->user('owner');
        $this->modernPeer = true;
        $target = $this->pair('alpha');
        $handler = app(WordpressTargetMcpToolHandlers::class);
        foreach ([false, true] as $warm) {
            foreach (['policy', 'deadline'] as $kind) {
                OutboundMcpProtocolObservation::retire((string) $target->getKey());
                $resolver = new class implements DnsResolver
                {
                    public int $calls = 0;

                    public int $failAt = PHP_INT_MAX;

                    public string $kind = 'policy';

                    public function resolve(string $host, ?int $deadlineNs = null): array
                    {
                        if (++$this->calls === $this->failAt) {
                            if ($this->kind === 'deadline') {
                                throw new OutboundRequestException('network_failure', 'Fixture deadline before dispatch.', ['failure_stage' => 'dns_timeout'], true);
                            }

                            return ['127.0.0.1'];
                        }

                        return ['1.1.1.1'];
                    }
                };
                $this->app->instance(DnsResolver::class, $resolver);
                $handler = app(WordpressTargetMcpToolHandlers::class);
                if ($warm) {
                    self::assertTrue($handler->read($owner, 'alpha')['ok']);
                }
                $resolver->calls = 0;
                $resolver->failAt = $warm ? 2 : 1;
                $resolver->kind = $kind;
                $this->sessionTraffic = [];
                $this->downstream = [];
                $result = $handler->execute($owner, 'alpha', 'demo/write', []);
                self::assertFalse($result['ok']);
                self::assertSame($kind === 'policy' ? 'unsafe_target' : 'network_failure', $result['error']['code']);
                self::assertSame($warm ? ['tools/call'] : [], array_column($this->sessionTraffic, 'method'));
                self::assertSame($warm ? ['wp-ai-bridge/abilities-read'] : [], array_column($this->downstream, 'ability'));
                $event = $this->diagnosticEvent($owner, $result);
                self::assertSame('failure', $event['outcome']);
                $details = $event['diagnostics'];
                self::assertTrue($details['request_not_sent']);
                self::assertFalse($details['effect_unconfirmed']);
                self::assertSame($warm ? 'tools/call' : 'server/discover', $details['downstream_mcp_method']);
                if ($kind === 'policy') {
                    self::assertSame('dns_non_public', $details['outbound_rejection_reason']);
                    self::assertSame('127.0.0.1', $details['outbound_rejected_address']);
                    self::assertSame('gateway_admission', $details['failure_origin']);
                } else {
                    self::assertSame('dns_timeout', $details['failure_stage']);
                    self::assertSame('gateway_transport', $details['failure_origin']);
                }
            }
        }
    }

    public function test_dispatched_mutation_http_and_lost_response_failures_remain_unknown_without_replay(): void
    {
        $owner = $this->user('owner');
        $this->modernPeer = true;
        $target = $this->pair('alpha');
        $handler = app(WordpressTargetMcpToolHandlers::class);
        foreach ([400, 426, 500, 401, 'timeout'] as $failure) {
            OutboundMcpProtocolObservation::retire((string) $target->getKey());
            Http::swap(new HttpClientFactory);
            Http::preventStrayRequests();
            $methods = [];
            Http::fake(function (Request $request) use (&$methods, $failure) {
                $rpc = $request->data();
                $methods[] = $rpc['method'];
                if (($rpc['params']['arguments']['ability_name'] ?? null) === 'demo/write') {
                    if ($failure === 'timeout') {
                        throw new ConnectionException('cURL error 28: synthetic response lost after dispatch.');
                    }

                    return Http::response([
                        'jsonrpc' => '2.0', 'id' => $rpc['id'],
                        'error' => ['code' => -32603, 'message' => 'Provider result unavailable on /srv/plugin.php'],
                    ], $failure, ['Content-Type' => 'application/json']);
                }

                return $this->bridgeResponse($request);
            });
            self::assertTrue($handler->read($owner, 'alpha')['ok']);
            $methods = [];
            $result = $handler->execute($owner, 'alpha', 'demo/write', []);
            self::assertSame('outcome_unknown', $result['error']['code']);
            self::assertSame(['tools/call', 'tools/call'], $methods);
            $event = $this->diagnosticEvent($owner, $result);
            self::assertSame('unknown', $event['outcome']);
            self::assertTrue($event['diagnostics']['effect_unconfirmed']);
            self::assertFalse($event['diagnostics']['request_not_sent']);
            if (is_int($failure)) {
                self::assertSame($failure, $event['diagnostics']['remote_http_status']);
                self::assertSame(-32603, $event['diagnostics']['source_error_code']);
            } else {
                self::assertSame('request_timeout', $event['diagnostics']['failure_stage']);
            }
        }

        OutboundMcpProtocolObservation::retire((string) $target->getKey());
        Http::swap(new HttpClientFactory);
        Http::preventStrayRequests();
        $methods = [];
        Http::fake(static function (Request $request) use (&$methods) {
            $methods[] = $request->data()['method'];
            throw new ConnectionException('Synthetic discovery response lost.');
        });
        $cold = $handler->execute($owner, 'alpha', 'demo/write', []);
        self::assertSame('network_failure', $cold['error']['code']);
        self::assertSame(['server/discover'], $methods);
        $event = $this->diagnosticEvent($owner, $cold);
        self::assertSame('failure', $event['outcome']);
        self::assertFalse($event['diagnostics']['request_not_sent']);
        self::assertFalse($event['diagnostics']['effect_unconfirmed']);
    }

    public function test_legacy_tool_errors_remove_bearer_and_session_echoes_without_losing_other_evidence(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        foreach (['rpc', 'tool'] as $kind) {
            Http::swap(new HttpClientFactory);
            Http::preventStrayRequests();
            Http::fake(function (Request $request) use ($kind) {
                $rpc = $request->data();
                if (($rpc['params']['arguments']['ability_name'] ?? null) === 'demo/read') {
                    $message = 'Provider error for alpha-access and test-session on /srv/plugin.php';
                    $data = ['field' => 'menu', 'echo' => 'test-session'];
                    $payload = $kind === 'rpc'
                        ? ['error' => ['code' => -32602, 'message' => $message, 'data' => $data]]
                        : ['result' => ['isError' => true, 'content' => [['type' => 'text', 'text' => $message]],
                            'structuredContent' => ['error' => ['code' => 'plugin_error', 'data' => $data]]]];

                    return Http::response(['jsonrpc' => '2.0', 'id' => $rpc['id'], ...$payload], 200);
                }

                return $this->bridgeResponse($request);
            });
            $result = app(WordpressTargetMcpToolHandlers::class)->execute($owner, 'alpha', 'demo/read', []);
            self::assertSame($kind === 'rpc' ? 'protocol_error' : 'downstream_rejected', $result['error']['code']);
            $details = $this->diagnosticEvent($owner, $result)['diagnostics'];
            self::assertSame('Provider error for [redacted] and [redacted] on /srv/plugin.php', $details['source_error_message']);
            self::assertSame('menu', $details['source_error_details']['field']);
            self::assertSame('[redacted]', $details['source_error_details']['echo']);
            self::assertStringNotContainsString('test-session', json_encode($details, JSON_THROW_ON_ERROR));
            self::assertStringNotContainsString('alpha-access', json_encode($details, JSON_THROW_ON_ERROR));
        }
    }

    public function test_real_file_cache_observation_replaces_credential_and_route_generations_and_retires_on_removal(): void
    {
        $owner = $this->user('owner');
        $this->modernPeer = true;
        $target = $this->pair('alpha');
        $credential = TargetCredential::query()->where('target_record_id', $target->getKey())->sole();
        $vault = app(WpAiBridgeTargetVault::class);
        $relay = ConnectionRelay::query()->create([
            'relay_id' => 'observation-route', 'display_name' => 'Observation fixture',
            'control_host' => '192.0.2.2', 'control_port' => 22, 'control_user' => 'fixture',
            'control_host_key' => 'ssh-ed25519 '.base64_encode(pack('N', 11).'ssh-ed25519'.pack('N', 32).str_repeat('c', 32)),
            'local_socks_port' => 46082,
        ]);
        DB::table('connection_relays')->where('id', $relay->getKey())->update(['enabled' => true]);

        $directory = sys_get_temp_dir().'/mcp-observation-'.Str::random(16);
        File::ensureDirectoryExists($directory);
        $previousFile = config('cache.stores.file');
        $previousDefault = config('cache.default');
        config()->set('cache.stores.file.path', $directory);
        config()->set('cache.stores.file.lock_path', $directory);
        config()->set('cache.default', 'file');
        Cache::purge('file');
        $id = (string) $target->getKey();
        try {
            $handler = app(WordpressTargetMcpToolHandlers::class);
            $bindings = app(TargetTransportBinding::class);
            $firstFiles = null;
            $lastObservation = null;
            for ($generation = 0; $generation < 8; $generation++) {
                if ($generation > 0) {
                    $material = $vault->openCredential($target, $credential);
                    $credential->forceFill(['encrypted_payload' => $vault->sealCredential(
                        $target, $material['client_id'], $material['resource_url'], 'alpha-access-'.$generation,
                        'alpha-refresh-'.$generation, $material['access_expires_at'], $material['scopes'],
                    )])->save();
                    DB::table('downstream_oauth_credential_metadata')->where('credential_id', $credential->getKey())->increment('generation');
                    $fresh = $target->fresh();
                    self::assertTrue($bindings->change($fresh, $bindings->revision($fresh), $generation % 2 === 0 ? null : 'observation-route'));
                }
                $this->sessionTraffic = [];
                self::assertTrue($handler->read($owner, 'alpha')['ok']);
                self::assertSame(['server/discover', 'tools/call'], array_column($this->sessionTraffic, 'method'));
                $observation = OutboundMcpProtocolObservation::read($id);
                self::assertNotNull($observation);
                self::assertNotSame($lastObservation, $observation);
                $lastObservation = $observation;
                $firstFiles ??= count(File::allFiles($directory));
                self::assertSame($firstFiles, count(File::allFiles($directory)), 'Rotating material/route must not accumulate physical cache entries.');
                $this->sessionTraffic = [];
                self::assertTrue($handler->read($owner, 'alpha')['ok']);
                self::assertSame(['tools/call'], array_column($this->sessionTraffic, 'method'));
            }
            self::assertGreaterThanOrEqual(1, $firstFiles);
            DB::transaction(static fn () => $credential->delete());
            self::assertNull(OutboundMcpProtocolObservation::read($id));
            self::assertLessThan($firstFiles, count(File::allFiles($directory)));
            // Target deletion cascades the credential, so the Target hook must
            // also retire an observation without relying on credential events.
            $removed = $this->pair('removed-observation');
            $removedId = (string) $removed->getKey();
            self::assertTrue($handler->read($owner, 'removed-observation')['ok']);
            self::assertNotNull(OutboundMcpProtocolObservation::read($removedId));
            DB::transaction(static fn () => $removed->delete());
            self::assertNull(OutboundMcpProtocolObservation::read($removedId));
        } finally {
            config()->set('cache.default', $previousDefault);
            config()->set('cache.stores.file', $previousFile);
            Cache::purge('file');
            File::deleteDirectory($directory);
        }
    }

    public function test_same_endpoint_transitions_from_legacy_to_modern_and_back_without_replaying_failed_write(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        $handler = app(WordpressTargetMcpToolHandlers::class);
        $this->sessionTraffic = [];
        self::assertTrue($handler->read($owner, 'alpha')['ok']);
        self::assertSame(['server/discover', 'initialize', 'notifications/initialized', 'tools/call', 'DELETE'], array_column($this->sessionTraffic, 'method'));
        $this->modernPeer = true;
        $this->travel(301)->seconds();
        try {
            $this->sessionTraffic = [];
            self::assertTrue($handler->read($owner, 'alpha')['ok']);
            self::assertSame(['server/discover', 'tools/call'], array_column($this->sessionTraffic, 'method'));
            Http::swap(new HttpClientFactory);
            Http::preventStrayRequests();
            $methods = [];
            Http::fake(function (Request $request) use (&$methods) {
                $rpc = $request->data();
                $methods[] = $request->method() === 'DELETE' ? 'DELETE' : $rpc['method'];
                if (($rpc['params']['arguments']['ability_name'] ?? null) === 'demo/write') {
                    $this->modernPeer = false;

                    return Http::response([
                        'jsonrpc' => '2.0', 'id' => $rpc['id'],
                        'error' => ['code' => -32022, 'message' => 'Unsupported protocol version',
                            'data' => ['requested' => '2026-07-28', 'supported' => ['2025-11-25']]],
                    ], 426, ['Content-Type' => 'application/json']);
                }

                return $this->bridgeResponse($request);
            });
            $write = $handler->execute($owner, 'alpha', 'demo/write', []);
            self::assertSame('outcome_unknown', $write['error']['code']);
            self::assertSame(['tools/call', 'tools/call'], $methods);
            $methods = [];
            self::assertTrue($handler->read($owner, 'alpha')['ok']);
            self::assertSame(['server/discover', 'initialize', 'notifications/initialized', 'tools/call', 'DELETE'], $methods);
        } finally {
            $this->travelBack();
        }
    }

    /** @param array<string,mixed> $result
     * @return array<string,mixed>
     */
    private function diagnosticEvent(User $owner, array $result): array
    {
        $reference = $result['error']['diagnostic_reference'];
        $lookup = app(OperationDiagnosticsMcpToolHandlers::class)->read($owner, $reference);
        self::assertTrue($lookup['ok']);
        self::assertCount(1, $lookup['events']);

        return $lookup['events'][0];
    }

    public function test_selected_group_execution_has_bounded_membership_queries_and_keeps_denials(): void
    {
        $operator = $this->user('operator');
        $target = $this->pair('alpha');
        $group = TargetGroup::query()->create(['name' => 'Authorized operators']);
        $group->users()->attach($operator->getKey());
        $group->targets()->attach($target->getKey());

        $queries = [];
        DB::listen(static function (QueryExecuted $query) use (&$queries): void {
            $queries[] = $query->sql;
        });
        $handlers = app(WordpressTargetMcpToolHandlers::class);
        self::assertTrue($handlers->execute($operator, 'alpha', 'demo/read', [])['ok']);
        $membershipQueries = array_filter($queries, static fn (string $sql): bool => str_contains($sql, 'target_group_users'));
        // One membership query for initial Target reachability, one for
        // request-entry permissions and one per new downstream dispatch
        // (Discovery, Initialize, Initialized notification, Classification, Execute).
        // No membership query per
        // permission and no additional actor grant is required for cleanup.
        self::assertCount(7, $membershipQueries,
            'Membership lookup must remain bounded across entry and fresh dispatch authorization.');

        DB::table('target_group_permission_denials')->insert([
            'target_group_id' => $group->getKey(),
            'permission' => GatewayPermission::WordpressAbilitiesExecuteReadonly->value,
        ]);
        $outboundBefore = count($this->downstream);
        $denied = $handlers->execute($operator, 'alpha', 'demo/read', []);
        self::assertSame('forbidden', $denied['error']['code']);
        self::assertSame(['wp-ai-bridge/abilities-read'],
            array_slice(array_column($this->downstream, 'ability'), $outboundBefore));

        DB::table('user_target_access')->insert([
            'user_id' => $operator->getKey(), 'target_record_id' => $target->getKey(), 'allowed' => false,
        ]);
        $outboundBefore = count($this->downstream);
        self::assertSame('target_not_found', $handlers->execute($operator, 'alpha', 'demo/read', [])['error']['code']);
        self::assertCount($outboundBefore, $this->downstream);
    }

    public function test_enabled_timing_omits_pre_dispatch_rejection_details_and_references(): void
    {
        config()->set('bridge.timing.enabled', true);
        config()->set('bridge.timing.minimum_ms', 0);
        $owner = $this->user('owner');
        $target = $this->pair('alpha');
        $handler = app(WordpressTargetMcpToolHandlers::class);

        $notFound = $handler->read($owner, 'missing-target');
        self::assertSame('target_not_found', $notFound['error']['code']);

        $invalid = $handler->read($owner, 'alpha', per_page: 101);
        self::assertSame('invalid_input', $invalid['error']['code']);

        $operator = $this->user('operator');
        DB::table('user_target_access')->insert([
            'user_id' => $operator->getKey(),
            'target_record_id' => $target->getKey(),
            'allowed' => true,
        ]);
        foreach ([
            GatewayPermission::WordpressAbilitiesExecuteReadonly,
            GatewayPermission::WordpressAbilitiesExecuteMutating,
            GatewayPermission::WordpressAbilitiesExecuteDestructive,
            GatewayPermission::WordpressAbilitiesExecuteUnclassified,
        ] as $permission) {
            DB::table('user_permission_denials')->insert([
                'user_id' => $operator->getKey(),
                'permission' => $permission->value,
            ]);
        }
        $forbidden = $handler->execute($operator, 'alpha', 'demo/read', []);
        self::assertSame('forbidden', $forbidden['error']['code']);

        Target::query()->where('target_id', 'alpha')->update(['operations_paused' => true]);
        $paused = $handler->read($owner, 'alpha');
        self::assertSame('target_paused', $paused['error']['code']);

        foreach ([$notFound, $invalid, $forbidden, $paused] as $result) {
            self::assertArrayNotHasKey('diagnostic_reference', $result['error']);
        }

        $rows = DB::table('activity_events')->whereIn('error_code', [
            'target_not_found', 'invalid_input', 'forbidden', 'target_paused',
        ])->get();
        self::assertCount(4, $rows);
        foreach ($rows as $row) {
            self::assertNull($row->diagnostic_context, 'Pre-dispatch rejection must not include timing data.');
        }
        self::assertSame([], $this->downstream);
    }

    public function test_encoded_ability_input_accepts_exact_one_mib_and_rejects_one_byte_over_without_dispatch(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        $tool = app(WordpressTargetMcpToolHandlers::class);
        $limit = 1024 * 1024;
        $overhead = strlen(json_encode(['payload' => ''], JSON_THROW_ON_ERROR));
        $variants = [
            'ascii' => ['payload' => str_repeat('a', $limit - $overhead)],
            'persian' => ['payload' => str_repeat('ک', intdiv($limit - $overhead, 6))
                .str_repeat('a', ($limit - $overhead) % 6)],
        ];
        foreach ($variants as $variant => $atLimit) {
            self::assertSame($limit, strlen(json_encode($atLimit, JSON_THROW_ON_ERROR)), $variant);
            $sent = count($this->downstream);
            $ok = $tool->execute($owner, 'alpha', 'demo/read', $atLimit);
            self::assertTrue($ok['ok'], $variant.': '.json_encode($ok));
            self::assertGreaterThan($sent, count($this->downstream), 'Exact ceiling must pass admission.');
            $sent = count($this->downstream);
            $overLimit = $atLimit;
            $overLimit['payload'] .= 'a';
            $denied = $tool->execute($owner, 'alpha', 'demo/read', $overLimit);
            self::assertSame('invalid_input', $denied['error']['code']);
            self::assertSame($sent, count($this->downstream), 'Oversized input must be rejected before bridge dispatch.');
        }

        DB::table('operational_settings')->where('id', 1)->update(['wp_ability_input_kib' => 16]);
        // Simulate a new FPM request (OperationalSettings is scoped).
        app()->forgetScopedInstances();
        $tool = app(WordpressTargetMcpToolHandlers::class);
        $small = ['payload' => str_repeat('a', 16384 - $overhead)];
        self::assertTrue($tool->execute($owner, 'alpha', 'demo/read', $small)['ok']);
        $sent = count($this->downstream);
        $small['payload'] .= 'a';
        self::assertSame('invalid_input', $tool->execute($owner, 'alpha', 'demo/read', $small)['error']['code']);
        self::assertSame($sent, count($this->downstream));
    }

    public function test_target_scope_and_execution_class_denials_do_not_leak_or_send_unauthorized_requests(): void
    {
        $operator = $this->user('operator');
        $alpha = $this->pair('alpha');
        $this->pair('beta');
        DB::table('user_target_access')->insert([
            'user_id' => $operator->getKey(),
            'target_record_id' => $alpha->getKey(),
            'allowed' => true,
        ]);
        $handlers = app(WordpressTargetMcpToolHandlers::class);
        $baseline = count($this->downstream);

        self::assertSame('target_not_found', $handlers->read($operator, 'beta')['error']['code']);
        self::assertSame('target_not_found', $handlers->execute($operator, 'beta', 'demo/read', [])['error']['code']);
        self::assertSame('target_not_found', $handlers->execute($operator, '../alpha', 'demo/read', [])['error']['code']);
        self::assertSame('invalid_input', $handlers->read($operator, 'alpha', per_page: 101)['error']['code']);
        self::assertSame('invalid_input', $handlers->execute($operator, 'alpha', 'demo/read', ['large' => str_repeat('x', 1048576)])['error']['code']);
        self::assertCount($baseline, $this->downstream);

        self::assertTrue($handlers->execute($operator, 'alpha', 'demo/read', [])['ok']);
        $rejected = $handlers->execute($operator, 'alpha', 'demo/destroy', []);
        self::assertFalse($rejected['ok']);
        self::assertSame('forbidden', $rejected['error']['code']);
        self::assertSame(['wp-ai-bridge/abilities-read', 'demo/read', 'wp-ai-bridge/abilities-read'],
            array_slice(array_column($this->downstream, 'ability'), $baseline));

        DB::table('user_permission_denials')->insert([
            'user_id' => $operator->getKey(),
            'permission' => GatewayPermission::WordpressAbilitiesExecuteReadonly->value,
        ]);
        $blocked = $handlers->execute($operator, 'alpha', 'demo/read', []);
        self::assertSame('forbidden', $blocked['error']['code']);
        self::assertStringNotContainsString('alpha-access', json_encode($blocked, JSON_THROW_ON_ERROR));
    }

    public function test_failed_ability_catalog_does_not_fall_back_to_unclassified_execution(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        $handler = app(WordpressTargetMcpToolHandlers::class);

        foreach (['server_failure', 'network_failure', 'downstream_auth'] as $failure) {
            $executed = [];
            $this->downstream = [];
            // The setUp fake is catch-all; using fake() again only appends a
            // callback. Replace the factory so this test's failures are real.
            Http::swap(new HttpClientFactory);
            Http::preventStrayRequests();
            // Http::failedConnection() returns a deferred fake Closure,
            // unlike Http::response() which returns a PromiseInterface.
            Http::fake(function (Request $request) use ($failure, &$executed) {
                $payload = $request->data();
                $ability = $payload['params']['arguments']['ability_name'] ?? null;
                if (($payload['method'] ?? null) === 'tools/call') {
                    $executed[] = $ability;
                }
                if ($ability === 'wp-ai-bridge/abilities-read') {

                    return match ($failure) {
                        'server_failure' => Http::response(['error' => 'unavailable'], 503),
                        'network_failure' => Http::failedConnection(),
                        'downstream_auth' => Http::response(['error' => 'unauthorized'], 401),
                    };
                }

                return $this->bridgeResponse($request);
            });

            $result = $handler->execute($owner, 'alpha', 'demo/read', []);
            self::assertFalse($result['ok'], 'Failure case: '.$failure);
            self::assertSame(match ($failure) {
                'server_failure' => 'protocol_error',
                'network_failure' => 'network_failure',
                'downstream_auth' => 'downstream_auth',
            }, $result['error']['code']);
            self::assertSame(['wp-ai-bridge/abilities-read'], $executed,
                'Catalog errors must not use the unclassified execution permission as an escape hatch.');
            self::assertStringNotContainsString('alpha-access', json_encode($result, JSON_THROW_ON_ERROR));
        }
    }

    public function test_successful_catalog_with_missing_effect_annotations_preserves_explicit_unclassified_grant(): void
    {
        $administrator = $this->user('administrator');
        $target = $this->pair('alpha');
        DB::table('user_target_access')->insert([
            'user_id' => $administrator->getKey(),
            'target_record_id' => $target->getKey(),
            'allowed' => true,
        ]);
        $executed = [];
        Http::swap(new HttpClientFactory);
        Http::preventStrayRequests();
        Http::fake(function (Request $request) use (&$executed): PromiseInterface {
            $payload = $request->data();
            $ability = $payload['params']['arguments']['ability_name'] ?? null;
            if ($ability === 'wp-ai-bridge/abilities-read') {
                return Http::response([
                    'jsonrpc' => '2.0',
                    'id' => $payload['id'],
                    'result' => [
                        'isError' => false,
                        'content' => [],
                        'structuredContent' => [
                            'success' => true,
                            'data' => ['items' => [[
                                'name' => 'plugin/new-ability',
                                'mcp_type' => 'tool',
                                'bridge_delegation' => 'ability_specific',
                            ]]],
                        ],
                    ],
                ], 200);
            }
            if ($ability !== null) {
                $executed[] = $ability;
            }

            return $this->bridgeResponse($request);
        });
        $handler = app(WordpressTargetMcpToolHandlers::class);
        $success = $handler->execute($administrator, 'alpha', 'plugin/new-ability', []);
        self::assertTrue($success['ok']);
        self::assertSame(['plugin/new-ability'], $executed);

        DB::table('user_permission_denials')->insert([
            'user_id' => $administrator->getKey(),
            'permission' => GatewayPermission::WordpressAbilitiesExecuteUnclassified->value,
        ]);
        $blocked = $handler->execute($administrator, 'alpha', 'plugin/new-ability', []);
        self::assertFalse($blocked['ok']);
        self::assertSame('forbidden', $blocked['error']['code']);
        self::assertSame(['plugin/new-ability'], $executed);
    }

    public function test_file_tool_availability_requires_target_owned_wordpress_credential(): void
    {
        config()->set('bridge.file_input.enabled', true);
        $owner = $this->user('owner');
        $other = $this->user('viewer');
        $target = $this->pair('ownership-fixture');
        $availability = app(ChatGptFileToolAvailability::class);
        $credential = $target->credentials()->targetOwned()->sole();
        TargetCredential::query()->create([
            'target_record_id' => $target->id, 'connector_type' => 'wp_ai_bridge',
            'purpose' => WpAiBridgeTargetVault::PURPOSE, 'owner_user_id' => $other->id,
            'encrypted_payload' => 'synthetic-personal-material',
        ]);
        self::assertTrue($availability->modes($owner, 'chatgpt')['wordpress']);
        self::assertFalse($availability->modes($other, 'chatgpt')['wordpress']);
        $credential->delete();
        self::assertFalse($availability->modes($owner, 'chatgpt')['wordpress']);
        TargetCredential::query()->create([
            'target_record_id' => $target->id, 'connector_type' => 'wp_ai_bridge',
            'purpose' => 'unrelated-fixture', 'encrypted_payload' => 'synthetic-other-purpose',
        ]);
        self::assertFalse($availability->modes($owner, 'chatgpt')['wordpress']);
    }

    public function test_public_gateway_tool_manifest_contains_wp_and_ssh_without_unsupported_connectors(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        // A connected authorized WordPress Target must not expose the two
        // parked host-specific tools until an explicit opt-in is configured.
        self::assertSame(['wordpress' => false, 'ssh' => false],
            app(ChatGptFileToolAvailability::class)->modes($owner, 'chatgpt'));
        config()->set('bridge.file_input.enabled', true);
        self::assertTrue(app(ChatGptFileToolAvailability::class)->modes($owner, 'chatgpt')['wordpress']);
        $host = parse_url((string) config('oauth.resource'), PHP_URL_HOST);
        self::assertIsString($host);
        $endpoint = app(GatewayMcpEndpoint::class);
        $headers = [
            'HTTP_HOST' => $host,
            'CONTENT_TYPE' => 'application/json',
            'HTTP_ACCEPT' => 'application/json',
            'HTTP_MCP_PROTOCOL_VERSION' => '2025-11-25',
        ];

        $initialize = \Illuminate\Http\Request::create('/mcp', 'POST', [], [], [], $headers, json_encode([
            'jsonrpc' => '2.0', 'id' => 1, 'method' => 'initialize',
            'params' => [
                'protocolVersion' => '2025-11-25',
                'capabilities' => (object) [],
                'clientInfo' => ['name' => 'WordPress Target test', 'version' => '1.0'],
            ],
        ], JSON_THROW_ON_ERROR));
        $initialize->attributes->set('oauth_user', $owner);
        $initialize->attributes->set('oauth_client_profile_key', 'chatgpt');
        $initialized = $endpoint->handle($initialize);
        self::assertSame(200, $initialized->getStatusCode());
        $session = $initialized->headers->get('Mcp-Session-Id');
        self::assertNotEmpty($session);

        $headers['HTTP_MCP_SESSION_ID'] = $session;
        $request = \Illuminate\Http\Request::create('/mcp', 'POST', [], [], [], $headers, json_encode([
            'jsonrpc' => '2.0', 'id' => 2, 'method' => 'tools/list', 'params' => (object) [],
        ], JSON_THROW_ON_ERROR));
        $request->attributes->set('oauth_user', $owner);
        $request->attributes->set('oauth_client_profile_key', 'chatgpt');
        $response = $endpoint->handle($request);
        self::assertSame(200, $response->getStatusCode());

        // MCP transport returns a streamed response; getContent() is empty.
        ob_start();
        $response->sendContent();
        $body = (string) ob_get_clean();
        $document = json_decode($body, true, 32, JSON_THROW_ON_ERROR);
        $names = array_column($document['result']['tools'], 'name');
        foreach (['targets-list', 'target-context', 'wordpress-abilities-read', 'wordpress-ability-execute', 'wordpress-file-input', 'target-file-input', 'ssh-command-run', 'ssh-file-stat', 'ssh-file-list', 'ssh-file-read', 'ssh-file-write'] as $name) {
            self::assertContains($name, $names);
        }
        foreach (['site-ability-execute', 'agent-run-command'] as $name) {
            self::assertNotContains($name, $names);
        }
        $fileInput = collect($document['result']['tools'])->firstWhere('name', 'wordpress-file-input');
        self::assertSame(['file'], $fileInput['_meta']['openai/fileParams']);
        self::assertSame(['download_url', 'file_id'], $fileInput['inputSchema']['properties']['file']['required']);
        self::assertArrayNotHasKey('import_to_media', $fileInput['inputSchema']['properties']);
        self::assertFalse($fileInput['inputSchema']['additionalProperties']);
        self::assertSame(['download_url', 'file_id', 'mime_type', 'file_name'],
            array_keys($fileInput['inputSchema']['properties']['file']['properties']));
        self::assertFalse($fileInput['annotations']['readOnlyHint']);
        self::assertTrue($fileInput['annotations']['destructiveHint']);
        $genericFile = collect($document['result']['tools'])->firstWhere('name', 'target-file-input');
        self::assertSame(['file'], $genericFile['_meta']['openai/fileParams']);
        self::assertSame($fileInput['inputSchema']['properties']['file'],
            $genericFile['inputSchema']['properties']['file']);
        self::assertSame(['wordpress_media_stage'],
            $genericFile['inputSchema']['properties']['mode']['enum']);
        $ssh = collect($document['result']['tools'])->firstWhere('name', 'ssh-command-run');
        self::assertSame(8192, $ssh['inputSchema']['properties']['command']['maxLength']);
        self::assertSame(15, $ssh['inputSchema']['properties']['timeout_seconds']['maximum']);

        app(OperationalSettings::class)->save($owner, [
            'wp_response_kib' => null,
            'wp_readonly_response_kib' => null,
            'wp_connect_timeout_seconds' => null,
            'wp_request_timeout_seconds' => null,
            'ssh_transfer_max_kib' => null,
            'ssh_transfer_max_seconds' => null,
            'ssh_command_timeout_seconds' => 30,
            'ssh_command_max_kib' => 64,
        ], 0);
        // An entirely new request/endpoint reads the effective Owner limits
        // without application restart or another release.
        $updatedRequest = \Illuminate\Http\Request::create('/mcp', 'POST', [], [], [], $headers, json_encode([
            'jsonrpc' => '2.0', 'id' => 3, 'method' => 'tools/list', 'params' => (object) [],
        ], JSON_THROW_ON_ERROR));
        $updatedRequest->attributes->set('oauth_user', $owner);
        $updatedResponse = app(GatewayMcpEndpoint::class)->handle($updatedRequest);
        self::assertSame(200, $updatedResponse->getStatusCode());
        ob_start();
        $updatedResponse->sendContent();
        $updatedBody = (string) ob_get_clean();
        $updatedDocument = json_decode($updatedBody, true, 32, JSON_THROW_ON_ERROR);
        $updatedSsh = collect($updatedDocument['result']['tools'])->firstWhere('name', 'ssh-command-run');
        self::assertSame(65536, $updatedSsh['inputSchema']['properties']['command']['maxLength']);
        self::assertSame(30, $updatedSsh['inputSchema']['properties']['timeout_seconds']['maximum']);
    }

    public function test_pending_refresh_wait_consumes_original_operation_deadline_without_native_dispatch(): void
    {
        $owner = $this->user('owner');
        $target = $this->pair('alpha');
        $credential = TargetCredential::query()->where('target_record_id', $target->getKey())->sole();
        DB::table('downstream_oauth_refresh_intents')->insert([
            'id' => (string) Str::ulid(), 'target_record_id' => $target->getKey(),
            'credential_id' => $credential->getKey(), 'generation' => 1, 'attempts' => 1,
            'request_timeout_seconds' => 20, 'created_at' => now(), 'updated_at' => now(),
        ]);
        $started = hrtime(true);
        $result = app(WordpressTargetOperations::class)->execute($owner, 'alpha', 'demo/read', [],
            deadlineNs: $started + 300_000_000);
        self::assertFalse($result['ok']);
        self::assertSame('file_transfer_timed_out', $result['error']['code'] ?? null);
        self::assertLessThan(2_000_000_000, hrtime(true) - $started);
        self::assertSame([], $this->downstream);
        self::assertSame(1, (int) DB::table('downstream_oauth_refresh_intents')->value('attempts'));
    }

    public function test_wordpress_source_admission_consumes_the_original_transfer_deadline(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        config()->set('bridge.file_input.max_seconds', 1);
        $this->chatFilePayload = 'must-not-fetch';
        $delayed = false;
        DB::listen(static function (QueryExecuted $query) use (&$delayed): void {
            if (! $delayed && str_contains($query->sql, 'chatgpt_file_admission_guard')) {
                $delayed = true;
                usleep(1_100_000);
            }
        });

        $result = app(WordpressFileInputMcpToolHandlers::class)->receive($owner, 'alpha', [
            'download_url' => 'https://files.oaiusercontent.com/private/source?sig=opaque',
            'file_id' => 'fixture',
        ]);

        self::assertTrue($delayed);
        self::assertSame('file_transfer_timed_out', $result['error']['code'] ?? null);
        Http::assertNotSent(static fn (Request $request) => parse_url($request->url(), PHP_URL_HOST) === 'files.oaiusercontent.com');
        self::assertSame(['limits'], $this->syntheticTransferActions);
        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());
    }

    /** @return array<string,array{bool}> */
    public static function fileDeadlineProtocols(): array
    {
        return ['legacy' => [false], 'modern' => [true]];
    }

    #[DataProvider('fileDeadlineProtocols')]
    public function test_wordpress_private_staging_wire_requests_inherit_the_file_deadline(bool $modern): void
    {
        $this->modernPeer = $modern;
        $owner = $this->user('owner');
        $this->pair('alpha');
        config(['bridge.file_input.max_seconds' => 5, 'bridge.http.request_timeout_seconds' => 15]);
        $this->chatFilePayload = 'bounded-file';
        $sourceStarted = false;
        $preflightTimeouts = [];
        $stagingTimeouts = [];
        Http::globalMiddleware(static function (callable $handler) use (&$sourceStarted, &$preflightTimeouts, &$stagingTimeouts): callable {
            return static function ($request, array $options) use ($handler, &$sourceStarted, &$preflightTimeouts, &$stagingTimeouts) {
                if ($request->getUri()->getHost() === 'files.oaiusercontent.com') {
                    $sourceStarted = true;
                } elseif ($sourceStarted) {
                    $stagingTimeouts[] = [$options['timeout'], $options['connect_timeout']];
                } else {
                    $preflightTimeouts[] = $options['timeout'];
                }

                return $handler($request, $options);
            };
        });

        $result = app(WordpressFileInputMcpToolHandlers::class)->receive($owner, 'alpha', [
            'download_url' => 'https://files.oaiusercontent.com/private/source?sig=opaque',
            'file_id' => 'fixture',
        ]);

        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame(['limits', 'begin', 'append', 'verify'], $this->syntheticTransferActions);
        self::assertNotEmpty($preflightTimeouts);
        self::assertGreaterThan(5, max($preflightTimeouts), 'Preflight retains its established per-request profile.');
        self::assertNotEmpty($stagingTimeouts);
        foreach ($stagingTimeouts as [$request, $connect]) {
            self::assertGreaterThan(0, $request);
            self::assertLessThanOrEqual(5, $request, 'No MCP negotiation, classification, staging or close may restart the file deadline.');
            self::assertGreaterThan(0, $connect);
            self::assertLessThanOrEqual($request, $connect);
        }
        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());
    }

    #[DataProvider('fileDeadlineProtocols')]
    public function test_wordpress_catalog_consuming_the_file_deadline_cannot_dispatch_begin(bool $modern): void
    {
        $this->modernPeer = $modern;
        $owner = $this->user('owner');
        $this->pair('alpha');
        config()->set('bridge.file_input.max_seconds', 2);
        $this->chatFilePayload = 'bounded-file';
        $sourceStarted = false;
        $delayed = false;
        Http::globalMiddleware(static function (callable $handler) use (&$sourceStarted, &$delayed): callable {
            return static function ($request, array $options) use ($handler, &$sourceStarted, &$delayed) {
                if ($request->getUri()->getHost() === 'files.oaiusercontent.com') {
                    $sourceStarted = true;
                } elseif ($sourceStarted && ! $delayed && $request->getMethod() === 'POST') {
                    $payload = json_decode((string) $request->getBody(), true);
                    $arguments = $payload['params']['arguments'] ?? [];
                    if (($arguments['ability_name'] ?? null) === 'wp-ai-bridge/abilities-read'
                        && ($arguments['parameters']['name'] ?? null) === 'wp-ai-bridge/private-transfer') {
                        $delayed = true;
                        usleep(2_100_000);
                    }
                }

                return $handler($request, $options);
            };
        });

        $result = app(WordpressFileInputMcpToolHandlers::class)->receive($owner, 'alpha', [
            'download_url' => 'https://files.oaiusercontent.com/private/source?sig=opaque',
            'file_id' => 'fixture',
        ]);

        self::assertTrue($delayed, 'The private staging classification must be reached.');
        self::assertFalse($result['ok']);
        self::assertSame(['limits'], $this->syntheticTransferActions);
        self::assertFalse($result['error']['retry_safe']);
        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());
    }

    public function test_chatgpt_file_input_stages_complete_exact_bytes_without_native_media_effect(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        $this->chatFilePayload = str_repeat("synthetic-binary\0\xff", 5000);
        $file = [
            'download_url' => 'https://files.oaiusercontent.com/private/file_abc?sig=signed%2Fopaque%3D&expires=123',
            'file_id' => 'file_abc', 'file_name' => 'synthetic.png', 'mime_type' => 'image/png',
        ];
        $result = app(WordpressFileInputMcpToolHandlers::class)->receive($owner, 'alpha', $file);
        self::assertTrue($result['ok'], json_encode($result, JSON_THROW_ON_ERROR));
        self::assertSame('verified_private_transfer', $result['state']);
        self::assertSame(str_repeat('a', 64), $result['transfer_id']);
        self::assertSame(strlen($this->chatFilePayload), $result['bytes']);
        self::assertSame(hash('sha256', $this->chatFilePayload), $result['sha256']);
        self::assertSame($this->chatFilePayload, $this->syntheticPrivateLease['payload']);
        self::assertSame(0, $this->syntheticImportCalls);
        self::assertSame(['limits', 'begin', 'append', 'append', 'verify'], $this->syntheticTransferActions);
        self::assertSame([
            'wp-ai-bridge/private-transfer', 'wp-ai-bridge/bridge-info', 'wp-ai-bridge/site-context',
        ], array_slice(array_values(array_unique(array_column($this->downstream, 'ability'))), 1, 3));
    }

    public function test_file_input_replay_after_lost_response_cannot_republish_native_media(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        $this->chatFilePayload = 'repeated-opaque-file-content';
        $file = [
            'download_url' => 'https://files.oaiusercontent.com/private/file_abc?sig=valid',
            'file_id' => 'file_abc', 'file_name' => 'same.png',
        ];
        $fileInput = app(WordpressFileInputMcpToolHandlers::class);
        $first = $fileInput->receive($owner, 'alpha', $file);
        self::assertTrue($first['ok']);
        self::assertSame(0, $this->syntheticImportCalls);
        $firstId = $first['transfer_id'];

        // Different, explicitly authorized native step; simulate a successful
        // Bridge commit whose response is lost to the caller.
        $this->syntheticImportUnknown = true;
        $unknown = app(WordpressTargetMcpToolHandlers::class)->execute($owner, 'alpha', 'wp-ai-bridge/transfer-media-import', [
            'transfer_id' => $firstId, 'filename' => 'same.png',
        ]);
        self::assertFalse($unknown['ok']);
        self::assertSame(1, $this->syntheticImportCalls);
        $this->syntheticImportUnknown = false;
        $status = app(WordpressTargetMcpToolHandlers::class)->execute($owner, 'alpha', 'wp-ai-bridge/private-transfer', [
            'action' => 'status', 'transfer_id' => $firstId,
        ]);
        self::assertTrue($status['ok']);
        self::assertSame($firstId, $status['result']['transfer_id']);
        self::assertSame('committed', $status['result']['state']);
        $this->pair('beta');
        $crossTarget = app(WordpressTargetMcpToolHandlers::class)->execute($owner, 'beta', 'wp-ai-bridge/transfer-media-import', [
            'transfer_id' => $firstId, 'filename' => 'same.png',
        ]);
        self::assertFalse($crossTarget['ok'], 'A different WordPress OAuth Target must not consume the other Target lease.');
        self::assertSame(1, $this->syntheticImportCalls);
        $sameLeaseReplay = app(WordpressTargetMcpToolHandlers::class)->execute($owner, 'alpha', 'wp-ai-bridge/transfer-media-import', [
            'transfer_id' => $firstId, 'filename' => 'same.png',
        ]);
        self::assertFalse($sameLeaseReplay['ok'], 'An immutable Bridge claim must block another native effect.');
        self::assertSame(1, $this->syntheticImportCalls);

        // Simulate a client repeating the entire top-level file-input request.
        // The only second effect is a new expiring, unpublished private lease.
        $second = $fileInput->receive($owner, 'alpha', $file);
        self::assertTrue($second['ok']);
        self::assertNotSame($firstId, $second['transfer_id']);
        self::assertSame(2, $this->syntheticBeginCount);
        self::assertSame(1, $this->syntheticImportCalls);

        // A distinct new, explicit native import remains possible, and the
        // original immutable Bridge claim is not bypassed by file-input.
        $separate = app(WordpressTargetMcpToolHandlers::class)->execute($owner, 'alpha', 'wp-ai-bridge/transfer-media-import', [
            'transfer_id' => $second['transfer_id'], 'filename' => 'same.png',
        ]);
        self::assertTrue($separate['ok']);
        self::assertSame('committed', $separate['result']['state']);
        self::assertSame($second['transfer_id'], $separate['result']['transfer_id']);
        self::assertSame(2, $this->syntheticImportCalls);
        $originalStillCommitted = app(WordpressTargetMcpToolHandlers::class)->execute($owner, 'alpha', 'wp-ai-bridge/private-transfer', [
            'action' => 'status', 'transfer_id' => $firstId,
        ]);
        self::assertTrue($originalStillCommitted['ok']);
        self::assertSame('committed', $originalStillCommitted['result']['state']);
        $originalReplayAfterNew = app(WordpressTargetMcpToolHandlers::class)->execute($owner, 'alpha', 'wp-ai-bridge/transfer-media-import', [
            'transfer_id' => $firstId, 'filename' => 'same.png',
        ]);
        self::assertFalse($originalReplayAfterNew['ok']);
        self::assertSame(2, $this->syntheticImportCalls);
    }

    public function test_chatgpt_file_parameter_invalid_begin_receipts_never_report_success(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        $this->chatFilePayload = 'begin-receipt-check';
        $file = ['download_url' => 'https://files.oaiusercontent.com/private/file?sig=x', 'file_id' => 'file'];
        $handler = app(WordpressFileInputMcpToolHandlers::class);
        foreach ([
            ['purpose' => 'text'], ['total_bytes' => 987], ['sha256' => str_repeat('0', 64)],
            ['state' => 'committed'], ['received_bytes' => 1], ['action' => 'verify'],
        ] as $fault) {
            $this->syntheticBeginOverrides = $fault;
            $result = $handler->receive($owner, 'alpha', $file);
            self::assertFalse($result['ok'], json_encode($fault, JSON_THROW_ON_ERROR));
            self::assertSame('transfer_receipt_unknown', $result['error']['code']);
            self::assertFalse($result['error']['retry_safe']);
            self::assertSame($this->syntheticPrivateLease['id'], $result['error']['transfer_id']);
            self::assertSame(0, $this->syntheticImportCalls);
        }
        $this->syntheticBeginOverrides = [];
    }

    public function test_chatgpt_file_parameter_malformed_begin_lease_id_is_nonretryable(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        $this->chatFilePayload = 'admission-with-malformed-lease-id';
        $this->syntheticBeginOverrides = ['transfer_id' => 'bad-lease-id'];
        $result = app(WordpressFileInputMcpToolHandlers::class)->receive($owner, 'alpha', [
            'download_url' => 'https://files.oaiusercontent.com/private/x?sig=y', 'file_id' => 'file_id',
        ]);
        self::assertFalse($result['ok']);
        self::assertSame('transfer_receipt_unknown', $result['error']['code']);
        self::assertArrayNotHasKey('transfer_id', $result['error']);
        self::assertFalse($result['error']['retry_safe']);
        self::assertSame(1, $this->syntheticBeginCount);
        self::assertSame(['limits', 'begin'], $this->syntheticTransferActions);
        self::assertSame(0, $this->syntheticImportCalls);
    }

    public function test_chatgpt_file_parameter_invalid_verify_receipts_never_report_success(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        $this->chatFilePayload = 'verify-receipt-check';
        $file = ['download_url' => 'https://files.oaiusercontent.com/private/file?sig=x', 'file_id' => 'file'];
        $handler = app(WordpressFileInputMcpToolHandlers::class);
        foreach ([
            ['transfer_id' => str_repeat('f', 64)], ['purpose' => 'text'],
            ['total_bytes' => 99], ['received_bytes' => 99], ['sha256' => str_repeat('0', 64)],
            ['state' => 'committed'], ['complete' => false], ['action' => 'status'],
        ] as $fault) {
            $this->syntheticVerifyOverrides = $fault;
            $result = $handler->receive($owner, 'alpha', $file);
            self::assertFalse($result['ok'], json_encode($fault, JSON_THROW_ON_ERROR));
            self::assertSame('transfer_integrity_unknown', $result['error']['code']);
            self::assertFalse($result['error']['retry_safe']);
            self::assertSame($this->syntheticPrivateLease['id'], $result['error']['transfer_id']);
            self::assertSame(0, $this->syntheticImportCalls);
        }
        $this->syntheticVerifyOverrides = [];
    }

    public function test_chatgpt_file_parameter_builder_write_disabled_denies_before_http_download(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        $this->chatFilePayload = 'never-download-private';
        $this->syntheticBuilderWriteEnabled = false;
        $result = app(WordpressFileInputMcpToolHandlers::class)->receive($owner, 'alpha', [
            'download_url' => 'https://files.oaiusercontent.com/private/file_abc?sig=valid', 'file_id' => 'file_abc',
        ]);
        self::assertSame('media_permission_denied', $result['error']['code']);
        self::assertSame(['limits'], $this->syntheticTransferActions);
        self::assertSame(0, $this->syntheticBeginCount);
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), 'files.oaiusercontent.com'));
    }

    public function test_chatgpt_file_parameter_upload_capability_denied_before_http_download(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        $this->chatFilePayload = 'never-download-private';
        $this->syntheticUploadFilesAllowed = false;
        $result = app(WordpressFileInputMcpToolHandlers::class)->receive($owner, 'alpha', [
            'download_url' => 'https://files.oaiusercontent.com/private/file_abc?sig=valid', 'file_id' => 'file_abc',
        ]);
        self::assertSame('media_permission_denied', $result['error']['code']);
        self::assertSame(['limits'], $this->syntheticTransferActions);
        self::assertSame(0, $this->syntheticBeginCount);
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), 'files.oaiusercontent.com'));
    }

    public function test_chatgpt_file_parameter_gateway_destructive_permission_denied_before_http_download(): void
    {
        $owner = $this->user('administrator');
        $target = $this->pair('alpha');
        DB::table('user_target_access')->insert([
            'user_id' => $owner->getKey(), 'target_record_id' => $target->getKey(), 'allowed' => true,
        ]);
        $this->chatFilePayload = 'never-download-private';
        DB::table('user_target_permission_denials')->insert([
            'user_id' => $owner->getKey(), 'target_record_id' => $target->getKey(),
            'permission' => GatewayPermission::WordpressAbilitiesExecuteDestructive->value,
        ]);
        $result = app(WordpressFileInputMcpToolHandlers::class)->receive($owner, 'alpha', [
            'download_url' => 'https://files.oaiusercontent.com/private/file_abc?sig=valid', 'file_id' => 'file_abc',
        ]);
        self::assertFalse($result['ok']);
        self::assertSame('limits', $result['error']['phase']);
        self::assertSame(0, $this->syntheticBeginCount);
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), 'files.oaiusercontent.com'));
    }

    public function test_chatgpt_file_parameter_gateway_readonly_permission_denied_before_http_download(): void
    {
        $owner = $this->user('administrator');
        $target = $this->pair('alpha');
        DB::table('user_target_access')->insert([
            'user_id' => $owner->getKey(), 'target_record_id' => $target->getKey(), 'allowed' => true,
        ]);
        $this->chatFilePayload = 'never-download-private';
        DB::table('user_target_permission_denials')->insert([
            'user_id' => $owner->getKey(), 'target_record_id' => $target->getKey(),
            'permission' => GatewayPermission::WordpressAbilitiesExecuteReadonly->value,
        ]);
        $result = app(WordpressFileInputMcpToolHandlers::class)->receive($owner, 'alpha', [
            'download_url' => 'https://files.oaiusercontent.com/private/file_abc?sig=valid', 'file_id' => 'file_abc',
        ]);
        self::assertFalse($result['ok']);
        self::assertSame('media_group_preflight', $result['error']['phase']);
        self::assertSame(0, $this->syntheticBeginCount);
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), 'files.oaiusercontent.com'));
    }

    public function test_chatgpt_file_parameter_paused_or_revoked_target_does_not_download(): void
    {
        $owner = $this->user('owner');
        $target = $this->pair('alpha');
        $this->chatFilePayload = 'should-stay-private';
        $file = ['download_url' => 'https://files.oaiusercontent.com/private/opaque?sig=x', 'file_id' => 'opaque'];
        $handler = app(WordpressFileInputMcpToolHandlers::class);
        $target->forceFill(['operations_paused' => true])->save();
        $paused = $handler->receive($owner, 'alpha', $file);
        self::assertFalse($paused['ok']);
        self::assertSame('limits', $paused['error']['phase']);
        $target->forceFill(['operations_paused' => false])->save();
        $owner->forceFill(['access_enabled' => false])->save();
        $revoked = $handler->receive($owner, 'alpha', $file);
        self::assertFalse($revoked['ok']);
        self::assertSame('limits', $revoked['error']['phase']);
        self::assertSame(0, $this->syntheticBeginCount);
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), 'files.oaiusercontent.com'));
    }

    public function test_chatgpt_signed_source_cannot_be_fetched_after_wordpress_grant_changes_during_dns(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        $this->chatFilePayload = 'must-not-fetch';
        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                if ($host === 'files.oaiusercontent.com') {
                    TargetCredential::query()->sole()->supersedeAuthority();
                }

                return ['1.1.1.1'];
            }
        });
        $result = app(WordpressFileInputMcpToolHandlers::class)->receive($owner, 'alpha', [
            'download_url' => 'https://files.oaiusercontent.com/private/fixture?sig=opaque',
            'file_id' => 'fixture',
        ]);
        self::assertFalse($result['ok']);
        self::assertSame('forbidden', $result['error']['code'] ?? null);
        self::assertSame(0, $this->syntheticBeginCount);
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), 'files.oaiusercontent.com'));
    }

    public function test_mcp_tool_schema_rejects_removed_inline_native_import_switch(): void
    {
        config()->set('bridge.file_input.enabled', true);
        $owner = $this->user('owner');
        $this->pair('alpha');
        $this->chatFilePayload = 'must-not-publish';
        $host = parse_url((string) config('oauth.resource'), PHP_URL_HOST);
        self::assertIsString($host);
        $request = \Illuminate\Http\Request::create('/mcp', 'POST', [], [], [], [
            'HTTP_HOST' => $host,
            'CONTENT_TYPE' => 'application/json',
            'HTTP_ACCEPT' => 'application/json',
            'HTTP_MCP_PROTOCOL_VERSION' => '2026-07-28',
            'HTTP_MCP_METHOD' => 'tools/call',
            'HTTP_MCP_NAME' => 'wordpress-file-input',
        ], json_encode([
            'jsonrpc' => '2.0', 'id' => 45, 'method' => 'tools/call',
            'params' => [
                'name' => 'wordpress-file-input',
                'arguments' => [
                    'target_id' => 'alpha',
                    'file' => [
                        'download_url' => 'https://files.oaiusercontent.com/private/file?sig=x',
                        'file_id' => 'file',
                    ],
                    'import_to_media' => true,
                ],
                '_meta' => [
                    'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
                    'io.modelcontextprotocol/clientCapabilities' => (object) [],
                    'io.modelcontextprotocol/clientInfo' => ['name' => 'extra-field-rejected', 'version' => '1.0'],
                ],
            ],
        ], JSON_THROW_ON_ERROR));
        $request->attributes->set('oauth_user', $owner);
        $request->attributes->set('oauth_client_profile_key', 'chatgpt');
        $response = app(GatewayMcpEndpoint::class)->handle($request);
        self::assertSame(400, $response->getStatusCode(), 'Unexpected extra import field must be rejected by the actual MCP tool schema.');
        ob_start();
        $response->sendContent();
        $result = json_decode((string) ob_get_clean(), true, 32, JSON_THROW_ON_ERROR);
        self::assertTrue(($result['result']['isError'] ?? false) === true || isset($result['error']), json_encode($result, JSON_THROW_ON_ERROR));
        self::assertSame(0, $this->syntheticBeginCount);
        self::assertSame(0, $this->syntheticImportCalls);
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), 'files.oaiusercontent.com'));
    }

    public function test_chatgpt_file_parameter_invalid_inputs_and_wrong_target_do_not_fetch_file(): void
    {
        $owner = $this->user('owner');
        $this->chatFilePayload = 'must-not-fetch';
        $handler = app(WordpressFileInputMcpToolHandlers::class);
        $file = [
            'download_url' => 'https://files.oaiusercontent.com/private/file_abc?sig=valid',
            'file_id' => 'file_abc', 'file_name' => 'safe.png',
        ];
        $missing = $handler->receive($owner, 'unknown', $file);
        self::assertFalse($missing['ok']);
        self::assertSame('limits', $missing['error']['phase']);
        $invalid = $handler->receive($owner, 'unknown', [
            ...$file, 'download_url' => 'https://evil.example.test/internal',
        ]);
        self::assertSame('invalid_file_input', $invalid['error']['code']);
        self::assertSame('download_url_origin_denied', $invalid['error']['input_validation_class']);
        self::assertStringNotContainsString('evil.example.test', json_encode($invalid, JSON_THROW_ON_ERROR));
        $unsafe = $handler->receive($owner, 'unknown', [...$file, 'file_name' => '../evil.png']);
        self::assertSame('invalid_filename', $unsafe['error']['code']);
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), 'files.oaiusercontent.com'));
        self::assertSame(0, $this->syntheticImportCalls);
    }

    public function test_target_file_input_wordpress_accepts_binary_larger_than_old_256_kib_limit(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        config()->set('bridge.file_input.max_bytes', 1048576);
        $this->chatFilePayload = str_repeat("\x00\xff\xa1", 100000);
        $result = app(TargetFileInputMcpToolHandlers::class)->receive(
            $owner, 'alpha', [
                'download_url' => 'https://files.oaiusercontent.com/private/large?sig=opaque',
                'file_id' => 'file_binary',
            ], 'wordpress_media_stage',
        );
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame(300000, $result['bytes']);
        self::assertSame(hash('sha256', $this->chatFilePayload), $result['sha256']);
        self::assertSame($this->chatFilePayload, $this->syntheticPrivateLease['payload']);
        self::assertSame(0, $this->syntheticImportCalls);
    }

    public function test_wordpress_capacity_reservation_is_released_after_provider_verify_failure(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        config()->set('bridge.file_input.capacity.wordpress_max_active', 1);
        $this->chatFilePayload = 'exact-binary-receipt';
        $file = [
            'download_url' => 'https://files.oaiusercontent.com/private/source?sig=opaque',
            'file_id' => 'file_verify',
        ];

        $this->syntheticVerifyOverrides = ['complete' => false];
        $failure = app(WordpressFileInputMcpToolHandlers::class)->receive($owner, 'alpha', $file);
        self::assertFalse($failure['ok']);
        self::assertSame('transfer_integrity_unknown', $failure['error']['code']);
        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());

        $this->syntheticVerifyOverrides = [];
        $success = app(WordpressFileInputMcpToolHandlers::class)->receive($owner, 'alpha', $file);
        self::assertTrue($success['ok'], json_encode($success));
        self::assertSame(hash('sha256', $this->chatFilePayload), $success['sha256']);
        self::assertSame(0, DB::table('chatgpt_file_admission_leases')->count());
        self::assertSame(0, $this->syntheticImportCalls);
    }

    public function test_target_file_input_denies_ssh_mode_and_untrusted_destination_without_fetch(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        $file = [
            'download_url' => 'https://files.oaiusercontent.com/private/file?sig=x',
            'file_id' => 'file_test',
        ];
        $handler = app(TargetFileInputMcpToolHandlers::class);
        config()->set('ssh.file_transfer.enabled', false);
        $unsupported = $handler->receive($owner, 'alpha', $file, 'ssh_sftp_upload', [
            'path' => '/home/user/test.bin', 'private_staging_dir' => '/home/user/.private',
        ]);
        self::assertSame('unsupported_mode', $unsupported['error']['code']);

        config()->set('ssh.file_transfer.enabled', true);
        $wrongTarget = $handler->receive($owner, 'alpha', $file, 'ssh_sftp_upload', [
            'path' => '/home/user/test.bin', 'private_staging_dir' => '/home/user/.private',
        ]);
        self::assertSame('target_not_found', $wrongTarget['error']['code']);
        $missing = $handler->receive($owner, 'alpha', $file, 'ssh_sftp_upload', [
            'path' => '../unsafe', 'private_staging_dir' => '/home/user/.private',
        ]);
        self::assertSame('invalid_destination', $missing['error']['code']);
        $mixedMode = $handler->receive($owner, 'alpha', $file, 'wordpress_media_stage', [
            'path' => '/home/user/test.bin', 'private_staging_dir' => '/home/user/.private',
        ]);
        self::assertSame('invalid_destination', $mixedMode['error']['code']);
        Http::assertNotSent(fn (Request $request) => str_contains($request->url(), 'files.oaiusercontent.com'));
        self::assertSame(0, $this->syntheticBeginCount);
    }

    public function test_chatgpt_file_input_oversized_download_does_not_allocate_private_lease(): void
    {
        $owner = $this->user('owner');
        $this->pair('alpha');
        config()->set('bridge.file_input.max_bytes', 300000);
        $this->chatFilePayload = str_repeat('x', 300001);
        $result = app(WordpressFileInputMcpToolHandlers::class)->receive($owner, 'alpha', [
            'download_url' => 'https://files.oaiusercontent.com/private/huge?sig=short-lived',
            'file_id' => 'file_huge', 'file_name' => 'oversized.pdf',
        ]);
        self::assertFalse($result['ok']);
        self::assertSame('response_too_large', $result['error']['code']);
        self::assertSame(['limits'], $this->syntheticTransferActions);
        self::assertSame([], $this->syntheticPrivateLease);
        self::assertSame(0, $this->syntheticImportCalls);
    }

    public function test_chatgpt_file_input_executes_through_real_mcp_tool_dispatch(): void
    {
        config()->set('bridge.file_input.enabled', true);
        $owner = $this->user('owner');
        $this->pair('alpha');
        $this->chatFilePayload = 'small-real-mcp-tool-dispatch';
        $host = parse_url((string) config('oauth.resource'), PHP_URL_HOST);
        self::assertIsString($host);
        $request = \Illuminate\Http\Request::create('/mcp', 'POST', [], [], [], [
            'HTTP_HOST' => $host,
            'CONTENT_TYPE' => 'application/json',
            'HTTP_ACCEPT' => 'application/json',
            'HTTP_MCP_PROTOCOL_VERSION' => '2026-07-28',
            'HTTP_MCP_METHOD' => 'tools/call',
            'HTTP_MCP_NAME' => 'wordpress-file-input',
        ], json_encode([
            'jsonrpc' => '2.0', 'id' => 44, 'method' => 'tools/call',
            'params' => [
                'name' => 'wordpress-file-input',
                'arguments' => [
                    'target_id' => 'alpha',
                    'file' => [
                        'download_url' => 'https://files.oaiusercontent.com/private/abc?sig=short-lived',
                        'file_id' => 'file_abc',
                    ],
                ],
                '_meta' => [
                    'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
                    'io.modelcontextprotocol/clientCapabilities' => (object) [],
                    'io.modelcontextprotocol/clientInfo' => ['name' => 'file-param-test', 'version' => '1.0'],
                ],
            ],
        ], JSON_THROW_ON_ERROR));
        $request->attributes->set('oauth_user', $owner);
        $request->attributes->set('oauth_client_profile_key', 'chatgpt');
        $response = app(GatewayMcpEndpoint::class)->handle($request);
        self::assertSame(200, $response->getStatusCode());
        ob_start();
        $response->sendContent();
        $json = json_decode((string) ob_get_clean(), true, 32, JSON_THROW_ON_ERROR);
        self::assertFalse($json['result']['isError'] ?? false, json_encode($json, JSON_THROW_ON_ERROR));
        $received = $json['result']['structuredContent'];
        self::assertTrue($received['ok']);
        self::assertSame('verified_private_transfer', $received['state']);
        self::assertSame(hash('sha256', $this->chatFilePayload), $received['sha256']);
        self::assertSame($this->chatFilePayload, $this->syntheticPrivateLease['payload']);
        self::assertSame(0, $this->syntheticImportCalls);
    }

    public function test_target_file_input_executes_through_real_mcp_tool_dispatch(): void
    {
        config()->set('bridge.file_input.enabled', true);
        $owner = $this->user('owner');
        $this->pair('alpha');
        $this->chatFilePayload = 'small-real-mcp-tool-dispatch';
        $host = parse_url((string) config('oauth.resource'), PHP_URL_HOST);
        self::assertIsString($host);
        $request = \Illuminate\Http\Request::create('/mcp', 'POST', [], [], [], [
            'HTTP_HOST' => $host,
            'CONTENT_TYPE' => 'application/json',
            'HTTP_ACCEPT' => 'application/json',
            'HTTP_MCP_PROTOCOL_VERSION' => '2026-07-28',
            'HTTP_MCP_METHOD' => 'tools/call',
            'HTTP_MCP_NAME' => 'target-file-input',
        ], json_encode([
            'jsonrpc' => '2.0', 'id' => 44, 'method' => 'tools/call',
            'params' => [
                'name' => 'target-file-input',
                'arguments' => [
                    'target_id' => 'alpha',
                    'mode' => 'wordpress_media_stage',
                    'file' => [
                        'download_url' => 'https://files.oaiusercontent.com/private/abc?sig=short-lived',
                        'file_id' => 'file_abc',
                    ],
                ],
                '_meta' => [
                    'io.modelcontextprotocol/protocolVersion' => '2026-07-28',
                    'io.modelcontextprotocol/clientCapabilities' => (object) [],
                    'io.modelcontextprotocol/clientInfo' => ['name' => 'file-param-test', 'version' => '1.0'],
                ],
            ],
        ], JSON_THROW_ON_ERROR));
        $request->attributes->set('oauth_user', $owner);
        $request->attributes->set('oauth_client_profile_key', 'chatgpt');
        $response = app(GatewayMcpEndpoint::class)->handle($request);
        self::assertSame(200, $response->getStatusCode());
        ob_start();
        $response->sendContent();
        $json = json_decode((string) ob_get_clean(), true, 32, JSON_THROW_ON_ERROR);
        self::assertFalse($json['result']['isError'] ?? false, json_encode($json, JSON_THROW_ON_ERROR));
        $received = $json['result']['structuredContent'];
        self::assertTrue($received['ok']);
        self::assertSame('verified_private_transfer', $received['state']);
        self::assertSame(hash('sha256', $this->chatFilePayload), $received['sha256']);
        self::assertSame($this->chatFilePayload, $this->syntheticPrivateLease['payload']);
        self::assertSame(0, $this->syntheticImportCalls);
    }

    private function user(string $role): User
    {
        return app(UserAccessManager::class)->create([
            'name' => 'WordPress '.$role,
            'email' => Str::random(14).'@example.test',
            'password' => 'StrongPassword!234',
            'role' => $role,
            'target_scope_mode' => $role === 'owner' ? 'all' : 'selected',
            'access_enabled' => true,
            'ai_access_enabled' => true,
        ], []);
    }

    private function pair(string $name): Target
    {
        $target = app(WpAiBridgeTargetRegistration::class)
            ->register($name, 'WP '.$name, 'https://'.$name.'.example.test');
        $connections = app(WpAiBridgeTargetConnectionService::class);
        $url = $connections->begin($target);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        $connections->completeCallback((string) $query['state'], $name.'-code',
            'https://'.$name.'.example.test', null);

        return $target;
    }

    /** @param array<string, mixed> $parameters
     * @return array<string, mixed>
     */
    private function syntheticTransfer(array $parameters, string $origin): array
    {
        $action = (string) ($parameters['action'] ?? '');
        $this->syntheticTransferActions[] = $action;
        switch ($action) {
            case 'limits':
                return ['max_chunk_bytes' => 49152];
            case 'begin':
                $this->syntheticBeginCount++;
                $id = $this->syntheticBeginCount === 1
                    ? str_repeat('a', 64)
                    : hash('sha256', 'synthetic-private-lease-'.$this->syntheticBeginCount);
                $this->syntheticPrivateLease = [
                    'id' => $id, 'payload' => '', 'total' => $parameters['total_bytes'],
                    'sha256' => $parameters['sha256'], 'source_host' => $origin,
                ];
                $this->syntheticLeases[$id] = $this->syntheticPrivateLease;

                return array_replace([
                    'action' => 'begin', 'transfer_id' => $id,
                    'purpose' => 'media', 'state' => 'open',
                    'received_bytes' => 0, 'total_bytes' => $parameters['total_bytes'],
                    'sha256' => $parameters['sha256'], 'max_chunk_bytes' => 49152,
                ], $this->syntheticBeginOverrides);
            case 'append':
                if ($parameters['transfer_id'] !== $this->syntheticPrivateLease['id']
                    || $parameters['offset'] !== strlen($this->syntheticPrivateLease['payload'])) {
                    throw new \RuntimeException('Test fake rejected changed transfer/offset.');
                }
                $chunk = base64_decode($parameters['content_base64'], true);
                if (! is_string($chunk)) {
                    throw new \RuntimeException('Invalid fixture chunk encoding.');
                }
                $this->syntheticPrivateLease['payload'] .= $chunk;
                $this->syntheticLeases[$this->syntheticPrivateLease['id']] = $this->syntheticPrivateLease;

                return [
                    'action' => 'append', 'transfer_id' => $this->syntheticPrivateLease['id'],
                    'purpose' => 'media', 'state' => 'open',
                    'received_bytes' => strlen($this->syntheticPrivateLease['payload']),
                    'total_bytes' => $this->syntheticPrivateLease['total'],
                    'sha256' => $this->syntheticPrivateLease['sha256'],
                ];
            case 'verify':
                if ($parameters['transfer_id'] !== $this->syntheticPrivateLease['id']) {
                    throw new \RuntimeException('Verification of wrong synthetic lease.');
                }

                return array_replace([
                    'action' => 'verify', 'transfer_id' => $this->syntheticPrivateLease['id'],
                    'purpose' => 'media', 'state' => 'verified', 'complete' => true,
                    'received_bytes' => strlen($this->syntheticPrivateLease['payload']),
                    'total_bytes' => $this->syntheticPrivateLease['total'],
                    'sha256' => hash('sha256', $this->syntheticPrivateLease['payload']),
                ], $this->syntheticVerifyOverrides);
            case 'status':
                $id = $parameters['transfer_id'] ?? null;
                $committed = is_string($id) ? ($this->syntheticCommittedLeases[$id] ?? null) : null;
                if (is_array($committed) && $committed['source_host'] === $origin) {
                    return [
                        'action' => 'status', 'transfer_id' => $id,
                        'purpose' => 'media', 'state' => 'committed',
                        'total_bytes' => $committed['total'],
                        'sha256' => $committed['sha256'],
                    ];
                }
                throw new \RuntimeException('Cannot inspect unknown synthetic lease.');
            default:
                throw new \RuntimeException('Unexpected synthetic operation.');
        }
    }

    private function bridgeResponse(Request $request): PromiseInterface
    {
        $host = (string) parse_url($request->url(), PHP_URL_HOST);
        $base = 'https://'.$host;
        $path = (string) parse_url($request->url(), PHP_URL_PATH);

        if ($host === 'files.oaiusercontent.com' && $this->chatFilePayload !== null) {
            return Http::response($this->chatFilePayload, 200, ['Content-Type' => 'application/octet-stream']);
        }
        if ($path === '/.well-known/oauth-protected-resource') {
            return Http::response([
                'resource' => $base.'/wp-json/wp-ai-bridge/v1/mcp',
                'authorization_servers' => [$base],
                'scopes_supported' => ['mcp:use', 'offline_access'],
                'bearer_methods_supported' => ['header'],
            ], 200);
        }
        if ($path === '/.well-known/oauth-authorization-server') {
            return Http::response([
                'issuer' => $base,
                'authorization_endpoint' => $base.'/wp-ai-bridge/oauth/authorize',
                'token_endpoint' => $base.'/wp-json/wp-ai-bridge/v1/oauth/token',
                'revocation_endpoint' => $base.'/wp-json/wp-ai-bridge/v1/oauth/revoke',
                'client_id_metadata_document_supported' => true,
                'authorization_response_iss_parameter_supported' => true,
                'token_endpoint_auth_methods_supported' => ['private_key_jwt'],
                'token_endpoint_auth_signing_alg_values_supported' => ['RS256'],
                'revocation_endpoint_auth_methods_supported' => ['private_key_jwt'],
                'revocation_endpoint_auth_signing_alg_values_supported' => ['RS256'],
                'grant_types_supported' => ['authorization_code', 'refresh_token'],
                'response_types_supported' => ['code'],
                'code_challenge_methods_supported' => ['S256'],
                'scopes_supported' => ['mcp:use', 'offline_access'],
            ], 200);
        }
        if ($path === '/wp-json/wp-ai-bridge/v1/oauth/token') {
            return Http::response([
                'token_type' => 'Bearer',
                'expires_in' => 3600,
                'access_token' => explode('.', $host)[0].'-access',
                'refresh_token' => explode('.', $host)[0].'-refresh',
                'scope' => 'mcp:use offline_access',
            ], 200);
        }
        if ($path === '/wp-json/wp-ai-bridge/v1/mcp') {
            $this->sessionTraffic[] = [
                'host' => $host,
                'method' => $request->method() === 'DELETE' ? 'DELETE' : (string) ($request->data()['method'] ?? ''),
                'session' => (string) ($request->header('Mcp-Session-Id')[0] ?? ''),
            ];
        }
        if ($path === '/wp-json/wp-ai-bridge/v1/mcp' && $request->method() === 'POST') {
            $payload = $request->data();
            if (($payload['method'] ?? null) === 'server/discover') {
                if ($this->modernPeer) {
                    self::assertTrue($request->hasHeader('Mcp-Method', 'server/discover'));
                    self::assertTrue($request->hasHeader('MCP-Protocol-Version', '2026-07-28'));

                    return Http::response([
                        'jsonrpc' => '2.0', 'id' => $payload['id'],
                        'result' => [
                            'resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0,
                            'supportedVersions' => ['2026-07-28', '2025-11-25'],
                            'capabilities' => ['tools' => (object) []],
                        ],
                    ], 200, ['Content-Type' => 'application/json']);
                }

                return Http::response([
                    'jsonrpc' => '2.0', 'id' => $payload['id'],
                    'error' => ['code' => -32600, 'message' => 'Invalid Request: Missing Mcp-Session-Id header'],
                ], 400, ['Content-Type' => 'application/json']);
            }
            if (($payload['method'] ?? null) === 'notifications/initialized') {
                return Http::response('', 202);
            }
            if (($payload['method'] ?? null) === 'initialize') {
                $this->rebindFixture('initialize', $host);

                return Http::response([
                    'jsonrpc' => '2.0',
                    'id' => 1,
                    'result' => ['protocolVersion' => '2025-11-25', 'capabilities' => (object) [], 'serverInfo' => ['name' => 'fixture', 'version' => '1']],
                ], 200, ['Mcp-Session-Id' => 'test-session']);
            }
            if (($payload['method'] ?? null) === 'tools/call') {
                $ability = (string) ($payload['params']['arguments']['ability_name'] ?? '');
                if ($this->modernPeer) {
                    self::assertTrue($request->hasHeader('Mcp-Method', 'tools/call'));
                    self::assertTrue($request->hasHeader('Mcp-Name', 'mcp-adapter-execute-ability'));
                    self::assertFalse($request->hasHeader('Mcp-Session-Id'));
                    if ($this->rejectModernCall && $ability === 'demo/write') {
                        return Http::response([
                            'jsonrpc' => '2.0', 'id' => $payload['id'],
                            'error' => ['code' => -32600, 'message' => 'Endpoint changed after dispatch.'],
                        ], 500, ['Content-Type' => 'application/json']);
                    }
                }

                $this->downstream[] = [
                    'host' => $host,
                    'ability' => $ability,
                    'authorization' => $request->header('Authorization')[0] ?? '',
                    'transaction' => DB::transactionLevel(),
                ];
                if ($ability === 'wp-ai-bridge/abilities-read') {
                    $this->rebindFixture('catalog', $host);
                    if ($this->pauseDuringCatalog) {
                        DB::table('targets')->where('target_id', explode('.', $host)[0])
                            ->update(['operations_paused' => true]);
                    }
                    $wanted = (string) ($payload['params']['arguments']['parameters']['name'] ?? 'demo/read');
                    $isDestructive = in_array($wanted, ['demo/destroy', 'wp-ai-bridge/private-transfer'], true);
                    $isReadonly = in_array($wanted, ['demo/read', 'wp-ai-bridge/bridge-info', 'wp-ai-bridge/site-context'], true);

                    $data = ['items' => [[
                        'name' => $wanted,
                        'mcp_type' => 'tool',
                        'bridge_delegation' => 'ability_specific',
                        'annotations' => ['readonly' => $isReadonly, 'destructive' => $isDestructive],
                    ]]];
                } elseif ($this->chatFilePayload !== null && $ability === 'wp-ai-bridge/bridge-info') {
                    $data = ['access_groups' => ['site_read' => true, 'builder_write' => $this->syntheticBuilderWriteEnabled]];
                } elseif ($this->chatFilePayload !== null && $ability === 'wp-ai-bridge/site-context') {
                    $data = ['current_user' => ['id' => 7, 'capabilities' => ['upload_files' => $this->syntheticUploadFilesAllowed]]];
                } elseif ($this->chatFilePayload !== null && $ability === 'wp-ai-bridge/private-transfer') {
                    $parameters = $payload['params']['arguments']['parameters'] ?? [];
                    $data = $this->syntheticTransfer($parameters, $host);
                } elseif ($this->chatFilePayload !== null && $ability === 'wp-ai-bridge/transfer-media-import') {
                    $parameters = $payload['params']['arguments']['parameters'] ?? [];
                    $transferId = $parameters['transfer_id'] ?? null;
                    $lease = is_string($transferId) ? ($this->syntheticLeases[$transferId] ?? null) : null;
                    if (! is_array($lease) || $lease['source_host'] !== $host
                        || isset($this->syntheticCommittedLeases[$transferId])) {
                        return Http::response(['jsonrpc' => '2.0', 'id' => $payload['id'] ?? 2,
                            'result' => ['isError' => true, 'content' => [['type' => 'text', 'text' => 'immutable native claim fence']]]], 200);
                    }
                    // Model an irreversible WordPress Media commit with a stable
                    // per-transfer native fence, even if its response is lost.
                    $this->syntheticImportCalls++;
                    $this->syntheticCommittedLeases[$transferId] = $lease;
                    if ($this->syntheticImportUnknown) {
                        return Http::response(['jsonrpc' => '2.0', 'id' => $payload['id'] ?? 2,
                            'result' => ['isError' => true, 'content' => [['type' => 'text', 'text' => 'unknown native result']]]], 200);
                    }
                    $data = [
                        'transfer_id' => $transferId, 'state' => 'committed',
                        'media_id' => 500 + $this->syntheticImportCalls,
                        'filename' => (string) ($parameters['filename'] ?? ''),
                        'bytes' => strlen($lease['payload']),
                        'sha256' => hash('sha256', $lease['payload']),
                    ];
                } else {
                    $data = ['host' => $host, 'ability' => $ability];
                }

                return Http::response([
                    'jsonrpc' => '2.0',
                    'id' => $payload['id'] ?? 2,
                    'result' => [
                        ...($this->modernPeer ? ['resultType' => 'complete'] : []),
                        'isError' => false,
                        'content' => [],
                        'structuredContent' => ['success' => true, 'data' => $data],
                    ],
                ], 200);
            }
        }
        if ($path === '/wp-json/wp-ai-bridge/v1/mcp' && $request->method() === 'DELETE') {
            return Http::response('', 200);
        }

        return Http::response(['error' => 'missing'], 404);
    }
}
