<?php

namespace Tests\Feature\Mcp;

use App\Application\Access\UserAccessManager;
use App\Application\Targets\GenericMcpOperations;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetAdapter;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetConfig;
use App\Infrastructure\Http\DnsResolver;
use App\Models\User;
use GuzzleHttp\Psr7\ServerRequest;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request;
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

    private function register(string $mode = 'bearer'): Target
    {
        return app(GenericMcpTargetAdapter::class)->register([
            'target_id' => 'mcp-demo',
            'display_name' => 'MCP demo',
            'mcp_endpoint_url' => 'https://peer.example.test/mcp/',
            'mcp_auth_mode' => $mode,
            'mcp_bearer_token' => $mode === 'bearer' ? 'fixture-secret-one' : null,
        ]);
    }

    public function test_live_catalog_and_exact_call_preserve_json_and_credential_boundary(): void
    {
        $owner = $this->owner();
        $target = $this->register();
        $adapter = app(GenericMcpTargetAdapter::class);
        $operations = app(GenericMcpOperations::class);
        $calls = 0;
        $secondPage = false;
        Http::fake(function (Request $request) use (&$calls, &$secondPage) {
            self::assertSame('https://peer.example.test/mcp/', $request->url());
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
        self::assertTrue($list['has_more']);
        self::assertFalse($list['catalog_complete']);
        $detail = $operations->detail($owner, 'mcp-demo', 'new.echo');
        self::assertTrue($detail['ok'], json_encode($detail));
        self::assertTrue($secondPage);
        $result = $operations->execute($owner, 'mcp-demo', 'new.echo', '{"object":{},"array":[],"nested":{"flag":false}}');
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame('completed', $result['outcome']);
        self::assertSame('{"object":{},"array":[],"echo":"[redacted]"}', json_encode($result['result']->structuredContent));
        self::assertSame(1, $calls);
        $adapter->disconnect($target);
        self::assertNull(GenericMcpTargetConfig::credential($target));
        $result = $operations->execute($owner, 'mcp-demo', 'new.echo');
        self::assertSame('not_executed', $result['outcome']);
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
            ->addTool(handler: static function (string $subject) use (&$calls): array {
                $calls++;

                return ['subject' => $subject];
            }, name: 'fixture.inspect', description: 'Fixture tool', inputSchema: [
                'type' => 'object', 'properties' => ['subject' => ['type' => 'string', 'x-mcp-header' => 'Subject']],
                'required' => ['subject'],
            ], outputSchema: ['type' => 'object', 'properties' => ['subject' => ['type' => 'string']]]);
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
        $result = $operations->execute($owner, 'mcp-demo', 'fixture.inspect', '{"subject":"hello"}');
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame(1, $calls);
        self::assertSame($legacy ? '2025-11-25' : '2026-07-28', $result['protocol']);
        self::assertSame('hello', $result['result']->structuredContent->subject);
        self::assertSame($legacy ? 3 : 0, $deletes);
    }

    public function test_credential_replacement_between_live_catalog_and_call_fences_old_effect(): void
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
        $rejected = $operations->execute($owner, 'mcp-demo', 'fixture.write');
        self::assertSame('not_executed', $rejected['outcome']);
        self::assertSame('target_changed', $rejected['error']);
        self::assertSame(0, $calls);
        self::assertSame('disconnected', $target->fresh()->getRawOriginal('connection_state'));
        $adapter->test($target->fresh());
        self::assertTrue($operations->execute($owner, 'mcp-demo', 'fixture.write')['ok']);
        self::assertSame(1, $calls);
    }

    public function test_uncertain_effect_is_not_replayed_and_is_not_reported_as_a_safe_retry(): void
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
        $result = app(GenericMcpOperations::class)->execute($owner, 'mcp-demo', 'fixture.write');
        self::assertFalse($result['ok']);
        self::assertSame('unknown', $result['outcome']);
        self::assertSame('network_failure', $result['error']);
        self::assertFalse($result['retry_safe']);
        self::assertSame(1, $calls);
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
