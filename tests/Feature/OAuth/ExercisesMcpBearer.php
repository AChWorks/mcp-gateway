<?php

namespace Tests\Feature\OAuth;

trait ExercisesMcpBearer
{
    private function exerciseBearer(string $bearer): void
    {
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
        self::assertContains('targets-list', array_column($request('tools/list', [])->assertOk()->json('result.tools'), 'name'));
        $request('tools/call', ['name' => 'targets-list', 'arguments' => (object) []])->assertOk()->assertJsonPath('result.structuredContent.ok', true);
        $request('tools/call', ['name' => 'target-context', 'arguments' => ['target_id' => 'unassigned-target']])->assertOk()->assertJsonPath('result.structuredContent.error.code', 'target_not_found');
        $this->flushHeaders();
    }
}
