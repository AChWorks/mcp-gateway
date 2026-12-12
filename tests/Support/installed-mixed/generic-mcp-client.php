<?php

declare(strict_types=1);

use GuzzleHttp\Client as Http;
use Mcp\Client;
use Mcp\Client\Transport\HttpTransport;

$root = (string) getenv('MIXED_ROOT');
if (PHP_SAPI !== 'cli' || ! str_starts_with(basename($root), 'mcp-gateway-installed-112-')) {
    throw new RuntimeException('Expected the owned installed mixed fixture.');
}
require $root.'/gateway/vendor/autoload.php';
require __DIR__.'/result-presentation.php';
$state = json_decode((string) file_get_contents($root.'/secrets/state.json'), true, 512, JSON_THROW_ON_ERROR);
$mode = $argv[1] ?? '';
if (! in_array($mode, ['direct', 'relay', 'offline', 'recovered'], true)) {
    throw new RuntimeException('Unexpected generic acceptance mode.');
}
$check = static function (bool $condition, string $message): void {
    if (! $condition) {
        throw new RuntimeException($message);
    }
};
$peer = $root.'/peer';
$events = static fn (): array => file($peer.'/events', FILE_IGNORE_NEW_LINES) ?: [];
$callCount = static fn (): int => count(array_filter($events(), static fn (string $line): bool => str_ends_with($line, ' tools/call')));
$client = Client::builder()->setClientInfo('installed-generic-standalone-sdk', '1.0.0')->setMaxRetries(0)
    ->setInitTimeout(8)->setRequestTimeout(30)->build();
$http = new Http(['verify' => $root.'/secrets/tls.crt', 'proxy' => '', 'timeout' => 30, 'http_errors' => false]);
$client->connect(new HttpTransport(endpoint: 'https://11.22.33.45/mcp',
    headers: ['Authorization' => 'Bearer '.$state['owner_token']], httpClient: $http));
$call = static function (string $tool, array $arguments) use ($client): array {
    $result = $client->callTool($tool, $arguments);
    assertGatewayResultPresentation($result);

    return $result->structuredContent ?? [];
};
$report = [];
try {
    $names = array_map(static fn ($tool) => $tool->name, $client->listTools()->tools);
    foreach (['mcp-tools-list', 'mcp-tool-detail', 'mcp-tool-call'] as $name) {
        $check(in_array($name, $names, true), 'Missing public Generic MCP tool.');
    }
    $catalog = $call('targets-list', ['connector_type' => 'generic_mcp', 'limit' => 10]);
    $ids = array_column($catalog['targets'] ?? [], 'target_id');
    $check(in_array('mixed-generic-modern', $ids, true) && in_array('mixed-generic-legacy', $ids, true), 'Generic Targets not discoverable.');
    if ($mode === 'direct') {
        $check($callCount() === 0, 'Connection tests executed a downstream tool.');
    }
    if ($mode !== 'offline' && is_file($peer.'/dynamic')) {
        unlink($peer.'/dynamic');
    }
    foreach (['modern' => '2026-07-28', 'legacy' => '2025-11-25'] as $profile => $version) {
        $target = 'mixed-generic-'.$profile;
        $before = $events();
        if ($mode === 'offline') {
            $unavailable = $call('capabilities-discover', ['view' => 'operations', 'target_id' => $target]);
            $check(($unavailable['ok'] ?? false) && ($unavailable['coverage_complete'] ?? true) === false
                && ($unavailable['items'] ?? null) === [] && $events() === $before,
                'Offline discovery misreported coverage or dispatched via fallback.');
            $result = $call('mcp-tool-call', ['target_id' => $target, 'name' => 'fixture.echo', 'arguments_json' => '{"subject":"offline"}']);
            $check(($result['ok'] ?? null) === false && ($result['outcome'] ?? null) === 'not_executed', 'Offline Relay result did not prove no effect.');
            $check($events() === $before, 'Offline Relay reached the downstream server via fallback.');
            $report[$profile] = ['offline_no_dispatch' => true];

            continue;
        }
        $start = hrtime(true);
        $list = $call('mcp-tools-list', ['target_id' => $target]);
        $check(($list['ok'] ?? false) && ($list['protocol'] ?? '') === $version
            && in_array('fixture.echo', array_column($list['tools'] ?? [], 'name'), true), 'Live peer catalog failed.');
        $detail = $call('mcp-tool-detail', ['target_id' => $target, 'name' => 'fixture.echo']);
        $check(($detail['ok'] ?? false) && ($detail['tool']['inputSchema']['properties']['subject']['type'] ?? '') === 'string', 'Exact tool schema missing.');
        $count = $callCount();
        $summaryStart = hrtime(true);
        $summary = $call('capabilities-discover', ['view' => 'operations', 'target_id' => $target, 'query' => 'fixture.echo', 'limit' => 20]);
        $check(($summary['ok'] ?? false) && array_column($summary['items'] ?? [], 'name') === ['fixture.echo']
            && ! array_key_exists('inputSchema', $summary['items'][0]), 'Progressive live MCP catalog failed.');
        $projected = $call('capability-detail', ['target_id' => $target, 'identity' => $summary['items'][0]['identity']]);
        $check(($projected['ok'] ?? false) && $projected['tool'] === $detail['tool']
            && ($projected['invocation']['tool'] ?? null) === 'mcp-tool-call' && $callCount() === $count,
            'Progressive detail changed schema or executed a downstream tool.');
        $projectionEvidence = ['summary_json_bytes' => strlen(json_encode($summary, JSON_THROW_ON_ERROR)),
            'native_catalog_json_bytes' => strlen(json_encode($list, JSON_THROW_ON_ERROR)),
            'summary_detail_ms' => round((hrtime(true) - $summaryStart) / 1e6, 2), 'exact_native_definition' => true];
        // Ordinary nested application data, within existing parser/resource
        // profiles; compare both SDK views and the exact echoed content.
        $document = ['rows' => [['id' => 7, 'amount' => 1.25, 'labels' => ['alpha', 'beta']]], 'active' => true];
        for ($level = 0; $level < 24; $level++) {
            $document = ['level' => $level, 'child' => $document];
        }
        $arguments = json_encode(['subject' => 'hello', 'document' => $document], JSON_THROW_ON_ERROR);
        $result = $call('mcp-tool-call', ['target_id' => $target, 'name' => 'fixture.echo', 'arguments_json' => $arguments]);
        $check(($result['ok'] ?? false) && ($result['projection']['complete'] ?? false)
            && ($result['result']['structuredContent']['subject'] ?? null) === 'hello'
            && ($result['result']['structuredContent']['profile'] ?? null) === $profile
            && ($result['result']['structuredContent']['document'] ?? null) === $document, 'Registered peer invocation or nested data round trip failed.');
        $check($callCount() === $count + 1, 'The peer call was not executed exactly once.');
        $report[$profile] = ['protocol' => $version, 'calls' => 1, 'nested_document_layers' => 24,
            'nested_arguments_bytes' => strlen($arguments), 'nested_document_sha256' => hash('sha256', json_encode($document, JSON_THROW_ON_ERROR)),
            'catalog_detail_call_ms' => round((hrtime(true) - $start) / 1e6, 2), 'discovery' => $projectionEvidence];
    }
    if ($mode === 'direct') {
        $beforeEvents = $events();
        $beforeCalls = $callCount();
        $index = $call('capabilities-discover', ['view' => 'index']);
        $inventory = $call('capabilities-discover', ['view' => 'targets', 'limit' => 100]);
        $check(($index['ok'] ?? false) && ($inventory['ok'] ?? false)
            && ($inventory['next_cursor'] ?? null) === null && $events() === $beforeEvents, 'Local discovery contacted an actual peer.');
        $profiles = array_column($index['profiles'], 'id', 'name');
        $groups = array_column($index['groups'], 'id', 'name');
        $profileId = $profiles['Mixed discovery selected'] ?? null;
        $groupId = $groups['Mixed discovery legacy'] ?? null;
        $check(is_string($profileId) && is_string($groupId), 'Installed selected profile/group not discoverable.');
        $walk = static function (array $args) use ($call, $check, $events): array {
            $cursor = null;
            $items = [];
            $coverage = [];
            do {
                $before = $events();
                $page = $call('capabilities-discover', [...$args, ...($cursor === null ? [] : ['cursor' => $cursor])]);
                $check($page['ok'] ?? false, 'Cross-Target operation page failed.');
                foreach ($page['coverage'] as $examined) {
                    if ($examined['target_id'] === 'mixed-generic-middle') {
                        $check($examined['status'] === 'target_paused' && ! $examined['page_complete']
                            && $page['items'] === [] && $events() === $before, 'Paused catalog contacted actual peer or claimed complete.');
                    }
                    $coverage[] = $examined['target_id'];
                }
                array_push($items, ...$page['items']);
                $cursor = $page['next_cursor'];
            } while ($cursor !== null);
            $check($page['traversal_complete'], 'Cross-Target continuation did not terminate truthfully.');

            return ['items' => $items, 'targets' => array_values(array_unique($coverage)), 'complete' => $page['coverage_complete']];
        };
        $query = ['view' => 'operations', 'query' => 'fixture.echo', 'limit' => 100];
        $all = $walk($query);
        $expected = ['mixed-generic-legacy', 'mixed-generic-modern'];
        $check($all['targets'] === array_column($inventory['targets'], 'target_id')
            && array_column($all['items'], 'target_id') === $expected
            && $all['complete'] === false, 'All accessible traversal skipped a Target or lost earlier incomplete coverage.');
        $selected = $walk([...$query, 'profile_id' => $profileId]);
        $check($selected['targets'] === $expected && $selected['items'] === $all['items']
            && $selected['complete'], 'Selected profile broadened scope or lost a matching capability.');
        $group = $walk([...$query, 'group_id' => $groupId]);
        $check($group['targets'] === [$expected[0]] && $group['items'] === [$all['items'][0]] && $group['complete'], 'Group-only traversal escaped selection.');
        foreach ($selected['items'] as $item) {
            $detail = $call('capability-detail', ['target_id' => $item['target_id'], 'identity' => $item['identity']]);
            $native = $call('mcp-tool-detail', ['target_id' => $item['target_id'], 'name' => $item['name']]);
            $check(($detail['ok'] ?? false) && $detail['tool'] === $native['tool'], 'Cross-Target selected identity did not resolve to native definition.');
        }

        // Actual authenticated operator has visibility of the Legacy Target
        // but retains the existing Inspect denial; no peer dispatch is allowed.
        $operator = Client::builder()->setClientInfo('installed-discovery-inspect-denied', '1')->setMaxRetries(0)
            ->setInitTimeout(8)->setRequestTimeout(30)->build();
        try {
            $operator->connect(new HttpTransport(endpoint: 'https://11.22.33.45/mcp',
                headers: ['Authorization' => 'Bearer '.$state['operator_token']], httpClient: $http));
            $operatorCall = static fn (string $tool, array $arguments): array => $operator->callTool($tool, $arguments)->structuredContent ?? [];
            $before = $events();
            $visible = $operatorCall('targets-list', ['connector_type' => 'generic_mcp']);
            $hidden = $operatorCall('capabilities-discover', ['view' => 'operations', 'connector_type' => 'generic_mcp', 'query' => 'fixture.echo']);
            $denied = $operatorCall('capability-detail', ['target_id' => $expected[0], 'identity' => $selected['items'][0]['identity']]);
            $check(($visible['ok'] ?? false) && array_column($visible['targets'], 'target_id') === [$expected[0]]
                && ($hidden['ok'] ?? false) && $hidden['items'] === [] && $hidden['coverage'] === []
                && ($denied['error'] ?? null) === 'target_not_found' && $events() === $before, 'Inspect-denied actual client leaked metadata or dispatched.');
        } finally {
            $operator->disconnect();
        }
        $check($callCount() === $beforeCalls, 'Cross-Target discovery executed a Generic MCP tool.');
        $report['cross_target_discovery'] = ['all_targets' => $all['targets'], 'selected_targets' => $selected['targets'],
            'group_targets' => $group['targets'], 'all_complete' => $all['complete'], 'selected_complete' => $selected['complete'],
            'inspect_denial_no_dispatch' => true, 'exact_native_detail' => true, 'executed' => false];

        // Real independent SDK pages in both eras, not a Gateway mock.
        // Keep the existing fixture lifecycle and do not execute a scale tool.
        file_put_contents($peer.'/discovery-scale', 'enabled', LOCK_EX);
        try {
            foreach (['modern', 'legacy'] as $profile) {
                $target = 'mixed-generic-'.$profile;
                $expected = array_map(static fn (int $i): string => sprintf('fixture.scale.%03d', $i), range(0, 99));
                $beforeCalls = $callCount();
                $narrow = $call('mcp-tools-list', ['target_id' => $target, 'search' => $expected[0]]);
                $empty = $call('mcp-tools-list', ['target_id' => $target, 'search' => 'fixture.no-matching-tool']);
                $check(($narrow['ok'] ?? false) && ($narrow['projection']['complete'] ?? false)
                    && array_column($narrow['tools'], 'name') === [$expected[0]]
                    && ($empty['ok'] ?? false) && ($empty['projection']['complete'] ?? false) && $empty['tools'] === []
                    && ($narrow['page_complete'] ?? false) && ($empty['page_complete'] ?? false)
                    && ($narrow['has_more'] ?? false) && ($empty['has_more'] ?? false)
                    && ($narrow['cursor_available'] ?? false) && ($empty['cursor_available'] ?? false)
                    && is_string($narrow['next_cursor']) && is_string($empty['next_cursor']),
                    'Selective/empty native SDK search lost page evidence or selected data.');
                $nativeNames = [];
                $nativeBytes = 0;
                $nativeRequests = 0;
                $nativeStarted = hrtime(true);
                $cursor = null;
                do {
                    $args = ['target_id' => $target, 'search' => 'fixture.scale'];
                    if ($cursor !== null) {
                        $args['cursor'] = $cursor;
                    }
                    $native = $call('mcp-tools-list', $args);
                    $check(($native['ok'] ?? false) && ($native['projection']['complete'] ?? false), 'Native synthetic SDK page failed.');
                    $nativeBytes += strlen(json_encode($native, JSON_THROW_ON_ERROR));
                    $nativeRequests++;
                    array_push($nativeNames, ...array_column($native['tools'], 'name'));
                    $cursor = $native['next_cursor'];
                } while ($cursor !== null);
                $check($nativeNames === $expected, 'Native SDK pagination lost or repeated an operation.');
                $nativeDetail = $call('mcp-tool-detail', ['target_id' => $target, 'name' => $expected[99]]);
                $check($nativeDetail['ok'] ?? false, 'Native last-page detail failed.');
                $nativeBytes += strlen(json_encode($nativeDetail, JSON_THROW_ON_ERROR));
                $nativeMs = (hrtime(true) - $nativeStarted) / 1e6;

                $seen = [];
                $summaryBytes = 0;
                $summaryRequests = 0;
                $summaryStarted = hrtime(true);
                $cursor = null;
                $identity = null;
                do {
                    $args = ['view' => 'operations', 'target_id' => $target, 'query' => 'fixture.scale', 'limit' => 20];
                    if ($cursor !== null) {
                        $args['cursor'] = $cursor;
                    }
                    $page = $call('capabilities-discover', $args);
                    $check(($page['ok'] ?? false) && ($page['coverage'][0]['page_complete'] ?? false), 'Progressive SDK page failed.');
                    $summaryBytes += strlen(json_encode($page, JSON_THROW_ON_ERROR));
                    $summaryRequests++;
                    foreach ($page['items'] as $item) {
                        $seen[] = $item['name'];
                        $check(! array_key_exists('inputSchema', $item), 'Full schema leaked into compact summary.');
                        if ($item['name'] === $expected[99]) {
                            $identity = $item['identity'];
                        }
                    }
                    $cursor = $page['next_cursor'];
                } while ($cursor !== null);
                $check($seen === $expected && $page['coverage_complete'] && $identity !== null, 'Progressive SDK pagination lost/repeated an operation or misreported coverage.');
                $exact = $call('capability-detail', ['target_id' => $target, 'identity' => $identity]);
                $check(($exact['ok'] ?? false) && $exact['tool'] === $nativeDetail['tool']
                    && $callCount() === $beforeCalls, 'Synthetic exact detail differs or discovery executed a tool.');
                $summaryBytes += strlen(json_encode($exact, JSON_THROW_ON_ERROR));
                $report[$profile]['synthetic_scale'] = [
                    'operation_count' => 100, 'native_gateway_requests' => $nativeRequests + 1,
                    'discovery_gateway_requests' => $summaryRequests + 1, 'native_json_bytes' => $nativeBytes,
                    'discovery_json_bytes' => $summaryBytes, 'native_ms' => round($nativeMs, 2),
                    'discovery_ms' => round((hrtime(true) - $summaryStarted) / 1e6, 2),
                    'exact_order_and_detail' => true, 'selective_and_empty_page_search' => true, 'executed' => false,
                ];
            }
        } finally {
            unlink($peer.'/discovery-scale');
        }
    }
    if ($mode !== 'offline') {
        file_put_contents($peer.'/dynamic', 'enabled', LOCK_EX);
        foreach (['modern', 'legacy'] as $profile) {
            $target = 'mixed-generic-'.$profile;
            $list = $call('mcp-tools-list', ['target_id' => $target, 'search' => 'fixture.dynamic']);
            $check(($list['ok'] ?? false) && array_column($list['tools'] ?? [], 'name') === ['fixture.dynamic'], 'Changed live catalog not discoverable.');
            $result = $call('mcp-tool-call', ['target_id' => $target, 'name' => 'fixture.dynamic']);
            $check(($result['ok'] ?? false) && ($result['result']['structuredContent']['dynamic'] ?? null) === true, 'New tool was not usable without Gateway change.');
            $report[$profile]['dynamic'] = true;
        }
        unlink($peer.'/dynamic');
        $count = $callCount();
        $removed = $call('mcp-tool-call', ['target_id' => 'mixed-generic-modern', 'name' => 'fixture.dynamic']);
        $check(($removed['ok'] ?? null) === false && ($removed['error'] ?? '') === 'tool_not_found'
            && $callCount() === $count, 'Removed tool was dispatched.');
        $check((glob($peer.'/sessions/*') ?: []) === [], 'Downstream Legacy sessions leaked.');
    }
} finally {
    $client->disconnect();
}
echo json_encode(['mode' => $mode, 'peers' => $report, 'legacy_sessions_cleaned' => (glob($peer.'/sessions/*') ?: []) === []], JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT)."\n";
