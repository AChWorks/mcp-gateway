<?php

declare(strict_types=1);

use App\Application\Targets\TargetTransportBinding;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetAdapter;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetConfig;

function qualifyGenericMcpSeed(string $root, string $mode): array
{
    $adapter = app(GenericMcpTargetAdapter::class);
    $binding = app(TargetTransportBinding::class);
    $records = [];
    foreach (['modern' => 'bearer', 'legacy' => 'none'] as $profile => $auth) {
        $id = 'mixed-generic-'.$profile;
        if ($mode === 'register') {
            $target = $adapter->register([
                'target_id' => $id, 'display_name' => 'Disposable '.$profile.' MCP',
                'mcp_endpoint_url' => 'https://11.22.33.48/'.$profile,
                'mcp_auth_mode' => $auth,
                'mcp_bearer_token' => $auth === 'bearer' ? trim((string) file_get_contents($root.'/secrets/generic-mcp-token')) : null,
            ]);
        } else {
            $target = Target::query()->where('target_id', $id)->sole();
        }
        if ($mode === 'bind' || $mode === 'restore') {
            $previous = GenericMcpTargetConfig::credential($target)?->dispatchFingerprint();
            if (! $binding->change($target, $binding->revision($target), $mode === 'bind' ? 'mixed-native-relay' : null)) {
                throw new RuntimeException('Generic fixture route change failed.');
            }
            $target->refresh();
            if ($previous !== GenericMcpTargetConfig::credential($target)?->dispatchFingerprint()) {
                throw new RuntimeException('Generic route change altered credential identity.');
            }
        }
        $adapter->test($target);
        $records[$profile] = ['target' => $id, 'route' => $target->fresh()->transportKind(),
            'connected' => $target->fresh()->getRawOriginal('connection_state') === 'connected'];
        if (! $records[$profile]['connected']) {
            throw new RuntimeException('Generic connection was not verified.');
        }
    }

    return $records;
}
