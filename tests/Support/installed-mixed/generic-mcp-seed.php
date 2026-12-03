<?php

declare(strict_types=1);

use App\Application\Discovery\DiscoveryProfiles;
use App\Application\Targets\TargetTransportBinding;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\DiscoveryProfile;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetGroup;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetAdapter;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetConfig;
use App\Models\User;
use Illuminate\Support\Facades\DB;

function qualifyGenericMcpSeed(string $root, string $mode): array
{
    $adapter = app(GenericMcpTargetAdapter::class);
    $binding = app(TargetTransportBinding::class);
    $records = [];
    if ($mode === 'discovery-cleanup') {
        $state = json_decode((string) file_get_contents($root.'/secrets/state.json'), true, 512, JSON_THROW_ON_ERROR);
        $owner = User::query()->findOrFail($state['owner_id']);
        $profile = DiscoveryProfile::query()->where('owner_user_id', $owner->id)->where('name', 'Mixed discovery selected')->sole();
        app(DiscoveryProfiles::class)->remove($owner, $profile->id, $profile->revision);
        TargetGroup::query()->where('name', 'Mixed discovery legacy')->sole()->delete();
        Target::query()->where('target_id', 'mixed-generic-middle')->sole()->delete();
        // This fixture grants only temporary visibility to the previously
        // default-denied operator. Its existing Inspect denial is retained.
        $legacy = Target::query()->where('target_id', 'mixed-generic-legacy')->sole();
        DB::table('user_target_access')->where('user_id', $state['operator_id'])
            ->where('target_record_id', $legacy->id)->delete();

        return ['discovery_fixture_removed' => true];
    }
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

    if ($mode === 'register') {
        // The existing namespace owns these temporary qualification records.
        // A paused catalog between real peers must not cause a peer request.
        $middle = $adapter->register(['target_id' => 'mixed-generic-middle', 'display_name' => 'Disposable paused catalog',
            'mcp_endpoint_url' => 'https://11.22.33.48/legacy', 'mcp_auth_mode' => 'none']);
        $middle->forceFill(['operations_paused' => true])->save();
        $state = json_decode((string) file_get_contents($root.'/secrets/state.json'), true, 512, JSON_THROW_ON_ERROR);
        $owner = User::query()->findOrFail($state['owner_id']);
        $legacy = Target::query()->where('target_id', 'mixed-generic-legacy')->sole();
        $modern = Target::query()->where('target_id', 'mixed-generic-modern')->sole();
        $group = TargetGroup::query()->create(['name' => 'Mixed discovery legacy']);
        $group->targets()->attach($legacy->id);
        $profile = app(DiscoveryProfiles::class)->save($owner, ['name' => 'Mixed discovery selected', 'scope_mode' => 'selected',
            'groups' => [$group->id], 'targets' => [$modern->id]]);
        if (! DB::table('user_permission_denials')->where('user_id', $state['operator_id'])
            ->where('permission', GatewayPermission::GenericMcpInspect->value)->exists()) {
            throw new RuntimeException('Expected the existing unreviewed Generic MCP Inspect denial.');
        }
        DB::table('user_target_access')->insert(['user_id' => $state['operator_id'], 'target_record_id' => $legacy->id, 'allowed' => true]);
        $records['discovery'] = ['profile_id' => $profile->id, 'group_id' => $group->id, 'paused_target' => $middle->target_id];
    }

    return $records;
}
