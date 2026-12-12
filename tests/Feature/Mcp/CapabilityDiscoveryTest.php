<?php

namespace Tests\Feature\Mcp;

use App\Application\Discovery\CapabilityDiscovery;
use App\Application\Discovery\DiscoveryProfiles;
use App\Application\Operations\OperationalSettings;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\DiscoveryProfile;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetGroup;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetAdapter;
use App\Infrastructure\Http\DnsResolver;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

final class CapabilityDiscoveryTest extends TestCase
{
    use RefreshDatabase;

    private function user(string $email, string $role = 'owner'): User
    {
        return User::query()->create(['name' => $email, 'email' => $email, 'password' => 'Fixture-only-password-123!', 'role' => $role, 'target_scope_mode' => 'all', 'access_enabled' => true, 'ai_access_enabled' => true]);
    }

    private function target(string $name): Target
    {
        return Target::query()->create(['target_id' => $name, 'display_name' => $name, 'connector_type' => 'ssh_direct', 'connection_state' => 'disconnected']);
    }

    public function test_local_views_native_ssh_and_profile_scoping_never_scan_remote_hosts(): void
    {
        Http::preventStrayRequests();
        $owner = $this->user('owner@example.test');
        $other = $this->user('other@example.test', 'operator');
        $first = $this->target('alpha');
        $this->target('beta');
        $discovery = app(CapabilityDiscovery::class);
        $profiles = app(DiscoveryProfiles::class);

        $index = $discovery->discover($owner);
        self::assertTrue($index['ok'], json_encode($index));
        $page = $discovery->discover($owner, 'targets', limit: 1);
        self::assertSame(['alpha'], array_column($page['targets'], 'target_id'));
        self::assertNotNull($page['next_cursor']);
        self::assertSame('cursor_restart_required', $discovery->discover($other, 'targets', cursor: $page['next_cursor'], limit: 1)['error']);
        self::assertSame(['beta'], array_column($discovery->discover($owner, 'targets', cursor: $page['next_cursor'], limit: 1)['targets'], 'target_id'));

        $profile = $profiles->save($owner, ['name' => 'Personal', 'scope_mode' => 'selected', 'targets' => [$first->id]]);
        self::assertSame(['alpha'], array_column($discovery->discover($owner, 'targets', profileId: $profile->id)['targets'], 'target_id'));
        self::assertSame('profile_unavailable', $discovery->discover($other, 'targets', profileId: $profile->id)['error']);
        $profiles->changeMembers($owner, $profile->id, $profile->revision, 'targets', 'clear', []);
        self::assertSame([], $discovery->discover($owner, 'targets', profileId: $profile->id)['targets']);
        self::assertCount(2, $discovery->discover($owner, 'targets')['targets']);

        $shared = $profiles->save($owner, ['name' => 'Workspace', 'kind' => 'workspace', 'scope_mode' => 'all', 'audience_mode' => 'selected']);
        self::assertSame('profile_unavailable', $discovery->discover($other, 'targets', profileId: $shared->id)['error']);
        $profiles->changeMembers($owner, $shared->id, $shared->revision, 'audience', 'add', [(string) $other->id]);
        self::assertTrue($discovery->discover($other, 'targets', profileId: $shared->id)['ok']);

        $operations = $discovery->discover($owner, 'operations', targetId: 'alpha');
        self::assertTrue($operations['ok'], json_encode($operations));
        self::assertContains('ssh-command-run', array_column($operations['items'], 'name'));
        $detail = $discovery->detail($owner, 'alpha', ['kind' => 'ssh', 'name' => 'ssh-command-run']);
        self::assertTrue($detail['ok'], json_encode($detail));
        self::assertSame('ssh-command-run', $detail['tool']['name']);
        self::assertSame('not_evaluated', $detail['execution_permission']);
        self::assertSame('target_not_found', $discovery->discover($owner, 'operations', targetId: 'missing')['error']);
        Http::assertNothingSent();
    }

    public function test_ssh_operator_discovery_matches_native_unit_capacity_and_current_journal_window(): void
    {
        Http::preventStrayRequests();
        $owner = $this->user('native-unit@example.test');
        $target = $this->target('native-unit-fixture');
        $discovery = app(CapabilityDiscovery::class);
        foreach (['ssh-system-inspect', 'ssh-logs-query', 'ssh-change-verify'] as $name) {
            $detail = $discovery->detail($owner, $target->target_id, ['kind' => 'ssh', 'name' => $name]);
            self::assertTrue($detail['ok']);
            self::assertSame(255, $detail['tool']['inputSchema']['properties']['service']['maxLength']);
        }
        $detail = $discovery->detail($owner, $target->target_id, ['kind' => 'ssh', 'name' => 'ssh-logs-query']);
        $lines = $detail['tool']['inputSchema']['properties']['lines'];
        self::assertSame(256, $lines['maximum']);
        self::assertStringContainsString('16384', $lines['description'] ?? '');

        DB::table('operational_settings')->where('id', 1)->update(['ssh_command_stdout_kib' => 512]);
        $this->app->forgetInstance(OperationalSettings::class);
        $detail = app(CapabilityDiscovery::class)->detail($owner, $target->target_id, ['kind' => 'ssh', 'name' => 'ssh-logs-query']);
        $lines = $detail['tool']['inputSchema']['properties']['lines'];
        self::assertSame(8192, $lines['maximum']);
        self::assertStringContainsString('524288', $lines['description']);
        Http::assertNothingSent();
    }

    public function test_connector_filtered_discovery_does_not_check_unrelated_provider_permissions(): void
    {
        Http::preventStrayRequests();
        $operator = $this->user('filtered@example.test', 'operator');
        $ssh = $this->target('ssh');
        $generic = Target::query()->create(['target_id' => 'generic', 'display_name' => 'Generic', 'connector_type' => 'generic_mcp', 'connection_state' => 'disconnected']);
        $discovery = app(CapabilityDiscovery::class);

        DB::flushQueryLog();
        DB::enableQueryLog();
        try {
            $page = $discovery->discover($operator, 'targets', connector: 'generic_mcp');
            $queries = DB::getQueryLog();
        } finally {
            DB::disableQueryLog();
            DB::flushQueryLog();
        }
        self::assertTrue($page['ok']);
        self::assertSame(['generic'], array_column($page['targets'], 'target_id'));
        $permissionReads = array_values(array_filter($queries, static fn (array $query): bool => str_contains($query['query'], 'user_permission_denials')));
        foreach ($permissionReads as $query) {
            self::assertNotContains(GatewayPermission::WordpressAbilitiesInspect->value, $query['bindings']);
            self::assertNotContains(GatewayPermission::ArvanApiInspect->value, $query['bindings']);
            self::assertNotContains(GatewayPermission::RestApiInspect->value, $query['bindings']);
        }

        DB::table('user_target_permission_denials')->insert(['user_id' => $operator->id, 'target_record_id' => $generic->id, 'permission' => GatewayPermission::GenericMcpInspect->value]);
        self::assertSame([], $discovery->discover($operator, 'targets', connector: 'generic_mcp')['targets']);
        self::assertSame([$ssh->target_id], array_column($discovery->discover($operator, 'targets')['targets'], 'target_id'));
        Http::assertNothingSent();
    }

    public function test_group_and_direct_denials_and_changed_profile_continuations_do_not_expand_scope(): void
    {
        Http::preventStrayRequests();
        $owner = $this->user('owner@example.test');
        $operator = $this->user('operator@example.test', 'operator');
        $alpha = $this->target('alpha');
        $beta = $this->target('beta');
        $group = TargetGroup::query()->create(['name' => 'Discovery group']);
        DB::table('target_group_users')->insert(['target_group_id' => $group->id, 'user_id' => $operator->id, 'created_at' => now(), 'updated_at' => now()]);
        DB::table('target_group_targets')->insert(['target_group_id' => $group->id, 'target_record_id' => $alpha->id, 'created_at' => now(), 'updated_at' => now()]);
        $profiles = app(DiscoveryProfiles::class);
        $discovery = app(CapabilityDiscovery::class);
        $shared = $profiles->save($owner, ['name' => 'Group and Target', 'kind' => 'workspace', 'scope_mode' => 'selected', 'groups' => [$group->id], 'targets' => [$beta->id]]);
        $first = $discovery->discover($operator, 'targets', profileId: $shared->id, limit: 1);
        self::assertSame(['alpha'], array_column($first['targets'], 'target_id'));
        self::assertNotNull($first['next_cursor']);
        $profiles->changeMembers($owner, $shared->id, $shared->revision, 'groups', 'clear', []);
        self::assertSame('cursor_restart_required', $discovery->discover($operator, 'targets', profileId: $shared->id, cursor: $first['next_cursor'], limit: 1)['error']);
        self::assertSame(['beta'], array_column($discovery->discover($operator, 'targets', profileId: $shared->id)['targets'], 'target_id'));
        $profiles->changeMembers($owner, $shared->id, $shared->fresh()->revision, 'groups', 'add', [$group->id]);
        self::assertSame(['alpha', 'beta'], array_column($discovery->discover($operator, 'targets', profileId: $shared->id)['targets'], 'target_id'));
        self::assertTrue($discovery->detail($operator, 'alpha', ['kind' => 'ssh', 'name' => 'ssh-command-run'])['ok']);
        DB::table('target_group_permission_denials')->insert(['target_group_id' => $group->id, 'permission' => GatewayPermission::TargetsView->value, 'created_at' => now(), 'updated_at' => now()]);
        DB::table('user_target_permission_denials')->insert(['user_id' => $operator->id, 'target_record_id' => $beta->id, 'permission' => GatewayPermission::TargetsView->value]);
        self::assertSame([], $discovery->discover($operator, 'targets')['targets']);
        self::assertSame([], $discovery->discover($operator, 'targets', profileId: $shared->id)['targets']);
        self::assertSame('target_not_found', $discovery->detail($operator, 'alpha', ['kind' => 'ssh', 'name' => 'ssh-command-run'])['error']);
        self::assertSame('target_not_found', $discovery->detail($operator, 'beta', ['kind' => 'ssh', 'name' => 'ssh-command-run'])['error']);
        self::assertSame('cursor_restart_required', $discovery->discover($owner, 'targets', cursor: 'invalid-cursor', limit: 1)['error']);
        Http::assertNothingSent();
    }

    public function test_generic_catalog_traverses_empty_matches_and_splits_large_pages_with_exact_detail(): void
    {
        $owner = $this->user('owner@example.test');
        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return ['1.1.1.1'];
            }
        });
        Http::preventStrayRequests();
        $adapter = app(GenericMcpTargetAdapter::class);
        $target = $adapter->register(['target_id' => 'generic', 'display_name' => 'Generic', 'mcp_endpoint_url' => 'https://peer.example.test/mcp/', 'mcp_auth_mode' => 'bearer', 'mcp_bearer_token' => 'fixture-secret-one']);
        $changed = false;
        $loop = false;
        $incomplete = false;
        Http::fake(function (Request $request) use (&$changed, &$loop, &$incomplete) {
            self::assertTrue($request->hasHeader('Authorization', 'Bearer fixture-secret-one'));
            $wire = json_decode($request->body());
            $tools = array_map(static fn ($name) => ['name' => $name, 'inputSchema' => ['type' => 'object', 'properties' => (object) []]], ['match.one', 'match.two', $changed ? 'match.changed' : 'match.three']);
            $result = match ($wire->method) {
                'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => []]],
                'tools/list' => ($wire->params->cursor ?? null) === 'second'
                    ? ['tools' => $tools, ...($loop ? ['nextCursor' => 'second'] : [])]
                    : ['tools' => [['name' => 'unrelated', ...($incomplete ? [] : ['inputSchema' => ['type' => 'object']])]], 'nextCursor' => 'second'],
                default => throw new \LogicException('Discovery must never execute: '.$wire->method),
            };

            return Http::response(json_encode(['jsonrpc' => '2.0', 'id' => $wire->id, 'result' => ['resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result]], JSON_THROW_ON_ERROR), 200, ['Content-Type' => 'application/json']);
        });
        $adapter->test($target);
        $discovery = app(CapabilityDiscovery::class);
        $first = $discovery->discover($owner, 'operations', 'match', 'generic', limit: 2);
        self::assertTrue($first['ok'], json_encode($first));
        self::assertSame([], $first['items']);
        self::assertNotNull($first['next_cursor']);
        self::assertFalse($first['traversal_complete']);
        $second = $discovery->discover($owner, 'operations', 'match', 'generic', cursor: $first['next_cursor'], limit: 2);
        self::assertSame(['match.one', 'match.two'], array_column($second['items'], 'name'));
        self::assertArrayNotHasKey('inputSchema', $second['items'][0]);
        self::assertNotNull($second['next_cursor']);
        $third = $discovery->discover($owner, 'operations', 'match', 'generic', cursor: $second['next_cursor'], limit: 2);
        self::assertSame(['match.three'], array_column($third['items'], 'name'));
        self::assertTrue($third['coverage_complete']);
        $exact = $discovery->detail($owner, 'generic', $third['items'][0]['identity']);
        self::assertTrue($exact['ok'], json_encode($exact));
        self::assertSame('match.three', $exact['tool']->name);
        self::assertSame('mcp-tool-call', $exact['invocation']['tool']);
        $incomplete = true;
        $partial = $discovery->discover($owner, 'operations', 'match', 'generic', limit: 2);
        self::assertFalse($partial['coverage'][0]['page_complete']);
        $partial = $discovery->discover($owner, 'operations', 'match', 'generic', cursor: $partial['next_cursor'], limit: 2);
        $partial = $discovery->discover($owner, 'operations', 'match', 'generic', cursor: $partial['next_cursor'], limit: 2);
        self::assertTrue($partial['coverage'][0]['page_complete']);
        self::assertFalse($partial['coverage'][0]['target_range_complete']);
        self::assertFalse($partial['coverage_complete']);
        $incomplete = false;
        $changed = true;
        self::assertSame('cursor_restart_required', $discovery->discover($owner, 'operations', 'match', 'generic', cursor: $second['next_cursor'], limit: 2)['error']);
        self::assertSame('cursor_restart_required', $discovery->discover($owner, 'operations', 'other', 'generic', cursor: $first['next_cursor'], limit: 2)['error']);
        $changed = false;
        $loop = true;
        $cycle = $discovery->discover($owner, 'operations', 'match', 'generic', cursor: $first['next_cursor'], limit: 2);
        $last = $discovery->discover($owner, 'operations', 'match', 'generic', cursor: $cycle['next_cursor'], limit: 2);
        self::assertSame('catalog_cursor_cycle', $last['coverage'][0]['status']);
        self::assertFalse($last['coverage_complete']);
        self::assertNull($last['next_cursor']);
        $target->forceFill(['operations_paused' => true])->save();
        self::assertSame('cursor_restart_required', $discovery->discover($owner, 'operations', 'match', 'generic', cursor: $first['next_cursor'], limit: 2)['error']);
    }

    public function test_cross_target_operation_traversal_keeps_live_scope_and_earlier_partial_coverage(): void
    {
        $actor = $this->user('operator@example.test', 'operator');
        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return ['1.1.1.1'];
            }
        });
        Http::preventStrayRequests();
        $adapter = app(GenericMcpTargetAdapter::class);
        $targets = [];
        $calls = [];
        Http::fake(function (Request $request) use (&$calls) {
            $host = (string) parse_url($request->url(), PHP_URL_HOST);
            $wire = json_decode($request->body());
            $calls[] = [$host, $wire->method];
            $names = match ($host) {
                'alpha-peer.example.test' => ['needle.alpha.one', 'needle.alpha.two'],
                'gamma-empty.example.test' => ['unrelated'],
                'omega-peer.example.test' => ['needle.omega'],
                default => ['needle.not-authorized'],
            };
            $result = match ($wire->method) {
                'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => (object) []]],
                'tools/list' => ['tools' => array_map(static fn ($name) => ['name' => $name, 'inputSchema' => ['type' => 'object']], $names)],
                default => throw new \LogicException('Unexpected discovery execution: '.$wire->method),
            };

            return Http::response(['jsonrpc' => '2.0', 'id' => $wire->id, 'result' => ['resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result]]);
        });
        foreach (['alpha-peer', 'beta-paused', 'delta-denied', 'gamma-empty', 'omega-peer'] as $id) {
            $targets[$id] = $adapter->register(['target_id' => $id, 'display_name' => $id,
                'mcp_endpoint_url' => 'https://'.$id.'.example.test/mcp/', 'mcp_auth_mode' => 'none']);
            $adapter->test($targets[$id]);
        }
        $calls = [];
        $targets['beta-paused']->forceFill(['operations_paused' => true])->save();
        $deny = static function (Target $target) use ($actor): void {
            DB::table('user_target_permission_denials')->insert([
                'user_id' => $actor->id, 'target_record_id' => $target->id, 'permission' => GatewayPermission::GenericMcpInspect->value,
            ]);
        };
        $deny($targets['delta-denied']);
        $group = TargetGroup::query()->create(['name' => 'Selected peers']);
        DB::table('target_group_users')->insert(['target_group_id' => $group->id, 'user_id' => $actor->id, 'created_at' => now(), 'updated_at' => now()]);
        foreach (['alpha-peer', 'delta-denied'] as $id) {
            DB::table('target_group_targets')->insert(['target_group_id' => $group->id,
                'target_record_id' => $targets[$id]->id, 'created_at' => now(), 'updated_at' => now()]);
        }
        $profile = app(DiscoveryProfiles::class)->save($actor, ['name' => 'Selected scope', 'scope_mode' => 'selected',
            'groups' => [$group->id], 'targets' => [$targets['omega-peer']->id]]);
        $discovery = app(CapabilityDiscovery::class);
        self::assertSame('none', $discovery->discover($actor)['catalog_io']);
        self::assertSame([], $calls);

        $walk = function (array $expected, ?string $profileId = null, ?string $groupId = null, int $limit = 1) use ($discovery, $actor): array {
            $cursor = null;
            $items = [];
            $pages = [];
            foreach ($expected as $index => $targetId) {
                $page = $discovery->discover($actor, 'operations', 'needle', profileId: $profileId, groupId: $groupId, cursor: $cursor, limit: $limit);
                self::assertTrue($page['ok'], json_encode($page));
                self::assertSame([$targetId], array_column($page['coverage'], 'target_id'));
                self::assertStringNotContainsString('delta-denied', json_encode($page));
                array_push($items, ...$page['items']);
                $pages[] = $page;
                $cursor = $page['next_cursor'];
                if ($index < count($expected) - 1) {
                    self::assertNotNull($cursor);
                    self::assertFalse($page['traversal_complete']);
                }
            }
            self::assertNull($cursor);
            self::assertTrue($page['traversal_complete']);

            return [$items, $pages];
        };

        [$items, $all] = $walk(['alpha-peer', 'alpha-peer', 'beta-paused', 'gamma-empty', 'omega-peer']);
        self::assertSame(['needle.alpha.one', 'needle.alpha.two', 'needle.omega'], array_column($items, 'name'));
        self::assertSame('target_paused', $all[2]['coverage'][0]['status']);
        self::assertSame([], $all[2]['items']);
        self::assertSame([], $all[3]['items']);
        self::assertTrue($all[3]['coverage'][0]['target_range_complete']);
        self::assertTrue($all[4]['coverage'][0]['target_range_complete']);
        self::assertFalse($all[4]['coverage_complete']);
        self::assertSame(['alpha-peer.example.test', 'alpha-peer.example.test', 'gamma-empty.example.test', 'omega-peer.example.test'],
            array_values(array_column(array_filter($calls, static fn (array $call) => $call[1] === 'tools/list'), 0)));

        $calls = [];
        [$selected, $pages] = $walk(['alpha-peer', 'omega-peer'], $profile->id, limit: 20);
        self::assertSame($items, $selected);
        self::assertTrue($pages[1]['coverage_complete']);
        [$groupItems, $groupPages] = $walk(['alpha-peer'], groupId: $group->id, limit: 20);
        self::assertSame(array_slice($items, 0, 2), $groupItems);
        self::assertTrue($groupPages[0]['coverage_complete']);
        foreach ([$selected[0], $selected[2]] as $item) {
            $detail = $discovery->detail($actor, $item['target_id'], $item['identity']);
            self::assertTrue($detail['ok']);
            self::assertSame($item['name'], $detail['tool']->name);
            self::assertSame('mcp-tool-call', $detail['invocation']['tool']);
        }
        self::assertSame('target_not_found', $discovery->detail($actor, 'delta-denied', ['kind' => 'mcp', 'name' => 'needle.not-authorized'])['error']);
        self::assertSame(['alpha-peer.example.test', 'omega-peer.example.test'], array_values(array_unique(array_column($calls, 0))));
        self::assertNotContains('tools/call', array_column($calls, 1));

        // A newly denied Target must not be contacted on the next boundary.
        $boundary = $discovery->discover($actor, 'operations', 'needle', profileId: $profile->id, limit: 20);
        $deny($targets['omega-peer']);
        $calls = [];
        $end = $discovery->discover($actor, 'operations', 'needle', profileId: $profile->id, cursor: $boundary['next_cursor'], limit: 20);
        self::assertTrue($end['traversal_complete']);
        self::assertSame([], $end['items']);
        self::assertSame([], $calls);
        $active = $discovery->discover($actor, 'operations', 'needle', profileId: $profile->id, limit: 1);
        $deny($targets['alpha-peer']);
        $calls = [];
        self::assertSame('cursor_restart_required', $discovery->discover($actor, 'operations', 'needle',
            profileId: $profile->id, cursor: $active['next_cursor'], limit: 1)['error']);
        self::assertSame([], $calls);
    }

    public function test_continuation_binds_target_record_and_current_route_without_remote_scan(): void
    {
        Http::preventStrayRequests();
        $owner = $this->user('owner@example.test');
        $target = $this->target('alpha');
        $discovery = app(CapabilityDiscovery::class);
        $first = $discovery->discover($owner, 'operations', targetId: 'alpha', limit: 1);
        self::assertNotNull($first['next_cursor']);
        $target->increment('transport_revision');
        self::assertSame('cursor_restart_required', $discovery->discover($owner, 'operations',
            targetId: 'alpha', cursor: $first['next_cursor'], limit: 1)['error']);

        $new = $discovery->discover($owner, 'operations', targetId: 'alpha', limit: 1);
        // Same disposable database replacement pattern as SshJobMcpTest.
        $originalId = $target->getKey();
        $target->delete();
        $replacement = $this->target('alpha');
        self::assertNotSame($originalId, $replacement->getKey());
        self::assertSame('cursor_restart_required', $discovery->discover($owner, 'operations',
            targetId: 'alpha', cursor: $new['next_cursor'], limit: 1)['error']);
        Http::assertNothingSent();
    }

    public function test_native_admin_forms_manage_only_owned_profiles_and_keep_browsing_optional(): void
    {
        $owner = $this->user('owner@example.test');
        $other = $this->user('other@example.test', 'operator');
        $target = $this->target('alpha');
        $this->actingAs($owner)->get('/admin/discovery')->assertOk()->assertSee('Local inventory only')->assertSee('alpha');
        $this->get('/admin/discovery/profiles/create?target_id=alpha')->assertOk()->assertSee((string) $target->id);
        $this->post('/admin/discovery/profiles', ['name' => 'Private view', 'scope_mode' => 'selected', 'targets' => [$target->id]])->assertRedirect();
        $profile = DiscoveryProfile::query()->sole();
        $this->get('/admin/discovery/profiles/'.$profile->id.'/edit')->assertOk()->assertSee('Private view');
        $this->actingAs($other)->get('/admin/discovery/profiles/'.$profile->id.'/edit')->assertNotFound();
        $this->get('/admin/discovery/profiles')->assertOk()->assertDontSee('Private view');
        $this->post('/admin/discovery/profiles', ['name' => 'Unauthorized shared', 'kind' => 'workspace', 'scope_mode' => 'all'])->assertForbidden();
        $this->actingAs($owner)->delete('/admin/discovery/profiles/'.$profile->id, ['revision' => $profile->revision])->assertRedirect();
        self::assertSame(0, DiscoveryProfile::query()->count());
        self::assertSame(1, Target::query()->count());
    }
}
