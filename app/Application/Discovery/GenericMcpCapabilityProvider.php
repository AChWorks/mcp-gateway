<?php

namespace App\Application\Discovery;

use App\Application\Targets\GenericMcpOperations;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetConfig;
use App\Infrastructure\Connectors\SshDirect\SshTargetBinding;
use App\Infrastructure\Connectors\SshDirect\SshTargetConfig;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use App\Models\User;
use Closure;

final readonly class GenericMcpCapabilityProvider implements CapabilityProvider
{
    public function __construct(private GenericMcpOperations $operations) {}

    public function connector(): string
    {
        return GenericMcpTargetConfig::TYPE;
    }

    public function permission(): GatewayPermission
    {
        return GatewayPermission::GenericMcpInspect;
    }

    public function authority(User $user, Target $target): string
    {
        $config = GenericMcpTargetConfig::forTarget($target);
        $profile = DownstreamOAuthProfile::forTarget($target);
        $credentials = TargetCredential::query()->where('target_record_id', $target->getKey())
            ->where('owner_slot', $config?->auth_mode === 'user_oauth' ? $user->getKey() : 0)
            ->orderBy('id')->get(['id', 'authority_revision'])->map(static fn (TargetCredential $credential) => $credential->authorityFingerprint())->all();
        $parent = $config?->ssh_target_record_id === null ? null : Target::query()->find($config->ssh_target_record_id);
        $ssh = $parent === null ? null : SshTargetConfig::query()->where('target_record_id', $parent->getKey())->first();
        $parentCredentials = $parent === null ? [] : TargetCredential::query()->targetOwned()->where('target_record_id', $parent->getKey())
            ->orderBy('id')->get(['id', 'authority_revision'])->map(static fn (TargetCredential $credential) => $credential->authorityFingerprint())->all();

        return hash('sha256', json_encode([$config?->binding_id, $config?->auth_mode, $config?->transport, $config?->endpoint_url,
            $profile?->revision, $profile?->route_hash, $credentials, $config?->ssh_binding,
            $parent?->transportAuthorityFingerprint(), $parent?->operations_paused,
            $parent !== null && $ssh !== null ? SshTargetBinding::peerFingerprint($parent, $ssh) : null, $parentCredentials], JSON_THROW_ON_ERROR));
    }

    public function page(User $user, Target $target, ?string $cursor, int $limit, Closure $guard, ?Closure $matches): CapabilityPage
    {
        // Filter only already safely projected metadata, never a secret echo.
        $result = $this->operations->catalog($user, $target->target_id, $cursor, discoveryGuard: $guard);
        if (($result['ok'] ?? false) !== true) {
            return CapabilityPage::failure($result);
        }
        $entries = [];
        $complete = ($result['projection']['complete'] ?? false) && ($result['catalog_issues'] ?? []) === [];
        $affected = array_column($result['catalog_issues'] ?? [], 'name');
        $names = [];
        foreach ($result['tools'] as $raw) {
            $name = CapabilityEntry::text(((array) $raw)['name'] ?? null);
            if ($name !== null) {
                $names[$name] = ($names[$name] ?? 0) + 1;
            }
        }
        foreach ($result['tools'] as $raw) {
            $tool = (array) $raw;
            $name = CapabilityEntry::text($tool['name'] ?? null);
            if ($name === null || $name === '') {
                $complete = false;

                continue;
            }
            if ($names[$name] > 1) {
                $complete = false;
            }
            $meta = (array) ($tool['_meta'] ?? []);
            $entries[] = CapabilityEntry::make(['kind' => 'mcp', 'name' => $name], $name,
                CapabilityEntry::text($tool['title'] ?? null), CapabilityEntry::text($tool['description'] ?? null),
                CapabilityEntry::groups($tool['tags'] ?? null, $meta['tags'] ?? null, $meta['category'] ?? null),
                CapabilityEntry::hints($tool['annotations'] ?? null), isset($tool['inputSchema']) && $names[$name] === 1 && ! in_array($name, $affected, true));
        }
        $next = $result['next_cursor'];
        $unavailable = ($result['has_more'] ?? false) && ($result['cursor_available'] ?? false) !== true;

        $evidence = array_intersect_key($result, array_flip(['projection', 'catalog_issues', 'protocol', 'diagnostic_reference']));
        // Progressive discovery is a summary of potentially filtered
        // capabilities. Keep the diagnostic, not a second full tool schema;
        // the exact selected metadata remains available through detail.
        foreach ($evidence['catalog_issues'] as &$issue) {
            if (isset($issue['tool_json'])) {
                unset($issue['tool_json']);
                $issue['exact_json_location'] = 'mcp-tool-detail';
            }
        }
        unset($issue);

        return new CapabilityPage($entries, is_string($next) ? $next : null, $complete && ! $unavailable,
            $unavailable ? 'cursor_unavailable' : ($complete ? 'available' : 'projection_incomplete'),
            $evidence);
    }

    public function detail(User $user, Target $target, array $identity, Closure $guard): array
    {
        if (($identity['kind'] ?? null) !== 'mcp' || ! is_string($identity['name'] ?? null) || $identity['name'] === '') {
            return ['ok' => false, 'error' => 'invalid_identity'];
        }
        $result = $this->operations->detail($user, $target->target_id, $identity['name'], $guard);
        if (($result['ok'] ?? false) === true && ($result['identity_available'] ?? false) === true
            && ($result['schema_problem'] ?? null) === null && ($result['projection']['complete'] ?? false)) {
            $result['invocation'] = ['tool' => 'mcp-tool-call', 'arguments' => ['target_id' => $target->target_id, 'name' => $identity['name']]];
        }

        return $result;
    }
}
