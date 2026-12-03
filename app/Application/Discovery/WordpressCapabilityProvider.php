<?php

namespace App\Application\Discovery;

use App\Application\Targets\WordpressTargetOperations;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\WpAiBridge\WpAiBridgeTargetAuthority;
use App\Infrastructure\Connectors\WpAiBridge\WpAiBridgeTargetConfig;
use App\Models\User;
use Closure;

final readonly class WordpressCapabilityProvider implements CapabilityProvider
{
    public function __construct(private WordpressTargetOperations $operations, private WpAiBridgeTargetAuthority $bindings) {}

    public function connector(): string
    {
        return 'wp_ai_bridge';
    }

    public function permission(): GatewayPermission
    {
        return GatewayPermission::WordpressAbilitiesInspect;
    }

    public function authority(User $user, Target $target): string
    {
        $config = WpAiBridgeTargetConfig::query()->where('target_record_id', $target->getKey())->first();

        return hash('sha256', json_encode([$config?->getKey(), $this->bindings->parts([$target])], JSON_THROW_ON_ERROR));
    }

    public function page(User $user, Target $target, ?string $cursor, int $limit, Closure $guard, ?Closure $matches): CapabilityPage
    {
        $page = $cursor === null ? 1 : (int) $cursor;
        $result = $this->operations->read($user, $target->target_id, page: $page, per_page: $limit, discoveryGuard: $guard, lossAware: true);
        if (($result['ok'] ?? false) !== true) {
            return CapabilityPage::failure($result);
        }
        $catalog = $result['catalog'];
        $evidence = array_intersect_key($result, array_flip(['projection', 'catalog_issues']));
        if (! is_array($catalog['items'] ?? null) || ! is_int($catalog['total_pages'] ?? null)
            || $catalog['total_pages'] < 0 || ($catalog['page'] ?? null) !== $page) {
            return new CapabilityPage([], null, false, 'invalid_catalog', $evidence);
        }
        $items = [];
        $complete = ($result['projection']['complete'] ?? false) === true;
        $affected = array_column($result['catalog_issues'] ?? [], 'name');
        $names = [];
        foreach ($catalog['items'] as $raw) {
            $name = is_array($raw) ? CapabilityEntry::text($raw['name'] ?? null) : null;
            if ($name !== null && $name !== '') {
                $names[$name] = ($names[$name] ?? 0) + 1;
            }
        }
        foreach ($catalog['items'] as $raw) {
            $name = is_array($raw) ? CapabilityEntry::text($raw['name'] ?? null) : null;
            if ($name === null || $name === '') {
                $complete = false;

                continue;
            }
            $unambiguous = $names[$name] === 1;
            $complete = $complete && $unambiguous;
            $items[] = CapabilityEntry::make(['kind' => 'wordpress', 'name' => $name], $name,
                CapabilityEntry::text($raw['label'] ?? null), CapabilityEntry::text($raw['description'] ?? null),
                CapabilityEntry::groups($raw['namespace'] ?? null, $raw['category'] ?? null, $raw['categories'] ?? null),
                CapabilityEntry::hints($raw['annotations'] ?? null), $unambiguous && ! in_array($name, $affected, true));
        }

        return new CapabilityPage($items, $page < $catalog['total_pages'] ? (string) ($page + 1) : null, $complete,
            $complete ? 'available' : 'projection_incomplete', $evidence);
    }

    public function detail(User $user, Target $target, array $identity, Closure $guard): array
    {
        if (($identity['kind'] ?? null) !== 'wordpress' || ! is_string($identity['name'] ?? null) || $identity['name'] === '') {
            return ['ok' => false, 'error' => 'invalid_identity'];
        }
        $result = $this->operations->read($user, $target->target_id, $identity['name'], discoveryGuard: $guard, lossAware: true);
        if (($result['ok'] ?? false) !== true) {
            return $result;
        }
        $matches = array_values(array_filter((array) ($result['catalog']['items'] ?? []),
            static fn ($item) => is_array($item) && ($item['name'] ?? null) === $identity['name']));
        $evidence = array_intersect_key($result, array_flip(['projection', 'catalog_issues']));
        $complete = ($result['projection']['complete'] ?? false) === true;
        if (count($matches) !== 1) {
            return ['ok' => false, 'error' => count($matches) > 1 ? 'ambiguous_ability_name'
                : ($complete ? 'ability_not_found' : 'ability_identity_unavailable'), ...$evidence];
        }

        return ['ok' => true, 'ability' => $matches[0], ...$evidence,
            ...($complete ? ['invocation' => ['tool' => 'wordpress-ability-execute',
                'arguments' => ['target_id' => $target->target_id, 'ability' => $identity['name']]]] : [])];
    }
}
