<?php

namespace App\Application\Discovery;

use App\Application\Targets\ArvanApiOperations;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Connectors\ArvanCloud\ArvanApiTargetConfig;
use App\Models\User;
use Closure;

final readonly class ArvanCapabilityProvider implements CapabilityProvider
{
    public function __construct(private ArvanApiOperations $operations) {}

    public function connector(): string
    {
        return 'arvancloud';
    }

    public function permission(): GatewayPermission
    {
        return GatewayPermission::ArvanApiInspect;
    }

    public function authority(User $user, Target $target): string
    {
        $config = ArvanApiTargetConfig::query()->where('target_record_id', $target->getKey())->first();
        $credentials = TargetCredential::query()->targetOwned()->where('target_record_id', $target->getKey())
            ->orderBy('id')->get(['id', 'authority_revision'])->map(static fn (TargetCredential $credential) => $credential->authorityFingerprint())->all();

        return hash('sha256', json_encode([$config?->getKey(), $config?->base_url, $config?->spec_url, $credentials], JSON_THROW_ON_ERROR));
    }

    public function page(User $user, Target $target, ?string $cursor, int $limit, Closure $guard, ?Closure $matches): CapabilityPage
    {
        $result = $this->operations->catalog($user, $target->target_id, (int) ($cursor ?? 0), $limit,
            summaryOnly: true, discoveryGuard: $guard, summaryFilter: $matches === null ? null : fn (array $operation): bool => $matches($this->entry($operation)), withProjection: true);
        if (($result['ok'] ?? false) !== true) {
            return CapabilityPage::failure($result);
        }
        $items = [];
        $complete = ($result['catalog_projection']['complete'] ?? false) === true;
        foreach ($result['operations'] as $index => $operation) {
            $projection = $result['definition_projections'][$index];
            $knownIncomplete = $projection['complete'] === false;
            $complete = $complete && ! $knownIncomplete;
            $items[] = [...$this->entry($operation, ! $knownIncomplete), 'definition_projection' => $projection];
        }

        return new CapabilityPage($items, $result['next_offset'] === null ? null : (string) $result['next_offset'],
            $complete, $complete ? 'available' : 'projection_incomplete',
            ['catalog_projection' => $result['catalog_projection']]);
    }

    /**
     * @param  array<string,mixed>  $operation
     * @return array<string,mixed>
     */
    private function entry(array $operation, bool $detailAvailable = true): array
    {
        return CapabilityEntry::make(['kind' => 'http', 'method' => $operation['method'], 'path' => $operation['path']],
            $operation['method'].' '.$operation['path'], $operation['operation_id'], $operation['summary'],
            CapabilityEntry::groups($operation['tags']), [], $detailAvailable);
    }

    public function detail(User $user, Target $target, array $identity, Closure $guard): array
    {
        if (($identity['kind'] ?? null) !== 'http' || ! is_string($identity['method'] ?? null)
            || ! is_string($identity['path'] ?? null) || ! str_starts_with($identity['path'], '/')) {
            return ['ok' => false, 'error' => 'invalid_identity'];
        }
        $result = $this->operations->catalog($user, $target->target_id, 0, 1,
            exactMethod: $identity['method'], exactPath: $identity['path'], discoveryGuard: $guard, withProjection: true);
        if (($result['ok'] ?? false) !== true) {
            return $result;
        }
        $catalogProjection = $result['catalog_projection'];
        if ($result['total'] !== 1) {
            return ['ok' => false, 'error' => $result['total'] === 0
                ? ($catalogProjection['complete'] ? 'operation_not_found' : 'operation_unconfirmed') : 'ambiguous_operation',
                'catalog_projection' => $catalogProjection];
        }

        $projection = $result['definition_projections'][0];

        return ['ok' => true, 'operation' => $result['operations'][0], 'catalog_projection' => $catalogProjection, 'definition_projection' => $projection,
            ...($projection['complete'] === true ? ['invocation' => ['tool' => 'arvan-api-request',
                'arguments' => ['target_id' => $target->target_id, 'method' => $identity['method'], 'path' => $identity['path']],
                'note' => 'Resolve path template parameters using the operation schema; the request path is relative to the registered API root.']] : [])];
    }
}
