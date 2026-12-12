<?php

namespace App\Application\Discovery;

/** One HTTP capability identity and loss-aware projection across REST connectors. */
final class HttpCapabilityProjection
{
    /** @param array<string,mixed> $identity */
    public static function validIdentity(array $identity): bool
    {
        return ($identity['kind'] ?? null) === 'http' && is_string($identity['method'] ?? null)
            && is_string($identity['path'] ?? null) && str_starts_with($identity['path'], '/');
    }

    /** @param array<string,mixed> $result */
    public static function page(array $result): CapabilityPage
    {
        if (($result['ok'] ?? false) !== true) {
            return CapabilityPage::failure($result);
        }
        $items = [];
        $complete = ($result['catalog_projection']['complete'] ?? false) === true;
        foreach ($result['operations'] as $index => $operation) {
            $projection = $result['definition_projections'][$index];
            $knownIncomplete = $projection['complete'] === false;
            $complete = $complete && ! $knownIncomplete;
            $items[] = [...self::entry($operation, ! $knownIncomplete), 'definition_projection' => $projection];
        }

        return new CapabilityPage($items, $result['next_offset'] === null ? null : (string) $result['next_offset'],
            $complete, $complete ? 'available' : 'projection_incomplete',
            ['catalog_projection' => $result['catalog_projection'], ...array_intersect_key($result, ['reference_capacity' => true, 'reference_decode' => true])]);
    }

    /**
     * @param  array<string,mixed>  $operation
     * @return array<string,mixed>
     */
    public static function entry(array $operation, bool $detailAvailable = true): array
    {
        return CapabilityEntry::make(['kind' => 'http', 'method' => $operation['method'], 'path' => $operation['path']],
            $operation['method'].' '.$operation['path'], $operation['operation_id'], $operation['summary'],
            CapabilityEntry::groups($operation['tags']), [], $detailAvailable);
    }

    /**
     * @param  array<string,mixed>  $result
     * @param  array<string,mixed>  $identity
     * @return array<string,mixed>
     */
    public static function detail(array $result, array $identity, string $targetId, string $tool, string $note): array
    {
        if (($result['ok'] ?? false) !== true) {
            return $result;
        }
        $catalogProjection = $result['catalog_projection'];
        if ($result['total'] !== 1) {
            return ['ok' => false, 'error' => $result['total'] === 0
                ? ($catalogProjection['complete'] ? 'operation_not_found' : 'operation_unconfirmed') : 'ambiguous_operation',
                'catalog_projection' => $catalogProjection, ...array_intersect_key($result, ['reference_capacity' => true, 'reference_decode' => true])];
        }

        $projection = $result['definition_projections'][0];

        return ['ok' => true, 'operation' => $result['operations'][0], 'catalog_projection' => $catalogProjection, 'definition_projection' => $projection,
            ...array_intersect_key($result, ['resolved_references' => true, 'reference_capacity' => true, 'reference_decode' => true]),
            ...($projection['complete'] === true ? ['invocation' => ['tool' => $tool,
                'arguments' => ['target_id' => $targetId, 'method' => $identity['method'], 'path' => $identity['path']],
                'note' => $note]] : [])];
    }
}
