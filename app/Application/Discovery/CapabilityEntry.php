<?php

namespace App\Application\Discovery;

/** Compact, loss-aware metadata only. Never infer a permission from descriptions. */
final class CapabilityEntry
{
    /**
     * @param  array<string,mixed>  $identity
     * @param  list<string>  $groups
     * @param  array<string,mixed>  $hints
     * @return array<string,mixed>
     */
    public static function make(array $identity, string $name, ?string $title, ?string $description,
        array $groups, array $hints, bool $detailAvailable = true): array
    {
        return ['identity' => $identity, 'name' => $name, 'title' => $title,
            'description' => $description, 'groups' => $groups, 'effect_hints' => $hints,
            'detail_available' => $detailAvailable, 'execution_permission' => 'not_evaluated'];
    }

    public static function text(mixed $value): ?string
    {
        return is_string($value) ? $value : null;
    }

    /** @return list<string> */
    public static function groups(mixed ...$values): array
    {
        $groups = [];
        foreach ($values as $value) {
            foreach (is_array($value) ? $value : [$value] as $group) {
                if (is_string($group) && $group !== '' && ! in_array($group, $groups, true)) {
                    $groups[] = $group;
                }
            }
        }

        return $groups;
    }

    /** @return array<string,mixed> */
    public static function hints(mixed $value): array
    {
        $hints = [];
        foreach ((array) $value as $key => $hint) {
            if (in_array($key, ['readOnlyHint', 'destructiveHint', 'idempotentHint', 'openWorldHint', 'readonly', 'destructive', 'idempotent'], true)
                && is_bool($hint)) {
                $hints[$key] = $hint;
            }
        }

        return $hints;
    }

    /** @param array<string,mixed> $entry */
    public static function matches(array $entry, ?string $query, ?string $category): bool
    {
        if ($category !== null && ! in_array($category, $entry['groups'], true)) {
            return false;
        }
        if ($query === null || $query === '') {
            return true;
        }
        foreach ([$entry['name'], $entry['title'], $entry['description'], ...$entry['groups'], ...array_values($entry['identity'])] as $text) {
            if (is_string($text) && mb_stripos($text, $query) !== false) {
                return true;
            }
        }

        return false;
    }
}
