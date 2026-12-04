<?php

namespace App\Application\Access;

use Illuminate\Support\Collection;

/** Internal SQL working sets, not a limit on a reviewed operation. */
final class AccessBatchRows
{
    public const CHUNK_SIZE = 250;

    /**
     * @template T
     *
     * @param  list<string>  $ids
     * @param  callable(list<string>):iterable<array-key,T>  $query
     * @return Collection<int,T>
     */
    public static function read(array $ids, callable $query): Collection
    {
        $rows = [];
        foreach (array_chunk($ids, self::CHUNK_SIZE) as $chunk) {
            foreach ($query($chunk) as $row) {
                $rows[] = $row;
            }
        }

        return collect($rows);
    }

    public static function offset(int $page): int
    {
        // A page beyond the largest representable SQL offset is empty.
        return $page - 1 > intdiv(PHP_INT_MAX, AccessBatchContext::PAGE_SIZE)
            ? PHP_INT_MAX : ($page - 1) * AccessBatchContext::PAGE_SIZE;
    }
}
