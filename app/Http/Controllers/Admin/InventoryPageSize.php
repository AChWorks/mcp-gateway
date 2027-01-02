<?php

namespace App\Http\Controllers\Admin;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cookie;

final class InventoryPageSize
{
    public const OPTIONS = [10, 25, 50, 100];

    public static function resolve(Request $request, string $inventory): int
    {
        $key = 'rows_'.$inventory.'_'.auth()->id();
        $value = $request->query('per_page', $request->cookie($key));
        if (! is_string($value) || ! in_array($value, array_map('strval', self::OPTIONS), true)) {
            return 25;
        }
        if ($value !== $request->cookie($key)) {
            Cookie::queue($key, $value, 60 * 24 * 365);
        }

        return (int) $value;
    }
}
