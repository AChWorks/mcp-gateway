<?php

namespace App\Application\Targets;

/** Preserve the exact UTF-8 native path; the target filesystem owns its capacity. */
final class SshNativePath
{
    public static function valid(string $path): bool
    {
        return str_starts_with($path, '/')
            && mb_check_encoding($path, 'UTF-8')
            && preg_match('/[\x00-\x1f\x7f]/', $path) !== 1;
    }
}
