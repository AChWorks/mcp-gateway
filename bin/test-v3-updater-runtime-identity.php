<?php

declare(strict_types=1);

/**
 * Test-only receipt for the runtime actually loaded in the current PHP
 * request. Never include raw paths, configuration or request data.
 */
function syntheticRuntimeIdentity(string $root): string
{
    $root = realpath($root);
    if ($root === false || ! class_exists(\Illuminate\Foundation\Application::class, false)) {
        return 'unavailable';
    }

    $loader = \Composer\Autoload\ClassLoader::getRegisteredLoaders()[$root.'/vendor'] ?? null;
    if ($loader === null) {
        return 'unavailable';
    }

    $classMap = $loader->getClassMap();
    foreach ($classMap as &$path) {
        if (! str_starts_with($path, $root.'/')) {
            return 'unavailable';
        }
        $path = substr($path, strlen($root) + 1);
    }
    unset($path);
    ksort($classMap, SORT_STRING);

    return json_encode([
        'framework' => \Illuminate\Foundation\Application::VERSION,
        'classmap_sha256' => hash('sha256', json_encode($classMap, JSON_THROW_ON_ERROR)),
    ], JSON_THROW_ON_ERROR);
}
