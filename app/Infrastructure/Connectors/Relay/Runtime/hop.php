<?php

// Keep stdout exclusively for OpenSSH. Only the local worker reads secrets.
use App\Infrastructure\Connectors\Relay\RelayBridge;
use Illuminate\Contracts\Console\Kernel;

$argv = $_SERVER['argv'] ?? [];
if (PHP_SAPI !== 'cli' || count($argv) !== 3 || (function_exists('posix_geteuid') && posix_geteuid() === 0)) {
    exit(1);
}
umask(0077);
ini_set('display_errors', '0');
try {
    $root = dirname(__DIR__, 5);
    require $root.'/vendor/autoload.php';
    $app = require $root.'/bootstrap/app.php';
    $app->make(Kernel::class)->bootstrap();
    $app->make(RelayBridge::class)->run($argv[1], $argv[2]);
} catch (Throwable) {
    fwrite(STDERR, "The selected upstream Relay is unavailable or changed.\n");
    exit(1);
}
