<?php

// The optional native SSH transport owns the exact numeric destination.
// This helper reuses the same approved SOCKS5 dialer as PHPseclib; no DNS,
// arbitrary proxy hostname or direct fallback. Stdout is SSH wire only.
use App\Infrastructure\Connectors\Relay\Socks5NumericDialer;
use App\Infrastructure\Connectors\Relay\Socks5Stream;

$argv = $_SERVER['argv'] ?? [];
$argc = count($argv);
if (PHP_SAPI !== 'cli' || ! in_array($argc, [6, 7], true)) {
    exit(1);
}
require dirname(__DIR__, 5).'/vendor/autoload.php';
$connected = false;
try {
    $deadline = filter_var($argv[5], FILTER_VALIDATE_INT);
    if (! is_int($deadline) || $deadline <= hrtime(true)) {
        throw new RuntimeException('proxy_deadline_exceeded');
    }
    $password = $argc === 7 ? @file_get_contents($argv[6]) : null;
    if ($password !== null && (! is_string($password) || strlen($password) !== 64)) {
        exit(1);
    }
    $socket = (new Socks5NumericDialer)->connect((int) $argv[1], $argv[2], (int) $argv[3], (int) $argv[4], $deadline, $password);
    $connected = true;
    Socks5Stream::forward($socket, $deadline);
    fclose($socket);
} catch (Throwable) {
    if (! $connected) {
        // Inherited cwd is the request's private native runtime directory.
        // Only this trusted local helper can establish this setup failure.
        $marker = @fopen('relay.failed', 'xb');
        if (is_resource($marker)) {
            fclose($marker);
        }
    }
    fwrite(STDERR, "Gateway SSH Relay proxy failed.\n");
    exit(1);
}
