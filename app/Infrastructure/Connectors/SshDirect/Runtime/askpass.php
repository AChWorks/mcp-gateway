<?php

// OpenSSH invokes this through a request-private executable wrapper.
// Only the authenticated parent process owns credential material. The
// helper receives it over a Unix socket in that process's 0700 directory.
$argv = $_SERVER['argv'] ?? [];
$argc = count($argv);
if (PHP_SAPI !== 'cli' || $argc !== 2 || ! str_starts_with($argv[1], '/')) {
    exit(1);
}
$socket = @stream_socket_client('unix://'.$argv[1], $errno, $error, 5);
if (! is_resource($socket)) {
    exit(1);
}
try {
    // Parent enforces the operation deadline and closes on authorization loss.
    $secret = stream_get_contents($socket);
    if (! is_string($secret) || $secret === '') {
        exit(1);
    }
    fwrite(STDOUT, $secret);
} finally {
    fclose($socket);
}
