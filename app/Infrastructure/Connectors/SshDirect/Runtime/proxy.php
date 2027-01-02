<?php

// The optional native SSH transport owns the exact numeric destination.
// This helper reuses the same approved SOCKS5 dialer as PHPseclib; no DNS,
// arbitrary proxy hostname or direct fallback. Stdout is SSH wire only.
use App\Infrastructure\Connectors\Relay\Socks5NumericDialer;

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
    foreach ([STDIN, STDOUT, $socket] as $stream) {
        if (! stream_set_blocking($stream, false)) {
            throw new RuntimeException('proxy_stream_unavailable');
        }
    }
    $outbound = '';
    $inbound = '';
    $inputClosed = false;
    $remoteClosed = false;
    $sentEof = false;
    // Transport window, NOT a maximum SSH transfer size.
    $window = 65536;
    while (! $remoteClosed || $inbound !== '') {
        $remaining = $deadline - hrtime(true);
        if ($remaining <= 0) {
            throw new RuntimeException('proxy_deadline_exceeded');
        }
        if ($inputClosed && $outbound === '' && ! $sentEof) {
            stream_socket_shutdown($socket, STREAM_SHUT_WR);
            $sentEof = true;
        }
        $read = [];
        $write = [];
        if (! $inputClosed && ! $remoteClosed && strlen($outbound) < $window) {
            $read[] = STDIN;
        }
        if (! $remoteClosed && strlen($inbound) < $window) {
            $read[] = $socket;
        }
        if (! $remoteClosed && $outbound !== '') {
            $write[] = $socket;
        }
        if ($inbound !== '') {
            $write[] = STDOUT;
        }
        $except = null;
        $micros = intdiv($remaining + 999, 1000);
        if (@stream_select($read, $write, $except, intdiv($micros, 1_000_000), $micros % 1_000_000) === false) {
            throw new RuntimeException('proxy_io_failed');
        }
        foreach ($read as $stream) {
            $chunk = @fread($stream, $window - strlen($stream === STDIN ? $outbound : $inbound));
            if (! is_string($chunk)) {
                throw new RuntimeException('proxy_io_failed');
            }
            if ($stream === STDIN) {
                $outbound .= $chunk;
                $inputClosed = feof(STDIN);
            } else {
                $inbound .= $chunk;
                $remoteClosed = feof($socket);
            }
        }
        foreach ($write as $stream) {
            if ($stream === $socket && $remoteClosed) {
                continue;
            }
            $buffer = $stream === $socket ? $outbound : $inbound;
            $written = @fwrite($stream, $buffer);
            if ($written === false || ($written === 0 && feof($stream))) {
                throw new RuntimeException('proxy_io_failed');
            }
            if ($stream === $socket) {
                $outbound = substr($outbound, $written);
            } else {
                $inbound = substr($inbound, $written);
            }
        }
    }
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
