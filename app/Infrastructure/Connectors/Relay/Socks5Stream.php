<?php

namespace App\Infrastructure\Connectors\Relay;

use Closure;
use RuntimeException;

/** Bidirectional SSH wire pump. A Target has a fixed deadline. A persistent
 * Relay must periodically confirm that its selected path is still current.
 */
final class Socks5Stream
{
    /** @param resource $socket */
    public static function forward(mixed $socket, int $deadline, ?Closure $validate = null): void
    {
        $nextCheck = hrtime(true) + 5_000_000_000;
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
            $now = hrtime(true);
            if ($validate !== null && $now >= $nextCheck) {
                $validate();
                $now = hrtime(true);
                $nextCheck = $now + 5_000_000_000;
            }
            $remaining = ($validate === null ? $deadline : $nextCheck) - $now;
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
                    if ($inputClosed && $validate !== null) {
                        // The persistent OpenSSH process exited. Release readiness
                        // immediately even when the remote peer is unresponsive.
                        return;
                    }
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
    }
}
