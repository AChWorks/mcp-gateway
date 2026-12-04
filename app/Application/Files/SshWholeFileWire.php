<?php

namespace App\Application\Files;

use App\Application\Targets\SshTargetConnectionException;

/** Metadata framing is independent of the streamed file object's budget. */
final class SshWholeFileWire
{
    public const CONTENT_TYPE = 'application/vnd.mcp-gateway.ssh-file.v2';

    public static function metadataBudgetBytes(): int
    {
        // Keep the legacy 3072-byte contract even with a smaller MCP envelope.
        return max(3072, (int) config('oauth.mcp.max_body_bytes'));
    }

    public static function framedMetadataBudgetBytes(): int
    {
        // The framed format uses an unsigned 32-bit metadata length.
        return min(4294967295, self::metadataBudgetBytes());
    }

    /** @param resource $source
     * @return array{json:string,file_bytes:int}
     */
    public static function framedMetadata($source, int $length, int $deadline): array
    {
        if ($length < 4) {
            throw new SshTargetConnectionException('input_changed');
        }
        $prefix = unpack('Nlength', self::readExact($source, 4, $deadline));
        $size = $prefix['length'] ?? 0;
        if ($size < 1 || $size > self::framedMetadataBudgetBytes()) {
            throw new SshTargetConnectionException('invalid_input');
        }
        if ($size > $length - 4) {
            throw new SshTargetConnectionException('input_changed');
        }

        return [
            'json' => self::readExact($source, $size, $deadline),
            'file_bytes' => $length - 4 - $size,
        ];
    }

    /** @param resource $source */
    private static function readExact($source, int $length, int $deadline): string
    {
        $bytes = '';
        while (strlen($bytes) < $length) {
            if (hrtime(true) >= $deadline) {
                throw new SshTargetConnectionException('transfer_timed_out');
            }
            $chunk = fread($source, min(65536, $length - strlen($bytes)));
            if ($chunk === false || $chunk === '') {
                throw new SshTargetConnectionException('input_changed');
            }
            $bytes .= $chunk;
        }
        if (hrtime(true) >= $deadline) {
            throw new SshTargetConnectionException('transfer_timed_out');
        }

        return $bytes;
    }
}
