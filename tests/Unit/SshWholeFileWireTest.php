<?php

namespace Tests\Unit;

use App\Application\Files\SshWholeFileWire;
use App\Application\Targets\SshTargetConnectionException;
use Tests\TestCase;

final class SshWholeFileWireTest extends TestCase
{
    public function test_framed_metadata_leaves_exact_raw_payload_in_the_source(): void
    {
        $path = '/'.str_repeat('nested/', 500).'file';
        $json = json_encode(['path' => $path, 'private_staging_dir' => $path.'/stage'], JSON_THROW_ON_ERROR);
        $file = "\0raw\xff";
        self::assertGreaterThan(3072, strlen($json));
        $source = fopen('php://temp', 'w+b');
        fwrite($source, pack('N', strlen($json)).$json.$file);
        rewind($source);
        try {
            $frame = SshWholeFileWire::framedMetadata($source, 4 + strlen($json) + strlen($file), hrtime(true) + 1000000000);
            self::assertSame($json, $frame['json']);
            self::assertSame(strlen($file), $frame['file_bytes']);
            self::assertSame($file, stream_get_contents($source));
        } finally {
            fclose($source);
        }
    }

    public function test_invalid_metadata_lengths_are_rejected_before_file_consumption(): void
    {
        config()->set('oauth.mcp.max_body_bytes', 4096);
        foreach ([[pack('N', 4097), 4101, 'invalid_input'], [pack('N', 20).'short', 24, 'input_changed'], [pack('N', 20), 12, 'input_changed'], [pack('N', 0), 4, 'invalid_input']] as [$body, $length, $reason]) {
            $source = fopen('php://temp', 'w+b');
            fwrite($source, $body);
            rewind($source);
            try {
                SshWholeFileWire::framedMetadata($source, $length, hrtime(true) + 1000000000);
                self::fail('Invalid metadata frame was accepted.');
            } catch (SshTargetConnectionException $exception) {
                self::assertSame($reason, $exception->reason);
            } finally {
                fclose($source);
            }
        }
    }
}
