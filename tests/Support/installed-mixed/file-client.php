<?php

declare(strict_types=1);

use GuzzleHttp\Client as Http;
use Mcp\Client;
use Mcp\Client\Transport\HttpTransport;
use Psr\Http\Message\ResponseInterface;

$root = (string) getenv('MIXED_ROOT');
require $root.'/gateway/vendor/autoload.php';
$state = json_decode((string) file_get_contents($root.'/secrets/state.json'), true, 32, JSON_THROW_ON_ERROR);
$http = new Http(['verify' => $root.'/secrets/tls.crt', 'proxy' => '', 'http_errors' => false, 'timeout' => 55]);
$base = 'https://11.22.33.45/mcp/file-transfer/ssh/';
$target = $state['ssh_target'];
$ownerToken = $state['owner_token'];
$sshUser = (string) getenv('MIXED_SSH_USER');
$stage = '/home/'.$sshUser.'/.gateway-transfer-private';
$tests = [];
if (($argv[1] ?? '') === 'revoked') {
    $probe = $http->post($base.rawurlencode($target).'/download', [
        'headers' => ['Authorization' => 'Bearer '.$ownerToken],
        'json' => ['path' => '/home/'.$sshUser.'/cannot-read-after-revocation'],
    ]);
    if ($probe->getStatusCode() !== 401) {
        throw new RuntimeException('Existing revoked Owner bearer accessed binary file edge.');
    }
    echo "PASS previously issued bearer rejected at binary download edge with HTTP 401\n";
    exit(0);
}

$check = static function (bool $success, string $label): void {
    if (! $success) {
        throw new RuntimeException('whole-file installed E2E: '.$label);
    }
};
$client = Client::builder()->setClientInfo('whole-file-php-mcp-sdk', '1.0')
    ->setInitTimeout(8)->setRequestTimeout(30)->setMaxRetries(0)->build();
$client->connect(new HttpTransport(
    endpoint: 'https://11.22.33.45/mcp',
    headers: ['Authorization' => 'Bearer '.$ownerToken],
    httpClient: $http,
));
try {
    if (($argv[1] ?? '') === 'rate-policy') {
        // The installed Owner lowered only SFTP to one operation/window
        // while retaining the actual counter from the preceding file tests.
        $args = ['target_id' => $target, 'path' => $stage];
        $stat = $client->callTool('ssh-file-stat', $args)->structuredContent;
        if (($stat['ok'] ?? false) === true) {
            // If the previous window naturally expired, consume its one slot.
            $stat = $client->callTool('ssh-file-stat', $args)->structuredContent;
        }
        $seconds = $stat['error']['retry_after_seconds'] ?? null;
        if (($stat['error']['code'] ?? null) === 'rate_limited' && is_int($seconds) && $seconds <= 2) {
            sleep($seconds + 1);
            $accepted = $client->callTool('ssh-file-stat', $args)->structuredContent;
            $check(($accepted['ok'] ?? false) === true, 'Expired fixture rate window did not renew.');
            $stat = $client->callTool('ssh-file-stat', $args)->structuredContent;
            $seconds = $stat['error']['retry_after_seconds'] ?? null;
        }
        $check(($stat['error']['code'] ?? null) === 'rate_limited' && is_int($seconds)
            && $seconds >= 0 && $seconds <= 60, 'Configured SFTP MCP limit/countdown not observed.');
        $denied = $http->post($base.rawurlencode($target).'/download', [
            'headers' => ['Authorization' => 'Bearer '.$ownerToken],
            'json' => ['path' => $stage.'/rate-policy-nonexistent-'.bin2hex(random_bytes(6))],
        ]);
        $error = json_decode((string) $denied->getBody(), true)['error'] ?? [];
        $check($denied->getStatusCode() === 429 && ($error['code'] ?? null) === 'rate_limited'
            && is_int($error['retry_after_seconds'] ?? null)
            && (string) $error['retry_after_seconds'] === $denied->getHeaderLine('Retry-After')
            && $error['retry_after_seconds'] <= $seconds && $error['retry_after_seconds'] >= 0,
            'Shared HTTP SFTP rate policy did not return the actual remaining window.');
        $command = $client->callTool('ssh-command-run', [
            'target_id' => $target, 'command' => 'true',
        ])->structuredContent;
        $check(($command['ok'] ?? false) === true && ($command['result']['exit_code'] ?? null) === 0,
            'Independent authorized command budget did not remain usable.');
        echo json_encode(['outcome' => 'PASS', 'mcp_retry_after_seconds' => $seconds,
            'http_retry_after_seconds' => $error['retry_after_seconds'],
            'command_independent' => true], JSON_THROW_ON_ERROR)."\n";

        return;
    }
    $names = array_map(static fn ($tool) => $tool->name, $client->listTools()->tools);
    $check(in_array('ssh-file-stat', $names, true) && in_array('targets-list', $names, true),
        'official MCP SDK did not negotiate Gateway capabilities');
    $listed = $client->callTool('targets-list', ['connector_type' => 'ssh_direct']);
    $ids = array_column(($listed->structuredContent ?? [])['targets'] ?? [], 'target_id');
    $check(in_array($target, $ids, true), 'authorized SSH target not discoverable over real MCP SDK');

    // A real independently developed MCP client discovers an optional binary
    // data plane through standard target-context, not undocumented URL guesses.
    $targetContext = $client->callTool('target-context', ['target_id' => $target])->structuredContent;
    $modes = $targetContext['target']['file_transfer']['whole_file_modes'] ?? [];
    $check(count($modes) === 1 && $modes[0]['id'] === 'ssh_https_raw_binary_v1',
        'Target did not advertise its authorized raw binary transfer mode');
    $mode = $modes[0];
    $uploadPath = $mode['endpoints']['upload']['path'] ?? '';
    $downloadPath = $mode['endpoints']['download']['path'] ?? '';
    $prefix = '/mcp/file-transfer/ssh/'.rawurlencode($target);
    $check($uploadPath === $prefix.'/upload' && $downloadPath === $prefix.'/download',
        'MCP advertised binary endpoints not pinned to selected Target and expected origin');
    $check($mode['max_object_bytes'] === 4194304 && $mode['max_operation_seconds'] === 30
        && $mode['bounds_scope'] === 'this_synchronous_ssh_mode_only'
        && $mode['model_attachment_handoff_verified'] === false,
        'MCP advertised capabilities not aligned with actual Owner SSH profile');
    $wpContext = $client->callTool('target-context', ['target_id' => $state['wp_target']])->structuredContent;
    $check(($wpContext['target']['file_transfer']['whole_file_modes'] ?? null) === [],
        'WordPress Target incorrectly inherited SSH whole-file sidecar');
    $url = 'https://11.22.33.45'.substr($uploadPath, 0, -strlen('/upload'));
    $bodyMetadata = $mode['endpoints']['upload']['body_metadata'] ?? [];
    $check(($bodyMetadata['framing'] ?? null) === 'uint32_be_json_byte_length_then_utf8_json_then_raw_file'
        && ($bodyMetadata['content_type'] ?? null) === 'application/vnd.mcp-gateway.ssh-file.v2',
        'body metadata option missing from live discovery');
    $send = static function (string $token, string $path, string $bytes, array $extra = [], bool $framed = false) use ($http, $url, $stage, $bodyMetadata): ResponseInterface {
        $metadata = [
            'path' => $path, 'private_staging_dir' => $stage,
            'size' => strlen($bytes), 'sha256' => hash('sha256', $bytes), 'overwrite' => false,
            ...$extra,
        ];
        $json = json_encode($metadata, JSON_THROW_ON_ERROR);
        $encoded = rtrim(strtr(base64_encode($json), '+/', '-_'), '=');
        $source = fopen('php://temp/maxmemory:65536', 'w+b');
        if ($framed) {
            fwrite($source, pack('N', strlen($json)).$json);
        }
        fwrite($source, $bytes);
        $length = ftell($source);
        rewind($source);
        try {
            return $http->post($url.'/upload', [
                'headers' => [
                    'Authorization' => 'Bearer '.$token,
                    'Content-Type' => $framed ? $bodyMetadata['content_type'] : 'application/octet-stream',
                    ...($framed ? [] : ['X-Gateway-Metadata' => $encoded]),
                    'Content-Length' => (string) $length,
                ],
                'body' => $source,
            ]);
        } finally {
            // Guzzle may already close the body resource it owns.
            if (is_resource($source)) {
                fclose($source);
            }
        }
    };
    $recv = static function (string $token, string $path, array $extra = []) use ($http, $url): array {
        $sink = fopen('php://temp/maxmemory:65536', 'w+b');
        try {
            $response = $http->post($url.'/download', [
                'headers' => ['Authorization' => 'Bearer '.$token],
                'json' => ['path' => $path, ...$extra],
                'sink' => $sink,
            ]);
            rewind($sink);
            $digest = hash_init('sha256');
            hash_update_stream($digest, $sink);
            $size = fstat($sink)['size'];

            return [
                'status' => $response->getStatusCode(), 'size' => $size,
                'sha256' => hash_final($digest),
                'headers' => [
                    'sha256' => $response->getHeaderLine('X-Gateway-File-SHA256'),
                    'bytes' => $response->getHeaderLine('X-Gateway-File-Bytes'),
                    'type' => $response->getHeaderLine('Content-Type'),
                ],
            ];
        } finally {
            fclose($sink);
        }
    };

    // Produce a structurally valid one-page PDF with accurate xref offsets,
    // not just a file named .pdf with a signature prefix.
    $pdf = "%PDF-1.4\n";
    $pdfObjects = [
        '<< /Type /Catalog /Pages 2 0 R >>',
        '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 160] /Contents 4 0 R >>',
        "<< /Length 0 >>\nstream\n\nendstream",
    ];
    $offsets = [];
    foreach ($pdfObjects as $index => $object) {
        $offsets[] = strlen($pdf);
        $pdf .= ($index + 1)." 0 obj\n".$object."\nendobj\n";
    }
    $xref = strlen($pdf);
    $pdf .= "xref\n0 5\n0000000000 65535 f \n";
    foreach ($offsets as $offset) {
        $pdf .= sprintf("%010d 00000 n \n", $offset);
    }
    $pdf .= "trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n".$xref."\n%%EOF\n";

    $fixtures = [
        'empty' => '',
        'utf8' => str_repeat("سلام Gateway — 你好 🚀\n", 64),
        'two_fifty_six_kib' => random_bytes(262144),
        'binary' => "\x00\xff".random_bytes(1024 * 1024 + 131)."\x7f",
        'png' => base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIHWP4z8DwHwAFgAI/ScL/nwAAAABJRU5ErkJggg==', true),
        'pdf' => $pdf,
        'zip' => "PK\x05\x06".str_repeat("\x00", 18),
    ];
    $startOverall = hrtime(true);
    foreach ($fixtures as $type => $bytes) {
        $check(is_string($bytes), 'fixture must be binary string: '.$type);
        $path = '/home/'.$sshUser.'/whole-file-'.bin2hex(random_bytes(8)).'-'.$type;
        $deepRoot = null;
        $extra = [];
        $framed = $type === 'utf8';
        $begin = hrtime(true);
        try {
            if ($framed) {
                $deepRoot = $path;
                $deep = $deepRoot.'/'.implode('/', array_fill(0, 15, str_repeat('x', 210)));
                $path = $deep.'/file.bin';
                $extra = ['private_staging_dir' => $deep.'/private'];
                $check(strlen($path) > 3072 && strlen($path) < 4096, 'deep path fixture is not beyond legacy metadata budget');
                $made = ($client->callTool('ssh-command-run', [
                    'target_id' => $target, 'command' => 'd='.escapeshellarg($extra['private_staging_dir']).'; umask 077; mkdir -p -m 0700 -- "$d"'
                        .' && test "$(stat -c %a -- "$d")" = 700 && test "$(stat -c %u -- "$d")" = "$(id -u)"',
                ]))->structuredContent;
                $check(($made['ok'] ?? false) && ($made['result']['exit_code'] ?? null) === 0,
                    'deep private fixture creation/owner/mode witness failed');
                $staged = ($client->callTool('ssh-file-stat', [
                    'target_id' => $target, 'path' => $extra['private_staging_dir'],
                ]))->structuredContent;
                $check(($staged['ok'] ?? false) && ($staged['result']['file']['mode'] ?? null) === '0700',
                    'deep fixture SFTP stat did not confirm private mode: '.($staged['error']['code'] ?? 'mode mismatch'));
            }
            $upload = $send($ownerToken, $path, $bytes, $extra, $framed);
            $body = json_decode((string) $upload->getBody(), true);
            $check($upload->getStatusCode() === 201 && ($body['ok'] ?? false) === true,
                'binary HTTP upload failed for '.$type.' (status='.$upload->getStatusCode().' code='.($body['error']['code'] ?? 'none').')');
            $check(($body['sha256'] ?? null) === hash('sha256', $bytes), 'remote SHA mismatch for '.$type);
            if (in_array($type, ['empty', 'two_fifty_six_kib', 'binary', 'pdf'], true)) {
                $stat = ($client->callTool('ssh-file-stat', [
                    'target_id' => $target, 'path' => $path,
                ]))->structuredContent;
                $check(($stat['result']['file']['size'] ?? -1) === strlen($bytes),
                    'real MCP SDK remote stat mismatch for '.$type);
            }
            if ($type === 'binary') {
                // Create-only retries are not idempotent. A second request must
                // fail without replacing the already verified destination.
                $replay = $send($ownerToken, $path, $bytes);
                $check($replay->getStatusCode() === 409, 'duplicate upload retried and mutated data');
                $changed = $recv($ownerToken, $path, ['expected_sha256' => hash('sha256', 'different-source')]);
                $check($changed['status'] === 409, 'wrong expected remote SHA was accepted');
            }
            $download = $recv($ownerToken, $path, ['expected_sha256' => hash('sha256', $bytes)]);
            $check($download['status'] === 200, 'raw HTTP download failed for '.$type);
            $check($download['size'] === strlen($bytes)
                && hash_equals($download['sha256'], hash('sha256', $bytes))
                && hash_equals($download['headers']['sha256'], hash('sha256', $bytes))
                && (string) strlen($bytes) === $download['headers']['bytes'],
                'client-side whole file SHA/length mismatch for '.$type);
        } finally {
            $clean = ($client->callTool('ssh-command-run', [
                'target_id' => $target, 'command' => ($deepRoot === null ? 'rm -f -- ' : 'rm -rf -- ').escapeshellarg($deepRoot ?? $path),
            ]))->structuredContent;
            $check($clean['ok'] ?? false, 'cleanup failed');
        }
        $tests[$type] = [
            'size' => strlen($bytes), 'sha256' => hash('sha256', $bytes),
            'roundtrip_ms' => round((hrtime(true) - $begin) / 1e6, 2),
            'client_receiving_mode' => 'HTTP binary bytes captured in client-owned private stream',
            'metadata_mode' => $framed ? 'body_framed' : 'legacy_header',
            'remote_path_bytes' => strlen($path),
        ];
    }

    $notFoundPath = '/home/'.$sshUser.'/missing-'.bin2hex(random_bytes(6));
    // Qualify the advertised v2 parser on actual authenticated HTTPS, not
    // only the in-process controller or the legacy metadata header.
    $frame = static fn (string $json, string $bytes): string => pack('N', strlen($json)).$json.$bytes;
    $meta = ['path' => $notFoundPath, 'private_staging_dir' => $stage, 'size' => 4,
        'sha256' => hash('sha256', 'test'), 'overwrite' => false];
    $json = json_encode($meta, JSON_THROW_ON_ERROR);
    $valid = $frame($json, 'test');
    $cases = [
        'invalid_bearer' => ['invalid-bearer', $valid, [], 401, null],
        'disabled_profile' => [$state['disabled_profile_token'], $valid, [], 401, null],
        'hidden_target' => [$state['operator_token'], $valid, [], 404, 'target_not_found'],
        'hidden_target_invalid_frame' => [$state['operator_token'], pack('N', 0), [], 404, 'target_not_found'],
        'conflicting_metadata' => [$ownerToken, $valid, ['X-Gateway-Metadata' => 'e30'], 422, 'invalid_input'],
        'unsupported_encoding' => [$ownerToken, $valid, ['Content-Encoding' => 'gzip'], 422, 'invalid_input'],
        'short_prefix' => [$ownerToken, "\x00\x00", [], 422, 'input_changed'],
        'zero_metadata' => [$ownerToken, pack('N', 0), [], 422, 'invalid_input'],
        'metadata_exceeds_body' => [$ownerToken, pack('N', strlen($json) + 1).$json, [], 422, 'input_changed'],
        'invalid_json' => [$ownerToken, $frame('{', 'test'), [], 422, 'invalid_input'],
        'unknown_field' => [$ownerToken, $frame(json_encode($meta + ['unknown' => true], JSON_THROW_ON_ERROR), 'test'), [], 422, 'invalid_input'],
        'length_mismatch' => [$ownerToken, $frame($json, 'short'), [], 422, 'input_changed'],
        'hash_mismatch' => [$ownerToken, $frame($json, 'fail'), [], 422, 'input_changed'],
    ];
    $bound = $bodyMetadata['max_metadata_bytes'] ?? null;
    $check(is_int($bound) && $bound > strlen($json) && $bound < 4294967295,
        'Unexpected installed framed metadata budget');
    $cases['metadata_exceeds_budget'] = [$ownerToken, pack('N', $bound + 1), [], 422, 'invalid_input'];
    $framedDenials = [];
    foreach ($cases as $label => [$bearer, $bytes, $headers, $status, $code]) {
        $denied = $http->post($url.'/upload', [
            'headers' => $headers + ['Authorization' => 'Bearer '.$bearer,
                'Content-Type' => $bodyMetadata['content_type'], 'Content-Length' => (string) strlen($bytes)],
            'body' => $bytes,
        ]);
        $error = json_decode((string) $denied->getBody(), true)['error']['code'] ?? null;
        $check($denied->getStatusCode() === $status && ($code === null || $error === $code),
            'Unexpected framed denial: '.$label.' (HTTP '.$denied->getStatusCode().', '.($error ?? 'no code').')');
        $framedDenials[$label] = $status;
    }
    // Independently verify absence on the actual remote filesystem, using
    // a command rather than consuming the SFTP rate budget under test.
    $absent = $client->callTool('ssh-command-run', [
        'target_id' => $target, 'command' => 'test ! -e '.escapeshellarg($notFoundPath),
    ])->structuredContent;
    $check(($absent['ok'] ?? false) && ($absent['result']['exit_code'] ?? null) === 0,
        'A rejected framed request created the destination');
    $bad = $send('invalid-bearer', $notFoundPath, 'test');
    $check($bad->getStatusCode() === 401, 'invalid bearer upload not rejected');
    $bad = $send($state['disabled_profile_token'], $notFoundPath, 'test');
    $check($bad->getStatusCode() === 401, 'disabled OAuth profile not rejected');
    $bad = $send($state['operator_token'], $notFoundPath, 'test');
    $check($bad->getStatusCode() === 404, 'operator incorrectly allowed into SSH target');
    $bad = $send($ownerToken, '/root/unauthorized-'.bin2hex(random_bytes(6)), 'test');
    $check($bad->getStatusCode() !== 201, 'unauthorized remote destination accepted');
    $bad = $send($ownerToken, $notFoundPath, 'tamper', ['sha256' => str_repeat('0', 64)]);
    $check($bad->getStatusCode() === 422, 'wrong input hash accepted');
    $bad = $recv($ownerToken, $notFoundPath);
    $check($bad['status'] !== 200, 'missing source returned success');
    $bad = $send($ownerToken, $notFoundPath, 'short', ['size' => 4]);
    $check($bad->getStatusCode() === 422, 'declared length mismatch accepted');
    $bad = $send($ownerToken, $notFoundPath, 'hello', ['expected_size' => 0]);
    $check($bad->getStatusCode() === 422, 'unpaired version accepted');
    // Installed Owner override is 4096 KiB: send ACTUAL bytes above it.
    $bad = $send($ownerToken, $notFoundPath, str_repeat('A', 4096 * 1024 + 1));
    $check($bad->getStatusCode() === 413, 'actual over-budget binary upload not rejected');
    $limit = json_decode((string) $bad->getBody(), true);
    $check(($limit['error']['limit_bytes'] ?? null) === 4096 * 1024
        && ($limit['error']['limiting_layer'] ?? null) === 'gateway.ssh.file_transfer',
        'Owner-selected effective byte budget was not reported safely');

    echo json_encode([
        'outcome' => 'PASS',
        'direction' => 'authorized external PHP MCP SDK client -> binary HTTP sidecar -> real SFTP Target -> binary HTTP sidecar -> client-owned stream',
        'client_mode' => 'SDK Target+binary-mode discovery through MCP target-context; OAuth-bound direct binary upload/download on advertised optional sidecar',
        'model_consumed' => false,
        'chatgpt_host_file_handoff' => 'NOT_TESTED',
        'fixtures' => $tests,
        'framed_denials' => $framedDenials,
        'framed_denied_destination_absent' => true,
        'security_denials' => 'PASS invalid bearer, disabled client, scoped operator, denied destination, bad hash, missing source, wrong length, invalid version, actual oversize, duplicate write, stale source hash',
        'aggregate_ms' => round((hrtime(true) - $startOverall) / 1e6, 2),
        'client_peak_memory_bytes' => memory_get_peak_usage(true),
    ], JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT)."\n";
} finally {
    $client->disconnect();
}
