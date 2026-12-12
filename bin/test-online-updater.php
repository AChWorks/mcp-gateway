<?php

declare(strict_types=1);

use App\Support\Updater\OfficialReleases;
use App\Support\Updater\OnlineUpdate;
use App\Support\Updater\UpdateFailure;

require __DIR__.'/../app/Support/Updater/UpdateFailure.php';
require __DIR__.'/../app/Support/Updater/OfficialReleases.php';
require __DIR__.'/../app/Support/Updater/OnlineUpdate.php';

function check(bool $condition, string $message): void
{
    if (! $condition) {
        throw new RuntimeException($message);
    }
}

function refused(callable $action, string $message): void
{
    try {
        $action();
    } catch (UpdateFailure) {
        return;
    }
    throw new RuntimeException($message);
}

function releaseFixture(string $version, array $baselines, int $id, string $bytes): array
{
    $name = 'mcp-gateway-update-v'.$version.'.zip';
    $checksum = hash('sha256', $bytes).'  '.$name."\n";

    return [
        'id' => $id, 'tag_name' => 'v'.$version, 'draft' => false, 'prerelease' => false,
        'published_at' => '2026-12-12T00:00:00Z', 'immutable' => true,
        'body' => "Synthetic test release\n<!-- gateway-update-baselines: ".implode(' ', $baselines)." -->\n",
        'assets' => [
            ['name' => $name, 'state' => 'uploaded', 'id' => $id + 1, 'size' => strlen($bytes)],
            ['name' => $name.'.sha256', 'state' => 'uploaded', 'id' => $id + 2, 'size' => strlen($checksum)],
        ],
    ];
}

$bytes = 'synthetic official asset';
$compatible = releaseFixture('3.6.0', ['3.5.0', '3.5.1', '3.5.2'], 100, $bytes);
$latest = releaseFixture('3.7.0', ['3.6.0', '3.6.1', '3.6.2'], 200, $bytes);
$otherMajor = releaseFixture('4.0.0', ['3.6.0'], 300, $bytes);
$draft = array_replace(releaseFixture('5.0.0', ['3.5.0'], 400, $bytes), ['draft' => true]);
$pre = array_replace(releaseFixture('5.0.1', ['3.5.0'], 500, $bytes), ['prerelease' => true]);
$fixture = [$compatible, $latest, $otherMajor, $draft, $pre];
$paths = [];
$catalog = new OfficialReleases(static function (string $path, string $accept, $sink) use (&$paths, $fixture, $compatible, $bytes): string {
    $paths[] = $path;
    if ($path === '/releases?per_page=100&page=1') {
        return json_encode($fixture, JSON_THROW_ON_ERROR);
    }
    if ($path === '/releases/100') {
        return json_encode($compatible, JSON_THROW_ON_ERROR);
    }
    if ($path === '/releases/assets/101') {
        check($accept === 'application/octet-stream' && is_resource($sink), 'Download was not streamed.');
        fwrite($sink, $bytes);

        return '';
    }
    if ($path === '/releases/assets/102') {
        fwrite($sink, hash('sha256', $bytes)."  mcp-gateway-update-v3.6.0.zip\n");

        return '';
    }
    throw new RuntimeException('Unexpected release API path.');
});
foreach (['3.5.0', '3.5.1', '3.5.2'] as $from) {
    $found = $catalog->discover($from);
    check($found['latest'] === '4.0.0' && $found['compatible']['version'] === '3.6.0', 'Rolling direct compatibility or stable selection failed.');
}
check($catalog->discover('3.4.4')['compatible'] === null, 'Unqualified baseline accepted.');
check($catalog->discover('3.7.0')['compatible'] === null, 'Downgrade or different major accepted.');
foreach ([
    ['immutable' => false],
    ['body' => 'No baseline metadata'],
    ['body' => '<!-- gateway-update-baselines: 3.5.0 3.5.1 3.5.2 3.5.3 -->'],
    ['assets' => [$compatible['assets'][0]]],
    ['assets' => [$compatible['assets'][0], $compatible['assets'][0], $compatible['assets'][1]]],
    ['assets' => 'invalid'],
] as $invalid) {
    check(OfficialReleases::pin(array_replace($compatible, $invalid), '3.5.0') === null, 'Invalid release selected.');
}
$pin = $catalog->discover('3.5.0')['compatible'];
$catalog->confirm($pin, '3.5.0');
$changed = $pin;
$changed['assets'][0]['id'] = 999;
refused(fn () => $catalog->confirm($changed, '3.5.0'), 'Changed asset pin accepted.');
check(OnlineUpdate::origin('https://gateway.example.test:8443', 'gateway.example.test:8443') === 'https://gateway.example.test:8443', 'HTTPS origin mismatch.');
foreach (['http://gateway.example.test', 'https://another.example.test', 'https://user@gateway.example.test', 'https://gateway.example.test/a'] as $url) {
    refused(fn () => OnlineUpdate::origin($url, 'gateway.example.test'), 'Unbound or unsafe origin accepted.');
}

$root = sys_get_temp_dir().'/gateway-online-guard-'.bin2hex(random_bytes(8));
mkdir($root, 0700);
try {
    check(file_get_contents($catalog->download($pin, $root)) === $bytes, 'Pinned download bytes differ.');
    foreach (['bad-checksum', 'truncated'] as $fault) {
        $sub = $root.'/'.$fault;
        mkdir($sub, 0700);
        $bad = new OfficialReleases(static function ($path, $accept, $sink) use ($bytes, $fault): string {
            fwrite($sink, str_ends_with($path, '/101')
                ? ($fault === 'truncated' ? 'x' : $bytes)
                : str_repeat('0', 64)."  mcp-gateway-update-v3.6.0.zip\n");

            return '';
        });
        refused(fn () => $bad->download($pin, $sub), 'Corrupt or incomplete release accepted.');
    }
    if (! class_exists(ZipArchive::class)) {
        throw new RuntimeException('ZIP extension is required in the online-updater test environment.');
    }
    $extract = new ReflectionMethod(OnlineUpdate::class, 'extract');
    $updater = new OnlineUpdate($root, $catalog);
    foreach (['valid', 'outside', 'public-extra', 'symlink', 'digest'] as $case) {
        $zip = new ZipArchive;
        $path = $root.'/'.$case.'.zip';
        check($zip->open($path, ZipArchive::CREATE) === true, 'Fixture archive unavailable.');
        $zip->addFromString('update/UPDATE_VERSION', "3.6.0\n");
        $zip->addFromString('update/WebUpdater.php', 'fixture');
        $zip->addFromString('public/update/index.php', 'entry');
        $zip->addFromString('update/PUBLIC_ENTRY_SHA256', $case === 'digest' ? str_repeat('0', 64) : hash('sha256', 'entry'));
        if ($case === 'outside') {
            $zip->addFromString('update/../outside.txt', 'unsafe fixture');
        } elseif ($case === 'public-extra') {
            $zip->addFromString('public/update/extra.txt', 'unexpected fixture');
        } elseif ($case === 'symlink') {
            $zip->addFromString('update/link', 'outside.txt');
            $zip->setExternalAttributesName('update/link', ZipArchive::OPSYS_UNIX, 0120777 << 16);
        }
        $zip->close();
        $action = fn () => $extract->invoke($updater, $path, $root.'/'.$case.'-extracted');
        if ($case === 'valid') {
            $action();
            check(file_get_contents($root.'/valid-extracted/public/update/index.php') === 'entry', 'Valid extraction failed.');
        } else {
            refused($action, 'Unsafe or corrupted archive accepted: '.$case);
        }
    }
    check(! file_exists($root.'/outside.txt'), 'Archive escaped its staging directory.');

    // Reconcile only stopped, proven pre-stage admissions or known cleanup.
    mkdir($root.'/storage/app/private', 0700, true);
    file_put_contents($root.'/storage/app/private/installed', 'fixture');
    file_put_contents($root.'/VERSION', "3.5.0\n");
    $journal = $root.'/storage/app/private/online-update.json';
    $id = str_repeat('a', 32);
    $record = [
        'id' => $id, 'phase' => 'queued', 'from' => '3.5.0', 'to' => '3.6.0',
        'worker_hash' => hash('sha256', 'right-worker'), 'browser_hash' => hash('sha256', 'right-browser'),
    ];
    file_put_contents($journal, json_encode($record, JSON_THROW_ON_ERROR));
    $updater->run(['id' => $id, 'worker' => 'wrong-worker', 'browser' => 'right-browser']);
    check(json_decode(file_get_contents($journal), true, 512, JSON_THROW_ON_ERROR) === $record, 'Invalid worker proof changed an admitted journal.');
    check($updater->reconcile(false)['reconcilable'], 'Stopped pre-stage admission not reconciled.');
    $held = fopen($root.'/storage/app/private/online-update.lock', 'c');
    check(flock($held, LOCK_EX | LOCK_NB), 'Fixture lock unavailable.');
    refused(fn () => $updater->reconcile(true), 'Reconciliation accepted while another worker held its lock.');
    flock($held, LOCK_UN);
    fclose($held);
    mkdir($root.'/update');
    refused(fn () => $updater->reconcile(true), 'Reconciliation accepted with staged engine files.');
    rmdir($root.'/update');
    check($updater->reconcile(true)['phase'] === 'failed', 'Safe pre-stage reconciliation failed.');
    $record['phase'] = 'attention';
    file_put_contents($journal, json_encode($record, JSON_THROW_ON_ERROR));
    check(! $updater->reconcile(false)['reconcilable'], 'Uncertain Stage declared safe.');
    refused(fn () => $updater->reconcile(true), 'Uncertain Stage reconciliation accepted.');
    // An installed target alone is not evidence of a terminal update.
    $record['phase'] = 'cleanup-required';
    file_put_contents($journal, json_encode($record, JSON_THROW_ON_ERROR));
    file_put_contents($root.'/VERSION', "3.6.0\n");
    check(! $updater->reconcile(false)['reconcilable'], 'A cleanup record without engine evidence was accepted.');
    refused(fn () => $updater->reconcile(true), 'Cleanup without engine evidence was accepted.');
    $record['terminal_outcome'] = 'completed';
    $record['terminal_engine_sha256'] = str_repeat('b', 64);
    file_put_contents($journal, json_encode($record, JSON_THROW_ON_ERROR));
    check($updater->reconcile(true)['phase'] === 'completed', 'Verified cleanup reconciliation failed.');
    $record['terminal_outcome'] = 'recovered';
    file_put_contents($journal, json_encode($record, JSON_THROW_ON_ERROR));
    file_put_contents($root.'/VERSION', "3.5.0\n");
    check($updater->reconcile(true)['phase'] === 'failed', 'Verified recovery cleanup did not restore a retryable baseline.');
    unset($record['terminal_outcome'], $record['terminal_engine_sha256']);
    $record['phase'] = 'attention';
    file_put_contents($journal, json_encode($record, JSON_THROW_ON_ERROR));
    $enginePath = $root.'/storage/app/private/update-state.json';
    foreach (['files-replaced', 'migrate', 'failed-after-migration-start', 'recovery-http-unverified', 'failed-before-migration-backup'] as $phase) {
        file_put_contents($enginePath, json_encode(['phase' => $phase], JSON_THROW_ON_ERROR));
        check(! $updater->reconcile(false)['reconcilable'], 'Uncertain engine phase accepted: '.$phase);
        refused(fn () => $updater->reconcile(true), 'Uncertain engine phase reconciled: '.$phase);
        check(is_file($enginePath), 'Uncertain engine evidence was removed.');
    }
    unlink($enginePath);

} finally {
    $remove = static function (string $path) use (&$remove): void {
        if (! is_dir($path) || is_link($path)) {
            unlink($path);

            return;
        }
        foreach (new FilesystemIterator($path, FilesystemIterator::SKIP_DOTS) as $entry) {
            $remove($entry->getPathname());
        }
        rmdir($path);
    };
    $remove($root);
}

echo "PASS: official immutable release selection, rolling baselines, exact asset pin, checksum, archive path/type, same-origin and local admission reconciliation guards.\n";
