<?php

declare(strict_types=1);

use App\Support\Updater\OfficialReleases;
use App\Support\Updater\OnlineUpdate;
use App\Support\Updater\UpdateFailure;

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit(1);
}
require __DIR__.'/UpdateFailure.php';
require __DIR__.'/OfficialReleases.php';
require __DIR__.'/OnlineUpdate.php';

try {
    umask(0022);
    $updater = new OnlineUpdate(dirname(__DIR__, 3), new OfficialReleases);
    $arguments = $argv ?? [];
    if (count($arguments) > 1) {
        if (count($arguments) !== 2 || ! in_array($arguments[1], ['--check', '--reconcile'], true)
            || ! function_exists('posix_geteuid') || posix_geteuid() === 0) {
            throw new UpdateFailure('Usage: run as the site unprivileged PHP worker: php app/Support/Updater/online-worker.php --check|--reconcile');
        }
        echo json_encode($updater->reconcile($arguments[1] === '--reconcile'), JSON_THROW_ON_ERROR)."\n";
        exit(0);
    }
    $input = json_decode(stream_get_contents(STDIN), true, 512, JSON_THROW_ON_ERROR);
    $updater->run($input);
} catch (Throwable $exception) {
    error_log('MCP Gateway independent updater failed: '.$exception::class);
    if (($argc ?? 0) > 1 && $exception instanceof UpdateFailure) {
        fwrite(STDERR, $exception->getMessage()."\n");
    }
    exit(1);
}
