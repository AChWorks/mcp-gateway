<?php

declare(strict_types=1);

namespace App\Support\Updater;

use McpGatewayUpdate\WebUpdater;
use Throwable;
use ZipArchive;

/**
 * Orchestrates the existing staged browser engine. The detached worker makes
 * Stage and Finish requests to the configured local site's HTTPS origin, so
 * the old and fresh web SAPI (including its OPcache) execute those phases.
 * Browser disconnection does not control execution. No session credentials
 * are persisted: the initial private pipe carries the existing session only.
 */
final class OnlineUpdate
{
    private readonly string $state;

    private readonly string $lock;

    public function __construct(private readonly string $base, private readonly OfficialReleases $releases)
    {
        $private = $base.'/storage/app/private';
        $this->state = $private.'/online-update.json';
        $this->lock = $private.'/online-update.lock';
    }

    public static function origin(string $url, string $requestHost): string
    {
        $parts = parse_url($url);
        if (! is_array($parts) || ($parts['scheme'] ?? null) !== 'https' || ! isset($parts['host'])
            || isset($parts['user']) || isset($parts['pass'])
            || isset($parts['query']) || isset($parts['fragment'])
            || ! in_array($parts['path'] ?? '', ['', '/'], true)) {
            throw new UpdateFailure('Online update requires the configured APP_URL to be the HTTPS site origin. The manual ZIP path remains available.');
        }
        $host = strtolower($parts['host']);
        $port = $parts['port'] ?? 443;
        $authority = $host.($port === 443 ? '' : ':'.$port);
        if (strtolower($requestHost) !== $authority && ($port !== 443 || strtolower($requestHost) !== $host.':443')) {
            throw new UpdateFailure('Open the updater at the configured HTTPS APP_URL before starting an online update.');
        }

        return 'https://'.$authority;
    }

    public static function readiness(): ?string
    {
        foreach (['proc_open', 'proc_close', 'flock'] as $function) {
            if (! function_exists($function)) {
                return 'PHP '.$function.' is unavailable to the web worker. Use the manual Update ZIP or enable the site-specific native worker capability.';
            }
        }
        if (! @is_executable(PHP_BINDIR.'/php')) {
            return 'The matching PHP CLI is unavailable to the web worker. Use the manual Update ZIP or check the site-specific PHP CLI path and open_basedir.';
        }

        return null;
    }

    /** @param array<string,mixed> $pin */
    public function start(array $pin, string $installed, string $origin, string $sessionCookie, string $csrf, string $browser): void
    {
        if (($reason = self::readiness()) !== null) {
            throw new UpdateFailure($reason);
        }
        $lock = $this->acquire(false);
        try {
            $previous = $this->read();
            if ($previous !== null && ! in_array($previous['phase'] ?? '', ['completed', 'failed'], true)) {
                throw new UpdateFailure('An existing online update needs reconciliation. No second operation was started.');
            }
            $this->assertUnstaged($installed);

            $id = bin2hex(random_bytes(16));
            $worker = bin2hex(random_bytes(32));
            $record = [
                'id' => $id, 'from' => $installed, 'to' => $pin['version'],
                'release_id' => $pin['id'], 'asset_ids' => array_column($pin['assets'], 'id'),
                'browser_hash' => hash('sha256', $browser), 'worker_hash' => hash('sha256', $worker),
                'phase' => 'queued', 'updated_at' => time(),
            ];
            $this->write($record);
            $input = json_encode([
                'id' => $id, 'pin' => $pin, 'origin' => $origin, 'cookie' => $sessionCookie,
                'csrf' => $csrf, 'browser' => $browser, 'worker' => $worker,
            ], JSON_THROW_ON_ERROR);

            // The shell only detaches fixed local argv; all private values
            // enter the worker through stdin, never argv, environment or disk.
            $process = @proc_open(
                ['/bin/sh', '-c', 'exec 3<&0; nohup "$1" "$2" <&3 >/dev/null 2>&1 &', 'gateway-updater', PHP_BINDIR.'/php', __DIR__.'/online-worker.php'],
                [0 => ['pipe', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']],
                $pipes,
                $this->base,
            );
            if (! is_resource($process)) {
                $record['phase'] = 'failed';
                $record['message'] = 'The independent PHP worker could not be launched. No package was staged.';
                $this->write($record);
                throw new UpdateFailure($record['message']);
            }
            $written = fwrite($pipes[0], $input);
            fclose($pipes[0]);
            $exit = proc_close($process);
            if ($written !== strlen($input) || $exit !== 0) {
                // A possibly dispatched worker must not be replayed. The
                // journal is authoritative until the worker reconciles it.
                throw new UpdateFailure('Worker launch acknowledgement was incomplete. Check update status; do not start again.');
            }
        } finally {
            $this->release($lock);
        }
    }

    /**
     * CLI-only independent worker, invoked with private pipe input.
     *
     * @param  array<string,mixed>  $input
     */
    public function run(array $input): void
    {
        $lock = $this->acquire(true);
        $record = null;
        $scratch = null;
        $published = false;
        $admitted = false;
        try {
            $record = $this->read();
            if ($record === null || ($record['phase'] ?? null) !== 'queued'
                || ($record['id'] ?? null) !== ($input['id'] ?? null)
                || ! hash_equals($record['worker_hash'], hash('sha256', $input['worker']))
                || ! hash_equals($record['browser_hash'], hash('sha256', $input['browser']))) {
                throw new UpdateFailure('The independent worker does not match an admitted update.');
            }
            $admitted = true;
            $this->assertUnstaged($record['from']);
            $this->phase($record, 'downloading');
            if (! class_exists(ZipArchive::class)) {
                throw new UpdateFailure('The matching PHP CLI does not provide ZipArchive. Use the manual Update ZIP or enable the PHP ZIP extension for this site.');
            }
            [$probe] = $this->site($input, '/update/');
            if ($probe !== 204) {
                throw new UpdateFailure('The independent worker could not verify the configured HTTPS origin and existing Owner session. No package was staged.');
            }
            $this->releases->confirm($input['pin'], $record['from']);
            $directory = $this->base.'/.gateway-online-update-'.$record['id'];
            if (! mkdir($directory, 0700)) {
                throw new UpdateFailure('Could not create private release staging.');
            }
            $scratch = $directory;
            $zip = $this->releases->download($input['pin'], $scratch);
            $this->extract($zip, $scratch.'/extracted');
            $extracted = $scratch.'/extracted';
            if (trim((string) file_get_contents($extracted.'/update/UPDATE_VERSION')) !== $record['to']) {
                throw new UpdateFailure('The extracted official update version did not match the selected release.');
            }
            [$probe] = $this->site($input, '/update/');
            if ($probe !== 204) {
                throw new UpdateFailure('The Owner session or configured HTTPS origin could not be verified before staging. No package was staged.');
            }
            $this->assertUnstaged($record['from']);
            $this->phase($record, 'staging');
            // From this point, uncertain publication is retained for the
            // operator instead of deleting potentially recoverable state.
            $published = true;
            if (! rename($extracted.'/update', $this->base.'/update')
                || ! rename($extracted.'/public/update', $this->base.'/public/update')) {
                throw new UpdateFailure('Could not publish the verified temporary update staging. Inspect staging before retrying.');
            }

            [$status, $body] = $this->site($input, '/update/');
            if ($status !== 200 || ! str_contains($body, 'id="start-update"')) {
                throw new UpdateFailure('The site HTTPS preflight could not establish the existing Owner session and update package. No Stage request was sent.');
            }
            // Real web SAPI Stage: old application preflight, private backup,
            // maintenance, replacement, manifest and opcode invalidation.
            [$status] = $this->site($input, '/update/', ['action' => 'start', '_token' => $input['csrf']]);
            $state = $this->engineState();
            if ($status !== 303 || ($state['phase'] ?? null) !== 'files-replaced'
                || ($state['from'] ?? null) !== $record['from'] || ($state['to'] ?? null) !== $record['to']
                || ($state['browser_token_hash'] ?? null) !== $record['browser_hash']
                || ! is_string($state['continuation_token'] ?? null)) {
                throw new UpdateFailure('Stage did not establish the expected verified pre-migration journal. Do not replay it.');
            }
            $this->phase($record, 'postflight');
            // Separate HTTP request: fresh web runtime, not a second Artisan
            // invocation in the process that loaded the old Composer tree.
            [$status, $body] = $this->site($input, '/update/', [
                'action' => 'finish', 'continuation' => $state['continuation_token'],
            ]);
            if ($status !== 200 || ! str_contains($body, 'MCP Gateway Updated')
                || trim((string) file_get_contents($this->base.'/VERSION')) !== $record['to']
                || is_file($this->base.'/storage/framework/down')) {
                throw new UpdateFailure('Finish or its cleanup could not be confirmed. Preserve the update journal and backup; do not replay migrations.');
            }
            $this->phase($record, 'verifying');
            [$health] = $this->site($input, '/up?gateway-update='.$record['id'], null, false);
            if ($health !== 200) {
                throw new UpdateFailure('The installed update passed engine postflight, but public HTTP health is unverified. Inspect the running site.');
            }
            $this->removeScratch($scratch);
            $scratch = null;
            $this->settleTerminal($record, null);
        } catch (Throwable $exception) {
            if ($admitted && is_array($record)) {
                // Only controlled orchestration errors are presented. Never
                // expose raw HTTP bodies, cookies, filesystem or DB errors.
                $message = $exception instanceof UpdateFailure ? $exception->getMessage() : 'The independent updater stopped unexpectedly.';
                if (is_string($scratch)) {
                    try {
                        $this->removeScratch($scratch);
                        $scratch = null;
                    } catch (Throwable) {
                        $published = true;
                        $message .= ' Private download cleanup also needs attention.';
                    }
                }
                $verified = isset($record['terminal_outcome']);
                $this->phase($record, $verified ? 'cleanup-required' : ($published ? 'attention' : 'failed'), $message);
            }
            error_log('MCP Gateway online updater stopped: '.$exception::class);
        } finally {
            $this->release($lock);
        }
    }

    /**
     * Reconcile an idle admission without replaying Stage/Finish. A terminal
     * engine result must first be independently proved by the existing
     * private recovery CLI, then acknowledged durably under both locks.
     *
     * @return array<string,mixed>
     */
    public function reconcile(bool $apply): array
    {
        $lock = $this->acquire(false);
        try {
            $record = $this->read();
            if ($record === null) {
                return ['phase' => 'none', 'reconcilable' => false];
            }
            $receipt = [
                'phase' => $record['phase'], 'from' => $record['from'] ?? null,
                'to' => $record['to'] ?? null, 'id' => $record['id'] ?? null,
                'reconcilable' => false,
            ];
            $id = $record['id'] ?? null;
            if (! is_string($id) || preg_match('/^[a-f0-9]{32}$/D', $id) !== 1) {
                throw new UpdateFailure('The private online journal identity is invalid.');
            }
            if (in_array($record['phase'], ['completed', 'failed'], true)) {
                return $receipt;
            }
            $engine = $this->engineState();
            if ($engine !== null) {
                if (! in_array($engine['phase'] ?? null, ['completed', 'recovery-completed'], true)) {
                    if ($apply) {
                        throw new UpdateFailure('Stage, recovery or postflight is still uncertain. Follow the existing engine recovery procedure; no cleanup is permitted.');
                    }

                    return $receipt;
                }
                $proof = $this->checkTerminal();
                $receipt['reconcilable'] = true;
                $receipt['outcome'] = $proof['outcome'];
                if ($apply) {
                    $this->removeAdmissionScratch($id);
                    $this->settleTerminal($record, $proof);
                    $receipt['phase'] = $record['phase'];
                }

                return $receipt;
            }

            $unstarted = in_array($record['phase'], ['queued', 'downloading'], true);
            $outcome = $record['terminal_outcome'] ?? null;
            $cleanup = $record['phase'] === 'cleanup-required'
                && in_array($outcome, ['completed', 'recovered'], true)
                && is_string($record['terminal_engine_sha256'] ?? null)
                && preg_match('/^[a-f0-9]{64}$/D', $record['terminal_engine_sha256']) === 1;
            if (! $unstarted && ! $cleanup) {
                if ($apply) {
                    throw new UpdateFailure('No safely reconcilable online admission. A missing engine journal or installed VERSION alone cannot establish a terminal outcome.');
                }

                return $receipt;
            }
            $version = $unstarted || $outcome === 'recovered' ? ($record['from'] ?? null) : ($record['to'] ?? null);
            if (! is_string($version)) {
                throw new UpdateFailure('The private online journal version is invalid.');
            }
            $this->assertUnstaged($version);
            $receipt['reconcilable'] = true;
            if ($apply) {
                $this->removeAdmissionScratch($id);
                $this->phase($record, $unstarted || $outcome === 'recovered' ? 'failed' : 'completed',
                    $unstarted
                        ? 'The local operator reconciled an interrupted pre-staging attempt. No engine staging or migration state was present.'
                        : $this->terminalMessage((string) $outcome));
                $receipt['phase'] = $record['phase'];
            }

            return $receipt;
        } finally {
            $this->release($lock);
        }
    }

    /** @return array<string,mixed> */
    private function checkTerminal(): array
    {
        $script = $this->base.'/update/Recover.php';
        if (! is_file($script) || is_link($script)) {
            throw new UpdateFailure('The existing private engine recovery command is unavailable.');
        }
        $process = proc_open([PHP_BINARY, $script, '--check-online-terminal'], [
            0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w'],
        ], $pipes, $this->base);
        if (! is_resource($process)) {
            throw new UpdateFailure('Could not launch the independent terminal recovery check.');
        }
        $output = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        if (proc_close($process) !== 0 || ! is_string($output)
            || preg_match('/^ONLINE_TERMINAL_PROOF=(.+)$/m', $output, $match) !== 1) {
            throw new UpdateFailure('Terminal engine proof, backup, migration ledger or HTTP readiness could not be verified. Inspect php update/Recover.php --check-online-terminal as the site worker.');
        }
        $proof = json_decode($match[1], true, 512, JSON_THROW_ON_ERROR);
        if (! is_array($proof)) {
            throw new UpdateFailure('The terminal recovery proof is invalid.');
        }

        return $proof;
    }

    /** @param array<string,mixed> $record
     * @param  array<string,mixed>|null  $proof
     */
    private function settleTerminal(array &$record, ?array $proof): void
    {
        $script = $this->base.'/update/WebUpdater.php';
        if (! is_file($script) || is_link($script)) {
            throw new UpdateFailure('The retained engine is unavailable for terminal cleanup.');
        }
        require_once $script;
        $engine = new WebUpdater($this->base, $this->base.'/update');
        $warning = $engine->finalizeOnlineTerminal($record, $proof, function (array $verified) use (&$record): void {
            // A durable acknowledgement precedes any engine cleanup. If
            // cleanup or its response is interrupted, the verified outcome
            // survives without a second migration or a blind journal reset.
            $record['terminal_outcome'] = $verified['outcome'];
            $record['terminal_engine_sha256'] = $verified['state_sha256'];
            $this->phase($record, 'cleanup-required', 'Terminal engine outcome and HTTP readiness verified; cleanup is outstanding.');
        });
        $outcome = (string) $record['terminal_outcome'];
        if ($warning !== null || $this->engineState() !== null || is_dir($this->base.'/update') || is_dir($this->base.'/public/update')) {
            $this->phase($record, 'cleanup-required', $this->terminalMessage($outcome).' '.($warning ?? 'Temporary staging remains; operator cleanup is required.'));

            return;
        }
        $this->phase($record, $outcome === 'recovered' ? 'failed' : 'completed', $this->terminalMessage($outcome));
    }

    private function terminalMessage(string $outcome): string
    {
        return $outcome === 'recovered'
            ? 'Previous managed runtime restored; unchanged migration ledger and public HTTP readiness verified. Original recovery backups retained.'
            : 'Update engine, maintenance exit and public HTTP health verified.';
    }

    private function removeAdmissionScratch(string $id): void
    {
        $scratch = $this->base.'/.gateway-online-update-'.$id;
        if (is_link($scratch)) {
            throw new UpdateFailure('The private download staging identity is unsafe.');
        }
        if (is_dir($scratch)) {
            $this->removeScratch($scratch);
        }
    }

    private function assertUnstaged(string $installed): void
    {
        foreach (['update', 'public/update', 'storage/app/private/update-state.json', 'storage/framework/down'] as $relative) {
            if (file_exists($this->base.'/'.$relative) || is_link($this->base.'/'.$relative)) {
                throw new UpdateFailure('Existing manual staging, maintenance or recovery state requires reconciliation before an online update.');
            }
        }
        if (trim((string) file_get_contents($this->base.'/VERSION')) !== $installed
            || ! is_file($this->base.'/storage/app/private/installed')
            || is_file($this->base.'/composer.lock') || is_dir($this->base.'/.git')) {
            throw new UpdateFailure('The installed deployment identity changed or this is a source checkout.');
        }
    }

    /** @return array<string,mixed>|null */
    private function engineState(): ?array
    {
        $path = $this->base.'/storage/app/private/update-state.json';
        if (! file_exists($path) && ! is_link($path)) {
            return null;
        }
        if (is_link($path) || ! is_file($path)) {
            throw new UpdateFailure('The engine journal is unsafe.');
        }
        $state = json_decode((string) file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);
        if (! is_array($state) || ! is_string($state['phase'] ?? null)) {
            throw new UpdateFailure('The engine journal is invalid.');
        }

        return $state;
    }

    /** Validate all archive paths/types before extracting any member. */
    private function extract(string $path, string $destination): void
    {
        $zip = new ZipArchive;
        if ($zip->open($path, ZipArchive::RDONLY) !== true) {
            throw new UpdateFailure('The official update ZIP could not be opened.');
        }
        try {
            $seen = [];
            for ($i = 0; $i < $zip->numFiles; $i++) {
                $name = $zip->getNameIndex($i);
                if (! is_string($name) || ! preg_match('#^(?:update(?:/|$)|public/update(?:/|$))#D', $name)
                    || preg_match('#(^|/)(?:\.|\.\.)(/|$)|//|[\\\\\x00-\x1F\x7F]#', $name)
                    || ($name === 'update' || (str_starts_with($name, 'public/') && ! in_array($name, ['public/update/', 'public/update/index.php'], true)))
                    || isset($seen[rtrim($name, '/')])) {
                    throw new UpdateFailure('The official update ZIP contains an unsafe or duplicate path.');
                }
                $seen[rtrim($name, '/')] = true;
                if ($zip->getExternalAttributesIndex($i, $opsys, $attributes) && $opsys === ZipArchive::OPSYS_UNIX
                    && ! in_array(($attributes >> 16) & 0170000, [0100000, 0040000, 0], true)) {
                    throw new UpdateFailure('The official update ZIP contains a non-regular file.');
                }
            }
            if (! mkdir($destination, 0700) || ! $zip->extractTo($destination)) {
                throw new UpdateFailure('Could not extract the verified release in private staging.');
            }
        } finally {
            $zip->close();
        }
        $publicEntry = $destination.'/public/update/index.php';
        $entryDigest = $destination.'/update/PUBLIC_ENTRY_SHA256';
        if (! is_file($publicEntry) || ! is_file($entryDigest)
            || ! hash_equals(trim((string) file_get_contents($entryDigest)), (string) hash_file('sha256', $publicEntry))) {
            throw new UpdateFailure('The official update public entrypoint does not match its package checksum.');
        }
        if (! is_file($destination.'/public/update/index.php') || ! is_file($destination.'/update/WebUpdater.php')
            || ! is_file($destination.'/update/UPDATE_VERSION')
            || ! chmod($destination.'/public/update', 0755) || ! chmod($destination.'/public/update/index.php', 0644)) {
            throw new UpdateFailure('The official update ZIP is incomplete or the public staging permissions could not be set.');
        }
    }

    /**
     * @param  array<string,mixed>  $input
     * @param  array<string,string>|null  $post
     * @return array{int,string}
     */
    private function site(array $input, string $path, ?array $post = null, bool $authenticated = true): array
    {
        $curl = curl_init($input['origin'].$path);
        $headers = ['Cache-Control: no-cache'];
        if ($authenticated) {
            $headers[] = 'X-Gateway-Update-Worker: '.$input['worker'];
        }
        $options = [
            CURLOPT_HTTPHEADER => $headers, CURLOPT_PROXY => '',
            CURLOPT_PROTOCOLS_STR => 'HTTPS', CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 15, CURLOPT_RETURNTRANSFER => true,
            CURLOPT_USERAGENT => 'MCP-Gateway-Local-Updater',
        ];
        if ($authenticated) {
            $options[CURLOPT_COOKIE] = $input['cookie'].'; mcp_gateway_update_session='.$input['browser'];
        }
        if (($path === '/update/' && $post === null) || ! $authenticated) {
            $options[CURLOPT_TIMEOUT] = 30;
        }
        if ($post !== null) {
            $options[CURLOPT_POST] = true;
            $options[CURLOPT_POSTFIELDS] = http_build_query($post, '', '&', PHP_QUERY_RFC3986);
        }
        curl_setopt_array($curl, $options);
        $body = curl_exec($curl);
        if ($body === false) {
            throw new UpdateFailure('The configured site HTTPS request did not return a verified response. Inspect the retained update state before retrying.');
        }

        return [curl_getinfo($curl, CURLINFO_RESPONSE_CODE), $body];
    }

    /** @return array<string,mixed>|null */
    private function read(): ?array
    {
        if (! file_exists($this->state) && ! is_link($this->state)) {
            return null;
        }
        if (is_link($this->state)) {
            throw new UpdateFailure('Private online update state is not safe.');
        }

        $record = json_decode((string) file_get_contents($this->state), true, 512, JSON_THROW_ON_ERROR);
        if (! is_array($record) || ! is_string($record['phase'] ?? null)) {
            throw new UpdateFailure('The private online update journal is invalid.');
        }

        return $record;
    }

    /** @param array<string,mixed> $record */
    private function phase(array &$record, string $phase, ?string $message = null): void
    {
        $record['phase'] = $phase;
        $record['updated_at'] = time();
        $record['message'] = $message;
        $this->write($record);
    }

    /** @param array<string,mixed> $record */
    private function write(array $record): void
    {
        if (is_link($this->state)) {
            throw new UpdateFailure('The private online update journal is unsafe.');
        }
        $temporary = tempnam(dirname($this->state), '.online-update-');
        if ($temporary === false) {
            throw new UpdateFailure('Could not create the private online update journal.');
        }
        try {
            $handle = fopen($temporary, 'wb');
            if ($handle === false) {
                throw new UpdateFailure('Could not open the private online update journal.');
            }
            try {
                $data = json_encode($record, JSON_THROW_ON_ERROR);
                if (! chmod($temporary, 0600) || fwrite($handle, $data) !== strlen($data)
                    || ! fflush($handle) || ! fsync($handle)) {
                    throw new UpdateFailure('Could not persist the online update journal.');
                }
            } finally {
                fclose($handle);
            }
            if (! rename($temporary, $this->state)) {
                throw new UpdateFailure('Could not commit the online update journal.');
            }
            $directory = fopen(dirname($this->state), 'r');
            if ($directory === false) {
                throw new UpdateFailure('Could not open the private journal directory.');
            }
            try {
                if (! fsync($directory)) {
                    throw new UpdateFailure('Could not persist the private journal directory.');
                }
            } finally {
                fclose($directory);
            }
        } finally {
            if (is_file($temporary)) {
                unlink($temporary);
            }
        }
    }

    /** @return resource */
    private function acquire(bool $wait)
    {
        if (is_link($this->lock)) {
            throw new UpdateFailure('Private online update lock is unsafe.');
        }
        $handle = fopen($this->lock, 'c');
        if ($handle === false || ! chmod($this->lock, 0600) || ! flock($handle, LOCK_EX | ($wait ? 0 : LOCK_NB))) {
            if (is_resource($handle)) {
                fclose($handle);
            }
            throw new UpdateFailure('An online update is already running or its lock is unavailable.');
        }

        return $handle;
    }

    /** @param resource $lock */
    private function release($lock): void
    {
        flock($lock, LOCK_UN);
        fclose($lock);
    }

    private function removeScratch(string $path): void
    {
        if (is_link($path) || ! is_dir($path)) {
            if (! @unlink($path) && (file_exists($path) || is_link($path))) {
                throw new UpdateFailure('Could not remove the private downloaded asset.');
            }

            return;
        }
        foreach (new \FilesystemIterator($path, \FilesystemIterator::SKIP_DOTS) as $entry) {
            $this->removeScratch($entry->getPathname());
        }
        if (! @rmdir($path)) {
            throw new UpdateFailure('Could not remove the private download directory.');
        }
    }
}
