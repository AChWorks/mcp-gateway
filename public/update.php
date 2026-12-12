<?php

declare(strict_types=1);

use App\Domain\Access\GatewayRole;
use App\Models\User;
use App\Support\Updater\OfficialReleases;
use App\Support\Updater\OnlineUpdate;
use App\Support\Updater\UpdateFailure;
use Illuminate\Contracts\Console\Kernel as ConsoleKernel;
use Illuminate\Contracts\Http\Kernel as HttpKernel;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use McpGatewayUpdate\UpdateBusyException;
use McpGatewayUpdate\WebUpdater;
use Symfony\Component\HttpFoundation\RedirectResponse;

$basePath = basename(__FILE__) === 'update.php' ? dirname(__DIR__) : dirname(__DIR__, 2);
$packagePath = $basePath.'/update';
$autoloadPath = $basePath.'/vendor/autoload.php';
$updaterPath = $packagePath.'/WebUpdater.php';
$temporary = is_dir($packagePath) || is_dir($basePath.'/public/update')
    || is_file($basePath.'/storage/app/private/update-state.json');

function updaterEscape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/**
 * This updater can run while the Laravel application is down. Use only PHP's
 * host log and a short random support reference; never log exception messages,
 * package paths, credentials, database details or updater browser secrets.
 */
function updaterErrorReference(string $phase, Throwable $exception): string
{
    $reference = bin2hex(random_bytes(8));
    error_log('MCP Gateway updater failure reference='.$reference
        .' phase='.$phase.' class='.get_class($exception));

    return $reference;
}

function updaterIsHttps(array $server): bool
{
    $https = strtolower((string) ($server['HTTPS'] ?? ''));
    if ($https !== '' && $https !== 'off') {
        return true;
    }

    if ((string) ($server['SERVER_PORT'] ?? '') === '443') {
        return true;
    }

    // The primary deployment target terminates HTTPS in OpenLiteSpeed and
    // therefore sets HTTPS/SERVER_PORT directly. The forwarded-proto fallback
    // is accepted only from loopback for local reverse-proxy/test setups so an
    // arbitrary remote client cannot spoof HTTPS with a request header.
    $remoteAddress = (string) ($server['REMOTE_ADDR'] ?? '');
    if (! in_array($remoteAddress, ['127.0.0.1', '::1'], true)) {
        return false;
    }

    $forwarded = strtolower(trim(explode(',', (string) ($server['HTTP_X_FORWARDED_PROTO'] ?? ''))[0] ?? ''));

    return $forwarded === 'https';
}

function updaterRender(string $title, string $body, int $status = 200, ?string $script = null): never
{
    http_response_code($status);
    header('Content-Type: text/html; charset=UTF-8');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    header('X-Robots-Tag: noindex, nofollow, noarchive');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    $interactive = $script === null ? '' : " script-src 'unsafe-inline'; connect-src 'self';";
    header("Content-Security-Policy: default-src 'none'; style-src 'self' 'unsafe-inline';".$interactive." form-action 'self'; base-uri 'none'; frame-ancestors 'none'");

    echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">';
    echo '<title>'.updaterEscape($title).'</title>';
    if (basename(__FILE__) === 'update.php') {
        echo '<link rel="stylesheet" href="/css/admin.css">';
    }
    echo '<style>';
    echo ':root{font-family:system-ui,-apple-system,sans-serif;color-scheme:light dark}*{box-sizing:border-box}[hidden]{display:none!important}body{margin:0;min-height:100vh;background:#f2f5f9;color:#1e293b}main{max-width:820px;margin:clamp(20px,5vw,72px) auto;padding:0 18px 60px}.card{background:#fff;border:1px solid #dbe3ee;border-radius:18px;padding:clamp(22px,4vw,38px);box-shadow:0 16px 50px rgba(17,42,77,.08)}.brand{display:flex;align-items:center;gap:10px;font-size:.85rem;font-weight:750;letter-spacing:.07em;text-transform:uppercase;color:#2463a6;margin-bottom:22px}.brand:before{content:"";width:13px;height:13px;border:3px solid currentColor;border-radius:50%}h1{font-size:clamp(1.45rem,3.3vw,2rem);line-height:1.2;margin:0 0 20px;letter-spacing:-.03em}h2{font-size:1.1rem;margin:26px 0 12px}p,li{line-height:1.65}a{color:#176cb0;text-underline-offset:3px}a:focus-visible,button:focus-visible,input:focus-visible{outline:3px solid #60a5fa;outline-offset:3px}.checks{list-style:none;padding:0}.checks li{padding:5px 0}.ok{color:#137d49}.error{color:#b42318}.notice,.success,.attention{padding:16px 18px;border-radius:10px;margin:18px 0;border:1px solid transparent}.notice{background:#fff6e5;border-color:#f4d6a3}.success{background:#ecfdf3;color:#116329;border-color:#bbebcc}.attention{background:#fff1f2;color:#9f1239;border-color:#fecdd3}button{padding:12px 20px;border:0;border-radius:9px;background:#155e9d;color:#fff;font-weight:700;font-size:1rem;cursor:pointer}button:disabled{opacity:.6;cursor:progress}code{background:#eaf0f8;padding:2px 5px;border-radius:4px;overflow-wrap:anywhere}.steps{display:flex;flex-wrap:wrap;gap:8px;list-style:none;padding:0;margin:0 0 25px}.steps li{font-size:.83rem;padding:5px 9px;border-radius:8px;background:#eef3fa;color:#41556d}.steps .current{background:#dbeafe;color:#124e93;font-weight:750}.busy{display:flex;align-items:flex-start;gap:15px;padding:18px;background:#eff7ff;border:1px solid #bfdbfe;border-radius:10px}.busy p{margin:0}.spinner{flex:none;display:inline-block;height:24px;width:24px;border:3px solid #93c5fd;border-top-color:#155e9d;border-radius:50%;animation:spin 1s linear infinite}@keyframes spin{to{transform:rotate(360deg)}}.muted{color:#64748b;font-size:.91rem}.actions{display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin-top:20px}@media(prefers-reduced-motion:reduce){.spinner{animation:none;border-style:dotted}}@media(prefers-color-scheme:dark){body{background:#0b1421;color:#e2e8f0}.card{background:#152235;border-color:#304257;box-shadow:none}.brand,a{color:#93c5fd}.checks .ok{color:#6ee7b7}.error{color:#fda4af}.notice{background:#372b1b;border-color:#75532a}.success{background:#13382a;color:#a7f3d0;border-color:#286c49}.attention{background:#3f1d29;color:#fecdd3;border-color:#85384b}code{background:#26384e}.steps li{background:#243348;color:#cbd5e1}.steps .current{background:#234c78;color:#dbeafe}.busy{background:#182e49;border-color:#375c86}.muted{color:#94a3b8}}';
    echo '.release-notes{white-space:pre-wrap;overflow-wrap:anywhere}.version-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,12rem),1fr));gap:1rem;margin-block:1.25rem}.version-grid dt{font-size:.9rem;color:var(--ui-muted,#64748b)}.version-grid dd{margin:0;font-size:1.4rem;font-weight:700;overflow-wrap:anywhere}.actions .button{min-height:max(44px,var(--ui-control-height,2.75rem))}';
    if (basename(__FILE__) === 'update.php') {
        echo 'body{background:var(--ui-canvas);color:var(--ui-ink)}.card{background:var(--ui-surface);border-color:var(--ui-border)}';
    }
    echo '</style></head><body><main><div class="card"><div class="brand">MCP Gateway / Update</div><h1>'.updaterEscape($title).'</h1>'.$body.'</div></main>';
    if ($script !== null) {
        echo '<script>'.$script.'</script>';
    }
    echo '</body></html>';
    exit;
}

function updaterSteps(string $active): string
{
    $steps = [
        'preflight' => 'Preflight',
        'files' => 'Backup & files',
        'postflight' => 'Database & health',
        'complete' => 'Completion',
    ];
    $result = '<ol class="steps" aria-label="Update phases">';
    foreach ($steps as $key => $label) {
        $current = $key === $active;
        $result .= '<li'.($current ? ' class="current" aria-current="step"' : '').'>'.updaterEscape($label).'</li>';
    }

    return $result.'</ol>';
}

function updaterAutoFinishScript(): string
{
    return <<<'JS'
(() => {
    const form = document.getElementById('continue-update');
    const manual = document.getElementById('manual-continue');
    if (!form || !window.fetch) return;
    if (manual) manual.hidden = true;
    const progress = document.getElementById('progress-message');
    if (progress) progress.textContent =
        'Final database and health checks have been requested. Waiting for the server response; do not refresh or start another update.';
    // The form contains an input named action; form.action would resolve to
    // that HTMLInputElement, not the URL (named-control shadowing).
    fetch('/update/', {method: 'POST', body: new FormData(form),
        credentials: 'same-origin', cache: 'no-store', redirect: 'error'})
        .then(async response => {
            const html = await response.text();
            document.open();
            document.write(html);
            document.close();
        })
        .catch(() => {
            document.getElementById('progress-message').textContent =
                'The browser connection was interrupted. Completion is not confirmed. Do not start another update.';
            document.getElementById('recovery-link').hidden = false;
        });
})();
JS;
}

function updaterPollScript(): string
{
    return <<<'JS'
(() => {
    const status = document.getElementById('progress-message');
    const fallback = document.getElementById('recovery-link');
    let attempts = 0;
    async function check() {
        try {
            const response = await fetch('/update/', {credentials: 'same-origin',
                cache: 'no-store', redirect: 'error'});
            if (response.status === 202 && ++attempts < 60) {
                setTimeout(check, 8000);
                return;
            }
            if (response.status === 404 || response.status === 410 || attempts >= 60) {
                status.textContent = 'The temporary updater is no longer reporting progress. Check the administrator panel to verify service before taking further action.';
                fallback.hidden = false;
                return;
            }
            const html = await response.text();
            document.open();
            document.write(html);
            document.close();
        } catch (_) {
            status.textContent = 'Progress cannot be verified from this browser. The server may still be working; do not restart the update.';
            fallback.hidden = false;
        }
    }
    setTimeout(check, 8000);
})();
JS;
}

function updaterManualFinishGuidance(): string
{
    return '<p class="muted">If the Continue update button is still visible after this page loads, automatic continuation has not started in this browser. Select Continue update <strong>once</strong>. If the button disappears, wait for the server result. Do not refresh, re-extract the package, or start another update.</p>';
}

function updaterNoScriptBusy(): string
{
    return '<noscript><p class="notice">JavaScript is disabled, so this page cannot check progress automatically. Do not submit Start or Continue again. After the running request has had time to finish, <a href="/update/">check update status in this same browser session</a>. If the page shows a recovery warning or is no longer available, verify the administrator panel and contact the operator before taking further action.</p></noscript>';
}

function updaterStartScript(): string
{
    return <<<'JS'
(() => {
    const form = document.getElementById('start-update');
    if (!form) return;
    form.addEventListener('submit', () => {
        const button = form.querySelector('button[type="submit"]');
        if (button) {
            button.disabled = true;
            button.textContent = 'Preparing backup and staging files…';
        }
        const state = document.getElementById('start-progress');
        if (state) state.hidden = false;
    });
})();
JS;
}

function updaterCookie(string $value): void
{
    setcookie('mcp_gateway_update_session', $value, [
        'expires' => time() + (class_exists(WebUpdater::class, false) ? WebUpdater::BROWSER_SESSION_TTL_SECONDS : 1800),
        'path' => '/update/',
        'secure' => true,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
}

function updaterClearCookie(): void
{
    setcookie('mcp_gateway_update_session', '', [
        'expires' => time() - 3600,
        'path' => '/update/',
        'secure' => true,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
}

/**
 * Online orchestration is separate from the engine journal. A temporary entry
 * can serve read-only progress even while vendor/app files are being replaced.
 * The worker proof only distinguishes the admitted local worker; it does not
 * replace the existing Owner/CSRF check for Stage or continuation for Finish.
 */
function updaterOnlineRecord(string $base): ?array
{
    $path = $base.'/storage/app/private/online-update.json';
    if (! file_exists($path) && ! is_link($path)) {
        return null;
    }
    try {
        if (is_link($path)) {
            throw new RuntimeException('Unsafe journal.');
        }
        $record = json_decode((string) file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);
        if (! is_array($record) || ! is_string($record['phase'] ?? null)) {
            throw new RuntimeException('Invalid journal.');
        }

        return $record;
    } catch (Throwable) {
        return ['phase' => 'invalid'];
    }
}

function updaterOnlineProof(array $record, string $field, mixed $token): bool
{
    return is_string($token) && preg_match('/^[a-f0-9]{64}$/D', $token) === 1
        && is_string($record[$field] ?? null) && hash_equals($record[$field], hash('sha256', $token));
}

function updaterOnlineActive(?array $record): bool
{
    return $record !== null && ! in_array($record['phase'], ['completed', 'failed'], true);
}

function updaterOnlineStatus(string $base, array $record): never
{
    $phase = $record['phase'];
    $lock = @fopen($base.'/storage/app/private/online-update.lock', 'rb');
    $running = false;
    if (is_resource($lock)) {
        $available = @flock($lock, LOCK_EX | LOCK_NB);
        $running = ! $available;
        if ($available) {
            flock($lock, LOCK_UN);
        }
        fclose($lock);
    }
    $label = match ($phase) {
        'queued' => 'Server worker requested',
        'downloading' => 'Downloading and verifying the official release',
        'staging' => 'Preparing backup and replacing managed files',
        'postflight' => 'Applying migrations and checking the fresh runtime',
        'verifying' => 'Verifying public HTTP health',
        default => 'Update needs attention',
    };
    $terminal = in_array($phase, ['attention', 'invalid', 'cleanup-required'], true);
    $body = '<p><strong>'.updaterEscape((string) ($record['from'] ?? '?')).' → '.updaterEscape((string) ($record['to'] ?? '?')).'</strong></p>';
    if ($phase === 'cleanup-required') {
        $recovered = ($record['terminal_outcome'] ?? null) === 'recovered';
        updaterRender($recovered ? 'MCP Gateway Recovery Verified' : 'MCP Gateway Updated',
            $body.'<div class="success" role="status">'.($recovered ? 'Previous runtime and HTTP health verified.' : 'Update and HTTP health verified.').'</div>'
            .'<div class="notice" role="alert">'.updaterEscape((string) $record['message']).'</div>'
            .'<p>Do not repeat migrations. Follow the local recovery and cleanup guidance.</p><p><a href="/admin">Administrator panel</a></p>');
    }
    if ($terminal || (! $running && $phase !== 'queued')) {
        $message = $record['message'] ?? 'The independent worker is no longer observed running, but completion is not established.';
        updaterRender('MCP Gateway Update Needs Attention', $body.'<div class="attention" role="alert">'.updaterEscape((string) $message).'</div>'
            .'<p>Do not start again or repeat migrations. Preserve the private update state and backup. Inspect the local Owner recovery procedure in the deployment guide.</p><p><a href="/admin">Administrator panel</a></p>', 503);
    }
    updaterRender('MCP Gateway Update', $body.'<div class="busy" role="status"><span class="spinner" aria-hidden="true"></span>'
        .'<p id="progress-message">'.updaterEscape($label).($running ? '.' : ' — execution is not yet confirmed.').'</p></div>'
        .'<p>The server owns this operation. You may close or reopen this page; no second update is started.</p>'
        .'<p><a href="/update/">Refresh status</a></p>'
        .($running ? '' : '<p class="muted">If the worker does not appear, inspect the local journal and execution lock before retrying.</p>')
        .'<p id="recovery-link" class="notice" hidden>Check the retained state before retrying.</p>',
        202, updaterOnlinePollScript());
}

function updaterOnlinePollScript(): string
{
    return <<<'JS'
(() => {
    // Refresh the actual server state, never post or initiate Finish.
    // A closed tab does not control the independent server worker.
    setTimeout(() => location.replace('/update/'), 5000);
})();
JS;
}

function updaterPermanentPage(string $base, string $csrf, string $browser, ?array $record, string $originHost, array $sessionCookieNames): never
{
    if (updaterOnlineActive($record)) {
        updaterOnlineStatus($base, $record);
    }
    $installed = trim((string) file_get_contents($base.'/VERSION'));
    $notice = '';
    if ($record !== null && $record['phase'] === 'completed') {
        $notice = '<div class="success" role="status">'.updaterEscape((string) $record['from']).' → '.updaterEscape((string) $record['to']).' completed. '.updaterEscape((string) ($record['message'] ?? '')).'</div>';
    } elseif ($record !== null && $record['phase'] === 'failed') {
        $notice = '<div class="attention" role="alert">'.updaterEscape((string) ($record['message'] ?? 'The previous online attempt stopped before staging.')).'</div>';
    }
    $post = ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST';
    if ($post) {
        $postedCsrf = $_POST['_token'] ?? null;
        if (($_POST['action'] ?? null) !== 'online-start' || ! is_string($postedCsrf) || ! hash_equals($csrf, $postedCsrf)) {
            updaterRender('MCP Gateway Update', '<p class="error">The Owner session or update action could not be verified. Reload the page.</p>', 419);
        }
    }
    $releases = new OfficialReleases;
    $head = '<dl class="version-grid"><div><dt>Installed version</dt><dd>'.updaterEscape($installed).'</dd></div>';
    try {
        $result = $releases->discover($installed);
        $pin = $result['compatible'];
        $head .= '<div><dt>Latest official Stable</dt><dd>'.updaterEscape($result['latest'] ?? 'Unavailable').'</dd></div></dl>';
        if ($pin === null) {
            $message = $result['latest'] !== null && version_compare($result['latest'], $installed, '<=')
                ? 'No newer official Stable is available.'
                : 'No published release declares a supported direct update from this installed version. Check the official release guidance.';
            updaterRender('Update MCP Gateway', $notice.$head.'<p role="status">'.updaterEscape($message).'</p><div class="actions"><a class="button button-secondary" href="/update/">Check again</a><a href="/admin">Administrator panel</a></div>');
        }
        $origin = OnlineUpdate::origin((string) config('app.url'), $originHost);
        $reason = OnlineUpdate::readiness();
        $fingerprint = hash('sha256', json_encode($pin, JSON_THROW_ON_ERROR));
        if ($post) {
            if ($reason !== null) {
                throw new UpdateFailure($reason);
            }
            if (! is_string($_POST['release'] ?? null) || ! hash_equals($fingerprint, $_POST['release'])) {
                throw new UpdateFailure('The compatible release changed. Review the current release before starting.');
            }
            $cookies = [];
            foreach ($sessionCookieNames as $name) {
                if (is_string($name) && is_string($_COOKIE[$name] ?? null)) {
                    $cookies[] = rawurlencode($name).'='.rawurlencode($_COOKIE[$name]);
                }
            }
            if ($cookies === []) {
                throw new UpdateFailure('The existing Owner session cookie could not be forwarded to the independent worker.');
            }
            updaterCookie($browser);
            (new OnlineUpdate($base, $releases))->start($pin, $installed, $origin, implode('; ', $cookies), $csrf, $browser);
            header('Cache-Control: no-store');
            header('Location: /update/', true, 303);
            exit;
        }
        $content = $notice.$head.'<h2>Available compatible update</h2><p><strong>'.updaterEscape($pin['version']).'</strong></p>'
            .'<details><summary>Release notes</summary><div class="release-notes">'.updaterEscape($pin['notes']).'</div></details>'
            .'<p>The existing updater verifies the official ZIP, makes a private code backup and preserves configuration and persistent data. Keep an independently restorable database backup.</p>';
        if ($reason !== null) {
            $content .= '<div class="notice" role="status">'.updaterEscape($reason).'</div>';
        } else {
            $content .= '<form method="post" action="/update/"><input type="hidden" name="action" value="online-start">'
                .'<input type="hidden" name="_token" value="'.updaterEscape($csrf).'"><input type="hidden" name="release" value="'.$fingerprint.'">'
                .'<div class="actions"><button class="button button-primary" type="submit">Update MCP Gateway</button></div></form>';
        }
        updaterRender('Update MCP Gateway', $content.'<div class="actions"><a class="button button-secondary" href="/update/">Check again</a><a href="/admin">Administrator panel</a></div>');
    } catch (Throwable $exception) {
        $reference = updaterErrorReference('online', $exception);
        $message = $exception instanceof UpdateFailure ? $exception->getMessage() : 'Official release information or the local worker is unavailable.';
        updaterRender('Update MCP Gateway', $notice.'<p>Installed version: <strong>'.updaterEscape($installed).'</strong></p>'
            .'<div class="attention" role="alert">'.updaterEscape($message).'</div><p>Reference: <code>'.$reference.'</code></p>'
            .'<p><a href="/update/">Check again</a> · <a href="/admin">Administrator panel</a></p>', 503);
    }
}

if (! updaterIsHttps($_SERVER)) {
    updaterRender(
        'MCP Gateway Update',
        '<p class="error">HTTPS is required before the browser updater can run.</p>',
        403,
    );
}

$path = parse_url($_SERVER['REQUEST_URI'] ?? '/update/', PHP_URL_PATH);
if ($path === '/update') {
    header('Cache-Control: no-store');
    header('Location: /update/', true, 303);
    exit;
}
$online = updaterOnlineRecord($basePath);
$worker = false;
if ($temporary && updaterOnlineActive($online)) {
    $worker = updaterOnlineProof($online, 'worker_hash', $_SERVER['HTTP_X_GATEWAY_UPDATE_WORKER'] ?? null)
        && updaterOnlineProof($online, 'browser_hash', $_COOKIE['mcp_gateway_update_session'] ?? null);
    $method = $_SERVER['REQUEST_METHOD'] ?? '';
    $action = $_POST['action'] ?? '';
    $workerPhase = ($online['phase'] === 'staging' && ($method === 'GET' || ($method === 'POST' && $action === 'start')))
        || ($online['phase'] === 'postflight' && $method === 'POST' && $action === 'finish');
    if (! $worker || ! $workerPhase) {
        $browser = $_COOKIE['mcp_gateway_update_session'] ?? null;
        if (! updaterOnlineProof($online, 'browser_hash', $browser)) {
            updaterRender('MCP Gateway Update', '<p class="error">An update session could not be verified. No operation was started.</p>', 403);
        }
        if ($method !== 'GET') {
            header('Location: /update/', true, 303);
            exit;
        }
        updaterCookie($browser);
        updaterOnlineStatus($basePath, $online);
    }
}

if (! is_file($autoloadPath)) {
    updaterRender('MCP Gateway Update', '<p class="error">The existing Gateway runtime is incomplete: <code>vendor/autoload.php</code> is missing.</p>', 503);
}

require $autoloadPath;

if ($temporary && ! is_file($updaterPath)) {
    updaterRender('MCP Gateway Update', '<p>This updater is no longer available. If the update completed, return to the administrator panel.</p><p><a href="/admin">Open administrator panel</a></p>', 410);
}

if ($temporary) {
    require $updaterPath;
}

$browserToken = is_string($_COOKIE['mcp_gateway_update_session'] ?? null)
    ? $_COOKIE['mcp_gateway_update_session']
    : '';
$action = is_string($_POST['action'] ?? null) ? $_POST['action'] : '';
$continuation = is_string($_POST['continuation'] ?? null) ? $_POST['continuation'] : '';

// A refreshed Stage POST is not a new administrator login request. During
// maintenance, send it to the read-only, browser-bound GET status handler.
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $action !== 'finish'
    && is_file($basePath.'/storage/app/private/update-state.json')) {
    header('Cache-Control: no-store');
    header('Location: /update/', true, 303);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ! in_array($action, $temporary ? ['start', 'finish'] : ['online-start'], true)) {
    updaterRender('MCP Gateway Update', '<p class="error">Unsupported update action. Open the update page to inspect its current status.</p>', 405);
}

$app = require $basePath.'/bootstrap/app.php';
$updater = $temporary ? new WebUpdater($basePath, $packagePath) : null;

// After the first phase the application is in maintenance mode. Finish the
// update directly with the private browser token + one-time continuation token.
if ($temporary && $_SERVER['REQUEST_METHOD'] === 'POST' && $action === 'finish') {
    $postedStatus = $updater->browserUpdateStatus($browserToken);
    if ($postedStatus === null) {
        updaterRender('Update Session Cannot Be Verified',
            '<div class="attention" role="alert">No matching browser continuation session was received. Database migration was not started by this request. Check this update from the original browser, or ask the local Owner to reconcile recovery.</div>',
            403);
    }
    if ($postedStatus['expired']) {
        updaterRender('MCP Gateway Update Session Expired',
            '<div class="attention" role="alert">The one-time continuation expired or is invalid. Database migration was not started by this request. Use the local operator recovery check; do not modify tokens or rerun migrations.</div>',
            409);
    }
    if (! $postedStatus['running'] && ($postedStatus['phase'] !== 'files-replaced'
        || ! is_string($postedStatus['continuation'])
        || ! hash_equals($postedStatus['continuation'], $continuation))) {
        header('Location: /update/', true, 303);
        exit;
    }
    try {
        $app->make(ConsoleKernel::class)->bootstrap();
        $result = $updater->finish($browserToken, $continuation, $worker);
        if ($result['state_retained']) {
            // Keep the authorized browser tied to its completed recovery record.
            // Clearing it here would turn successful postflight into a false 403.
            updaterCookie($browserToken);
        } else {
            updaterClearCookie();
        }

        $warning = $result['cleanup_warning'] === null
            ? ($worker ? '<p>The server is verifying the terminal outcome before removing temporary staging.</p>' : '<p>The temporary updater, staging payload, and canonical uploaded update ZIP were cleaned up automatically.</p>')
            : '<div class="notice">'.updaterEscape($result['cleanup_warning']).'</div>';

        updaterRender(
            'MCP Gateway Updated',
            updaterSteps('complete').'<div class="success" role="status"><strong>Update complete.</strong><p>MCP Gateway '.updaterEscape($result['from']).' → '.updaterEscape($result['to']).' is installed and the application is live.</p></div>'.$warning.'<p><a href="/admin">Open administrator panel</a></p>',
        );
    } catch (UpdateBusyException) {
        updaterRender('MCP Gateway Update In Progress',
            updaterSteps('postflight')
            .'<div class="busy" role="status" aria-live="polite"><span class="spinner" aria-hidden="true"></span><p id="progress-message">Another authorized update step is already running. No second operation was started.</p></div>'
            .'<p id="recovery-link" class="notice" hidden>Unable to verify progress. Check <a href="/admin">the administrator panel</a> without restarting the update.</p>'
            .updaterNoScriptBusy(),
            202, updaterPollScript());
    } catch (Throwable $exception) {
        $reference = updaterErrorReference('postflight', $exception);
        updaterRender(
            'MCP Gateway Update Needs Attention',
            '<p class="error">'.updaterEscape($exception->getMessage()).'</p><div class="notice">Do not re-extract or start another update unless the message above confirms that the previous application files were restored and the application returned to service.</div><p>Server error-log reference: <code>'.$reference.'</code></p>',
            500,
        );
    }
}

// During maintenance, never attempt /admin authentication for the browser
// bound to an active update. That request can return a misleading HTTP 403.
if ($temporary && $_SERVER['REQUEST_METHOD'] === 'GET') {
    $status = $browserToken !== '' ? $updater->browserUpdateStatus($browserToken) : null;
    if ($status !== null) {
        $phase = $status['phase'];
        if (str_starts_with($phase, 'failed-')) {
            $message = $phase === 'failed-after-migration-start'
                ? 'The previous update reached the database-migration boundary and did not finish safely.'
                : 'The previous update failed before migration and automatic code restoration could not finish safely.';
            updaterRender('MCP Gateway Update Needs Attention',
                updaterSteps('postflight').'<div class="attention" role="alert">'.updaterEscape($message).'</div>'
                .'<p>Do not start another update or roll back database migrations blindly. Maintenance and the private code backup must be assessed by the operator.</p>',
                503);
        }

        if ($phase === 'completed') {
            updaterRender('MCP Gateway Updated',
                updaterSteps('complete')
                .'<div class="success" role="status"><strong>Update complete.</strong><p>Database migrations, application health checks and maintenance exit finished successfully.</p></div>'
                .'<div class="notice">Private update completion state remains because housekeeping was interrupted. Do not run the update again. Ask the operator to inspect and safely remove the temporary updater state.</div>'
                .'<p><a href="/admin">Open administrator panel</a></p>',
                200);
        }

        if (in_array($phase, ['recovery-restoring', 'recovery-files-restored', 'recovery-http-unverified', 'recovery-completed'], true)) {
            $recoveryDescription = match ($status['recoveryOrigin']) {
                'automatic' => 'The updater automatically attempted a code-only restore after a pre-migration failure.',
                'owner-local' => 'An Owner with local shell access initiated guarded code-only recovery.',
                default => 'Code-only recovery state exists, but this journal does not establish whether the restore was automatic or Owner-initiated.',
            };
            updaterRender('MCP Gateway Recovery Status',
                updaterSteps($phase === 'recovery-completed' ? 'complete' : 'postflight')
                .'<div class="notice" role="status">'.updaterEscape($recoveryDescription).' Current phase: <strong>'.updaterEscape($phase).'</strong>.</div>'
                .'<p>Do not retry Stage or Finish. Reconcile the retained private state and backup. Verify public HTTP and authenticated WordPress/OAuth health before accepting recovery.</p>',
                $phase === 'recovery-completed' ? 200 : 503);
        }

        if ($phase === 'postflight-unverified') {
            updaterRender('MCP Gateway Postflight Status Unverified',
                updaterSteps('postflight')
                .'<div class="attention" role="alert">The updater recorded the start of database migration, but no final outcome. The request may have stopped during migration, or it may have finished successfully without recording completion. The retained state cannot distinguish these cases.</div>'
                .'<p>Do not repeat migrations, start another update, delete updater state, or roll back the database. Preserve private state and backups; have the operator verify the installed version, application health, maintenance status, and sanitized updater logs before deciding on recovery.</p>',
                503);
        }

        if ($phase === 'files-replaced' && $status['continuation'] !== null) {
            updaterRender('Resume MCP Gateway Update',
                updaterSteps('postflight')
                .'<p>Application files are staged. Database migrations and final health checks have <strong>not</strong> started. This browser can safely continue this exact staged update.</p>'
                .'<form id="continue-update" method="post" action="/update/"><input type="hidden" name="action" value="finish"><input type="hidden" name="continuation" value="'.updaterEscape($status['continuation']).'">'
                .'<div class="busy" role="status" aria-live="polite"><span class="spinner" aria-hidden="true"></span><p id="progress-message">Ready to begin the final database and health checks. This browser will try to continue automatically.</p></div>'
                .'<div class="actions"><button id="manual-continue" type="submit">Continue update</button></div></form>'
                .updaterManualFinishGuidance()
                .'<p id="recovery-link" class="notice" hidden>Connection uncertain. <a href="/update/">Check update status in this browser</a> or <a href="/admin">verify the administrator panel</a>. Do not start again blindly.</p>',
                200, updaterAutoFinishScript());
        }

        if ($status['running']) {
            $filePhase = $phase === 'replace-files';
            updaterRender('MCP Gateway Update In Progress',
                updaterSteps($filePhase ? 'files' : 'postflight')
                .'<div class="busy" role="status" aria-live="polite"><span class="spinner" aria-hidden="true"></span>'
                .'<p id="progress-message">'.($filePhase
                    ? 'The server is replacing managed files from the verified package.'
                    : 'Database and health checks are running on the server. This can take longer than file replacement.')
                .' Do not submit the update again.</p></div>'
                .'<p class="muted">With JavaScript enabled, this page checks for state changes automatically. No percentage or completion time is estimated.</p>'
                .'<p id="recovery-link" class="notice" hidden>Progress cannot be confirmed. Check <a href="/admin">the administrator panel</a>; do not retry migrations or delete recovery state.</p>'
                .updaterNoScriptBusy(),
                202, updaterPollScript());
        }

        $explanation = $status['expired']
            ? 'The browser continuation expired or its expiry could not be verified before the final step.'
            : 'The update stopped in a state that cannot be resumed automatically.';
        updaterRender('MCP Gateway Update Needs Attention',
            updaterSteps($phase === 'replace-files' ? 'files' : 'postflight')
            .'<div class="attention" role="alert">'.updaterEscape($explanation).'</div>'
            .'<p>Preserve the private updater state and code backup. Do not restart the update or run migration rollback without verifying recovery state.</p>',
            503);
    }

    if (is_file($basePath.'/storage/app/private/update-state.json')) {
        updaterRender('Update Session Cannot Be Verified',
            '<div class="attention" role="alert">An update or recovery state exists, but this browser is not authorized to resume it.</div>'
            .'<p>'.($browserToken === ''
                ? 'No update-session cookie was received. Return to the original browser profile; if it is gone, use the verified operator-local recovery procedure.'
                : 'This browser session does not match the staged update. Return to the original browser profile or ask the local operator to reconcile recovery.').'</p>'
            .'<p>Do not restart or manipulate tokens, change OAuth credentials or force database migrations. A local Owner can check the private <code>php update/Recover.php --check</code> procedure as the site PHP worker.</p>',
            403);
    }
}

// Normal preflight/start uses the existing Laravel administrator session. We
// run an internal authenticated /admin request so v1.1.2 needs no new route.
try {
    $httpKernel = $app->make(HttpKernel::class);
    $server = $_SERVER;
    $server['REQUEST_URI'] = '/admin';
    $server['PATH_INFO'] = '/admin';
    $authRequest = Request::create('/admin', 'GET', [], $_COOKIE, [], $server);
    $authResponse = $httpKernel->handle($authRequest);

    if ($authResponse instanceof RedirectResponse || $authResponse->isRedirection()) {
        if ($authRequest->hasSession()) {
            $authRequest->session()->put('url.intended', '/update/');
            $authRequest->session()->save();
        }
        $httpKernel->terminate($authRequest, $authResponse);

        // The internal request owns the Laravel session cookie. Forward it to
        // the real response so /admin/login can return the operator directly
        // to /update/ instead of requiring the update URL to be opened twice.
        foreach ($authResponse->headers->getCookies() as $cookie) {
            header('Set-Cookie: '.$cookie, false);
        }

        header('Location: /admin/login', true, 302);
        exit;
    }

    if ($authResponse->getStatusCode() !== 200 || ! $authRequest->hasSession()) {
        $httpKernel->terminate($authRequest, $authResponse);
        updaterRender('MCP Gateway Update', '<p class="error">Administrator authentication could not be verified.</p>', 403);
    }

    // Dashboard permission is not installation-management authority. Reload
    // the real row on every preflight/Start, before issuing a browser capability
    // or inspecting package/version details. Model casts differ across baselines.
    $principal = $authRequest->user();
    $account = $principal instanceof User
        ? DB::table($principal->getTable())
            ->where($principal->getAuthIdentifierName(), $principal->getAuthIdentifier())
            ->first()
        : null;
    $owner = $temporary
        ? WebUpdater::accountMayStart($account === null ? null : (array) $account)
        : $account !== null && $account->role === GatewayRole::Owner->value
            && in_array($account->access_enabled, [true, 1, '1'], true);
    if (! $owner) {
        $httpKernel->terminate($authRequest, $authResponse);
        updaterRender('MCP Gateway Update', '<p class="error">Only an enabled Owner can view or start an update.</p>', 403);
    }

    $csrf = (string) $authRequest->session()->token();
    $originHost = $authRequest->getHttpHost();
    $sessionCookieNames = [(string) config('session.cookie')];
    if (config('session.driver') === 'cookie') {
        $sessionCookieNames[] = $authRequest->session()->getId();
    }
    $httpKernel->terminate($authRequest, $authResponse);
    $app->make(ConsoleKernel::class)->bootstrap();
} catch (Throwable $exception) {
    $reference = updaterErrorReference('bootstrap', $exception);
    updaterRender('MCP Gateway Update', '<p class="error">Could not initialize the authenticated update session.</p><p>Server error-log reference: <code>'.$reference.'</code></p>', 500);
}

if ($browserToken === '' || ! preg_match('/^[a-f0-9]{64}$/D', $browserToken)) {
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        updaterRender('Browser Update Session Not Ready',
            '<div class="attention" role="alert">The browser did not return the secure update cookie issued on GET. No files were changed. Open this page again in the same browser and enable HTTPS cookies before starting.</div>',
            409);
    }
    $browserToken = bin2hex(random_bytes(32));
    updaterCookie($browserToken);
}

if (! $temporary) {
    if ($online !== null && $online['phase'] === 'downloading' && $_SERVER['REQUEST_METHOD'] === 'GET'
        && updaterOnlineProof($online, 'worker_hash', $_SERVER['HTTP_X_GATEWAY_UPDATE_WORKER'] ?? null)
        && updaterOnlineProof($online, 'browser_hash', $browserToken)) {
        header('Cache-Control: no-store');
        http_response_code(204);
        exit;
    }
    updaterPermanentPage($basePath, $csrf, $browserToken, $online, $originHost, $sessionCookieNames);
}

try {
    $info = $updater->inspect();
} catch (Throwable $exception) {
    $reference = updaterErrorReference('preflight', $exception);
    updaterRender('MCP Gateway Update', '<p class="error">'.updaterEscape($exception->getMessage()).'</p><p>Server error-log reference: <code>'.$reference.'</code></p>', 400);
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $action === 'start') {
    $postedCsrf = is_string($_POST['_token'] ?? null) ? $_POST['_token'] : '';
    if ($postedCsrf === '' || ! hash_equals($csrf, $postedCsrf)) {
        updaterRender('MCP Gateway Update', '<p class="error">The administrator session expired. Reload this page and try again.</p>', 419);
    }

    // This authenticated, CSRF-checked Start is a fresh authorization action.
    // Renew even a previously valid cookie; safety checks may have taken time.
    updaterCookie($browserToken);

    try {
        $result = $updater->stage($browserToken);
        // A 303 makes the browser apply the refreshed HttpOnly update cookie
        // and perform a fresh GET from the newly installed PHP runtime before
        // it initiates Finish. Refreshing the original POST cannot replay Stage.
        // If the cookie is lost, the GET fails closed rather than running DDL.
        unset($result);
        updaterCookie($browserToken);
        header('Cache-Control: no-store');
        header('Location: /update/', true, 303);
        exit;
    } catch (UpdateBusyException) {
        updaterRender('Another Update Step Is Running',
            updaterSteps('files').'<div class="notice" role="status">This request did not start a second update. Return to the original browser tab; do not submit again.</div>',
            409);
    } catch (Throwable $exception) {
        $reference = updaterErrorReference('stage', $exception);
        updaterRender(
            'MCP Gateway Update Failed',
            '<p class="error">'.updaterEscape($exception->getMessage()).'</p><p>Follow the recovery state reported above before attempting another update.</p><p>Server error-log reference: <code>'.$reference.'</code></p>',
            500,
        );
    }
}

$checks = '';
foreach ($info['checks'] as $label => $passed) {
    $checks .= '<li class="'.($passed ? 'ok' : 'error').'">'.($passed ? '✓' : '✗').' '.updaterEscape($label).'</li>';
}

updaterRender(
    'Update MCP Gateway',
    updaterSteps('preflight').'<p>This temporary updater will upgrade the current Gateway without SSH, Git, or Composer.</p><p><strong>Installed:</strong> '.updaterEscape($info['installed']).'<br><strong>Target:</strong> '.updaterEscape($info['target']).'</p><h2>Preflight</h2><ul class="checks">'.$checks.'</ul><div class="notice">The existing <code>.env</code> and persistent <code>storage/</code> are preserved. A private code backup is retained before any managed files are replaced.</div>'
    .'<form id="start-update" method="post"><input type="hidden" name="_token" value="'.updaterEscape($csrf).'"><input type="hidden" name="action" value="start">'
    .'<button type="submit">Update MCP Gateway</button></form>'
    .'<div id="start-progress" class="busy" role="status" aria-live="polite" hidden><span class="spinner" aria-hidden="true"></span><p>Creating the private code backup and replacing managed files. Keep this page open.</p></div>',
    200, updaterStartScript(),
);
