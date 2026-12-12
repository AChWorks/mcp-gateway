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

function updaterRender(string $title, string $body, int $status = 200, ?string $script = null, bool $panels = false): never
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
    // The same entrypoint is also copied into a temporary Update ZIP.
    // Keep its presentation usable even when the installed admin CSS is absent
    // or is being replaced. Permanent pages inherit the shared Gateway tokens.
    echo <<<'CSS'
<style>
.updater-page {
    --up-canvas: var(--ui-canvas, #f3f5f9);
    --up-surface: var(--ui-surface, #fff);
    --up-subtle: var(--ui-surface-subtle, #f7f9fc);
    --up-ink: var(--ui-ink, #182333);
    --up-muted: var(--ui-muted, #56647a);
    --up-border: var(--ui-border, #d9e0ea);
    --up-primary: var(--ui-primary, #245bc2);
    --up-contrast: var(--ui-primary-contrast, #fff);
    --up-focus: var(--ui-focus, #2b64d8);
    --up-selected: var(--ui-selected-bg, #edf3ff);
    --up-selected-border: var(--ui-selected-border, #8faee5);
    --up-success: var(--ui-success-text, #196539);
    --up-success-bg: var(--ui-success-bg, #e8f7ee);
    --up-success-border: var(--ui-success-border, #a8d4b8);
    --up-warning: var(--ui-warning-text, #755000);
    --up-warning-bg: var(--ui-warning-bg, #fff3d0);
    --up-danger: var(--ui-danger-text, #92221b);
    --up-danger-bg: var(--ui-danger-bg, #fff0ee);
    --up-danger-border: var(--ui-danger-border, #edb5ae);
    --up-gap: var(--ui-panel-stack-gap, 1.25rem);
    --up-radius: var(--ui-radius, .75rem);
    color-scheme: light;
    margin: 0;
    min-height: 100vh;
    background: var(--up-canvas);
    color: var(--up-ink);
    font: 1rem/1.55 Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}
@media (prefers-color-scheme: dark) {
    .updater-page {
        color-scheme: dark;
        --up-canvas: var(--ui-canvas, #101824);
        --up-surface: var(--ui-surface, #172231);
        --up-subtle: var(--ui-surface-subtle, #1c293a);
        --up-ink: var(--ui-ink, #edf2fa);
        --up-muted: var(--ui-muted, #b4c0d3);
        --up-border: var(--ui-border, #34465e);
        --up-primary: var(--ui-primary, #8bb4ff);
        --up-contrast: var(--ui-primary-contrast, #122139);
        --up-focus: var(--ui-focus, #95b8ff);
        --up-selected: var(--ui-selected-bg, #233f65);
        --up-selected-border: var(--ui-selected-border, #638dc5);
        --up-success: var(--ui-success-text, #b7e8c9);
        --up-success-bg: var(--ui-success-bg, #163b2b);
        --up-success-border: var(--ui-success-border, #3b7556);
        --up-warning: var(--ui-warning-text, #f7d58b);
        --up-warning-bg: var(--ui-warning-bg, #40351d);
        --up-danger: var(--ui-danger-text, #ffc4bd);
        --up-danger-bg: var(--ui-danger-bg, #381e20);
        --up-danger-border: var(--ui-danger-border, #854a46);
    }
}
.updater-page *, .updater-page *::before, .updater-page *::after { box-sizing: border-box; }
.updater-page [hidden] { display: none !important; }
.updater-page .updater-topbar { background: var(--up-surface); border-bottom: 1px solid var(--up-border); }
.updater-page .updater-header, .updater-page .updater-main { max-width: 64rem; margin-inline: auto; padding-inline: clamp(1rem, 4vw, 2rem); }
.updater-page .updater-header { display: flex; align-items: center; min-height: 4.25rem; padding-block: .75rem; }
.updater-page .updater-brand { display: flex; align-items: center; gap: .75rem; font-weight: 720; letter-spacing: -.025em; min-width: 0; }
.updater-page .updater-mark { display: grid; place-items: center; width: 2.25rem; height: 2.25rem; flex: none; border-radius: .55rem; color: var(--up-contrast); background: var(--up-primary); }
.updater-page .updater-mark svg { width: 1.4rem; height: 1.4rem; }
.updater-page .updater-brand-meta { display: flex; flex-wrap: wrap; align-items: baseline; gap: .15rem .75rem; }
.updater-page .updater-brand-meta small { color: var(--up-muted); font-size: .84rem; font-weight: 500; letter-spacing: 0; }
.updater-page .updater-main { padding-block: clamp(1.5rem, 5vw, 3rem) 3.5rem; }
.updater-page .updater-heading { margin-block-end: var(--up-gap); }
.updater-page h1 { font-size: clamp(1.45rem, 3vw, 1.85rem); line-height: 1.25; letter-spacing: -.035em; font-weight: 740; margin: 0 0 .35rem; }
.updater-page h2 { font-size: 1.05rem; font-weight: 680; line-height: 1.4; margin: 0; }
.updater-page p, .updater-page ol, .updater-page ul, .updater-page dl { margin: 0; }
.updater-page .updater-stack { display: grid; gap: var(--up-gap); min-width: 0; }
.updater-page .updater-panel { min-width: 0; border: 1px solid var(--up-border); border-radius: var(--up-radius); background: var(--up-surface); box-shadow: var(--ui-panel-shadow, none); padding: clamp(1rem, 3vw, 1.5rem); overflow-wrap: anywhere; }
.updater-page .updater-panel > * + * { margin-block-start: .85rem; }
.updater-page .updater-panel > h2 + * { margin-block-start: 1rem; }
.updater-page .muted { color: var(--up-muted); font-size: .88rem; }
.updater-page a { color: var(--up-primary); text-underline-offset: .2em; }
.updater-page button, .updater-page a.button { display: inline-flex; justify-content: center; align-items: center; gap: .5rem; min-height: max(44px, var(--ui-control-height, 2.75rem)); padding: .65rem 1rem; border: 1px solid var(--up-primary); border-radius: .5rem; background: var(--up-primary); color: var(--up-contrast); font: inherit; font-size: .9rem; font-weight: 650; line-height: 1.35; text-decoration: none; text-align: center; cursor: pointer; }
.updater-page a.button.button-secondary { background: var(--up-surface); color: var(--up-ink); border-color: var(--up-border); }
.updater-page button:hover:not(:disabled), .updater-page a.button:hover { filter: brightness(.94); }
.updater-page button:disabled { opacity: .65; cursor: progress; }
.updater-page :is(a,button,input,summary):focus-visible { outline: 3px solid var(--up-focus); outline-offset: 3px; }
.updater-page .actions { display: flex; align-items: center; flex-wrap: wrap; gap: .75rem; }
.updater-page .actions form { margin: 0; }
.updater-page .version-grid { display: grid; grid-template-columns: repeat(2,minmax(0,1fr)); align-items: stretch; gap: 1rem; }
.updater-page .version-grid > div { min-width: 0; padding: 1rem; background: var(--up-subtle); border: 1px solid var(--up-border); border-radius: .6rem; }
.updater-page .version-grid dt { color: var(--up-muted); font-size: .86rem; margin-block-end: .3rem; }
.updater-page .version-grid dd { margin: 0; font-size: clamp(1.35rem, 4vw, 1.85rem); font-weight: 740; line-height: 1.2; letter-spacing: -.035em; font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.updater-page .version-destination { border-color: var(--up-selected-border); }
.updater-page .checks { list-style: none; padding: 0; display: grid; gap: .25rem; }
.updater-page .checks li { padding: .4rem 0; }
.updater-page .ok { color: var(--up-success); }
.updater-page .error { color: var(--up-danger); }
.updater-page :is(.notice,.success,.attention,.busy) { padding: .85rem 1rem; border-radius: .55rem; border: 1px solid var(--up-border); overflow-wrap: anywhere; }
.updater-page .notice { color: var(--up-warning); background: var(--up-warning-bg); }
.updater-page .success { color: var(--up-success); background: var(--up-success-bg); border-color: var(--up-success-border); }
.updater-page .attention { color: var(--up-danger); background: var(--up-danger-bg); border-color: var(--up-danger-border); }
.updater-page :is(.notice,.success,.attention) p + p { margin-block-start: .4rem; }
.updater-page code { background: var(--up-subtle); color: var(--up-ink); border-radius: .25rem; padding: .1rem .25rem; overflow-wrap: anywhere; }
.updater-page .steps { display: grid; grid-template-columns: repeat(4,minmax(0,1fr)); gap: .5rem; padding: 0; list-style: none; }
.updater-page .steps li { display: flex; align-items: center; gap: .5rem; min-width: 0; padding: .65rem .5rem; border: 1px solid var(--up-border); border-radius: .5rem; color: var(--up-muted); background: var(--up-subtle); font-size: .8rem; line-height: 1.35; }
.updater-page .steps .step-number { flex: none; font-variant-numeric: tabular-nums; font-weight: 700; }
.updater-page .steps .current { background: var(--up-selected); border-color: var(--up-selected-border); color: var(--up-ink); font-weight: 680; }
.updater-page .busy { display: flex; align-items: flex-start; gap: .8rem; background: var(--up-selected); border-color: var(--up-selected-border); }
.updater-page .spinner { flex: none; display: inline-block; height: 1.4rem; width: 1.4rem; border: 3px solid var(--up-selected-border); border-top-color: var(--up-primary); border-radius: 50%; animation: updater-spin 1s linear infinite; }
@keyframes updater-spin { to { transform: rotate(360deg); } }
@media (prefers-reduced-motion: reduce) { .updater-page .spinner { animation: none; border-style: dotted; } }
.updater-page .release-notes { color: var(--up-ink); white-space: pre-wrap; overflow-wrap: anywhere; }
.updater-page .updater-available { padding: .85rem 1rem; background: var(--up-selected); border: 1px solid var(--up-selected-border); border-radius: .55rem; }
@media (max-width: 34rem) {
    .updater-page .version-grid { grid-template-columns: minmax(0,1fr); gap: .5rem; }
    .updater-page .version-grid > div { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: .5rem; }
    .updater-page .version-grid dt { margin: 0; }
    .updater-page .steps { grid-template-columns: repeat(2,minmax(0,1fr)); }
    .updater-page .actions form, .updater-page .actions button, .updater-page .actions a.button { width: 100%; }
}
</style>
CSS;
    echo '</head><body class="updater-page"><header class="updater-topbar"><div class="updater-header"><div class="updater-brand">'
        .'<span class="updater-mark" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7"/></svg></span>'
        .'<span class="updater-brand-meta">MCP Gateway <small>Software updater</small></span></div></div></header>'
        .'<main class="updater-main"><div class="updater-heading"><h1>'.updaterEscape($title).'</h1></div><div class="updater-stack">'
        .($panels ? $body : updaterPanel('Update status', $body)).'</div></main>';
    if ($script !== null) {
        echo '<script>'.$script.'</script>';
    }
    echo '</body></html>';
    exit;
}

/** Presentation only: all values supplied by callers are already escaped. */
function updaterPanel(string $heading, string $content): string
{
    return '<section class="updater-panel"><h2>'.updaterEscape($heading).'</h2>'.$content.'</section>';
}

function updaterVersionPanel(string $installed, string $destination, string $destinationLabel = 'Latest official Stable', string $sourceLabel = 'Installed version'): string
{
    return updaterPanel('Versions', '<dl class="version-grid"><div><dt>'.updaterEscape($sourceLabel).'</dt><dd data-version="installed"><bdi>'
        .updaterEscape($installed).'</bdi></dd></div><div class="version-destination"><dt>'
        .updaterEscape($destinationLabel).'</dt><dd data-version="destination"><bdi>'
        .updaterEscape($destination).'</bdi></dd></div></dl>');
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
    $number = 0;
    foreach ($steps as $key => $label) {
        $current = $key === $active;
        $result .= '<li'.($current ? ' class="current" aria-current="step"' : '').'><span class="step-number">'.(++$number).'.</span> '.updaterEscape($label).'</li>';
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
    $versions = updaterVersionPanel((string) ($record['from'] ?? 'Unavailable'), (string) ($record['to'] ?? 'Unavailable'), 'Update target', 'Starting version');
    if ($phase === 'cleanup-required') {
        $recovered = ($record['terminal_outcome'] ?? null) === 'recovered';
        updaterRender($recovered ? 'MCP Gateway Recovery Verified' : 'MCP Gateway Updated',
            $versions.updaterPanel('Update status', '<div class="success" role="status">'.($recovered ? 'Previous runtime and HTTP health verified.' : 'Update and HTTP health verified.').'</div>'
            .'<div class="notice" role="alert">'.updaterEscape((string) $record['message']).'</div>'
            .'<p>Do not repeat migrations. Follow the local recovery and cleanup guidance.</p><p><a href="/admin">Administrator panel</a></p>'), panels: true);
    }
    if ($terminal || (! $running && $phase !== 'queued')) {
        $message = $record['message'] ?? 'The independent worker is no longer observed running, but completion is not established.';
        updaterRender('MCP Gateway Update Needs Attention', $versions.updaterPanel('Update status', '<div class="attention" role="alert">'.updaterEscape((string) $message).'</div>'
            .'<p>Do not start again or repeat migrations. Preserve the private update state and backup. Inspect the local Owner recovery procedure in the deployment guide.</p><p><a href="/admin">Administrator panel</a></p>'), 503, panels: true);
    }
    $step = match ($phase) {
        'staging' => 'files',
        'postflight', 'verifying' => 'postflight',
        default => 'preflight',
    };
    updaterRender('MCP Gateway Update', $versions.updaterPanel('Update status', updaterSteps($step).'<div class="busy" role="status"><span class="spinner" aria-hidden="true"></span>'
        .'<p id="progress-message">'.updaterEscape($label).($running ? '.' : ' — execution is not yet confirmed.').'</p></div>'
        .'<p>The server owns this operation. You may close or reopen this page; no second update is started.</p>'
        .'<div class="actions"><a class="button button-secondary" href="/update/">Refresh status</a></div>'
        .($running ? '' : '<p class="muted">If the worker does not appear, inspect the local journal and execution lock before retrying.</p>')
        .'<p id="recovery-link" class="notice" hidden>Check the retained state before retrying.</p>'),
        202, updaterOnlinePollScript(), true);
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
    $versions = updaterVersionPanel($installed, 'Unavailable');
    $navigation = '<div class="actions"><a class="button button-secondary" href="/update/">Check again</a><a href="/admin">Administrator panel</a></div>';
    try {
        $result = $releases->discover($installed);
        $pin = $result['compatible'];
        $versions = updaterVersionPanel($installed, $result['latest'] ?? 'Unavailable');
        if ($pin === null) {
            $message = $result['latest'] !== null && version_compare($result['latest'], $installed, '<=')
                ? 'No newer official Stable is available.'
                : 'No published release declares a supported direct update from this installed version. Check the official release guidance.';
            $tone = $result['latest'] === $installed ? 'success' : 'notice';
            updaterRender('Update MCP Gateway', $versions.updaterPanel('Update status', $notice.'<div class="'.$tone.'" role="status">'.updaterEscape($message).'</div>'.$navigation), panels: true);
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
        $content = $notice.'<div class="updater-available" role="status"><strong>Available compatible update: <bdi>'.updaterEscape($pin['version']).'</bdi></strong></div>'
            .'<p>The existing updater verifies the official ZIP, makes a private code backup and preserves configuration and persistent data. Keep an independently restorable database backup.</p>';
        if ($reason !== null) {
            $content .= '<div class="notice" role="status">'.updaterEscape($reason).'</div>';
        } else {
            $content .= '<form method="post" action="/update/"><input type="hidden" name="action" value="online-start">'
                .'<input type="hidden" name="_token" value="'.updaterEscape($csrf).'"><input type="hidden" name="release" value="'.$fingerprint.'">'
                .'<div class="actions"><button class="button button-primary" type="submit">Update MCP Gateway</button></div></form>';
        }
        updaterRender('Update MCP Gateway', $versions.updaterPanel('Update status', $content.$navigation)
            .updaterPanel('Release notes', '<div class="release-notes" dir="auto">'.updaterEscape($pin['notes']).'</div>'), panels: true);
    } catch (Throwable $exception) {
        $reference = updaterErrorReference('online', $exception);
        $message = $exception instanceof UpdateFailure ? $exception->getMessage() : 'Official release information or the local worker is unavailable.';
        updaterRender('Update MCP Gateway', $versions.updaterPanel('Update status', $notice
            .'<div class="attention" role="alert">'.updaterEscape($message).'</div><p>Reference: <code>'.$reference.'</code></p>'
            .$navigation), 503, panels: true);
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
    updaterVersionPanel($info['installed'], $info['target'], 'Update target').updaterPanel('Preflight', updaterSteps('preflight')
    .'<p>This temporary updater will upgrade the current Gateway without SSH, Git, or Composer.</p><ul class="checks">'.$checks.'</ul><div class="notice">The existing <code>.env</code> and persistent <code>storage/</code> are preserved. A private code backup is retained before any managed files are replaced.</div>'
    .'<form id="start-update" method="post"><input type="hidden" name="_token" value="'.updaterEscape($csrf).'"><input type="hidden" name="action" value="start">'
    .'<button type="submit">Update MCP Gateway</button></form>'
    .'<div id="start-progress" class="busy" role="status" aria-live="polite" hidden><span class="spinner" aria-hidden="true"></span><p>Creating the private code backup and replacing managed files. Keep this page open.</p></div>'),
    200, updaterStartScript(), true,
);
