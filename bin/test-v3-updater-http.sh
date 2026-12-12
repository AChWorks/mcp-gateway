#!/usr/bin/env bash
# End-to-end HTTP acceptance on a disposable published-v3 installation.
# Called by test-update-package.sh after ZIP extraction, before any DDL upgrade.
set -euo pipefail
[[ $# -eq 4 ]] || { echo "Usage: $0 <site> <temp> <from> <to>" >&2; exit 2; }
site="$1"; tmp="$2"; from="$3"; to="$4"
root="$(cd "$(dirname "$0")/.." && pwd)"
[[ "$from" == 3.* && "$to" == 3.* && -f "$site/artisan" && -f "$site/public/update/index.php" ]] || exit 2
python3 "$(dirname "$0")/test-v3-updater-http-diagnostics.py" --self-test
port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
base="http://127.0.0.1:$port"
proto="X-Forwarded-Proto: https"
cp "$(dirname "$0")/test-v3-updater-runtime-identity.php" "$tmp/runtime-identity.php"
runtime_identity() {
  php -d opcache.enable=0 -r '
    require $argv[1];
    require $argv[2]."/vendor/autoload.php";
    class_exists(Illuminate\Foundation\Application::class);
    echo syntheticRuntimeIdentity($argv[2]);' "$tmp/runtime-identity.php" "$1"
}
baseline_identity="$(runtime_identity "$site")"
target_identity="$(runtime_identity "$site/update/payload")"
[[ "$baseline_identity" != unavailable && "$target_identity" != unavailable ]]
cat > "$tmp/runtime-receipt.php" <<'PHP'
<?php
require __DIR__.'/runtime-identity.php';
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) ?: '/';
$receipt = $path === '/up' ? 'health' : (
    $path === '/update/' && ($_POST['action'] ?? null) === 'finish' ? 'finish' : null
);
if ($receipt !== null) {
    register_shutdown_function(static function () use ($receipt): void {
        if (http_response_code() === 200) {
            error_log('Synthetic loaded runtime '.$receipt.' '.syntheticRuntimeIdentity(dirname($_SERVER['DOCUMENT_ROOT'])));
        }
    });
}
// Test-only configuration receipt, no environment or request data.
if ($path === '/up') {
    $settings = [];
    foreach (['opcache.enable', 'opcache.enable_cli', 'opcache.validate_timestamps', 'opcache.revalidate_freq',
        'opcache.file_update_protection', 'opcache.file_cache_only', 'opcache.use_cwd',
        'opcache.max_accelerated_files', 'opcache.memory_consumption', 'realpath_cache_ttl'] as $name) {
        $settings[$name] = ini_get($name);
    }
    $status = function_exists('opcache_get_status') ? opcache_get_status(false) : false;
    error_log('Synthetic PHP runtime: '.json_encode([
        'php' => PHP_VERSION, 'sapi' => PHP_SAPI,
        'cache_enabled' => is_array($status) && !empty($status['opcache_enabled']),
        'settings' => $settings,
    ], JSON_THROW_ON_ERROR));
}

PHP
cat > "$tmp/router.php" <<'PHP'
<?php
require __DIR__.'/runtime-receipt.php';
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) ?: '/';
$file = rtrim($_SERVER['DOCUMENT_ROOT'], '/').$path;
if ($path !== '/' && (is_file($file) || is_dir($file))) return false;
require $_SERVER['DOCUMENT_ROOT'].'/index.php';
PHP
# Native profile remains the default. The sticky profile deliberately keeps
# warmed opcodes eligible for reuse across the file swap, without changing
# the package or the updater's authentication/recovery assertions.
php_args=()
case "${UPDATE_TEST_HTTP_OPCACHE_PROFILE:-native}" in
  native) ;;
  sticky) php_args=(-d opcache.enable=1 -d opcache.validate_timestamps=1 -d opcache.revalidate_freq=30 -d opcache.file_update_protection=0) ;;
  disabled) php_args=(-d opcache.enable=0) ;;
  *) echo "Unknown disposable HTTP OPcache profile" >&2; exit 2 ;;
esac
php_pid="" tls_pid=""
stop_http_fixture() {
  for p in "$tls_pid" "$php_pid"; do
    if [[ -n "$p" ]]; then kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; fi
  done
}
trap stop_http_fixture EXIT
native_nginx="${GATEWAY_MANUAL_QA_WEB:-builtin}"
case "$native_nginx" in
  builtin)
    (cd "$site" && exec php "${php_args[@]}" -S "127.0.0.1:$port" -t public "$tmp/router.php") >"$tmp/http.log" 2>&1 &
    php_pid=$!
    ;;
  nginx)
    tls_port="$port"
    base="https://127.0.0.1:$tls_port"
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1 \
      -addext 'subjectAltName=IP:127.0.0.1' -keyout "$tmp/key.pem" -out "$tmp/cert.pem" >/dev/null 2>&1
    curl() { command curl --cacert "$tmp/cert.pem" "$@"; }
    source "$root/tests/Support/updater-nginx-fixture.sh"
    UPDATER_QA_LOG="$tmp/http.log" start_updater_nginx
    ;;
  *) echo "Unknown manual QA web profile." >&2; exit 2 ;;
esac

ready=0
for i in {1..50}; do
  if curl -fsS --max-time 2 "$base/up" >/dev/null 2>&1; then ready=1; break; fi
  sleep 0.2
done
[[ "$ready" == 1 ]] || { echo "Gateway HTTP fixture did not start" >&2; tail -n 8 "$tmp/http.log" >&2; exit 1; }
profile="$(grep -m1 "Synthetic PHP runtime:" "$tmp/http.log")"
printf '%s\n' "$profile"
case "${UPDATE_TEST_HTTP_OPCACHE_PROFILE:-native}" in
  sticky) grep -F '"cache_enabled":true' <<< "$profile" >/dev/null ;;
  disabled) grep -F '"cache_enabled":false' <<< "$profile" >/dev/null ;;
esac
# PHP-FPM may flush the HTTP response before its shutdown receipt reaches
# the log. Wait for the actual generation evidence, not merely HTTP 200.
wait_runtime_receipt() {
  local kind="$1" expected="$2"
  for i in {1..30}; do
    if grep -F "Synthetic loaded runtime $kind $expected" "$tmp/http.log" >/dev/null; then return 0; fi
    sleep .1
  done
  echo "Expected runtime $kind: $expected" >&2
  grep -F "Synthetic loaded runtime $kind " "$tmp/http.log" >&2 || true
  return 1
}
wait_runtime_receipt health "$baseline_identity"
if [[ "$native_nginx" == nginx && ! -f "$site/public/update.php" ]]; then
  # Existing v3.5.x before first adoption: temporarily hold only the
  # freshly extracted test staging. The maintained routing must preserve
  # 410 for old unstaged installs, then use the exact temporary entry.
  mv "$site/update" "$tmp/qa-held-update"
  mv "$site/public/update" "$tmp/qa-held-public-update"
  expect_route() {
    local path="$1" expected="$2" actual
    actual="$(curl -sS --max-time 20 -o /dev/null -w '%{http_code}' "$base$path")"
    [[ "$actual" == "$expected" ]] || { echo "Maintained Nginx route $path: expected $expected, got $actual" >&2; exit 1; }
  }
  expect_route /update/ 410
  expect_route /update 301
  for path in /install /install/ /install.php; do
    expect_route "$path" 302
  done
  mv "$tmp/qa-held-update" "$site/update"
  mv "$tmp/qa-held-public-update" "$site/public/update"
  echo "PASS: maintained Nginx routing preserves old unstaged 410 and installer."
fi

csrf_from() { grep -o 'name="_token" value="[^"]*"' "$1" | head -n 1 | sed -E 's/.*value="([^"]*)"/\1/'; }
login() {
  local email="$1" jar="$2" tok code
  code="$(curl -sS --max-time 20 -c "$jar" -b "$jar" -H "$proto" -o "$tmp/login.html" -w '%{http_code}' "$base/admin/login")"
  [[ "$code" == 200 ]] || { echo "Login GET $code" >&2; exit 1; }
  tok="$(csrf_from "$tmp/login.html")"
  [[ -n "$tok" ]] || { echo "Login CSRF missing" >&2; exit 1; }
  code="$(curl -sS --max-time 20 -c "$jar" -b "$jar" -H "$proto" -o "$tmp/login-post.html" -w '%{http_code}' \
     --data-urlencode "_token=$tok" --data-urlencode "email=$email" \
     --data-urlencode 'password=CorrectHorse!234' "$base/admin/login")"
  [[ "$code" == 302 ]] || { echo "Login POST $code" >&2; exit 1; }
}
admin_cookies() {
  awk 'BEGIN{sep=""} /^#/ && $0 !~ /^#HttpOnly_/ {next} NF>=7 && $6 != "mcp_gateway_update_session" {
      printf "%s%s=%s",sep,$6,$7;sep="; "
    } END {print ""}' "$1"
}
assert_no_stage() {
  [[ ! -e "$site/storage/app/private/update-state.json" && ! -e "$site/storage/framework/down" ]] || {
    echo "Denied HTTP request modified update state" >&2; exit 1;
  }
  [[ "$(tr -d '[:space:]' < "$site/VERSION")" == "$from" ]]
}
guest="$(curl -sS --max-time 20 -H "$proto" -D "$tmp/guest.headers" -o /dev/null -w '%{http_code}' "$base/update/")"
[[ "$guest" == 302 ]] || { echo "Guest update: $guest" >&2; exit 1; }
grep -qi '^Location: .*/admin/login' "$tmp/guest.headers"
login 'gateway-qa-operator@example.test' "$tmp/operator.cookies"
operator="$(curl -sS --max-time 20 -c "$tmp/operator.cookies" -b "$tmp/operator.cookies" -H "$proto" \
  -D "$tmp/denied.headers" -o /dev/null -w '%{http_code}' "$base/update/")"
[[ "$operator" == 403 ]] || { echo "Operator update: $operator" >&2; exit 1; }
! grep -qi '^Set-Cookie: mcp_gateway_update_session=' "$tmp/denied.headers"
assert_no_stage
login 'gateway-qa-disabled@example.test' "$tmp/disabled.cookies"
disabled="$(curl -sS --max-time 20 -c "$tmp/disabled.cookies" -b "$tmp/disabled.cookies" -H "$proto" \
  -o /dev/null -w '%{http_code}' "$base/update/")"
[[ "$disabled" == 302 || "$disabled" == 403 ]] || { echo "Disabled Owner update: $disabled" >&2; exit 1; }
assert_no_stage
login 'gateway-qa-owner@example.test' "$tmp/owner.cookies"
# Verify the real database row is checked, rather than a stale authenticated session.
(
 cd "$site"
 php -r 'require "vendor/autoload.php";$a=require "bootstrap/app.php";
 $a->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
 Illuminate\Support\Facades\DB::table("users")->where("email","gateway-qa-owner@example.test")->update(["role"=>"operator"]);'
)
stale="$(curl -sS --max-time 20 -c "$tmp/owner.cookies" -b "$tmp/owner.cookies" -H "$proto" \
  -o /dev/null -w '%{http_code}' "$base/update/")"
[[ "$stale" == 403 ]] || { echo "Stale Owner update: $stale" >&2; exit 1; }
assert_no_stage
(
 cd "$site"
 php -r 'require "vendor/autoload.php";$a=require "bootstrap/app.php";
 $a->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
 Illuminate\Support\Facades\DB::table("users")->where("email","gateway-qa-owner@example.test")->update(["role"=>"owner"]);'
)
preflight="$(curl -sS --max-time 25 -c "$tmp/owner.cookies" -b "$tmp/owner.cookies" -H "$proto" \
  -D "$tmp/preflight.headers" -o "$tmp/preflight.html" -w '%{http_code}' "$base/update/")"
[[ "$preflight" == 200 ]] || { echo "Owner preflight: $preflight" >&2; exit 1; }
grep -F "data-version=\"installed\"><bdi>$from</bdi>" "$tmp/preflight.html" >/dev/null
grep -F "data-version=\"destination\"><bdi>$to</bdi>" "$tmp/preflight.html" >/dev/null
csrf="$(csrf_from "$tmp/preflight.html")"
cookie="$(grep -i '^Set-Cookie: mcp_gateway_update_session=' "$tmp/preflight.headers" | tail -n 1 | sed -E 's/^[^=]+=([^;]+).*/\1/' | tr -d '\r')"
[[ -n "$csrf" && "$cookie" =~ ^[a-f0-9]{64}$ ]] || { echo "Owner capability/CSRF not issued" >&2; exit 1; }
for flag in 'secure' 'HttpOnly' 'SameSite=Strict' 'path=/update/'; do
  grep -i '^Set-Cookie: mcp_gateway_update_session=' "$tmp/preflight.headers" | grep -Fi "$flag" >/dev/null || {
    echo "Updater cookie missing $flag" >&2; exit 1;
  }
done
base_cookies="$(admin_cookies "$tmp/owner.cookies")"
cookies="$base_cookies; mcp_gateway_update_session=$cookie"
bad_csrf="$(curl -sS --max-time 20 -H "$proto" -H "Cookie: $cookies" \
  --data-urlencode '_token=invalid-csrf' --data-urlencode 'action=start' \
  -o /dev/null -w '%{http_code}' "$base/update/")"
[[ "$bad_csrf" == 419 ]] || { echo "Invalid CSRF accepted: $bad_csrf" >&2; exit 1; }
assert_no_stage
missing_cookie="$(curl -sS --max-time 20 -H "$proto" -H "Cookie: $base_cookies" \
  --data-urlencode "_token=$csrf" --data-urlencode 'action=start' \
  -o /dev/null -w '%{http_code}' "$base/update/")"
[[ "$missing_cookie" == 409 ]] || { echo "Missing cookie accepted: $missing_cookie" >&2; exit 1; }
assert_no_stage
stage="$(curl -sS --max-time 115 -H "$proto" -H "Cookie: $cookies" \
  --data-urlencode "_token=$csrf" --data-urlencode 'action=start' \
  -D "$tmp/stage.headers" -o "$tmp/stage.html" -w '%{http_code}' "$base/update/")"
[[ "$stage" == 303 ]] || { echo "Stage HTTP $stage" >&2; tail -n 12 "$tmp/http.log" >&2; exit 1; }
grep -qi '^Location: /update/' "$tmp/stage.headers"
[[ "$(tr -d '[:space:]' < "$site/VERSION")" == "$to" ]]
[[ -e "$site/storage/app/private/update-state.json" ]]

# Exercise the updater recovery fallback with the actual v3 Laravel DB,
# intentionally omitting the optional external ledger-reader callback.
(
 cd "$site"
 php -r 'require "vendor/autoload.php"; $a=require "bootstrap/app.php";
 $a->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
 require "update/WebUpdater.php";
 $u=new McpGatewayUpdate\WebUpdater($argv[1],$argv[1]."/update");
 $r=$u->preMigrationRecoveryStatus();
 if (($r["ready"]??null)!==true || $r["phase"]!=="files-replaced") {
   throw new RuntimeException("Default migration ledger reader failed");
 }' "$site"
)
get="$(curl -sS --max-time 20 -H "$proto" -H "Cookie: $cookies" -o "$tmp/resume.html" -w '%{http_code}' "$base/update/")"
[[ "$get" == 200 ]] || { echo "Resume GET $get" >&2; exit 1; }
continuation="$(grep -o 'name="continuation" value="[a-f0-9]*"' "$tmp/resume.html" | head -n 1 | sed -E 's/.*value="([a-f0-9]*)"/\1/')"
[[ "$continuation" =~ ^[a-f0-9]{64}$ ]] || { echo "Browser continuation missing" >&2; exit 1; }
grep -F 'id="continue-update"' "$tmp/resume.html" >/dev/null
grep -F "fetch('/update/'" "$tmp/resume.html" >/dev/null
replay="$(curl -sS --max-time 20 -H "$proto" -H "Cookie: $cookies" \
  --data-urlencode "_token=$csrf" --data-urlencode 'action=start' \
  -o /dev/null -w '%{http_code}' "$base/update/")"
[[ "$replay" == 303 ]] || { echo "Stage replay HTTP $replay" >&2; exit 1; }
unbound="$(curl -sS --max-time 20 -H "$proto" --data-urlencode 'action=finish' \
  --data-urlencode "continuation=$continuation" -o /dev/null -w '%{http_code}' "$base/update/")"
[[ "$unbound" == 403 ]] || { echo "Unbound Finish HTTP $unbound" >&2; exit 1; }
wrong="$(curl -sS --max-time 20 -H "$proto" -H "Cookie: $cookies" \
  --data-urlencode 'action=finish' --data-urlencode 'continuation=invalid' \
  -o /dev/null -w '%{http_code}' "$base/update/")"
[[ "$wrong" == 303 ]] || { echo "Wrong continuation HTTP $wrong" >&2; exit 1; }
# Simulate a crash after migration could have started, then restore the
# unchanged pre-migration state in the disposable test before real Finish.
state="$site/storage/app/private/update-state.json"
cp "$state" "$tmp/saved-state.json"
php -r '$p=$argv[1];$s=json_decode(file_get_contents($p),true,512,JSON_THROW_ON_ERROR);
 $s["phase"]="migrate";$s["migration_started"]=true;
 file_put_contents($p,json_encode($s,JSON_THROW_ON_ERROR));' "$state"
interrupted="$(curl -sS --max-time 20 -H "$proto" -H "Cookie: $cookies" \
  -o "$tmp/interrupted.html" -w '%{http_code}' "$base/update/")"
[[ "$interrupted" == 503 ]] || { echo "Interrupted update HTTP $interrupted" >&2; exit 1; }
grep -F 'MCP Gateway Postflight Status Unverified' "$tmp/interrupted.html" >/dev/null
grep -F 'Do not repeat migrations' "$tmp/interrupted.html" >/dev/null
cp "$tmp/saved-state.json" "$state"
finish_log_offset="$(wc -c < "$tmp/http.log")"
finish="$(curl -sS --max-time 115 -H "$proto" -H "Cookie: $cookies" \
  --data-urlencode 'action=finish' --data-urlencode "continuation=$continuation" \
  -o "$tmp/finish.html" -w '%{http_code}' "$base/update/")"
if [[ "$finish" != 200 ]]; then
  echo "Finish HTTP $finish ($from -> $to)" >&2
  python3 "$(dirname "$0")/test-v3-updater-http-diagnostics.py" \
    "$tmp/finish.html" "$state" "$tmp/http.log" "$finish_log_offset" >&2
  exit 1
fi
grep -F 'MCP Gateway Updated' "$tmp/finish.html" >/dev/null
grep -F "MCP Gateway $from → $to" "$tmp/finish.html" >/dev/null
if ! wait_runtime_receipt finish "$target_identity"; then
  echo "Finish executed a different runtime generation: expected $target_identity" >&2
  grep -F 'Synthetic loaded runtime finish ' "$tmp/http.log" >&2 || true
  exit 1
fi
health="$(curl -sS --max-time 20 -H "$proto" -o /dev/null -w '%{http_code}' "$base/up")"
[[ "$health" == 200 ]] || { echo "Post-upgrade /up HTTP $health" >&2; exit 1; }
if ! wait_runtime_receipt health "$target_identity"; then
  echo "Post-upgrade health executed a different runtime generation: expected $target_identity" >&2
  grep -F 'Synthetic loaded runtime health ' "$tmp/http.log" >&2 || true
  exit 1
fi
echo "PASS: Finish and health loaded the candidate framework and autoload classmap: $target_identity."
echo "PASS: v3 authenticated HTTP update, guest/role/stale denial, CSRF, cookies, Stage 303, browser continuation, replay, recovery, Finish, health."

# The v3.6+ permanent entry survives manual first adoption. Verify fresh
# auth and denial without depending on the live GitHub release catalog.
if [[ -f "$site/public/update.php" ]]; then
  [[ "$(curl -sS --max-time 20 -H "$proto" -o /dev/null -w '%{http_code}' "$base/update/")" == 302 ]]
  slash_code=303
  if [[ "$native_nginx" == nginx ]]; then slash_code=301; fi
  [[ "$(curl -sS --max-time 20 -H "$proto" -o /dev/null -w '%{http_code}' "$base/update")" == "$slash_code" ]]
  [[ "$(curl -sS --max-time 20 -H "$proto" -b "$tmp/operator.cookies" -o /dev/null -w '%{http_code}' "$base/update/")" == 403 ]]
  [[ "$(curl -sS --max-time 20 -H "$proto" -H "Cookie: $cookies" --data-urlencode 'action=online-start' --data-urlencode '_token=invalid' -o /dev/null -w '%{http_code}' "$base/update/")" == 419 ]]
  [[ ! -e "$site/storage/app/private/online-update.json" && ! -e "$site/update" && ! -e "$site/public/update" ]]
  echo "PASS: permanent authenticated updater survives temporary first-adoption cleanup."
fi
