#!/usr/bin/env bash
# Real independent browser-start + HTTPS worker Stage/Finish on a disposable
# installed deployment. Only the remote GitHub transport is fixture-backed.
set -euo pipefail
[[ $# == 2 ]] || { echo "Usage: $0 <candidate-deployment-zip> <candidate-update-zip>" >&2; exit 2; }
deployment="$(realpath "$1")"
update="$(realpath "$2")"
root="$(cd "$(dirname "$0")/.." && pwd)"
[[ "${UPDATE_TEST_DB_HOST:-}" == 127.0.0.1 && "${UPDATE_TEST_DB_DATABASE:-}" =~ ^[a-z0-9_]+_test$ &&
    -n "${UPDATE_TEST_DB_USERNAME:-}" && -n "${UPDATE_TEST_DB_PASSWORD:-}" &&
    "${UPDATE_TEST_DB_PORT:-}" =~ ^[0-9]+$ ]] || { echo "Refusing non-disposable database." >&2; exit 2; }
tmp="$(mktemp -d "${TMPDIR:-/tmp}/gateway-online-qa-XXXXXXXX")"
php_pid="" tls_pid=""
cleanup() {
  for p in "$tls_pid" "$php_pid"; do
    if [[ -n "$p" ]]; then kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; fi
  done
  rm -rf -- "$tmp"
}
trap cleanup EXIT
unzip -q "$deployment" -d "$tmp/installation"
site="$(find "$tmp/installation" -mindepth 1 -maxdepth 1 -type d)"
candidate="$(tr -d '[:space:]' < "$site/VERSION")"
[[ "$candidate" =~ ^3\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$ && -f "$site/public/update.php" ]]
# Candidate releases are not eligible online. Give only the disposable
# installed fixture a Stable identity so prerelease CI tests the same code.
from="${candidate%%-rc.*}"
printf '%s\n' "$from" > "$site/VERSION"
to="$(php -r '$p=explode(".",$argv[1]);$p[2]++;echo implode(".",$p);' "$from")"
# Unpublished, release-shaped future package. No fake public GitHub release.
# Only version/manifest identity is changed; engine and target code are exact.
unzip -q "$update" -d "$tmp/next"
printf '%s\n' "$to" > "$tmp/next/update/UPDATE_VERSION"
printf '%s\n' "$to" > "$tmp/next/update/payload/VERSION"
(
 cd "$tmp/next/update"
 { printf '%s\0' UPDATE_VERSION PUBLIC_ENTRY_SHA256 MANAGED_PUBLIC_PATHS WebUpdater.php Recover.php; find payload -type f -print0 | LC_ALL=C sort -z; } |
   xargs -0 sha256sum > manifest.sha256
)
asset="mcp-gateway-update-v$to.zip"
(
 cd "$tmp/next"
 find update public/update -print | LC_ALL=C sort | zip -X -q "$tmp/$asset" -@
)
(cd "$tmp" && sha256sum "$asset" > "$asset.sha256")
python3 - "$tmp" "$from" "$to" "$asset" <<'PY'
import json, pathlib, sys
tmp, baseline, target, asset = sys.argv[1:]
p = pathlib.Path(tmp)
row = {
    "id": 101, "tag_name": "v" + target, "immutable": True, "draft": False,
    "prerelease": False, "published_at": "2026-12-12T00:00:00Z",
    "body": f"Synthetic future release for isolated qualification.\n<!-- gateway-update-baselines: {baseline} -->\n",
    "assets": [{"id": i, "name": n, "size": (p / n).stat().st_size, "state": "uploaded"}
               for i, n in enumerate([asset, asset + ".sha256"], 102)],
}
(p / "release.json").write_text(json.dumps(row))
PY
cat > "$tmp/fixture-release.php" <<'PHP'
<?php
return static function (string $path, string $accept, $sink): string {
    if (is_file(__DIR__.'/unavailable')) {
        throw new \App\Support\Updater\UpdateFailure('Synthetic official release service unavailable.');
    }
    $row = json_decode(file_get_contents(__DIR__.'/release.json'), true, 512, JSON_THROW_ON_ERROR);
    if ($path === '/releases?per_page=100&page=1') return json_encode([$row], JSON_THROW_ON_ERROR);
    if ($path === '/releases/101') return json_encode($row, JSON_THROW_ON_ERROR);
    foreach ($row['assets'] as $asset) {
        if ($path === '/releases/assets/'.$asset['id'] && $accept === 'application/octet-stream' && is_resource($sink)) {
            // Observe the real detached worker while the browser is absent.
            usleep(700000);
            $source = fopen(__DIR__.'/'.$asset['name'], 'rb');
            stream_copy_to_stream($source, $sink);
            fclose($source);
            return '';
        }
    }
    throw new RuntimeException('Unexpected fixture release request.');
};
PHP
# This instrumented copy is never shipped. Production code has no alternate
# release URL or test-only authentication/transport environment setting.
python3 - "$site/app/Support/Updater/OfficialReleases.php" "$tmp/fixture-release.php" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
needle = "        if ($this->transport !== null) {"
assert s.count(needle) == 1
s = s.replace(needle, "        if ($this->transport === null) {\n            $fixture = require " + repr(sys.argv[2]) + ";\n            return $fixture($path, $accept, $sink);\n        }\n" + needle)
s = s.replace("    private const API =", "    public const QA_BASELINE_GENERATION = true;\n\n    private const API =", 1)
p.write_text(s)
PY
port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
tls_port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
origin="https://127.0.0.1:$tls_port"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1 \
  -addext 'subjectAltName=IP:127.0.0.1' -keyout "$tmp/key.pem" -out "$tmp/cert.pem" >/dev/null 2>&1
mkdir "$tmp/ini"
printf 'curl.cainfo="%s"\n' "$tmp/cert.pem" > "$tmp/ini/99-fixture-ca.ini"
# Preserve system extensions; only this disposable server and its child
# worker inherit the test TLS trust anchor.
export PHP_INI_SCAN_DIR="${PHP_INI_SCAN_DIR:-}:$tmp/ini"
app_key="$(php -r 'echo base64_encode(random_bytes(32));')"
cat > "$site/.env" <<EOF
APP_NAME="Gateway Online QA"
APP_ENV=testing
APP_KEY=base64:$app_key
APP_DEBUG=false
APP_URL=$origin
DB_CONNECTION=mysql
DB_HOST=$UPDATE_TEST_DB_HOST
DB_PORT=$UPDATE_TEST_DB_PORT
DB_DATABASE=$UPDATE_TEST_DB_DATABASE
DB_USERNAME=$UPDATE_TEST_DB_USERNAME
DB_PASSWORD=$UPDATE_TEST_DB_PASSWORD
SESSION_DRIVER=file
SESSION_ENCRYPT=true
SESSION_SECURE_COOKIE=true
CACHE_STORE=file
QUEUE_CONNECTION=sync
FILESYSTEM_DISK=local
OAUTH_PRIVATE_KEY_PATH=storage/app/private/oauth/private.key
OAUTH_PUBLIC_KEY_PATH=storage/app/private/oauth/public.key
BRIDGE_CLIENT_PRIVATE_KEY_PATH=storage/app/private/bridge-client/private.key
BRIDGE_CLIENT_PUBLIC_KEY_PATH=storage/app/private/bridge-client/public.key
EOF
(
 cd "$site"
 php artisan gateway:oauth-keygen --force --no-interaction >/dev/null
 php artisan gateway:bridge-client-keygen --force --no-interaction >/dev/null
 php artisan migrate:fresh --force --no-interaction >/dev/null
 printf '{"installed":true}\n' > storage/app/private/installed
 printf 'PRIVATE-ONLINE-FIXTURE\n' > storage/app/private/qa-sentinel
 printf '; HOST-OWNED-FIXTURE\n' > public/.user.ini
 php -r '
 require "vendor/autoload.php";$a=require "bootstrap/app.php";$a->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
 foreach (["owner","operator"] as $role) App\Models\User::query()->create(["name"=>$role,"email"=>"qa-".$role."@example.test","password"=>"SyntheticOnlineQA!234","role"=>$role,"access_enabled"=>true]);
 '
 sha256sum .env public/.user.ini storage/app/private/qa-sentinel storage/app/private/oauth/private.key storage/app/private/bridge-client/private.key > "$tmp/preserve.sha256"
)
cat > "$tmp/runtime-receipt.php" <<'PHP'
<?php
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if ($path === '/up' || ($path === '/update/' && ($_POST['action'] ?? null) === 'finish')) {
    $kind = $path === '/up' ? 'health' : 'finish';
    register_shutdown_function(static function () use ($kind): void {
        if (http_response_code() === 200) {
            $generation = class_exists(App\Support\Updater\OfficialReleases::class)
                && defined(App\Support\Updater\OfficialReleases::class.'::QA_BASELINE_GENERATION') ? 'baseline' : 'target';
            error_log('ONLINE_QA_RUNTIME '.$kind.' '.$generation);
        }
    });
}
PHP
# Native Nginx/FPM is optional isolated host qualification. Default CI
# uses the same actual PHP web requests behind the disposable TLS proxy.
case "${GATEWAY_ONLINE_QA_WEB:-builtin}" in
  builtin)
    cat > "$tmp/router.php" <<'PHP'
<?php
require __DIR__.'/runtime-receipt.php';
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$file = rtrim($_SERVER['DOCUMENT_ROOT'], '/').$path;
if ($path !== '/' && (is_file($file) || is_dir($file))) return false;
require $_SERVER['DOCUMENT_ROOT'].'/index.php';
PHP
    (cd "$site" && exec php -d opcache.enable_cli=1 -d opcache.validate_timestamps=1 -d opcache.revalidate_freq=30 -d opcache.file_update_protection=0 -S "127.0.0.1:$port" -t public "$tmp/router.php") >"$tmp/php.log" 2>&1 &
    php_pid=$!
    python3 "$root/tests/Support/online-updater-tls-proxy.py" "$port" "$tls_port" "$tmp/cert.pem" "$tmp/key.pem" >"$tmp/tls.log" 2>&1 &
    tls_pid=$!
    ;;
  nginx)
    command -v nginx >/dev/null
    fpm="$(command -v "php-fpm$(php -r 'echo PHP_MAJOR_VERSION,".",PHP_MINOR_VERSION;')")"
    cat > "$tmp/fpm.conf" <<EOF
[global]
pid = $tmp/fpm.pid
error_log = $tmp/fpm-manager.log
daemonize = no
[qa]
listen = $tmp/fpm.sock
pm = static
pm.max_children = 2
clear_env = no
catch_workers_output = yes
php_admin_flag[log_errors] = on
php_admin_value[error_log] = $tmp/php.log
php_admin_value[auto_prepend_file] = $tmp/runtime-receipt.php
php_admin_value[opcache.enable] = 1
php_admin_value[opcache.validate_timestamps] = 1
php_admin_value[opcache.revalidate_freq] = 30
php_admin_value[opcache.file_update_protection] = 0
EOF
    "$fpm" -F -y "$tmp/fpm.conf" >"$tmp/fpm-launch.log" 2>&1 &
    php_pid=$!
    mkdir "$tmp/nginx"
    # Debian's FastCGI include normalizes HTTP_HOST to $host (no port).
    # This isolated HTTPS listener uses an ephemeral non-default port;
    # preserve its normalized effective authority without changing host config.
    sed -E '/^[[:space:]]*fastcgi_param[[:space:]]+HTTP_HOST[[:space:]]/d' /etc/nginx/fastcgi_params > "$tmp/fastcgi-params"
    printf '%s\n' 'fastcgi_param HTTP_HOST $host:$server_port;' >> "$tmp/fastcgi-params"
    cat > "$tmp/nginx.conf" <<EOF
daemon off;
master_process off;
pid $tmp/nginx.pid;
error_log $tmp/nginx.log;
events { worker_connections 128; }
http {
    access_log off;
    client_body_temp_path $tmp/nginx/client;
    proxy_temp_path $tmp/nginx/proxy;
    fastcgi_temp_path $tmp/nginx/fastcgi;
    uwsgi_temp_path $tmp/nginx/uwsgi;
    scgi_temp_path $tmp/nginx/scgi;
    include /etc/nginx/mime.types;
    server {
        listen 127.0.0.1:$tls_port ssl;
        server_name localhost;
        ssl_certificate $tmp/cert.pem;
        ssl_certificate_key $tmp/key.pem;
        root $site/public;
        index index.php;
        location / { try_files \$uri \$uri/ /index.php?\$query_string; }
        location ~ \.php$ {
            try_files \$uri =404;
            include $tmp/fastcgi-params;
            fastcgi_param SCRIPT_FILENAME \$document_root\$fastcgi_script_name;
            fastcgi_param HTTPS on;
            fastcgi_pass unix:$tmp/fpm.sock;
            fastcgi_read_timeout 120s;
        }
    }
}
EOF
    nginx -p "$tmp/nginx" -c "$tmp/nginx.conf" >"$tmp/tls.log" 2>&1 &
    tls_pid=$!
    ;;
  *) echo "Unknown disposable web profile." >&2; exit 2 ;;
esac
request() { curl --cacert "$tmp/cert.pem" -sS --max-time 90 "$@"; }
ready=0
for i in {1..60}; do
  if request -f "$origin/up" >/dev/null 2>&1; then ready=1; break; fi
  sleep .15
done
[[ "$ready" == 1 ]] || { echo "Disposable HTTPS listener did not start."; tail -12 "$tmp/tls.log"; test ! -f "$tmp/fpm-launch.log" || tail -12 "$tmp/fpm-launch.log"; exit 1; }
echo "ONLINE_QA_WEB=${GATEWAY_ONLINE_QA_WEB:-builtin}"
grep -F 'ONLINE_QA_RUNTIME health baseline' "$tmp/php.log"
csrf_from(){ grep -o 'name="_token" value="[^"]*"' "$1" | head -1 | sed -E 's/.*value="([^"]*)"/\1/'; }
login(){
  local role="$1" jar="$tmp/$1.cookies" csrf code
  request -c "$jar" -b "$jar" -o "$tmp/login.html" "$origin/admin/login"
  csrf="$(csrf_from "$tmp/login.html")"
  code="$(request -c "$jar" -b "$jar" -o /dev/null -w '%{http_code}' --data-urlencode "_token=$csrf" \
    --data-urlencode "email=qa-$role@example.test" --data-urlencode 'password=SyntheticOnlineQA!234' "$origin/admin/login")"
  [[ "$code" == 302 ]]
}
[[ "$(request -o /dev/null -w '%{http_code}' "$origin/update/")" == 302 ]]
login operator
[[ "$(request -b "$tmp/operator.cookies" -o /dev/null -w '%{http_code}' "$origin/update/")" == 403 ]]
login owner
touch "$tmp/unavailable"
[[ "$(request -b "$tmp/owner.cookies" -o "$tmp/unavailable.html" -w '%{http_code}' "$origin/update/")" == 503 ]]
grep -F 'Synthetic official release service unavailable.' "$tmp/unavailable.html" >/dev/null
! grep -F 'name="action" value="online-start"' "$tmp/unavailable.html" >/dev/null
rm "$tmp/unavailable"
code="$(request -c "$tmp/owner.cookies" -b "$tmp/owner.cookies" -o "$tmp/owner.html" -w '%{http_code}' "$origin/update/")"
[[ "$code" == 200 ]] || { echo "Owner online preflight HTTP $code"; python3 -c 'import re,sys; print(re.findall("role="+chr(34)+"alert"+chr(34)+">(.*?)</div>",open(sys.argv[1]).read()))' "$tmp/owner.html"; tail -15 "$tmp/php.log"; exit 1; }
grep -F "Available compatible update" "$tmp/owner.html" >/dev/null
grep -F "$to" "$tmp/owner.html" >/dev/null
if [[ "${GATEWAY_ONLINE_QA_BROWSER:-0}" == 1 ]]; then
  node "$root/tests/Support/online-updater-browser.cjs" "$origin"
fi
csrf="$(csrf_from "$tmp/owner.html")"
pin="$(grep -o 'name="release" value="[a-f0-9]*"' "$tmp/owner.html" | sed -E 's/.*value="([a-f0-9]*)"/\1/')"
[[ "$pin" =~ ^[a-f0-9]{64}$ ]]
journal="$site/storage/app/private/online-update.json"
[[ "$(request -b "$tmp/owner.cookies" -o /dev/null -w '%{http_code}' --data-urlencode '_token=invalid' --data-urlencode 'action=online-start' --data-urlencode "release=$pin" "$origin/update/")" == 419 ]]
[[ ! -e "$journal" && ! -e "$site/update" ]]
[[ "$(request -b "$tmp/owner.cookies" -o /dev/null -w '%{http_code}' --data-urlencode "_token=$csrf" --data-urlencode 'action=online-start' --data-urlencode 'release=changed-pin' "$origin/update/")" == 503 ]]
[[ ! -e "$journal" && ! -e "$site/update" ]]
# Corrupt the checksum without changing the API asset size. The real worker
# must fail before staging, release the lock and permit an explicit retry.
cp "$tmp/$asset.sha256" "$tmp/good.sha256"
printf '%064d  %s\n' 0 "$asset" > "$tmp/$asset.sha256"
code="$(request -b "$tmp/owner.cookies" -o /dev/null -w '%{http_code}' --data-urlencode "_token=$csrf" --data-urlencode 'action=online-start' --data-urlencode "release=$pin" "$origin/update/")"
[[ "$code" == 303 ]]
phase=""
for i in {1..80}; do
  phase="$(php -r '$s=json_decode(file_get_contents($argv[1]),true);echo $s["phase"];' "$journal")"
  [[ "$phase" == failed ]] && break
  sleep .25
done
[[ "$phase" == failed && "$(tr -d '[:space:]' < "$site/VERSION")" == "$from" && ! -e "$site/update" && ! -e "$site/public/update" && ! -e "$site/storage/app/private/update-state.json" ]]
! find "$site" -maxdepth 1 -name '.gateway-online-update-*' -print | grep .
mv "$tmp/good.sha256" "$tmp/$asset.sha256"
code="$(request -c "$tmp/owner.cookies" -b "$tmp/owner.cookies" -o "$tmp/owner.html" -w '%{http_code}' "$origin/update/")"
[[ "$code" == 200 ]]
grep -F 'does not match its official SHA256 checksum' "$tmp/owner.html" >/dev/null
csrf="$(csrf_from "$tmp/owner.html")"
code="$(request -b "$tmp/owner.cookies" -o "$tmp/start.html" -w '%{http_code}' --data-urlencode "_token=$csrf" --data-urlencode 'action=online-start' --data-urlencode "release=$pin" "$origin/update/")"
[[ "$code" == 303 ]] || { echo "Online Start HTTP $code"; tail -15 "$tmp/php.log"; exit 1; }
id="$(php -r '$s=json_decode(file_get_contents($argv[1]),true);echo $s["id"];' "$journal")"
[[ "$id" =~ ^[a-f0-9]{32}$ ]]
# Replay while running, then make NO browser request until completion.
# Curl is already gone; only the detached native PHP worker progresses.
code="$(request -b "$tmp/owner.cookies" -o /dev/null -w '%{http_code}' --data-urlencode "_token=$csrf" --data-urlencode 'action=online-start' --data-urlencode "release=$pin" "$origin/update/")"
[[ "$code" == 202 || "$code" == 303 ]]
phase=""
for i in {1..180}; do
  phase="$(php -r '$s=json_decode(file_get_contents($argv[1]),true);echo $s["phase"];' "$journal")"
  case "$phase" in completed|failed|attention|cleanup-required) break;; esac
  sleep .5
done
if [[ "$phase" != completed ]]; then
  echo "Online update did not complete: $phase"
  php -r '$s=json_decode(file_get_contents($argv[1]),true);echo $s["message"]??"";' "$journal"; echo
  tail -25 "$tmp/php.log"
  exit 1
fi
[[ "$(tr -d '[:space:]' < "$site/VERSION")" == "$to" && ! -e "$site/update" && ! -e "$site/public/update" &&
   ! -e "$site/storage/app/private/update-state.json" && ! -e "$site/storage/framework/down" && -f "$site/public/update.php" ]]
[[ "$(php -r '$s=json_decode(file_get_contents($argv[1]),true);echo $s["id"];' "$journal")" == "$id" ]]
! grep -Eq '"(cookie|csrf|browser|worker|continuation)"' "$journal"
(cd "$site" && sha256sum --check --strict "$tmp/preserve.sha256")
grep -F 'ONLINE_QA_RUNTIME finish target' "$tmp/php.log"
grep -F 'ONLINE_QA_RUNTIME health target' "$tmp/php.log"
# Real Owner session can reopen permanent page. The target's release API
# may be unavailable; completion receipt must still remain visible.
code="$(request -b "$tmp/owner.cookies" -o "$tmp/reopen.html" -w '%{http_code}' "$origin/update/")"
[[ "$code" == 200 || "$code" == 503 ]]
grep -F "$from → $to completed" "$tmp/reopen.html" >/dev/null
[[ "$(request -o /dev/null -w '%{http_code}' "$origin/update/")" == 302 ]]
[[ "$(request -b "$tmp/operator.cookies" -o /dev/null -w '%{http_code}' "$origin/update/")" == 403 ]]
echo "PASS: real authenticated permanent updater, unavailable/changed/corrupt release fencing, exact release-shaped download, detached execution after browser exit, duplicate fencing, fresh web runtime, health, preserved private/host files and permanent reentry."
