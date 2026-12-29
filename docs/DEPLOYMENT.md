# MCP Gateway Deployment Baseline

## Gateway v3 installation and upgrades

Gateway v3.0.0 is the initial supported installation. Its first-install Web Installer requires a dedicated **empty database**; a clean installation must not reuse a previous Gateway database. Later v3 releases publish a separate **Update ZIP** through the enabled Owner's `/update/` browser flow. Starting with v3.6.0 the permanent page can also download a compatible official update directly; first adoption and emergency fallback use the manual ZIP. Installing or merging source does not deploy production; verify the exact official Release, checksum, backup and installed version before an approved update. [Current acceptance](https://github.com/AChWorks/mcp-gateway/issues/330) distinguishes source tests from installed-host results.

The source implements a scheduled CLI Batch worker (`php artisan gateway:batch-work`) with durable per-Target state. A single default scheduler process is **sequential**, not a measured multi-host throughput guarantee. A remote effect whose dispatch outcome is uncertain is recorded as `outcome_unknown`, never blindly replayed. **Installed v3 acceptance, provider connectivity, backup/rollback and public Release approval remain tracked in [Issue #330](https://github.com/AChWorks/mcp-gateway/issues/330)**; CI or a successful isolated installation does not establish a production deployment.

## Choose the procedure for your installation

| Your task | Start here |
| --- | --- |
| **First-time published ZIP** on aaPanel/OpenLiteSpeed | [Requirements](#1-prerequisites) → [Document root and rewrite rules](#2-openlitespeed-document-root-and-rewrite-boundary) → [Immutable release ZIP and web installer](#4-install-an-immutable-release) |
| **First-time published ZIP** on Nginx/PHP-FPM VPS | [Panel-free Linux VPS](#panel-free-linux-vps-nginx-php-fpm-and-mariadb) |
| **Existing v3 installation** update or recover | [Direct-upgrade window](#rolling-browser-update-support-window) → [Backup](#10-backup-and-recovery-baseline) → [Update/rollback](#11-upgrade-and-rollback-outline) |
| **Diagnose an installed host** | [Environment check](#8-run-the-repository-owned-environment-gate) → [HTTP checks](#9-safe-http-verification) → [Diagnostics](#production-diagnostics-runbook) |
| **Build/test a v3 candidate** | [Development](DEVELOPMENT.md#v3-clean-database-development-boundary) and [acceptance Issue #330](https://github.com/AChWorks/mcp-gateway/issues/330) |

This runbook describes **current v3 installations and v3-to-v3 upgrades**. Historical v1/v2 release and migration details belong to [the archived v2 release notes](https://github.com/AChWorks/mcp-gateway/blob/v2.7.3/RELEASE_NOTES.md) and Git history; they are not active installation instructions.

This document separates the **current CI validation profile (PHP 8.5 + MariaDB 12.3 on a GitHub-hosted Linux runner)** from historical host acceptance (PHP 8.4 + MariaDB 10.11 and aaPanel/OpenLiteSpeed). PHP ^8.4.1 and MySQL remain compatibility contracts; shared PHP hosting is supported when only `public/` is web-served. The Owner-reported common Debian 13 + NGINX/PHP-FPM installation must still undergo actual host validation: GitHub Ubuntu CI is not evidence of that environment.

GitHub releases own public release identity. Production deployment remains an operator-controlled action: publishing a release does not authorize or perform deployment to any server. `README.md` remains the user-facing installation and usage guide. The [operator configuration reference](CONFIGURATION.md) inventories `.env.example` and explains login-session, OAuth/MCP timing and safe live configuration reloads.

## Rolling browser-update support window

The initial stable **v3.0.0** was a fresh install. A subsequent v3 Release, starting with v3.0.1, carries a separate, verified browser Update ZIP. New releases test direct updates from **the immediately preceding published v3 Stable**. If you skipped releases, install each compatible intermediate update and check for updates again. Previously published releases retain their advertised upgrade paths. The tagged Release's `bin/released-baselines.txt` and official artifacts/checksums define the supported window. Never infer that an untested older version is supported just because the updater accepts a newer version number.

For an installed v3, follow the Release's `/update/` procedure after independently backing up the database, `.env`, keys, storage and code. Verify both the upgraded runtime and stored Target/OAuth/permission state. If a required earlier update hop is not validated, plan and test the sequence instead of skipping blindly.

### Optional Managed Reverse SSH installation and upgrade

The optional Owner-controlled [Managed Reverse SSH](REVERSE-SSH-MANAGED.md)
capability is **OFF by default**. Only a separately approved, one-time
privileged Gateway host bootstrap can create its isolated control SSHD
service. The PHP web application itself cannot configure privileged
systemd/SSHD state. Do not open the control port, change existing SSH
services, or run the generated Target command without the exact Owner
host/Target approval and independent host-key verification.

For an approved installed v3 update, verify the official ZIP/checksum and
independently restorable application/database/secret backup first. Browser
Update preserves both pinned managed scripts and unrelated operator-owned
`bin/` content; incomplete updates retain protected recovery evidence.
**Do not disable `open_basedir` or grant PHP root privileges** to work around
host setup. Independently verify actual installed `VERSION`, authenticated
Admin settings, Target end-host login and reconnect; local control-host
`Ready` or a green CI result alone does not prove the final reverse route.
The independent [manual Reverse SSH route](REVERSE-SSH-OPERATOR.md)
remains available.

## Releases, supported host profile and migration safety

Install or update **only** from the named official [GitHub Release](https://github.com/AChWorks/mcp-gateway/releases) assets and matching verified checksums. A GitHub source branch/green CI is not a release; a published release is **not** the version installed on the operator's PHP host. Reconcile actual installed version, migration history, admin session/cron and enabled connector settings separately. Do not use a fresh-install ZIP as an updater or bypass rollback/downgrade/version gates.

**Runtime profile:** HTTPS PHP 8.5 with MariaDB 12.3 is the principal new CI target; older PHP 8.4.1+/MariaDB 10.11 and MySQL compatibility are retained; required PHP extensions include `curl` with `CURLOPT_RESOLVE`, `mbstring`, `openssl`, `pdo_mysql`, `sodium`. Keep `public/` the only served document root, encrypted keys/storage private, and distinct Gateway OAuth-server vs Bridge-client RSA keypairs. No production Node, Redis, separate queue daemon or Docker is required by the baseline. Provider connectivity enforces approved destination/address policy and independently verified TLS/SSH host identity, whether the Target uses Direct routing or an explicitly selected [Connection Relay](CONNECTION-RELAYS.md). The Gateway does not trust ambient unapproved HTTP proxy environment variables.

**v3 schema and migration safety:** v3.0.0 is the initial installation and requires an empty database. For an installed v3, only use the separately published matching Update ZIP from a supported later v3 release; preserve the whole runtime and independently test-restore the database and private keys before any migration. Inspect `php artisan migrate:status`, installed `VERSION`, and the release's own migration files. If migration status is uncertain, do not replay a potentially started operation or assume a code rollback reverses database DDL.

**OAuth and SSH operations:** Gateway v3 maintains user/Target/Group authorization, separate OAuth-server and Bridge-client identities, retained Job and Batch journals, and no-replay of uncertain remote effects. Target Pause blocks new Gateway effects, not already dispatched remote work. The DCR registration capability remains opt-in. For active operating instructions consult [OAuth registration and recovery](OAUTH-CLIENT-REGISTRATION.md), [SSH operations](DIRECT-SSH-CONNECTOR.md), and [OAuth Client diagnostics](CLIENT-PROFILE-RUNBOOK.md).

**Upgrade safety:** Independently test-restore the consistent database backup, protect `.env`, `APP_KEY`, OAuth/Bridge signing keys, storage and host-managed public files. A browser updater's application-file backup **cannot** undo MariaDB/MySQL DDL or revocations. Never replay a possibly dispatched WordPress refresh/revoke, SSH command/Job or migration after unknown progress to guess its result. Preserve original recovery fences and follow the updater's authenticated recovery path.

**WordPress + aaPanel note:** WordPress authenticated authorization and “Stale” health differ. Approved-proxy/DNS policy may require *narrow* PHP LSAPI `open_basedir` access to the actual resolver files, not a global disabling of SSRF/TLS or `open_basedir`. Inspect Owner Operations DNS preflight and actual PHP host configuration before guessing that OAuth was revoked. [Connector guide](CONNECTOR-INTEGRATION-GUIDE.md) owns credential durability. Detailed version-specific assets, issue/review/acceptance evidence and migrations are recoverable from the immutable GitHub Releases, PRs, CI and source—not additional living deployment-status sections.

### Optional native OpenSSH runtime readiness

Private MCP over SSH (stdio, subsystem, or private HTTP) requires the runtime
described in the [Generic MCP connector guide](GENERIC-MCP-CONNECTOR.md).
The native preflight is optional: an inaccessible executable/helper or disabled
process function must not prevent installation, upgrades, other connectors or
opening Target pages. A private operation that cannot start reports its existing
`native_ssh_unavailable` error with the observed readiness problem in Activity
diagnostics. No alternative transport is selected automatically.

For this capability, inspect the **effective PHP runtime serving Gateway**
(e.g. PHP-FPM or LSAPI), not just an unrestricted root/CLI shell:

- Keep the existing native process lifecycle functions (`proc_open`,
  `proc_terminate`, `proc_get_status`, `proc_close`) and private socket/pipe
  functions (`stream_socket_server`, `stream_socket_accept`, `stream_select`,
  `stream_set_blocking`, `stream_set_timeout`) available to that runtime.
  The optional FIFO logging function `posix_mkfifo` is not a prerequisite.
  Missing functions are named in the optional preflight diagnostic; the
  separate PHP CLI helpers run with their own effective PHP settings.
  If only `proc_close` is disabled in the process lifecycle, Artisan
  avoids Symfony's terminal-size subprocess and retains configured dimensions
  or Symfony's normal defaults; this does not make native transport available.
- The configured absolute `GATEWAY_MCP_OPENSSH_BINARY` (default
  `/usr/bin/ssh`) and PHP CLI at that runtime's `PHP_BINDIR/php` must be
  executable and accessible to PHP. The installed
  `app/Infrastructure/Connectors/SshDirect/Runtime/askpass.php` and
  `proxy.php` must be readable.
- If a site's existing `open_basedir` prevents these checks, preserve all
  existing allowed paths and add the actual executable paths to that site's
  PHP configuration. Account for symlink resolution. For example, an aaPanel
  Nginx/PHP-FPM 8.5 installation may need `/usr/bin/ssh` and
  `/www/server/php/85/bin/php` appended to its own `.user.ini`. Use the
  actual installed PHP binary path, not a hardcoded PHP version. Other
  deployment layouts may use vhost or pool configuration. Do not disable
  `open_basedir` globally or change other sites.
- Apply the site's effective PHP settings (account for
  `user_ini.cache_ttl` or the appropriate pool/vhost reload); verify they
  persist across panel configuration regeneration and PHP updates.

`php artisan gateway:check` reports the optional preflight for the PHP process
that runs it. A successful CLI check cannot establish PHP-FPM/LSAPI readiness.
Verify authenticated Create/Edit/Detail pages and perform an authorized real
private MCP connection/tool test in the installed web runtime. Executable
accessibility alone does not prove SSH authentication, forwarding or service
operation. If private MCP is not needed, its unavailable preflight is not a
failure of the Gateway baseline.

## 1. Prerequisites

Before placing application code on the server, prepare:

1. An aaPanel/shared-hosting site **or** a self-managed Nginx/PHP-FPM host for the intended Gateway hostname or subdomain.
2. PHP 8.5 is the current preferred website runtime; PHP 8.4.1+ remains accepted. The runtime must provide `curl`, `mbstring`, `openssl`, `pdo_mysql`, and `sodium`, and cURL must expose `CURLOPT_RESOLVE`.
3. A dedicated **empty** MariaDB (recommended) or MySQL database and user scoped to the Gateway database. The account must be able to create/alter/drop application tables and indexes as well as perform normal application reads/writes. Do not use a global database administrator account for normal application runtime.
4. DNS resolving the Gateway hostname to the intended server before final HTTPS/OAuth verification.
5. A valid HTTPS certificate for the exact hostname. Production OAuth identity is derived from `APP_URL`, so the hostname must be stable before installation.
6. A hosting layout that can make the application `public/` directory the effective document root.

Composer 2 and Git are required only for the advanced source installation path. The recommended deployment ZIP already contains `vendor/`.

On aaPanel, `/www/wwwroot/` is the normal website base location. Example:

```text
APP_ROOT=/www/wwwroot/mcp-gateway
GATEWAY_ORIGIN=https://gateway.example.com
```

Replace both with the real values.

## 2. OpenLiteSpeed document root and rewrite boundary

The effective web document root / running directory **must be**:

```text
<APP_ROOT>/public
```

Never expose the application root as the website document root. It contains `.env`, application code, private storage, Composer runtime metadata, and other files that must not be directly web-accessible.

For OpenLiteSpeed:

- keep scripts/PHP enabled for the virtual host;
- set the document root (or aaPanel running directory) to `<APP_ROOT>/public`;
- enable rewrite processing;
- enable loading rewrite rules from `.htaccess` for this document root.

The repository owns `public/.htaccess`. It preserves the `Authorization` header, preserves the XSRF header, maps `/install` to the standalone fresh-install entry point, serves existing files/directories directly, and sends other requests to `index.php`. From v3.6.0, the permanent entry is `public/update.php` via the shipped rewrite/front controller. When an Update ZIP is staged, its real temporary `public/update/` directory takes precedence. Successful update cleanup removes only that temporary directory; the permanent authenticated page remains. Keep the document root at `public/` and route unstaged `/update/` to the front controller.

Do not copy nginx configuration into OpenLiteSpeed. LSAPI/SSE buffering and long-response behavior are not prescribed unless a future release produces evidence that a custom adjustment is needed.

## Panel-free Linux VPS (Nginx, PHP-FPM and MariaDB)

**A hosting control panel is not required.** On a Linux VPS, install the web server, PHP-FPM, database and HTTPS certificate yourself; then use the **same official release ZIP and browser installer** as a panel-managed site. No Git, Composer, Docker or separate MCP service is necessary for the packaged installation.

The example below is for a **fresh, single-application Debian/Ubuntu-style server** with `sudo` access. It is an operator configuration template, not a claim that every distribution or reverse proxy was field-tested. Substitute the real hostname, paths, PHP-FPM socket and service user. **Do not copy it over an existing Nginx site, PHP-FPM pool, database or firewall configuration without reconciling their current owners.** For a multi-site host, use a dedicated PHP-FPM pool/account rather than letting unrelated applications share the `www-data` runtime identity.

### 1. Prepare packages, DNS and a database

Point the Gateway hostname's DNS A/AAAA records to the server, ensure incoming TCP **80 and 443** can reach it, and prefer maintained packages for **PHP 8.5** (primary CI runtime), while **PHP 8.4.1+** remains the supported minimum. Check availability rather than assuming a distribution ships the preferred version. Before installing, check package availability:

```bash
sudo apt-get update
apt-cache policy php8.5-fpm php8.5-cli php8.4-fpm php8.4-cli
```

If PHP 8.5 is unavailable, use a maintained, distribution-compatible PHP **8.4.1+** package set instead, replacing every PHP package, FPM service/socket and CLI path in the example below with that **same installed minor version**. If neither supported version exists, provision a reviewed supported repository for that exact OS; do not silently install PHP 8.3 or add an unreviewed PPA. The command block below uses PHP 8.5 and must not be run before its packages are verified available:

```bash
sudo apt-get install -y nginx mariadb-server cron unzip curl ca-certificates \
  php8.5-fpm php8.5-cli php8.5-curl php8.5-mbstring php8.5-mysql \
  php8.5-xml php8.5-zip certbot python3-certbot-nginx
sudo systemctl enable --now nginx php8.5-fpm mariadb cron
php8.5 -r 'foreach (["curl","mbstring","openssl","pdo_mysql","sodium"] as $e) { if (!extension_loaded($e)) { fwrite(STDERR, "$e missing\n"); exit(1); } } if (!defined("CURLOPT_RESOLVE")) { exit(1); } echo "PHP requirements OK\n";'
ls -l /run/php/php8.5-fpm.sock
```

PHP's `sodium` and `openssl` extensions may be supplied by the distribution's PHP common packages rather than separate module packages; the check above must succeed. Verify PHP-FPM uses the expected PHP 8.5 configuration, not only the CLI.

Create a **new empty** database and a database-scoped user, for example with `sudo mariadb` and the following interactive SQL (substitute a unique, strong password and do not publish it):

```sql
CREATE DATABASE mcp_gateway CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'mcp_gateway'@'127.0.0.1' IDENTIFIED BY 'REPLACE_WITH_STRONG_PRIVATE_PASSWORD';
GRANT ALL PRIVILEGES ON mcp_gateway.* TO 'mcp_gateway'@'127.0.0.1';
```

For the web installer, use database host `127.0.0.1`, port `3306`, name `mcp_gateway` and the new database account. The database grant is limited to this application database but includes DDL needed by the installer and future migrations. Do not use MariaDB's global root account for the app.

### 2. Download and verify the official ZIP

Choose a **published stable tag** from [GitHub Releases](https://github.com/AChWorks/mcp-gateway/releases); the tag below is an **example**, not a permanently pinned latest version.

```bash
RELEASE_TAG=vX.Y.Z    # Replace with the intended published stable v3 tag.
cd "$(mktemp -d)"
curl --fail --location --output "mcp-gateway-$RELEASE_TAG.zip" \
  "https://github.com/AChWorks/mcp-gateway/releases/download/$RELEASE_TAG/mcp-gateway-$RELEASE_TAG.zip"
curl --fail --location --output "mcp-gateway-$RELEASE_TAG.zip.sha256" \
  "https://github.com/AChWorks/mcp-gateway/releases/download/$RELEASE_TAG/mcp-gateway-$RELEASE_TAG.zip.sha256"
sha256sum --check --strict "mcp-gateway-$RELEASE_TAG.zip.sha256"
sudo install -d -o www-data -g www-data -m 0750 /srv/mcp-gateway
sudo unzip -q "mcp-gateway-$RELEASE_TAG.zip" -d /srv/mcp-gateway
sudo chown -R www-data:www-data /srv/mcp-gateway
sudo -u www-data test -w /srv/mcp-gateway
sudo -u www-data test -w /srv/mcp-gateway/storage
sudo -u www-data test -w /srv/mcp-gateway/bootstrap/cache
```

This ownership example is **only for a new, dedicated installation root** where the default PHP-FPM pool runs as `www-data`. Match the actual PHP-FPM pool's user if different. Do not run a recursive ownership reset on an existing populated Gateway during an upgrade. The PHP worker must be able to create `.env`, private signing keys and updater-managed application files; keep the final private keys mode `0600` and never make the app tree world-writable. Only `/srv/mcp-gateway/public` may be exposed as the site's document root; private source and storage remain outside it.

### 3. Configure Nginx and PHP-FPM

Create `/etc/nginx/sites-available/mcp-gateway` with the following **example** server block. Replace the hostname, app root and `fastcgi_pass` socket path if your distribution differs. The exact PHP script allowlist matters: this Gateway uses **`public/install.php` before Laravel is installed**, the regular **`public/index.php`** front controller, the permanent **`public/update.php`** browser updater (v3.6.0+), and the temporary **`public/update/index.php`** staged updater.

```nginx
server {
    listen 80;
    server_name gateway.example.com;
    root /srv/mcp-gateway/public;
    index index.php;
    client_max_body_size 10m;  # Example: 8 MiB file plus form overhead.

    # Preserve the standalone first-install entry, outside Laravel.
    location = /install  { rewrite ^ /install.php last; }
    location = /install/ { rewrite ^ /install.php last; }

    # Prefer temporary staging; fall back to the permanent Owner page.
    location = /update  { return 301 /update/; }
    location = /update/ { rewrite ^ /update/index.php last; }

    location = /index.php {
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $realpath_root/index.php;
        fastcgi_param HTTPS $https if_not_empty;
        fastcgi_param HTTP_AUTHORIZATION $http_authorization;
        fastcgi_param HTTP_X_XSRF_TOKEN $http_x_xsrf_token;
        fastcgi_pass unix:/run/php/php8.5-fpm.sock;
    }

    location = /install.php {
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $realpath_root/install.php;
        fastcgi_param HTTPS $https if_not_empty;
        fastcgi_param HTTP_AUTHORIZATION $http_authorization;
        fastcgi_param HTTP_X_XSRF_TOKEN $http_x_xsrf_token;
        fastcgi_pass unix:/run/php/php8.5-fpm.sock;
    }

    location = /update/index.php {
        try_files $uri /update.php;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $realpath_root/update/index.php;
        fastcgi_param HTTPS $https if_not_empty;
        fastcgi_param HTTP_AUTHORIZATION $http_authorization;
        fastcgi_param HTTP_X_XSRF_TOKEN $http_x_xsrf_token;
        fastcgi_read_timeout 300s;  # Bounded example; verify upgrade budgets.
        fastcgi_pass unix:/run/php/php8.5-fpm.sock;
    }

    location = /update.php {
        try_files $uri =410;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $realpath_root/update.php;
        fastcgi_param HTTPS $https if_not_empty;
        fastcgi_param HTTP_AUTHORIZATION $http_authorization;
        fastcgi_param HTTP_X_XSRF_TOKEN $http_x_xsrf_token;
        fastcgi_pass unix:/run/php/php8.5-fpm.sock;
    }

    # Never execute arbitrary PHP or expose hidden files. OAuth discovery
    # under /.well-known/ must still reach Laravel; Certbot also uses it.
    location ~ \.php(?:/|$) { return 404; }
    location ~ /\.(?!well-known/) { return 404; }

    # Route OAuth/MCP/Admin URLs through Laravel; serve existing assets.
    location / { try_files $uri /index.php?$query_string; }
}
```

**Important:** Nginx does **not** read the packaged `public/.htaccess`. A generic Laravel `try_files` rule without the specific `/install` and `/update/` handlers can break the standalone installer and updater. The update endpoint resolves to its staged PHP file when present, otherwise to the permanent Owner page. On pre-v3.6.0 installations without either file, the final exact handler returns **410**. The slashless URL redirects once to `/update/`. Existing Nginx operators must adopt these exact handlers before the first v3.6.0 ZIP update (or reconcile them afterwards if already updated), validate with `nginx -t`, and reload their own site configuration through the normal host administration procedure. The configuration is compatible with an older staged ZIP and preserves the existing installer; do not replace unrelated vhost settings. These locations pass HTTPS and the OAuth Authorization header to PHP-FPM. Do not open up a generic executable `location ~ \.php` handler.

Enable the site and validate Nginx **before** modifying a live Nginx host:

```bash
sudo ln -s /etc/nginx/sites-available/mcp-gateway /etc/nginx/sites-enabled/mcp-gateway
sudo nginx -t
sudo systemctl reload nginx
```

Set up a publicly trusted HTTPS certificate and redirect HTTP to HTTPS. With DNS and port 80 ready, a common Certbot/Nginx path is:

```bash
sudo certbot --nginx -d gateway.example.com
sudo nginx -t
sudo certbot renew --dry-run
```

Select the HTTPS redirect when offered, and verify the installed vhost really terminates TLS on port **443**. Do not enter passwords in the installer until HTTPS works; do not rely on arbitrary forwarded-proto headers. Confirm `php8.5-fpm`, Nginx and MariaDB services are running. If SSH/browser whole-file transfer is enabled, reconcile `client_max_body_size`, PHP-FPM `upload_max_filesize`/`post_max_size`, disk space, worker/request timeouts and the configured Gateway transfer limits; the values above are **examples, not proof of end-to-end capacity**.

### 4. Finish installation, schedule maintenance and verify

1. Open `https://gateway.example.com/install`; the **standalone web installer** creates the private production `.env`, keys, schema, admin account and installed marker. Enter the database values above. Do **not** run `php artisan key:generate` or `migrate:fresh` as an extra step after completing the web installer.
2. Log in at `https://gateway.example.com/admin/login`.
3. From the application root, verify the **actual site worker** can run the built-in environment and scheduler checks:

   ```bash
   sudo -u www-data sh -c 'cd /srv/mcp-gateway && /usr/bin/php8.5 artisan gateway:check'
   sudo -u www-data sh -c 'cd /srv/mcp-gateway && /usr/bin/php8.5 artisan schedule:list'
   ```

4. Add **one** system cron entry with `sudo crontab -u www-data -e` (for the same PHP-FPM account):

   ```cron
   * * * * * cd /srv/mcp-gateway && /usr/bin/php8.5 artisan schedule:run --no-ansi >> /dev/null 2>&1
   ```

   Check the cron service and a **real dispatch**, not only `schedule:list`. It maintains idle WordPress OAuth credentials, Activity retention and applicable SSH Job cleanup. Do not run the application's scheduler as root.

5. Verify `https://gateway.example.com/up` and `/admin/login` return healthy responses, HTTP redirects to HTTPS, and OAuth discovery at `https://gateway.example.com/.well-known/oauth-protected-resource/mcp` reaches Laravel. Review redacted Nginx/PHP-FPM/Laravel error logs if a route fails, and keep credentials out of logs.

**No-panel updates:** Download the *matching* official `mcp-gateway-update-vX.Y.Z.zip` and checksum over SSH/SFTP, verify SHA-256, and **extract the update ZIP into the existing application root**. This stages temporary `update/` and `public/update/` files without replacing the running application's managed code yet. Ensure both staged paths are accessible to the site PHP worker; do not make them world-writable. Keep a separately tested database backup and private `.env`/keys/`storage/`; then use the authenticated **`https://gateway.example.com/update/`** browser flow. Do **not** unzip the *fresh-install* ZIP over a running installation, call migrations manually as a substitute, or blindly retry an uncertain browser update. The detailed updater/recovery contract below is the same with or without a hosting panel.

For Apache-based panel-free hosts, the supplied `public/.htaccess` covers the application's rewrite contract when `mod_rewrite` and the required per-directory override policy are correctly enabled; the same private app-root, PHP 8.5, TLS, DB, worker ownership, installer and cron requirements still apply.

## 3. Deployment user and filesystem ownership

The PHP process must be able to read the application and write only the runtime paths that need it.

Required filesystem behavior:

- application source and `.env`: readable by the PHP process;
- application root: writable during the one-time web install and browser update so `.env` can be created initially and managed release files can later be replaced;
- `storage/`: writable by the PHP process;
- `bootstrap/cache/`: writable by the PHP process;
- `storage/app/private/`: never served by the web server;
- both OAuth signing keypairs: outside `public/`, owned for the PHP runtime, mode `0600` on Unix-like systems;
- the Bridge client signing pair must be distinct from the ChatGPT-facing Gateway OAuth signing pair.

Do **not** fix an ownership problem with `chmod -R 777` or by making private keys world/group readable.

For advanced Composer/Artisan deployment, run Composer and Artisan as the application/PHP owner whenever practical.

## 4. Install an immutable release

### Recommended: deployment ZIP + web installer

For normal ZIP-based installs, with or without a hosting panel, download the named deployment package attached to the GitHub Release:

```text
mcp-gateway-vX.Y.Z.zip
```

Do not use GitHub's generic **Source code (zip)** archive; that archive does not contain production `vendor/` dependencies. The named deployment ZIP contains only the application/runtime files required for installation and operation.

### GitHub Release asset immutability and stable tag protection (Owner/admin gate)

Before attempting the manual stable Release workflow, the repository
Owner/admin must enable **Settings → Releases → Enable release immutability**
for this repository (or an enforced organization policy). This is **separate**
from stable-tag rules: it prevents changing published Release assets and
protects the tag once the new Release is published. The official release
Owner must independently verify the **administration-only** read endpoint
`GET /repos/AChWorks/mcp-gateway/immutable-releases` immediately **before**
dispatching the official Release workflow. From the reviewed source on an
authenticated Owner/admin workstation (with a token held only in that
protected session), execute:

`GH_TOKEN="$(gh auth token)" python3 bin/release_publication_guard.py policy`

This is read-only and must print a successful policy preflight; a denied API
call or missing/false `enabled` fails closed. The normal GitHub Actions
`GITHUB_TOKEN` has `contents: write` but **does not have**
`Administration: read` needed by this endpoint, so do not weaken the
preflight or give the release runner a broad repository-admin token to make
it appear successful. The separate official workflow still checks protected
tag identity before reserving and publishing, then its postpublication
guard independently requires `immutable: true` from the published Release
API plus exact tag identity and four downloaded checksummed artifact bytes.
Neither a protected tag nor successful checksum validation alone proves
asset-level immutability.

**Historical qualification:** v2.5.5, v2.5.6 and v2.5.7 were published before
this policy was enabled. Their stable tags and independently checked asset
hashes remain useful, but GitHub reports `immutable: false` for those
historic Releases. Do not claim enabling the new setting retroactively
locked their assets. The first verified immutable Release under this policy was v2.5.8;
the protection also applies to subsequent Releases.

The repository Owner/admin must also establish a **GitHub-enforced** tag policy in
`AChWorks/mcp-gateway` (GitHub **Settings → Rulesets → New tag ruleset**):

- **Enforcement status:** `Active`.
- **Target tags:** include pattern `v*` (REST `refs/tags/v*`), with
  **no exclusions**. This protects current and historical stable tags.
- **Restrict updates:** enabled (ordinary writers cannot move the tag).
- **Restrict deletions:** enabled (ordinary writers cannot delete it).
- **Restrict creations:** disabled, so the official workflow can reserve a
  previously nonexistent tag with the create-only Git Reference API.
- **Bypass list:** empty; do not give ordinary Write/Maintain actors,
  repository roles or the Release workflow token an update/delete bypass.

The release publication guard automatically verifies an ACTIVE,
repository-level tag ruleset covering `refs/tags/v*`, restricting updates
and deletions, and allowing creation. It checks the policy using the
least-privilege GitHub workflow token before packaging, immediately before
reserving the tag, and after publication. Missing, disabled, mistargeted,
incomplete or inaccessible policy fails closed. There is no need to copy
ruleset IDs, timestamps or extra confirmations into each release dispatch.

**One-time Owner/admin responsibility:** configure the ruleset with an
**empty bypass list** and independently verify its complete settings in
GitHub. GitHub may hide `bypass_actors` from the read-only workflow
token. If a nonempty bypass list is visible, the guard rejects it;
otherwise it relies on the Owner's one-time configuration. Only an
administrator can subsequently add bypasses or change the ruleset;
deliberate administrator policy changes are a separate governance risk
and should be reviewed through normal repository administration, not
per-release attestation. Do not give the release CI token administrator
permissions just to read a hidden field.

The workflow's two Owner approval inputs remain only the exact reviewed
`approved_sha` and `approved_version`. Ruleset settings are a prerequisite,
**not automatically provisioned by CI**. Do not run manual
`gh release create` as a workaround if the platform policy is absent.
Current hermetic tests exercise the fail-closed decisions; they do not
prove GitHub has activated or is enforcing the actual ruleset.

The reservation procedure retains its create-only 201/SHA check,
rejects concurrent 409/422 and ambiguous API outcomes without retry,
preserves a tag-only partial publication for manual reconciliation,
uses `gh release create --verify-tag`, and independently verifies the
published lightweight tag plus all four downloaded package/checksum
asset bytes. Any unexpected tag/Release state requires explicit Owner
reconciliation; never force-move, delete or recreate a reserved tag.

### Release package hygiene invariant

The named deployment ZIP is a production artifact, not a filtered repository archive. Every current and future release must be built and verified through the repository-owned `bin/build-release-package.sh` and `bin/verify-release-package.sh` path.

The invariant is:

- assemble the artifact in a new staging tree rather than reusing the development checkout;
- install Composer dependencies directly with `--no-dev` from the committed source `composer.lock`;
- keep only application/runtime files, required generated Laravel package manifests, the runtime Composer manifest, dependency runtime resources, license/notice material, and version identity;
- remove dependency repository metadata, docs/examples/benchmarks, declared dev/test trees, development configs/tools, Composer binary proxies, and source-distribution signing/build leftovers only where they are demonstrably non-runtime;
- preserve package resources that runtime code can consume even when they are large or have names such as `dist` or `Test`;
- ship `storage/` as empty runtime directory scaffolding, including the empty `storage/framework/mcp-sessions/` directory required by legacy MCP session compatibility; never inherit test keys, sessions, caches, logs, views, or other generated state from CI/development;
- ship migrations but not factories, seeders, repository placeholders, or development database artifacts;
- omit source-only `composer.lock` from the deployment artifact after production `vendor/` has been built; the release/tag still identifies the authoritative repository lockfile used to build it;
- fail the build if the extracted ZIP does not pass exact top-level allowlisting, recursive hygiene checks, Composer runtime identity checks, Laravel bootstrap/route discovery, installer preflight, package-manifest rebuild, and a migration smoke test.

This rule is intentionally enforced in normal CI as well as release publication so a future feature or dependency change cannot silently reintroduce repository/test/build state into the operator package.

Procedure:

1. Upload and extract the deployment ZIP.
2. Point the HTTPS domain document root to `<APP_ROOT>/public`.
3. Confirm `storage/` and `bootstrap/cache/` are writable by the PHP process.
4. Open:

   ```text
   https://gateway.example.com/install
   ```

5. Provide the canonical HTTPS Gateway URL, dedicated empty MariaDB/MySQL database credentials, and first administrator details.
6. Complete installation once.

The installer runs before Laravel is configured and does **not** invoke shell commands. It validates the runtime, writes a production `.env` with a unique `APP_KEY`, runs migrations through Laravel's console kernel, generates both signing keypairs, runs `gateway:check`, creates the first administrator, and writes a private installed marker. After successful installation, `/install` cannot be used to reinstall/reset the Gateway.

The installer accepts credentials only over HTTPS and never redisplays/logs the database password, `APP_KEY`, private keys, or generated authorization material.

### Advanced: Git + Composer + Artisan

For development or operators who explicitly prefer source deployment:

```bash
cd /www/wwwroot
RELEASE_TAG=vX.Y.Z
git clone --branch "$RELEASE_TAG" --depth 1 https://github.com/AChWorks/mcp-gateway.git mcp-gateway
cd mcp-gateway
composer install --no-dev --no-interaction --prefer-dist --optimize-autoloader
composer check-platform-reqs --no-dev
cp .env.example .env
```

`composer check-platform-reqs --no-dev` must succeed for the exact PHP CLI that will run Artisan. Do not run `composer update` on the server. Production/staging source installation must consume the committed lockfile through `composer install`.

The baseline does not prescribe `php artisan optimize` as a deployment requirement. Add framework caches only after they are proven compatible with the exact release.

## 5. Configure production-shaped `.env` (advanced path)

The web installer performs this section automatically. For the advanced CLI path, generate the Laravel application key after `.env` exists:

```bash
php artisan key:generate
```

Then configure at least:

```dotenv
APP_ENV=production
APP_DEBUG=false
APP_URL=https://gateway.example.com

DB_CONNECTION=mariadb
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=mcp_gateway
DB_USERNAME=mcp_gateway
DB_PASSWORD=<server-secret>

SESSION_DRIVER=file
SESSION_LIFETIME=120
SESSION_EXPIRE_ON_CLOSE=false
SESSION_ENCRYPT=true
SESSION_SECURE_COOKIE=true
SESSION_HTTP_ONLY=true
SESSION_SAME_SITE=lax

CACHE_STORE=file
QUEUE_CONNECTION=sync
FILESYSTEM_DISK=local

MCP_BOOTSTRAP_FIXTURE_ENABLED=false
MCP_BOOTSTRAP_FIXTURE_TOKEN=

MCP_EDGE_RATE_LIMIT_BURST_PER_SECOND=120
MCP_EDGE_RATE_LIMIT_PER_MINUTE=1200
MCP_PRINCIPAL_RATE_LIMIT_BURST_PER_SECOND=60
MCP_PRINCIPAL_RATE_LIMIT_PER_MINUTE=600

OAUTH_PRIVATE_KEY_PATH=storage/app/private/oauth/private.key
OAUTH_PUBLIC_KEY_PATH=storage/app/private/oauth/public.key
BRIDGE_CLIENT_PRIVATE_KEY_PATH=storage/app/private/bridge-client/private.key
BRIDGE_CLIENT_PUBLIC_KEY_PATH=storage/app/private/bridge-client/public.key
```

The default browser `web` guard shares one `SESSION_LIFETIME=120` **minute idle timeout** across Gateway administrators and ordinary users. `SESSION_EXPIRE_ON_CLOSE` is optional and `false` by default. Neither extends OAuth access/refresh tokens, the separate legacy MCP session, nor the browser updater's fixed continuation deadline. Config cache can hide edits to `.env`; see [Configuration](CONFIGURATION.md#make-configuration-changes-safely) before changing live settings and never regenerate encryption/signing keys to tune a session timeout.

Important boundaries:

- `APP_URL` must be one canonical origin with no userinfo, query, fragment, or application subpath; production must use HTTPS;
- keep `APP_DEBUG=false`;
- do not commit `.env` or copy a development/test `APP_KEY` into production;
- keep `SESSION_ENCRYPT=true` and HTTPS-only production cookies;
- do not enable the MCP bootstrap fixture in production;
- keep Laravel's `local` filesystem private/non-served;
- both signing-key directories stay below `storage/app/private/`, outside the public web root;
- the Bridge client keypair is a separate trust identity.

The ChatGPT-facing MCP limiter is burst-aware by default: the unauthenticated edge allows 120 requests/second and 1,200/minute per source IP, while the authenticated principal allows 60 requests/second and 600/minute per `oauth_client_id + oauth_user_id`. Both windows must pass. Existing installations do not need new `.env` entries after an update because these values are application defaults; the variables above exist for evidence-based tuning without another code release. Values are clamped to at least 1, so setting them to zero does not disable abuse protection. A limited request remains an HTTP 429 with `Retry-After`/rate-limit headers and the bounded MCP diagnostic already recorded by the Gateway.

### Admin and DCR abuse boundaries (source implementation)

The `/admin/login` POST route retains **20 attempts/minute per IP** and **5/minute per (IP, normalized email)**. In addition, **10 failed attempts per normalized email in 15 minutes across all IPs** block further attempts temporarily, even if an attacker rotates addresses. The cross-IP identity limiter and lock use a **database collation-weight key** for every submitted email, whether the account exists or not. MariaDB/MySQL compute the comparison weight using the configured connection collation, matching the supported users.email column collation; SQLite tests use their normalized exact email string. This gives database-equivalent Unicode aliases the same quota and lock without a known-account versus unknown-account admission side channel. Keep the actual users.email column collation aligned with DB_COLLATION on supported MariaDB/MySQL installations; changing a connection collation alone does not migrate an existing column. The failure-counter check and password verification are serialized by a short per-identity cache lock, so parallel requests from different addresses cannot all race through before their failures are counted. Cache-lock contention returns a bounded 429; successful login clears the shared failure counter; failed or disabled-account login stays a generic credential error, without an account-existence oracle. This deliberately introduces a bounded account-specific denial-of-service risk for targeted accounts; there is no permanent lockout or administrator self-service unblock bypass. Retain operator access to web-server logs and the documented emergency recovery path.

For already authenticated Admin sessions, all state-changing Admin requests share limits of **60/minute per user and 120/minute per IP**, while normal page reads and logout remain available. Additional authenticated resource buckets are independent: Target preflight and Relay test each permit 10/minute per user, WordPress bridge-info permits 20/minute per user, and browser SSH upload/download share one 20/minute per-user budget. These resource-specific throttles no longer consume each other's counts; the shared Admin mutation limits still apply. Password-gated high-trust actions share a separate **five failed current-password confirmations in 15 minutes per authenticated user** across every confirmation surface. A shared per-user cache lock serializes password verification against this quota, including concurrent Admin tabs; correct confirmation clears that failure count; on exhaustion the server returns HTTP 429 and Retry-After, without evaluating another candidate password. The existing Owner permission checks, CSRF and current-password confirmation remain mandatory. All Admin browser responses, including failed login, early CSRF 419, permission/throttle failures and application errors, receive private/no-store, anti-frame, nosniff, no-referrer and narrow frame/form/object CSP protections from an outer middleware that only alters `/admin` paths; the legacy inline JavaScript is deliberately not represented as protected by a strict `script-src` policy.

Public DCR registration is **not authenticated as an Admin**: the protocol creates a separate client identity *before* any human consents. Besides the **5/minute/IP** incoming throttle, **15/hour total successful registrations** and **capacity-pressure recovery** of positively proven never-authorized new DCR registrations **older than 24 hours** protect the configured active-registration budget (1024 by default in Package A) without touching any ever-authorized client. See [OAuth client registration](OAUTH-CLIENT-REGISTRATION.md). A public endpoint still has residual admission-quota starvation and database retention risk: for high-exposure installs keep opt-in registration closed except while onboarding, and use HTTPS proxy/WAF ingress monitoring with **correct exact trusted-proxy configuration**. Rate-limit cache storage must be shared by all PHP workers/instances (the default filesystem cache works on one shared host; a multi-host installation requires shared cache). Never set `CACHE_STORE=array` or a non-shared cache for a production deployment. Do not collect full OAuth URLs, request bodies, client secrets, passwords or auth tokens for rate-limit diagnostics. These protections do not provide MFA, network-layer DDoS protection or a full JavaScript CSP.

The rest of `.env.example` provides bounded timeout/size defaults. Change them only from evidence.

### Optional SSH whole-file data plane: host pre-enablement

The raw-binary SSH file-transfer endpoint is controlled by installed-version support, the effective configuration and the authenticated Target/Client permission boundary. [Whole-file exchange](WHOLE-FILE-EXCHANGE.md) owns its technical wire protocol. **Do not infer production enablement from source CI, a published release or a disposable binary-client pass.**

**Before a future explicit production enablement**, an operator must
validate the exact installed release and nominated host/profile, then:

- Confirm the HTTPS origin, OAuth client/user/Target read/write permissions,
  remote verified SSH host identity, reachable SFTP port, and pre-provisioned
  owner-owned private `0700` remote staging directory on the destination
  filesystem; no anonymous/remote URL fetch or generic filesystem proxy.
- Test that the real reverse proxy/CDN/webserver/PHP handler passes separate
  authenticated `application/octet-stream` requests and complete binary
  responses without lossy encoding or truncation. Measure request body
  buffering, accurate `Content-Length`, worker/sockets, first-byte/idle
  and downstream send/receive deadlines, including interrupted clients.
- Distinguish the **Owner-configured synchronous SSH object maximum** from
  the effective proxy upload limit, PHP request size, per-worker memory,
  `php://temp` spill directory quota, free inode/disk headroom and the
  actual client-capacity limit. These are **separate resource ceilings**;
  a larger setting is not allocated up-front.
- Measure **aggregate concurrent ingress staging** before remote SFTP
  admission: each accepted request may consume temporary disk, and independent replacement
  staging and verification can overlap before coordinated publication. Exercise one and
  multiple simultaneously active uploads/downloads at actual accepted
  object sizes and slow-client rates, with disk pressure, cleanup and
  meaningful margin for application/update/OAuth state. Add earlier
  bounded ingress admission **only** when host measurements demonstrate
  insufficient safety; reuse existing quota/auth systems.
- Check revoked bearer/client/Target permission, over-limit/partial bytes,
  source changes, create-only collisions, uncertain writes and post-request
  cleanup. A server-side `download success` Activity event means **remote
  read + verified staging**, not confirmed end-client receipt; the receiving
  client must reject incomplete length or SHA-256 mismatch.
- Keep the feature disabled until the operator has recorded a *specific*
  host/proxy capacity result and any separate production rollout approval.
  Do not set `SSH_FILE_TRANSFER_ENABLED=true` simply because source CI or
  an isolated fixture passed. Model-native ChatGPT attachments and Agent
  Gateway routing are **not** implied.

Record environment-specific capacity and receiving-client evidence with the relevant open work item, not in a duplicated dated deployment-status appendix. Keep transfer authorization, host/proxy measurements and rollout consent separate from ordinary WordPress response-size settings.

### Activity retention scheduling

Activity recording stays off the retention hot path: a routed operation writes one bounded metadata event, while `activity:prune` applies the configured age and row-count policy separately. Defaults are 30 days and 5,000 rows through `ACTIVITY_RETENTION_DAYS` and `ACTIVITY_MAX_ROWS`. Because pruning is scheduled rather than synchronous with every write, the row count can temporarily exceed the configured target between prune runs.

Configure the host's cron/scheduled-task facility to run Laravel's scheduler once per minute from the application root:

```cron
* * * * * cd <APP_ROOT> && php artisan schedule:run >> /dev/null 2>&1
```

Use the matching CLI for the **actual installed PHP-FPM/LSAPI version** (PHP 8.5 is primary; PHP 8.4.1+ remains supported) when `php` is not that binary. Run the scheduler **as the unprivileged site PHP worker**, not as root: executing Artisan as root can create unreadable Laravel cache files on aaPanel/OpenLiteSpeed. Configure **one** every-minute scheduler task rather than separate jobs for each Laravel scheduled command. For example, if the application root is `/www/acdomains/gateway.example.com` and the aaPanel task's **Execute user** is `www`:

```bash
cd /www/acdomains/gateway.example.com || exit 1
/www/server/php/85/bin/php artisan schedule:run --no-ansi
```

If the aaPanel task itself must run as `root`, the PHP process must still drop to `www`:

```bash
cd /www/acdomains/gateway.example.com || exit 1
runuser -u www -- /www/server/php/85/bin/php artisan schedule:run --no-ansi
```

The aaPanel `/www/server/php/85/bin/php` path above is only a PHP 8.5 example; substitute the exact **installed** PHP CLI version, site path and PHP worker account. Do not change a running host merely to match this example. Check the **aaPanel Cron task log** after at least one real dispatch: `artisan schedule:list` only proves Laravel registered tasks, not that host cron executes them. In v3, inspect the **installed** scheduler with `php artisan schedule:list`
and confirm execution via the host cron log; registered tasks may include
Activity pruning, WordPress credential maintenance, SSH Job pruning and Batch
work. Never manually erase unknown or active retained Job records.
Actual credential rotation occurs only when due; a successful cron run alone does not prove a token was renewed. Without scheduled pruning the configured age/row targets are not enforced, and without regular maintenance idle WordPress refresh grants may expire.

Operators may also apply the configured policy on demand:

```bash
php artisan activity:prune
```

Pruning serializes only competing prune runs and deletes expired/overflow records in fixed-size batches; ordinary Activity writers do not acquire the retention lock. The command reports only expired/overflow deletion counts and the remaining row count. It does not dump Activity records or credentials.

### WordPress Target credential idle maintenance

The Laravel scheduler checks the bounded gateway:wordpress-credentials-maintain command once per minute with overlap protection; a running cron does not require a token exchange on each minute. For each connected WordPress Target with due encrypted credentials, Gateway schedules idle rotation well before the expiry of the **refresh token itself** (normally halfway through the latest provider-advertised refresh_token_expires_in), not halfway through its much shorter access token. Expired access tokens renew when an authenticated operation needs them. Without a provider refresh lifetime hint, use a conservative fallback based on access TTL rather than assuming an immortal grant. This avoids needless half-hourly rotation of a thirty-day offline credential. The encrypted token is never written to logs, queue payloads or scheduled-task arguments; each renewal is fenced by the existing database-backed Target refresh intent and does not perform remote I/O inside a transaction. WordPress may revoke a grant or expire a token sooner than the lifetime hint.

Without the host scheduler, active MCP traffic can still trigger on-demand renewal but **idle** WordPress Target authorizations may eventually expire and require reauthorization. Check that php artisan schedule:list includes gateway:wordpress-credentials-maintain; run a bounded non-production maintenance check with:

    php artisan gateway:wordpress-credentials-maintain --limit=20

A five-minute scheduler mutex bounds stale locks after a crash. Only a journal that passed dispatch admission can receive delayed recovery. The minute scheduler shares a batch limit (default 50, maximum 200) between delayed recovery and due Targets. Ordinary callers retain one immediate recovery slot with the original 45-second admission fence. Existing unresolved rows and other providers have no delayed authority. Concurrent readers can wait for a committed successor or receive `refresh_pending`. Inspect Bridge information renders a normal HTML report for handled provider failures, including the diagnostic reference. Metadata reachability alone does not confirm OAuth health.

Install [Bridge identified recovery](https://github.com/AChWorks/wp-ai-bridge/pull/231) first, then migrate Gateway and keep the scheduler running. New WordPress refreshes carry a stable `wpai_refresh_id` bound to the intent, generation, grant material, endpoint and route. The scheduler alone may send `urn:wp-ai-bridge:grant:refresh-recovery` with a fresh assertion, before 900 seconds from the first claim. Delay floors after attempts 1–4 are 90, 90, 180 and 300 seconds, also respecting the original timeout plus five seconds. Never more than five total claims. An older Bridge rejects this extension. No business operation is retried. The response lifetime remains anchored to the initial request. Early eviction, expired recovery, revocation or terminal rejection can still require Owner reconciliation. Confirm revocation in WordPress before local attestation and reconnect. Do not clear the journal manually or downgrade with outstanding identified intents.

`BRIDGE_REFRESH_TIMEOUT_SECONDS` selects an optional independent request budget for new WordPress rotations (1–3600 seconds, at least the connect timeout; unset or invalid follows the existing request setting). The first budget is persisted across retries. A long timeout reduces recovery opportunities. With WordPress timing enabled, transport failure logs include measured DNS policy, transport and available TCP/TLS/first-byte timing without recording tokens or request bodies.

## 6. Generate signing keys (advanced path)

The web installer performs this automatically. For CLI deployment:

```bash
php artisan gateway:oauth-keygen
php artisan gateway:bridge-client-keygen
```

Expected results include:

```text
OAuth signing keypair generated.
Bridge OAuth client signing keypair generated.
```

Both commands refuse to overwrite an existing pair unless `--force` is supplied. Do not use `--force` during a normal deploy or upgrade. Never print, copy into Git, or place either private key below `public/`.

## 7. Initialize the database and administrator (advanced path)

The web installer performs this automatically against a dedicated empty database. For CLI deployment:

```bash
php artisan migrate --force
php artisan gateway:admin:create
```

The administrator password is accepted only through hidden interactive prompts. Do not add it to a shell command, deployment script, environment variable, or process argument.

The first account created by the installer or CLI bootstrap is the recoverable `owner` with all-Target authority. Later CLI-created accounts are `administrator` users. On an existing installation receiving the access-control migration, all already-present local users are preserved as enabled `administrator` / all-Target principals and the oldest existing account becomes `owner`; newly created users retain the least-privilege defaults unless an administrator explicitly assigns broader access. After bootstrap, use the authenticated `/admin/users` access-control UI to create least-privilege Operators/Viewers, choose All-Target vs Selected-Target scope, and apply direct per-Target and Target-group capability denials, with Target group membership and direct Target reachability. The system prevents disabling or demoting the last enabled Owner. Security-sensitive access changes require the acting Owner's current password and are transactionally audited. Disabling a user also invalidates their browser access on the next request and prevents existing MCP access tokens from being used.

## 8. Run the repository-owned environment gate

The web installer runs this gate automatically before creating the administrator. CLI operators must run:

```bash
php artisan gateway:check
```

Every required check must be `[OK]`. The optional native OpenSSH preflight is informational (`[INFO]`); it does not change the exit status. The current application validates, among other things:

- PHP `>= 8.4.1`;
- the `pdo_mysql` extension for MariaDB/MySQL, cURL with DNS pinning support, OpenSSL and Sodium;
- a valid Laravel encryption key;
- MariaDB or MySQL as the configured database driver;
- canonical `APP_URL` and HTTPS in production;
- a valid/matched ChatGPT-facing Gateway OAuth signing keypair;
- a valid/matched and distinct Bridge client signing keypair;
- both signing pairs outside `public/` with restricted permissions;
- private application storage not exposed through Laravel file serving;
- encrypted administrator sessions;
- HTTPS-only production session cookies.

A failed check is a deployment blocker. Fix the underlying configuration or ownership issue; do not weaken the check to make it pass.

## 9. Safe HTTP verification

Use only non-secret public/health endpoints for basic verification.

```bash
curl --fail --silent --show-error https://gateway.example.com/up
curl --fail --silent --show-error https://gateway.example.com/.well-known/oauth-protected-resource/mcp
curl --fail --silent --show-error https://gateway.example.com/.well-known/oauth-authorization-server
curl --fail --silent --show-error --output /dev/null https://gateway.example.com/oauth/client.json
curl --fail --silent --show-error --output /dev/null https://gateway.example.com/oauth/jwks.json
```

Expected behavior:

- `/up` succeeds without contacting every downstream WordPress site;
- protected-resource metadata identifies the configured Gateway MCP resource;
- authorization-server metadata identifies the same canonical issuer and current OAuth endpoints;
- Bridge client metadata and JWKS endpoints are publicly reachable over the same canonical HTTPS origin.

CLI operators can additionally verify the configured ChatGPT client metadata contract:

```bash
php artisan gateway:oauth-client-check --refresh
```

Before using **Connect** for any WP AI Bridge site, the site's WordPress administrator must approve the Gateway's exact additional OAuth client identity under **WP AI Bridge -> OAuth Clients -> Approved client metadata URLs**:

```text
<GATEWAY_ORIGIN>/oauth/client.json
```

The Gateway metadata document is authoritative for its redirect and signing-key endpoints. WP AI Bridge discovers the exact `<GATEWAY_ORIGIN>/oauth/targets/callback` redirect URI and `<GATEWAY_ORIGIN>/oauth/jwks.json` JWKS URI from that document; do not configure those URLs separately and never copy a private key or shared secret into WordPress. Keep the built-in direct ChatGPT client available when direct ChatGPT -> WP AI Bridge access is desired. Additional-client approval only makes the Gateway eligible to connect: WP AI Bridge access groups and the WordPress user authorizing OAuth still bound the resulting authority.

If an existing site later reports `invalid_client`, first confirm the exact current client metadata URL is still approved and reachable. A Gateway reinstall or move that changes `GATEWAY_ORIGIN` creates a different client identity and requires approval of the new metadata URL before reconnecting. Intentional Bridge-client key rotation on the same origin keeps the client ID stable; the metadata-declared JWKS endpoint remains the source of truth and WP AI Bridge performs bounded key refresh behavior rather than requiring a manually pasted JWKS URL.

Finally, sign in at `/admin/login` and confirm the authenticated Gateway connection-information page shows the canonical public MCP/discovery information without token/private-key values.

Do not include access tokens, refresh tokens, authorization codes, client assertions, passwords, `APP_KEY`, `.env` contents, or private-key contents in deployment logs/screenshots used as evidence.

### Production diagnostics runbook

### Structured diagnostics and safe support references

In the supported v3 product line, operational failures across the Admin panel,
WordPress and Direct SSH Target lifecycle, MCP tool results, optional SSH file
exchange, OAuth callbacks, and HTTP request handling use bounded machine error
codes and an actionable explanation rather than only a generic red alert.
Every Admin/HTTP response includes an `X-Correlation-ID` UUID. Authenticated
Admin operations show a failure category, the safe failure stage when known,
the recommended investigation, and the matching **Log reference**. The stored
Target page explains its last error without making another network request.
MCP tool errors preserve their existing `code` and `message` and add an
operator-oriented `next_step`; request IDs stay out of public MCP tool bodies.

Application failures log one structured `Gateway operation failure.` event
with correlation ID, bounded operation/error identity, authorized Target
identifier/type where known and only allowlisted safe diagnostics: e.g.
`failure_stage` = `dns_lookup`, `dns_timeout`, `tcp_connect`,
`tls_handshake`, `request_timeout`, `response_transfer`;
optional remote HTTP status and proven request-not-sent flag. This is not a
packet capture or complete root-cause diagnosis: when the network library
cannot prove the phase, treat it as unknown rather than guessing. The SAME
correlation identity joins Activity records to log records for routed MCP
operations. Routine malformed/unauthorized input remains visible in Activity,
not a high-volume detailed server error log. Nothing records OAuth tokens,
client assertions, passwords, SSH keys, shell text, SFTP paths, file contents,
raw untrusted HTTP response bodies or raw exception messages.

**OAuth client failures use the same canonical evidence, without changing the
protocol response.** A rejected `/oauth/token` or `/oauth/revoke` request keeps
its standard OAuth error (for example, `invalid_client`) and correlation ID.
In privileged Activity and logs, `oauth_failure_stage` and
`oauth_failure_reason` retain the exact server-observed authentication check;
`exception_class` and the upstream HTTP status are included only when known.
This separates a missing/disabled client profile, invalid authentication
method, a JWKS key-ID miss, bad signature, invalid audience/time, replayed
assertion, DCR secret failure, and a client-metadata HTTP outage. The
original JWT/secret/claim or response body is never logged. For example:

| Observed reason | Next investigation (not a blind retry) |
| --- | --- |
| `client_profile_unavailable` | Inspect the configured client profile and its disabled/generation state |
| `assertion_key_id_unavailable` | Compare current approved JWKS with the advertised key ID and cache refresh |
| `assertion_signature_invalid` | Check approved key rotation/signature without bypassing verification |
| `assertion_time_invalid`, `assertion_lifetime_invalid` | Inspect synchronized clocks and assertion issuance/expiry |
| `assertion_audience_invalid` | Compare issuer and expected OAuth token/revocation audience |
| `assertion_replayed` | Require a fresh signed assertion with a new `jti` |
| `secret_mismatch_or_client_unavailable` | Inspect the registered DCR client/credential method without exposing its secret |
| `metadata_temporarily_unavailable` | Inspect the observed HTTP status and Gateway-to-ChatGPT reachability |

If a field is absent, the Gateway has not proven that cause. Distinguish
client-authentication failure from later refresh-grant validation and from
upstream availability. Source/tests and an official Release do not prove the
new evidence exists on the installed host until an approved upgrade.

The fresh-install web installer and standalone authenticated browser updater
also display a short support reference on server-side failure. They run before
or during Laravel bootstrap, so **their references are written to the PHP
host/site error log**, not necessarily `storage/logs`. Preserve the updater
state, private backups, recovery evidence and original safety controls after
an unknown migration outcome; an error reference is not a retry authorization.

To investigate a real installed WordPress Target failure, first collect the
Target ID, action (e.g. metadata-check vs credential disconnect), last-error
code, UTC timestamp and displayed diagnostic reference from that exact
installed Gateway. On the **actual installed Gateway host** (not your laptop
or a different development/test server), run only anonymous non-secret checks
against the configured public WordPress origin:

```bash
getent ahosts wordpress.example.com
curl --noproxy '*' --silent --show-error --connect-timeout 5 --max-time 14 \
  --output /dev/null \
  --write-out 'HTTP=%{http_code} DNS=%{time_namelookup} TCP=%{time_connect} TLS=%{time_appconnect} TOTAL=%{time_total}\n' \
  https://wordpress.example.com/.well-known/oauth-protected-resource
grep -F '<diagnostic-uuid>' storage/logs/laravel-*.log
```

Use the Target's actual public hostname instead of `wordpress.example.com`.
Repeat the anonymous probe for `/.well-known/oauth-authorization-server` if
needed. A success from another host does not prove that the Gateway's source
IP or resolver is accepted by the WordPress firewall/WAF, DNS, TLS endpoint
or Iranian/international network path; nor does one failure prove intentional
geographic blocking. Compare finite `failure_stage` and response status
before changing networking. Do not send OAuth POSTs, refresh tokens, access
tokens, client assertions, credentials, or remote commands to obtain logs.
For `revocation_pending`, keep encrypted credentials and the pending intent
until upstream revocation is confirmed; do not force-clear a potentially
live remote grant. On an older public stable release these improved diagnostic
fields do **not** exist until an approved update is installed.

Start diagnosis with the exact failure time/time zone, affected site/operation, HTTP status when known, and the Gateway correlation ID. Preserve identifiers and bounded metadata; never preserve raw credentials or request bodies merely to make a failure easier to inspect.

Use the evidence in this order:

1. **Gateway health/configuration** — run `php artisan gateway:check`; for ChatGPT client-contract questions also run `php artisan gateway:oauth-client-check --refresh`, then verify the safe public endpoints above.
2. **Operator Activity** — use `/admin/activity` to correlate the timestamp/site/operation/outcome/error category. Activity intentionally contains metadata rather than access/refresh tokens, authorization codes, client assertions, passwords, private keys, or arbitrary MCP payloads.
3. **Application log** — the default `daily` channel writes date-rotated Laravel logs under `storage/logs/` (normally `laravel-YYYY-MM-DD.log`) and retains 14 files by default through `LOG_DAILY_DAYS`. Historical installer defaults are normalized to the same bounded daily behavior unless the operator supplied a custom logging configuration.
4. **Web/PHP/OpenLiteSpeed evidence** — inspect the aaPanel/site/PHP/OpenLiteSpeed error log that owns the failing request only when the Gateway evidence is insufficient. Those paths are hosting-configuration state rather than Gateway-owned paths, so this document does not invent one fixed filesystem location; use the per-site/PHP error-log location configured by the host/control panel.
5. **Updater evidence** — for update failures, preserve the exact updater page/state and the private code backup under `storage/app/private/update-backups/`. The updater retains only the three newest updater-created code backups. Do not discard retained recovery evidence while an update is in a recovery-required state.

Classify the failure before changing credentials or retry policy: distinguish local preflight/configuration failure, rate limiting, OAuth client/grant failure, downstream network/TLS failure, protocol incompatibility, downstream authorization/rejection, and an ambiguous mutation outcome. Unknown writes must not be retried merely to improve observability.

The application-level log policy bounds retained file count, not the byte size of an unusually busy single day. Do not add arbitrary request-body logging or speculative logging infrastructure to obtain a strict byte cap. If measured production traffic shows daily log size can create disk pressure, treat that measurement as the trigger for a separate targeted log-size/host-retention change.

When escalating a problem, share only the timestamp/time zone, correlation ID, safe Activity/error category, relevant HTTP status/Retry-After metadata, release identity, and redacted log excerpts. Never attach `.env`, `APP_KEY`, bearer/refresh tokens, authorization codes, client assertions, database passwords, or private keys.

## 10. Backup and recovery baseline

Before every migration-bearing upgrade, preserve a recoverable set containing:

- a consistent MariaDB/MySQL database backup **of the actual installed revision**, including its migration ledger, registered `targets` and connector-specific configurations, encrypted `target_credentials` and credential metadata, WordPress OAuth flows and refresh/revocation intents, Gateway OAuth client authorizations and related grant/recovery state, Target Groups, user/Target grants and denials, Activity, and retained `ssh_command_jobs` journal records **where those tables exist**.
- the deployment `.env` / Laravel `APP_KEY` through the installation's approved secret-backup mechanism;
- `OAUTH_PRIVATE_KEY_PATH` and `OAUTH_PUBLIC_KEY_PATH` with permissions preserved;
- `BRIDGE_CLIENT_PRIVATE_KEY_PATH` and `BRIDGE_CLIENT_PUBLIC_KEY_PATH` with permissions preserved;
- private application storage and any host-managed files required to restore this installation, with appropriate access protections;
- the exact deployed release identity and the corresponding repository Composer lockfile identity.

Treat the database, matching `APP_KEY`, both signing keypairs and required private runtime state as **one coherent recovery set**. Encrypted Target credentials and protected refresh/recovery state cannot be recovered correctly without the matching application encryption key. Replacing the Bridge client keypair changes the `private_key_jwt` signing identity advertised in its Gateway-hosted JWKS and may break existing downstream authorizations even if the database is intact. An application-code backup is **not** a database restore: independently test-restore the database and verify the associated key/file compatibility in an isolated environment before relying on this set for a stateful upgrade.

## 11. Upgrade and rollback outline

The web installer is **fresh-install only**. Never use `/install` to upgrade an existing Gateway.

### Browser update for installed v3 ZIPs

For optional, separately approved client-initiated SSH RemoteForward on inbound-blocked SSH Targets, see [Reverse SSH operator runbook](REVERSE-SSH-OPERATOR.md). It never grants permission to modify production SSHD, services or accounts as part of repository development.

Each release publishes a separate browser-update artifact named `mcp-gateway-update-vX.Y.Z.zip`. Git, Composer, and SSH are not required for the normal update path.

**Permanent online update (v3.6.0 and later):** Open `/update/` over HTTPS and sign in using the existing enabled Owner account. Review the installed and compatible release versions and release notes. Select **Update MCP Gateway** once. The server selects the official published Stable by immutable GitHub repository ID, pins its release/asset identities and declared rolling baseline window, downloads the official ZIP and checksum privately, and uses the existing backup, maintenance, Stage and Finish engine. Closing the browser does not control the independent worker. Reopen the page to inspect actual state; do not start a second update or manually extract a ZIP during an active or uncertain operation.

The online mode uses the website's matching unprivileged PHP CLI with cURL and ZIP support, native process execution, writable existing deployment paths and private storage, and verified HTTPS access to the configured `APP_URL` (the same site origin) and GitHub's official release API/assets. It does not introduce a daemon, Cron, Composer, second account or separate database. Do not weaken TLS, `open_basedir`, permissions or hosting controls globally. If a native capability, official release or the site HTTPS preflight cannot be verified, use the existing manual ZIP workflow once no operation remains active or uncertain. Keep the actual worker execution and site HTTP evidence separate from CLI health.

The private online journal `storage/app/private/online-update.json` records the admitted release/asset IDs, hashed worker/browser proof, actual phase and verified terminal outcome/digest when established; the original session material is carried in memory through a private process pipe, not persisted. An idle or attention state is not proof of failure or success. Before Stage, reconcile the stopped worker and confirm the installed version, no engine journal/maintenance and no temporary staging. After possible Stage, use the existing engine recovery and HTTP verification below. Preserve both journals and backups until the actual outcome has been reconciled; do not remove a lock file or replay an uncertain operation.

For an interrupted online admission or a separately verified terminal engine outcome, use the private local command as the actual unprivileged site PHP worker (never root):

```bash
php app/Support/Updater/online-worker.php --check
php app/Support/Updater/online-worker.php --reconcile
```

- A stopped admission **before Stage** is reconcilable only when the installed baseline matches and there is no engine journal, staging or maintenance marker.
- If Stage may have occurred, preserve both journals, staging and backups. For the proven pre-migration case, use `php update/Recover.php --check` and `--recover` below first; verify authenticated Admin and the relevant read-only Target/OAuth behavior. The existing engine must establish `recovery-completed`. If Finish actually succeeded but its response was lost, the engine's durable `completed` marker is retained. The online check uses `update/Recover.php --check-online-terminal` to revalidate the exact admission/engine identity, package, backup, restored or installed managed runtime, migration ledger and configured public HTTP endpoints.
- Only when `--check` reports `reconcilable: true` may the explicit `--reconcile` run. It repeats the proof, serializes against online and engine execution, durably acknowledges the exact terminal result before engine cleanup, and removes only the resolved staging. A verified recovery returns to the previous installed version with a truthful failed/recovered receipt, preserving original backups and recovery archives; a verified successful update records completion. Both restore normal updater admission without replaying migrations.
- A still-uncertain Stage, missing or corrupt proof, unverified HTTP runtime, possible migration interruption or mismatched ledger is not reconcilable. Use the existing release-specific Owner-approved recovery procedure rather than forcing a journal reset. If cleanup alone fails after a durable terminal acknowledgement, the private online journal retains `cleanup-required`, `terminal_outcome` and the exact engine journal digest. Verify the receipt, installed version, HTTP health and both idle execution locks; if the engine journal is already absent, inspect and remove only the remaining staging of that resolved operation (`update/`, `public/update/`), retaining all recovery backups and any unrelated host files. Then rerun the local check/reconcile. If the engine journal is still present, let the command revalidate it and complete its own cleanup. Never delete the online journal or use these steps to clear an unverified outcome.

**Manual ZIP adoption and fallback (including existing v3.5.x):** For an authorized upgrade, first ensure the maintained [Nginx handlers](#3-configure-nginx-and-php-fpm) are adopted on Nginx installations; OpenLiteSpeed/Apache use the packaged rules.

1. Capture the recovery set above when the release contains or may contain migrations.
2. Download the exact named update ZIP for the intended release and, when practical, compare it with its published `.sha256` file.
3. Upload the ZIP into the **existing Gateway application root** containing `.env`, `artisan`, `public/`, and `storage/`.
4. Extract it in that same application root. Extraction may add only private `update/` staging and temporary `public/update/`; it must not replace normal application-managed files before explicit confirmation.
5. Open `https://gateway.example.com/update/` over HTTPS.
6. Authenticate with an enabled Gateway **Owner** account if prompted. The temporary updater reuses the normal web session and CSRF boundary, but independently reloads the account and requires Owner authority for preflight and every fresh Start; Dashboard permission is insufficient.
7. Confirm the installed/target versions and all preflight checks, then choose **Update MCP Gateway**.
8. Keep the browser page open. The authenticated Stage uses a **303 See Other** transition to a fresh `GET /update/` after file replacement. This commits the renewed HttpOnly/Secure cookie before the newly installed runtime presents the browser-bound continuation form. JavaScript submits Finish once; with JavaScript disabled, choose **Continue update** once. Do not refresh a POST or start again. After success, repeat HTTP verification from this document.

The updater permits **only an authenticated, enabled Owner** to inspect preflight and start a fresh update. It checks the current Owner row on each authorized Start; disabled or demoted accounts cannot start updates. Its separate browser-bound continuation is limited to the already-staged update and is not a new authorization grant.

After an authorized Start, maintenance continuation and read-only recovery use the existing browser-bound, time-limited capability because Laravel may be down. A cookie alone cannot authorize a fresh Start or bypass a changed/disabled Owner account before staging.

The preflight GET must establish an update cookie that the browser actually returns on Start. **Start refuses a missing/invalid update cookie before maintenance or file changes.** The authenticated Start and completed Stage renew the cookie; the one-time continuation lifetime begins only after files are staged. The built update artifact normalizes only the temporary public updater directory/entry to modes `0755`/`0644`, so an OpenLiteSpeed front-end can serve `/update/` even when its Unix user differs from LSAPI; private updater state and backup modes must remain restrictive. Never fix this using broad permission changes on an installed site. A repeated old Stage POST is redirected to read-only status, not Laravel admin authentication; missing/invalid cookies never grant access to Finish. Cookie refusal is not proof of migration failure or success. Check the original browser profile and the operator recovery gate below.

Once database migration, Gateway health validation and maintenance exit have completed, any failure to prune older code backups or remove temporary updater files is **cleanup-only** and must appear as success-with-warning, not as database migration failure. If the private updater state cannot be removed, the authenticated browser is retained for read-only recovery; do not retry the update until the operator safely reconciles that state. If completion-state persistence also fails, an idle retained `migrate` record is classified as **postflight-unverified** rather than proof of migration failure: the record cannot distinguish an interrupted migration from a successful finish with failed housekeeping. Preserve the state and backups, verify installed version/health/maintenance and sanitized logs, and do not attempt blind migration recovery.

Before a schema or queued-authority migration, stop independently managed long-lived Gateway workers and prevent overlapping scheduler dispatches; maintenance mode is not proof that an already-running CLI process has exited. Resume them against the verified updated runtime after migration and health checks. Retain a restorable database backup; obsolete queued approvals that cannot be proved equivalent are fenced from dispatch and require a new Preview rather than replaying the old request.

The updater records named phase durations in the PHP error log as phase and elapsed_ms, without authorization material. If an update is slow, correlate those timings with the hosting request timeouts and PHP worker logs (redacted) rather than estimating progress from browser time.

If the browser connection is interrupted, open the /update/ path **in the original browser session** to inspect browser-bound recovery state. An idle files-replaced step can be continued once using its valid time-bounded token; another running step must not be submitted in parallel. If the previous step stopped in migrate (or another uncertain state), **do not click Start/Continue again, run migration rollback, delete state, or re-extract**: preserve code and database recovery evidence for manual reconciliation. A missing temporary endpoint after cleanup does not itself prove success; verify the /admin and /up endpoints and installed version. On v3.6.0 and later, successful cleanup leaves the permanent authenticated `/update/` page. Older releases used HTTP 410 for the missing temporary directory to avoid an OpenLiteSpeed slash-redirect loop. Do not modify production proxy/host rewrites without separate origin-vs-edge evidence.

Before mutation, the browser updater verifies its private manifest and temporary public-entry hash, rejects symbolic links/unsafe targets, validates semantic version direction, confirms the target is an installed deployment-ZIP layout, and runs the current Gateway environment check. It then:

- verifies that the exact Gateway-managed paths used by the mutation/recovery model are readable and replaceable;
- creates and validates a code-only recovery backup under `storage/app/private/update-backups/` before maintenance mode;
- puts Laravel into maintenance mode only after that recovery state is credible;
- preserves `.env` and the entire persistent `storage/` tree;
- replaces all application-managed release paths rather than overlaying them, preventing deleted old files from lingering;
- replaces only explicitly Gateway-owned public files and preserves unknown/host-managed files under `public/`;
- installs **only** `bin/managed-reverse-target.sh` and `bin/managed-reverse-gateway.sh` in the shared `bin/` directory. Both must match release-pinned SHA256 values in `config/ssh.php`. A missing old `bin/` may be created, but unrelated operator files remain untouched; a symlink, unexpected existing installer bytes or unsafe directory blocks preflight **before mutation**. Code backup captures only pre-existing owned scripts, and pre-migration recovery removes those newly introduced by the update without deleting the shared directory;
- verifies the complete installed managed runtime against the package hashes before crossing the migration boundary;
- runs `php artisan optimize:clear` through Laravel;
- runs migrations with `--force`;
- runs `gateway:check`;
- resumes the application only after successful postflight validation;
- retains only the three newest updater-created code backups;
- removes private engine update state, root `update/` staging, and `public/update/` after success; online Finish retains its terminal engine marker until the coordinator durably acknowledges it and verifies HTTP readiness. The permanent authenticated page is not temporary staging;
- removes only the exact canonical uploaded `mcp-gateway-update-vX.Y.Z.zip` and matching checksum when those files are present in the application root; arbitrarily renamed files are not deleted.

#### Browser updater recovery state machine

Backup creation and its first integrity check happen before maintenance mode. If that initial recovery proof fails, the updater aborts before managed application files are changed; no automatic restore is needed and the application remains on the original runtime.

Once maintenance mode and managed-file replacement begin, "pre-migration failure" alone is not sufficient to infer that rollback occurred. Distinguish these recovery outcomes:

| State | Automatic action | Operator-visible result |
| --- | --- | --- |
| Recovery backup is credible, a different failure occurs before migration starts, and guarded restore completes | Revalidate the backup immediately before restore, restore only Gateway-managed application files, retain a pre-migration recovery journal and attempt maintenance exit | Previous managed files restored; migration unchanged; public HTTP/Owner acceptance **still required** |
| Recovery backup is credible but the guarded restore itself cannot complete | Stop automatic recovery; do not start migration | Keep maintenance mode active and retain updater state plus backup evidence. The managed runtime may be partially restored/replaced and requires manual recovery |
| Recovery backup is rejected when an automatic restore or the final pre-migration boundary needs it | **Do not restore from the rejected backup and do not start migration** | Keep maintenance mode active and retain updater state plus backup evidence for manual reconciliation. Do not infer that old code was restored: after a completed stage the candidate runtime remains installed, while an earlier replacement failure may leave a partially replaced managed tree |
| Database migration may have started | **Do not perform blind code/database rollback** | Keep maintenance mode active and retain recovery evidence until schema/data state is reconciled and a release-specific roll-forward or rollback procedure is selected |

For either retained-maintenance pre-migration failure, do not re-extract, start another update, delete updater state, or discard the retained backup merely because migration did not start. A failed backup-integrity check means automatic restore is intentionally unavailable; a failed guarded restore means automatic recovery did not complete. Treat the current managed runtime as recovery-required until its exact state is verified. The retained code backup is evidence/recovery material, not proof that a database rollback or code restore is safe.

#### Owner-local recovery of an interrupted pre-migration update

**No public recovery endpoint is exposed.** A missing/expired browser continuation is **not** an authorization grant. The safely recoverable case is limited to an original code backup with exact cryptographic manifest, unchanged pre-upgrade migration ledger, `migration_started=false`, retained maintenance marker and no active execution lock. If the updater wrote `migrate`, `failed-after-migration-start` or `postflight-unverified`, **DO NOT run code-only recovery**: a DDL/postflight outcome is uncertain and must be reconciled using separate Owner-approved plans. Never restore a database using this code-only procedure.

The update ZIP contains a **private** `update/Recover.php` command for an Owner with an authenticated local shell. Execute as the actual **unprivileged LSAPI PHP worker** (the UID that owns `storage/app/private/update-state.json` and `storage/framework/down`), **never root**. Use the matching PHP 8.4 CLI. For example, from the installation root, after verifying the aaPanel VHost worker identity and using your panel's approved account switching mechanism:

```bash
php update/Recover.php --check
php update/Recover.php --recover
```

`--check` is a read-only updater preflight that deliberately **does not bootstrap the staged candidate Laravel runtime**. It validates the private package and authenticated previous-code snapshot, then uses the previous snapshot's library parser plus a bounded read-only PDO migration-ledger query with the preserved private database configuration. If database identity cannot be independently established, it fails closed; no candidate config cache is executed. It refuses busy locks, changed/missing or symlinked backups, mismatched archive identity/package hashes, unknown/possibly started migrations or a migration ledger not equal to the previous release. `--recover` repeats the same checks under the exclusive updater lock, creates and verifies a **separate protected copy of the replaced code**, writes and fsyncs a temporary private `recovery-restoring` journal file, atomically renames it and fsyncs its parent directory **before** changing managed files, restores only Gateway-managed paths from the authenticated pre-upgrade backup and verifies their hashes. Original state, backup, recovery archive, DB, `.env`, APP_KEY, private `storage/`, OAuth credentials/keys, Targets, aaPanel `.user.ini` and unknown public files are retained.

The command boots the **restored** Laravel runtime in new unprivileged PHP subprocesses for `optimize:clear`, `gateway:check` and `up`. It verifies `bootstrap/cache` and only the non-secret generated `packages.php` / `services.php` readability; generated `config.php` remains mode `0600` if present. It then makes five non-destructive HTTP GET readiness requests against the configured `APP_URL` (`/up`, `/admin/login` and the three OAuth metadata endpoints). Missing readiness is reported as `recovery-http-unverified`, **not success**; original evidence remains for reconciliation. A repeated command may retry the safe verification phase without re-running database migrations. `recovery-completed` proves restored public HTTP bootstrap only: independently test authenticated Admin and read-only Target/OAuth behavior before accepting installed-site recovery. Do **not** automatically delete private state or the archive after recovery; reconcile it under an explicit operator cleanup decision. For an online-origin operation use the online check/reconcile command above to revalidate the engine result, retain the backups and restore future updater availability.

Never invoke root Artisan with restrictive `umask 077`, broadly change permissions/ownership or declare recovery from CLI-only `gateway:check`. If CLI cannot bootstrap, rollback was interrupted in an unknown place, migration data differs, the backup is corrupted or HTTP remains 500, stop and inspect a sanitized first Laravel/LSAPI error. Keep unrelated PRs, worktrees, release artifacts and installed WordPress authorizations untouched.

#### Public ownership boundary

`public/` is shared with the hosting/control-panel layer. MCP Gateway owns public **file paths**, not the entire directory or shared subdirectories. The canonical repository list is `bin/update-managed-public-paths.txt`, and each update artifact carries the checksummed copy as `update/MANAGED_PUBLIC_PATHS`.

- Every public file shipped by the release payload must be declared in that list.
- Once a public file path becomes Gateway-owned, keep the path declared even if a later release removes the file from the payload; the retained entry is the tombstone for deterministic stale-file cleanup.
- A listed path identifies a file only. Listing a directory must never imply ownership of unknown descendants.
- `public/update.php` is a declared permanent managed entry; `public/update/` is separate temporary updater staging and is removed after a successful update.
- Any unlisted path is host/operator-managed and must survive both update and pre-migration restore unchanged. This includes aaPanel `public/.user.ini` and unknown files inside otherwise shared directories.
- An update must not require weakening ownership or filesystem protections on host-managed public state.

The update ZIP is intentionally unsupported for Git/source checkouts; use the source procedure below for those installations.

### Source/Composer installations

For source deployments, move to the reviewed release and run:

```bash
composer install --no-dev --no-interaction --prefer-dist --optimize-autoloader
composer check-platform-reqs --no-dev
php artisan optimize:clear
php artisan migrate --force
php artisan gateway:check
```

Do not promise zero-downtime schema changes unless the exact release has been designed and tested for them. Do not blindly run `migrate:rollback` after an unknown or partially completed failure. When schema/data compatibility is uncertain, restore the pre-upgrade database backup or follow release-specific roll-forward/rollback instructions.

## Fresh-install SSH whole-file transfer configuration

New web-installer environments and installations copied from the repository's
current `.env.example` explicitly set `SSH_FILE_TRANSFER_ENABLED=true`.
The existing private `.env` is preserved on update; older installations with
no key retain the source fallback `false`. Set `false` for an explicit opt-out.
This SSH-only policy never enables WordPress Bridge private data exchange or
native ChatGPT attachment handling. The actual host still requires verified
HTTPS/OAuth, Target grants, safe remote `0700` staging, finite upload/download
budgets and PHP/proxy resource compatibility; see the
[whole-file guide](WHOLE-FILE-EXCHANGE.md).

## Owner operational settings and recovery-safe precedence

The integrated **Owner-only** `/admin/operations` page is the existing single typed, audited store for bounded WordPress HTTP request/response budgets and SSH command/transfer/Job limits. It requires a real authenticated Owner, password/CSRF, version-aware optimistic updates and applicable migration state. **Never** introduce a second settings registry per connector or treat a new release as proof the operator installed its columns. Exact implemented keys/defaults, permissible ranges and precedence are in [CONFIGURATION.md](CONFIGURATION.md) and the actual [settings service](../app/Application/Operations/OperationalSettings.php). The `ssh_job_max_script_kib` control (16 KiB default, Owner-adjustable 16–512 KiB after the applicable widening migration) is independent of the synchronous command and per-call SFTP/output limits. Its additive nullable `2026_10_16_010000_add_ssh_job_script_input_limit.php` migration and the compatible `2026_10_19_010000_expand_ssh_resource_limits.php` widening/additive migration must both be applied on any installation using the expanded bounds. The latter also widens SSH command duration/input columns and adds typed per-call output/SFTP controls; its rollback refuses to truncate configured Owner values. Previously retained Job identities remain unchanged. A source/PR candidate is not proof of an installed release.

An empty Owner override restores its underlying source configuration; a maximum is a **ceiling**, not memory reserved for every request. A WordPress connect timeout and total HTTP deadline are different constraints, just as an SSH Job runtime is not a synchronous PHP request budget. Never weaken TLS/SSRF, verified SSH host pin, decoded-body hard bound, Target/user/Client grant, or provider-approved OAuth refresh-recovery fences to make a number larger.

**Rotating WordPress refresh safety:** A potentially sent refresh stores an immutable snapshot of its original request-timeout budget. Owner settings changed later do not retroactively shorten an in-flight request or reopen the provider's single-use recovery window. Older NULL timeout-intent snapshots keep conservative historical-source bounds. An ambiguous intent must be reconciled before any downgrade/rollback that would remove those fences; the relevant migration refuses destructive reversal with unresolved snapshots. Neither changing `.env` nor downgrading code is provider-token rollback. Retain encrypted credentials and avoid unsafe replay.

**SSH Job safety:** Finite per-user active admission, selected remote execution lifetime and terminal record retention are distinct. An expired lease does not prove a Job exited and must never permit silent request-ID replay. The same host/binding, safe remote cleanup and durable journal requirements apply during updates.

Public Installer/Updater behavior and non-production validation are owned above; [GitHub Issues](https://github.com/AChWorks/mcp-gateway/issues) retain unresolved operator acceptance and [Releases](https://github.com/AChWorks/mcp-gateway/releases) establish shipped version, while only an actual installed-host check establishes effective settings.
