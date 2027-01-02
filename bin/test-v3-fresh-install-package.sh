#!/usr/bin/env bash
# Release-gate smoke on the exact unpacked production ZIP and a disposable,
# empty, isolated CI MariaDB database. Never pass an operator/Production DB.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo 'Usage: test-v3-fresh-install-package.sh <deployment ZIP> <package root>' >&2
  exit 2
fi

zip_path="$(realpath "$1")"
package="$2"
# The release gate uses a stable v3.N.N root; PR CI uses an explicitly
# disposable candidate runtime root. Neither path grants deployment access.
if [[ "$package" != 'mcp-gateway-update-test-runtime' ]]; then
  [[ "$package" =~ ^mcp-gateway-v3\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$ ]] || {
    echo 'Only v3 release/candidate or the reviewed PR test runtime is accepted.' >&2
    exit 2
  }
fi
for name in V3_RELEASE_TEST_DB_HOST V3_RELEASE_TEST_DB_PORT V3_RELEASE_TEST_DB_DATABASE \
  V3_RELEASE_TEST_DB_USERNAME V3_RELEASE_TEST_DB_PASSWORD; do
  [[ -n "${!name:-}" ]] || { echo "Required disposable test database variable missing: $name" >&2; exit 2; }
done
[[ "${V3_RELEASE_TEST_DB_HOST}" == '127.0.0.1' && "${V3_RELEASE_TEST_DB_DATABASE}" == *_test ]] || {
  echo 'V3 release smoke requires a loopback disposable *_test database; refusing other targets.' >&2
  exit 2
}
[[ -f "$zip_path" ]] || { echo 'Fresh release ZIP not found.' >&2; exit 2; }

temp="$(mktemp -d "${TMPDIR:-/tmp}/gateway-v3-stable-install-XXXXXXXX")"
trap 'rm -rf -- "$temp"' EXIT
unzip -q "$zip_path" -d "$temp"
runtime="$temp/$package"
[[ -f "$runtime/vendor/autoload.php" && -f "$runtime/public/install.php" ]] || {
  echo 'The fresh-install ZIP lacks the deployable installer/vendor.' >&2
  exit 1
}
case "$(tr -d '[:space:]' < "$runtime/VERSION")" in
  3.*) ;;
  *) echo 'The tested runtime is not a clean v3 candidate/release.' >&2; exit 1 ;;
esac

export V3_RELEASE_TEST_DB_CONNECTION="${V3_RELEASE_TEST_DB_CONNECTION:-mariadb}"
case "$V3_RELEASE_TEST_DB_CONNECTION" in
  mariadb|mysql) ;;
  *) echo 'Unknown disposable database connection.' >&2; exit 2 ;;
esac
export V3_RELEASE_TEST_RUNTIME="$runtime"
php -r '
$pdo = new PDO(sprintf(
    "mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4",
    getenv("V3_RELEASE_TEST_DB_HOST"), (int) getenv("V3_RELEASE_TEST_DB_PORT"),
    getenv("V3_RELEASE_TEST_DB_DATABASE")
), getenv("V3_RELEASE_TEST_DB_USERNAME"), getenv("V3_RELEASE_TEST_DB_PASSWORD"), [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
]);
$statement = $pdo->prepare("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = ?");
$statement->execute([getenv("V3_RELEASE_TEST_DB_DATABASE")]);
if ((int) $statement->fetchColumn() !== 0) {
    fwrite(STDERR, "Refusing v3 release smoke against a nonempty database.\n");
    exit(1);
}
'
php -r '
$runtime = getenv("V3_RELEASE_TEST_RUNTIME");
require $runtime."/vendor/autoload.php";
$input = [
    "app_url" => "https://release-fixture.example",
    "db_connection" => getenv("V3_RELEASE_TEST_DB_CONNECTION"),
    "db_host" => getenv("V3_RELEASE_TEST_DB_HOST"),
    "db_port" => getenv("V3_RELEASE_TEST_DB_PORT"),
    "db_database" => getenv("V3_RELEASE_TEST_DB_DATABASE"),
    "db_username" => getenv("V3_RELEASE_TEST_DB_USERNAME"),
    "db_password" => getenv("V3_RELEASE_TEST_DB_PASSWORD"),
    "admin_name" => "Release Fixture Owner",
    "admin_email" => "release-fixture@example.invalid",
    "admin_password" => "ReleaseFixtureOwner!7091",
    "admin_password_confirmation" => "ReleaseFixtureOwner!7091",
];
$errors = App\Support\SimpleWebInstaller::validateInput($input, "release-fixture.example");
if ($errors) {
    fwrite(STDERR, "Test input rejected: ".implode(",", array_keys($errors))."\n");
    exit(1);
}
$checks = App\Support\SimpleWebInstaller::preflight($runtime, true);
foreach ($checks as $name => $pass) {
    if (! $pass) {
        fwrite(STDERR, "Unpacked release installer preflight failed: ".$name."\n");
        exit(1);
    }
}
// Check an actual rejected connection before any installation mutation.
try {
    App\Support\SimpleWebInstaller::install($runtime, array_replace($input, [
        "db_password" => bin2hex(random_bytes(24)),
    ]));
    throw new RuntimeException("Incorrect disposable database password was accepted.");
} catch (RuntimeException $error) {
    if ($error->getMessage() !== "Could not connect to MariaDB/MySQL with the supplied database details."
        || ! ($error->getPrevious() instanceof PDOException)
        || is_file($runtime."/.env") || App\Support\SimpleWebInstaller::isInstalled($runtime)) {
        throw new RuntimeException("Installer database rejection was not safely classified.");
    }
}
App\Support\SimpleWebInstaller::install($runtime, $input);
if (! App\Support\SimpleWebInstaller::isInstalled($runtime)) {
    throw new RuntimeException("Successful release install did not create the marker.");
}
try {
    App\Support\SimpleWebInstaller::install($runtime, $input);
    throw new RuntimeException("Release installer accepted a second initialization.");
} catch (RuntimeException $error) {
    if (! str_contains($error->getMessage(), "already installed")) {
        throw $error;
    }
}
'
(cd "$runtime" && php artisan gateway:check --no-interaction)
php -r '
$root = getenv("V3_RELEASE_TEST_RUNTIME");
$env = file_get_contents($root."/.env");
foreach (["APP_ENV=production", "APP_DEBUG=false", "SESSION_SECURE_COOKIE=true",
    "MCP_BOOTSTRAP_FIXTURE_ENABLED=false", "SSH_FILE_TRANSFER_ENABLED=true"] as $must) {
    if (! str_contains($env, $must)) {
        throw new RuntimeException("Fresh release environment missing a required safe setting: ".$must);
    }
}
foreach ([".env", "storage/app/private/installed",
    "storage/app/private/oauth/private.key"] as $file) {
    $path = $root."/".$file;
    if (! is_file($path)) {
        throw new RuntimeException("Missing private release runtime file: ".$file);
    }
}
$mode = fileperms($root."/.env") & 0777;
if ($mode !== 0600) {
    throw new RuntimeException("Web installer did not restrict private .env to 0600.");
}
$pdo = new PDO(sprintf("mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4",
    getenv("V3_RELEASE_TEST_DB_HOST"), (int) getenv("V3_RELEASE_TEST_DB_PORT"),
    getenv("V3_RELEASE_TEST_DB_DATABASE")),
    getenv("V3_RELEASE_TEST_DB_USERNAME"), getenv("V3_RELEASE_TEST_DB_PASSWORD"),
    [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$count = $pdo->query("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE()")->fetchColumn();
$expectedMigrations = array_map(
    static fn (string $path): string => basename($path, ".php"),
    glob($root."/database/migrations/*_*.php") ?: []
);
sort($expectedMigrations, SORT_STRING);
$migrations = $pdo->query("SELECT migration FROM migrations ORDER BY migration")->fetchAll(PDO::FETCH_COLUMN);
if ($expectedMigrations === [] || $migrations !== $expectedMigrations) {
    throw new RuntimeException(sprintf("Installed migrations differ from the packaged manifest: missing=%s unexpected=%s",
        implode(",", array_diff($expectedMigrations, $migrations)),
        implode(",", array_diff($migrations, $expectedMigrations))));
}
$ownerQuery = $pdo->prepare("SELECT COUNT(*) FROM users WHERE role = ? AND access_enabled = 1 AND ai_access_enabled = 1");
$ownerQuery->execute(["owner"]);
$owner = $ownerQuery->fetchColumn();
$legacyQuery = $pdo->prepare("SHOW TABLES LIKE ?");
$legacyQuery->execute(["sites"]);
$historic = $legacyQuery->fetchAll();
$ownerColumn = $pdo->prepare("SHOW COLUMNS FROM targets LIKE ?");
$ownerColumn->execute(["last_error_check_kind"]);
$diagnosticOwner = $ownerColumn->fetchColumn();
if ($diagnosticOwner !== "last_error_check_kind") {
    throw new RuntimeException("Missing Target diagnostic ownership schema.");
}
$evidenceColumns = $pdo->query("SHOW COLUMNS FROM target_check_evidence")->fetchAll(PDO::FETCH_COLUMN);
if ($evidenceColumns !== ["target_record_id", "kind", "transport_revision", "attempt_id", "observed_at",
    "error_code", "last_failure_at", "last_failure_code"]) {
    throw new RuntimeException("Invalid installed Target check evidence schema.");
}
foreach (["wp_ai_bridge", "generic_mcp", "arvan_api", "generic_rest"] as $connector) {
    $tls = $pdo->query("SHOW COLUMNS FROM ".$connector."_target_configs")->fetchAll(PDO::FETCH_UNIQUE | PDO::FETCH_ASSOC);
    if (in_array($connector, ["arvan_api", "generic_rest"], true)
        && (($tls["openapi_timeout_seconds"]["Null"] ?? null) !== "YES" || $tls["openapi_timeout_seconds"]["Default"] !== null)) {
        throw new RuntimeException("OpenAPI timeout must inherit the default on fresh installs.");
    }
    foreach (in_array($connector, ["arvan_api", "generic_rest"], true) ? ["verify_tls", "spec_verify_tls"] : ["verify_tls"] as $column) {
        if (($tls[$column]["Null"] ?? null) !== "NO" || (string) ($tls[$column]["Default"] ?? "") !== "1") {
            throw new RuntimeException("Installed web Target verification must default to enabled.");
        }
    }
}
$genericMcpColumns = $pdo->query("SHOW COLUMNS FROM generic_mcp_target_configs")->fetchAll(PDO::FETCH_COLUMN);
if ($genericMcpColumns !== ["target_record_id", "endpoint_url", "auth_mode", "binding_id", "created_at", "updated_at", "transport", "ssh_target_record_id", "ssh_binding", "private_service", "verify_tls"]) {
    throw new RuntimeException("Invalid installed Generic MCP Target configuration schema.");
}
$oauthProfileColumns = $pdo->query("SHOW COLUMNS FROM downstream_oauth_profiles")->fetchAll(PDO::FETCH_COLUMN);
if ($oauthProfileColumns !== ["target_record_id", "revision", "callback_key", "binding_id", "route_hash",
    "encrypted_profile", "created_at", "updated_at"]) {
    throw new RuntimeException("Invalid installed downstream OAuth provider profile schema.");
}
$expiryColumns = array_column($pdo->query("SHOW COLUMNS FROM downstream_oauth_credential_metadata")->fetchAll(PDO::FETCH_ASSOC), "Type", "Field");
foreach (["access_expires_at", "refresh_expires_at", "refresh_due_at"] as $column) {
    if (($expiryColumns[$column] ?? null) !== "datetime") {
        throw new RuntimeException("Installed OAuth expiry column must use datetime: ".$column);
    }
}
$discoveryProfileColumns = $pdo->query("SHOW COLUMNS FROM discovery_profiles")->fetchAll(PDO::FETCH_COLUMN);
if ($discoveryProfileColumns !== ["id", "owner_user_id", "name", "revision", "selection", "audience", "created_at", "updated_at"]) {
    throw new RuntimeException("Invalid installed Discovery profile schema.");
}
$genericRestColumns = $pdo->query("SHOW COLUMNS FROM generic_rest_target_configs")->fetchAll(PDO::FETCH_COLUMN);
if ($genericRestColumns !== ["target_record_id", "base_url", "auth_mode", "auth_options", "binding_id",
    "spec_url", "spec_document", "spec_entrypoint", "spec_bundle", "document_auth", "reference_origins",
    "probe_path", "created_at", "updated_at", "verify_tls", "spec_verify_tls", "openapi_timeout_seconds"]) {
    throw new RuntimeException("Invalid installed Generic REST Target configuration schema.");
}
if ((int) $count !== 51 || (int) $owner !== 1 || $historic !== []) {
    throw new RuntimeException(sprintf("Invalid installed schema/users: tables=%d owners=%d", $count, $owner));
}
printf("PASS: packaged v3 fresh installation, 51 tables, %d exact migrations, 1 Owner, 0600 private keys, locked reinstall and gateway:check.\n",
    count($migrations));
'
