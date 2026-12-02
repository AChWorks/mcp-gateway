#!/usr/bin/env python3
"""Route exact Git tree changes to the smallest owned validation lanes.

The scopes are intentionally coarse where application services share authority
or persistence. Unclassified runtime/support changes expand to the full
application scope; a missing comparison is never interpreted as docs-only.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB_GROUPS = ("database-concurrency", "database-activity", "database-inventory", "database-access")
LANES = (
    "analyse", "composer", "runtime_check", "ssh_fixture", "ssh_job",
    "reverse_host", "reverse_e2e", "relay", "bridge", "installed",
    "package", "upstream", "configuration", "release_metadata", "license",
    "updater", "publication", "attribution_test", "scope_test", "browser",
)
SYSTEMD_TEST = "tests/Feature/Mcp/SshJobFixtureTest.php"
SSH_FIXTURE_TESTS = (
    "tests/Feature/Admin/SshBrowserFileTest.php",
    "tests/Feature/Batch/TargetBatchOpenSshFixtureTest.php",
    "tests/Feature/Mcp/MixedTargetAuthenticatedAcceptanceTest.php",
    "tests/Feature/Targets/ConnectionRelayOpenSshFixtureTest.php",
    "tests/Feature/Targets/Ssh*FixtureTest.php",
)

ADMIN_PRESENTATION = (
    "tests/Feature/Admin/*PresentationTest.php",
    "tests/Feature/Admin/*AccessibilityTest.php",
    "tests/Feature/Admin/AdminPageConsistencyTest.php",
    "tests/Feature/Admin/AdminLoginLandingTest.php",
    "tests/Feature/Admin/AdminActionFeedbackTest.php",
    "tests/Feature/Admin/UserAccessFormStateTest.php",
    "tests/Feature/Admin/TargetManagementAdminTest.php",
    "tests/Feature/Admin/TargetHealthPresentationTest.php",
    "tests/Feature/Admin/AccessBatchAdminTest.php",
    "tests/Feature/Admin/TargetGroupManagementTest.php",
    "tests/Feature/Admin/UserAccessManagementTest.php",
    "tests/Feature/Admin/OperationalSettingsAdminTest.php",
    "tests/Feature/Admin/SshManagedReverseAdminTest.php",
    "tests/Feature/Admin/ConnectionRelayAdminTest.php",
    "tests/Feature/Admin/WordpressPublishGrantAdminTest.php",
)
CONNECTOR_COMMON = (
    "tests/Feature/Access/*", "tests/Feature/Batch/*", "tests/Feature/Targets/Target*",
    "tests/Feature/Admin/Target*",
    "tests/Feature/Admin/AdminUiPresentationTest.php",
    "tests/Feature/Mcp/Target*",
    "tests/Feature/Mcp/MixedTargetAuthenticatedAcceptanceTest.php",
    "tests/Feature/Security/Access*",
    "tests/Feature/Security/OperationDiagnostics*",
    "tests/Unit/Application/Targets/*", "tests/Unit/TargetConnectorRegistryTest.php",
)
# Cross-connector integration remains in the relevant scopes even when a
# single adapter changes. Shared admission, routing, dependencies, schema,
# bootstrap or other unclassified runtime changes run all application tests.
SSH_TESTS = CONNECTOR_COMMON + (
    "tests/Feature/Targets/Ssh*", "tests/Feature/Targets/ConnectionRelay*",
    "tests/Feature/Admin/Ssh*", "tests/Feature/Admin/ConnectionRelay*",
    "tests/Feature/Mcp/Ssh*", "tests/Unit/Targets/*",
    "tests/Unit/Infrastructure/Connectors/*", "tests/Unit/ConnectionRelayHostServiceTest.php",
    "tests/Unit/VerifiedTransferSpoolTest.php",
)
WP_TESTS = CONNECTOR_COMMON + (
    "tests/Feature/Targets/WpAiBridge*", "tests/Feature/Targets/ConnectorExternalAuthorizationTest.php",
    "tests/Feature/Admin/Wordpress*", "tests/Feature/Mcp/Wordpress*",
    "tests/Feature/Mcp/RequestOnlyDownstreamMcpTest.php",
    "tests/Feature/Sites/*", "tests/Unit/Infrastructure/Mcp/*",
    "tests/Unit/ExternalAuthorizationDestinationTest.php",
)
OAUTH_TESTS = (
    "tests/Feature/OAuth/*", "tests/Feature/Mcp/*",
    "tests/Feature/Admin/Admin*Test.php", "tests/Feature/Admin/*Authorization*",
    "tests/Feature/Security/*", "tests/Feature/Targets/ConnectorExternalAuthorizationTest.php",
    "tests/Feature/Targets/WpAiBridgeTargetConnectionTest.php",
    "tests/Unit/Infrastructure/OAuth/*", "tests/Unit/ChatGptFileIngressInputValidationTest.php",
    "tests/Feature/Batch/*",
)

def matches(path: str, *patterns: str) -> bool:
    return any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns)


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], cwd=ROOT, timeout=30)


def current_files() -> set[str]:
    return set(git("ls-files", "-z").decode().rstrip("\0").split("\0"))


def read_at(ref: str, path: str) -> str | None:
    try:
        return subprocess.check_output(["git", "show", f"{ref}:{path}"], cwd=ROOT,
                                       stderr=subprocess.DEVNULL, timeout=30).decode()
    except (subprocess.CalledProcessError, UnicodeError):
        return None


def changed_contract(path: str, base: str, head: str) -> bool:
    old, new = read_at(base, path), read_at(head, path)
    if old is None or new is None:
        return True
    if path == "RELEASE_NOTES.md":
        # Version headings and the current identity line are machine inputs.
        def signature(text: str) -> tuple:
            lines = text.splitlines()
            return tuple(line for line in lines if line.startswith("# ")), tuple(lines[:3])
    elif path == "docs/CONFIGURATION.md":
        # Configuration prose is not an executable input; inventory keys are.
        def signature(text: str) -> tuple:
            begin = "## Complete `.env.example` key reference"
            end = "## Operational cautions"
            counts = (text.count(begin), text.count(end))
            if counts != (1, 1):
                return counts, ()
            before, after = text.split(begin, 1)
            if end in before:
                return counts, ("invalid-order",)
            inventory = after.split(end, 1)[0]
            return counts, tuple(sorted(re.findall(r"(?m)^\|\s*`([A-Z][A-Z0-9_]*)`\s*\|", inventory)))
    else:
        def signature(text: str) -> tuple:
            text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
            text = re.sub(r"^\s*//[^\n]*(?:\n|$)", "", text, flags=re.MULTILINE)
            return tuple(sorted(set(re.findall(r"""\benv\s*\(\s*['"]([A-Z][A-Z0-9_]*)['"]""", text))))
    return signature(old) != signature(new)


def validation_fingerprint(ref: str) -> str:
    """Bind proof to tracked inputs, excluding only non-executable prose.

    Keep configuration/release metadata and all shipped files (including public
    assets). A changed workflow, test, fixture, dependency or runtime byte
    therefore cannot reuse older proof. Exact publication remains separate.
    """
    digest = hashlib.sha256()
    for entry in git("ls-tree", "-r", "-z", ref).split(b"\0"):
        if not entry:
            continue
        _, path = entry.split(b"\t", 1)
        name = path.decode()
        if name == "README.md" or (
            matches(name, "docs/*.md", "docs/*.png", "docs/*.svg", "docs/*.jpg", "docs/*.webp")
            and name != "docs/CONFIGURATION.md"
        ):
            continue
        digest.update(entry + b"\0")
    return digest.hexdigest()


def ancestor(base: str, head: str) -> bool:
    return subprocess.run(["git", "merge-base", "--is-ancestor", base, head],
                          cwd=ROOT, timeout=15).returncode == 0


def api(endpoint: str):
    # GH_TOKEN is the runner's read-only Actions token. Never execute response
    # contents or trust an artifact name without validating its workflow/run.
    return json.loads(subprocess.check_output(["gh", "api", endpoint], cwd=ROOT, timeout=20))


def successful_proof(name: str, base: str, head_fingerprint: str, repository: str):
    artifacts = api(f"repos/{repository}/actions/artifacts?name={name}&per_page=100")["artifacts"]
    for artifact in artifacts:
        if artifact.get("expired") or artifact.get("name") != name:
            continue
        run_id = (artifact.get("workflow_run") or {}).get("id")
        if not isinstance(run_id, int):
            continue
        run = api(f"repos/{repository}/actions/runs/{run_id}")
        if (run.get("path") != ".github/workflows/ci.yml" or
                run.get("event") != "pull_request" or run.get("status") != "completed" or
                run.get("conclusion") != "success" or
                (run.get("head_repository") or {}).get("full_name") != repository):
            continue
        sha = run.get("head_sha", "")
        if not re.fullmatch(r"[0-9a-f]{40}", sha):
            continue
        try:
            git("cat-file", "-e", f"{sha}^{{commit}}")
        except subprocess.CalledProcessError:
            # Squash merges can remove the source branch from the checkout.
            git("fetch", "--no-tags", "origin", sha)
        if ancestor(base, sha) and validation_fingerprint(sha) == head_fingerprint:
            return run_id
    return None


def apply_evidence(plan, base: str, head: str, event: str, pr_head: str, repository: str):
    """Return a new empty plan only for proven identical validation inputs.

    A PR distributing an RC must still enforce exact-HEAD candidate artifact
    identity. Publish a reusable marker only for a real non-draft PR where its
    actual merge checkout and source head have the same validation inputs.
    Do not create a marker from reused proof (no unbounded reuse chains).
    """
    output = plan.output()
    if event not in ("pull_request", "push") or not (
        output["php"] or output["database"] or any(output[flag] for flag in LANES)
    ):
        return plan, ""
    try:
        base_fingerprint = validation_fingerprint(base)
        head_fingerprint = validation_fingerprint(head)
        name = f"ci-inputs-v1-{base_fingerprint}-{head_fingerprint}"
        version = read_at(head, "VERSION") if output["package"] and event == "pull_request" else None
        # Stable package validation can be reused, but an RC distribution
        # requires its own exact-HEAD artifact identity.
        exact_candidate = event == "pull_request" and output["package"] and (
            version is None or "-rc." in version)
        if not exact_candidate:
            run = successful_proof(name, base, head_fingerprint, repository)
            if run:
                print(f"Reusing successful PR validation {repository}/actions/runs/{run} for identical inputs.")
                return Plan(plan.files), ""
        if (event == "pull_request" and pr_head and ancestor(base, pr_head) and
                validation_fingerprint(pr_head) == head_fingerprint):
            return plan, name
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"::notice::Prior proof unavailable; executing affected validation ({error}).")
    return plan, ""


class Plan:
    def __init__(self, files: set[str]):
        self.files = files
        self.tests = set()
        self.lint = set()
        self.database = set()
        self.flags = set()

    def select(self, *patterns: str):
        self.tests.update(path for path in self.files
                          if path.endswith("Test.php") and matches(path, *patterns))

    def app(self, *patterns: str):
        self.select(*patterns)
        self.flags.add("analyse")

    def broad(self):
        self.app("tests/Unit/*", "tests/Feature/*")
        self.database.update(DB_GROUPS)
        self.flags.update(("ssh_job", "reverse_e2e", "relay", "browser"))

    def full(self):
        self.broad()
        self.flags.update(LANES)
        self.lint.update(path for path in self.files if matches(
            path, "app/*.php", "bootstrap/*.php", "config/*.php", "database/*.php",
            "routes/*.php", "tests/*.php", "public/*.php"))

    def direct_test_references(self, path: str):
        # Explicit domain scopes cover indirect interactions. Add tests with
        # direct class references even when they live outside that domain.
        if not matches(path, "app/*.php"):
            return
        name = Path(path).stem
        pattern = re.compile(r"\b" + re.escape(name) + r"\b")
        for test in self.files:
            if test.startswith(("tests/Unit/", "tests/Feature/")) and test.endswith("Test.php"):
                if pattern.search((ROOT / test).read_text()):
                    self.tests.add(test)
                    if test == SYSTEMD_TEST:
                        self.flags.add("ssh_job")

    def add(self, path: str, *, contract_changed=True, status="M", previous=None):
        self.direct_test_references(path)
        # The installed official-provider matrix is much heavier than
        # isolated adapter/transport tests. Its original outbound MCP
        # contracts plus shared cross-provider admission/edge changes own it.
        if matches(path, "app/Infrastructure/Mcp/OutboundMcp*.php",
                   "app/Infrastructure/Mcp/RequestOnlyMcpClient.php",
                   "app/Infrastructure/Connectors/WpAiBridge/WpAiBridgeMcpClient.php",
                   "app/Application/Targets/TargetOperationGate.php",
                   "app/Application/Access/AccessControl.php",
                   "app/Http/Middleware/RequireMcpAccessToken.php",
                   "app/Providers/AppServiceProvider.php", "routes/*",
                   "composer.json", "composer.lock", "bootstrap/*", "database/*"):
            self.flags.add("installed")
        if status in ("A", "D", "T") and path.startswith("public/"):
            self.flags.add("package")
        if path in (".env.example", "app/Support/SimpleWebInstaller.php") or (matches(path, "app/*", "config/*", "bootstrap/*", "routes/*", "database/*") and contract_changed):
            self.flags.add("configuration")
        if path in self.files and path.endswith(".php") and matches(
            path, "app/*", "bootstrap/*", "config/*", "database/*", "routes/*", "tests/*", "public/*"
        ):
            self.lint.add(path)
        if path == "RELEASE_NOTES.md":
            if contract_changed:
                self.flags.add("release_metadata")
            return
        if path == "docs/CONFIGURATION.md":
            if contract_changed:
                self.flags.add("configuration")
            return
        if matches(path, "*.md", ".gitignore", ".gitattributes", "achworks.yaml", "docs/*.png", "docs/*.svg", "docs/*.jpg", "docs/*.webp"):
            return
        if matches(path, ".github/workflows/ci.yml", "bin/ci-scope.py"):
            self.full()
        elif matches(path, "tests/Support/test-ci-scope.py"):
            self.flags.add("scope_test")
        elif matches(path, "bin/check-commit-attribution.sh", "tests/Support/test-commit-attribution.sh",
                     ".github/workflows/commit-attribution.yml"):
            self.flags.add("attribution_test")
        elif matches(path, "VERSION", "bin/released-baselines.txt", "bin/validate-version.sh",
                     "bin/test-version-policy.sh", "bin/check-candidate-artifact-reuse.sh",
                     "bin/test-released-baseline-parity.py", "bin/test_released_baseline_parity.py",
                     "bin/render-github-release-notes.sh", "bin/test-github-release-notes.sh"):
            self.flags.add("release_metadata")
            if matches(path, "VERSION", "bin/released-baselines.txt", "bin/validate-version.sh",
                       "bin/check-candidate-artifact-reuse.sh"):
                self.flags.add("package")
        elif matches(path, "LICENSE", "NOTICE", "bin/test_project_license.py"):
            self.flags.add("license")
            if path in ("LICENSE", "NOTICE"):
                self.flags.add("package")
        elif matches(path, ".github/workflows/release-package.yml", "bin/release_publication_guard.py",
                     "bin/test_release_publication_guard.py"):
            self.flags.update(("publication", "release_metadata", "package"))
        elif matches(path, ".github/workflows/update-package.yml", "bin/build-*-package.sh",
                     "bin/verify-*-package.sh", "bin/prune-production-vendor.php",
                     "bin/mcp-gateway-web-*", "bin/update-managed-public-paths.txt",
                     "bin/test-update-*", "bin/test-updater-*", "bin/test-v3-*",
                     "tests/Support/populated-migration-fixture.php"):
            self.flags.update(("package", "updater"))
            if path == "bin/mcp-gateway-web-recovery.php":
                self.flags.add("configuration")
        elif matches(path, "bin/test-configuration-docs.py", ".github/workflows/configuration-reference.yml"):
            self.flags.add("configuration")
        elif matches(path, ".github/workflows/documentation-contracts.yml"):
            # The removed prose-only test lane has no runtime property.
            self.flags.add("scope_test")
        elif matches(path, ".github/workflows/wp-ai-bridge-contract.yml",
                     "bin/check-wp-ai-bridge-contract.sh", "tests/Contract/*"):
            self.flags.add("bridge")
        elif matches(path, ".github/workflows/installed-mixed-acceptance.yml",
                     "tests/Support/installed-mixed/*"):
            self.flags.add("installed")
        elif matches(path, ".github/workflows/admin-authorization-browser.yml",
                     "bin/check-admin-external-authorization-browser.sh",
                     "tests/Browser/*", "tests/Support/*browser*",
                     "tests/Support/admin_feedback_http_concurrency.py",
                     "tests/Support/external_authorization_concurrency.py"):
            self.flags.add("browser")
        elif path == ".github/workflows/database-concurrency.yml":
            self.database.update(DB_GROUPS)
        elif path == ".github/workflows/upstream-oauth-compatibility.yml":
            self.flags.add("upstream")
        elif matches(path, "tests/Support/managed-reverse-host-ci-fixture.sh"):
            self.flags.add("reverse_host")
        elif matches(path, "tests/Support/managed-reverse-e2e*"):
            self.flags.add("reverse_e2e")
        elif matches(path, "tests/Support/connection-relay-systemd-fixture.sh"):
            self.flags.add("relay")
        elif matches(path, "tests/Support/ssh-job-ci-fixture.sh"):
            self.flags.add("ssh_job")
        elif matches(path, "tests/Unit/*Test.php", "tests/Feature/*Test.php"):
            if path == SYSTEMD_TEST:
                self.flags.add("ssh_job")
            elif path in self.files:
                self.tests.add(path)
            else:
                self.select(path.rsplit("/", 1)[0] + "/*")
                if not any(matches(test, path.rsplit("/", 1)[0] + "/*") for test in self.tests):
                    self.select("tests/Unit/*", "tests/Feature/*")
            # A modified database group must still run against MariaDB.
            for group in DB_GROUPS:
                if group in (previous or "") or (path in self.files and group in (ROOT / path).read_text()):
                    self.database.add(group)
        elif matches(path, "tests/Support/ssh-fixture.sh", "tests/Support/sftp-hostile-fixture.py"):
            self.select(*SSH_FIXTURE_TESTS)
            self.flags.update(("ssh_job", "relay", "reverse_e2e"))
        elif matches(path, "tests/*", "phpunit.xml", ".env.testing"):
            self.select("tests/Unit/*", "tests/Feature/*")
            self.database.update(DB_GROUPS)
            # Unknown/shared PHP test infrastructure can also change the real
            # systemd class executed outside the ordinary PHPUnit invocation.
            self.flags.add("ssh_job")
        elif matches(path, "public/css/*", "public/js/*"):
            # These two PHP presentation classes actually inspect asset
            # contracts; Chromium covers the executed styles/scripts.
            self.select("tests/Feature/Admin/AdminShellPresentationTest.php",
                        "tests/Feature/Admin/AdminUiPresentationTest.php")
            self.flags.add("browser")
        elif matches(path, "resources/views/admin/*"):
            self.select(*ADMIN_PRESENTATION)
            self.flags.add("browser")
            # Actual SSH file picker markup shares this view.
            if matches(path, "resources/views/admin/targets/*"):
                self.select("tests/Feature/Admin/SshBrowserFileTest.php")
        elif matches(path, "resources/views/oauth/*"):
            self.select("tests/Feature/OAuth/*", "tests/Feature/Admin/AdminLoginLandingTest.php",
                        "tests/Feature/Admin/AdminAuthenticationTest.php")
            self.flags.add("browser")
        elif matches(path, "app/Application/Admin/*Presenter.php", "app/Application/Admin/ArvanApiTargetFormCopy.php",
                     "app/Application/Admin/AdminNavigation.php", "app/Application/Admin/AdminLoginDestination.php"):
            self.app(*ADMIN_PRESENTATION)
            self.flags.add("browser")
        elif matches(path, "app/Application/Targets/Ssh*", "app/Infrastructure/Connectors/SshDirect/*",
                     "app/Application/Mcp/Ssh*", "app/Infrastructure/Mcp/Ssh*",
                     "app/Application/Files/SshWholeFileTransfer.php", "app/Http/Controllers/Mcp/SshWholeFileController.php",
                     "app/Infrastructure/Connectors/Relay/*", "app/Application/Targets/ConnectionRelayAdministration.php",
                     "config/ssh.php", "bin/managed-reverse-*"):
            self.app(*SSH_TESTS)
            self.database.update(("database-concurrency", "database-access", "database-inventory"))
            if matches(path, "*SshJob*", "*SshCommand*", "*SshVerifiedTransport*", "*SshConnection*",
                       "*SshTarget*", "*ConnectionRelay*", "*/Relay/*", "config/ssh.php"):
                self.flags.add("ssh_job")
            if matches(path, "*ConnectionRelay*", "*/Relay/*", "*SshVerifiedTransport*", "config/ssh.php"):
                self.flags.add("relay")
            if matches(path, "*Reverse*", "bin/managed-reverse-*", "config/ssh.php", "*SshVerifiedTransport*"):
                self.flags.update(("reverse_e2e", "browser"))
            if path == "bin/managed-reverse-gateway.sh":
                self.flags.add("reverse_host")
            if path.startswith("bin/managed-reverse-") or path == "config/ssh.php":
                self.flags.add("package")
        elif matches(path, "app/Infrastructure/Connectors/WpAiBridge/*", "app/Application/Targets/WpAiBridge*",
                     "app/Application/Targets/Wordpress*", "app/Application/Mcp/Wordpress*",
                     "app/Infrastructure/Mcp/Wordpress*", "app/Console/Commands/MaintainWordpressTargetCredentials.php",
                     "app/Http/Controllers/OAuth/TargetOAuthCallbackController.php", "config/bridge.php"):
            self.app(*WP_TESTS)
            self.database.update(("database-concurrency", "database-access", "database-inventory"))
            self.flags.add("browser")
        elif matches(path, "app/Infrastructure/Connectors/ArvanCloud/*", "app/Application/Targets/ArvanApiOperations.php",
                     "app/Infrastructure/Mcp/ArvanMcpToolRegistrar.php", "app/Infrastructure/Http/Api/*"):
            self.app("tests/Feature/ArvanCloud/*", "tests/Feature/Admin/Arvan*",
                     "tests/Feature/Admin/AdminUiPresentationTest.php", "tests/Feature/Admin/TargetFieldAccessibilityTest.php",
                     "tests/Feature/Admin/TargetManagementAdminTest.php", "tests/Feature/Batch/TargetBatchCoreTest.php",
                     "tests/Feature/Security/AccessControlTest.php", "tests/Feature/Targets/TargetInventoryTest.php",
                     "tests/Unit/TargetConnectorRegistryTest.php", "tests/Unit/OpenApiOperationCatalogTest.php")
            self.database.update(("database-inventory", "database-access"))
        elif matches(path, "app/Infrastructure/OAuth/ChatGptClientMetadata.php",
                     "app/Console/Commands/CheckOAuthClientCompatibility.php"):
            self.app("tests/Feature/OAuth/*", "tests/Unit/Infrastructure/OAuth/*")
            self.database.add("database-concurrency")
            self.flags.add("upstream")
        elif matches(path, "app/Infrastructure/Activity/*", "app/Console/Commands/PruneActivity.php",
                     "app/Support/OperationDiagnostics.php", "app/Support/DiagnosticRedactor.php",
                     "app/Support/CorrelationId.php", "app/Support/BoundedLogDefaults.php",
                     "app/Http/Middleware/EnsureCorrelationId.php"):
            self.app("tests/Unit/Support/RoutineActivityBudgetTest.php", "tests/Feature/Security/Activity*",
                     "tests/Feature/Security/OperationDiagnostics*", "tests/Feature/Security/ObservedErrorFidelityTest.php",
                     "tests/Feature/Security/RateLimitObservabilityTest.php", "tests/Feature/Admin/AdminActionFeedbackTest.php",
                     "tests/Feature/Mcp/BootstrapMcpHttpIntegrationTest.php", "tests/Feature/OAuth/OAuthTokenObservabilityTest.php")
            self.database.add("database-activity")
        elif matches(path, "app/Infrastructure/Mcp/OutboundMcp*.php", "app/Infrastructure/Mcp/RequestOnlyMcpClient.php"):
            self.app(*WP_TESTS)
            self.database.update(("database-concurrency", "database-access"))
        elif path == "app/Support/OperationTiming.php":
            self.app("tests/Unit/Support/OperationTimingTest.php", "tests/Feature/Security/OperationDiagnostics*",
                     "tests/Feature/Sites/SafeHttpClientTest.php", "tests/Unit/Infrastructure/Mcp/*",
                     "tests/Feature/Mcp/Wordpress*", "tests/Feature/Targets/WpAiBridge*")
        elif path == "app/Application/Admin/TargetDashboardOverview.php":
            self.app("tests/Feature/Admin/AdminDashboardOverviewTest.php", "tests/Feature/Admin/AdminUiPresentationTest.php",
                     "tests/Feature/ArvanCloud/ArvanApiConnectorTest.php", "tests/Feature/Targets/WpAiBridgeTargetConnectionTest.php")
            self.database.add("database-inventory")
        elif matches(path, "app/Infrastructure/OAuth/*", "app/Http/Controllers/OAuth/*", "config/oauth.php",
                     "app/Console/Commands/CheckOAuthClientCompatibility.php"):
            self.app(*OAUTH_TESTS)
            self.database.update(("database-concurrency", "database-access"))
            self.flags.add("browser")
            if matches(path, "app/Http/Controllers/OAuth/*", "*OAuthClientAuthenticator.php",
                       "*PrivateKeyJwtClientAuthenticator.php", "config/oauth.php"):
                self.flags.add("installed")
            if matches(path, "*ChatGptClientMetadata.php", "*PrivateKeyJwtClientAuthenticator.php",
                       "*OAuthClientAuthenticator.php", "*CheckOAuthClientCompatibility.php", "config/oauth.php"):
                self.flags.add("upstream")
        elif matches(path, "composer.json", "composer.lock", "bootstrap/*", "config/*", ".env.example",
                     "database/*", "artisan", "public/index.php", "public/install.php", "public/.htaccess",
                     "app/Support/SimpleWebInstaller.php", "app/Support/EnvironmentRequirements.php",
                     "app/Console/Commands/GatewayEnvironmentCheck.php"):
            self.broad()
            self.flags.update(("package", "runtime_check"))
            if matches(path, "composer.json", "composer.lock"):
                self.flags.update(("composer", "license"))
        elif path == "phpstan.neon":
            self.flags.add("analyse")
        elif matches(path, "app/*", "routes/*"):
            self.broad()
        elif matches(path, "resources/*", "public/*.php"):
            self.broad()
            self.flags.add("package")
        elif matches(path, "public/*", "storage/*"):
            self.flags.add("package")
        else:
            # New/unmapped executable paths must be audited, not silently ignored.
            self.full()

    def output(self):
        # The actual systemd-only class executes in its dedicated job, not a
        # guaranteed skip in the ordinary OpenSSH/SQLite run.
        self.tests.discard(SYSTEMD_TEST)
        if any(matches(path, *SSH_FIXTURE_TESTS) for path in self.tests):
            self.flags.add("ssh_fixture")
        return {**{flag: flag in self.flags for flag in LANES},
                "php": bool(self.tests or self.lint or self.flags & {"analyse", "composer", "runtime_check"}),
                "tests": sorted(self.tests, key=lambda path: (not path.startswith("tests/Unit/"), path)), "lint": sorted(self.lint),
                "database": " ".join(group for group in DB_GROUPS if group in self.database)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--reuse-event", choices=("pull_request", "push"))
    parser.add_argument("--pr-head", default="")
    args = parser.parse_args()
    files = current_files()
    plan = Plan(files)
    if args.full:
        plan.full()
    else:
        try:
            # Exact tree diff, not GitHub's truncated changed-files path list.
            changed = git("diff", "--name-status", "-z", "--no-renames", args.base, args.head, "--")
            entries = changed.decode().rstrip("\0").split("\0") if changed else []
            if len(entries) % 2:
                raise ValueError("Malformed git diff")
            paths = list(zip(entries[::2], entries[1::2]))
            for status, path in paths:
                contract = changed_contract(path, args.base, args.head) if (
                    path in ("RELEASE_NOTES.md", "docs/CONFIGURATION.md") or
                    matches(path, "app/*", "config/*", "bootstrap/*", "routes/*", "database/*")) else True
                previous = read_at(args.base, path) if matches(path, "tests/*Test.php") and status != "A" else None
                plan.add(path, contract_changed=contract, status=status, previous=previous)
            print("Compared paths:", json.dumps(paths))
        except (subprocess.SubprocessError, UnicodeError, OSError, ValueError) as error:
            print(f"::warning::Exact comparison unavailable ({error}); selecting full validation.")
            plan.full()
    proof_name = ""
    if args.reuse_event and not args.full and os.environ.get("GITHUB_REPOSITORY"):
        plan, proof_name = apply_evidence(plan, args.base, args.head, args.reuse_event, args.pr_head,
                                          os.environ["GITHUB_REPOSITORY"])
    output = plan.output()
    output["proof_name"] = proof_name
    print(json.dumps(output, indent=2))
    if args.output:
        with args.output.open("a") as stream:
            for key, value in output.items():
                print(f"{key}={json.dumps(value, separators=(',', ':')) if not isinstance(value, str) else value}",
                      file=stream)

if __name__ == "__main__":
    main()
