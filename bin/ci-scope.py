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
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB_GROUPS = ("database-concurrency", "database-activity", "database-inventory", "database-access")
LANES = (
    "analyse", "composer", "runtime_check", "ssh_fixture", "ssh_job",
    "reverse_host", "reverse_e2e", "relay", "bridge", "installed",
    "package", "upstream", "configuration", "release_metadata", "license",
    "updater", "publication", "attribution_test", "scope_test", "browser",
)
BROWSER_CASES = (
    "handoff-race", "external-authorization", "admin-experience",
    "managed-reverse", "admin-target-ux", "admin-group-workflows",
    "admin-user-state", "feedback-race",
)
# These helpers have only PHPUnit consumers in the tracked tree. New shared
# fixtures must not be assumed to have no shell/browser/installed consumers.
PHPUNIT_HELPERS = (
    "PrivatePhpTempSpoolInspector.php", "SftpAdmissionProbe.php",
    "admin_concurrent_login_request.php", "bounded_response_fixture.php",
    "chatgpt_file_capacity_race.php", "dcr_concurrent_authorization_request.php",
    "dcr_concurrent_registration_request.php", "oauth_concurrent_token_request.php",
    "relay_concurrent_binding.php", "ssh_job_concurrent_start.php",
    "ssh_job_dispatch_race.php", "wp_target_concurrent_action.php",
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


def contract_signature(path: str, text: str) -> tuple:
    if path == "RELEASE_NOTES.md":
        # Preserve version ordering/identity, not the wording of highlights.
        lines = text.splitlines()
        first = lines[0] if lines else ""
        headline = lines[2] if len(lines) > 2 else ""
        version = first.removeprefix("# MCP Gateway v")
        valid = (headline == f"**Source candidate `{version}` — NOT PUBLISHED.**"
                 if "-rc." in version else
                 headline.startswith(f"**Stable v{version}") and "source candidate" not in headline)
        return (tuple(line for line in lines if line.startswith("# ")), first, valid)
    if path == "docs/CONFIGURATION.md":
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
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = re.sub(r"^\s*//[^\n]*(?:\n|$)", "", text, flags=re.MULTILINE)
    return tuple(sorted(set(re.findall(r"""\benv\s*\(\s*['"]([A-Z][A-Z0-9_]*)['"]""", text))))


def changed_contract(path: str, base: str, head: str) -> bool:
    old, new = read_at(base, path), read_at(head, path)
    if old is None or new is None:
        return True
    return contract_signature(path, old) != contract_signature(path, new)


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
        if name in ("docs/CONFIGURATION.md", "RELEASE_NOTES.md"):
            source = read_at(ref, name)
            if source is not None:
                # Only machine-owned metadata participates in validation
                # reuse; exact publication still verifies complete notes.
                digest.update(path + b"\0" + json.dumps(contract_signature(name, source)).encode() + b"\0")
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


def plan_digest(output: dict) -> str:
    return hashlib.sha256(json.dumps(output, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def required_job_steps(output: dict) -> dict[str, set[str]]:
    required = {"plan": {"Select affected validation lanes"}}
    metadata = {
        "configuration": "Validate environment contract",
        "release_metadata": "Validate release identity and rolling baseline policy",
        "license": "Validate project license",
        "publication": "Validate release publication guards",
        "attribution_test": "Validate changed attribution guard",
        "scope_test": "Validate affected-test routing",
    }
    steps = {name for key, name in metadata.items() if output[key]}
    if steps:
        required["metadata"] = steps
    if output["php"]:
        steps = {name for key, name in {
            "ssh_fixture": "Prepare isolated OpenSSH transport fixture",
            "composer": "Validate Composer metadata and audit changed dependencies",
            "lint": "Check affected PHP style",
            "analyse": "Run static analysis for changed application contracts",
            "tests": "Run selected application tests once",
            "runtime_check": "Generate ephemeral keys and validate runtime requirements",
        }.items() if output[key]}
        required["quality"] = steps
    if output["ssh_job"] or output["relay"]:
        required["ssh-job-real-systemd"] = {
            name for key, name in {
                "ssh_job": "Real agentless systemd Job and unsupported-host acceptance",
                "relay": "Real two-command Connection Relay systemd and foreign-listener acceptance",
            }.items() if output[key]
        }
    for key, job in {
        "updater": "updater-guards",
        "reverse_host": "managed-reverse-host-openssh",
        "reverse_e2e": "managed-reverse-single-command-e2e",
        "database": "database / database-concurrency",
        "browser": "admin-browser / actual-chromium",
        "bridge": "bridge-contract / exact-bridge-contract",
        "package": "update-package / upgrade-from-released-baselines",
        "upstream": "upstream-oauth / chatgpt-cimd",
    }.items():
        if output[key]:
            required[job] = set()
    if output["database"]:
        required["database / database-concurrency"] = {"Run exactly selected MariaDB group cases"}
    if output["browser"]:
        required["admin-browser / actual-chromium"] = {"Verify real Chromium Admin experience, authorization and CSP restrictions"}
    if output["installed"]:
        for adapter in ("0.6.1", "0.7.2"):
            required[f"installed-mixed / installed-mixed ({adapter}, 0)"] = set()
    return required


def successful_jobs(jobs: list[dict], output: dict) -> bool:
    by_name = {job["name"]: job for job in jobs}
    for name, steps in required_job_steps(output).items():
        job = by_name.get(name, {})
        if job.get("conclusion") != "success":
            return False
        passed = {step["name"] for step in job.get("steps", []) if step.get("conclusion") == "success"}
        if not steps <= passed:
            return False
    return True


def load_proof(repository: str, run_id: int, name: str) -> dict:
    with tempfile.TemporaryDirectory(prefix="gateway-ci-proof-") as directory:
        subprocess.run(["gh", "run", "download", str(run_id), "--repo", repository,
                        "--name", name, "--dir", directory], cwd=ROOT, check=True, timeout=15)
        return json.loads((Path(directory) / "ci-inputs.json").read_text())


def successful_proof(name: str, base: str, head_fingerprint: str, repository: str, output: dict):
    # Proof retrieval is an optimization, never a prerequisite for testing.
    # Avoid spending the whole planning job on old/unavailable artifact lookups.
    deadline = time.monotonic() + 45
    artifacts = api(f"repos/{repository}/actions/artifacts?name={name}&per_page=100")["artifacts"]
    for artifact in artifacts:
        if time.monotonic() >= deadline:
            break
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
        attempt = run.get("run_attempt")
        if not re.fullmatch(r"[0-9a-f]{40}", sha) or not isinstance(attempt, int):
            continue
        try:
            proof = load_proof(repository, run_id, name)
            if any(proof.get(key) != value for key, value in {
                "schema": 2, "repository": repository, "run_id": run_id,
                "attempt": attempt, "source": sha, "candidate": head_fingerprint,
                "base": validation_fingerprint(base), "plan": plan_digest(output),
            }.items()):
                continue
            recorded_base = proof.get("base_sha", "")
            if not re.fullmatch(r"[0-9a-f]{40}", recorded_base):
                continue
            if validation_fingerprint(recorded_base) != proof["base"]:
                continue
            try:
                git("cat-file", "-e", f"{sha}^{{commit}}")
            except subprocess.CalledProcessError:
                git("fetch", "--no-tags", "origin", sha)
            if not ancestor(recorded_base, sha) or validation_fingerprint(sha) != head_fingerprint:
                continue
            jobs = api(f"repos/{repository}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
            if jobs.get("total_count", 0) == len(jobs["jobs"]) and successful_jobs(jobs["jobs"], output):
                return run_id
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            continue
    return None


def apply_evidence(plan, base: str, head: str, event: str, pr_head: str, repository: str):
    """Reuse only complete, identical effective input and selection proof.

    RC candidate artifact distribution and manual full qualification retain
    their own exact identity. A reused run never publishes another marker.
    """
    output = plan.output()
    if event not in ("pull_request", "push") or not (
        output["php"] or output["database"] or any(output[flag] for flag in LANES)
    ):
        return plan, ""
    try:
        base_fingerprint = validation_fingerprint(base)
        head_fingerprint = validation_fingerprint(head)
        selection = plan_digest(output)
        name = "ci-inputs-v2-" + hashlib.sha256(
            (base_fingerprint + head_fingerprint + selection).encode()
        ).hexdigest()
        version = read_at(head, "VERSION") if output["package"] and event == "pull_request" else None
        exact_candidate = event == "pull_request" and output["package"] and (
            version is None or "-rc." in version)
        if not exact_candidate:
            run = successful_proof(name, base, head_fingerprint, repository, output)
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
        self.database = set()  # groups requiring the entire group
        self.browser_cases = set()
        self.flags = set()
        self.test_sources = {
            path: (ROOT / path).read_text(encoding="utf-8")
            for path in files
            if matches(path, "tests/Unit/*Test.php", "tests/Feature/*Test.php")
            and (ROOT / path).is_file()
        }

    def browser(self, *cases: str):
        self.flags.add("browser")
        self.browser_cases.update(cases or BROWSER_CASES)

    def support_consumers(self, path: str) -> bool:
        # A per-test executable or support class is owned by its explicit
        # consumers. Unknown or indirectly shared helpers retain broad proof.
        filename = Path(path).name
        stem = Path(path).stem
        consumers = {
            test for test, source in self.test_sources.items()
            if filename in source or (
                path.endswith(".php") and re.search(r"\b" + re.escape(stem) + r"\b", source)
            )
        }
        if consumers:
            self.tests.update(consumers)
            if SYSTEMD_TEST in consumers:
                self.flags.add("ssh_job")
        return bool(consumers)

    def select(self, *patterns: str):
        self.tests.update(path for path in self.files
                          if path.endswith("Test.php") and matches(path, *patterns))

    def app(self, *patterns: str):
        self.select(*patterns)
        self.flags.add("analyse")

    def broad(self):
        self.app("tests/Unit/*", "tests/Feature/*")
        self.database.update(DB_GROUPS)
        self.flags.update(("ssh_job", "reverse_e2e", "relay"))
        self.browser()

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
        for test, source in self.test_sources.items():
            if pattern.search(source):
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
        if path == ".gitattributes":
            # Archive/export behavior is package-owned, not a docs edit.
            self.flags.add("package")
            return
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
        if path == ".github/workflows/ci.yml":
            self.full()
        elif matches(path, "bin/ci-scope.py", "tests/Support/test-ci-scope.py"):
            # Mapping changes qualify the selector, not the product whose
            # executable inputs are unchanged. Workflow wiring changes and
            # explicit full qualification still exercise the actual lanes.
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
            case = {
                "external_authorization_concurrency.py": "handoff-race",
                "admin_feedback_http_concurrency.py": "feedback-race",
            }.get(Path(path).name, Path(path).stem)
            self.browser(case) if case in BROWSER_CASES else self.browser()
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
            # Group removal/renaming must not accidentally eliminate the old
            # group's coverage. Otherwise output() derives exact DB consumers.
            current = self.test_sources.get(path, "")
            for group in DB_GROUPS:
                if group in (previous or "") and group not in current:
                    self.database.add(group)
        elif path == "tests/Support/ssh-fixture.sh":
            self.select(*SSH_FIXTURE_TESTS)
            self.flags.update(("ssh_job", "relay", "reverse_e2e"))
        elif path == "tests/Support/sftp-hostile-fixture.py":
            self.select("tests/Feature/Targets/SshFileFixtureTest.php")
        elif path in ("tests/Support/" + name for name in PHPUNIT_HELPERS) and self.support_consumers(path):
            pass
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
            # All visual scenarios share CSS/JS; HTTP-only races do not.
            self.browser(*(case for case in BROWSER_CASES if not case.endswith("-race")))
        elif matches(path, "resources/views/admin/*"):
            self.select(*ADMIN_PRESENTATION)
            # Keep shared partial/layout changes broad within presentation.
            # User/group/target pages have their own actual browser contracts.
            if matches(path, "resources/views/admin/users/*"):
                self.browser("admin-user-state", "admin-experience")
            elif matches(path, "resources/views/admin/target-groups/*"):
                self.browser("admin-group-workflows", "admin-experience")
            elif matches(path, "resources/views/admin/targets/*"):
                self.browser("admin-target-ux", "external-authorization", "admin-experience", "managed-reverse")
                self.select("tests/Feature/Admin/SshBrowserFileTest.php")
            else:
                self.browser()
        elif matches(path, "resources/views/oauth/*"):
            self.select("tests/Feature/OAuth/*", "tests/Feature/Admin/AdminLoginLandingTest.php",
                        "tests/Feature/Admin/AdminAuthenticationTest.php")
            self.browser()
        elif matches(path, "app/Application/Admin/*Presenter.php", "app/Application/Admin/ArvanApiTargetFormCopy.php",
                     "app/Application/Admin/AdminNavigation.php", "app/Application/Admin/AdminLoginDestination.php"):
            self.app(*ADMIN_PRESENTATION)
            self.browser()
        elif matches(path, "app/Application/Batch/*", "app/Application/Mcp/TargetBatchMcpToolHandlers.php",
                     "app/Infrastructure/Mcp/TargetBatchMcpToolRegistrar.php",
                     "app/Http/Controllers/Admin/TargetBatchController.php", "app/Console/Commands/ProcessTargetBatch.php"):
            self.app("tests/Feature/Batch/*", "tests/Feature/Mcp/TargetInventoryMcpTest.php",
                     "tests/Feature/OAuth/ChatGptOAuthFlowTest.php",
                     "tests/Feature/Security/AccessControlTest.php",
                     "tests/Feature/Security/OperationDiagnostics*",
                     "tests/Feature/Admin/AccessBatchAdminTest.php")
        elif matches(path, "app/Application/Files/ChatGptFile*.php", "app/Application/Files/VerifiedTransferSpool.php",
                     "app/Application/Files/TargetTransferCapabilities.php",
                     "app/Application/Mcp/ChatGptFileToolAvailability.php",
                     "app/Application/Mcp/*FileInputMcpToolHandlers.php",
                     "app/Infrastructure/Mcp/FileTransferMcpToolRegistrar.php"):
            self.app("tests/Feature/Mcp/ChatGptFile*", "tests/Feature/Mcp/TargetTransferCapabilitiesTest.php",
                     "tests/Feature/Mcp/WordpressTargetMcp*",
                     "tests/Feature/Targets/SshFileFixtureTest.php",
                     "tests/Feature/Targets/SshWholeFileAdmissionTest.php",
                     "tests/Feature/Sites/SafeHttpClientTest.php",
                     "tests/Unit/ChatGptFileIngressInputValidationTest.php",
                     "tests/Unit/VerifiedTransferSpoolTest.php")
            # The installed end-to-end private transfer contract consumes
            # ingress, verified spools and the shared availability surface.
            self.flags.add("installed")
        elif path == "app/Infrastructure/Connectors/SshDirect/SftpDirectoryPaginator.php":
            # The only application caller is SshFileRuntime::list. Preserve
            # real pagination + both MCP/Admin entrypoints, not Job, OAuth,
            # provider-wide or unrelated DB concurrency work.
            self.app("tests/Feature/Targets/SshFileFixtureTest.php",
                     "tests/Feature/Mcp/SshFileMcpTest.php",
                     "tests/Feature/Admin/SshBrowserFileTest.php")
        elif matches(path, "app/Application/Targets/Ssh*", "app/Infrastructure/Connectors/SshDirect/*",
                     "app/Application/Mcp/Ssh*", "app/Infrastructure/Mcp/Ssh*",
                     "app/Application/Files/SshWholeFileTransfer.php", "app/Http/Controllers/Mcp/SshWholeFileController.php",
                     "app/Infrastructure/Connectors/Relay/*", "app/Application/Targets/ConnectionRelayAdministration.php",
                     "config/ssh.php", "bin/managed-reverse-*"):
            self.app(*SSH_TESTS)
            if matches(path, "*SshJob*", "*SshCommand*", "*SshVerifiedTransport*", "*SshConnection*",
                       "*SshTarget*", "*ConnectionRelay*", "*/Relay/*", "config/ssh.php"):
                self.flags.add("ssh_job")
            if matches(path, "*ConnectionRelay*", "*/Relay/*", "*SshVerifiedTransport*", "config/ssh.php"):
                self.flags.add("relay")
            if matches(path, "*Reverse*", "bin/managed-reverse-*", "config/ssh.php", "*SshVerifiedTransport*"):
                self.flags.add("reverse_e2e")
                self.browser()
            if path == "bin/managed-reverse-gateway.sh":
                self.flags.add("reverse_host")
            if path.startswith("bin/managed-reverse-") or path == "config/ssh.php":
                self.flags.add("package")
        elif matches(path, "app/Infrastructure/Connectors/WpAiBridge/*", "app/Application/Targets/WpAiBridge*",
                     "app/Application/Targets/Wordpress*", "app/Application/Mcp/Wordpress*",
                     "app/Infrastructure/Mcp/Wordpress*", "app/Console/Commands/MaintainWordpressTargetCredentials.php",
                     "app/Http/Controllers/OAuth/TargetOAuthCallbackController.php", "config/bridge.php"):
            self.app(*WP_TESTS)
            self.browser()
        elif matches(path, "app/Infrastructure/Connectors/ArvanCloud/*", "app/Application/Targets/ArvanApiOperations.php",
                     "app/Infrastructure/Mcp/ArvanMcpToolRegistrar.php", "app/Infrastructure/Http/Api/*"):
            self.app("tests/Feature/ArvanCloud/*", "tests/Feature/Admin/Arvan*",
                     "tests/Feature/Admin/AdminUiPresentationTest.php", "tests/Feature/Admin/TargetFieldAccessibilityTest.php",
                     "tests/Feature/Admin/TargetManagementAdminTest.php", "tests/Feature/Batch/TargetBatchCoreTest.php",
                     "tests/Feature/Security/AccessControlTest.php", "tests/Feature/Targets/TargetInventoryTest.php",
                     "tests/Unit/TargetConnectorRegistryTest.php", "tests/Unit/OpenApiOperationCatalogTest.php")
            self.select("tests/Feature/Targets/TargetInventoryDatabaseTest.php",
                        "tests/Feature/Targets/TargetGroupInventoryTest.php")
        elif matches(path, "app/Infrastructure/OAuth/ChatGptClientMetadata.php",
                     "app/Console/Commands/CheckOAuthClientCompatibility.php"):
            self.app("tests/Feature/OAuth/ChatGptOAuthFlowTest.php",
                     "tests/Feature/OAuth/ClientProfileIsolationTest.php",
                     "tests/Feature/OAuth/OAuthClientCompatibilityCommandTest.php",
                     "tests/Unit/Infrastructure/OAuth/*")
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
            self.browser()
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
        if SYSTEMD_TEST in self.tests:
            self.flags.add("ssh_job")
        self.tests.discard(SYSTEMD_TEST)
        if any(matches(path, *SSH_FIXTURE_TESTS) for path in self.tests):
            self.flags.add("ssh_fixture")
        database_plan = {}
        for group in DB_GROUPS:
            if group in self.database:
                database_plan[group] = []
                continue
            pattern = re.compile(r"Group\s*\(\s*['\"]" + re.escape(group) + r"['\"]\s*\)")
            paths = sorted(path for path in self.tests if pattern.search(self.test_sources.get(path, "")))
            if paths:
                database_plan[group] = paths
        # MariaDB-only classes declare their real environment. Do not launch
        # guaranteed skips on SQLite; mixed/portable classes stay in both
        # relevant environments. Preserve this as a derived view so repeated
        # output()/evidence inspection cannot lose the selected DB cases.
        db_only = {path for path in self.tests
                   if re.search(r"(?m)^#\[Group\('mariadb-only'\)\]", self.test_sources.get(path, ""))
                   and any(not files or path in files for group, files in database_plan.items()
                           if group in self.test_sources.get(path, ""))}
        ordinary = self.tests - db_only
        return {**{flag: flag in self.flags for flag in LANES},
                "php": bool(ordinary or self.lint or self.flags & {"analyse", "composer", "runtime_check"}),
                "tests": sorted(ordinary, key=lambda path: (not path.startswith("tests/Unit/"), path)),
                "lint": sorted(self.lint),
                "database": " ".join(database_plan),
                "database_plan": database_plan,
                "browser_cases": [case for case in BROWSER_CASES if case in self.browser_cases]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--full", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--reuse-event", choices=("pull_request", "push"))
    parser.add_argument("--pr-head", default="")
    parser.add_argument("--proof-file", type=Path)
    args = parser.parse_args()
    files = current_files()
    plan = Plan(files)
    if git("rev-parse", args.head).strip() != git("rev-parse", "HEAD").strip():
        raise SystemExit("Check out the requested candidate before selecting its tests")
    if args.reuse_event == "pull_request":
        try:
            parents = git("rev-list", "--parents", "-n", "1", args.head).decode().split()
            if len(parents) != 3 or parents[2] != args.pr_head:
                raise ValueError("PR checkout does not match the effective merge")
            args.base = parents[1]
        except (OSError, ValueError, subprocess.SubprocessError):
            args.full = True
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
    if proof_name and args.proof_file:
        args.proof_file.write_text(json.dumps({
            "schema": 2, "repository": os.environ["GITHUB_REPOSITORY"],
            "run_id": int(os.environ["GITHUB_RUN_ID"]),
            "attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
            "base_sha": args.base, "source": args.pr_head,
            "base": validation_fingerprint(args.base),
            "candidate": validation_fingerprint(args.head),
            "plan": plan_digest(output),
        }, sort_keys=True) + "\n")
    output["proof_name"] = proof_name
    print(json.dumps(output, indent=2))
    if args.output:
        with args.output.open("a") as stream:
            for key, value in output.items():
                print(f"{key}={json.dumps(value, separators=(',', ':')) if not isinstance(value, str) else value}",
                      file=stream)

if __name__ == "__main__":
    main()
