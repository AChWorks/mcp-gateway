#!/usr/bin/env python3
"""Route exact Git tree changes to the smallest owned validation lanes.

The scopes are intentionally coarse where application services share authority
or persistence. Unclassified runtime/support changes expand to the full
application scope; a missing comparison is never interpreted as docs-only.
"""
from __future__ import annotations

import argparse
import difflib
import fnmatch
import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG_SOURCE_CONTRACT = runpy.run_path(str(ROOT / "bin/test-configuration-docs.py"))["source_contract"]
DB_GROUPS = ("database-concurrency", "database-activity", "database-inventory", "database-access")
LANES = (
    "analyse", "composer", "runtime_check", "ssh_fixture", "ssh_job",
    "reverse_host", "reverse_e2e", "relay", "bridge", "installed",
    "package", "upstream", "configuration", "release_metadata", "license",
    "updater", "publication", "attribution_test", "scope_test", "browser",
)
UPDATER_CASES = (
    "bin/test-update-state-guards.php", "bin/test-updater-recovery.php",
    "bin/test-updater-postflight.php", "bin/test-online-updater.php",
)
BROWSER_CASES = (
    "handoff-race", "external-authorization", "admin-experience",
    "managed-reverse", "admin-target-ux", "admin-group-workflows",
    "admin-user-state", "admin-personal-oauth", "admin-rest", "admin-discovery", "feedback-race",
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
    "tests/Feature/Admin/Ssh*", "tests/Feature/Admin/ConnectionRelay*", "tests/Feature/Admin/ImportedRelayTest.php",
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
# The public REST and MCP connectors share protocol primitives but own
# distinct end-to-end tests. Keep these owners explicit: a class-name grep
# alone cannot find consumers that exercise a Tool/Ability through its API.
MCP_CATALOG_TESTS = (
    "tests/Feature/Mcp/BootstrapMcpHttpIntegrationTest.php",
    "tests/Feature/Mcp/CapabilityDiscoveryTest.php",
    "tests/Feature/OAuth/ChatGptOAuthFlowTest.php",
    "tests/Feature/OAuth/ClientProfileIsolationTest.php",
    "tests/Feature/Security/OperationDiagnostics*",
    "tests/Feature/Security/ObservedErrorFidelityTest.php",
)
REST_TESTS = MCP_CATALOG_TESTS + (
    "tests/Feature/GenericRest/*", "tests/Feature/Sites/SafeHttpClientTest.php",
    "tests/Unit/ApiParameterSerializerTest.php", "tests/Unit/ApiResponseProjectionTest.php",
    "tests/Unit/OpenApiOperationCatalogTest.php",
)
ARVAN_TESTS = (
    "tests/Feature/ArvanCloud/*", "tests/Feature/Admin/Arvan*",
    "tests/Feature/Admin/AdminUiPresentationTest.php", "tests/Feature/Admin/TargetFieldAccessibilityTest.php",
    "tests/Feature/Admin/TargetManagementAdminTest.php", "tests/Feature/Batch/TargetBatchCoreTest.php",
    "tests/Feature/Security/AccessControlTest.php", "tests/Feature/Targets/TargetInventoryTest.php",
    "tests/Feature/Targets/TargetInventoryDatabaseTest.php", "tests/Feature/Targets/TargetGroupInventoryTest.php",
    "tests/Unit/TargetConnectorRegistryTest.php", "tests/Unit/OpenApiOperationCatalogTest.php",
)
GENERIC_MCP_TESTS = MCP_CATALOG_TESTS + (
    "tests/Feature/Mcp/GenericMcp*", "tests/Feature/Mcp/PrivateMcpBindingTest.php",
    "tests/Feature/Mcp/OutboundMcpConnectorBudgetTest.php",
    "tests/Feature/Mcp/RequestOnlyDownstreamMcpTest.php",
    "tests/Feature/Targets/SshPrivateMcpFixtureTest.php",
    "tests/Unit/Infrastructure/Mcp/*",
)
OAUTH_TESTS = (
    "tests/Feature/OAuth/*", "tests/Feature/Mcp/*",
    "tests/Feature/Admin/Admin*Test.php", "tests/Feature/Admin/*Authorization*",
    "tests/Feature/Security/*", "tests/Feature/Targets/ConnectorExternalAuthorizationTest.php",
    "tests/Feature/Targets/WpAiBridgeTargetConnectionTest.php",
    "tests/Unit/Infrastructure/OAuth/*", "tests/Unit/ChatGptFileIngressInputValidationTest.php",
    "tests/Feature/Batch/*",
)

# Recognized inbound OAuth implementation. Do not assume a new, unclassified
# OAuth file is inbound-only just because of its directory.
INBOUND_OAUTH_INPUTS = (
    "app/Infrastructure/OAuth/League/*", "app/Infrastructure/OAuth/Dcr*.php",
    "app/Infrastructure/OAuth/ClientAssertionReplayStore.php",
    "app/Infrastructure/OAuth/ClientProfileRegistry.php",
    "app/Infrastructure/OAuth/OAuthAuthorizationStore.php",
    "app/Infrastructure/OAuth/OAuthClientApprovalUnavailable.php",
    "app/Infrastructure/OAuth/OAuthClientAuthDiagnostic.php",
    "app/Infrastructure/OAuth/OAuthClientAuthenticator.php",
    "app/Infrastructure/OAuth/OAuthClientMetadataUnavailable.php",
    "app/Infrastructure/OAuth/OAuthEncryptionKey.php",
    "app/Infrastructure/OAuth/OAuthHttpBridge.php",
    "app/Infrastructure/OAuth/OAuthRefreshRecoveryCipher.php",
    "app/Infrastructure/OAuth/OAuthScopePolicy.php",
    "app/Infrastructure/OAuth/OAuthServerManager.php",
    "app/Infrastructure/OAuth/OAuthTokenRevoker.php",
    "app/Infrastructure/OAuth/PrivateKeyJwtClientAuthenticator.php",
    "app/Infrastructure/OAuth/RefreshToken*.php",
    "app/Http/Controllers/OAuth/AuthorizationController.php",
    "app/Http/Controllers/OAuth/AuthorizationServerMetadataController.php",
    "app/Http/Controllers/OAuth/DcrRegistrationController.php",
    "app/Http/Controllers/OAuth/ProtectedResourceMetadataController.php",
    "app/Http/Controllers/OAuth/RevocationController.php",
    "app/Http/Controllers/OAuth/TokenController.php",
    "config/oauth.php",
)
# The downstream callback, credential lifecycle and provider identity form
# one contract across WordPress, Generic MCP and REST. Keep the same input
# ownership for test selection and installed-receipt invalidation.
DOWNSTREAM_OAUTH_INPUTS = (
    "app/Infrastructure/OAuth/DownstreamOAuth*.php",
    "app/Infrastructure/OAuth/OAuthBearerChallenge.php",
    "app/Infrastructure/OAuth/OAuthScopeSet.php",
    "app/Infrastructure/OAuth/GatewayBridgeClientIdentity.php",
    "app/Application/Targets/PersonalOAuthCallback.php",
    "app/Application/Targets/*TargetOAuthCallback*.php",
    "app/Http/Controllers/OAuth/TargetOAuthCallbackController.php",
    "app/Http/Controllers/OAuth/DownstreamOAuthClientDocumentController.php",
    "app/Http/Controllers/OAuth/GatewayBridgeClientMetadataController.php",
    "app/Http/Controllers/OAuth/GatewayBridgeClientJwksController.php",
)
DOWNSTREAM_OAUTH_TESTS = WP_TESTS + REST_TESTS + GENERIC_MCP_TESTS + (
    "tests/Feature/Targets/DownstreamOAuth*",
    "tests/Unit/TargetOAuthCallbackRouterTest.php",
    "tests/Feature/Admin/AdminActionFeedbackTest.php",
    "tests/Feature/Security/IntegratedSafeguardsTest.php",
    "tests/Feature/Security/AuthorizationRouteBoundaryTest.php",
)
# The persisted route, availability and local SOCKS descriptor govern HTTPS
# as well as native SSH. Host-only service setup and the SSH numeric dialer
# are deliberately not cross-provider inputs.
SHARED_RELAY_INPUTS = (
    "resources/relay/*",
    "app/Infrastructure/Connectors/Relay/RelayEngine.php",
    "app/Infrastructure/Connectors/Relay/RelayBridge.php",
    "app/Infrastructure/Connectors/Relay/Runtime/hop.php",
    "app/Infrastructure/Connectors/Relay/Socks5Stream.php",
    "app/Console/Commands/SyncConnectionRelays.php",
    "app/Application/Targets/ImportedRelayService.php",
    "app/Http/Controllers/Admin/ImportedRelayController.php",
    "app/Infrastructure/Connectors/Relay/ConnectionRelay.php",
    "app/Infrastructure/Connectors/Relay/ConnectionRelayRoutes.php",
    "app/Infrastructure/Connectors/Relay/ConnectionRelayUnavailable.php",
    "app/Infrastructure/Connectors/Relay/LocalSocks5Route.php",
    "app/Infrastructure/Connectors/Relay/ConnectionRelayOnboarding.php",
    "app/Application/Targets/ConnectionRelayAdministration.php",
    "app/Application/Targets/TargetTransportBinding.php",
    "app/Http/Controllers/Admin/ConnectionRelayController.php",
    "app/Http/Controllers/Admin/TargetConnectionRelayController.php",
)
# The existing populated-migration-fixture.php, executed by the native
# update/backup/restore lane, opens actual restored vaults, uploaded
# document graphs and persisted OAuth grants/claims. These concrete inputs
# can break that property without a schema or installer edit. Do not
# classify ordinary REST operation serialization, dispatch, projection,
# registrar or presentation code as a restored-state input.
POPULATED_RESTORE_INPUTS = (
    "app/Domain/Targets/Target.php", "app/Domain/Targets/TargetCredential.php",
    "app/Domain/Targets/DiscoveryProfile.php", "app/Domain/Targets/TargetConnectionState.php",
    "app/Models/User.php",
    "app/Application/Batch/TargetBatchBinding.php",
    "app/Application/Targets/TargetConnectorRegistry.php",
    "app/Application/Targets/TargetOperationGate.php",
    "app/Infrastructure/Connectors/ArvanCloud/ArvanApiTargetConfig.php",
    "app/Infrastructure/Connectors/ArvanCloud/ArvanApiTargetVault.php",
    "app/Infrastructure/Connectors/SshDirect/SshManagedReverseGateway.php",
    "app/Infrastructure/Connectors/SshDirect/SshTargetBinding.php",
    "app/Infrastructure/Connectors/SshDirect/SshTargetConfig.php",
    "app/Infrastructure/Connectors/SshDirect/SshTargetVault.php",
    "app/Infrastructure/Connectors/SshDirect/SshDirectTargetAdapter.php",
    "app/Application/Batch/SshTargetBatchIdentity.php",
    "app/Infrastructure/Connectors/WpAiBridge/WpAiBridgeTargetVault.php",
    "app/Infrastructure/Connectors/WpAiBridge/WpAiBridgeTargetAdapter.php",
    "app/Infrastructure/Connectors/WpAiBridge/WpAiBridgeTargetAuthority.php",
    "app/Infrastructure/Connectors/WpAiBridge/WpAiBridgeTargetConfig.php",
    "app/Infrastructure/Connectors/Relay/ConnectionRelay.php",
    "app/Infrastructure/Connectors/Relay/ConnectionRelayOnboarding.php",
    "app/Infrastructure/Connectors/Relay/ConnectionRelayRoutes.php",
    "app/Infrastructure/Connectors/GenericMcp/GenericMcpTargetConfig.php",
    "app/Infrastructure/Connectors/GenericMcp/GenericMcpOAuth.php",
    "app/Infrastructure/Connectors/GenericRest/GenericRestTargetConfig.php",
    "app/Infrastructure/Connectors/GenericRest/GenericRestTargetVault.php",
    "app/Infrastructure/Connectors/GenericRest/RestAuthentication.php",
    "app/Infrastructure/Connectors/GenericRest/RestCatalogSource.php",
    "app/Infrastructure/Connectors/GenericRest/RestDocumentBundle.php",
    "app/Infrastructure/Http/Api/ApiCredentialEcho.php",
    "app/Infrastructure/Http/Api/OpenApiOperationCatalog.php",
    "app/Infrastructure/Http/Api/OpenApiDocumentReferences.php",
    "app/Infrastructure/Http/Api/OpenApiDocumentRepresentation.php",
    "app/Infrastructure/Http/Api/OpenApiDocumentNumber.php",
    "app/Support/JsonFidelity.php",
    "app/Support/ValidatedJsonTokens.php",
    "app/Infrastructure/Http/OutboundHttpBudget.php",
    "app/Infrastructure/Http/OutboundRequestException.php",
    "app/Infrastructure/Http/OutboundTargetPolicy.php",
    "app/Infrastructure/Http/OAuthEndpoint.php",
    "app/Infrastructure/Http/SafeHttpClient.php",
    "app/Infrastructure/OAuth/DownstreamOAuthBinding.php",
    "app/Infrastructure/OAuth/DownstreamOAuthClientDocument.php",
    "app/Infrastructure/OAuth/DownstreamOAuthGrant.php",
    "app/Infrastructure/OAuth/DownstreamOAuthGrantScope.php",
    "app/Infrastructure/OAuth/DownstreamOAuthLifecycle.php",
    "app/Infrastructure/OAuth/DownstreamOAuthMachineGrant.php",
    "app/Infrastructure/OAuth/DownstreamOAuthProfile.php",
    "app/Infrastructure/OAuth/DownstreamOAuthProvider.php",
    "app/Infrastructure/OAuth/DownstreamOAuthRegistration.php",
    "app/Infrastructure/OAuth/DownstreamOAuthStore.php",
    "app/Infrastructure/OAuth/DownstreamOAuthTokens.php",
    "app/Infrastructure/OAuth/DownstreamOAuthVault.php",
    "app/Infrastructure/OAuth/OAuthScopeSet.php",
    "config/bridge.php", "config/generic_mcp.php",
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
    return CONFIG_SOURCE_CONTRACT(path, text)



APPLICATION_TEST_STEP = "Run and verify selected application tests"
DATABASE_TEST_STEP = "Run and verify selected MariaDB group cases"
LEGACY_APPLICATION_TEST_STEP = "Run selected application tests once"
LEGACY_DATABASE_TEST_STEP = "Run exactly selected MariaDB group cases"
PHPUNIT_RUNNER = "tests/Support/run-ci-phpunit.py"


def application_step_only(old: str | None, new: str | None) -> bool:
    if old is None or new is None or old == new:
        return False
    # An isolated leaf job's test command can change without changing the
    # plan or other jobs. Accept only one well-bounded step replacement;
    # ambiguous YAML, job/triggers/other-step edits use the existing full route.
    names = "|".join(map(re.escape, (APPLICATION_TEST_STEP, LEGACY_APPLICATION_TEST_STEP)))
    pattern = re.compile(r"(?m)^      - name: (?:" + names +
                         r")\n(?:[ \t]*\n| {8,}[^\n]*\n)*(?=^      - name: )")
    def without_step(text):
        result, count = pattern.subn("      - name: APPLICATION TEST STEP\n", text)
        return result if count == 1 else None
    before, after = without_step(old), without_step(new)
    return before is not None and before == after


def same_mode(base: str, head: str, path: str) -> bool:
    old = git("ls-tree", base, "--", path).split(b" ", 1)[0]
    new = git("ls-tree", head, "--", path).split(b" ", 1)[0]
    return old == new and old in (b"100644", b"100755")


def env_template_nonfunctional_change(old: str, new: str) -> bool:
    """Prove only whole-line prose changes in a simple dotenv template.

    Preserve exact ordered active and commented assignments, including
    duplicates. Do not infer equivalence for multiline/escaped values,
    nonstandard separators, inline comments or unfamiliar dotenv syntax.
    The existing broad route handles those valid or invalid inputs.
    """
    assignment = re.compile(r"""[A-Z][A-Z0-9_]*=(?:[^\s"'\\#]*|"[^"\\\r\n]*"|'[^'"\\\r\n]*')""")
    commented_assignment = re.compile(r"^#\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=")

    def entries(source: str) -> tuple[str, ...] | None:
        if not source.endswith("\n") or re.search(r"[\x00-\x08\x0b-\x1f\x7f\x85\u2028\u2029]", source):
            return None
        kept = []
        for line in source.split("\n"):
            if not line.strip(" \t"):
                continue
            if line.startswith("#"):
                if commented_assignment.match(line):
                    kept.append(line)
                continue
            if not assignment.fullmatch(line):
                return None
            kept.append(line)
        return tuple(kept)

    before, after = entries(old), entries(new)
    return old != new and before is not None and before == after


def php_nonfunctional_change(old: str, new: str) -> bool:
    if old == new or not shutil.which("php"):
        return False
    # Retain docblocks, tool directives, inline HTML, string/heredoc contents,
    # and line-sensitive magic constants. Parse source as data, never execute it.
    lexer = r"""
function signature(string $source): array {
    $result = [];
    foreach (token_get_all($source, TOKEN_PARSE) as $token) {
        if (!is_array($token)) {
            $result[] = $token;
            continue;
        }
        [$kind, $text, $line] = $token;
        if ($kind === T_HALT_COMPILER) throw new RuntimeException('Offset-sensitive source');
        if ($kind === T_WHITESPACE) continue;
        if ($kind === T_COMMENT &&
            !preg_match('/@|phpstan|psalm|phpcs|pint|coverage|noinspection|formatter|coding.?standard|lint|noqa|license|copyright|spdx/i', $text)) {
            continue;
        }
        $result[] = [$kind, $text, $kind === T_LINE ? $line : null];
    }
    return $result;
}
try {
    [$old, $new] = json_decode(stream_get_contents(STDIN), true, 512, JSON_THROW_ON_ERROR);
    echo signature($old) === signature($new) ? 'same' : 'different';
} catch (Throwable) {
    exit(2);
}
"""
    try:
        return subprocess.run(
            ["php", "-r", lexer], input=json.dumps([old, new]), text=True,
            capture_output=True, check=True, timeout=5,
        ).stdout == "same"
    except (OSError, subprocess.SubprocessError):
        # Older PHP on a runner or invalid source: retain normal validation.
        return False


COPY_LINE = re.compile(
    r"^(?P<prefix>[ \t]*<(?P<tag>button|a|label|span|p|h[1-6])(?:[ \t][^>\n]*)?>"
    r"[ \t]*\{\{[ \t]*__\([ \t]*')"
    r"(?P<copy>[^'\\<>&{}@$:\r\n]+)"
    r"(?P<suffix>'[ \t]*\)[ \t]*\}\}[ \t]*</(?P=tag)>[ \t]*)$"
)


def visible_copy_changes(old: str, new: str) -> list[tuple[str, str]] | None:
    """Recognize only unchanged element/attributes with a new escaped literal.

    Dynamic translation parameters, attribute strings, empty labels, script/
    raw template regions, and structural changes stay in normal validation.
    """
    def blocked_lines(source: str) -> set[int]:
        blocked = set()
        for match in re.finditer(
            r"(?is)<(script|style|textarea)\b[^>]*>.*?</\1\s*>"
            r"|@php\b(?![ \t]*\().*?@endphp\b|@verbatim\b.*?@endverbatim\b"
            r"|<\?php.*?\?>|\{\{--.*?--\}\}|<!--.*?-->",
            source,
        ):
            start = source.count("\n", 0, match.start())
            end = source.count("\n", 0, match.end())
            blocked.update(range(start, end + 1))
        return blocked

    before, after = old.splitlines(), new.splitlines()
    old_blocked, new_blocked = blocked_lines(old), blocked_lines(new)
    changes = []
    for op, i, j, k, l in difflib.SequenceMatcher(None, before, after, autojunk=False).get_opcodes():
        if op == "equal":
            continue
        if (op != "replace" or j-i != l-k or old_blocked.intersection(range(i, j))
                or new_blocked.intersection(range(k, l))):
            return None
        for a, b in zip(before[i:j], after[k:l]):
            left, right = COPY_LINE.fullmatch(a), COPY_LINE.fullmatch(b)
            if not left or not right or left["prefix"] != right["prefix"] or left["suffix"] != right["suffix"]:
                return None
            if any(not re.search(r"\w", text) for text in (left["copy"], right["copy"])):
                return None
            changes.append((left["copy"], right["copy"]))
    return changes or None


def references_copy(source: str, changes: list[tuple[str, str]], *, test_assertions=True) -> bool:
    # Identify actual string dependencies, not code identifiers or unchanged
    # words inside an edited sentence. Keep full literals and affected
    # fragments of explicit text selectors/assertions.
    def mentions(text: str, literal: str) -> bool:
        return bool(re.search(r"(?<![\w])" + re.escape(literal) + r"(?![\w])", text))

    pairs = [(old.strip(), new.strip()) for old, new in changes]
    for match in re.finditer(r"""(['"])((?:\\.|[^'"\\\n])*?)\1""", source):
        literal = match[2]
        if any(mentions(literal, old) != mentions(literal, new)
               or literal in (old, new) for old, new in pairs):
            return True
    if not test_assertions:
        return False
    for match in re.finditer(
        r"""(?:assert(?:Dont)?See(?:Text)?|assertString(?:Not)?ContainsString|getByText)\s*\(\s*(['"])([^'"\n]+)\1|\bname:\s*(['"])([^'"\n]+)\3""", source
    ):
        literal = match[2] or match[4]
        if literal and any(mentions(old.casefold(), literal.casefold()) != mentions(new.casefold(), literal.casefold())
                           for old, new in pairs):
            return True
    # Explicit slash-delimited text patterns used by the browser and PHP
    # tests. Include anchors, alternatives and wildcard phrases, rather than
    # confusing regular-expression operators with literal label characters.
    for match in re.finditer(r"/((?:\\.|[^/\\\n])+)/([igmsuy]*)(?=\s*[,);}'\"])", source):
        pattern, options = match.groups()
        if not re.search(r"[A-Za-z]{2,}", pattern):
            continue
        try:
            flags = (re.I if "i" in options else 0) | (re.S if "s" in options else 0)
            compiled = re.compile(pattern, flags)
        except re.error:
            # A pattern outside Python's syntax may still contain literal
            # label fragments; retain the relevant consumer in that case.
            fragments = re.findall(r"[A-Za-z][\w -]{2,}", pattern)
            if any(mentions(old.casefold(), part.strip().casefold()) !=
                   mentions(new.casefold(), part.strip().casefold())
                   for part in fragments for old, new in pairs):
                return True
            continue
        if any(bool(compiled.search(old)) != bool(compiled.search(new)) for old, new in pairs):
            return True
    return False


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
        if name in ("README.md", "AGENTS.md", ".editorconfig", ".gitignore", "achworks.yaml") or (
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
            "tests": APPLICATION_TEST_STEP,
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
    for flag, job, step in (
        ("updater", "updater-guards", "Validate updater state, recovery and postflight contracts"),
        ("reverse_host", "managed-reverse-host-openssh", "Verify real restricted OpenSSH control host"),
        ("reverse_e2e", "managed-reverse-single-command-e2e", "Install exact generated Target command over real local TLS and verify Gateway SSH"),
        ("bridge", "bridge-contract / exact-bridge-contract", "Execute exact WP AI Bridge OAuth and MCP routing contract"),
        ("upstream", "upstream-oauth / chatgpt-cimd", "Validate live ChatGPT OAuth client metadata"),
    ):
        if output[flag]:
            required[job] = {step}
    if output["package"]:
        required["update-package / upgrade-from-released-baselines"] = {
            "Build and verify browser update candidate",
            "Verify clean v3 packaged installer on isolated MariaDB",
            "Verify released-baseline browser updates",
            "Verify released-baseline backup integrity fail-safe",
        }
    if output["database"]:
        required["database / database-concurrency"] = {
            "Validate MariaDB migration path", DATABASE_TEST_STEP}
    if output["browser"]:
        required["admin-browser / actual-chromium"] = {
            "Verify real Chromium Admin experience, authorization and CSP restrictions"}
        if any(not case.endswith("-race") for case in output["browser_cases"]):
            required["admin-browser / actual-chromium"].add("Install isolated browser test dependencies")
    if output["installed"]:
        for adapter in ("0.6.1", "0.7.2"):
            required[f"installed-mixed / installed-mixed ({adapter}, 0)"] = {"Prove installed HTTPS OAuth, MCP and native SSH"}
        required["installed-mixed / installed-mixed (0.7.2, 0)"].add("Prove installed WordPress Plain Permalinks lifecycle")
    return required


def successful_jobs(jobs: list[dict], output: dict, *, allow_legacy=False) -> bool:
    by_name = {job["name"]: job for job in jobs}
    for name, steps in required_job_steps(output).items():
        job = by_name.get(name, {})
        if job.get("conclusion") != "success":
            return False
        passed = {step["name"] for step in job.get("steps", []) if step.get("conclusion") == "success"}
        if allow_legacy:
            # Legacy names prove only that the invocation completed; never
            # let that claim test-file/group credit (see credited_units).
            if LEGACY_APPLICATION_TEST_STEP in passed:
                passed.add(APPLICATION_TEST_STEP)
            if LEGACY_DATABASE_TEST_STEP in passed:
                passed.add(DATABASE_TEST_STEP)
        if not steps <= passed:
            return False
    return True


def credited_units(jobs: list[dict], executed: dict) -> dict:
    verified = {job["name"]: {step["name"] for step in job.get("steps", [])
                              if step.get("conclusion") == "success"}
                for job in jobs if job.get("conclusion") == "success"}
    credit = executed.copy()
    if APPLICATION_TEST_STEP not in verified.get("quality", set()):
        credit["tests"] = []
        credit["ssh_fixture"] = False
        credit["php"] = bool(credit["lint"] or any(credit[key] for key in
                                                 ("analyse", "composer", "runtime_check")))
    if DATABASE_TEST_STEP not in verified.get("database / database-concurrency", set()):
        credit["database_plan"] = {}
        credit["database"] = ""
    return credit


def load_proof(repository: str, run_id: int, name: str) -> dict:
    with tempfile.TemporaryDirectory(prefix="gateway-ci-proof-") as directory:
        subprocess.run(["gh", "run", "download", str(run_id), "--repo", repository,
                        "--name", name, "--dir", directory], cwd=ROOT, check=True, timeout=15)
        return json.loads((Path(directory) / "ci-inputs.json").read_text())


# All output fields belong to exactly one execution group. Reusable workflow
# matrices stay atomic: a receipt for installed requires both adapter versions.
PROOF_GROUPS = {
    "metadata": ("configuration", "release_metadata", "license", "publication", "attribution_test", "scope_test"),
    "quality": ("php", "tests", "lint", "analyse", "composer", "runtime_check", "ssh_fixture"),
    "systemd": ("ssh_job", "relay"),
    "database": ("database", "database_plan"),
    "browser": ("browser", "browser_cases"),
    "updater": ("updater", "updater_cases"),
    **{flag: (flag,) for flag in ("reverse_host", "reverse_e2e", "bridge", "installed", "package", "upstream")},
}


def execution_groups(output: dict) -> dict:
    return {group: {key: output[key] for key in fields}
            for group, fields in PROOF_GROUPS.items()
            if any(output[key] for key in fields)}


def proof_identity(base: str) -> str:
    # Same-base receipts can be discovered in a single artifact query, even
    # after a squash merge or a different selected execution subset.
    return f"ci-inputs-v3-{base}"


def direct_receipt(artifact: dict, name: str, base: str, base_fingerprint: str,
                   repository: str, empty: dict):
    if artifact.get("expired") or artifact.get("name") != name:
        return None
    run_id = (artifact.get("workflow_run") or {}).get("id")
    if not isinstance(run_id, int):
        return None
    run = api(f"repos/{repository}/actions/runs/{run_id}")
    if (run.get("path") != ".github/workflows/ci.yml" or
            run.get("event") != "pull_request" or run.get("status") != "completed" or
            run.get("conclusion") != "success" or
            (run.get("head_repository") or {}).get("full_name") != repository):
        return None
    sha, attempt = run.get("head_sha", ""), run.get("run_attempt")
    if not re.fullmatch(r"[0-9a-f]{40}", sha) or not isinstance(attempt, int):
        return None
    proof = load_proof(repository, run_id, name)
    if not isinstance(proof, dict):
        return None
    executed = proof.get("executed")
    if (not isinstance(executed, dict) or executed.keys() != empty.keys()
            or any(type(executed[key]) != type(empty[key]) for key in empty)
            or not execution_groups(executed)
            or executed["php"] != bool(executed["tests"] or executed["lint"] or
                                      any(executed[key] for key in ("analyse", "composer", "runtime_check")))
            or executed["browser"] != bool(executed["browser_cases"])
            or executed["updater"] != bool(executed["updater_cases"])
            or not executed["database_plan"].keys() <= set(DB_GROUPS)
            or executed["database"] != " ".join(group for group in DB_GROUPS if group in executed["database_plan"])
            or not set(executed["browser_cases"]) <= set(BROWSER_CASES)
            or not set(executed["updater_cases"]) <= set(UPDATER_CASES)
            or any(proof.get(key) != value for key, value in {
                "schema": 3, "repository": repository, "run_id": run_id,
                "attempt": attempt, "source": sha, "base_sha": base,
                "base": base_fingerprint, "plan": plan_digest(executed),
            }.items())):
        return None
    try:
        git("cat-file", "-e", f"{sha}^{{commit}}")
    except subprocess.CalledProcessError:
        git("fetch", "--no-tags", "origin", sha)
    if not ancestor(base, sha) or validation_fingerprint(sha) != proof.get("candidate"):
        return None
    jobs = api(f"repos/{repository}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
    if jobs.get("total_count", 0) != len(jobs["jobs"]) or not successful_jobs(jobs["jobs"], executed, allow_legacy=True):
        return None
    return run_id, sha, proof["candidate"], credited_units(jobs["jobs"], executed)


def remove_proven(requested: dict, executed: dict, affected: dict, *, exact_package=False) -> dict:
    """Subtract only actual directly selected proof units.

    PHP files, named browser cases, MariaDB groups and standalone guards are
    already native selection units. No method-level cache, inferred success
    from a skipped job, or recursive receipt. Changed shared inputs expand
    affected through the same router.
    """
    remaining = requested.copy()
    derived = {"ssh_fixture", "browser", "updater"}
    for flag in LANES:
        if flag not in derived and executed[flag] and not affected[flag]:
            if flag != "package" or not exact_package:
                remaining[flag] = False
    for key in ("tests", "lint", "browser_cases", "updater_cases"):
        proven = set(executed[key]) - set(affected[key])
        if key == "tests" and not executed["ssh_fixture"]:
            proven = {path for path in proven if not matches(path, *SSH_FIXTURE_TESTS)}
        remaining[key] = [value for value in requested[key] if value not in proven]
    database = {}
    for group, files in requested["database_plan"].items():
        prior = executed["database_plan"].get(group)
        covered = prior is not None and (not prior or bool(files) and set(files) <= set(prior))
        if group in affected["database_plan"] or not covered:
            database[group] = files
    remaining["database_plan"] = database
    remaining["database"] = " ".join(database)
    remaining["php"] = bool(remaining["tests"] or remaining["lint"] or
                            any(remaining[key] for key in ("analyse", "composer", "runtime_check")))
    remaining["ssh_fixture"] = any(matches(path, *SSH_FIXTURE_TESTS) for path in remaining["tests"])
    remaining["browser"] = bool(remaining["browser_cases"])
    remaining["updater"] = bool(remaining["updater_cases"])
    return remaining


def apply_evidence(plan, base: str, head: str, event: str, pr_head: str, repository: str):
    """Reuse directly executed, unchanged jobs against the same comparison base.

    A receipt contains only jobs actually selected in its own successful run.
    Other independent receipts can cover other jobs; no recursive proof chain.
    Every new exact tree delta is routed with the current ownership rules.
    """
    output = plan.output()
    if event not in ("pull_request", "push") or not execution_groups(output):
        return output, ""
    empty = Plan(plan.files).output()
    try:
        base_fingerprint = validation_fingerprint(base)
        head_fingerprint = validation_fingerprint(head)
        name = proof_identity(base)
        version = read_at(head, "VERSION") if output["package"] and event == "pull_request" else None
        exact_package = event == "pull_request" and output["package"] and (
            version is None or "-rc." in version)
        deadline = time.monotonic() + 45
        artifacts = api(f"repos/{repository}/actions/artifacts?name={name}&per_page=100")["artifacts"]
        for artifact in artifacts:
            if time.monotonic() >= deadline or not execution_groups(output):
                break
            try:
                if event == "pull_request":
                    source = (artifact.get("workflow_run") or {}).get("head_sha")
                    if isinstance(source, str) and re.fullmatch(r"[0-9a-f]{40}", source) and not ancestor(source, pr_head):
                        # A different PR on the same base is not the current
                        # PR's incremental proof. Exact squash reuse uses
                        # the separate push comparison below.
                        continue
                receipt = direct_receipt(artifact, name, base, base_fingerprint, repository, empty)
                if receipt is None:
                    continue
                run_id, sha, fingerprint, executed = receipt
                if fingerprint == head_fingerprint:
                    affected = empty
                else:
                    # PRs reuse only their own ancestral source. A main squash
                    # has a different SHA; exact same-base tree comparison is
                    # required instead of assuming ancestry means equivalence.
                    if event == "pull_request" and not ancestor(sha, pr_head):
                        continue
                    paths = changed_paths(sha, head)
                    delta = compare_plan(plan.files, sha, head, paths)
                    affected = delta.output()
                    # Stable package proof covers package/upgrade behavior;
                    # actual shipped functional changes invalidate it.
                    # Pure nonfunctional edits do not requalify that behavior.
                    if any(matches(path, "app/*", "config/*", "public/*", "resources/*",
                                   "bootstrap/*", "database/*", "routes/*", "artisan",
                                   ".env.example", "composer.*", "VERSION", "LICENSE", "NOTICE",
                                   "bin/managed-reverse-*", "bin/mcp-gateway-web-*")
                           and path not in delta.nonfunctional_paths for _, path in paths):
                        affected["package"] = True
                    if affected["composer"]:
                        # A changed dependency can alter Pint itself, even if
                        # the selected PHP source files are byte-identical.
                        affected["lint"] = output["lint"]
                remaining = remove_proven(output, executed, affected, exact_package=exact_package)
                if remaining != output:
                    still_needed = execution_groups(remaining)
                    changed = [group for group, selection in execution_groups(output).items()
                               if still_needed.get(group) != selection]
                    print(f"Reusing {', '.join(changed)} (unchanged selected units): "
                          f"direct successful validation {repository}/actions/runs/{run_id}.")
                    output = remaining
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                continue
        if (execution_groups(output) and event == "pull_request" and pr_head
                and ancestor(base, pr_head) and validation_fingerprint(pr_head) == head_fingerprint):
            return output, name
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"::notice::Prior proof unavailable; executing affected validation ({error}).")
    return output, ""


class Plan:
    def __init__(self, files: set[str]):
        self.files = files
        self.nonfunctional_paths = set()
        self.tests = set()
        self.lint = set()
        self.database = set()  # groups requiring the entire group
        self.browser_cases = set()
        self.updater_cases = set()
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

    def updater(self, *cases: str):
        self.flags.add("updater")
        self.updater_cases.update(cases or UPDATER_CASES)

    def route_references(self, *paths: str):
        # Tests often exercise Admin controllers by HTTP route rather than
        # importing the class. Include those actual consumers too.
        for test, source in self.test_sources.items():
            if any(route in source for route in paths):
                self.tests.add(test)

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

    def phpunit_execution(self):
        self.select("tests/Unit/*", "tests/Feature/*")
        self.tests.discard(SYSTEMD_TEST)

    def broad(self):
        self.app("tests/Unit/*", "tests/Feature/*")
        self.database.update(DB_GROUPS)
        self.flags.update(("ssh_job", "reverse_e2e", "relay"))
        self.browser()

    def full(self):
        self.broad()
        self.flags.update(LANES)
        self.updater()
        self.lint.update(path for path in self.files if matches(
            path, "app/*.php", "bootstrap/*.php", "config/*.php", "database/*.php",
            "routes/*.php", "tests/*.php", "public/*.php", "bin/*.php"))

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

    def add_copy(self, path: str, old: str, new: str) -> bool:
        if not matches(path, "resources/views/admin/*", "resources/views/oauth/*"):
            return False
        changes = visible_copy_changes(old, new)
        if not changes or any(matches(f, "lang/*", "resources/lang/*") for f in self.files):
            return False
        # If runtime code/JS consumes the wording, it is not proven free
        # display copy. Route normally. Ignore the current template itself.
        for f in self.files:
            if matches(f, "app/*.php", "public/js/*.js", "public/css/*.css") and not matches(f, "public/js/vendor/*"):
                if references_copy((ROOT / f).read_text(encoding="utf-8"), changes, test_assertions=False):
                    return False
        tests = {test for test, source in self.test_sources.items() if references_copy(source, changes)}
        browser = set()
        for f in self.files:
            if matches(f, "tests/Browser/*.cjs"):
                if references_copy((ROOT / f).read_text(encoding="utf-8"), changes):
                    case = Path(f).stem
                    browser.update((case,) if case in BROWSER_CASES else BROWSER_CASES)
            elif matches(f, "bin/test-*.sh", "bin/test-*.php", "bin/verify-*.sh"):
                if (ROOT / f).is_file() and references_copy((ROOT / f).read_text(encoding="utf-8"), changes):
                    self.flags.add("package")
                    return False
            elif matches(f, "tests/Support/*.py", "tests/Support/*browser*.php",
                         "tests/Support/installed-mixed/*", "tests/Contract/*") and f != "tests/Support/test-ci-scope.py":
                if (ROOT / f).is_file() and references_copy((ROOT / f).read_text(encoding="utf-8"), changes):
                    return False
        self.tests.update(tests)
        self.nonfunctional_paths.add(path)
        if browser:
            self.browser(*browser)
        print(f"Copy-only change: {path}; selected existing text consumers only.")
        return True

    def add(self, path: str, *, contract_changed=True, status="M", previous=None, new_source=None):
        if status == "M" and previous is not None and new_source is not None and self.add_copy(path, previous, new_source):
            return
        self.direct_test_references(path)
        # The installed official-provider matrix is much heavier than
        # isolated adapter/transport tests. Its original outbound MCP
        # contracts plus shared cross-provider admission/edge changes own it.
        if matches(path, *DOWNSTREAM_OAUTH_INPUTS, *SHARED_RELAY_INPUTS,
                   "app/Infrastructure/Mcp/OutboundMcp*.php",
                   "app/Infrastructure/Mcp/RequestOnlyMcpClient.php", "app/Infrastructure/Mcp/BoundMcpTarget.php",
                   "app/Infrastructure/Mcp/VerifiedMcpCaller.php",
                   "app/Infrastructure/Connectors/WpAiBridge/WpAiBridgeMcpClient.php",
                   "app/Application/Targets/WpAiBridgeTargetConnectionService.php",
                   "config/bridge.php",
                   "app/Application/Targets/TargetOperationGate.php",
                   "app/Application/Access/AccessControl.php", "app/Application/Access/OperationAdmission.php",
                   "app/Application/Access/VerifiedExecutionContext.php", "app/Application/Access/AuthorizationRevision.php",
                   "app/Application/Access/UserAccessManager.php", "app/Application/Access/TargetGroupManager.php",
                   "app/Domain/Access/*", "app/Domain/Targets/Target.php", "app/Domain/Targets/TargetCredential.php",
                   "app/Application/Targets/TargetRouteAvailability.php", "app/Application/Targets/TargetConfigurationRevision.php",
                   "app/Application/Targets/TargetConnectorRegistry.php",
                   "app/Infrastructure/Mcp/GatewayMcpEndpoint.php",
                   "app/Infrastructure/Mcp/GatewayToolResultHandler.php",
                   "app/Infrastructure/Mcp/GenericMcpToolRegistrar.php", "app/Infrastructure/Mcp/RestMcpToolRegistrar.php",
                   "app/Infrastructure/Mcp/DiscoveryMcpToolRegistrar.php",
                   "app/Infrastructure/Connectors/GenericMcp/*", "app/Infrastructure/Connectors/GenericRest/*",
                   "app/Application/Targets/GenericMcp*.php", "app/Application/Targets/Rest*.php",
                   "app/Application/Discovery/*",
                   "app/Infrastructure/Http/*", "app/Http/Controllers/Admin/GenericMcpOAuthController.php",
                   "app/Http/Controllers/Admin/RestOAuthController.php",
                   "config/generic_mcp.php", "config/mcp.php", "config/oauth.php", "config/ssh.php",
                   "app/Http/Middleware/RequireMcpAccessToken.php",
                   "app/Providers/AppServiceProvider.php", "routes/*",
                   "composer.json", "composer.lock", "bootstrap/*", "database/*"):
            self.flags.add("installed")
        if matches(path, *POPULATED_RESTORE_INPUTS):
            self.flags.add("package")
        if matches(path, "composer.json", "composer.lock", "bootstrap/*", "artisan",
                   "config/cache.php", "config/app.php", "app/Providers/AppServiceProvider.php",
                   "app/Infrastructure/OAuth/OAuthClientMetadataUnavailable.php"):
            self.flags.add("upstream")
        if path == ".gitattributes":
            # Archive/export behavior is package-owned, not a docs edit.
            self.flags.add("package")
            return
        if status in ("A", "D", "T") and path.startswith("public/"):
            self.flags.add("package")
        if path in (".env.example", "app/Support/SimpleWebInstaller.php") or (matches(path, "app/*", "config/*", "bootstrap/*", "routes/*", "database/*") and contract_changed):
            self.flags.add("configuration")
        if path in self.files and path.endswith(".php") and matches(
            path, "app/*", "bootstrap/*", "config/*", "database/*", "routes/*", "tests/*", "public/*", "bin/*"
        ):
            self.lint.add(path)
        if path == "RELEASE_NOTES.md":
            if contract_changed:
                self.flags.add("release_metadata")
                if previous is None or new_source is None or (
                        contract_signature(path, previous)[0] != contract_signature(path, new_source)[0]):
                    self.flags.add("package")
            return
        if path == "docs/CONFIGURATION.md":
            if contract_changed:
                self.flags.add("configuration")
            return
        if matches(path, "*.md", ".gitignore", ".editorconfig", "achworks.yaml", "docs/*.png", "docs/*.svg", "docs/*.jpg", "docs/*.webp"):
            return
        if path == ".github/workflows/ci.yml":
            if status == "M" and application_step_only(previous, new_source):
                self.phpunit_execution()
            else:
                self.full()
        elif path == PHPUNIT_RUNNER:
            self.phpunit_execution()
            self.database.update(DB_GROUPS)
            self.flags.add("scope_test")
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
                       "bin/check-candidate-artifact-reuse.sh", "bin/test-released-baseline-parity.py"):
                self.flags.add("package")
        elif matches(path, "LICENSE", "NOTICE", "bin/test_project_license.py"):
            self.flags.add("license")
            if path in ("LICENSE", "NOTICE"):
                self.flags.add("package")
        elif matches(path, "bin/release_publication_guard.py", "bin/test_release_publication_guard.py"):
            self.flags.add("publication")
        elif path == ".github/workflows/release-package.yml":
            self.flags.update(("publication", "release_metadata", "package"))
        elif path in UPDATER_CASES:
            self.updater(path)
        elif matches(path, "bin/mcp-gateway-web-*", "public/update.php", "app/Support/Updater/*"):
            self.flags.add("package")
            self.updater()
            if path.startswith("app/Support/Updater/"):
                self.flags.add("analyse")
            if path == "bin/mcp-gateway-web-recovery.php":
                self.flags.add("configuration")
            if path == "bin/mcp-gateway-web-updater.php":
                self.flags.add("release_metadata")
        elif matches(path, ".github/workflows/update-package.yml", "bin/build-*-package.sh",
                     "bin/verify-*-package.sh", "bin/prune-production-vendor.php",
                     "bin/update-managed-public-paths.txt", "bin/test-update-*",
                     "bin/test-v3-*", "tests/Support/populated-migration-fixture.php", "tests/Support/online-updater-tls-proxy.py", "tests/Support/online-updater-nginx.py", "tests/Support/updater-nginx-fixture.sh", "tests/Support/online-updater-browser.cjs"):
            self.flags.add("package")
            if path == ".github/workflows/update-package.yml":
                self.flags.add("release_metadata")
        elif matches(path, "bin/test-configuration-docs.py", ".github/workflows/configuration-reference.yml"):
            self.flags.add("configuration")
            if path == "bin/test-configuration-docs.py":
                self.flags.add("scope_test")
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
        elif path == "tests/Support/ensure-ci-packages.sh":
            self.select(*SSH_FIXTURE_TESTS)
            self.flags.update(("scope_test", "ssh_job", "relay", "reverse_host", "reverse_e2e", "installed"))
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
            self.flags.update(("ssh_job", "relay"))
        elif path == "tests/Support/sftp-hostile-fixture.py":
            self.select("tests/Feature/Targets/SshFileFixtureTest.php")
        elif path == "tests/Support/private-mcp-fixture.py":
            self.select("tests/Feature/Targets/SshPrivateMcpFixtureTest.php")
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
            elif matches(path, "resources/views/admin/discovery/*"):
                self.browser("admin-discovery")
            elif matches(path, "resources/views/admin/target-groups/*"):
                self.browser("admin-group-workflows", "admin-experience")
            elif matches(path, "resources/views/admin/targets/*"):
                self.browser("admin-target-ux", "admin-personal-oauth", "admin-rest", "external-authorization", "admin-experience", "managed-reverse")
                self.select("tests/Feature/Admin/SshBrowserFileTest.php")
            else:
                self.browser()
        elif matches(path, "resources/views/oauth/*"):
            self.select("tests/Feature/OAuth/*", "tests/Feature/Admin/AdminLoginLandingTest.php",
                        "tests/Feature/Admin/AdminAuthenticationTest.php")
            self.browser()
        elif matches(path, "app/Support/AdminLoginIdentity.php", "app/Http/Controllers/Admin/AuthenticatedSessionController.php",
                     "app/Application/Admin/AdminLoginDestination.php"):
            self.app("tests/Feature/Admin/AdminAuthenticationTest.php",
                     "tests/Feature/Admin/AdminLoginCollationMariaDbTest.php",
                     "tests/Feature/Admin/AdminAbuseProtectionTest.php",
                     "tests/Feature/Admin/AdminAuthorizationTest.php",
                     "tests/Feature/Admin/AdminLoginLandingTest.php",
                     "tests/Feature/Admin/AdminSecurityHeaderFailuresTest.php",
                     "tests/Feature/OAuth/ChatGptOAuthFlowTest.php",
                     "tests/Feature/OAuth/DcrOAuthFlowTest.php",
                     "tests/Feature/Security/AuthorizationRouteBoundaryTest.php")
            self.browser("admin-experience", "external-authorization", "handoff-race", "feedback-race")
        elif path == "app/Console/Commands/CreateAdministrator.php":
            self.app("tests/Feature/Admin/CreateAdministratorCommandTest.php")
        elif matches(path, "app/Http/Controllers/Admin/ActivityController.php", "config/activity.php"):
            self.app("tests/Feature/Security/Activity*", "tests/Feature/Security/OperationDiagnostics*",
                     "tests/Feature/Security/ObservedErrorFidelityTest.php",
                     "tests/Feature/Security/RateLimitObservabilityTest.php",
                     "tests/Unit/Support/RoutineActivityBudgetTest.php",
                     "tests/Feature/Admin/AdminPageConsistencyTest.php",
                     "tests/Feature/Admin/AdminDashboardOverviewTest.php",
                     "tests/Feature/Admin/AdminUiPresentationTest.php",
                     "tests/Feature/Mcp/BootstrapMcpHttpIntegrationTest.php",
                     "tests/Feature/OAuth/OAuthTokenObservabilityTest.php")
            self.route_references("/admin/activity")
            self.browser("admin-experience")
        elif matches(path, "app/Support/OutboundDnsCompatibility.php", "app/Http/Controllers/Admin/OperationalSettingsController.php"):
            self.app("tests/Unit/Support/OutboundDnsCompatibilityTest.php",
                     "tests/Feature/Admin/OperationalSettingsAdminTest.php",
                     "tests/Feature/Admin/AdminPageConsistencyTest.php",
                     "tests/Feature/Admin/AdminUiPresentationTest.php",
                     "tests/Feature/Admin/AdminAbuseProtectionTest.php")
            self.route_references("/admin/operations")
            self.browser("admin-experience", "admin-target-ux")
        elif matches(path, "app/Support/TargetFormInput.php", "app/Http/Controllers/Admin/TargetConfigurationController.php"):
            self.app("tests/Feature/Admin/TargetConfigurationAdminTest.php",
                     "tests/Feature/Admin/TargetManagementAdminTest.php",
                     "tests/Feature/Admin/TargetFieldAccessibilityTest.php",
                     "tests/Feature/Admin/AdminUiPresentationTest.php",
                     "tests/Feature/Admin/AdminActionFeedbackTest.php",
                     "tests/Feature/Admin/SshManagedReverseAdminTest.php",
                     "tests/Feature/Targets/SshTargetRegistrationTest.php",
                     "tests/Feature/Targets/WpAiBridgeTargetRegistrationTest.php",
                     "tests/Feature/ArvanCloud/ArvanApiConnectorTest.php",
                     "tests/Feature/GenericRest/RestApiConnectorTest.php",
                     "tests/Feature/Security/AuthorizationRouteBoundaryTest.php")
            self.browser("admin-experience", "admin-target-ux", "managed-reverse", "admin-rest")
        elif matches(path, "app/Http/Controllers/Admin/UserController.php",
                     "app/Http/Controllers/Admin/UserTargetAccessController.php",
                     "app/Http/Controllers/Admin/UserWordpressPublishGrantController.php"):
            self.app("tests/Feature/Admin/User*", "tests/Feature/Admin/WordpressPublishGrantAdminTest.php",
                     "tests/Feature/Admin/AccessBatch*", "tests/Feature/Admin/AdminAuthorizationTest.php",
                     "tests/Feature/Admin/AdminUiPresentationTest.php",
                     "tests/Feature/Admin/AdminActionFeedbackTest.php",
                     "tests/Feature/Admin/AdminAbuseProtectionTest.php",
                     "tests/Feature/Admin/AdminPageConsistencyTest.php",
                     "tests/Feature/Security/Access*", "tests/Feature/Access/*",
                     "tests/Feature/Mcp/TargetGroupMcpAuthorizationTest.php",
                     "tests/Feature/OAuth/*", "tests/Feature/Targets/TargetGroup*")
            self.route_references("/admin/users")
            self.browser("admin-experience", "admin-user-state", "admin-group-workflows", "external-authorization")
        elif matches(path, "app/Http/Controllers/Admin/TargetGroup*Controller.php"):
            self.app("tests/Feature/Admin/TargetGroup*", "tests/Feature/Admin/UserAccess*",
                     "tests/Feature/Admin/AccessBatch*", "tests/Feature/Admin/AdminAuthorizationTest.php",
                     "tests/Feature/Admin/AdminUiPresentationTest.php", "tests/Feature/Admin/AdminActionFeedbackTest.php",
                     "tests/Feature/Admin/AdminAbuseProtectionTest.php", "tests/Feature/Admin/AdminPageConsistencyTest.php",
                     "tests/Feature/Access/*", "tests/Feature/Security/Access*",
                     "tests/Feature/Mcp/TargetGroupMcpAuthorizationTest.php",
                     "tests/Feature/Targets/TargetGroup*")
            self.route_references("/admin/target-groups")
            self.browser("admin-experience", "admin-group-workflows", "admin-user-state")
        elif matches(path, "app/Http/Controllers/Admin/AccessBatchController.php", "app/Application/Access/AccessBatch*.php"):
            self.app("tests/Feature/Admin/AccessBatch*", "tests/Feature/Admin/TargetGroup*",
                     "tests/Feature/Admin/UserAccess*", "tests/Feature/Admin/AdminActionFeedbackTest.php",
                     "tests/Feature/Admin/AdminAbuseProtectionTest.php", "tests/Feature/Admin/AdminPageConsistencyTest.php",
                     "tests/Feature/Security/Access*", "tests/Feature/Access/*",
                     "tests/Feature/Mcp/TargetGroupMcpAuthorizationTest.php")
            self.browser("admin-group-workflows", "admin-user-state", "admin-experience")
        elif matches(path, "app/Http/Controllers/Admin/DashboardController.php",
                     "app/Application/Admin/TargetDashboardOverview.php"):
            self.app("tests/Feature/Admin/AdminDashboardOverviewTest.php", "tests/Feature/Admin/AdminUiPresentationTest.php",
                     "tests/Feature/Admin/AdminLoginLandingTest.php", "tests/Feature/Admin/AdminAuthorizationTest.php",
                     "tests/Feature/ArvanCloud/ArvanApiConnectorTest.php", "tests/Feature/Targets/WpAiBridgeTargetConnectionTest.php")
            self.browser("admin-experience")
        elif matches(path, "app/Http/Controllers/Admin/SshBrowserFileController.php"):
            self.app("tests/Feature/Admin/SshBrowserFileTest.php", "tests/Feature/Admin/AdminActionFeedbackTest.php",
                     "tests/Feature/Admin/AdminUiPresentationTest.php", "tests/Feature/Admin/AdminAbuseProtectionTest.php",
                     "tests/Feature/Security/AuthorizationRouteBoundaryTest.php")
            self.browser("admin-experience")
        elif matches(path, "app/Application/Admin/*Presenter.php", "app/Application/Admin/ArvanApiTargetFormCopy.php",
                     "app/Application/Admin/AdminNavigation.php"):
            self.app(*ADMIN_PRESENTATION)
            self.browser()
        elif matches(path, "app/Application/Batch/*", "app/Application/Mcp/TargetBatchMcpToolHandlers.php",
                     "app/Infrastructure/Mcp/TargetBatchMcpToolRegistrar.php",
                     "app/Http/Controllers/Admin/TargetBatchController.php", "app/Console/Commands/ProcessTargetBatch.php", "config/batch.php"):
            self.app("tests/Feature/Batch/*", "tests/Feature/Mcp/TargetInventoryMcpTest.php",
                     "tests/Feature/OAuth/ChatGptOAuthFlowTest.php",
                     "tests/Feature/Security/AccessControlTest.php",
                     "tests/Feature/Security/OperationDiagnostics*",
                     "tests/Feature/Admin/AccessBatchAdminTest.php")
            if path == "config/batch.php":
                self.select("tests/Feature/Admin/OperationalSettingsAdminTest.php", "tests/Feature/Admin/AdminUiPresentationTest.php")
                self.browser("admin-experience")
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
        elif matches(path, "app/Application/Targets/SshCommandExecutionDeadline.php",
                     "app/Application/Targets/SshCommandOutputCollector.php"):
            self.app("tests/Unit/Targets/SshCommand*Test.php",
                     "tests/Unit/Targets/SshStagedScriptExecutionTest.php",
                     "tests/Feature/Mcp/SshCommandMcpTest.php",
                     "tests/Feature/Targets/SshCommandFixtureTest.php",
                     "tests/Feature/Targets/SshOperatorFixtureTest.php",
                     "tests/Feature/Mcp/SshOperatorMcpTest.php",
                     "tests/Feature/Batch/TargetBatchOpenSshFixtureTest.php",
                     "tests/Feature/Batch/TargetBatchCoreTest.php")
            # SshJobCoordinator also calls SshCommandRuntime for lifecycle
            # observations. Retain its real native proof.
            self.select("tests/Feature/Mcp/SshJobMcpTest.php",
                        "tests/Feature/Mcp/SshJobLifecycleRecoveryTest.php")
            self.flags.add("ssh_job")
        elif path == "app/Infrastructure/Connectors/Relay/ConnectionRelayOnboarding.php":
            # The installed fixture prepares this exact identity, but the
            # onboarding implementation is not the per-operation data plane.
            self.app("tests/Feature/Admin/ConnectionRelayAdminTest.php",
                     "tests/Feature/Admin/AdminUiPresentationTest.php",
                     "tests/Unit/ConnectionRelayHostServiceTest.php")
            self.flags.add("relay")
            self.browser("admin-experience")
        elif matches(path, *SHARED_RELAY_INPUTS):
            self.app(*SSH_TESTS, *WP_TESTS, *REST_TESTS, *GENERIC_MCP_TESTS,
                     *ARVAN_TESTS, "tests/Feature/Targets/DownstreamOAuth*")
            self.flags.update(("relay", "ssh_job"))
            # The route resolver also handles verified Reverse SSH with no
            # Relay; the binding service owns Reverse route epochs directly.
            if matches(path, "app/Infrastructure/Connectors/Relay/ConnectionRelayRoutes.php",
                       "app/Application/Targets/TargetTransportBinding.php"):
                self.flags.add("reverse_e2e")
                self.browser("managed-reverse")
            self.browser("admin-experience", "admin-target-ux", "external-authorization",
                         "admin-personal-oauth", "admin-rest", "admin-discovery")
        elif matches(path, "app/Infrastructure/Connectors/Relay/ConnectionRelayHostService.php",
                     "app/Console/Commands/InstallConnectionRelay.php"):
            self.app("tests/Feature/Admin/ConnectionRelayAdminTest.php",
                     "tests/Unit/ConnectionRelayHostServiceTest.php")
            self.flags.add("relay")
        elif matches(path, "app/Application/Targets/Ssh*", "app/Infrastructure/Connectors/SshDirect/*",
                     "app/Application/Mcp/Ssh*", "app/Infrastructure/Mcp/Ssh*",
                     "app/Application/Files/SshWholeFileTransfer.php", "app/Http/Controllers/Mcp/SshWholeFileController.php",
                     "app/Infrastructure/Connectors/Relay/Socks5NumericDialer.php",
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
        elif path == "config/bridge.php":
            # REST HTTP/OAuth and Generic MCP callback budgets consume the
            # shared bridge config as well as WordPress. Keep each owner.
            self.app(*DOWNSTREAM_OAUTH_TESTS)
            self.browser()
        elif matches(path, "app/Infrastructure/Connectors/WpAiBridge/*", "app/Application/Targets/WpAiBridge*",
                     "app/Application/Targets/Wordpress*", "app/Application/Mcp/Wordpress*",
                     "app/Infrastructure/Mcp/Wordpress*", "app/Console/Commands/MaintainWordpressTargetCredentials.php"):
            self.app(*WP_TESTS)
            self.browser()
        elif matches(path, "app/Infrastructure/Http/Api/ApiOperationParameters.php",
                     "app/Infrastructure/Http/Api/ApiParameterSerializer.php",
                     "app/Infrastructure/Http/Api/ApiResponseProjection.php"):
            self.app(*REST_TESTS)
            self.browser("admin-rest")
        elif matches(path, "app/Infrastructure/Http/Api/*",
                     "app/Application/Discovery/HttpCapabilityProjection.php"):
            self.app(*ARVAN_TESTS, *REST_TESTS)
            # REST connection verification and the discovery UI consume the
            # same operations/projection. The installed mixed matrix covers
            # the actual peer, wire parameters, credential echoes and routes.
            self.browser("admin-rest", "admin-discovery")
        elif matches(path, "app/Application/Targets/RestApiOperations.php",
                     "app/Infrastructure/Connectors/GenericRest/RestCatalogSource.php",
                     "app/Infrastructure/Connectors/GenericRest/RestDocumentBundle.php",
                     "app/Infrastructure/Mcp/RestMcpToolRegistrar.php",
                     "app/Application/Discovery/RestCapabilityProvider.php"):
            self.app(*REST_TESTS, "tests/Feature/Admin/TargetManagementAdminTest.php",
                     "tests/Feature/Admin/AdminUiPresentationTest.php")
            self.browser("admin-rest", "admin-discovery")
        elif matches(path, "app/Application/Targets/GenericMcpOperations.php",
                     "app/Infrastructure/Connectors/GenericMcp/GenericMcpClient.php",
                     "app/Infrastructure/Mcp/GenericMcpToolRegistrar.php",
                     "app/Application/Discovery/GenericMcpCapabilityProvider.php"):
            self.app(*GENERIC_MCP_TESTS, "tests/Feature/Admin/TargetManagementAdminTest.php",
                     "tests/Feature/Admin/AdminUiPresentationTest.php")
            self.browser("admin-personal-oauth", "admin-target-ux", "admin-discovery")
        elif matches(path, "app/Application/Targets/ArvanApiOperations.php", "app/Infrastructure/Mcp/ArvanMcpToolRegistrar.php"):
            self.app(*ARVAN_TESTS, *MCP_CATALOG_TESTS)
        elif matches(path, "app/Infrastructure/Connectors/ArvanCloud/*"):
            self.app(*ARVAN_TESTS)
        elif path == "app/Application/Discovery/ArvanCapabilityProvider.php":
            self.app(*ARVAN_TESTS, *MCP_CATALOG_TESTS)
            self.browser("admin-discovery")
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
            self.app(*WP_TESTS, *GENERIC_MCP_TESTS)
            self.database.update(("database-concurrency", "database-access"))
            self.browser("admin-personal-oauth", "admin-target-ux", "admin-discovery")
        elif path == "app/Support/OperationTiming.php":
            self.app("tests/Unit/Support/OperationTimingTest.php", "tests/Feature/Security/OperationDiagnostics*",
                     "tests/Feature/Sites/SafeHttpClientTest.php", "tests/Unit/Infrastructure/Mcp/*",
                     "tests/Feature/Mcp/Wordpress*", "tests/Feature/Targets/WpAiBridge*")
        elif matches(path, *DOWNSTREAM_OAUTH_INPUTS):
            self.app(*DOWNSTREAM_OAUTH_TESTS)
            self.database.update(("database-concurrency", "database-access"))
            self.browser("admin-experience", "external-authorization", "admin-personal-oauth",
                         "admin-rest", "admin-target-ux", "admin-discovery")
        elif matches(path, *INBOUND_OAUTH_INPUTS):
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
            if matches(path, "config/*", ".env.example", "artisan", "public/index.php"):
                # Unclassified runtime configuration/entrypoints can alter
                # real installed peers. Known narrow settings are routed above.
                self.flags.add("installed")
            if matches(path, "composer.json", "composer.lock"):
                self.flags.update(("composer", "license"))
        elif path == "phpstan.neon":
            self.flags.add("analyse")
        elif matches(path, "app/*", "routes/*"):
            # An unclassified runtime component may have transitive
            # consumers across the actual installed connectors as well.
            self.broad()
            self.flags.add("installed")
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
                "updater_cases": [case for case in UPDATER_CASES if case in self.updater_cases],
                "browser_cases": [case for case in BROWSER_CASES if case in self.browser_cases]}


def changed_paths(base: str, head: str) -> list[tuple[str, str]]:
    changed = git("diff", "--name-status", "-z", "--no-renames", base, head, "--")
    entries = changed.decode().rstrip("\0").split("\0") if changed else []
    if len(entries) % 2:
        raise ValueError("Malformed git diff")
    return list(zip(entries[::2], entries[1::2]))


def compare_plan(files: set[str], base: str, head: str, paths=None, *, log=False):
    plan = Plan(files)
    try:
        if paths is None:
            paths = changed_paths(base, head)
        for status, path in paths:
            check_contract = path in ("RELEASE_NOTES.md", "docs/CONFIGURATION.md") or matches(
                path, "app/*", "config/*", "bootstrap/*", "routes/*", "database/*")
            copy_candidate = status == "M" and matches(path, "resources/views/admin/*", "resources/views/oauth/*")
            php_candidate = status == "M" and path.endswith(".php") and matches(
                path, "app/*", "config/*", "bootstrap/*", "routes/*", "database/*", "tests/Unit/*", "tests/Feature/*")
            workflow_candidate = status == "M" and path == ".github/workflows/ci.yml"
            env_candidate = status == "M" and path in (".env.example", ".env.testing")
            compare_source = check_contract or copy_candidate or php_candidate or workflow_candidate or env_candidate
            previous = read_at(base, path) if (
                compare_source or (matches(path, "tests/*Test.php") and status != "A")) else None
            new_source = read_at(head, path) if compare_source else None
            if (env_candidate and previous is not None and new_source is not None
                    and env_template_nonfunctional_change(previous, new_source)
                    and same_mode(base, head, path)):
                plan.nonfunctional_paths.add(path)
                if path == ".env.example":
                    plan.flags.add("configuration")
                if log:
                    print(f"Nonfunctional environment-template prose change: {path}")
                continue
            contract = (not check_contract or previous is None or new_source is None or
                        contract_signature(path, previous) != contract_signature(path, new_source))
            if (php_candidate and (not check_contract or not contract)
                    and previous is not None and new_source is not None
                    and php_nonfunctional_change(previous, new_source)):
                if same_mode(base, head, path):
                    plan.nonfunctional_paths.add(path)
                    if log:
                        print(f"Nonfunctional PHP comment/whitespace change: {path}")
                    continue
            if copy_candidate and not same_mode(base, head, path):
                new_source = None
            plan.add(path, contract_changed=contract, status=status, previous=previous, new_source=new_source)
        if log:
            print("Compared paths:", json.dumps(paths))
    except (subprocess.SubprocessError, UnicodeError, OSError, ValueError) as error:
        print(f"::warning::Exact comparison unavailable ({error}); selecting full validation.")
        plan.full()
    return plan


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
        plan = Plan(files)
        plan.full()
    else:
        plan = compare_plan(files, args.base, args.head, log=True)
    proof_name = ""
    output = plan.output()
    if args.reuse_event and not args.full and os.environ.get("GITHUB_REPOSITORY"):
        output, proof_name = apply_evidence(plan, args.base, args.head, args.reuse_event, args.pr_head,
                                            os.environ["GITHUB_REPOSITORY"])
    if proof_name and args.proof_file:
        args.proof_file.write_text(json.dumps({
            "schema": 3, "repository": os.environ["GITHUB_REPOSITORY"],
            "run_id": int(os.environ["GITHUB_RUN_ID"]),
            "attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
            "base_sha": args.base, "source": args.pr_head,
            "base": validation_fingerprint(args.base),
            "candidate": validation_fingerprint(args.head),
            "plan": plan_digest(output), "executed": output,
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
