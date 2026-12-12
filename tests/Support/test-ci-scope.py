#!/usr/bin/env python3
"""Regression coverage for affected CI routing; no product installation needed."""
import importlib.util
import json
import os
import subprocess
import tempfile
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("ci_scope", ROOT / "bin/ci-scope.py")
scope = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scope)
runner_spec = importlib.util.spec_from_file_location("ci_phpunit", ROOT / scope.PHPUNIT_RUNNER)
runner = importlib.util.module_from_spec(runner_spec)
runner_spec.loader.exec_module(runner)


class RoutingTest(unittest.TestCase):
    files = {path for path in scope.current_files() if (ROOT / path).is_file()}

    def plan(self, *paths, **kwargs):
        plan = scope.Plan(self.files)
        for path in paths:
            plan.add(path, **kwargs)
        return plan.output()

    def test_readme_docs_and_unchanged_structured_metadata(self):
        p = self.plan("README.md", "docs/DEVELOPMENT.md", "docs/ARCHITECTURE.md",
                      "RELEASE_NOTES.md", "docs/CONFIGURATION.md", contract_changed=False)
        self.assertFalse(p["php"])
        self.assertEqual([], p["tests"])
        self.assertEqual("", p["database"])
        self.assertFalse(any(p[flag] for flag in scope.LANES))

    def test_release_version_not_full_regression(self):
        p = self.plan("VERSION", "RELEASE_NOTES.md")
        self.assertTrue(p["release_metadata"])
        self.assertTrue(p["package"])
        self.assertFalse(p["php"])
        self.assertFalse(p["ssh_job"])
        self.assertFalse(p["installed"])

    def test_environment_template_prose_is_not_a_runtime_configuration_change(self):
        path = ".env.example"
        old = ('APP_NAME="MCP Gateway"\nMAIL_FROM_NAME="${APP_NAME}"\n'
               '# SESSION_SECURE_COOKIE=true\n# Previous explanation.\nLOG_CHANNEL=daily\n')
        new = old.replace("# Previous explanation.", "# Default log rotation.\n\n# Operator explanation.")
        with patch.object(scope, "read_at", side_effect=(old, new)), \
             patch.object(scope, "same_mode", return_value=True):
            plan = scope.compare_plan(self.files, "base", "head", [("M", path)])
        self.assertEqual({path}, plan.nonfunctional_paths)
        self.assertEqual({"metadata"}, set(scope.execution_groups(plan.output())))
        self.assertTrue(plan.output()["configuration"])
        plan.add("VERSION")
        self.assertEqual({"metadata", "package"}, set(scope.execution_groups(plan.output())))

    def test_environment_template_ambiguous_or_changed_entries_keep_runtime_checks(self):
        path = ".env.example"
        examples = (
            ("APP_NAME=Gateway\n# Explain.\n", "APP_NAME=Other\n# Explain.\n"),
            ("FOO=1\n# BAR=2\n", "FOO=1\n# BAR=3\n"),
            ("FOO=1\n# BAR=2\n", "FOO=1\n# Explain.\n"),
            ("FOO=1\n# BAR=2\n", "FOO=1\nBAR=2\n"),
            ("FOO=1\n# Explain.\n", "FOO=1\n# BAR=2\n"),
            ('FOO="one\n# old\ntwo"\n', 'FOO="one\n# new\ntwo"\n'),
            ('FOO="one\\"two"\n# old\n', 'FOO="one\\"two"\n# new\n'),
            ("FOO=one\\\n# old\n", "FOO=one\\\n# new\n"),
            ("FOO='a=\"'\n# old\n", "FOO='a=\"'\n# new\n"),
            ("FOO=1 # inline\n# old\n", "FOO=1 # inline\n# new\n"),
            ("FOO=1\r\n# old\r\n", "FOO=1\r\n# new\r\n"),
            ("FOO=1\n# old\n", "FOO=1\n# new\u2028BAR=2\n"),
            ("FOO=1\n# old\n", "FOO=1\n# new"),
            ("FOO=1\n# old\n", "FOO=1\nFOO=1\n# old\n"),
            ("FOO=1\n# export BAR=2\n", "FOO=1\n# export BAR=3\n"),
        )
        for old, new in examples:
            with self.subTest(old=old, new=new), \
                 patch.object(scope, "read_at", side_effect=(old, new)), \
                 patch.object(scope, "same_mode", return_value=True):
                plan = scope.compare_plan(self.files, "base", "head", [("M", path)])
                self.assertTrue(plan.output()["configuration"])
                self.assertTrue(plan.output()["php"])
                self.assertTrue(plan.output()["package"])
                self.assertNotIn(path, plan.nonfunctional_paths)
        for old, new in ((None, "# new\nFOO=1\n"), ("# old\nFOO=1\n", None),
                         ("# old\nFOO=1\n", "# new\nFOO=1\n")):
            with patch.object(scope, "read_at", side_effect=(old, new)), \
                 patch.object(scope, "same_mode", return_value=False):
                plan = scope.compare_plan(self.files, "base", "head", [("M", path)])
                self.assertTrue(plan.output()["php"])
                self.assertTrue(plan.output()["package"])

    def test_configuration_inventory_only(self):
        p = self.plan("docs/CONFIGURATION.md")
        self.assertTrue(p["configuration"])
        self.assertFalse(p["php"])
        self.assertFalse(p["package"])

    def test_unit_edit_only_runs_that_unit(self):
        path = "tests/Unit/Support/OperationTimingTest.php"
        p = self.plan(path)
        self.assertEqual([path], p["tests"])
        self.assertEqual([path], p["lint"])
        self.assertFalse(p["analyse"])
        self.assertFalse(p["ssh_fixture"])
        self.assertEqual("", p["database"])

    def test_changed_db_group_in_old_test_is_preserved(self):
        p = self.plan("tests/Unit/Support/OperationTimingTest.php", previous="database-concurrency")
        self.assertEqual("database-concurrency", p["database"])

    def test_styles_do_not_trigger_backend_lanes(self):
        p = self.plan("public/css/admin.css")
        self.assertTrue(p["browser"])
        self.assertEqual(["tests/Feature/Admin/AdminShellPresentationTest.php",
                          "tests/Feature/Admin/AdminUiPresentationTest.php"], p["tests"])
        self.assertFalse(p["ssh_fixture"])
        self.assertFalse(p["package"])
        self.assertFalse(p["analyse"])
        self.assertEqual("", p["database"])

    def test_public_layout_change_needs_package(self):
        self.assertTrue(self.plan("public/css/new.css", status="A")["package"])

    def test_arvan_does_not_trigger_unrelated_real_ssh(self):
        p = self.plan("app/Infrastructure/Connectors/ArvanCloud/ArvanApiTargetAdapter.php",
                      contract_changed=False)
        self.assertTrue(p["analyse"])
        self.assertIn("tests/Feature/ArvanCloud/ArvanApiConnectorTest.php", p["tests"])
        self.assertFalse(p["ssh_fixture"])
        self.assertFalse(p["ssh_job"])
        self.assertFalse(p["installed"])
        self.assertFalse(p["configuration"])

    def test_http_api_owners_include_transitive_rest_and_arvan_consumers(self):
        for path in sorted(f for f in self.files if f.startswith("app/Infrastructure/Http/Api/")) + [
            "app/Application/Discovery/HttpCapabilityProjection.php",
        ]:
            with self.subTest(path=path):
                p = self.plan(path, contract_changed=False)
                self.assertIn("tests/Feature/GenericRest/RestApiConnectorTest.php", p["tests"])
                self.assertIn("tests/Feature/Mcp/CapabilityDiscoveryTest.php", p["tests"])
                self.assertTrue(p["installed"])
                self.assertFalse(p["ssh_job"])
                self.assertFalse(p["reverse_e2e"])
                self.assertEqual(path.rsplit("/", 1)[-1] in (
                    "ApiCredentialEcho.php", "OpenApiOperationCatalog.php", "OpenApiDocumentReferences.php",
                    "OpenApiDocumentRepresentation.php", "OpenApiDocumentNumber.php"),
                    p["package"])
                self.assertNotIn("tests/Feature/Mcp/SshJobMcpTest.php", p["tests"])
                rest_only = path.rsplit("/", 1)[-1] in (
                    "ApiOperationParameters.php", "ApiParameterSerializer.php", "ApiResponseProjection.php")
                self.assertEqual(not rest_only, "tests/Feature/ArvanCloud/ArvanApiConnectorTest.php" in p["tests"])
                # Previously executed relevant files/peer proof cannot be
                # credited across a change in their transitive inputs.
                remaining = scope.remove_proven(p, p, p)
                self.assertIn("tests/Feature/GenericRest/RestApiConnectorTest.php", remaining["tests"])
                self.assertTrue(remaining["installed"])

    def test_generic_connector_leaf_routes_preserve_real_owners_without_unrelated_lanes(self):
        for path in (
            "app/Application/Targets/RestApiOperations.php",
            "app/Infrastructure/Connectors/GenericRest/RestCatalogSource.php",
            "app/Infrastructure/Connectors/GenericRest/RestDocumentBundle.php",
            "app/Infrastructure/Mcp/RestMcpToolRegistrar.php",
            "app/Application/Discovery/RestCapabilityProvider.php",
        ):
            with self.subTest(path=path):
                p = self.plan(path, contract_changed=False)
                self.assertIn("tests/Feature/GenericRest/RestApiConnectorTest.php", p["tests"])
                self.assertIn("tests/Feature/Mcp/CapabilityDiscoveryTest.php", p["tests"])
                self.assertTrue(p["installed"])
                self.assertEqual({"admin-rest", "admin-discovery"}, set(p["browser_cases"]))
                self.assertFalse(p["ssh_fixture"])
                self.assertFalse(p["ssh_job"])
                self.assertFalse(p["reverse_e2e"])
                self.assertEqual(path.rsplit("/", 1)[-1] in (
                    "RestCatalogSource.php", "RestDocumentBundle.php"), p["package"])
                self.assertNotIn("tests/Feature/Mcp/WordpressTargetMcpRegressionTest.php", p["tests"])
        for path in (
            "app/Application/Targets/GenericMcpOperations.php",
            "app/Infrastructure/Connectors/GenericMcp/GenericMcpClient.php",
            "app/Infrastructure/Mcp/GenericMcpToolRegistrar.php",
            "app/Application/Discovery/GenericMcpCapabilityProvider.php",
        ):
            with self.subTest(path=path):
                p = self.plan(path, contract_changed=False)
                self.assertIn("tests/Feature/Mcp/GenericMcpTargetTest.php", p["tests"])
                self.assertIn("tests/Feature/Mcp/GenericMcpUserOAuthTest.php", p["tests"])
                self.assertIn("tests/Feature/Mcp/PrivateMcpBindingTest.php", p["tests"])
                self.assertIn("tests/Feature/Targets/SshPrivateMcpFixtureTest.php", p["tests"])
                self.assertTrue(p["installed"])
                self.assertTrue(p["ssh_fixture"])
                self.assertFalse(p["ssh_job"])
                self.assertFalse(p["reverse_e2e"])
                self.assertFalse(p["package"])
                self.assertEqual({"admin-personal-oauth", "admin-target-ux", "admin-discovery"}, set(p["browser_cases"]))
                self.assertNotIn("tests/Feature/Mcp/SshJobMcpTest.php", p["tests"])
                self.assertTrue(scope.remove_proven(p, p, p)["installed"])

    def test_outbound_and_downstream_oauth_cross_connector_owners(self):
        for path in sorted(f for f in self.files if f.startswith("app/Infrastructure/Mcp/OutboundMcp")):
            with self.subTest(path=path):
                p = self.plan(path, contract_changed=False)
                self.assertIn("tests/Feature/Mcp/GenericMcpTargetTest.php", p["tests"])
                self.assertIn("tests/Feature/Mcp/WordpressTargetMcpRegressionTest.php", p["tests"])
                self.assertIn("tests/Feature/Targets/SshPrivateMcpFixtureTest.php", p["tests"])
                self.assertTrue(p["installed"])
                self.assertTrue(p["ssh_fixture"])
        for path in sorted(f for f in self.files if f.startswith("app/Infrastructure/OAuth/DownstreamOAuth")) + [
            "config/bridge.php",
        ]:
            with self.subTest(path=path):
                p = self.plan(path, contract_changed=False)
                for name in ("tests/Feature/GenericRest/RestApiConnectorTest.php",
                             "tests/Feature/Mcp/GenericMcpUserOAuthTest.php",
                             "tests/Feature/Mcp/WordpressTargetMcpRegressionTest.php"):
                    self.assertIn(name, p["tests"])
                self.assertTrue(p["installed"])
                if path != "config/bridge.php":
                    self.assertIn("tests/Feature/Targets/DownstreamOAuthGrantLifecycleTest.php", p["tests"])

    def test_shared_downstream_entrypoints_and_adjacent_primitives(self):
        requested = self.plan("app/Application/Targets/RestApiOperations.php", contract_changed=False)
        self.assertTrue(requested["installed"])
        for path in (
            "app/Http/Controllers/OAuth/TargetOAuthCallbackController.php",
            "app/Http/Controllers/OAuth/DownstreamOAuthClientDocumentController.php",
            "app/Infrastructure/OAuth/OAuthBearerChallenge.php",
            "app/Infrastructure/OAuth/OAuthScopeSet.php",
            "app/Infrastructure/OAuth/GatewayBridgeClientIdentity.php",
            "app/Http/Controllers/OAuth/GatewayBridgeClientMetadataController.php",
            "app/Http/Controllers/OAuth/GatewayBridgeClientJwksController.php",
            "app/Application/Targets/TargetOAuthCallbackRouter.php",
            "app/Application/Targets/TargetOAuthCallbackHandler.php",
            "app/Application/Targets/IssuerBoundTargetOAuthCallbackHandler.php",
            "app/Application/Targets/TargetOAuthCallbackResult.php",
            "app/Application/Targets/PersonalOAuthCallback.php",
        ):
            with self.subTest(path=path):
                p = self.plan(path, contract_changed=False)
                for test in (
                    "tests/Feature/GenericRest/RestApiConnectorTest.php",
                    "tests/Feature/Mcp/GenericMcpUserOAuthTest.php",
                    "tests/Feature/Targets/WpAiBridgeTargetConnectionTest.php",
                    "tests/Feature/Targets/DownstreamOAuthDiscoveryTest.php",
                    "tests/Feature/Targets/DownstreamOAuthGrantLifecycleTest.php",
                    "tests/Feature/Targets/DownstreamOAuthPersonalLifecycleTest.php",
                    "tests/Unit/TargetOAuthCallbackRouterTest.php",
                    "tests/Feature/Security/IntegratedSafeguardsTest.php",
                ):
                    self.assertIn(test, p["tests"])
                self.assertTrue(p["installed"])
                self.assertFalse(p["upstream"])
                self.assertFalse(p["ssh_job"])
                self.assertFalse(p["reverse_e2e"])
                self.assertFalse(p["relay"])
                self.assertIn("admin-personal-oauth", p["browser_cases"])
                self.assertIn("admin-rest", p["browser_cases"])
                remaining = scope.remove_proven(requested, requested, p)
                self.assertTrue(remaining["installed"])
                self.assertIn("tests/Feature/GenericRest/RestApiConnectorTest.php", remaining["tests"])
        # An inbound scope policy is not the downstream scope set. A
        # public metadata dependency still owns its own focused live lane.
        for path in ("app/Infrastructure/OAuth/OAuthScopePolicy.php",
                     "app/Infrastructure/OAuth/DcrClientSecretAuthenticator.php",
                     "app/Infrastructure/OAuth/ChatGptClientMetadata.php"):
            with self.subTest(path=path):
                p = self.plan(path, contract_changed=False)
                self.assertNotIn("tests/Feature/GenericRest/RestApiConnectorTest.php", p["tests"])
                self.assertNotIn("tests/Feature/Targets/DownstreamOAuthGrantLifecycleTest.php", p["tests"])
                self.assertFalse(p["installed"])
                self.assertFalse(p["package"])

    def test_shared_relay_owners_retain_cross_provider_receipts_and_native_proof(self):
        # A previously successful REST installed receipt was incorrectly
        # credited against a functional ConnectionRelayRoutes delta.
        requested = self.plan("app/Application/Targets/RestApiOperations.php", contract_changed=False)
        self.assertTrue(requested["installed"])
        unrelated = self.plan("app/Infrastructure/Connectors/SshDirect/SftpDirectoryPaginator.php",
                              contract_changed=False)
        self.assertFalse(scope.remove_proven(requested, requested, unrelated)["installed"])
        for path in (
            "app/Infrastructure/Connectors/Relay/ConnectionRelayRoutes.php",
            "app/Infrastructure/Connectors/Relay/ConnectionRelay.php",
            "app/Infrastructure/Connectors/Relay/ConnectionRelayUnavailable.php",
            "app/Infrastructure/Connectors/Relay/LocalSocks5Route.php",
            "app/Application/Targets/ConnectionRelayAdministration.php",
            "app/Application/Targets/TargetTransportBinding.php",
            "app/Http/Controllers/Admin/ConnectionRelayController.php",
            "app/Http/Controllers/Admin/TargetConnectionRelayController.php",
        ):
            with self.subTest(path=path):
                p = self.plan(path, contract_changed=False)
                for test in (
                    "tests/Feature/GenericRest/RestApiConnectorTest.php",
                    "tests/Feature/Mcp/GenericMcpUserOAuthTest.php",
                    "tests/Feature/ArvanCloud/ArvanApiConnectorTest.php",
                    "tests/Feature/Targets/WpAiBridgeTargetConnectionTest.php",
                    "tests/Feature/Targets/SshPrivateMcpFixtureTest.php",
                    "tests/Feature/Targets/ConnectionRelayOpenSshFixtureTest.php",
                    "tests/Feature/Admin/ConnectionRelayAdminTest.php",
                ):
                    self.assertIn(test, p["tests"])
                self.assertTrue(p["ssh_fixture"])
                self.assertTrue(p["relay"])
                self.assertTrue(p["ssh_job"])
                self.assertTrue(p["installed"])
                self.assertFalse(p["reverse_host"])
                self.assertFalse(p["upstream"])
                self.assertEqual(path.rsplit("/", 1)[-1] in (
                    "ConnectionRelayRoutes.php", "TargetTransportBinding.php"), p["reverse_e2e"])
                self.assertIn("admin-experience", p["browser_cases"])
                remaining = scope.remove_proven(requested, requested, p)
                self.assertTrue(remaining["installed"])
                self.assertIn("tests/Feature/GenericRest/RestApiConnectorTest.php", remaining["tests"])
                jobs = scope.required_job_steps(remaining)
                self.assertEqual({
                    "installed-mixed / installed-mixed (0.6.1, 0)",
                    "installed-mixed / installed-mixed (0.7.2, 0)",
                }, {name for name in jobs if name.startswith("installed-mixed /")})
        path = "app/Infrastructure/Connectors/Relay/ConnectionRelayRoutes.php"
        old = (ROOT / path).read_text()
        new = old.replace("allowReverse: true", "allowReverse: false")
        self.assertNotEqual(old, new)
        with patch.object(scope, "read_at", side_effect=(old, new)), \
             patch.object(scope, "same_mode", return_value=True):
            affected = scope.compare_plan(self.files, "base", "head", [("M", path)]).output()
        self.assertTrue(scope.remove_proven(requested, requested, affected)["installed"])
        if scope.shutil.which("php"):
            with patch.object(scope, "read_at", side_effect=(old, old + "\n// Route ownership explanation.\n")), \
                 patch.object(scope, "same_mode", return_value=True):
                affected = scope.compare_plan(self.files, "base", "head", [("M", path)]).output()
            self.assertFalse(scope.remove_proven(requested, requested, affected)["installed"])
        # Onboarding owns the real installed prepared identity and native
        # host installation. The host installer itself is not a peer input.
        p = self.plan("app/Infrastructure/Connectors/Relay/ConnectionRelayOnboarding.php", contract_changed=False)
        self.assertTrue(p["installed"])
        self.assertTrue(p["package"])
        self.assertTrue(p["relay"])
        self.assertFalse(p["ssh_job"])
        self.assertFalse(p["reverse_e2e"])
        for path in ("app/Infrastructure/Connectors/Relay/ConnectionRelayHostService.php",
                     "app/Console/Commands/InstallConnectionRelay.php",
                     "app/Infrastructure/Connectors/Relay/Socks5NumericDialer.php"):
            with self.subTest(path=path):
                p = self.plan(path, contract_changed=False)
                self.assertTrue(p["relay"])
                self.assertFalse(p["installed"])
                self.assertFalse(p["reverse_e2e"])
                self.assertFalse(p["package"])
                self.assertNotIn("tests/Feature/GenericRest/RestApiConnectorTest.php", p["tests"])
        p = self.plan("resources/views/admin/connection-relays/index.blade.php", contract_changed=False)
        self.assertTrue(p["browser"])
        self.assertFalse(p["relay"])
        self.assertFalse(p["installed"])
        self.assertFalse(p["package"])

    def test_populated_native_restore_owns_persisted_document_and_grant_inputs(self):
        # The existing native backup/restore fixture is a package consumer
        # independently of installed HTTPS and local REST test selection.
        requested = self.plan("VERSION")
        self.assertTrue(requested["package"])
        for path in (
            "app/Infrastructure/Connectors/GenericRest/RestCatalogSource.php",
            "app/Infrastructure/Connectors/GenericRest/RestDocumentBundle.php",
            "app/Infrastructure/Http/Api/OpenApiOperationCatalog.php",
            "app/Infrastructure/Http/Api/OpenApiDocumentReferences.php",
            "app/Infrastructure/Http/Api/OpenApiDocumentRepresentation.php",
            "app/Infrastructure/Http/Api/OpenApiDocumentNumber.php",
            "app/Support/JsonFidelity.php",
            "app/Support/ValidatedJsonTokens.php",
            "app/Infrastructure/Http/Api/ApiCredentialEcho.php",
            "app/Infrastructure/Connectors/GenericRest/GenericRestTargetConfig.php",
            "app/Infrastructure/Connectors/GenericRest/GenericRestTargetVault.php",
            "app/Infrastructure/Connectors/GenericRest/RestAuthentication.php",
            "app/Infrastructure/OAuth/DownstreamOAuthTokens.php",
            "app/Infrastructure/OAuth/DownstreamOAuthVault.php",
            "app/Infrastructure/OAuth/DownstreamOAuthLifecycle.php",
            "app/Infrastructure/OAuth/OAuthScopeSet.php",
            "config/bridge.php",
        ):
            with self.subTest(path=path):
                p = self.plan(path, contract_changed=False)
                self.assertTrue(p["package"])
                self.assertTrue(scope.remove_proven(requested, requested, p)["package"])
                self.assertIn("Verify released-baseline browser updates",
                              scope.required_job_steps(p)["update-package / upgrade-from-released-baselines"])
        for path in (
            "app/Application/Targets/RestApiOperations.php",
            "app/Infrastructure/Mcp/RestMcpToolRegistrar.php",
            "app/Infrastructure/Http/Api/ApiParameterSerializer.php",
            "app/Infrastructure/Http/Api/ApiOperationParameters.php",
            "app/Infrastructure/Http/Api/ApiResponseProjection.php",
            "app/Application/Discovery/HttpCapabilityProjection.php",
            "tests/Browser/admin-rest.cjs",
            "docs/GENERIC-REST-CONNECTOR.md",
        ):
            with self.subTest(path=path):
                self.assertFalse(self.plan(path, contract_changed=False)["package"])
        # Actual shipped functional changes can independently invalidate an
        # already requested package proof (apply_evidence); the negative
        # assertions above concern initial selection, not that reuse rule.
        path = "app/Infrastructure/Connectors/GenericRest/RestDocumentBundle.php"
        old = (ROOT / path).read_text()
        new = old.replace("gateway-upload.invalid", "gateway-upload.example.invalid")
        self.assertNotEqual(old, new)
        with patch.object(scope, "read_at", side_effect=(old, new)), \
             patch.object(scope, "same_mode", return_value=True):
            affected = scope.compare_plan(self.files, "base", "head", [("M", path)]).output()
        self.assertTrue(affected["package"])
        self.assertTrue(scope.remove_proven(requested, requested, affected)["package"])
        if scope.shutil.which("php"):
            with patch.object(scope, "read_at", side_effect=(old, old + "\n// Restore fixture explanation.\n")), \
                 patch.object(scope, "same_mode", return_value=True):
                affected = scope.compare_plan(self.files, "base", "head", [("M", path)]).output()
            self.assertFalse(affected["package"])
            self.assertFalse(scope.remove_proven(requested, requested, affected)["package"])

    def test_shared_and_unclassified_runtime_have_concrete_cross_provider_coverage(self):
        requested = self.plan("app/Application/Targets/RestApiOperations.php", contract_changed=False)
        for path in ("app/Application/Access/OperationAdmission.php",
                     "app/Application/Targets/TargetOperationGate.php",
                     "app/UnclassifiedRuntime.php",
                     "app/Infrastructure/Connectors/Relay/UnclassifiedRuntime.php",
                     "app/Infrastructure/OAuth/UnclassifiedRuntime.php",
                     "app/Http/Controllers/OAuth/UnclassifiedController.php",
                     "config/database.php", "config/unclassified.php"):
            with self.subTest(path=path):
                p = self.plan(path, contract_changed=False)
                for test in (
                    "tests/Feature/GenericRest/RestApiConnectorTest.php",
                    "tests/Feature/Mcp/GenericMcpUserOAuthTest.php",
                    "tests/Feature/ArvanCloud/ArvanApiConnectorTest.php",
                    "tests/Feature/Targets/WpAiBridgeTargetConnectionTest.php",
                    "tests/Feature/Targets/SshPrivateMcpFixtureTest.php",
                ):
                    self.assertIn(test, p["tests"])
                self.assertTrue(p["installed"])
                self.assertTrue(scope.remove_proven(requested, requested, p)["installed"])

    def test_shared_authority_and_provider_config_invalidate_installed_receipts(self):
        for path in (
            "app/Application/Access/OperationAdmission.php",
            "app/Application/Access/VerifiedExecutionContext.php",
            "app/Application/Access/AuthorizationRevision.php",
            "app/Domain/Targets/TargetCredential.php",
            "app/Application/Targets/TargetRouteAvailability.php",
            "app/Infrastructure/Http/SafeHttpResponse.php",
            "app/Infrastructure/Http/OutboundHttpBudget.php",
            "app/Infrastructure/Mcp/BoundMcpTarget.php",
            "app/Infrastructure/Mcp/VerifiedMcpCaller.php",
            "config/generic_mcp.php", "config/mcp.php", "config/oauth.php", "config/ssh.php",
        ):
            with self.subTest(path=path):
                p = self.plan(path, contract_changed=False)
                self.assertTrue(p["installed"])
                self.assertTrue(p["tests"])
                self.assertTrue(scope.remove_proven(p, p, p)["installed"])

    def test_private_mcp_fixture_runs_exact_real_consumer(self):
        p = self.plan("tests/Support/private-mcp-fixture.py")
        self.assertEqual(["tests/Feature/Targets/SshPrivateMcpFixtureTest.php"], p["tests"])
        self.assertTrue(p["ssh_fixture"])
        self.assertFalse(p["ssh_job"])
        self.assertFalse(p["installed"])
        self.assertEqual({"quality"}, set(scope.execution_groups(p)))

    def test_testing_environment_prose_does_not_install_or_test(self):
        path = ".env.testing"
        old = (ROOT / path).read_text()
        for new, equivalent in ((old + "# Test fixture explanation.\n", True),
                                (old.replace("APP_ENV=testing", "APP_ENV=local"), False),
                                (old + "APP_ENV=local\n", False)):
            with self.subTest(equivalent=equivalent, new=new[-40:]), \
                 patch.object(scope, "read_at", side_effect=(old, new)), \
                 patch.object(scope, "same_mode", return_value=True):
                plan = scope.compare_plan(self.files, "base", "head", [("M", path)])
                if equivalent:
                    self.assertEqual({}, scope.execution_groups(plan.output()))
                    self.assertIn(path, plan.nonfunctional_paths)
                else:
                    self.assertTrue(plan.output()["php"])
                    self.assertTrue(plan.output()["ssh_job"])
                    self.assertNotIn(path, plan.nonfunctional_paths)

    def test_chatgpt_metadata_only(self):
        p = self.plan("app/Infrastructure/OAuth/ChatGptClientMetadata.php", contract_changed=False)
        self.assertIn("tests/Unit/Infrastructure/OAuth/ChatGptClientMetadataTest.php", p["tests"])
        self.assertTrue(p["upstream"])
        self.assertFalse(p["ssh_job"])
        self.assertFalse(p["package"])

    def test_ssh_job_keeps_actual_transport_proof(self):
        p = self.plan("app/Application/Targets/SshJobCoordinator.php", contract_changed=False)
        self.assertTrue(p["ssh_job"])
        self.assertTrue(p["ssh_fixture"])
        self.assertFalse(p["installed"])
        self.assertFalse(p["reverse_host"])
        self.assertFalse(p["package"])

    def test_exact_external_bridge_and_host_fixture(self):
        p = self.plan("tests/Contract/wp_ai_bridge_ambiguous_client_auth.php")
        self.assertTrue(p["bridge"])
        self.assertFalse(p["tests"])
        self.assertFalse(p["installed"])
        p = self.plan("tests/Support/managed-reverse-host-ci-fixture.sh")
        self.assertTrue(p["reverse_host"])
        self.assertFalse(p["php"])

    def test_shared_runtime_is_conservative(self):
        p = self.plan("app/Application/Targets/TargetOperationGate.php", contract_changed=False)
        self.assertEqual(set(scope.DB_GROUPS), set(p["database"].split()))
        self.assertTrue(p["ssh_fixture"])
        self.assertTrue(p["installed"])
        self.assertTrue(p["browser"])
        self.assertFalse(p["reverse_host"])

    def test_schema_dependency_and_updater(self):
        for path in ("database/migrations/example.php", "composer.lock"):
            p = self.plan(path)
            self.assertTrue(p["package"])
            self.assertTrue(p["tests"])
            self.assertTrue(p["database"])
        p = self.plan("bin/mcp-gateway-web-updater.php")
        self.assertTrue(p["package"])
        self.assertTrue(p["updater"])
        self.assertFalse(p["tests"])

    def test_mixed_change_union_no_duplicates(self):
        test = "tests/Unit/Support/OperationTimingTest.php"
        p = self.plan(test, test, "VERSION", "README.md")
        self.assertEqual([test], p["tests"])
        self.assertTrue(p["package"])

    def test_deleted_test_runs_remaining_peers(self):
        p = self.plan("tests/Unit/Support/RemovedTest.php", status="D")
        self.assertIn("tests/Unit/Support/OperationTimingTest.php", p["tests"])
        self.assertFalse(p["ssh_fixture"])

    def test_unknown_path_and_full_manual_coverage(self):
        p = self.plan("new-runtime-file")
        expected = {f for f in self.files if f.endswith("Test.php") and
                    f.startswith(("tests/Unit/", "tests/Feature/"))}
        expected.remove(scope.SYSTEMD_TEST)
        db_only = {f for f in expected if "#[Group('mariadb-only')]" in (ROOT / f).read_text()}
        expected -= db_only
        self.assertEqual(expected, set(p["tests"]))
        self.assertEqual(set(scope.DB_GROUPS), set(p["database_plan"]))
        self.assertTrue(all(any(group in (ROOT / f).read_text() for group in p["database_plan"]) for f in db_only))
        self.assertTrue(all(p[flag] for flag in scope.LANES))
        self.assertEqual(len(expected), len(p["tests"]))

    def test_systemd_fixture_has_its_own_lane(self):
        p = self.plan(scope.SYSTEMD_TEST)
        self.assertTrue(p["ssh_job"])
        self.assertFalse(p["tests"])
        self.assertFalse(p["ssh_fixture"])

    def test_fingerprint_ignores_only_unshipped_prose(self):
        def tree(readme, runtime, config):
            return (f"100644 blob {readme}\tREADME.md\0"
                    f"100644 blob {runtime}\tapp/Service.php\0"
                    f"100644 blob {config}\tdocs/CONFIGURATION.md\0").encode()
        begin = "## Complete `.env.example` key reference\n"
        end = "\n## Operational cautions"
        original_config = begin + "| `FOO` | A |" + end
        revised_config = begin + "| `FOO` | B |" + end
        changed_config = begin + "| `BAR` | B |" + end
        with patch.object(scope, "git", side_effect=(tree("a", "b", "c"),
                                                    tree("z", "b", "d"),
                                                    tree("a", "x", "c"),
                                                    tree("a", "b", "x"))), \
             patch.object(scope, "read_at", side_effect=(original_config, revised_config,
                                                        original_config, changed_config)):
            original = scope.validation_fingerprint("base")
            self.assertEqual(original, scope.validation_fingerprint("docs"))
            self.assertNotEqual(original, scope.validation_fingerprint("runtime"))
            self.assertNotEqual(original, scope.validation_fingerprint("config"))

    def test_previous_success_reused_only_with_verified_source_and_attempt(self):
        repo = "AChWorks/mcp-gateway"
        sha, base = "a" * 40, "b" * 40
        name = scope.proof_identity(base)
        output = self.plan("tests/Unit/Support/OperationTimingTest.php")
        empty = scope.Plan(self.files).output()
        artifact = {"name": name, "expired": False, "workflow_run": {"id": 123}}
        run = {"path": ".github/workflows/ci.yml", "event": "pull_request",
               "status": "completed", "conclusion": "success", "head_sha": sha,
               "head_repository": {"full_name": repo}, "run_attempt": 2}
        proof = {"schema": 3, "repository": repo, "run_id": 123, "attempt": 2,
                 "base_sha": base, "source": sha, "candidate": "wanted",
                 "base": "wanted", "plan": scope.plan_digest(output), "executed": output}
        jobs = [{"name": job, "conclusion": "success",
                 "steps": [{"name": step, "conclusion": "success"} for step in steps]}
                for job, steps in scope.required_job_steps(output).items()]
        cases = (
            ({}, {}, jobs, True),
            ({"conclusion": "failure"}, {}, jobs, False),
            ({"status": "in_progress"}, {}, jobs, False),
            ({"path": ".github/workflows/other.yml"}, {}, jobs, False),
            ({"event": "push"}, {}, jobs, False),
            ({"head_repository": {"full_name": "other/fork"}}, {}, jobs, False),
            ({}, {"attempt": 1}, jobs, False),
            ({}, {"plan": "unrelated"}, jobs, False),
            ({}, {"source": "c" * 40}, jobs, False),
            ({}, {"base_sha": "c" * 40}, jobs, False),
            ({}, {"candidate": "unrelated"}, jobs, False),
            ({}, {"executed": empty}, jobs, False),
            ({}, {}, jobs[:-1], False),
            ({}, {}, [jobs[0], jobs[1] | {"steps": []}], False),
            ({}, {}, [jobs[0], jobs[1] | {"conclusion": "skipped"}], False),
        )
        for changes, proof_changes, actual_jobs, accepted in cases:
            with self.subTest(changes=changes, proof=proof_changes, jobs=actual_jobs):
                with patch.object(scope, "api", side_effect=(run | changes,
                                                           {"total_count": len(actual_jobs), "jobs": actual_jobs})), \
                     patch.object(scope, "load_proof", return_value=proof | proof_changes), \
                     patch.object(scope, "git", return_value=b""), \
                     patch.object(scope, "ancestor", return_value=True), \
                     patch.object(scope, "validation_fingerprint", return_value="wanted"):
                    receipt = scope.direct_receipt(artifact, name, base, "wanted", repo, empty)
                    self.assertEqual((123, sha, "wanted", output) if accepted else None, receipt)

    def test_receipt_round_trip_preserves_database_order_and_all_selected_steps(self):
        repo = "AChWorks/mcp-gateway"
        base, head = "a" * 40, "b" * 40
        name = scope.proof_identity(base)
        plan = scope.Plan(self.files)
        plan.full()
        output = plan.output()
        proof = {"schema": 3, "repository": repo, "run_id": 123, "attempt": 1,
                 "base_sha": base, "source": head, "candidate": "source-fingerprint",
                 "base": "base-fingerprint", "plan": scope.plan_digest(output), "executed": output}
        # Actual upload uses sort_keys=True, including nested DB plan keys.
        proof = json.loads(json.dumps(proof, sort_keys=True))
        run = {"path": ".github/workflows/ci.yml", "event": "pull_request",
               "status": "completed", "conclusion": "success", "head_sha": head,
               "head_repository": {"full_name": repo}, "run_attempt": 1}
        jobs = [{"name": job, "conclusion": "success",
                 "steps": [{"name": step, "conclusion": "success"} for step in steps]}
                for job, steps in scope.required_job_steps(output).items()]
        artifact = {"name": name, "workflow_run": {"id": 123}, "expired": False}
        for count, expected in ((len(jobs), True), (len(jobs)+1, False)):
            with patch.object(scope, "api", side_effect=(run, {"total_count": count, "jobs": jobs})), \
                 patch.object(scope, "load_proof", return_value=proof), \
                 patch.object(scope, "git", return_value=b""), \
                 patch.object(scope, "ancestor", return_value=True), \
                 patch.object(scope, "validation_fingerprint", return_value="source-fingerprint"):
                result = scope.direct_receipt(artifact, name, base, "base-fingerprint", repo, scope.Plan(self.files).output())
                self.assertEqual(expected, result is not None)

    def test_proof_requires_every_installed_matrix_entry(self):
        output = self.plan("app/Infrastructure/Mcp/OutboundMcpTransport.php", contract_changed=False)
        jobs = [{"name": job, "conclusion": "success",
                 "steps": [{"name": step, "conclusion": "success"} for step in steps]}
                for job, steps in scope.required_job_steps(output).items()]
        self.assertTrue(scope.successful_jobs(jobs, output))
        self.assertFalse(scope.successful_jobs(
            [job for job in jobs if "0.7.2" not in job["name"]], output))

    def test_reuse_fails_open_to_validation_and_no_chained_markers(self):
        plan = scope.Plan(self.files)
        plan.add("tests/Unit/Support/OperationTimingTest.php")
        with patch.object(scope, "validation_fingerprint", return_value="f" * 64), \
             patch.object(scope, "api", return_value={"artifacts": [{}]}), \
             patch.object(scope, "direct_receipt", return_value=(123, "prior", "f" * 64, plan.output())):
            output, marker = scope.apply_evidence(plan, "base", "head", "pull_request", "pr", "repo")
            self.assertFalse(output["php"])
            self.assertEqual("", marker)
        with patch.object(scope, "validation_fingerprint", return_value="f" * 64), \
             patch.object(scope, "api", side_effect=OSError("unavailable")):
            output, marker = scope.apply_evidence(plan, "base", "head", "push", "", "repo")
            self.assertTrue(output["php"])
            self.assertEqual("", marker)

    def test_package_pr_requires_exact_head_even_with_prior_proof(self):
        plan = scope.Plan(self.files)
        plan.add("VERSION")
        with patch.object(scope, "validation_fingerprint", return_value="f" * 64), \
             patch.object(scope, "read_at", return_value="3.3.1-rc.1"), \
             patch.object(scope, "api", return_value={"artifacts": [{}]}), \
             patch.object(scope, "direct_receipt", return_value=(123, "prior", "f" * 64, plan.output())), \
             patch.object(scope, "ancestor", return_value=True):
            output, marker = scope.apply_evidence(plan, "base", "head", "pull_request", "pr", "repo")
            self.assertTrue(output["package"])
            self.assertFalse(output["release_metadata"])
            self.assertTrue(marker)

    def test_stable_package_can_reuse_identical_successful_inputs(self):
        plan = scope.Plan(self.files)
        plan.add("VERSION")
        with patch.object(scope, "validation_fingerprint", return_value="f" * 64), \
             patch.object(scope, "read_at", return_value="3.3.1"), \
             patch.object(scope, "api", return_value={"artifacts": [{}]}), \
             patch.object(scope, "direct_receipt", return_value=(123, "prior", "f" * 64, plan.output())):
            output, marker = scope.apply_evidence(plan, "base", "head", "pull_request", "pr", "repo")
            self.assertFalse(output["package"])
            self.assertEqual("", marker)

    def test_all_execution_fields_have_a_single_receipt_owner(self):
        fields = [field for group in scope.PROOF_GROUPS.values() for field in group]
        self.assertEqual(set(fields), set(scope.Plan(self.files).output()))
        self.assertEqual(len(fields), len(set(fields)))

    def test_reuse_only_direct_unchanged_selected_units(self):
        plan = scope.Plan(self.files)
        plan.full()
        requested = plan.output()
        empty = scope.Plan(self.files).output()
        changed = self.plan("tests/Browser/admin-target-ux.cjs")
        remaining = scope.remove_proven(requested, requested, changed)
        self.assertEqual({"browser"}, set(scope.execution_groups(remaining)))
        self.assertEqual(["admin-target-ux"], remaining["browser_cases"])
        selected = self.plan("tests/Unit/Support/OperationTimingTest.php")
        remaining = scope.remove_proven(requested, requested, selected)
        self.assertEqual(["tests/Unit/Support/OperationTimingTest.php"], remaining["tests"])
        self.assertEqual(remaining["tests"], remaining["lint"])
        self.assertFalse(remaining["ssh_fixture"])
        self.assertFalse(remaining["analyse"])
        altered = requested | {"tests": requested["tests"][:-1]}
        remaining = scope.remove_proven(requested, altered, empty)
        self.assertEqual(requested["tests"][-1:], remaining["tests"])
        self.assertTrue(remaining["php"])
        self.assertTrue(scope.remove_proven(requested, requested, empty, exact_package=True)["package"])
        self.assertEqual(requested, scope.remove_proven(requested, empty, empty))
        self.assertEqual(empty, scope.remove_proven(requested, requested, empty))
        # An absent native SSH fixture is not evidence for SSH-dependent cases.
        remaining = scope.remove_proven(requested, requested | {"ssh_fixture": False}, empty)
        self.assertTrue(remaining["ssh_fixture"])
        self.assertTrue(all(scope.matches(path, *scope.SSH_FIXTURE_TESTS) for path in remaining["tests"]))

    def test_reuse_database_group_coverage_and_changed_group(self):
        requested = self.plan("tests/Feature/Admin/AdminLoginCollationMariaDbTest.php")
        prior = requested | {"database_plan": {"database-concurrency": []}}
        empty = scope.Plan(self.files).output()
        self.assertEqual({}, scope.remove_proven(requested, prior, empty)["database_plan"])
        self.assertEqual(requested["database_plan"], scope.remove_proven(requested, prior, requested)["database_plan"])

    def test_reuses_independent_receipts_without_chaining_skipped_jobs(self):
        plan = scope.Plan(self.files)
        plan.add("tests/Unit/Support/OperationTimingTest.php")
        plan.add("tests/Browser/admin-target-ux.cjs")
        requested = plan.output()
        first = self.plan("tests/Unit/Support/OperationTimingTest.php")
        second = self.plan("tests/Browser/admin-target-ux.cjs")
        # A direct receipt for quality, and an independently executed browser
        # receipt from another ancestor; neither claims the other job.
        with patch.object(scope, "validation_fingerprint", side_effect=["base", "new", "new"]), \
             patch.object(scope, "api", return_value={"artifacts": [{}, {}]}), \
             patch.object(scope, "direct_receipt", side_effect=[(1, "prior", "old", first), (2, "prior2", "new", second)]), \
             patch.object(scope, "ancestor", return_value=True), \
             patch.object(scope, "changed_paths", return_value=[("M", "tests/Browser/admin-target-ux.cjs")]):
            output, marker = scope.apply_evidence(plan, "base", "head", "pull_request", "pr", "repo")
            self.assertEqual(set(), set(scope.execution_groups(output)))
            self.assertEqual("", marker)
        self.assertEqual({"quality", "browser"}, set(scope.execution_groups(requested)))

    def test_nonfunctional_php_comments_do_not_hide_directives_or_code(self):
        import shutil
        if not shutil.which("php"):
            self.skipTest("Native PHP lexer unavailable; normal validation fallback")
        original = "<?php\n// Explain this value.\nfunction value(): int { return 1; }\n"
        self.assertTrue(scope.php_nonfunctional_change(original, original.replace("Explain this", "Describe the")))
        self.assertFalse(scope.php_nonfunctional_change(original, original.replace("return 1", "return 2")))
        self.assertFalse(scope.php_nonfunctional_change(original, original.replace("// Explain this value.", "// @phpstan-ignore-next-line")))
        self.assertFalse(scope.php_nonfunctional_change(original, original.replace("// Explain this value.", "/** Explain this value. */")))
        self.assertFalse(scope.php_nonfunctional_change(original, original.replace("return 1;", "return 1")))
        self.assertFalse(scope.php_nonfunctional_change("<?php return __LINE__;","<?php\n// comment\nreturn __LINE__;"))
        self.assertFalse(scope.php_nonfunctional_change("<?php return 'a // b';","<?php return 'a // c';"))
        with patch.object(scope.shutil, "which", return_value=None):
            self.assertFalse(scope.php_nonfunctional_change(original, original.replace("Explain", "Describe")))

    def test_installed_matrix_has_real_contract_owners(self):
        self.assertTrue(self.plan("app/Infrastructure/Mcp/GatewayToolResultHandler.php", contract_changed=False)["installed"])
        p = self.plan("app/Infrastructure/Mcp/OutboundMcpTransport.php", contract_changed=False)
        self.assertTrue(p["installed"])
        self.assertFalse(p["reverse_e2e"])
        p = self.plan("app/Application/Targets/WordpressTargetOperations.php", contract_changed=False)
        self.assertFalse(p["installed"])
        p = self.plan("app/Infrastructure/Activity/ActivityRetention.php", contract_changed=False)
        self.assertEqual("database-activity", p["database"])
        self.assertFalse(p["ssh_job"])
        self.assertFalse(p["installed"])
        self.assertFalse(p["package"])

    def test_db_test_and_helper_select_the_same_exact_case_file(self):
        path = "tests/Feature/Admin/AdminLoginCollationMariaDbTest.php"
        for changed in (path, "tests/Support/admin_concurrent_login_request.php"):
            p = self.plan(changed)
            self.assertEqual([], p["tests"])
            self.assertEqual({"database-concurrency": [path]}, p["database_plan"])
            self.assertFalse(p["ssh_fixture"])
            self.assertFalse(p["ssh_job"])
            self.assertFalse(p["browser"])
        self.assertEqual([], self.plan(path, "phpunit.xml")["database_plan"]["database-concurrency"])
        mixed = "tests/Feature/Batch/TargetBatchAuthorityMigrationTest.php"
        p = self.plan(mixed)
        self.assertEqual([mixed], p["tests"])
        self.assertEqual({"database-concurrency": [mixed]}, p["database_plan"])

    def test_unknown_fixture_keeps_conservative_scope(self):
        p = self.plan("tests/Support/new-shared-helper.php")
        self.assertGreater(len(p["tests"]), 100)
        self.assertTrue(p["ssh_job"])
        self.assertEqual(set(scope.DB_GROUPS), set(p["database_plan"]))

    def test_sftp_pagination_owns_actual_consumers(self):
        p = self.plan("app/Infrastructure/Connectors/SshDirect/SftpDirectoryPaginator.php", contract_changed=False)
        self.assertEqual(set(p["tests"]), {
            "tests/Feature/Targets/SshFileFixtureTest.php",
            "tests/Feature/Mcp/SshFileMcpTest.php",
            "tests/Feature/Admin/SshBrowserFileTest.php",
        })
        self.assertTrue(p["ssh_fixture"])
        self.assertFalse(p["database"])
        self.assertFalse(p["ssh_job"])
        self.assertFalse(p["installed"])

    def test_browser_cases_match_changed_scenario_and_union(self):
        p = self.plan("public/css/admin.css")
        self.assertEqual([case for case in scope.BROWSER_CASES if not case.endswith("-race")], p["browser_cases"])
        p = self.plan("tests/Browser/admin-user-state.cjs", "tests/Support/admin_feedback_http_concurrency.py")
        self.assertEqual(["admin-user-state", "feedback-race"], p["browser_cases"])
        p = self.plan("tests/Browser/admin-user-state.cjs", "routes/web.php")
        self.assertEqual(list(scope.BROWSER_CASES), p["browser_cases"])

    def test_scope_only_changes_do_not_requalify_product(self):
        p = self.plan("bin/ci-scope.py", "tests/Support/test-ci-scope.py")
        self.assertTrue(p["scope_test"])
        self.assertFalse(p["php"])
        self.assertFalse(p["database"])
        self.assertFalse(p["installed"])

    def test_batch_worker_keeps_real_and_database_batch_proof(self):
        p = self.plan("app/Application/Batch/TargetBatchWorker.php", contract_changed=False)
        self.assertIn("tests/Feature/Batch/TargetBatchOpenSshFixtureTest.php", p["tests"])
        self.assertIn("tests/Feature/Batch/TargetBatchMariaDbConcurrencyTest.php", p["database_plan"]["database-concurrency"])
        self.assertTrue(p["ssh_fixture"])
        self.assertFalse(p["ssh_job"])
        self.assertFalse(p["installed"])

    def test_unreferenced_and_referenced_copy_route_only_consumers(self):
        path = "resources/views/admin/example.blade.php"
        test = "tests/Feature/Admin/ExampleTest.php"
        browser = "tests/Browser/admin-experience.cjs"
        original = "<button type='submit'>{{ __('Synthetic action') }}</button>"
        updated = original.replace("Synthetic action", "Edited action")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, content in ((path, original), (test, "<?php // no label assertion"),
                                  (browser, "// no label selector")):
                file = root / name
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(content)
            with patch.object(scope, "ROOT", root):
                plan = scope.Plan({path, test, browser})
                plan.add(path, previous=original, new_source=updated, contract_changed=False)
                p = plan.output()
                self.assertFalse(any(p[flag] for flag in scope.LANES))
                self.assertFalse(p["php"])
                self.assertEqual({path}, plan.nonfunctional_paths)
                (root / test).write_text("<?php $this->assertSee('Synthetic action');")
                (root / browser).write_text("page.getByRole('button', {name: 'Synthetic action'})")
                plan = scope.Plan({path, test, browser})
                plan.add(path, previous=original, new_source=updated, contract_changed=False)
                p = plan.output()
                self.assertEqual([test], p["tests"])
                self.assertEqual(["admin-experience"], p["browser_cases"])
                self.assertFalse(p["ssh_fixture"])
                self.assertFalse(p["database"])

    def test_copy_classifier_does_not_hide_executable_changes(self):
        a = "<button type=\"submit\">{{ __('Filter') }}</button>"
        b = "<button type=\"submit\">{{ __('Apply filters') }}</button>"
        self.assertEqual([("Filter", "Apply filters")], scope.visible_copy_changes(a, b))
        for changed in (
            b.replace('type="submit"', 'type="button"'),
            b.replace("__('Apply filters')", "__($value)"),
            b.replace("__('Apply filters')", "__('Filter :count')"),
            b.replace("__('Apply filters')", "__('')"),
            b.replace("__('Apply filters')", "'<b>Apply</b>'"),
            b.replace("button>", "a>"),
            b + "\n@csrf",
        ):
            self.assertIsNone(scope.visible_copy_changes(a, changed), changed)
        for start, end in (
            ("<script>", "</script>"), ("@php", "@endphp"), ("@verbatim", "@endverbatim"),
            ("{{--", "--}}"), ("<!--", "-->"), ("<textarea>", "</textarea>"),
        ):
            self.assertIsNone(scope.visible_copy_changes(
                start + "\n" + a + "\n" + end, start + "\n" + b + "\n" + end))
        self.assertFalse(scope.references_copy("function filter() {}", [("Filter", "Apply filters")]))
        self.assertTrue(scope.references_copy("->assertSee('Filter')", [("Filter", "Apply filters")]))
        self.assertFalse(scope.references_copy("->assertSee('Target')", [("New Target", "Create Target")]))
        self.assertTrue(scope.references_copy("getByRole('button', {name: /^Manage /})",
                                              [("Manage user", "Edit user")]))
        self.assertTrue(scope.references_copy("getByText(/cannot be used.*Choose Direct/)",
                                              [("Relay cannot be used. Choose Direct", "Use another connection")]))
        self.assertTrue(scope.references_copy("getByRole('button', {name: /Pause Target|Resume Target/})",
                                              [("Pause Target", "Stop operations")]))

    def test_presentation_and_settings_routes_keep_relevant_owners(self):
        for path, expected in (
            ("app/Console/Commands/CreateAdministrator.php", "tests/Feature/Admin/CreateAdministratorCommandTest.php"),
            ("app/Support/AdminLoginIdentity.php", "tests/Feature/Admin/AdminAuthenticationTest.php"),
            ("app/Http/Controllers/Admin/ActivityController.php", "tests/Feature/Security/ActivityRetentionTest.php"),
            ("app/Support/OutboundDnsCompatibility.php", "tests/Unit/Support/OutboundDnsCompatibilityTest.php"),
            ("app/Support/TargetFormInput.php", "tests/Feature/Admin/TargetConfigurationAdminTest.php"),
            ("config/activity.php", "tests/Feature/Security/ActivityRetentionTest.php"),
            ("config/batch.php", "tests/Feature/Batch/TargetBatchCoreTest.php"),
        ):
            with self.subTest(path=path):
                p = self.plan(path, contract_changed=False)
                self.assertIn(expected, p["tests"])
                self.assertLess(len(p["tests"]), 50)
                self.assertFalse(p["package"])
                self.assertFalse(p["installed"])
                self.assertFalse(p["ssh_job"])
        for path in ("app/Application/Access/UserAccessManager.php", "app/Application/Access/TargetGroupManager.php"):
            p = self.plan(path, contract_changed=False)
            self.assertTrue(p["installed"])
            self.assertTrue(p["ssh_job"])
            self.assertEqual(set(scope.DB_GROUPS), set(p["database_plan"]))

    def test_updater_and_publication_test_changes_are_not_package_changes(self):
        guard = "bin/test-updater-recovery.php"
        p = self.plan(guard)
        self.assertEqual([guard], p["updater_cases"])
        self.assertFalse(p["package"])
        p = self.plan("bin/mcp-gateway-web-updater.php")
        self.assertTrue(p["package"])
        self.assertEqual(list(scope.UPDATER_CASES), p["updater_cases"])
        p = self.plan("bin/test_release_publication_guard.py")
        self.assertTrue(p["publication"])
        self.assertFalse(p["package"])
        p = self.plan("bin/test-v3-updater-http.sh")
        self.assertTrue(p["package"])
        self.assertFalse(p["updater"])

    def test_packaging_and_updater_php_files_receive_pint(self):
        paths = sorted(path for path in self.files if scope.matches(path, "bin/*.php"))
        self.assertIn("bin/test-v3-updater-runtime-identity.php", paths)
        for path in paths:
            with self.subTest(path=path):
                selected = self.plan(path)
                self.assertTrue(selected["php"])
                self.assertEqual([path], selected["lint"])
                self.assertFalse(selected["tests"])
                self.assertFalse(selected["analyse"])
        plan = scope.Plan(self.files)
        plan.full()
        self.assertTrue(set(paths).issubset(plan.output()["lint"]))
        self.assertFalse(self.plan("bin/test-v3-updater-http.sh")["lint"])

    def test_fixture_does_not_trigger_independent_reverse_e2e(self):
        p = self.plan("tests/Support/ssh-fixture.sh")
        self.assertTrue(p["ssh_fixture"])
        self.assertTrue(p["ssh_job"])
        self.assertTrue(p["relay"])
        self.assertFalse(p["reverse_e2e"])
        p = self.plan("tests/Support/ensure-ci-packages.sh")
        self.assertTrue(p["installed"])
        self.assertTrue(p["reverse_e2e"])
        self.assertFalse(p["package"])

    def test_package_prerequisite_checks_only_install_missing_packages(self):
        script = ROOT / "tests/Support/ensure-ci-packages.sh"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "commands"
            query = root / "dpkg-query"
            query.write_text('#!/bin/sh\ncase "$3" in already-installed) printf installed;; *) exit 1;; esac\n')
            sudo = root / "sudo"
            sudo.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$TEST_COMMAND_LOG"\n')
            query.chmod(0o755)
            sudo.chmod(0o755)
            env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "TEST_COMMAND_LOG": str(log)}
            subprocess.run(["bash", str(script), "already-installed"], env=env, check=True,
                           capture_output=True, text=True)
            self.assertFalse(log.exists())
            subprocess.run(["bash", str(script), "already-installed", "missing-one", "missing-two"],
                           env=env, check=True, capture_output=True, text=True)
            self.assertEqual(["apt-get update -qq",
                              "env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends missing-one missing-two"],
                             log.read_text().splitlines())

    def test_editor_metadata_is_not_product_input(self):
        p = self.plan(".editorconfig", "AGENTS.md", ".gitignore", "achworks.yaml", contract_changed=False)
        self.assertFalse(p["php"])
        self.assertFalse(any(p[flag] for flag in scope.LANES))

    def test_exact_git_delta_classifies_comments_and_modes(self):
        import shutil
        if not shutil.which("php"):
            self.skipTest("Native PHP lexer unavailable; normal validation fallback")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = "app/Support/OperationTiming.php"
            file = root / path
            file.parent.mkdir(parents=True)
            source = "<?php\n// First comment.\nfunction duration(): int { return 1; }\n"
            file.write_text(source)
            (root / "README.md").write_text("First")
            with patch.object(scope, "ROOT", root):
                scope.git("init", "-q")
                scope.git("config", "user.name", "Synthetic test")
                scope.git("config", "user.email", "synthetic@example.invalid")
                scope.git("add", ".")
                scope.git("commit", "-qm", "base")
                base = scope.git("rev-parse", "HEAD").decode().strip()
                file.write_text(source.replace("First comment", "Improved explanation"))
                (root / "README.md").write_text("Updated")
                scope.git("add", ".")
                scope.git("commit", "-qm", "comments and docs")
                plan = scope.compare_plan(scope.current_files(), base, "HEAD")
                self.assertEqual({}, scope.execution_groups(plan.output()))
                self.assertEqual({path}, plan.nonfunctional_paths)
                file.chmod(0o755)
                scope.git("add", path)
                scope.git("commit", "-qm", "changed mode")
                plan = scope.compare_plan(scope.current_files(), base, "HEAD")
                self.assertTrue(plan.output()["analyse"])
                self.assertNotIn(path, plan.nonfunctional_paths)

    def test_configuration_guard_and_router_share_protected_default(self):
        path = "config/ssh.php"
        old = (ROOT / path).read_text()
        new = old.replace("env('SSH_FILE_TRANSFER_ENABLED', false)", "env('SSH_FILE_TRANSFER_ENABLED', true)")
        self.assertNotEqual(old, new)
        keys, errors = scope.contract_signature(path, old)
        self.assertEqual((), errors)
        changed_keys, errors = scope.contract_signature(path, new)
        self.assertEqual(keys, changed_keys)
        self.assertIn("legacy absent-key SSH whole-file fallback must remain false", errors)
        with patch.object(scope, "read_at", side_effect=(old, new)):
            selected = scope.compare_plan(self.files, "base", "head", [("M", path)]).output()
        self.assertTrue(selected["configuration"])
        previous = selected.copy()
        self.assertTrue(scope.remove_proven(selected, previous, selected)["configuration"])
        # An ordinary comment and unprotected default do not select metadata.
        comment = old.replace("Fresh installs explicitly", "New installations explicitly")
        unrelated = old.replace("env('SSH_FILE_TRANSFER_MAX_SECONDS', 30)", "env('SSH_FILE_TRANSFER_MAX_SECONDS', 31)")
        self.assertEqual(scope.contract_signature(path, old), scope.contract_signature(path, unrelated))
        self.assertEqual(scope.contract_signature(path, old), scope.contract_signature(path, comment))
        with patch.object(scope, "read_at", side_effect=(old, comment)), \
             patch.object(scope, "php_nonfunctional_change", return_value=True), \
             patch.object(scope, "same_mode", return_value=True):
            self.assertEqual({}, scope.execution_groups(
                scope.compare_plan(self.files, "base", "head", [("M", path)]).output()))
        # A misleading lexical equivalence must never override changed
        # machine-checked metadata, even when source tokens are equivalent.
        with patch.object(scope, "read_at", side_effect=(old, new)), \
             patch.object(scope, "php_nonfunctional_change", return_value=True), \
             patch.object(scope, "same_mode", return_value=True):
            self.assertTrue(scope.compare_plan(self.files, "base", "head", [("M", path)]).output()["configuration"])
        commented = new.replace("'enabled' =>", "// env('SSH_FILE_TRANSFER_ENABLED', false)\n        'enabled' =>", 1)
        self.assertEqual(scope.contract_signature(path, new), scope.contract_signature(path, commented))

    def test_executable_release_inputs_and_receipt_invalidation(self):
        for path, flags in (
            ("bin/mcp-gateway-web-updater.php", ("release_metadata", "package", "updater")),
            ("bin/test-released-baseline-parity.py", ("release_metadata", "package")),
            (".github/workflows/update-package.yml", ("release_metadata", "package")),
        ):
            with self.subTest(path=path):
                selected = self.plan(path, contract_changed=False)
                self.assertTrue(all(selected[flag] for flag in flags))
                self.assertEqual(path.endswith(".php"), selected["php"])
                self.assertTrue(all(scope.remove_proven(selected, selected, selected)[flag] for flag in flags))
        selected = self.plan("bin/test_released_baseline_parity.py", contract_changed=False)
        self.assertTrue(selected["release_metadata"])
        self.assertFalse(selected["package"])

    def test_shared_provider_and_upstream_dependencies_invalidate_direct_proof(self):
        for path, flag in (
            ("config/bridge.php", "installed"),
            ("app/Infrastructure/OAuth/GatewayBridgeClientIdentity.php", "installed"),
            ("app/Application/Targets/WpAiBridgeTargetConnectionService.php", "installed"),
            ("composer.json", "upstream"),
            ("composer.lock", "upstream"),
            ("config/cache.php", "upstream"),
        ):
            with self.subTest(path=path):
                selected = self.plan(path, contract_changed=False)
                self.assertTrue(selected[flag])
                self.assertTrue(scope.remove_proven(selected, selected, selected)[flag])
        self.assertFalse(self.plan("app/Support/OperationTiming.php", contract_changed=False)["installed"])

    def test_phpunit_only_workflow_change_does_not_invalidate_other_jobs(self):
        current = (ROOT / ".github/workflows/ci.yml").read_text()
        old = current.replace(scope.APPLICATION_TEST_STEP, scope.LEGACY_APPLICATION_TEST_STEP)
        old = old.replace("python3 tests/Support/run-ci-phpunit.py application",
                          "php vendor/bin/phpunit")
        self.assertTrue(scope.application_step_only(old, current))
        selected = self.plan(".github/workflows/ci.yml", previous=old, new_source=current)
        self.assertTrue(selected["tests"])
        self.assertTrue(selected["ssh_fixture"])
        self.assertFalse(selected["analyse"])
        self.assertFalse(selected["lint"])
        self.assertFalse(selected["installed"])
        self.assertFalse(selected["package"])
        self.assertFalse(selected["browser"])
        self.assertFalse(selected["ssh_job"])
        # An additional change outside the proof step still expands scope.
        mixed = current.replace("timeout-minutes: 3", "timeout-minutes: 4", 1)
        self.assertFalse(scope.application_step_only(old, mixed))
        self.assertTrue(self.plan(".github/workflows/ci.yml", previous=old, new_source=mixed)["installed"])

    def test_legacy_aggregate_success_does_not_credit_phpunit_units(self):
        plan = scope.Plan(self.files)
        plan.full()
        requested = plan.output()
        jobs = [{"name": job, "conclusion": "success",
                 "steps": [{"name": step, "conclusion": "success"} for step in steps]}
                for job, steps in scope.required_job_steps(requested).items()]
        self.assertEqual(requested, scope.credited_units(jobs, requested))
        for job in jobs:
            for step in job["steps"]:
                step["name"] = {scope.APPLICATION_TEST_STEP: scope.LEGACY_APPLICATION_TEST_STEP,
                                scope.DATABASE_TEST_STEP: scope.LEGACY_DATABASE_TEST_STEP}.get(step["name"], step["name"])
        self.assertFalse(scope.successful_jobs(jobs, requested))
        self.assertTrue(scope.successful_jobs(jobs, requested, allow_legacy=True))
        credited = scope.credited_units(jobs, requested)
        self.assertEqual([], credited["tests"])
        self.assertEqual({}, credited["database_plan"])
        self.assertTrue(credited["analyse"])
        self.assertTrue(credited["installed"])
        self.assertTrue(credited["package"])
        remaining = scope.remove_proven(requested, credited, scope.Plan(self.files).output())
        self.assertEqual(requested["tests"], remaining["tests"])
        self.assertEqual(requested["database_plan"], remaining["database_plan"])
        self.assertFalse(remaining["installed"])
        self.assertFalse(remaining["package"])
        self.assertFalse(remaining["lint"])

    def test_machine_input_signatures(self):
        begin = "## Complete `.env.example` key reference\n"
        end = "\n## Operational cautions\n"
        examples = (
            ("docs/CONFIGURATION.md", begin + "| `FOO` | explanation |" + end, begin + "| `FOO` | better wording |" + end, False),
            ("docs/CONFIGURATION.md", begin + "| `FOO` | a |" + end, begin + "| `BAR` | a |" + end, True),
            ("docs/CONFIGURATION.md", begin + "| `FOO` | a |" + end, begin + end + "| `FOO` | a |", True),
            ("RELEASE_NOTES.md", "# 3.3.0\n\nRelease\n\nOld text", "# 3.3.0\n\nRelease\n\nNew text", False),
            ("RELEASE_NOTES.md", "# 3.3.0", "# 3.3.1", True),
            ("RELEASE_NOTES.md", "# MCP Gateway v3.3.0\n\n**Stable v3.3.0 — Old.**",
                                 "# MCP Gateway v3.3.0\n\n**Stable v3.3.0 — New.**", False),
            ("RELEASE_NOTES.md", "# MCP Gateway v3.3.0\n\n**Stable v3.3.0 — Old.**",
                                 "# MCP Gateway v3.3.0\n\n**Stable v3.3.1 — Old.**", True),
            ("config/example.php", "env('FOO')", "env('BAR')", True),
            ("config/example.php", "env('FOO', 1)", "env('FOO', 2)", False),
        )
        for path, old, new, expected in examples:
            with self.subTest(path=path, expected=expected):
                self.assertEqual(expected, scope.contract_signature(path, old) != scope.contract_signature(path, new))


class PHPUnitExecutionProofTest(unittest.TestCase):
    def test_exact_discovery_report_and_intentional_omissions(self):
        import xml.etree.ElementTree as ET
        with tempfile.TemporaryDirectory() as directory, patch.object(runner, "ROOT", Path(directory)):
            root = Path(directory)
            discovery = root / "discovery.xml"
            report = root / "junit.xml"
            required = ("tests/Required.php", "Tests\\Required", "test_required")
            optional = runner.EXTENDED_SSH
            another = (optional[0], optional[1], "test_regular")
            dataset = (required[0], required[1], 'test_data with data set "named # case"')
            cases = [required, optional, another, dataset]
            listing = ET.Element("testSuite", xmlns="https://xml.phpunit.de/testSuite")
            classes = {}
            for path, class_name, name in cases:
                if (path, class_name) not in classes:
                    classes[path, class_name] = ET.SubElement(listing, "testClass", file=str(root/path), name=class_name)
                method, suffix, _ = name.partition(" with data set ")
                identity = class_name + "::" + method + ("#named # case" if suffix else "")
                ET.SubElement(classes[path, class_name], "testMethod", name=method, id=identity)
            ET.ElementTree(listing).write(discovery)
            files = sorted({key[0] for key in cases})
            def write_results(omitted, *, missing=(), duplicate=()):
                xml = ET.Element("testsuites")
                for key in [*cases, *duplicate]:
                    if key in missing:
                        continue
                    path, class_name, name = key
                    case = ET.SubElement(xml, "testcase", file=str(root/path), name=name, attrib={"class": class_name})
                    if key in omitted:
                        ET.SubElement(case, "skipped")
                ET.ElementTree(xml).write(report)
            allowed = runner.intentional_omissions(None, {"SSH_FIXTURE_ENABLED": "1"})
            self.assertEqual({optional}, allowed)
            self.assertEqual(set(), runner.intentional_omissions(None, {"SSH_FIXTURE_ENABLED": "1", "SSH_COMMAND_EXTENDED_FIXTURE_SECONDS": "95"}))
            self.assertEqual({runner.SQLITE_MIGRATION}, runner.intentional_omissions("database-concurrency", {"DB_CONNECTION": "mariadb"}))
            write_results({optional})
            self.assertEqual((3, 1), runner.verify(discovery, report, files, allowed))
            # Aggregate exit success is not sufficient for a wholly skipped file,
            # a required skipped case within a partly completed file, or missing results.
            for skipped, missing, duplicate in (
                ({required, dataset, optional}, (), ()),
                ({another, optional}, (), ()),
                ({optional}, (dataset,), ()),
                ({optional}, (), (required,)),
            ):
                with self.subTest(skipped=skipped, missing=missing, duplicate=duplicate):
                    write_results(skipped, missing=missing, duplicate=duplicate)
                    with self.assertRaises(ValueError):
                        runner.verify(discovery, report, files, allowed)
            write_results({optional})
            with self.assertRaises(ValueError):
                runner.verify(discovery, report, files + ["tests/Absent.php"], allowed)



if __name__ == "__main__":
    unittest.main(verbosity=2)
