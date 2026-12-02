#!/usr/bin/env python3
"""Regression coverage for affected CI routing; no product installation needed."""
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("ci_scope", ROOT / "bin/ci-scope.py")
scope = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scope)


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
        self.assertEqual(expected, set(p["tests"]))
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
        with patch.object(scope, "git", side_effect=(tree("a", "b", "c"),
                                                    tree("z", "b", "c"),
                                                    tree("a", "x", "c"),
                                                    tree("a", "b", "x"))):
            original = scope.validation_fingerprint("base")
            self.assertEqual(original, scope.validation_fingerprint("docs"))
            self.assertNotEqual(original, scope.validation_fingerprint("runtime"))
            self.assertNotEqual(original, scope.validation_fingerprint("config"))

    def test_previous_success_reused_only_with_verified_source(self):
        name = "ci-inputs-example"
        repo = "AChWorks/mcp-gateway"
        sha = "a" * 40
        artifact = {"name": name, "expired": False, "workflow_run": {"id": 123}}
        run = {"path": ".github/workflows/ci.yml", "event": "pull_request",
               "status": "completed", "conclusion": "success", "head_sha": sha,
               "head_repository": {"full_name": repo}}
        for changes, expected in (({}, 123), ({"conclusion": "failure"}, None),
                                  ({"status": "in_progress"}, None),
                                  ({"path": ".github/workflows/other.yml"}, None),
                                  ({"event": "push"}, None)):
            with self.subTest(changes=changes):
                with patch.object(scope, "api", side_effect=({"artifacts": [artifact]}, run | changes)), \
                     patch.object(scope, "git", return_value=b""), \
                     patch.object(scope, "ancestor", return_value=True), \
                     patch.object(scope, "validation_fingerprint", return_value="wanted"):
                    self.assertEqual(expected, scope.successful_proof(name, "base", "wanted", repo))
        with patch.object(scope, "api", side_effect=({"artifacts": [artifact]}, run)), \
             patch.object(scope, "git", return_value=b""), \
             patch.object(scope, "ancestor", return_value=True), \
             patch.object(scope, "validation_fingerprint", return_value="different"):
            self.assertIsNone(scope.successful_proof(name, "base", "wanted", repo))

    def test_reuse_fails_open_to_validation_and_no_chained_markers(self):
        plan = scope.Plan(self.files)
        plan.add("tests/Unit/Support/OperationTimingTest.php")
        with patch.object(scope, "validation_fingerprint", return_value="f" * 64), \
             patch.object(scope, "successful_proof", return_value=123):
            p, marker = scope.apply_evidence(plan, "base", "head", "pull_request", "pr", "repo")
            self.assertFalse(p.output()["php"])
            self.assertEqual("", marker)
        with patch.object(scope, "validation_fingerprint", return_value="f" * 64), \
             patch.object(scope, "successful_proof", side_effect=OSError("unavailable")):
            p, marker = scope.apply_evidence(plan, "base", "head", "push", "", "repo")
            self.assertTrue(p.output()["php"])
            self.assertEqual("", marker)

    def test_package_pr_requires_exact_head_even_with_prior_proof(self):
        plan = scope.Plan(self.files)
        plan.add("VERSION")
        with patch.object(scope, "validation_fingerprint", return_value="f" * 64), \
             patch.object(scope, "read_at", return_value="3.3.1-rc.1"), \
             patch.object(scope, "successful_proof", return_value=123) as proof, \
             patch.object(scope, "ancestor", return_value=True):
            p, marker = scope.apply_evidence(plan, "base", "head", "pull_request", "pr", "repo")
            self.assertTrue(p.output()["package"])
            self.assertTrue(marker)
            proof.assert_not_called()

    def test_stable_package_can_reuse_identical_successful_inputs(self):
        plan = scope.Plan(self.files)
        plan.add("VERSION")
        with patch.object(scope, "validation_fingerprint", return_value="f" * 64), \
             patch.object(scope, "read_at", return_value="3.3.1"), \
             patch.object(scope, "successful_proof", return_value=123):
            p, marker = scope.apply_evidence(plan, "base", "head", "pull_request", "pr", "repo")
            self.assertFalse(p.output()["package"])
            self.assertEqual("", marker)

    def test_installed_matrix_has_real_contract_owners(self):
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

    def test_machine_input_signatures(self):
        begin = "## Complete `.env.example` key reference\n"
        end = "\n## Operational cautions\n"
        examples = (
            ("docs/CONFIGURATION.md", begin + "| `FOO` | explanation |" + end, begin + "| `FOO` | better wording |" + end, False),
            ("docs/CONFIGURATION.md", begin + "| `FOO` | a |" + end, begin + "| `BAR` | a |" + end, True),
            ("docs/CONFIGURATION.md", begin + "| `FOO` | a |" + end, begin + end + "| `FOO` | a |", True),
            ("RELEASE_NOTES.md", "# 3.3.0\n\nRelease\n\nOld text", "# 3.3.0\n\nRelease\n\nNew text", False),
            ("RELEASE_NOTES.md", "# 3.3.0", "# 3.3.1", True),
            ("config/example.php", "env('FOO')", "env('BAR')", True),
            ("config/example.php", "env('FOO', 1)", "env('FOO', 2)", False),
        )
        for path, old, new, expected in examples:
            with self.subTest(path=path, expected=expected):
                with patch.object(scope, "read_at", side_effect=(old, new)):
                    self.assertEqual(expected, scope.changed_contract(path, "base", "head"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
