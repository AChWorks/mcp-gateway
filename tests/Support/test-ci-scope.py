#!/usr/bin/env python3
"""Regression coverage for affected CI routing; no product installation needed."""
import importlib.util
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
        name = "ci-inputs-example"
        repo = "AChWorks/mcp-gateway"
        sha, base = "a" * 40, "b" * 40
        output = self.plan("tests/Unit/Support/OperationTimingTest.php")
        artifact = {"name": name, "expired": False, "workflow_run": {"id": 123}}
        run = {"path": ".github/workflows/ci.yml", "event": "pull_request",
               "status": "completed", "conclusion": "success", "head_sha": sha,
               "head_repository": {"full_name": repo}, "run_attempt": 2}
        proof = {"schema": 2, "repository": repo, "run_id": 123, "attempt": 2,
                 "base_sha": base, "source": sha, "candidate": "wanted",
                 "base": "wanted", "plan": scope.plan_digest(output)}
        jobs = [{"name": job, "conclusion": "success",
                 "steps": [{"name": step, "conclusion": "success"} for step in steps]}
                for job, steps in scope.required_job_steps(output).items()]
        cases = (
            ({}, {}, jobs, 123),
            ({"conclusion": "failure"}, {}, jobs, None),
            ({"status": "in_progress"}, {}, jobs, None),
            ({"path": ".github/workflows/other.yml"}, {}, jobs, None),
            ({"event": "push"}, {}, jobs, None),
            ({}, {"attempt": 1}, jobs, None),
            ({}, {"plan": "unrelated"}, jobs, None),
            ({}, {"source": "c" * 40}, jobs, None),
            ({}, {}, jobs[:-1], None),
            ({}, {}, [jobs[0], jobs[1] | {"steps": []}], None),
            ({}, {}, [jobs[0], jobs[1] | {"conclusion": "skipped"}], None),
        )
        for changes, proof_changes, actual_jobs, expected in cases:
            with self.subTest(changes=changes, proof=proof_changes, jobs=actual_jobs):
                with patch.object(scope, "api", side_effect=({"artifacts": [artifact]}, run | changes,
                                                           {"total_count": len(actual_jobs), "jobs": actual_jobs})), \
                     patch.object(scope, "load_proof", return_value=proof | proof_changes), \
                     patch.object(scope, "git", return_value=b""), \
                     patch.object(scope, "ancestor", return_value=True), \
                     patch.object(scope, "validation_fingerprint", return_value="wanted"):
                    self.assertEqual(expected, scope.successful_proof(name, base, "wanted", repo, output))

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

    def test_real_unreferenced_copy_does_not_select_product_tests(self):
        path = "resources/views/admin/targets/index.blade.php"
        source = (ROOT / path).read_text()
        updated = source.replace("__('Filter')", "__('Apply filters')", 1)
        self.assertNotEqual(source, updated)
        p = self.plan(path, previous=source, new_source=updated, contract_changed=False)
        self.assertFalse(any(p[flag] for flag in scope.LANES))
        self.assertFalse(p["php"])
        self.assertFalse(p["database"])
        path = "resources/views/admin/users/edit.blade.php"
        source = (ROOT / path).read_text()
        updated = source.replace("__('New password')", "__('New account password')", 1)
        self.assertNotEqual(source, updated)
        p = self.plan(path, previous=source, new_source=updated, contract_changed=False)
        self.assertFalse(any(p[flag] for flag in scope.LANES))
        self.assertFalse(p["php"])

    def test_copy_used_by_existing_tests_selects_only_consumers(self):
        path = "resources/views/admin/targets/index.blade.php"
        source = (ROOT / path).read_text()
        updated = source.replace("__('Add Target')", "__('Create gateway target')", 1)
        self.assertNotEqual(source, updated)
        p = self.plan(path, previous=source, new_source=updated, contract_changed=False)
        self.assertEqual(["tests/Feature/Admin/AdminUiPresentationTest.php"], p["tests"])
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
                with patch.object(scope, "read_at", side_effect=(old, new)):
                    self.assertEqual(expected, scope.changed_contract(path, "base", "head"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
