#!/usr/bin/env python3
"""Run selected PHPUnit cases and verify their native discovery/JUnit evidence.

Only hosted CI uses this check; local PHPUnit's optional skips remain intact.
Successful aggregate exit status alone does not prove selected test units.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]

# These are existing, intentional mode-dependent omissions, not missing
# prerequisites. All other skips must be diagnosed on the hosted runners.
EXTENDED_SSH = (
    "tests/Feature/Targets/SshCommandFixtureTest.php",
    r"Tests\Feature\Targets\SshCommandFixtureTest",
    "test_opt_in_disposable_extended_timeout_acceptance_over_90_or_near_360_seconds",
)
SQLITE_MIGRATION = (
    "tests/Feature/Batch/TargetBatchAuthorityMigrationTest.php",
    r"Tests\Feature\Batch\TargetBatchAuthorityMigrationTest",
    "test_dispatch_evidence_migration_preserves_populated_history_and_rejects_loss",
)


def relative_file(path: str) -> str:
    return Path(path).resolve().relative_to(ROOT.resolve()).as_posix()


def intentional_omissions(group: str | None, env: dict) -> set[tuple[str, str, str]]:
    if group == "database-concurrency" and env.get("DB_CONNECTION") in ("mariadb", "mysql"):
        # The independent package upgrade fixture qualifies MariaDB DDL
        # interruption; this specific method uses SQLite instead.
        return {SQLITE_MIGRATION}
    if (group is None and env.get("SSH_FIXTURE_ENABLED") == "1"
            and env.get("SSH_COMMAND_EXTENDED_FIXTURE_SECONDS") not in ("95", "350")):
        return {EXTENDED_SSH}
    return set()


def discovered_cases(discovery: Path) -> Counter:
    result = Counter()
    for test_class in ET.parse(discovery).findall(".//{*}testClass"):
        path = relative_file(test_class.attrib["file"])
        class_name = test_class.attrib["name"]
        for method in test_class.findall("{*}testMethod"):
            name = method.attrib["name"]
            identity = class_name + "::" + name
            case_id = method.attrib["id"]
            if case_id != identity:
                if not case_id.startswith(identity + "#"):
                    raise ValueError(f"Unrecognized PHPUnit discovery identity: {case_id}")
                dataset = case_id[len(identity) + 1:]
                if re.fullmatch(r"-?(?:0|[1-9][0-9]*)", dataset):
                    name += f" with data set #{dataset}"
                else:
                    name += f' with data set "{dataset}"'
            result[(path, class_name, name)] += 1
    return result


def verify(discovery: Path, report: Path, files: list[str], allowed: set) -> tuple[int, int]:
    expected = discovered_cases(discovery)
    if not expected or any(count != 1 for count in expected.values()):
        raise ValueError("Empty or ambiguous PHPUnit discovery")
    if files and {path for path, _, _ in expected} != set(files):
        missing = set(files) - {path for path, _, _ in expected}
        raise ValueError(f"Selected PHPUnit file has no discovered cases: {sorted(missing)}")
    observed = Counter()
    executed_files = set()
    omitted = []
    for case in ET.parse(report).iter("testcase"):
        key = (relative_file(case.attrib["file"]), case.attrib["class"], case.attrib["name"])
        observed[key] += 1
        if case.find("failure") is not None or case.find("error") is not None:
            raise ValueError(f"Failed PHPUnit case: {key}")
        if case.find("skipped") is not None:
            if key not in allowed:
                raise ValueError(f"Required PHPUnit case skipped: {key}")
            omitted.append(key)
        else:
            executed_files.add(key[0])
    if observed != expected:
        raise ValueError(f"PHPUnit discovery/JUnit mismatch: missing={list((expected-observed).elements())}, "
                         f"unexpected={list((observed-expected).elements())}")
    if executed_files != {path for path, _, _ in expected}:
        raise ValueError("A selected PHPUnit file was wholly skipped")
    for key in omitted:
        print(f"Intentional mode-dependent omission: {key[1]}::{key[2]}")
    return sum(observed.values()) - len(omitted), len(omitted)


def run(files: list[str], group: str | None = None) -> None:
    if not files and group is None:
        raise ValueError("Missing application test selection")
    command = ["php", "vendor/bin/phpunit", "--fail-on-empty-test-suite"]
    if group:
        command.append("--group=" + group)
    with tempfile.TemporaryDirectory(prefix="gateway-ci-phpunit-") as directory:
        discovery = Path(directory) / "discovery.xml"
        report = Path(directory) / "junit.xml"
        subprocess.run([*command, "--list-tests-xml", str(discovery), *files], cwd=ROOT, check=True)
        subprocess.run([*command, "--fail-on-incomplete", "--display-skipped", "--log-junit", str(report), *files],
                       cwd=ROOT, check=True)
        passed, skipped = verify(discovery, report, files, intentional_omissions(group, os.environ))
        print(f"Verified PHPUnit coverage [{group or 'application'}]: {passed} executed, {skipped} intentional omissions.",
              flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("application", "database"))
    args = parser.parse_args()
    if args.mode == "application":
        files = json.loads(os.environ["FILES"])
        run(files)
    else:
        plan = json.loads(os.environ["DB_TEST_PLAN"])
        if not plan:
            raise ValueError("MariaDB lane selected without a test plan")
        for group, files in plan.items():
            run(files, group)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, ET.ParseError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"CI PHPUnit execution proof failed: {error}") from error
