# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors

"""Tests for the fail-closed result classification in scripts/verify.py."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "verify.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("verify_gate", _SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["verify_gate"] = module
    spec.loader.exec_module(module)
    return module


v = _load()
Status = v.Status


def proc(code: int | None, stdout: str = "", stderr: str = "") -> object:
    return v.Proc(code, stdout, stderr)


def junit(tests: int, failures: int = 0, skipped: int = 0) -> str:
    return (
        '<?xml version="1.0" encoding="utf-8"?><testsuites>'
        f'<testsuite name="pytest" errors="0" failures="{failures}" skipped="{skipped}" '
        f'tests="{tests}"></testsuite></testsuites>'
    )


def test_missing_module_is_not_run() -> None:
    result = v.run_module("no_such_module_xyz")
    assert result.returncode is None
    assert v.judge_exit("ruff", result).status is Status.NOT_RUN


def test_timeout_is_not_run() -> None:
    result = v.run_module("timeit", "-n1", "-r1", "while True: pass", timeout=0.5)
    assert result.returncode is None


@pytest.mark.parametrize(("code", "expected"), [(0, "PASS"), (1, "FAIL")])
def test_exit_codes_zero_and_one(code: int, expected: str) -> None:
    assert v.judge_exit("ruff", proc(code)).status.value == expected


@pytest.mark.parametrize("code", [2, 3, 127, -9, None])
def test_unknown_exit_code_is_not_run(code: int | None) -> None:
    assert v.judge_exit("mypy", proc(code)).status is Status.NOT_RUN


def test_pytest_without_tests_is_not_run() -> None:
    assert v.judge_pytest(proc(0), junit(0)).status is Status.NOT_RUN
    assert v.judge_pytest(proc(5), junit(0)).status is Status.NOT_RUN
    assert v.judge_pytest(proc(0), junit(3, skipped=3)).status is Status.NOT_RUN
    assert v.judge_pytest(proc(0), "").status is Status.NOT_RUN
    assert v.judge_pytest(proc(0), "<not xml").status is Status.NOT_RUN


def test_pytest_pass_and_failure() -> None:
    assert v.judge_pytest(proc(0), junit(4)).status is Status.PASS
    assert v.judge_pytest(proc(1), junit(4, failures=1)).status is Status.FAIL
    assert v.judge_pytest(proc(2), junit(4)).status is Status.NOT_RUN


def _bandit(errors: list[object], loc: int, results: list[object]) -> str:
    return json.dumps({"errors": errors, "results": results, "metrics": {"_totals": {"loc": loc}}})


def test_bandit_errors_are_not_run() -> None:
    skipped = _bandit([{"filename": "x.py", "reason": "syntax error"}], 100, [])
    assert v.judge_bandit(proc(0, skipped)).status is Status.NOT_RUN
    assert v.judge_bandit(proc(0, _bandit([], 0, []))).status is Status.NOT_RUN
    assert v.judge_bandit(proc(1, "Traceback")).status is Status.NOT_RUN
    assert v.judge_bandit(proc(1, _bandit([], 100, []))).status is Status.NOT_RUN


def test_bandit_pass_and_findings() -> None:
    assert v.judge_bandit(proc(0, _bandit([], 100, []))).status is Status.PASS
    assert v.judge_bandit(proc(1, _bandit([], 100, [{"issue_text": "x"}]))).status is Status.FAIL


def _audit(deps: list[dict[str, object]]) -> str:
    return json.dumps({"dependencies": deps})


_OK_DEP = {"name": "requests", "version": "2.0", "vulns": []}
_PROJECT_SKIP = {"name": "bladerunner-agent-hunter", "skip_reason": "editable"}


def test_pip_audit_network_error_is_not_run() -> None:
    assert v.judge_pip_audit(proc(1, "")).status is Status.NOT_RUN
    assert v.judge_pip_audit(proc(0, _audit([]))).status is Status.NOT_RUN
    assert v.judge_pip_audit(proc(0, _audit([_PROJECT_SKIP]))).status is Status.NOT_RUN


def test_pip_audit_vulnerability_fails() -> None:
    dep = {"name": "requests", "version": "2.0", "vulns": [{"id": "PYSEC-1"}]}
    assert v.judge_pip_audit(proc(1, _audit([dep]))).status is Status.FAIL


def test_pip_audit_unexpected_skip_is_not_run() -> None:
    other = {"name": "mystery", "skip_reason": "not on PyPI"}
    assert v.judge_pip_audit(proc(0, _audit([_OK_DEP, other]))).status is Status.NOT_RUN


def test_pip_audit_pass_allows_only_the_project_skip() -> None:
    assert v.judge_pip_audit(proc(0, _audit([_OK_DEP, _PROJECT_SKIP]))).status is Status.PASS


def test_gitleaks_zero_commits_is_not_run() -> None:
    assert v.judge_gitleaks(proc(0, "", "INF 0 commits scanned.")).status is Status.NOT_RUN
    assert v.judge_gitleaks(proc(0, "", "")).status is Status.NOT_RUN
    assert (
        v.judge_gitleaks(proc(0, "", "ERR boom\nINF 3 commits scanned.")).status is Status.NOT_RUN
    )
    assert v.judge_gitleaks(proc(1, "", "INF 3 commits scanned.")).status is Status.NOT_RUN


def test_gitleaks_pass_and_leak() -> None:
    clean = "\x1b[32mINF\x1b[0m \x1b[1m14 commits scanned.\x1b[0m"
    assert v.judge_gitleaks(proc(0, "", clean)).status is Status.PASS
    assert v.judge_gitleaks(proc(10, "", "INF 14 commits scanned.")).status is Status.FAIL


def test_detect_secrets_findings_fail() -> None:
    found = json.dumps({"plugins_used": [{"name": "A"}], "results": {"a.py": [{"type": "x"}]}})
    clean = json.dumps({"plugins_used": [{"name": "A"}], "results": {}})
    assert v.judge_detect_secrets(proc(0, found), 5).status is Status.FAIL
    assert v.judge_detect_secrets(proc(0, clean), 5).status is Status.PASS
    assert v.judge_detect_secrets(proc(0, ""), 5).status is Status.NOT_RUN
    assert v.judge_detect_secrets(proc(0, "{}"), 5).status is Status.NOT_RUN
    assert v.judge_detect_secrets(proc(2, clean), 5).status is Status.NOT_RUN


def test_detect_secrets_without_scanned_files_is_not_run() -> None:
    clean = json.dumps({"plugins_used": [{"name": "A"}], "results": {}})
    assert v.judge_detect_secrets(proc(0, clean), 0).status is Status.NOT_RUN
    git_failed = proc(0, clean, "fatal: not a git repository (or any of the parent directories)")
    assert v.judge_detect_secrets(git_failed, 5).status is Status.NOT_RUN


def test_ruff_with_no_python_files_is_not_run() -> None:
    warning = "warning: No Python files found under the given path(s)"
    nothing = proc(0, "All checks passed!", warning)
    assert v.judge_exit("ruff", nothing).status is Status.NOT_RUN
    assert v.judge_exit("ruff format", nothing).status is Status.NOT_RUN


def test_bandit_internal_errors_are_not_run() -> None:
    report = _bandit([], 100, [])
    crashed = "Bandit internal error running: B101 on file x.py at line 3: boom"
    assert v.judge_bandit(proc(0, report, crashed)).status is Status.NOT_RUN
    logged = "[tester]	ERROR	something broke"
    assert v.judge_bandit(proc(0, report, logged)).status is Status.NOT_RUN
    info = "[main]	INFO	profile include tests: None"
    assert v.judge_bandit(proc(0, report, info)).status is Status.PASS


def test_exit_code_requires_every_pass() -> None:
    ok = v.Result("a", Status.PASS, "")
    assert v.exit_code([]) == 1
    assert v.exit_code([ok, v.Result("b", Status.NOT_RUN, "")]) == 1
    assert v.exit_code([ok, v.Result("b", Status.FAIL, "")]) == 1
    assert v.exit_code([ok, ok]) == 0


def test_root_does_not_depend_on_cwd(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    assert (v.ROOT / "pyproject.toml").is_file()
