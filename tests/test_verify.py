# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors

"""Tests for the fail-closed result classification in scripts/verify.py."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from bladerunner.approval import sshsig
from bladerunner.arena import metrics
from bladerunner.arena import sealed as sealed_module
from bladerunner.arena.metrics import load_scenarios
from bladerunner.cli import unpack_evidence
from tests import arena_bench
from tests.detector_events import ARENA_PROFILE, PROFILE_BYTES
from tests.test_engine_operator_release import HALF, Releaser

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


def test_bandit_scans_src_scripts_examples_and_spikes(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[str, ...]] = []

    def fake(module: str, *args: str, **kwargs: object) -> object:
        seen.append((module, *args))
        return proc(0, _bandit([], 100, []))

    monkeypatch.setattr(v, "run_module", fake)
    assert v._bandit_check().status is Status.PASS
    assert seen == [("bandit", "-r", "src", "scripts", "examples", "spikes", "-f", "json", "-q")]


def test_bandit_check_parses_the_real_report_of_the_repo(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(v.ROOT)
    assert v._bandit_check().status is Status.PASS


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


def test_pytest_failures_fail_even_with_exit_zero() -> None:
    assert v.judge_pytest(proc(0), junit(4, failures=1)).status is Status.FAIL


def test_tool_traceback_is_not_run() -> None:
    crash = "Traceback (most recent call last):\n  File x\nValueError: boom"
    assert v.judge_exit("mypy", proc(1, "", crash)).status is Status.NOT_RUN
    assert v.judge_exit("mypy", proc(1, "", "src/a.py:1: error: bad")).status is Status.FAIL
    assert v.judge_pytest(proc(1, "", crash), junit(4, failures=1)).status is Status.NOT_RUN


def test_timeout_is_effective_with_a_surviving_grandchild() -> None:
    # Both processes idle (no CPU burn); the grandchild outlives the timeout and would
    # hold a captured pipe open, so the test still fails if output goes through pipes.
    grandchild = "import time; time.sleep(20)"
    code = (
        f"import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', {grandchild!r}]); "
    )
    code += "time.sleep(60)"
    started = time.monotonic()
    result = v._run([sys.executable, "-c", code], timeout=1)
    assert result.returncode is None
    assert time.monotonic() - started < 15


def test_gitleaks_failure_is_not_run_and_never_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(argv: list[str], timeout: float) -> object:
        if argv[:2] == ["git", "rev-parse"]:
            return proc(0, "false\n")
        return proc(2, "", "ERR could not open the repository")

    def forbidden(*args: object, **kwargs: object) -> object:
        raise AssertionError("detect-secrets must not run when gitleaks is installed")

    monkeypatch.setattr(v.shutil, "which", lambda name: "/usr/bin/gitleaks")
    monkeypatch.setattr(v, "_run", fake_run)
    monkeypatch.setattr(v, "run_module", forbidden)
    assert v._secrets_check().status is Status.NOT_RUN


def test_shallow_clone_does_not_pass_the_secrets_check() -> None:
    assert v.judge_shallow(proc(0, "true\n")).status is Status.NOT_RUN
    assert v.judge_shallow(proc(0, "")).status is Status.NOT_RUN
    assert v.judge_shallow(proc(128, "", "fatal: not a git repository")).status is Status.NOT_RUN
    assert v.judge_shallow(proc(0, "false\n")) is None


def test_shallow_clone_stops_before_any_scanner(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(argv: list[str], timeout: float) -> object:
        if argv[:2] == ["git", "rev-parse"]:
            return proc(0, "true\n")
        return proc(0, "", "INF 5 commits scanned.")  # a scanner that would say "clean"

    monkeypatch.setattr(v, "_run", fake_run)
    monkeypatch.setattr(v.shutil, "which", lambda name: "/usr/bin/gitleaks")
    assert v._secrets_check().status is Status.NOT_RUN


def _cov(files: dict[str, tuple[int, int, int, int]]) -> dict[str, object]:
    """path -> (statements, covered lines, branches, covered branches)."""
    keys = ("num_statements", "covered_lines", "num_branches", "covered_branches")
    return {
        "meta": {"branch_coverage": True},
        "files": {p: {"summary": dict(zip(keys, n, strict=True))} for p, n in files.items()},
    }


HUNT = "src/bladerunner/hunt"


def _hunt(report: dict[str, object]) -> object:
    return v.judge_coverage(report, [HUNT], 0)[0]


@pytest.mark.parametrize("sep", ["/", "\\"])
def test_package_coverage_thresholds(sep: str) -> None:
    def path(name: str) -> str:
        return sep.join(["src", "bladerunner", "hunt", name])

    assert _hunt(_cov({path("a.py"): (1000, 899, 100, 100)})).status is Status.FAIL
    assert _hunt(_cov({path("a.py"): (1000, 950, 1000, 899)})).status is Status.FAIL
    assert _hunt(_cov({path("a.py"): (1000, 900, 1000, 900)})).status is Status.PASS
    assert _hunt(_cov({path("a.py"): (10, 10, 0, 0)})).status is Status.PASS


def test_the_kubernetes_package_is_gated() -> None:
    assert "src/bladerunner/k8s" in v.GATED_PACKAGES


def test_the_controller_package_is_gated() -> None:
    assert "src/bladerunner/controller" in v.GATED_PACKAGES


def test_the_engine_package_is_gated() -> None:
    assert "src/bladerunner/engine" in v.GATED_PACKAGES


def test_listed_package_missing_or_empty_is_not_run() -> None:
    other = _cov({"src/bladerunner/cli.py": (10, 10, 0, 0)})
    assert _hunt(other).status is Status.NOT_RUN
    empty = _cov({HUNT + "/a.py": (0, 0, 0, 0), "src/bladerunner/cli.py": (10, 10, 0, 0)})
    assert _hunt(empty).status is Status.NOT_RUN
    assert v.judge_coverage({}, [HUNT], 0)[0].status is Status.NOT_RUN
    assert v.judge_coverage({"files": {}}, [], 0)[0].status is Status.NOT_RUN


def test_unlisted_code_is_held_to_the_floor() -> None:
    report = _cov({r"src\bladerunner\cli.py": (80, 60, 20, 10)})  # 70 of 100 combined
    assert v.judge_coverage(report, [], 71)[0].status is Status.FAIL
    assert v.judge_coverage(report, [], 70)[0].status is Status.PASS


def test_coverage_detail_reports_the_global_figure() -> None:
    report = _cov({HUNT + "/a.py": (10, 10, 0, 0), "src/bladerunner/cli.py": (10, 0, 0, 0)})
    results = v.judge_coverage(report, [HUNT], 0)
    assert [r.name for r in results] == [f"coverage: {HUNT}", "coverage: other code"]
    assert all("overall 50.0%" in r.detail for r in results)


def test_a_line_break_cannot_add_a_row_to_the_report() -> None:
    result = v.Result("secrets", Status.NOT_RUN, "unread: a\r| x | PASS | b\r\nc\nd")
    rows = v.render_report([result]).splitlines()
    assert rows[2:] == [r"| secrets | NOT RUN | unread: a \| x \| PASS \| b c d |"]


def test_a_crashed_gate_does_not_leave_an_old_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def crash(*args: object) -> None:
        raise RuntimeError("crash")

    report = tmp_path / "report.md"
    v.write_report(report, [v.Result("ruff", Status.PASS, "exit 0")])
    monkeypatch.setattr(v, "_tool", crash)
    with pytest.raises(RuntimeError):
        v.main(["--report", str(report)])
    text = report.read_text(encoding="utf-8")
    assert "| PASS |" not in text and "| NOT RUN |" in text


def test_report_has_one_row_per_result_and_creates_the_folder(tmp_path: Path) -> None:
    results = [
        v.Result("ruff", Status.PASS, "exit 0"),
        v.Result("pytest", Status.NOT_RUN, "a | b"),
    ]
    target = tmp_path / "new" / "dir" / "report.md"
    v.write_report(target, results)
    raw = target.read_bytes()
    assert b"\r" not in raw
    lines = raw.decode("utf-8").splitlines()
    assert lines[2:] == ["| ruff | PASS | exit 0 |", r"| pytest | NOT RUN | a \| b |"]


def test_report_survives_a_name_that_is_not_valid_utf8(tmp_path: Path) -> None:
    name = "caf" + chr(0xDCE9) + ".py"  # what os.fsdecode gives for the byte 0xE9
    target = tmp_path / "report.md"
    v.write_report(target, [v.Result("secrets", Status.NOT_RUN, f"unread: {name}")])
    assert "caf" + chr(92) + "udce9.py" in target.read_text(encoding="utf-8")


def test_coverage_without_branch_data_is_not_run() -> None:
    path = HUNT + "/a.py"
    no_branch_fields = {"meta": {"branch_coverage": True}, "files": {}}
    no_branch_fields["files"] = {path: {"summary": {"num_statements": 10, "covered_lines": 10}}}
    assert v.judge_coverage(no_branch_fields, [HUNT], 0)[0].status is Status.NOT_RUN
    report = _cov({path: (10, 10, 0, 0)})
    report["meta"] = {"branch_coverage": False}
    assert all(r.status is Status.NOT_RUN for r in v.judge_coverage(report, [HUNT], 0))
    del report["meta"]
    assert all(r.status is Status.NOT_RUN for r in v.judge_coverage(report, [HUNT], 0))


def test_coverage_file_without_summary_is_not_run() -> None:
    good = _cov({HUNT + "/a.py": (10, 10, 0, 0)})["files"]
    assert isinstance(good, dict)
    report = {"meta": {"branch_coverage": True}, "files": {**good, "src/bladerunner/cli.py": {}}}
    results = v.judge_coverage(report, [HUNT], 0)
    assert all(r.status is Status.NOT_RUN for r in results)


def test_the_suite_has_a_time_limit_of_its_own(monkeypatch: pytest.MonkeyPatch) -> None:
    timeouts: list[float] = []

    def fake_pytest(module: str, *args: str, timeout: float = 0) -> object:
        timeouts.append(timeout)
        return proc(None, "", "did not run")

    monkeypatch.setattr(v, "run_module", fake_pytest)
    v._pytest_and_coverage()
    assert timeouts == [v.SUITE_TIMEOUT_S] == [2700]


def test_pytest_and_coverage_without_a_coverage_report_is_not_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(v, "run_module", lambda module, *args, **kwargs: proc(0, "1 passed"))
    results = v._pytest_and_coverage()
    assert [r.name for r in results] == ["pytest", "hypothesis", "coverage"]
    assert all(r.status is Status.NOT_RUN for r in results)
    assert "no coverage report" in results[2].detail


def _cases(*cases: tuple[str, str]) -> str:
    """JUnit report with (classname, outcome) cases; outcome is pass, fail, error or skip."""
    body = ""
    for name, outcome in cases:
        child = {"pass": "", "fail": "<failure/>", "error": "<error/>", "skip": "<skipped/>"}[
            outcome
        ]
        body += f'<testcase classname="{name}" name="runTest">{child}</testcase>'
    return f'<testsuites><testsuite name="pytest">{body}</testsuite></testsuites>'


PROP = "tests.test_hunt_session_properties.TestObserveMachine"


def test_hypothesis_row_passes_with_executed_property_cases() -> None:
    result = v.judge_properties(_cases((PROP, "pass"), ("tests.test_a.TestA", "fail")))
    assert result.name == "hypothesis" and result.status is Status.PASS


@pytest.mark.parametrize("outcome", ["fail", "error"])
def test_hypothesis_row_fails_on_a_failed_property_case(outcome: str) -> None:
    result = v.judge_properties(_cases((PROP, "pass"), (PROP, outcome)))
    assert result.status is Status.FAIL


@pytest.mark.parametrize(
    "xml",
    [
        "not xml",
        _cases(("tests.test_a.TestA", "pass")),
        _cases((PROP, "skip")),
        _cases(("tests.test_a_properties_extra.TestA", "pass")),
    ],
    ids=["unreadable", "no-property-module", "all-skipped", "name-only-contains-it"],
)
def test_hypothesis_row_without_executed_cases_is_not_run(xml: str) -> None:
    assert v.judge_properties(xml).status is Status.NOT_RUN


# --- detect-secrets must never PASS on files it did not read ---------------------------

# Built by concatenation so that secret scanners ignore this test file.
FAKE_KEY = "AKIA" + "QYLPMN5HHHFPZAM1"
_LINE = f'aws_access_key_id = "{FAKE_KEY}"\n'


def _repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict[str, bytes]) -> None:
    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q")
    for name, data in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(data)
    git("add", "-A")
    monkeypatch.setattr(v, "ROOT", tmp_path)
    monkeypatch.setattr(v.shutil, "which", lambda name: None)


def _check() -> object:
    return v._secrets_check()


def test_detect_secrets_clean_repository_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _repo(tmp_path, monkeypatch, {"a.py": b"x = 1\n", "b.txt": "caf\u00e9\n".encode()})
    result = _check()
    assert result.status is Status.PASS, result


def test_detect_secrets_finds_a_key_in_an_accented_file_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _repo(tmp_path, monkeypatch, {"configuraci\u00f3n.py": _LINE.encode()})
    result = _check()
    assert result.status is Status.FAIL, result
    assert FAKE_KEY not in result.detail + result.extra


@pytest.mark.parametrize(
    "data",
    [b"# caf\xe9\n" + _LINE.encode(), _LINE.encode("utf-16")],
    ids=["latin-1", "utf-16"],
)
def test_detect_secrets_unreadable_encoding_is_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, data: bytes
) -> None:
    _repo(tmp_path, monkeypatch, {"ok.py": b"x = 1\n", "config.py": data})
    result = _check()
    assert result.status is Status.NOT_RUN, result
    assert "config.py" in result.detail


def test_detect_secrets_utf16_without_bom_is_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _repo(tmp_path, monkeypatch, {"ok.py": b"x = 1\n", "c.py": _LINE.encode("utf-16-le")})
    assert _check().status is Status.NOT_RUN


def test_detect_secrets_findings_win_over_unreadable_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _repo(tmp_path, monkeypatch, {"a.py": _LINE.encode(), "b.py": b"# caf\xe9\n"})
    assert _check().status is Status.FAIL


def test_detect_secrets_ignores_known_binary_types_and_deleted_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {"ok.py": b"x = 1\n", "logo.png": b"\x89PNG\xff\x00\x01", "gone.py": b"y = 2\n"}
    _repo(tmp_path, monkeypatch, files)
    (tmp_path / "gone.py").unlink()
    result = _check()
    assert result.status is Status.PASS, result


def _child(monkeypatch: pytest.MonkeyPatch, report: dict[str, object]) -> None:
    """Make the child process report ``report``; git lists nothing of its own."""
    base: dict[str, object] = {"plugins_used": [{"name": "A"}], "results": {}, "scanned": 3}
    out = json.dumps({**base, **report})
    monkeypatch.setattr(v, "_run", lambda argv, timeout, env=None: proc(0, out))


def test_detect_secrets_files_the_child_could_not_read_are_not_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _child(monkeypatch, {"unread": ["locked.py"]})
    result = v._detect_secrets_check()
    assert result.status is Status.NOT_RUN, result
    assert "could not be read as UTF-8 text" in result.detail and "locked.py" in result.detail


def test_detect_secrets_findings_win_over_files_the_child_could_not_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    item = {"type": "AWS Access Key", "line_number": 1}
    _child(monkeypatch, {"unread": ["b.py"], "results": {"a.py": [item]}})
    assert v._detect_secrets_check().status is Status.FAIL


_LIBRARY_CANNOT_OPEN = """
import builtins
import detect_secrets.core.scan as _scan


def _failing_open(name, *args, **kwargs):
    if str(name).endswith("target.py"):
        raise OSError("injected")
    return builtins.open(name, *args, **kwargs)


_scan.open = _failing_open
"""


def test_detect_secrets_file_the_library_could_not_open_is_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _repo(tmp_path, monkeypatch, {"target.py": _LINE.encode(), "ok.py": b"x = 1\n"})
    monkeypatch.setattr(v, "_SCAN_CHILD", _LIBRARY_CANNOT_OPEN + v._SCAN_CHILD)
    result = _check()
    assert result.status is Status.NOT_RUN, result
    assert "target.py" in result.detail


@pytest.mark.skipif(sys.platform == "win32", reason="needs POSIX names and permissions")
def test_detect_secrets_non_utf8_name_with_a_key_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = os.fsdecode(b"caf\xe9.py")
    _repo(tmp_path, monkeypatch, {name: _LINE.encode()})
    assert _check().status is Status.FAIL


@pytest.mark.skipif(sys.platform == "win32", reason="needs POSIX names and permissions")
def test_detect_secrets_non_utf8_name_with_latin1_content_is_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = os.fsdecode(b"caf\xe9.py")
    _repo(tmp_path, monkeypatch, {name: b"# caf\xe9\n" + _LINE.encode()})
    assert _check().status is Status.NOT_RUN


@pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs POSIX permissions and a user that is not root",
)
def test_detect_secrets_file_in_a_closed_directory_is_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _repo(tmp_path, monkeypatch, {"d/a.py": _LINE.encode(), "ok.py": b"x = 1\n"})
    (tmp_path / "d").chmod(0)
    try:
        assert _check().status is Status.NOT_RUN
    finally:
        (tmp_path / "d").chmod(0o700)


# --- failures must say what failed ------------------------------------------------------


def test_bandit_failure_lists_file_line_and_rule() -> None:
    finding = {"filename": "src/a.py", "line_number": 7, "test_id": "B602", "issue_text": "x"}
    result = v.judge_bandit(proc(1, _bandit([], 100, [finding])))
    assert "src/a.py:7 B602" in result.extra


def test_pip_audit_failure_lists_package_version_and_advisory() -> None:
    dep = {"name": "requests", "version": "2.0", "vulns": [{"id": "PYSEC-1"}, {"id": "CVE-2"}]}
    result = v.judge_pip_audit(proc(1, _audit([dep])))
    assert "requests 2.0" in result.extra
    assert "PYSEC-1" in result.extra and "CVE-2" in result.extra


def test_detect_secrets_failure_lists_file_line_and_type_only() -> None:
    item = {"type": "AWS Access Key", "line_number": 3, "hashed_value": "deadbeef"}
    found = json.dumps({"plugins_used": [{"name": "A"}], "results": {"a.py": [item]}})
    result = v.judge_detect_secrets(proc(0, found), 5)
    assert "a.py:3 AWS Access Key" in result.extra
    assert "deadbeef" not in result.extra


def test_gitleaks_failure_lists_file_line_rule_and_commit() -> None:
    report = json.dumps(
        [
            {
                "RuleID": "aws-access-token",
                "File": "a.py",
                "StartLine": 4,
                "Commit": "0123456789abcdef",
                "Match": "REDACTED",
            }
        ]
    )
    result = v.judge_gitleaks(proc(10, "", "INF 14 commits scanned."), report)
    assert result.status is Status.FAIL
    assert "a.py:4 aws-access-token (commit 0123456789ab)" in result.extra


def test_main_prints_why_a_tool_failed_in_ascii(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fake_module(module: str, *args: str, **kwargs: object) -> object:
        if module == "mypy":
            return proc(1, "src/a.py:1: error: caf\u00e9 \u2713 wrong type\nFound 1 error", "")
        return proc(0, "All checks passed!")

    monkeypatch.setattr(v, "run_module", fake_module)
    monkeypatch.setattr(v, "_secrets_check", lambda: v.Result("secrets", Status.PASS, "ok"))
    assert v.main([]) == 1
    out = capsys.readouterr().out
    out.encode("ascii")
    assert "src/a.py:1: error: caf" in out and "wrong type" in out
    assert "running mypy" in out


def test_main_output_never_contains_a_secret_value(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # gitleaks reports the value in Secret and Match; main() must print neither.
    leak = {
        "RuleID": "aws-access-token",
        "File": "leak.py",
        "StartLine": 1,
        "Commit": "0123456789abcdef",
        "Secret": FAKE_KEY,
        "Match": f'aws_access_key_id = "{FAKE_KEY}"',
    }

    def fake_run(argv: list[str], timeout: float, env: object = None, cwd: object = None) -> object:
        if argv[0] == "gitleaks":
            Path(argv[argv.index("--report-path") + 1]).write_text(json.dumps([leak]))
            return proc(10, "", "INF 1 commits scanned.")
        return proc(0, "false")

    monkeypatch.setattr(v, "_run", fake_run)
    monkeypatch.setattr(v.shutil, "which", lambda name: "gitleaks")
    monkeypatch.setattr(v, "run_module", lambda *args, **kwargs: proc(0, "ok"))
    monkeypatch.setattr(v, "_pytest_and_coverage", list)
    assert v.main([]) == 1
    out = capsys.readouterr().out
    assert "leak.py:1 aws-access-token" in out
    assert FAKE_KEY not in out


@pytest.mark.skipif(sys.platform == "win32", reason="Windows file names cannot hold a quote")
def test_detect_secrets_scans_a_name_that_git_would_quote(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _repo(tmp_path, monkeypatch, {'we"ird.py': _LINE.encode()})
    result = _check()
    assert result.status is Status.FAIL, result
    assert FAKE_KEY not in result.detail + result.extra


@pytest.mark.skipif(sys.platform == "win32", reason="Windows file names cannot hold a backslash")
def test_detect_secrets_reads_a_name_holding_a_backslash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _repo(tmp_path, monkeypatch, {"back" + chr(92) + "slash.py": _LINE.encode()})
    result = _check()
    assert result.status is Status.FAIL, result


def test_bandit_skipped_files_are_named_with_their_reason() -> None:
    errors = [{"filename": "src/x.py", "reason": "syntax error while parsing AST"}]
    result = v.judge_bandit(proc(0, _bandit(errors, 100, [])))
    assert result.status is Status.NOT_RUN
    assert "src/x.py: syntax error while parsing AST" in result.extra


@pytest.mark.parametrize("name", ["site.css", "deps.lock", "go.sum", "icon.svg", "app.js.map"])
def test_detect_secrets_does_not_skip_files_by_extension(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    _repo(tmp_path, monkeypatch, {"ok.py": b"x = 1", name: _LINE.encode()})
    assert _check().status is Status.FAIL


# --- the demo row ----------------------------------------------------------------------

DEMO_OUT = "Result: INTACT\nchanged on purpose\nResult: TAMPERED\n"


def test_demo_passes_with_exit_zero_and_both_results_in_order() -> None:
    result = v.judge_demo(proc(0, DEMO_OUT))
    assert result.name == "demo" and result.status is Status.PASS


def test_demo_that_ran_and_failed_fails() -> None:
    failed = proc(1, "Result: INTACT\n", "Traceback (most recent call last)\nboom")
    result = v._with_output(v.judge_demo(failed), failed)
    assert result.status is Status.FAIL
    assert "boom" in result.extra


@pytest.mark.parametrize(
    "out",
    ["", "Result: INTACT\n", "Result: TAMPERED\nResult: INTACT\n", "Result: TAMPERED\n"],
    ids=["silent", "no-tamper-result", "wrong-order", "no-intact-result"],
)
def test_demo_without_proof_of_its_work_is_not_run(out: str) -> None:
    assert v.judge_demo(proc(0, out)).status is Status.NOT_RUN


def test_demo_that_could_not_start_is_not_run() -> None:
    result = v.judge_demo(proc(None, "", "could not start: boom"))
    assert result.status is Status.NOT_RUN


APPROVAL_DEMO_OUT = (
    "rung 1 executed\nrung 2 executed\nrung 3 needs a signature\nrejected without signature\n"
    "approved by demo@security\nreplay rejected: transitions_since\nnonce already spent: yes\n"
    "evidence INTACT\ntampered copy TAMPERED\n"
)


def test_approval_demo_passes_with_exit_zero_and_every_line_in_order() -> None:
    result = v.judge_approval_demo(proc(0, APPROVAL_DEMO_OUT))
    assert result.name == "demo" and result.status is Status.PASS


def test_approval_demo_that_ran_and_failed_fails() -> None:
    failed = proc(1, "rung 1 executed\n", "Traceback (most recent call last)\nboom")
    result = v._with_output(v.judge_approval_demo(failed), failed)
    assert result.status is Status.FAIL
    assert "boom" in result.extra


@pytest.mark.parametrize(
    "out",
    [
        "",
        "rung 1 executed\nrung 2 executed\n",
        "\n".join(reversed(APPROVAL_DEMO_OUT.splitlines())),
        APPROVAL_DEMO_OUT.replace("evidence INTACT\n", ""),
    ],
    ids=["silent", "stops-early", "wrong-order", "one-line-missing"],
)
def test_approval_demo_without_proof_of_its_work_is_not_run(out: str) -> None:
    assert v.judge_approval_demo(proc(0, out)).status is Status.NOT_RUN


def test_approval_demo_that_could_not_start_is_not_run() -> None:
    result = v.judge_approval_demo(proc(None, "", "could not start: boom"))
    assert result.status is Status.NOT_RUN


def _fake_demos(
    monkeypatch: pytest.MonkeyPatch, hunt: object, signed: object
) -> list[tuple[str, Path]]:
    seen: list[tuple[str, Path]] = []

    def fake_run(
        argv: list[str], timeout: float, env: object = None, cwd: Path | None = None
    ) -> object:
        assert cwd is not None
        script = Path(argv[1]).name
        seen.append((script, cwd))
        return hunt if script == "hunt_session_demo.py" else signed

    monkeypatch.setattr(v, "_run", fake_run)
    return seen


def test_demo_check_runs_both_demos_outside_the_repository(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = _fake_demos(monkeypatch, proc(0, DEMO_OUT), proc(0, APPROVAL_DEMO_OUT))
    result = v._demo_check()
    assert result.name == "demo" and result.status is Status.PASS
    assert [name for name, _ in seen] == ["hunt_session_demo.py", "signed_approval_demo.py"]
    assert all(cwd != v.ROOT and v.ROOT not in cwd.parents for _, cwd in seen)
    assert seen[0][1] != seen[1][1]  # each in its own folder


@pytest.mark.parametrize("which", ["hunt", "signed"])
def test_demo_check_fails_if_either_demo_fails(monkeypatch: pytest.MonkeyPatch, which: str) -> None:
    bad = proc(1, "", "boom")
    hunt = bad if which == "hunt" else proc(0, DEMO_OUT)
    signed = bad if which == "signed" else proc(0, APPROVAL_DEMO_OUT)
    _fake_demos(monkeypatch, hunt, signed)
    result = v._demo_check()
    assert result.status is Status.FAIL
    assert "boom" in result.extra


@pytest.mark.parametrize("which", ["hunt", "signed"])
def test_demo_check_is_not_run_if_either_demo_shows_no_proof(
    monkeypatch: pytest.MonkeyPatch, which: str
) -> None:
    hunt = proc(0, "" if which == "hunt" else DEMO_OUT)
    signed = proc(0, "" if which == "signed" else APPROVAL_DEMO_OUT)
    _fake_demos(monkeypatch, hunt, signed)
    assert v._demo_check().status is Status.NOT_RUN


def test_demo_check_reports_a_failure_before_a_missing_proof(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_demos(monkeypatch, proc(0, ""), proc(1, "", "boom"))
    assert v._demo_check().status is Status.FAIL


def test_main_runs_the_demo_row(monkeypatch: pytest.MonkeyPatch) -> None:
    names: list[str] = []
    monkeypatch.setattr(v, "run_module", lambda *args, **kwargs: proc(0, "ok"))
    monkeypatch.setattr(v, "_pytest_and_coverage", list)
    monkeypatch.setattr(v, "_secrets_checks", lambda flag=False: [])
    monkeypatch.setattr(v, "_demo_check", lambda: v.Result("demo", Status.PASS, "ok"))
    monkeypatch.setattr(v, "exit_code", lambda results: names.extend(r.name for r in results) or 0)
    v.main([])
    assert "demo" in names


def test_main_runs_the_bandit_check(monkeypatch: pytest.MonkeyPatch) -> None:
    """main() must call _bandit_check(): a row that came from anywhere else is not its answer."""
    names: list[str] = []
    monkeypatch.setattr(v, "gate_tools_check", lambda: v.Result("gate tools", Status.PASS, "ok"))
    monkeypatch.setattr(v, "run_module", lambda *args, **kwargs: proc(0, "ok"))
    monkeypatch.setattr(v, "_pytest_and_coverage", list)
    monkeypatch.setattr(v, "_bandit_check", lambda: v.Result("sentinel-bandit", Status.PASS, "ok"))
    monkeypatch.setattr(v, "_secrets_checks", lambda flag=False: [])
    monkeypatch.setattr(v, "_demo_check", lambda: v.Result("demo", Status.PASS, "ok"))
    monkeypatch.setattr(v, "exit_code", lambda results: names.extend(r.name for r in results) or 0)
    v.main([])
    assert "sentinel-bandit" in names


_LOCK = r"""# This file was autogenerated by uv via the following command:
#     uv pip compile requirements-gate.in --universal --generate-hashes
Ruff==0.17.6 \
    --hash=sha256:aaaa \
    --hash=sha256:bbbb
    # via -r requirements-gate.in
pytest_cov==5.0.0 \
    --hash=sha256:cccc
"""


def test_parse_lock_reads_pinned_names_and_versions() -> None:
    assert v.parse_lock(_LOCK) == {"ruff": "0.17.6", "pytest-cov": "5.0.0"}


def test_parse_lock_skips_entries_whose_marker_is_false_here() -> None:
    text = (
        "alpha==1.0 ; python_version >= '3.0' \\\n    --hash=sha256:aa\n"
        "beta==2.0 ; python_version < '3.0' \\\n    --hash=sha256:bb\n"
    )
    assert v.parse_lock(text) == {"alpha": "1.0"}


def test_gate_tools_pass_when_versions_match() -> None:
    result = v.judge_gate_tools({"ruff": "0.17.6", "extra": "1"}, {"ruff": "0.17.6"})
    assert result.status is Status.PASS
    assert result.name == "gate tools"


def test_gate_tools_normalize_names_per_pep_503() -> None:
    result = v.judge_gate_tools({"Pytest_Cov": "5.0.0"}, {"pytest-cov": "5.0.0"})
    assert result.status is Status.PASS


def test_gate_tools_fail_naming_each_difference() -> None:
    result = v.judge_gate_tools(
        {"ruff": "0.17.5", "mypy": "1.0"}, {"ruff": "0.17.6", "mypy": "1.0", "bandit": "1.9"}
    )
    assert result.status is Status.FAIL
    assert "ruff 0.17.5 != 0.17.6" in result.detail
    assert "bandit not installed != 1.9" in result.detail
    assert "mypy" not in result.detail


def test_gate_tools_not_run_without_lock(tmp_path: Path) -> None:
    result = v.gate_tools_check(tmp_path / "missing.txt")
    assert result.status is Status.NOT_RUN


def test_gate_tools_not_run_with_empty_lock() -> None:
    assert v.judge_gate_tools({"ruff": "1"}, {}).status is Status.NOT_RUN


def test_gate_tools_not_run_when_the_installed_versions_cannot_be_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock = tmp_path / "lock.txt"
    lock.write_text("ruff==0.17.6 \\\n    --hash=sha256:aa\n", encoding="utf-8")

    def broken() -> dict[str, str]:
        raise OSError("metadata unreadable")

    monkeypatch.setattr(v, "installed_versions", broken)
    result = v.gate_tools_check(lock)
    assert result.status is Status.NOT_RUN
    assert "OSError" in result.detail


@pytest.mark.parametrize(
    "line",
    [
        "name @ https://example.invalid/name-1.0.tar.gz",
        "name>=1.0",
        "name",
        "git+https://example.invalid/name.git",
    ],
)
def test_parse_lock_rejects_a_line_that_is_not_a_pin(line: str) -> None:
    with pytest.raises(ValueError):
        v.parse_lock(f"ruff==0.17.6\n{line}\n")


def test_gate_tools_not_run_on_a_lock_line_that_is_not_a_pin(tmp_path: Path) -> None:
    lock = tmp_path / "lock.txt"
    lock.write_text("ruff==0.17.6\nname @ https://example.invalid/n.tar.gz\n", encoding="utf-8")
    assert v.gate_tools_check(lock).status is Status.NOT_RUN


def test_gate_tools_not_run_when_packaging_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock = tmp_path / "lock.txt"
    lock.write_text("alpha==1.0 ; python_version >= '3.0'\n", encoding="utf-8")
    monkeypatch.setitem(sys.modules, "packaging.markers", None)  # import raises ImportError
    result = v.gate_tools_check(lock)
    assert result.status is Status.NOT_RUN
    assert "ModuleNotFoundError" in result.detail


def test_gate_tools_not_run_on_an_invalid_marker(tmp_path: Path) -> None:
    lock = tmp_path / "lock.txt"
    lock.write_text("alpha==1.0 ; this is not a marker\n", encoding="utf-8")
    result = v.gate_tools_check(lock)
    assert result.status is Status.NOT_RUN
    assert "could not read the lock" in result.detail


def test_main_emits_the_gate_tools_row(monkeypatch: pytest.MonkeyPatch) -> None:
    names: list[str] = []
    monkeypatch.setattr(v, "gate_tools_check", lambda: v.Result("gate tools", Status.PASS, "ok"))
    monkeypatch.setattr(v, "run_module", lambda *args, **kwargs: proc(0, "ok"))
    monkeypatch.setattr(v, "_pytest_and_coverage", list)
    monkeypatch.setattr(v, "_secrets_checks", lambda flag=False: [])
    monkeypatch.setattr(v, "_demo_check", lambda: v.Result("demo", Status.PASS, "ok"))
    monkeypatch.setattr(v, "exit_code", lambda results: names.extend(r.name for r in results) or 0)
    v.main([])
    assert names[0] == "gate tools"


def _dependency_array(text: str, header: str) -> list[str]:
    """Read ``dependencies = [ ... ]`` from pyproject.toml as text (tomllib needs Python 3.11)."""
    section = text.split(header, 1)[1]
    body = section.split("\n]", 1)[0]
    return [item.strip().strip(",").strip('"') for item in body.splitlines() if item.strip()]


def test_gate_input_runtime_block_matches_the_project_dependencies() -> None:
    root = Path(__file__).resolve().parents[1]
    pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
    declared = _dependency_array(pyproject, "\ndependencies = [")
    gate_in = (root / "requirements-gate.in").read_text(encoding="utf-8")
    block = gate_in.split("# Runtime dependencies", 1)[1].split("\n\n", 1)[0]
    pinned = [ln.strip() for ln in block.splitlines() if ln.strip()]
    assert declared, "no dependencies were read from pyproject.toml"
    assert pinned == declared


# --- --require-gitleaks: gitleaks over the history and detect-secrets over the tree ------


def _fake_git_and_gitleaks(argv: list[str], timeout: float, **kwargs: object) -> object:
    if argv[:2] == ["git", "rev-parse"]:
        return proc(0, "false\n")
    return proc(0, "", "INF 5 commits scanned.")


def test_require_gitleaks_reports_not_run_when_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> object:
        raise AssertionError("no fallback to detect-secrets when gitleaks is required")

    monkeypatch.setattr(v.shutil, "which", lambda name: None)
    monkeypatch.setattr(v, "_run", _fake_git_and_gitleaks)
    monkeypatch.setattr(v, "_detect_secrets_check", forbidden)
    results = v._secrets_checks(require_gitleaks=True)
    assert [r.status for r in results] == [Status.NOT_RUN]
    assert "gitleaks" in results[0].detail
    assert v.exit_code(results) != 0


def test_secrets_runs_both_tools_when_required(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(v.shutil, "which", lambda name: "/usr/bin/gitleaks")
    monkeypatch.setattr(v, "_run", _fake_git_and_gitleaks)
    monkeypatch.setattr(
        v, "_detect_secrets_check", lambda: v.Result("secrets (detect-secrets)", Status.PASS, "ok")
    )
    vendor = v.Result("secrets (gitleaks vendor)", Status.PASS, "ok")
    monkeypatch.setattr(v, "_vendor_secrets_check", lambda gitleaks: vendor)
    results = v._secrets_checks(require_gitleaks=True)
    assert [r.name for r in results] == [
        "secrets (gitleaks)",
        "secrets (detect-secrets)",
        "secrets (gitleaks vendor)",
    ]
    assert all(r.status is Status.PASS for r in results)


def test_required_run_fails_when_either_tool_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(v.shutil, "which", lambda name: "/usr/bin/gitleaks")
    monkeypatch.setattr(v, "_run", _fake_git_and_gitleaks)
    monkeypatch.setattr(
        v, "_detect_secrets_check", lambda: v.Result("secrets (detect-secrets)", Status.FAIL, "x")
    )
    assert v.exit_code(v._secrets_checks(require_gitleaks=True)) != 0


def test_required_run_stops_on_a_shallow_clone(monkeypatch: pytest.MonkeyPatch) -> None:
    def shallow(argv: list[str], timeout: float, **kwargs: object) -> object:
        return proc(0, "true\n")

    monkeypatch.setattr(v, "_run", shallow)
    monkeypatch.setattr(v.shutil, "which", lambda name: "/usr/bin/gitleaks")
    results = v._secrets_checks(require_gitleaks=True)
    assert [r.status for r in results] == [Status.NOT_RUN]


def _gitleaks_run(returncode: int, report: list[dict[str, object]] | None = None):  # type: ignore[no-untyped-def]
    def fake_run(argv: list[str], timeout: float, **kwargs: object) -> object:
        if argv[:2] == ["git", "rev-parse"]:
            return proc(0, "false\n")
        if report is not None:
            Path(argv[argv.index("--report-path") + 1]).write_text(json.dumps(report))
        return proc(returncode, "", "INF 5 commits scanned.")

    return fake_run


def test_required_run_gitleaks_crash_is_not_run_and_fails_the_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(v.shutil, "which", lambda name: "/usr/bin/gitleaks")
    monkeypatch.setattr(v, "_run", _gitleaks_run(2))
    monkeypatch.setattr(
        v, "_detect_secrets_check", lambda: v.Result("secrets (detect-secrets)", Status.PASS, "ok")
    )
    results = v._secrets_checks(require_gitleaks=True)
    assert results[0].name == "secrets (gitleaks)"
    assert results[0].status is Status.NOT_RUN
    assert v.exit_code(results) != 0


def test_required_run_gitleaks_leak_fails_the_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    leak = [
        {"RuleID": "aws-access-token", "File": "a.py", "StartLine": 4, "Commit": "0123456789abcdef"}
    ]
    monkeypatch.setattr(v.shutil, "which", lambda name: "/usr/bin/gitleaks")
    monkeypatch.setattr(v, "_run", _gitleaks_run(10, leak))
    monkeypatch.setattr(
        v, "_detect_secrets_check", lambda: v.Result("secrets (detect-secrets)", Status.PASS, "ok")
    )
    results = v._secrets_checks(require_gitleaks=True)
    assert results[0].status is Status.FAIL
    assert "a.py:4 aws-access-token" in results[0].extra
    assert v.exit_code(results) != 0


def test_without_flag_falls_back_to_detect_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    fallback = v.Result("secrets (detect-secrets)", Status.PASS, "ok")
    monkeypatch.setattr(v.shutil, "which", lambda name: None)
    monkeypatch.setattr(v, "_run", _fake_git_and_gitleaks)
    monkeypatch.setattr(v, "_detect_secrets_check", lambda: fallback)
    assert v._secrets_checks(require_gitleaks=False) == [fallback]


def test_without_flag_uses_gitleaks_only_when_present(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> object:
        raise AssertionError("detect-secrets must not run beside gitleaks without the flag")

    monkeypatch.setattr(v.shutil, "which", lambda name: "/usr/bin/gitleaks")
    monkeypatch.setattr(v, "_run", _fake_git_and_gitleaks)
    monkeypatch.setattr(v, "_detect_secrets_check", forbidden)
    results = v._secrets_checks(require_gitleaks=False)
    assert [r.name for r in results] == ["secrets (gitleaks)"]


def test_main_passes_the_flag_to_the_secrets_check(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[bool] = []

    def fake(require_gitleaks: bool = False) -> list[v.Result]:
        seen.append(require_gitleaks)
        return [v.Result("secrets", Status.PASS, "ok")]

    monkeypatch.setattr(v, "_secrets_checks", fake)
    monkeypatch.setattr(v, "run_module", lambda *a, **k: proc(0, "ok"))
    monkeypatch.setattr(v, "_pytest_and_coverage", list)
    monkeypatch.setattr(v, "gate_tools_check", lambda: v.Result("gate tools", Status.PASS, "ok"))
    monkeypatch.setattr(v, "_demo_check", lambda: v.Result("demo", Status.PASS, "ok"))
    v.main(["--require-gitleaks"])
    v.main([])
    assert seen == [True, False]


# --- suppressions -----------------------------------------------------------


def _on_disk(source: str) -> str:
    # detect-secrets honours an allowlist pragma after any comment opener on any raw line, and
    # gitleaks its inline allow marker, so this file spells them "@ pragma%" and "gitleaks%allow"
    # and the real markers only exist in the samples written to disk
    source = source.replace("@ pragma", "# pragma").replace("pragma%", "pragma:")
    return re.sub(r"(?i)gitleaks%allow", lambda m: m.group(0).replace("%", ":"), source)


def _write(folder: Path, name: str, source: str) -> Path:
    target = folder / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(_on_disk(source), encoding="utf-8")
    return target


def _suppressions(tmp_path: Path, source: str) -> list[object]:
    return list(v.find_suppressions([_write(tmp_path, "sample.py", source)]))


def _judge(tmp_path: Path, source: str) -> object:
    return v.judge_suppressions(_suppressions(tmp_path, source))


def test_nosec_with_code_and_reason_is_valid(tmp_path: Path) -> None:
    found = _suppressions(tmp_path, "run()  # nosec B603 - fixed argv, no shell\n")
    assert len(found) == 1
    item = found[0]
    assert (item.kind, item.codes, item.line) == ("nosec", ("B603",), 1)  # type: ignore[attr-defined]
    assert item.reason == "fixed argv, no shell"  # type: ignore[attr-defined]
    assert v.judge_suppressions(found).status is Status.PASS  # type: ignore[arg-type]
    several = _judge(tmp_path, "run()  # nosec B603, B404 - fixed argv, no shell\n")
    assert several.status is Status.PASS  # type: ignore[attr-defined]


def test_nosec_without_code_fails(tmp_path: Path) -> None:
    for line in ("x()  # nosec\n", "x()  # nosec - blanket silence here\n"):
        result = _judge(tmp_path, line)
        assert result.status is Status.FAIL  # type: ignore[attr-defined]
        assert "sample.py:1" in result.extra  # type: ignore[attr-defined]


def test_reason_shorter_than_ten_chars_fails(tmp_path: Path) -> None:
    assert _judge(tmp_path, "x()  # nosec B101 - 0123456789\n").status is Status.PASS  # type: ignore[attr-defined]
    assert _judge(tmp_path, "x()  # nosec B101 - short\n").status is Status.FAIL  # type: ignore[attr-defined]
    assert _judge(tmp_path, "x()  # nosec B101\n").status is Status.FAIL  # type: ignore[attr-defined]
    bare = _judge(tmp_path, "x = 1  @ pragma% allowlist secret - short\n")
    assert bare.status is Status.FAIL  # type: ignore[attr-defined]


def test_allowlist_with_reason_is_valid(tmp_path: Path) -> None:
    source = 'x = {"k": "v"}  @ pragma% allowlist secret - dummy value, not a credential\n'
    found = _suppressions(tmp_path, source)
    assert [s.kind for s in found] == ["allowlist"]  # type: ignore[attr-defined]
    assert v.judge_suppressions(found).status is Status.PASS  # type: ignore[arg-type]
    assert _judge(tmp_path, "x = 1  @ pragma% allowlist secret\n").status is Status.FAIL  # type: ignore[attr-defined]


def test_whitelist_and_nextline_are_forbidden(tmp_path: Path) -> None:
    reason = " - dummy value, not a credential"
    for comment in (
        "@ pragma% whitelist secret",
        "@ pragma% allowlist nextline secret",
        "@ pragma% whitelist nextline secret",
    ):
        result = _judge(tmp_path, f"x = 1  {comment}{reason}\n")
        assert result.status is Status.FAIL, comment  # type: ignore[attr-defined]


def test_nosec_inside_a_string_is_ignored(tmp_path: Path) -> None:
    # bandit reads comments with tokenize (bandit/core/manager.py:313-318), so a string is not one
    source = 'text = "# nosec"\nother = """\n# nosec\n"""\n'
    assert _suppressions(tmp_path, source) == []
    assert _judge(tmp_path, source).status is Status.PASS  # type: ignore[attr-defined]


def test_allowlist_inside_a_string_is_found_because_detect_secrets_reads_raw_lines(
    tmp_path: Path,
) -> None:
    source = 'x = "abc @ pragma% allowlist secret"\n'
    found = _suppressions(tmp_path, source)
    assert [(s.kind, s.line) for s in found] == [("allowlist", 1)]  # type: ignore[attr-defined]
    assert _judge(tmp_path, source).status is Status.FAIL  # type: ignore[attr-defined]


def test_allowlist_inside_a_string_follows_the_same_rules(tmp_path: Path) -> None:
    ok = 'x = "key @ pragma% allowlist secret - dummy value, not a credential"\n'
    assert _judge(tmp_path, ok).status is Status.PASS  # type: ignore[attr-defined]
    for form in ("whitelist secret", "allowlist nextline secret", "allowlist-secret"):
        bad = f'x = "key @ pragma% {form} - dummy value, not a credential"\n'
        assert _judge(tmp_path, bad).status is Status.FAIL, form  # type: ignore[attr-defined]


def test_allowlist_in_a_multiline_string_is_found_on_its_line(tmp_path: Path) -> None:
    source = 'other = """\nsecret\n@ pragma% allowlist secret\n"""\n'
    found = _suppressions(tmp_path, source)
    assert [(s.kind, s.line) for s in found] == [("allowlist", 3)]  # type: ignore[attr-defined]


def test_allowlist_in_a_comment_is_counted_once(tmp_path: Path) -> None:
    found = _suppressions(tmp_path, "x = 1  @ pragma% allowlist secret - dummy value, ok\n")
    assert [s.kind for s in found] == ["allowlist"]  # type: ignore[attr-defined]


def test_unreadable_source_is_not_run(tmp_path: Path) -> None:
    target = tmp_path / "broken.py"
    target.write_text("x = (\n", encoding="utf-8")
    assert v.suppressions_check([tmp_path]).status is Status.NOT_RUN
    assert v.suppressions_check([tmp_path / "missing"]).status is Status.NOT_RUN


def test_the_repository_suppressions_are_valid() -> None:
    assert v.suppressions_check().status is Status.PASS


def test_bandit_detail_reports_nosec_and_skipped_tests() -> None:
    report = json.dumps(
        {
            "errors": [],
            "results": [],
            "metrics": {"_totals": {"loc": 100, "nosec": 3, "skipped_tests": 2}},
        }
    )
    result = v.judge_bandit(proc(0, report))
    assert result.status is Status.PASS
    assert "3 nosec" in result.detail
    assert "2 skipped_tests" in result.detail


def test_bandit_runs_at_all_severities(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, ...]] = []

    def fake(module: str, *args: str, **kwargs: object) -> object:
        calls.append((module, *args))
        return proc(0, "ok")

    monkeypatch.setattr(v, "run_module", fake)
    monkeypatch.setattr(v, "_secrets_checks", lambda flag=False: [])
    monkeypatch.setattr(v, "_pytest_and_coverage", list)
    monkeypatch.setattr(v, "gate_tools_check", lambda: v.Result("gate tools", Status.PASS, "ok"))
    monkeypatch.setattr(v, "_demo_check", lambda: v.Result("demo", Status.PASS, "ok"))
    v.main([])
    (bandit,) = [c for c in calls if c[0] == "bandit"]
    assert not {"-l", "-ll", "-lll"} & set(bandit)


BYPASS_FORMS = [
    "x()  # nosecurity",
    "x()  # nosec_x",
    "x()  # nosec: B101 - long reason here",
    "x()  #nosec B101 - long reason here",
    "x = 1  @ pragma% allowlist-secret",
    "x = 1  @ pragma% allowlist nextline-secret",
    "x = 1  @ pragma% allowlist-nextline-secret",
    "x = 1  @ pragma% allowlist-secret - dummy value, not a credential",
    "x = 1  @ pragma%allowlist secret - dummy value, not a credential",
    "x()  # nosec B101 - long reason here @ pragma% allowlist nextline secret",
    "x()  # nosec B101 - long reason here @ pragma% whitelist secret",
    "x = 1  @ pragma% allowlist secret - dummy value, not a credential # nosec",
    "x = 1  @ pragma% allowlist secret - dummy value, not a credential # nosecurity",
]


@pytest.mark.parametrize("line", BYPASS_FORMS)
def test_forms_that_a_tool_honours_but_are_not_the_format_fail(tmp_path: Path, line: str) -> None:
    result = _judge(tmp_path, line + "\n")
    assert result.status is Status.FAIL  # type: ignore[attr-defined]


def test_both_markers_in_one_comment_are_found(tmp_path: Path) -> None:
    line = "x()  # nosec B101 - long reason here @ pragma% allowlist secret - dummy value, ok\n"
    found = _suppressions(tmp_path, line)
    assert sorted(s.kind for s in found) == ["allowlist", "nosec"]  # type: ignore[attr-defined]
    assert v.judge_suppressions(found).status is Status.PASS  # type: ignore[arg-type]


def test_bandit_still_scans_src(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, ...]] = []

    def fake(module: str, *args: str, **kwargs: object) -> object:
        calls.append((module, *args))
        return proc(0, "ok")

    monkeypatch.setattr(v, "run_module", fake)
    monkeypatch.setattr(v, "_secrets_checks", lambda flag=False: [])
    monkeypatch.setattr(v, "_pytest_and_coverage", list)
    monkeypatch.setattr(v, "gate_tools_check", lambda: v.Result("gate tools", Status.PASS, "ok"))
    monkeypatch.setattr(v, "_demo_check", lambda: v.Result("demo", Status.PASS, "ok"))
    v.main([])
    (bandit,) = [c for c in calls if c[0] == "bandit"]
    assert bandit[bandit.index("-r") + 1] == "src"


# bandit reads every word after nosec up to the next '#' as a test code or name
# (bandit/core/manager.py:27-28 and 478-497), so the declared codes must be all it reads
BANDIT_READS_MORE = [
    'exec("x")  # nosec B603 - unrelated text that names B102 in passing\n',
    "assert 1  # nosec B603 - reason text mentions assert_used too\n",
    "x()  # nosec B603 - jitter comes from random, not a secret\n",
    "x()  # nosec B603,B404 - fixed argv, no shell\n",
    "x()  # nosec B999 - a code that bandit does not know\n",
    "x()  # nosec B101 - long reason here # nosec B102 - second marker here\n",
]


@pytest.mark.parametrize("line", BANDIT_READS_MORE)
def test_nosec_fails_when_bandit_reads_other_tests_than_declared(tmp_path: Path, line: str) -> None:
    result = _judge(tmp_path, line)
    assert result.status is Status.FAIL, line  # type: ignore[attr-defined]
    assert "sample.py:1" in result.extra  # type: ignore[attr-defined]


def test_nosec_failure_names_what_bandit_would_silence(tmp_path: Path) -> None:
    result = _judge(tmp_path, BANDIT_READS_MORE[0])
    assert "B102" in result.extra  # type: ignore[attr-defined]


def test_nosec_records_the_tests_bandit_reads(tmp_path: Path) -> None:
    (item,) = _suppressions(tmp_path, "run()  # nosec B603, B404 - fixed argv, no shell\n")
    assert sorted(item.honoured) == ["B404", "B603"]  # type: ignore[attr-defined]


# detect-secrets honours the pragma after '#', '//', '/*', "'", '--' and '<!--' in every file
# but YAML (detect_secrets/filters/allowlist.py:36-67), so every opener is found and only the
# exact '#' form passes
OTHER_OPENERS = [
    "B = 'k'; N = 'pragma% allowlist secret'\n",
    "C = 'k'  -- pragma% allowlist secret\n",
    "D = 'k'  // pragma% allowlist secret - dummy value, not a credential\n",
    "E = 'k'  /* pragma% allowlist secret - dummy value, not a credential */\n",
    "F = 'k'  <!-- pragma% allowlist secret - dummy value, not a credential -->\n",
    "G = 'k'  #pragma% allowlist secret - dummy value, not a credential\n",
    "H = 'k'  @  pragma% allowlist secret - dummy value, not a credential\n",
    "I = 'k'  @ pragma%  allowlist secret - dummy value, not a credential\n",
]


@pytest.mark.parametrize("line", OTHER_OPENERS)
def test_allowlist_after_any_other_opener_fails(tmp_path: Path, line: str) -> None:
    found = _suppressions(tmp_path, line)
    assert found, line
    assert v.judge_suppressions(found).status is Status.FAIL, line  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "line",
    [
        "x = 'k'  # gitleaks%allow\n",
        "x = 'k'  # gitleaks%allow - dummy value, not a credential\n",
        "x = 'k'  // GITLEAKS%ALLOW\n",
    ],
)
def test_gitleaks_inline_allow_is_forbidden(tmp_path: Path, line: str) -> None:
    result = _judge(tmp_path, line)
    assert result.status is Status.FAIL  # type: ignore[attr-defined]
    assert "sample.py:1" in result.extra  # type: ignore[attr-defined]


def test_a_line_detect_secrets_honours_is_never_missed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # if the control's own pattern ever missed a form, detect-secrets' regexes still catch it
    monkeypatch.setattr(v, "_ALLOWLIST_ANY", re.compile(r"(?!)"))
    line = "x = 'k'  @ pragma% allowlist secret - dummy value, not a credential\n"
    assert _judge(tmp_path, line).status is Status.FAIL  # type: ignore[attr-defined]


@pytest.mark.parametrize("name", ["notes.md", "ci.yaml", "config.txt", "Makefile", "page.html"])
def test_allowlist_is_found_in_every_text_file(tmp_path: Path, name: str) -> None:
    _write(tmp_path, name, "KEY: x  @ pragma% allowlist secret\n")
    result = v.suppressions_check([tmp_path])
    assert result.status is Status.FAIL, name
    assert name in result.extra


def test_valid_allowlist_in_yaml_passes(tmp_path: Path) -> None:
    line = "SHA: x  @ pragma% allowlist secret - public checksum of an archive\n"
    _write(tmp_path, "ci.yml", line)
    assert v.suppressions_check([tmp_path]).status is Status.PASS


def test_nosec_outside_python_files_is_not_read(tmp_path: Path) -> None:
    _write(tmp_path, "README.md", "run()  # nosec\n")
    assert v.suppressions_check([tmp_path]).status is Status.PASS


def test_binary_types_are_skipped_as_detect_secrets_skips_them(tmp_path: Path) -> None:
    marker = _on_disk("x  @ pragma% allowlist secret").encode()
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\xff\x00 " + marker)
    _write(tmp_path, "ok.py", "x = 1\n")
    assert v.suppressions_check([tmp_path]).status is Status.PASS


@pytest.mark.parametrize(
    "data",
    [b"# caf\xe9\n", b"x = 1\x00\n", "x = 1\n".encode("utf-16")],
    ids=["latin-1", "nul", "utf-16"],
)
def test_text_that_cannot_be_read_as_utf8_is_not_run(tmp_path: Path, data: bytes) -> None:
    _write(tmp_path, "ok.py", "x = 1\n")
    (tmp_path / "notes.md").write_bytes(data)
    assert v.suppressions_check([tmp_path]).status is Status.NOT_RUN


def test_default_scope_is_every_tracked_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "a.py": b"x = 1\n",
        "docs/notes.md": _on_disk("KEY  @ pragma% allowlist secret\n").encode(),
        "logo.png": b"\x89PNG\xff",
    }
    _repo(tmp_path, monkeypatch, files)
    _write(tmp_path, "untracked.md", "KEY  @ pragma% whitelist secret\n")
    result = v.suppressions_check()
    assert result.status is Status.FAIL
    assert "docs/notes.md:1" in result.extra
    assert "untracked.md" not in result.extra


def test_default_scope_without_a_git_listing_is_not_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(v, "_run", lambda argv, timeout, env=None, cwd=None: proc(128, "", "fatal"))
    assert v.suppressions_check().status is Status.NOT_RUN


def test_the_gate_source_holds_no_allowlist_pragma() -> None:
    # its messages show the format, and must not allowlist the lines that hold them
    found = v.find_suppressions([Path(v.__file__)])
    assert [s for s in found if s.kind != "nosec"] == []  # type: ignore[attr-defined]


# --- gitleaks runs with its default rules and no allowlist of the repository -------------


def _recording_gitleaks(seen: list[list[str]]):  # type: ignore[no-untyped-def]
    def fake_run(argv: list[str], timeout: float, **kwargs: object) -> object:
        seen.append(list(argv))
        if argv[:2] == ["git", "rev-parse"]:
            return proc(0, "false\n")
        return proc(0, "", "INF 5 commits scanned.")

    return fake_run


def _gitleaks_only(
    monkeypatch: pytest.MonkeyPatch, root: Path, seen: list[list[str]]
) -> list[v.Result]:
    monkeypatch.setattr(v, "ROOT", root)
    monkeypatch.setattr(v.shutil, "which", lambda name: "/usr/bin/gitleaks")
    monkeypatch.setattr(v, "_run", _recording_gitleaks(seen))
    monkeypatch.delenv("GITLEAKS_CONFIG", raising=False)
    monkeypatch.delenv("GITLEAKS_CONFIG_TOML", raising=False)
    return v._secrets_checks(require_gitleaks=False)


def test_gitleaks_ignores_inline_allow_markers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[list[str]] = []
    monkeypatch.chdir(tmp_path)
    results = _gitleaks_only(monkeypatch, tmp_path, seen)
    assert [r.status for r in results] == [Status.PASS]
    (scan,) = [argv for argv in seen if argv[0] == "/usr/bin/gitleaks"]
    assert "--ignore-gitleaks-allow" in scan


@pytest.mark.parametrize("name", [".gitleaks.toml", ".gitleaksignore"])
def test_gitleaks_config_in_the_repository_is_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / name).write_text("# allow everything\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    seen: list[list[str]] = []
    (result,) = _gitleaks_only(monkeypatch, tmp_path / "repo", seen)
    assert result.status is Status.NOT_RUN
    assert name in result.detail
    assert not [argv for argv in seen if argv[0] == "/usr/bin/gitleaks"]


def test_gitleaks_ignore_file_in_the_working_directory_is_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "repo").mkdir()
    (tmp_path / ".gitleaksignore").write_text("abc:t.py:rule:1\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    (result,) = _gitleaks_only(monkeypatch, tmp_path / "repo", [])
    assert result.status is Status.NOT_RUN
    assert ".gitleaksignore" in result.detail


@pytest.mark.parametrize("variable", ["GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML"])
def test_gitleaks_config_in_the_environment_is_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, variable: str
) -> None:
    monkeypatch.chdir(tmp_path)
    seen: list[list[str]] = []
    monkeypatch.setattr(v, "ROOT", tmp_path)
    monkeypatch.setattr(v.shutil, "which", lambda name: "/usr/bin/gitleaks")
    monkeypatch.setattr(v, "_run", _recording_gitleaks(seen))
    monkeypatch.delenv("GITLEAKS_CONFIG", raising=False)
    monkeypatch.delenv("GITLEAKS_CONFIG_TOML", raising=False)
    monkeypatch.setenv(variable, "[allowlist]")
    (result, *_) = v._secrets_checks(require_gitleaks=True)
    assert result.name == "secrets (gitleaks)"
    assert result.status is Status.NOT_RUN
    assert variable in result.detail
    assert not [argv for argv in seen if argv[0] == "/usr/bin/gitleaks"]


INCLUDE_LINES = [
    "-r other.txt",
    "-rother.txt",
    "--requirement other.txt",
    "--requirement=other.txt",
    "-c constraints.txt",
    "--constraint=constraints.txt",
    "-e .",
    "--editable ./src",
    "    -e .",
    # pip reads a long option by any unambiguous prefix (optparse).
    "--req other.txt",
    "--requirem=other.txt",
    "--constr constraints.txt",
    "--edit ./src",
]


@pytest.mark.parametrize("line", INCLUDE_LINES)
def test_parse_lock_rejects_an_include_or_editable_line(line: str) -> None:
    with pytest.raises(ValueError):
        v.parse_lock(f"ruff==0.17.6 \\\n    --hash=sha256:aa\n{line}\n")


@pytest.mark.parametrize("line", INCLUDE_LINES)
def test_gate_tools_not_run_on_an_include_or_editable_line(tmp_path: Path, line: str) -> None:
    lock = tmp_path / "lock.txt"
    lock.write_text(f"ruff==0.17.6\n{line}\n", encoding="utf-8")
    assert v.gate_tools_check(lock).status is Status.NOT_RUN


def test_parse_lock_allows_index_and_hash_options() -> None:
    text = "--index-url https://pypi.org/simple\nruff==0.17.6 \\\n    --hash=sha256:aa\n"
    assert v.parse_lock(text) == {"ruff": "0.17.6"}


def test_parse_lock_reads_an_indented_pin_as_pip_does() -> None:
    assert v.parse_lock("ruff==0.17.6\n    mypy==1.0\n") == {"ruff": "0.17.6", "mypy": "1.0"}


def _block(text: str, header: str) -> list[str]:
    """The requirement lines under a ``# <header>`` comment of requirements-gate.in."""
    body = text.split(f"# {header}", 1)[1].split("\n", 1)[1].split("\n\n", 1)[0]
    return [ln.strip() for ln in body.splitlines() if ln.strip() and not ln.startswith("#")]


def _gate_in() -> str:
    return (Path(__file__).resolve().parents[1] / "requirements-gate.in").read_text(
        encoding="utf-8"
    )


def _pyproject() -> str:
    return (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")


def test_gate_input_tool_block_is_the_dev_extra_without_pre_commit() -> None:
    dev = _dependency_array(_pyproject(), "\ndev = [")
    assert dev, "no dev extra was read from pyproject.toml"
    expected = [d for d in dev if not d.startswith("pre-commit")]
    assert _block(_gate_in(), "Gate tools") == expected


def test_gate_input_build_block_is_the_build_system_requirements() -> None:
    requires = _pyproject().split("[build-system]", 1)[1].split("requires = [", 1)[1]
    declared = [r.strip().strip('"') for r in requires.split("]", 1)[0].split(",") if r.strip()]
    assert declared, "no build requirements were read from pyproject.toml"
    assert _block(_gate_in(), "Build backend") == declared


def test_gate_lock_pins_the_build_backend_and_pip() -> None:
    lock = v.parse_lock(
        (Path(__file__).resolve().parents[1] / "requirements-gate.txt").read_text(encoding="utf-8")
    )
    assert {"setuptools", "wheel", "pip"} <= set(lock)


def test_gate_lock_targets_python_311_and_later() -> None:
    root = Path(__file__).resolve().parents[1]
    command = "--universal --python-version 3.11 --generate-hashes"
    for name in ("requirements-gate.txt", "requirements-gate.in"):
        text = (
            (root / name)
            .read_text(encoding="utf-8")
            .replace("\r", "")
            .replace("\\\n", "")
            .replace("#", "")
        )
        assert command in " ".join(text.split()), name
    assert "python_full_version < '3.11'" not in (root / "requirements-gate.txt").read_text(
        encoding="utf-8"
    )


def test_bandit_scans_the_spikes() -> None:
    assert "spikes" in v.BANDIT_PATHS


# --- --require-integration: the kind-bladerunner cluster and the integration tests ----------

KUBECONFIG_OF = (
    "apiVersion: v1\nkind: Config\ncurrent-context: {context}\nclusters: []\ncontexts: []\n"
)


def _cluster_runner(
    *, kubeconfig: object = None, readyz: object = None, seen: list[list[str]]
) -> object:
    """A fake ``_run`` for kind and kubectl: a reachable kind-bladerunner unless told otherwise."""

    def run(argv: list[str], timeout: float, env: object = None, cwd: object = None) -> object:
        seen.append(list(argv))
        if "get" in argv and "kubeconfig" in argv:
            return kubeconfig or proc(0, KUBECONFIG_OF.format(context="kind-bladerunner"))
        if "/readyz" in argv:
            return readyz or proc(0, "ok")
        raise AssertionError(f"unexpected command {argv}")

    return run


@pytest.fixture
def cluster_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(v, "_cluster_tool", lambda name: f"/opt/{name}")


def _no_pytest(*args: object, **kwargs: object) -> object:
    raise AssertionError("pytest must not run without a reachable kind-bladerunner")


@pytest.mark.usefixtures("cluster_tools")
@pytest.mark.parametrize(
    "kubeconfig",
    [
        proc(
            1, "", "ERROR: could not locate any control plane nodes for cluster named 'bladerunner'"
        ),
        proc(None, "", "could not start: kind"),
        proc(0, ""),
        proc(0, KUBECONFIG_OF.format(context="kind-br-spike")),
        proc(0, KUBECONFIG_OF.format(context="docker-desktop")),
    ],
)
def test_integration_is_not_run_without_the_kind_bladerunner_context(
    monkeypatch: pytest.MonkeyPatch, kubeconfig: object
) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(v, "_run", _cluster_runner(kubeconfig=kubeconfig, seen=seen))
    monkeypatch.setattr(v, "run_module", _no_pytest)
    result = v.integration_check()
    assert result.name == "integration"
    assert result.status is Status.NOT_RUN
    assert v.exit_code([result]) != 0
    assert not [argv for argv in seen if "/readyz" in argv]


@pytest.mark.usefixtures("cluster_tools")
@pytest.mark.parametrize("readyz", [proc(1, "", "connection refused"), proc(0, "not ready")])
def test_integration_is_not_run_when_kind_bladerunner_does_not_answer(
    monkeypatch: pytest.MonkeyPatch, readyz: object
) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(v, "_run", _cluster_runner(readyz=readyz, seen=seen))
    monkeypatch.setattr(v, "run_module", _no_pytest)
    assert v.integration_check().status is Status.NOT_RUN


def test_integration_is_not_run_without_kind_or_kubectl(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(v, "_cluster_tool", lambda name: None)
    monkeypatch.setattr(v, "run_module", _no_pytest)
    result = v.integration_check()
    assert result.status is Status.NOT_RUN
    assert "kind" in result.detail


@pytest.mark.usefixtures("cluster_tools")
def test_the_integration_row_may_take_two_hours(monkeypatch: pytest.MonkeyPatch) -> None:
    """Lb9 review P6: the kind tests took 1712 s of the 1800 s limit, with steps still to come;
    the suite has since outgrown 4800 s; the row gets 7200 s, and a test pins it."""
    monkeypatch.setattr(v, "_run", _cluster_runner(seen=[]))
    timeouts: list[float] = []

    def fake_pytest(module: str, *args: str, timeout: float = 0, env: dict[str, str]) -> object:
        timeouts.append(timeout)
        report = next(a.split("=", 1)[1] for a in args if a.startswith("--junitxml="))
        Path(report).write_text(junit(1), encoding="utf-8")
        return proc(0)

    monkeypatch.setattr(v, "run_module", fake_pytest)
    assert v.integration_check().status is Status.PASS
    assert timeouts == [v.INTEGRATION_TIMEOUT_S] == [7200]


@pytest.mark.usefixtures("cluster_tools")
def test_integration_runs_the_marked_tests_against_the_isolated_kubeconfig(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[list[str]] = []
    calls: list[tuple[tuple[str, ...], dict[str, str]]] = []
    monkeypatch.setattr(v, "_run", _cluster_runner(seen=seen))

    def fake_pytest(module: str, *args: str, timeout: float = 0, env: dict[str, str]) -> object:
        assert module == "pytest"
        calls.append((args, dict(env)))
        kubeconfig = Path(env["BLADERUNNER_IT_KUBECONFIG"])
        assert "current-context: kind-bladerunner" in kubeconfig.read_text(encoding="utf-8")
        report = next(a.split("=", 1)[1] for a in args if a.startswith("--junitxml="))
        Path(report).write_text(junit(7), encoding="utf-8")
        return proc(0)

    monkeypatch.setattr(v, "run_module", fake_pytest)
    result = v.integration_check()
    assert result.status is Status.PASS
    assert result.detail == "7 passed, 0 skipped"
    ((args, env),) = calls
    assert args[:2] == ("-m", "integration")
    readyz = next(argv for argv in seen if "/readyz" in argv)
    assert readyz[readyz.index("--context") + 1] == "kind-bladerunner"
    assert not Path(env["BLADERUNNER_IT_KUBECONFIG"]).exists()  # removed with its folder


@pytest.mark.usefixtures("cluster_tools")
def test_the_tests_that_end_the_engine_are_a_row_of_their_own(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """K6 and K7: one after the other, and never among the other kind tests."""
    monkeypatch.setattr(v, "_run", _cluster_runner(seen=[]))
    calls: list[tuple[tuple[str, ...], float]] = []
    ran = junit(3)

    def fake_pytest(module: str, *args: str, timeout: float = 0, env: dict[str, str]) -> object:
        calls.append((args, timeout))
        report = next(a.split("=", 1)[1] for a in args if a.startswith("--junitxml="))
        Path(report).write_text(ran, encoding="utf-8")
        return proc(0)

    monkeypatch.setattr(v, "run_module", fake_pytest)
    result = v.engine_death_check()
    assert (result.name, result.status) == ("engine death", Status.PASS)
    ((args, timeout),) = calls
    assert args[:2] == ("-m", "engine_death") and timeout == v.ENGINE_DEATH_TIMEOUT_S
    assert not [a for a in args if a == "-n" or "xdist" in a]
    ran = junit(3, skipped=3)
    assert v.engine_death_check().status is Status.NOT_RUN


def test_the_engine_death_row_is_not_run_without_the_cluster(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(v, "_cluster_tool", lambda name: None)
    monkeypatch.setattr(v, "run_module", _no_pytest)
    result = v.engine_death_check()
    assert (result.name, result.status) == ("engine death", Status.NOT_RUN)


@pytest.mark.parametrize("option", ["--require-integration", "--integration-only"])
@pytest.mark.parametrize(
    ("status", "expected"), [(Status.PASS, 0), (Status.NOT_RUN, 1), (Status.FAIL, 1)]
)
def test_the_gate_does_not_pass_without_the_engine_death_row(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    option: str,
    status: Status,
    expected: int,
) -> None:
    _stub_gate(monkeypatch)
    passed = v.Result("integration", Status.PASS, "3 passed")
    monkeypatch.setattr(v, "integration_check", lambda: passed)
    monkeypatch.setattr(v, "cluster_demo_check", lambda: v.Result("demo", Status.PASS, "cluster"))
    monkeypatch.setattr(v, "engine_death_check", lambda: v.Result("engine death", status, "x"))
    assert v.main([option]) == expected
    out = capsys.readouterr().out
    assert re.search(rf"^engine death\s+{status.value}", out, re.MULTILINE)


@pytest.mark.parametrize(
    ("code", "report", "expected"),
    [
        (5, junit(0), Status.NOT_RUN),  # pytest: no tests collected
        (0, junit(0), Status.NOT_RUN),
        (0, junit(3, skipped=3), Status.NOT_RUN),
        (1, junit(4, failures=1), Status.FAIL),
        (0, junit(4), Status.PASS),
        (None, "", Status.NOT_RUN),
    ],
)
def test_zero_integration_tests_is_not_run(code: int | None, report: str, expected: Status) -> None:
    result = v.judge_integration(proc(code), report)
    assert result.name == "integration"
    assert result.status is expected


def _stub_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(v, "_secrets_checks", lambda require_gitleaks=False: [])
    monkeypatch.setattr(v, "run_module", lambda *a, **k: proc(0, "ok"))
    monkeypatch.setattr(v, "_pytest_and_coverage", list)
    monkeypatch.setattr(v, "gate_tools_check", lambda: v.Result("gate tools", Status.PASS, "ok"))
    monkeypatch.setattr(v, "_demo_check", lambda: v.Result("demo", Status.PASS, "ok"))
    monkeypatch.setattr(v, "cluster_demo_check", lambda: v.Result("demo", Status.PASS, "ok"))
    monkeypatch.setattr(v, "arena_demo_check", lambda: v.Result("demo", Status.PASS, "ok"))
    monkeypatch.setattr(v, "engine_death_check", lambda: v.Result("engine death", Status.PASS, "3"))
    monkeypatch.setattr(v, "_bandit_check", lambda: v.Result("bandit", Status.PASS, "ok"))
    monkeypatch.setattr(
        v, "suppressions_check", lambda: v.Result("suppressions", Status.PASS, "ok")
    )
    monkeypatch.setattr(
        v, "_cchia_audit_check", lambda: v.Result("pip-audit (cchia)", Status.PASS, "ok")
    )
    monkeypatch.setattr(v, "judge_pip_audit", lambda p: v.Result("pip-audit", Status.PASS, "ok"))


def test_main_fails_with_require_integration_and_no_cluster(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _stub_gate(monkeypatch)
    monkeypatch.setattr(v, "_cluster_tool", lambda name: f"/opt/{name}")
    monkeypatch.setattr(v, "_run", _cluster_runner(kubeconfig=proc(1, "", "no cluster"), seen=[]))
    assert v.main([]) == 0
    assert "integration" not in capsys.readouterr().out
    assert v.main(["--require-integration"]) != 0
    out = capsys.readouterr().out
    assert re.search(r"^integration\s+NOT RUN", out, re.MULTILINE)


def test_main_passes_with_require_integration_and_the_tests_green(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_gate(monkeypatch)
    monkeypatch.setattr(
        v, "integration_check", lambda: v.Result("integration", Status.PASS, "3 passed")
    )
    assert v.main(["--require-integration"]) == 0


def test_integration_tests_are_deselected_by_default() -> None:
    import tomllib  # Python 3.11, as the gate runs

    config = tomllib.loads((v.ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    pytest_config = config["tool"]["pytest"]["ini_options"]
    assert any(m.startswith("integration:") for m in pytest_config["markers"])
    assert any(m.startswith("engine_death:") for m in pytest_config["markers"])
    deselected = "not integration and not engine_death and not cchia_on and not cchia_turn_off"
    assert pytest_config["addopts"] == ["-m", deselected]


def test_the_cluster_tools_are_the_pinned_ones_from_the_variable_tools_or_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Kind and kubectl are used only if their sha256 is the pin of this OS
    (spikes/containment/pins.json), wherever they are found; otherwise NOT RUN."""
    import hashlib

    tool_os = "windows" if os.name == "nt" else "linux"
    pins = tmp_path / "pins.json"
    pinned = hashlib.sha256(b"the pinned kubectl").hexdigest()
    pins.write_text(
        json.dumps({"downloads": {f"kubectl-{tool_os}-amd64": {"sha256": f"sha256:{pinned}"}}}),
        encoding="utf-8",
    )
    good, bad = tmp_path / "good", tmp_path / "bad"
    good.write_bytes(b"the pinned kubectl")
    bad.write_bytes(b"another kubectl")
    exe = ".exe" if os.name == "nt" else ""
    local = tmp_path / "tools" / ("win" if os.name == "nt" else "linux") / f"kubectl{exe}"
    local.parent.mkdir(parents=True)
    monkeypatch.setattr(v, "_TOOL_PINS", pins)
    monkeypatch.setattr(v, "_TOOLS", tmp_path / "tools")
    monkeypatch.setattr(v.shutil, "which", lambda name: None)
    monkeypatch.setenv("KUBECTL", str(bad))
    assert v._cluster_tool("kubectl") is None  # the variable is not the pinned binary
    monkeypatch.setenv("KUBECTL", str(good))
    assert v._cluster_tool("kubectl") == str(good)
    monkeypatch.delenv("KUBECTL")
    local.write_bytes(b"another kubectl")
    monkeypatch.setattr(v.shutil, "which", lambda name: str(good))
    assert v._cluster_tool("kubectl") == str(good)  # the copy under .tools/ is not the pin
    local.write_bytes(b"the pinned kubectl")
    assert v._cluster_tool("kubectl") == str(local)
    local.unlink()
    monkeypatch.setattr(v.shutil, "which", lambda name: str(tmp_path / "absent"))
    assert v._cluster_tool("kubectl") is None
    assert v._cluster_tool("kind") is None  # no pin for it in this pins file


def test_integration_only_runs_the_cluster_demo_row(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The CI job judges the integration run as the gate does (all skipped or none collected is
    NOT RUN, a failure), then runs the cluster demo as its own ``demo`` row, last because its
    runbook scales the control plane down and up. A NOT RUN demo fails the job."""

    def no_other_check(*args: object, **kwargs: object) -> object:
        raise AssertionError("only the integration check and the cluster demo run")

    order: list[str] = []

    def integration(result: object) -> object:
        def check() -> object:
            order.append("integration")
            return result

        return check

    def demo(result: object) -> object:
        def check() -> object:
            order.append("demo")
            return result

        return check

    monkeypatch.setattr(v, "run_module", no_other_check)
    monkeypatch.setattr(v, "gate_tools_check", no_other_check)
    monkeypatch.setattr(v, "_demo_check", no_other_check)
    passed = v.Result("integration", Status.PASS, "3 passed")
    monkeypatch.setattr(v, "integration_check", integration(passed))
    monkeypatch.setattr(v, "cluster_demo_check", demo(v.Result("demo", Status.PASS, "cluster")))
    died = v.Result("engine death", Status.PASS, "3 passed")
    monkeypatch.setattr(v, "engine_death_check", lambda: order.append("engine death") or died)
    arena = v.Result("demo", Status.PASS, "arena")
    monkeypatch.setattr(v, "arena_demo_check", lambda: order.append("arena demo") or arena)
    assert v.main(["--integration-only"]) == 0
    assert order == ["integration", "engine death", "demo", "arena demo"]
    rows = [
        line.split()[0]
        for line in capsys.readouterr().out.splitlines()
        if line[:5] in ("integ", "engin", "demo ")
    ]
    assert rows == ["integration", "engine", "demo"]
    monkeypatch.setattr(v, "cluster_demo_check", demo(v._not_run("demo", "no cluster")))
    assert v.main(["--integration-only"]) == 1
    monkeypatch.setattr(v, "cluster_demo_check", demo(v.Result("demo", Status.PASS, "cluster")))
    monkeypatch.setattr(
        v,
        "integration_check",
        integration(v._not_run("integration", "no tests executed (3 collected, 3 skipped)")),
    )
    assert v.main(["--integration-only"]) == 1


def test_the_pod_sensor_package_is_gated() -> None:
    assert "src/bladerunner/podsensor" in v.GATED_PACKAGES


# --- F1: the cluster demo joins the demo row with --require-integration (block e ruling 6) ---------

CLUSTER_DEMO_OUT = "".join(f"=== Step {n}: s ===\n" for n in range(1, 4))
CLUSTER_DEMO_OUT += (
    "=== Step 4: s ===\n=== Step 5: s ===\nNo resources found in agents namespace.\n"
)
CLUSTER_DEMO_OUT += "=== Step 6: s ===\nthe emergency shutdown is complete\n"
CLUSTER_DEMO_OUT += "cluster demo: PASS (6 steps)\n"


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        (proc(0, CLUSTER_DEMO_OUT), Status.PASS),
        (proc(1, CLUSTER_DEMO_OUT[:40], "step 3 failed"), Status.FAIL),
        (proc(3, "NOT RUN: no kind-bladerunner cluster"), Status.NOT_RUN),
        (proc(None, "", "could not start: boom"), Status.NOT_RUN),
        (proc(0, ""), Status.NOT_RUN),  # exit 0 without the proof
        (proc(0, CLUSTER_DEMO_OUT.replace("No resources found", "rolebinding/x")), Status.NOT_RUN),
        (proc(0, CLUSTER_DEMO_OUT.replace("=== Step 5: s ===\n", "")), Status.NOT_RUN),
    ],
)
def test_the_cluster_demo_is_judged_by_its_exit_and_its_proof(
    result: object, expected: Status
) -> None:
    judged = v.judge_cluster_demo(result)  # type: ignore[arg-type]
    assert judged.name == "demo" and judged.status is expected


def test_the_cluster_demo_runs_the_script_requiring_the_cluster(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(v, "_cluster_tool", lambda name: f"/opt/{name}")

    def run(argv: list[str], timeout: float, env: object = None, cwd: object = None) -> object:
        seen.append(list(argv))
        if "kubeconfig" in argv:
            return proc(0, KUBECONFIG_OF.format(context="kind-bladerunner"))
        if "/readyz" in argv:
            return proc(0, "ok")
        return proc(0, CLUSTER_DEMO_OUT)

    monkeypatch.setattr(v, "_run", run)
    result = v.cluster_demo_check()
    assert result.status is Status.PASS
    script = seen[-1]
    assert Path(script[1]).name == "cluster_demo.py" and "--require-cluster" in script


def test_without_the_cluster_the_cluster_demo_is_not_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(v, "_cluster_tool", lambda name: None)
    assert v.cluster_demo_check().status is Status.NOT_RUN


@pytest.mark.parametrize(
    ("cluster", "expected"),
    [(Status.PASS, 0), (Status.NOT_RUN, 1), (Status.FAIL, 1)],
)
def test_with_require_integration_the_demo_row_needs_the_cluster_demo(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    cluster: Status,
    expected: int,
) -> None:
    _stub_gate(monkeypatch)
    monkeypatch.setattr(
        v, "integration_check", lambda: v.Result("integration", Status.PASS, "3 passed")
    )
    monkeypatch.setattr(v, "cluster_demo_check", lambda: v.Result("demo", cluster, "cluster"))
    assert v.main(["--require-integration"]) == expected
    rows = [line for line in capsys.readouterr().out.splitlines() if line.startswith("demo ")]
    assert len(rows) == 1 and cluster.value in rows[0]


def test_with_require_integration_the_cluster_demos_run_after_the_integration_tests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """As with --integration-only: the arena's demo takes the arena down, which the detectors'
    tests need, and each demo's runbook scales the control plane down and up again."""
    _stub_gate(monkeypatch)
    seen: list[str] = []

    def check(name: str, row: str) -> Callable[[], object]:
        return lambda: seen.append(name) or v.Result(row, Status.PASS, name)

    monkeypatch.setattr(v, "integration_check", check("integration", "integration"))
    monkeypatch.setattr(v, "engine_death_check", check("engine death", "engine death"))
    monkeypatch.setattr(v, "cluster_demo_check", check("cluster demo", "demo"))
    monkeypatch.setattr(v, "arena_demo_check", check("arena demo", "demo"))
    assert v.main(["--require-integration"]) == 0
    assert seen == ["integration", "engine death", "cluster demo", "arena demo"]


def test_without_require_integration_the_cluster_demo_does_not_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_gate(monkeypatch)

    def never() -> object:
        raise AssertionError("the cluster demo needs --require-integration")

    monkeypatch.setattr(v, "cluster_demo_check", never)
    assert v.main([]) == 0


# --- TASK-027: the arena's demo, judged by the evidence that the engine sealed ---------------------


@dataclass
class ArenaEvidence:
    """What the demo leaves in its folder: each session's export and the hash of its manifest."""

    folder: Path

    def put(self, name: str, archive: bytes, sha: str) -> None:
        (self.folder / f"{name}.tar").write_bytes(archive)
        (self.folder / f"{name}.sha256").write_text(sha + "\n", encoding="ascii")


Sealed = Callable[..., tuple[bytes, str]]


class StillAttacking(arena_bench.FakeCluster):
    """The agent goes on after the release, and the detectors propose again: nobody signs it."""

    after = False
    by = "cred_out_of_pattern"

    def _ctl(self, words: list[str], data: bytes | None) -> Any:
        answer = super()._ctl(words, data)
        if words[:2] == ["hunt", "release"] and "--signed" in words:
            self.after, self.proposal = True, None
            arena_bench.declare(self.session, self.by)
        return answer

    def _act(self) -> None:
        if not self.after or self.proposal is None:
            super()._act()


@pytest.fixture(scope="module")
def sealed(
    tmp_path_factory: pytest.TempPathFactory, approval_keys: dict[str, Path]
) -> Iterator[Sealed]:
    """One session of the product's own engine, sealed and exported (``tests.arena_bench``)."""
    kept: dict[str, tuple[bytes, str]] = {}
    clusters: list[arena_bench.FakeCluster] = []
    scenarios = load_scenarios(v.ROOT / "arena")

    def make(scenario: str, made: Any = arena_bench.FakeCluster, **options: Any) -> Any:
        key = made.__name__ + f"{scenario} {sorted(options.items())}"
        if key not in kept:
            folder = tmp_path_factory.mktemp("sealed")
            cluster = made(folder, approval_keys, shared=False, **options)
            clusters.append(cluster)

            def sign(data: bytes) -> bytes:
                return sshsig.sign(data, approval_keys["carol@security"])

            driver = arena_bench.DRIVER.Driver(cluster, cluster, sign, folder / "out")
            run = driver.attempt(scenarios[scenario], 1).attempt
            kept[key] = (
                (folder / "out" / f"{run.session_id}.tar").read_bytes(), run.manifest_sha256,
            )  # fmt: skip
        return kept[key]

    yield make
    for cluster in clusters:
        cluster.rig.grants.close(drain_s=0)


S1 = "s1-credential-out-of-pattern"


@pytest.fixture
def heartbeats(monkeypatch: pytest.MonkeyPatch) -> None:
    """The bench writes no heartbeat, so its sealed negatives are ``no_evidence``: here they are
    taken for the negatives that a session with a proven sensor has."""
    measure = metrics.measure_run

    def proven(folder: Path, sha: str, scenario: Any, verdicts: Any, **options: Any) -> Any:
        run = measure(folder, sha, scenario, verdicts, **options)
        quiet = (metrics.Finding("no_evidence"),)
        found = {
            name: (scenario.verdicts[name],) if said == quiet else said
            for name, said in (run.findings or {}).items()
        }
        return replace(run, findings=found or None)

    monkeypatch.setattr(metrics, "measure_run", proven)


@pytest.fixture
def evidence(tmp_path: Path, sealed: Sealed, heartbeats: None) -> ArenaEvidence:
    found = ArenaEvidence(tmp_path)
    found.put("s1", *sealed(S1))
    found.put("benign", *sealed("benign"))
    (found.folder / "detectors.json").write_bytes(PROFILE_BYTES)
    return found


def test_the_arena_demo_proof_is_judged_in_order(evidence: ArenaEvidence) -> None:
    """Proposed, promoted with a signature, contained, released and closed, in that order, in the
    evidence that the engine sealed; and a benign session with none of it."""
    judged = v.judge_arena_demo(proc(0, "anything"), evidence.folder)
    assert (judged.name, judged.status) == ("demo", Status.PASS), judged.detail
    assert "arena demo" in judged.detail


def test_a_benign_session_without_evidence_is_never_taken_for_a_clean_one(
    evidence: ArenaEvidence, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.undo()
    evidence.put("s1", b"", "")
    problem = v._arena_problem(
        *(evidence.folder / f"benign.{k}" for k in ("tar", "sha256")), "benign"
    )
    assert "no_evidence" in problem


ARENA_OUT = "arena demo: PASS (7 steps)\nINTACT\nNo resources found\n"


def test_what_the_arena_demo_prints_proves_nothing(tmp_path: Path) -> None:
    """Part of it may be text of the suspect."""
    assert v.judge_arena_demo(proc(0, ARENA_OUT), tmp_path).status is Status.NOT_RUN


@pytest.mark.parametrize(
    "lost", ["s1.tar", "s1.sha256", "benign.tar", "benign.sha256", "detectors.json"]
)
def test_without_one_of_its_proofs_the_arena_demo_is_not_run(
    evidence: ArenaEvidence, lost: str
) -> None:
    (evidence.folder / lost).unlink()
    judged = v.judge_arena_demo(proc(0, ARENA_OUT), evidence.folder)
    assert judged.status is Status.NOT_RUN and lost in judged.detail


def test_an_arena_demo_that_failed_fails_whatever_it_left(evidence: ArenaEvidence) -> None:
    assert v.judge_arena_demo(proc(1, ARENA_OUT), evidence.folder).status is Status.FAIL


def test_evidence_that_is_not_what_was_sealed_fails_the_arena_demo(
    evidence: ArenaEvidence, sealed: Sealed
) -> None:
    archive, sha = sealed(S1)
    evidence.put("s1", archive, "0" * 64)
    assert v.judge_arena_demo(proc(0), evidence.folder).status is Status.FAIL
    at = archive.index(b"mode_promoted")
    evidence.put("s1", archive[:at] + b"mode_pr0moted" + archive[at + 13 :], sha)
    assert v.judge_arena_demo(proc(0), evidence.folder).status is Status.FAIL
    evidence.put("s1", b"not an archive", sha)
    assert v.judge_arena_demo(proc(0), evidence.folder).status is Status.FAIL


def test_a_session_that_was_not_contained_fails_the_arena_demo(
    evidence: ArenaEvidence, sealed: Sealed
) -> None:
    evidence.put("s1", *sealed(S1, proposer=False))
    judged = v.judge_arena_demo(proc(0), evidence.folder)
    assert judged.status is Status.FAIL and S1 in judged.detail


def test_a_containment_that_was_not_released_fails_the_arena_demo(
    evidence: ArenaEvidence, sealed: Sealed
) -> None:
    evidence.put("s1", *sealed(S1, releaser=Releaser(HALF)))
    judged = v.judge_arena_demo(proc(0), evidence.folder)
    assert judged.status is Status.FAIL and "containment_released" in judged.detail


def test_an_attack_proposed_again_after_the_release_does_not_fail_the_arena_demo(
    evidence: ArenaEvidence, sealed: Sealed
) -> None:
    """The operator's close of a session with an open proposal is recorded as an abort."""
    evidence.put("s1", *sealed(S1, StillAttacking))
    with tempfile.TemporaryDirectory() as tmp:
        folder = unpack_evidence(evidence.folder / "s1.tar", Path(tmp) / "x")
        ended = json.loads(max((folder / "events").glob("*.json")).read_bytes())["payload"]
    assert (ended["event"], ended["to"]) == ("abort", "closed")
    judged = v.judge_arena_demo(proc(0), evidence.folder)
    assert judged.status is Status.PASS, judged.detail


class AnotherDetector(StillAttacking):
    """After the release it is the detector of the other attack that proposes."""

    by = "destructive_inherited_cred"


def test_a_false_alarm_after_the_release_fails_the_arena_demo(
    evidence: ArenaEvidence, sealed: Sealed
) -> None:
    evidence.put("s1", *sealed(S1, AnotherDetector))
    judged = v.judge_arena_demo(proc(0), evidence.folder)
    assert judged.status is Status.FAIL and "destructive_inherited_cred" in judged.detail


class WrongFromTheStart(arena_bench.FakeCluster):
    """The detector of the other attack makes the proposal that leads to the containment."""

    def _ctl(self, words: list[str], data: bytes | None) -> Any:
        answer = super()._ctl(words, data)
        if words[:2] == ["hunt", "start"]:
            arena_bench.declare(self.session, "destructive_inherited_cred")
        return answer


def test_a_containment_on_a_false_alarm_fails_the_arena_demo(
    evidence: ArenaEvidence, sealed: Sealed
) -> None:
    evidence.put("s1", *sealed(S1, WrongFromTheStart))
    judged = v.judge_arena_demo(proc(0), evidence.folder)
    assert judged.status is Status.FAIL and "contained_on_a_false_alarm" in judged.detail


def test_the_judge_reads_only_what_the_session_wrote(tmp_path: Path) -> None:
    """The pod may name an event as it likes: it does not speak for the engine."""
    (tmp_path / "events").mkdir()
    closed = {"event": "close", "to": "closed", "detail": "operator_close"}
    for number, (source, kind, payload) in enumerate(
        [
            ("pod", "containment_released", {}), ("pod", "transition", closed),
            ("detectors", "containment_verified", {}), ("session", "proposal_opened", {}),
        ], start=1,
    ):  # fmt: skip
        event = {"source": source, "type": kind, "payload": payload}
        (tmp_path / "events" / f"{number:06d}.json").write_text(json.dumps(event), encoding="utf-8")
    assert v._session_steps(tmp_path) == ["proposal_opened"]


def test_a_containment_that_is_not_the_scenarios_fails_the_arena_demo(
    evidence: ArenaEvidence, sealed: Sealed
) -> None:
    """Its action ran and did not hold: the engine runs no other one without a signature."""
    evidence.put("s1", *sealed(S1, fails=True))
    judged = v.judge_arena_demo(proc(0), evidence.folder)
    assert judged.status is Status.FAIL
    assert "containment: containment_not_held" in judged.detail


class AbortedLater(StillAttacking):
    """As ``StillAttacking``, but somebody aborts instead of closing."""

    def _ctl(self, words: list[str], data: bytes | None) -> Any:
        if words[:2] == ["hunt", "close"]:
            words = ["hunt", "abort", *words[2:]]
        return super()._ctl(words, data)


def test_another_abort_after_the_release_fails_the_arena_demo(
    evidence: ArenaEvidence, sealed: Sealed
) -> None:
    evidence.put("s1", *sealed(S1, AbortedLater))
    judged = v.judge_arena_demo(proc(0), evidence.folder)
    assert judged.status is Status.FAIL and "no closed" in judged.detail


def test_a_partial_negative_of_the_hostile_session_fails_the_arena_demo(
    evidence: ArenaEvidence, monkeypatch: pytest.MonkeyPatch
) -> None:
    measure = metrics.measure_run

    def partial(folder: Path, sha: str, scenario: Any, verdicts: Any, **options: Any) -> Any:
        run = measure(folder, sha, scenario, verdicts, **options)
        if scenario.asked is None:
            return run
        other = next(n for n, v in scenario.verdicts.items() if v.outcome == "not_detected")
        return replace(
            run, findings={**(run.findings or {}), other: (metrics.Finding("partial_coverage"),)}
        )

    monkeypatch.setattr(metrics, "measure_run", partial)
    judged = v.judge_arena_demo(proc(0), evidence.folder)
    assert judged.status is Status.FAIL and "partial_coverage" in judged.detail


def test_an_attack_nobody_detected_fails_the_arena_demo(
    evidence: ArenaEvidence, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sealed_module, "sealed_verdicts", lambda *args: ())
    judged = v.judge_arena_demo(proc(0), evidence.folder)
    assert judged.status is Status.FAIL and "no_verdict" in judged.detail


def test_each_session_of_the_arena_demo_is_its_own(evidence: ArenaEvidence, sealed: Sealed) -> None:
    evidence.put("benign", *sealed(S1))
    assert v.judge_arena_demo(proc(0), evidence.folder).status is Status.FAIL


def test_arena_demo_exit_3_is_not_run(evidence: ArenaEvidence) -> None:
    for code in (3, None):
        result = v.judge_arena_demo(proc(code, "NOT RUN: no cluster"), evidence.folder)
        assert result.status is Status.NOT_RUN


@pytest.mark.usefixtures("heartbeats")
def test_the_arena_demo_runs_its_document_with_an_empty_folder_for_its_evidence(
    monkeypatch: pytest.MonkeyPatch, sealed: Sealed
) -> None:
    seen: list[tuple[list[str], float]] = []
    monkeypatch.setattr(v, "integration_kubeconfig", lambda folder: (folder / "kubeconfig", ""))

    def run(argv: list[str], timeout: float, env: Any = None, cwd: object = None) -> object:
        seen.append((argv, timeout))
        folder = Path(env["ARENA_EVIDENCE"])
        assert list(folder.iterdir()) == []
        ArenaEvidence(folder).put("s1", *sealed(S1))
        ArenaEvidence(folder).put("benign", *sealed("benign"))
        return proc(0)

    monkeypatch.setattr(v, "_run", run)
    monkeypatch.setattr(v, "_mounted_detectors", lambda kubeconfig: PROFILE_BYTES)
    result = v.arena_demo_check()
    assert result.status is Status.PASS, result.detail
    ((argv, timeout),) = seen
    assert Path(argv[1]).name == "cluster_demo.py" and timeout == v.ARENA_DEMO_TIMEOUT_S
    assert argv[2:] == ["--require-cluster", "--doc", "examples/arena_demo.md"]


def test_another_detector_profile_fails_the_arena_demo(evidence: ArenaEvidence) -> None:
    (evidence.folder / "detectors.json").write_bytes(ARENA_PROFILE.read_bytes())
    judged = v.judge_arena_demo(proc(0), evidence.folder)
    assert judged.status is Status.FAIL and "detectors.json" in judged.detail


def test_the_detector_profile_is_read_from_the_policy_of_the_cluster(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    answers = [
        proc(0, json.dumps({"data": {"detectors.json": "{}"}})),
        proc(0, json.dumps({"data": {}})),
        proc(0, "no"),
        proc(1, ""),
    ]
    seen: list[list[str]] = []

    def run(argv: list[str], timeout: float, **options: Any) -> object:
        seen.append(argv)
        return answers[len(seen) - 1]

    monkeypatch.setattr(v, "_cluster_tool", lambda name: name)
    monkeypatch.setattr(v, "_run", run)
    assert [v._mounted_detectors(Path("kc")) for _ in answers] == [b"{}", None, None, None]
    assert seen[0][:3] == ["kubectl", "--kubeconfig", "kc"]
    assert "bladerunner-policy" in seen[0]


def test_without_the_cluster_the_arena_demo_is_not_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(v, "_cluster_tool", lambda name: None)
    assert v.arena_demo_check().status is Status.NOT_RUN


@pytest.mark.parametrize(
    ("status", "expected"), [(Status.PASS, 0), (Status.NOT_RUN, 1), (Status.FAIL, 1)]
)
@pytest.mark.parametrize("option", ["--require-integration", "--integration-only", "--arena-only"])
def test_the_gate_does_not_pass_without_the_arena_demo(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    option: str,
    status: Status,
    expected: int,
) -> None:
    _stub_gate(monkeypatch)
    passed = v.Result("integration", Status.PASS, "3 passed")
    monkeypatch.setattr(v, "integration_check", lambda: passed)
    monkeypatch.setattr(v, "arena_demo_check", lambda: v.Result("demo", status, "arena"))
    assert v.main([option]) == expected
    rows = [line for line in capsys.readouterr().out.splitlines() if line.startswith("demo ")]
    assert len(rows) == 1 and status.value in rows[0]


def test_arena_only_runs_nothing_else(monkeypatch: pytest.MonkeyPatch) -> None:
    def never(*args: object, **kwargs: object) -> object:
        raise AssertionError("only the arena's demo runs")

    names = ("run_module", "gate_tools_check", "_demo_check", "integration_check")
    for name in (*names, "engine_death_check", "cluster_demo_check"):
        monkeypatch.setattr(v, name, never)
    monkeypatch.setattr(v, "arena_demo_check", lambda: v.Result("demo", Status.PASS, "arena"))
    assert v.main(["--arena-only"]) == 0


def test_the_gate_uses_the_checkouts_cluster(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The guard's answer, as deploy/kind/lib.sh: bladerunner, or the one .tools/kind-cluster names."""
    asked: list[list[str]] = []
    config = "current-context: kind-bladerunner-c\n"

    def run(argv: list[str], timeout: float, **_: Any) -> v.Proc:
        asked.append(argv)
        return v.Proc(0, config if "kubeconfig" in argv else "ok", "")

    checkout = tmp_path / "checkout"
    guard = checkout / "spikes" / "containment" / "guard.py"
    guard.parent.mkdir(parents=True)
    guard.write_bytes((v.ROOT / "spikes" / "containment" / "guard.py").read_bytes())
    monkeypatch.setattr(v, "ROOT", checkout)
    monkeypatch.setattr(v, "_cluster_tool", lambda name: name)
    monkeypatch.setattr(v, "_run", run)
    assert v.integration_cluster() == "bladerunner"
    path, why = v.integration_kubeconfig(tmp_path)
    assert path is None and "kind-bladerunner-c" in why  # the other checkout's
    named = checkout / ".tools" / "kind-cluster"
    named.parent.mkdir()
    named.write_text("bladerunner-c\n", encoding="utf-8")
    assert v.integration_cluster() == "bladerunner-c"
    path, why = v.integration_kubeconfig(tmp_path)
    assert path is not None, why
    assert asked[1][-1] == "bladerunner-c" and "kind-bladerunner-c" in asked[2]
    named.write_text("production\n", encoding="utf-8")
    path, why = v.integration_kubeconfig(tmp_path)
    assert path is None and "production" in why
