#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors

"""Fail-closed verification gate.

A check passes only when three things hold: the tool exists, its exit code is one
it is known to use, and there is positive proof that it did work (tests collected,
lines scanned, dependencies audited). Anything else is NOT RUN, and NOT RUN fails
the gate: the absence of data is never read as "clean".
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess  # nosec B404 - fixed argv lists, never a shell
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
PROJECT_DIST = "bladerunner-agent-hunter"
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    NOT_RUN = "NOT RUN"


@dataclass(frozen=True)
class Result:
    name: str
    status: Status
    detail: str


@dataclass(frozen=True)
class Proc:
    """Outcome of a subprocess. returncode is None if it never started or timed out."""

    returncode: int | None
    stdout: str
    stderr: str


def _text(data: str | bytes | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def _run(argv: Sequence[str], timeout: float) -> Proc:
    env = {**os.environ, "PYTHONUTF8": "1"}
    try:
        done = subprocess.run(  # nosec B603 - argv is built here, no shell
            list(argv),
            cwd=ROOT,
            env=env,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return Proc(None, _text(exc.stdout), _text(exc.stderr) + "\ntimed out")
    except OSError as exc:
        return Proc(None, "", f"could not start: {exc}")
    return Proc(done.returncode, _text(done.stdout), _text(done.stderr))


def run_module(module: str, *args: str, timeout: float = 900) -> Proc:
    """Run ``python -m module``; a missing module is NOT RUN, not a finding."""
    try:
        found = importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        found = False
    if not found:
        return Proc(None, "", f"module not installed: {module}")
    return _run([sys.executable, "-m", module, *args], timeout)


def _not_run(name: str, why: str) -> Result:
    return Result(name, Status.NOT_RUN, why)


def _last_line(proc: Proc) -> str:
    lines = [ln.strip() for ln in (proc.stderr or proc.stdout).splitlines() if ln.strip()]
    return lines[-1][:120] if lines else "no output"


def _no_start(name: str, proc: Proc) -> Result | None:
    if proc.returncode is None:
        return _not_run(name, f"did not run: {_last_line(proc)}")
    return None


def _json(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        return None


def judge_exit(name: str, proc: Proc) -> Result:
    """Tools whose contract is 0 clean, 1 findings (ruff, mypy)."""
    early = _no_start(name, proc)
    if early:
        return early
    if proc.returncode == 0:
        if "No Python files found" in proc.stderr:
            return _not_run(name, "no Python files were checked")
        return Result(name, Status.PASS, "exit 0")
    if proc.returncode == 1:
        return Result(name, Status.FAIL, "findings reported (exit 1)")
    return _not_run(name, f"unexpected exit {proc.returncode}: {_last_line(proc)}")


def judge_pytest(proc: Proc, junit_xml: str) -> Result:
    name = "pytest"
    early = _no_start(name, proc)
    if early:
        return early
    if proc.returncode not in (0, 1):
        return _not_run(name, f"pytest did not run properly (exit {proc.returncode})")
    try:
        root = ET.fromstring(junit_xml)  # nosec B314 - file written by our own pytest run
    except ET.ParseError:
        return _not_run(name, "no readable JUnit report")
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    total = sum(int(s.get("tests", "0")) for s in suites)
    skipped = sum(int(s.get("skipped", "0")) for s in suites)
    failed = sum(int(s.get("failures", "0")) + int(s.get("errors", "0")) for s in suites)
    executed = total - skipped
    if proc.returncode == 1:
        return Result(name, Status.FAIL, f"{failed} failed of {total}")
    if executed <= 0:
        return _not_run(name, f"no tests executed ({total} collected, {skipped} skipped)")
    return Result(name, Status.PASS, f"{executed} passed, {skipped} skipped")


def judge_bandit(proc: Proc) -> Result:
    name = "bandit"
    early = _no_start(name, proc)
    if early:
        return early
    data = _json(proc.stdout)
    if not isinstance(data, dict):
        return _not_run(name, f"no JSON report (exit {proc.returncode})")
    if re.search(r"Bandit internal error|\[tester\]\s+ERROR", proc.stderr):
        return _not_run(name, "bandit reported an internal error while testing")
    errors = data.get("errors") or []
    if errors:
        return _not_run(name, f"{len(errors)} file(s) skipped or unparsed")
    loc = ((data.get("metrics") or {}).get("_totals") or {}).get("loc", 0)
    if not loc:
        return _not_run(name, "0 lines scanned")
    findings = data.get("results") or []
    if findings:
        return Result(name, Status.FAIL, f"{len(findings)} finding(s), {loc} lines scanned")
    if proc.returncode != 0:
        return _not_run(name, f"exit {proc.returncode} without a clean report")
    return Result(name, Status.PASS, f"{loc} lines scanned, no findings")


def judge_pip_audit(proc: Proc) -> Result:
    name = "pip-audit"
    early = _no_start(name, proc)
    if early:
        return early
    data = _json(proc.stdout)
    deps = data.get("dependencies") if isinstance(data, dict) else None
    if not isinstance(deps, list) or not deps:
        return _not_run(name, f"no audit report (exit {proc.returncode})")
    audited = [d for d in deps if not d.get("skip_reason")]
    skipped = [
        d.get("name") for d in deps if d.get("skip_reason") and d.get("name") != PROJECT_DIST
    ]
    vulnerable = [d for d in audited if d.get("vulns")]
    if vulnerable:
        names = ", ".join(str(d.get("name")) for d in vulnerable)
        return Result(name, Status.FAIL, f"known vulnerabilities in: {names}")
    if skipped:
        return _not_run(name, f"unaudited dependencies: {', '.join(map(str, skipped))}")
    if not audited:
        return _not_run(name, "no dependency was audited")
    if proc.returncode != 0:
        return _not_run(name, f"exit {proc.returncode} without a clean report")
    return Result(name, Status.PASS, f"{len(audited)} dependencies audited, none vulnerable")


def judge_gitleaks(proc: Proc) -> Result:
    name = "secrets (gitleaks)"
    early = _no_start(name, proc)
    if early:
        return early
    log = _ANSI.sub("", proc.stderr)
    if proc.returncode not in (0, 10):
        return _not_run(name, f"error (exit {proc.returncode}): {_last_line(proc)}")
    if re.search(r"\bERR\b", log):
        return _not_run(name, "gitleaks reported an error")
    match = re.search(r"(\d+) commits? scanned", log)
    commits = int(match.group(1)) if match else 0
    if commits == 0:
        return _not_run(name, "0 commits scanned")
    if proc.returncode == 10:
        return Result(name, Status.FAIL, f"leaks found in {commits} commits scanned")
    return Result(name, Status.PASS, f"{commits} commits scanned, no leaks")


def judge_detect_secrets(proc: Proc, tracked_files: int) -> Result:
    """tracked_files: count from a successful ``git ls-files``; the tool scans only those."""
    name = "secrets (detect-secrets)"
    early = _no_start(name, proc)
    if early:
        return early
    data = _json(proc.stdout)
    if proc.returncode != 0 or not isinstance(data, dict):
        return _not_run(name, f"no scan report (exit {proc.returncode})")
    if tracked_files <= 0 or re.search(r"^(fatal|error):", proc.stderr, re.MULTILINE):
        return _not_run(name, "no tracked files were scanned (git failed or listed none)")
    results = data.get("results")
    if not isinstance(results, dict) or not data.get("plugins_used"):
        return _not_run(name, "scan report without plugins or results")
    if results:
        count = sum(len(items) for items in results.values())
        return Result(name, Status.FAIL, f"{count} potential secret(s) in {len(results)} file(s)")
    return Result(name, Status.PASS, f"{tracked_files} tracked files scanned, no secrets")


def exit_code(results: Sequence[Result]) -> int:
    """0 only when there are results and every one of them passed."""
    return 0 if results and all(r.status is Status.PASS for r in results) else 1


def _secrets_check() -> Result:
    gitleaks = shutil.which("gitleaks")
    if gitleaks:
        argv = [gitleaks, "git", "--no-banner", "--no-color", "--redact", "--exit-code", "10"]
        return judge_gitleaks(_run([*argv, str(ROOT)], 900))
    listing = _run(["git", "ls-files"], 60)
    tracked = len(listing.stdout.splitlines()) if listing.returncode == 0 else 0
    return judge_detect_secrets(run_module("detect_secrets", "scan"), tracked)


def _table(results: Sequence[Result]) -> str:
    width = max((len(r.name) for r in results), default=4)
    rows = [f"{'Check'.ljust(width)}  {'Result':<8}  Detail", f"{'-' * width}  {'-' * 8}  ------"]
    rows += [f"{r.name.ljust(width)}  {r.status.value:<8}  {r.detail}" for r in results]
    return "\n".join(rows).encode("ascii", errors="replace").decode("ascii")


def main() -> int:
    results = [
        judge_exit("ruff", run_module("ruff", "check", ".")),
        judge_exit("ruff format", run_module("ruff", "format", "--check", ".")),
        judge_exit("mypy", run_module("mypy", "src")),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "junit.xml"
        proc = run_module("pytest", "-q", f"--junitxml={report}")
        xml_text = report.read_text(encoding="utf-8") if report.is_file() else ""
        results.append(judge_pytest(proc, xml_text))
    results.append(judge_bandit(run_module("bandit", "-r", "src", "-ll", "-f", "json")))
    results.append(
        judge_pip_audit(
            run_module("pip_audit", "--skip-editable", "-f", "json", "--progress-spinner", "off")
        )
    )
    results.append(_secrets_check())
    print(_table(results))
    code = exit_code(results)
    print(f"\nGate: {'PASS' if code == 0 else 'FAIL (NOT RUN counts as failure)'}")
    return code


if __name__ == "__main__":
    sys.exit(main())
