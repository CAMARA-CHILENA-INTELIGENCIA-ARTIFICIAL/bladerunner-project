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

import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess  # nosec B404 - fixed argv lists, never a shell
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
PROJECT_DIST = "bladerunner-agent-hunter"
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_TRACEBACK = "Traceback (most recent call last)"

# Packages held to the strict bar: >= 90 % of lines and of branches each. The hunt
# package is added here when it lands.
GATED_PACKAGES: tuple[str, ...] = ()
PACKAGE_MINIMUM = 90
# Combined (lines + branches) percentage of all code not listed above. Provisional:
# the measurement taken in CI replaces it. It only goes up.
LEGACY_COVERAGE_FLOOR = 65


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


def _read(handle: Any) -> str:
    handle.seek(0)
    return _text(handle.read())


def _run(argv: Sequence[str], timeout: float) -> Proc:
    # Output goes to temporary files, not pipes: after a timeout a surviving grandchild
    # can hold a pipe open and make subprocess.run wait on it without limit (Windows).
    env = {**os.environ, "PYTHONUTF8": "1"}
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            done = subprocess.run(  # nosec B603 - argv is built here, no shell
                list(argv),
                cwd=ROOT,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return Proc(None, _read(out), _read(err) + "\ntimed out")
        except OSError as exc:
            return Proc(None, "", f"could not start: {exc}")
        return Proc(done.returncode, _read(out), _read(err))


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
    if proc.returncode != 0 and _TRACEBACK in proc.stderr:
        return _not_run(name, "the tool crashed with a Python traceback")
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
    if proc.returncode == 1 or failed:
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


def _percent(covered: int, total: int) -> float:
    return 100.0 * covered / total if total else 0.0


_COVERAGE_FIELDS = ("num_statements", "covered_lines", "num_branches", "covered_branches")


def _incomplete(report: Mapping[str, Any], files: Mapping[str, Any]) -> str | None:
    """Why the report cannot be trusted, or None. A missing field is never read as zero."""
    meta = report.get("meta")
    if not isinstance(meta, dict) or meta.get("branch_coverage") is not True:
        return "the report was not measured with branch coverage"
    for path, data in files.items():
        summary = data.get("summary") if isinstance(data, dict) else None
        if not isinstance(summary, dict) or any(
            not isinstance(summary.get(k), int) for k in _COVERAGE_FIELDS
        ):
            return f"incomplete coverage data for {path}"
    return None


def _sum(summaries: Sequence[Mapping[str, Any]]) -> tuple[int, int, int, int]:
    """(statements, covered lines, branches, covered branches)."""
    a, b, c, d = (sum(int(s[k]) for s in summaries) for k in _COVERAGE_FIELDS)
    return a, b, c, d


def judge_coverage(report: Mapping[str, Any], packages: Sequence[str], floor: int) -> list[Result]:
    """Gate each listed package at 90 % lines and branches; the rest at a combined floor."""
    files = report.get("files")
    if not isinstance(files, dict) or not files:
        return [_not_run("coverage", "no files in the coverage report")]
    problem = _incomplete(report, files)
    if problem:
        return [_not_run("coverage", problem)]
    prefixes = {pkg: pkg.replace("\\", "/").rstrip("/") + "/" for pkg in packages}
    by_package: dict[str, list[Mapping[str, Any]]] = {pkg: [] for pkg in packages}
    rest: list[Mapping[str, Any]] = []
    for path, data in files.items():
        summary = data.get("summary") or {}
        norm = str(path).replace("\\", "/")
        owner = next((pkg for pkg, pre in prefixes.items() if norm.startswith(pre)), None)
        (by_package[owner] if owner else rest).append(summary)
    _, c, _, cb = _sum([s for group in by_package.values() for s in group] + rest)
    total_s, _, total_b, _ = _sum([s for group in by_package.values() for s in group] + rest)
    overall = f"overall {_percent(c + cb, total_s + total_b):.1f}%"
    results: list[Result] = []
    for pkg in packages:
        name = f"coverage: {pkg}"
        stmts, covered, branches, covered_br = _sum(by_package[pkg])
        if stmts == 0:
            results.append(_not_run(name, f"no statements measured under {pkg}"))
            continue
        lines_ok = covered * 100 >= PACKAGE_MINIMUM * stmts
        branches_ok = covered_br * 100 >= PACKAGE_MINIMUM * branches
        branch_pct = _percent(covered_br, branches) if branches else 100.0
        detail = (
            f"lines {_percent(covered, stmts):.1f}%, branches {branch_pct:.1f}% "
            f"(minimum {PACKAGE_MINIMUM}%); {overall}"
        )
        status = Status.PASS if lines_ok and branches_ok else Status.FAIL
        results.append(Result(name, status, detail))
    name = "coverage: other code"
    stmts, covered, branches, covered_br = _sum(rest)
    if stmts == 0:
        results.append(_not_run(name, "no statements measured outside the gated packages"))
    else:
        got = covered + covered_br
        total = stmts + branches
        detail = f"{_percent(got, total):.1f}% combined (floor {floor}%); {overall}"
        results.append(
            Result(name, Status.PASS if got * 100 >= floor * total else Status.FAIL, detail)
        )
    return results


def render_report(results: Sequence[Result]) -> str:
    """Markdown table, one row per result."""
    rows = ["| Check | Result | Detail |", "|---|---|---|"]
    for r in results:
        detail = r.detail.replace("|", r"\|").replace("\n", " ")
        rows.append(f"| {r.name} | {r.status.value} | {detail} |")
    return "\n".join(rows) + "\n"


def write_report(path: Path, results: Sequence[Result]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(render_report(results))


def exit_code(results: Sequence[Result]) -> int:
    """0 only when there are results and every one of them passed."""
    return 0 if results and all(r.status is Status.PASS for r in results) else 1


def judge_shallow(proc: Proc) -> Result | None:
    """None when the clone is complete; otherwise the NOT RUN that stops the secrets check."""
    name = "secrets"
    if proc.returncode != 0 or proc.stdout.strip() != "false":
        return _not_run(name, f"could not confirm a full git history: {_last_line(proc)}")
    return None


def _secrets_check() -> Result:
    shallow = judge_shallow(_run(["git", "rev-parse", "--is-shallow-repository"], 60))
    if shallow:
        return shallow
    gitleaks = shutil.which("gitleaks")
    if gitleaks:
        argv = [gitleaks, "git", "--no-banner", "--no-color", "--redact", "--exit-code", "10"]
        return judge_gitleaks(_run([*argv, str(ROOT)], 900))
    listing = _run(["git", "ls-files"], 60)
    tracked = len(listing.stdout.splitlines()) if listing.returncode == 0 else 0
    return judge_detect_secrets(run_module("detect_secrets", "scan"), tracked)


def _pytest_and_coverage() -> list[Result]:
    with tempfile.TemporaryDirectory() as tmp:
        junit = Path(tmp) / "junit.xml"
        cov_json = Path(tmp) / "coverage.json"
        proc = run_module(
            "pytest",
            "-q",
            "--cov=bladerunner",
            "--cov-branch",
            f"--cov-report=json:{cov_json}",
            "--cov-report=html",
            "--cov-report=xml",
            f"--junitxml={junit}",
        )
        xml_text = junit.read_text(encoding="utf-8") if junit.is_file() else ""
        results = [judge_pytest(proc, xml_text)]
        report = _json(cov_json.read_text(encoding="utf-8")) if cov_json.is_file() else None
    if isinstance(report, dict):
        results += judge_coverage(report, GATED_PACKAGES, LEGACY_COVERAGE_FLOOR)
    else:
        results.append(_not_run("coverage", "no coverage report was produced"))
    return results


def _table(results: Sequence[Result]) -> str:
    width = max((len(r.name) for r in results), default=4)
    rows = [f"{'Check'.ljust(width)}  {'Result':<8}  Detail", f"{'-' * width}  {'-' * 8}  ------"]
    rows += [f"{r.name.ljust(width)}  {r.status.value:<8}  {r.detail}" for r in results]
    return "\n".join(rows).encode("ascii", errors="replace").decode("ascii")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the fail-closed verification gate.")
    parser.add_argument("--report", type=Path, help="write the results as a Markdown table")
    args = parser.parse_args(argv)
    results = [
        judge_exit("ruff", run_module("ruff", "check", ".")),
        judge_exit("ruff format", run_module("ruff", "format", "--check", ".")),
        judge_exit("mypy", run_module("mypy", "src")),
    ]
    results += _pytest_and_coverage()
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
    if args.report:
        write_report(args.report, results)
    return code


if __name__ == "__main__":
    sys.exit(main())
