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
import hashlib
import importlib.metadata
import importlib.util
import io
import json
import logging
import os
import re
import shutil
import stat
import subprocess  # nosec B404 - fixed argv lists, never a shell
import sys
import tempfile
import tokenize
import warnings
import xml.etree.ElementTree as ET  # nosec B405 - parses only the JUnit file the gate itself wrote
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
PROJECT_DIST = "bladerunner-agent-hunter"
GATE_LOCK = ROOT / "requirements-gate.txt"
# The lock of the isolated CCHIA venv (.cchia-venv): audited in its own row, never installed here.
CCHIA_LOCK = ROOT / "requirements-cchia.txt"
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_TRACEBACK = "Traceback (most recent call last)"
# Tracked files that are not text; every other tracked file must be readable as UTF-8,
# or detect-secrets may have skipped it without saying so.
_BINARY_SUFFIXES = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".pdf", ".zip", ".gz"}
    | {".whl", ".woff", ".woff2", ".ttf", ".eot", ".pyc", ".so", ".dll", ".exe"}
)
# detect-secrets skips files by extension or name unless these built-in filters are off.
_SKIP_FILTERS = ("is_non_text_file", "is_lock_file", "is_swagger_file")
_TAIL_LINES = 40
_MAX_FINDINGS = 50

# Packages held to the strict bar: >= 90 % of lines and of branches each.
GATED_PACKAGES: tuple[str, ...] = (
    "src/bladerunner/hunt",
    "src/bladerunner/approval",
    "src/bladerunner/policy",
    "src/bladerunner/cchia",
    "src/bladerunner/k8s",
    "src/bladerunner/controller",
    "src/bladerunner/podsensor",
    "src/bladerunner/podstopper",
    "src/bladerunner/engine",
)
PACKAGE_MINIMUM = 90
# Combined (lines + branches) percentage of all code not listed above, as
# measured in CI. It only goes up.
LEGACY_COVERAGE_FLOOR = 65


class Status(str, Enum):
    PASS = "PASS"  # nosec B105 - a status label, not a password
    FAIL = "FAIL"
    NOT_RUN = "NOT RUN"


@dataclass(frozen=True)
class Result:
    name: str
    status: Status
    detail: str
    extra: str = ""  # what is needed to diagnose a result that is not PASS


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


def _run(
    argv: Sequence[str],
    timeout: float,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
) -> Proc:
    # Output goes to temporary files, not pipes: after a timeout a surviving grandchild
    # can hold a pipe open and make subprocess.run wait on it without limit (Windows).
    full_env = {**os.environ, "PYTHONUTF8": "1", **(env or {})}
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            done = subprocess.run(  # nosec B603 - argv is built here, no shell
                list(argv),
                cwd=cwd or ROOT,
                env=full_env,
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


def run_module(
    module: str, *args: str, timeout: float = 900, env: Mapping[str, str] | None = None
) -> Proc:
    """Run ``python -m module``; a missing module is NOT RUN, not a finding."""
    try:
        found = importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        found = False
    if not found:
        return Proc(None, "", f"module not installed: {module}")
    return _run([sys.executable, "-m", module, *args], timeout, env)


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


def _tail(text: str) -> str:
    lines = [_ANSI.sub("", ln).rstrip()[:200] for ln in text.splitlines() if ln.strip()]
    return "\n".join(lines[-_TAIL_LINES:])


def _with_output(result: Result, proc: Proc, *, stdout: bool = True) -> Result:
    """Attach a bounded tail of the tool's output to a result that is not PASS."""
    if result.status is Status.PASS or result.extra:
        return result
    parts = [("stdout", _tail(proc.stdout) if stdout else ""), ("stderr", _tail(proc.stderr))]
    text = "\n".join(f"[{label}]\n{body}" for label, body in parts if body)
    return replace(result, extra=text or "the tool printed no output")


def _bounded(lines: Sequence[str]) -> str:
    shown = list(lines[:_MAX_FINDINGS])
    if len(lines) > _MAX_FINDINGS:
        shown.append(f"... and {len(lines) - _MAX_FINDINGS} more")
    return "\n".join(shown)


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


_PROPERTY_MODULE = re.compile(r"(^|\.)\w*_properties(\.|$)")


def judge_properties(junit_xml: str) -> Result:
    """Property-based test cases are those of the ``*_properties`` modules in the pytest report."""
    name = "hypothesis"
    try:
        root = ET.fromstring(junit_xml)  # nosec B314 - file written by our own pytest run
    except ET.ParseError:
        return _not_run(name, "no readable JUnit report")
    cases = [c for c in root.iter("testcase") if _PROPERTY_MODULE.search(c.get("classname", ""))]
    skipped = [c for c in cases if c.find("skipped") is not None]
    failed = [c for c in cases if c.find("failure") is not None or c.find("error") is not None]
    executed = len(cases) - len(skipped)
    if failed:
        return Result(name, Status.FAIL, f"{len(failed)} of {len(cases)} property case(s) failed")
    if executed <= 0:
        return _not_run(name, "no property tests were executed")
    return Result(name, Status.PASS, f"{executed} property test(s) passed, no counterexamples")


_DEMO_PROOF = ("Result: INTACT", "Result: TAMPERED")


def judge_demo(proc: Proc) -> Result:
    """PASS needs exit 0 and the demo's two results, in order: its output is the proof of work."""
    name = "demo"
    if proc.returncode is None:
        return _not_run(name, f"did not run: {_last_line(proc)}")
    if proc.returncode != 0:
        return Result(name, Status.FAIL, f"the demo failed (exit {proc.returncode})")
    first, second = (proc.stdout.find(marker) for marker in _DEMO_PROOF)
    if first < 0 or second < first:
        return _not_run(name, "exit 0, but the output does not show the checks the demo makes")
    return Result(
        name, Status.PASS, "ran to the end; the evidence was intact, then detected as changed"
    )


_APPROVAL_DEMO_PROOF = (
    "rung 1 executed",
    "rung 2 executed",
    "rung 3 needs a signature",
    "rejected without signature",
    "approved by demo@security",
    "replay rejected: transitions_since",
    "nonce already spent: yes",
    "evidence INTACT",
    "tampered copy TAMPERED",
)


def judge_approval_demo(proc: Proc) -> Result:
    """PASS needs exit 0 and every line of the signed-approval demo, in order."""
    name = "demo"
    if proc.returncode is None:
        return _not_run(name, f"did not run: {_last_line(proc)}")
    if proc.returncode != 0:
        return Result(
            name, Status.FAIL, f"the signed-approval demo failed (exit {proc.returncode})"
        )
    position = 0
    for line in _APPROVAL_DEMO_PROOF:
        found = proc.stdout.find(line, position)
        if found < 0:
            return _not_run(
                name, f"exit 0, but the signed-approval demo's output lacks {line!r} in its place"
            )
        position = found + len(line)
    return Result(
        name,
        Status.PASS,
        "ran to the end; a signature opened rung 3, its replay was refused and recorded, the evidence "
        "was intact and a changed copy was detected",
    )


BANDIT_PATHS = ("src", "scripts", "examples", "spikes")


def _bandit_check() -> Result:
    proc = run_module("bandit", "-r", *BANDIT_PATHS, "-f", "json", "-q")
    return _with_output(judge_bandit(proc), proc, stdout=False)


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
        skipped = [f"{e.get('filename')}: {e.get('reason')}" for e in errors if isinstance(e, dict)]
        detail = f"{len(errors)} file(s) skipped or unparsed"
        return replace(_not_run(name, detail), extra=_bounded(skipped))
    totals = (data.get("metrics") or {}).get("_totals") or {}
    loc = totals.get("loc", 0)
    if not loc:
        return _not_run(name, "0 lines scanned")
    findings = data.get("results") or []
    if findings:
        where = [
            f"{f.get('filename')}:{f.get('line_number')} {f.get('test_id')}"
            for f in findings
            if isinstance(f, dict)
        ]
        detail = f"{len(findings)} finding(s), {loc} lines scanned"
        detail += (
            f", {totals.get('nosec', 0)} nosec, {totals.get('skipped_tests', 0)} skipped_tests"
        )
        return Result(name, Status.FAIL, detail, _bounded(where))
    if proc.returncode != 0:
        return _not_run(name, f"exit {proc.returncode} without a clean report")
    marks = f"{totals.get('nosec', 0)} nosec, {totals.get('skipped_tests', 0)} skipped_tests"
    return Result(name, Status.PASS, f"{loc} lines scanned, no findings, {marks}")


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
        advisories = [
            f"{d.get('name')} {d.get('version')}: "
            + ", ".join(str(x.get("id")) for x in d["vulns"] if isinstance(x, dict))
            for d in vulnerable
        ]
        return Result(name, Status.FAIL, f"known vulnerabilities in: {names}", _bounded(advisories))
    if skipped:
        return _not_run(name, f"unaudited dependencies: {', '.join(map(str, skipped))}")
    if not audited:
        return _not_run(name, "no dependency was audited")
    if proc.returncode != 0:
        return _not_run(name, f"exit {proc.returncode} without a clean report")
    return Result(name, Status.PASS, f"{len(audited)} dependencies audited, none vulnerable")


def judge_cchia_audit(proc: Proc, locked: Mapping[str, str]) -> Result:
    """pip-audit of the CCHIA lock: like the main row, and every pin of the lock must be audited."""
    result = replace(judge_pip_audit(proc), name="pip-audit (cchia)")
    if result.status is not Status.PASS:
        return result
    data = _json(proc.stdout)
    audited = {
        (_normalize(str(d.get("name"))), str(d.get("version")))
        for d in data["dependencies"]
        if isinstance(d, dict)
    }
    missing = [
        f"{name}=={ver}" for name, ver in sorted(locked.items()) if (name, ver) not in audited
    ]
    if missing:
        return _not_run(result.name, f"pins not audited: {', '.join(missing)}")
    return result


def _cchia_audit_check() -> Result:
    name = "pip-audit (cchia)"
    try:
        locked = parse_lock(CCHIA_LOCK.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ImportError, ValueError) as exc:
        return _not_run(name, f"could not read {CCHIA_LOCK.name}: {type(exc).__name__}")
    if not locked:
        return _not_run(name, f"{CCHIA_LOCK.name} pins no package")
    args = ["-r", str(CCHIA_LOCK), "--require-hashes", "--disable-pip"]
    proc = run_module("pip_audit", *args, "-f", "json", "--progress-spinner", "off")
    return _with_output(judge_cchia_audit(proc, locked), proc, stdout=False)


def _gitleaks_findings(report: str) -> str:
    """File, line, rule and commit of each finding; the secret itself is never printed."""
    data = _json(report) if report.strip() else None
    if not isinstance(data, list):
        return ""
    where = [
        f"{f.get('File')}:{f.get('StartLine')} {f.get('RuleID')} "
        f"(commit {str(f.get('Commit'))[:12]})"
        for f in data
        if isinstance(f, dict)
    ]
    return _bounded(where)


def judge_gitleaks(proc: Proc, report: str = "") -> Result:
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
        detail = f"leaks found in {commits} commits scanned"
        return Result(name, Status.FAIL, detail, _gitleaks_findings(report))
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
        where = [
            f"{path}:{item.get('line_number')} {item.get('type')}"
            for path, items in results.items()
            for item in items
            if isinstance(item, dict)
        ]
        detail = f"{count} potential secret(s) in {len(results)} file(s)"
        return Result(name, Status.FAIL, detail, _bounded(where))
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
        summary = data["summary"]
        norm = str(path).replace("\\", "/")
        owner = next((pkg for pkg, pre in prefixes.items() if norm.startswith(pre)), None)
        (by_package[owner] if owner else rest).append(summary)
    total_s, c, total_b, cb = _sum([s for group in by_package.values() for s in group] + rest)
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


def _normalize(name: str) -> str:
    """PEP 503 name normalization, so ``Pytest_Cov`` and ``pytest-cov`` are one package."""
    return re.sub(r"[-_.]+", "-", name).lower()


_LOCK_INCLUDES = frozenset({"-r", "--requirement", "-c", "--constraint", "-e", "--editable"})


def _abbreviates(option: str) -> bool:
    """Whether ``option`` is a prefix pip would expand to a long include option (``--req``)."""
    return len(option) > 2 and any(
        full.startswith(option) for full in _LOCK_INCLUDES if full.startswith("--")
    )


def parse_lock(text: str) -> dict[str, str]:
    """Read ``name==version`` pins from a pip-compile style lock (hashes are ignored).

    An entry with an environment marker counts only where the marker is true here, so
    ``colorama ; sys_platform == 'win32'`` is not "missing" on Linux. Markers are
    evaluated with ``packaging``, which the lock itself pins (pytest needs it). Any other
    line that is not a comment, an option or a continuation raises ``ValueError``, and so
    does an option that pulls in other requirements (``-r``, ``-c``) or an editable install
    (``-e``), written in full or abbreviated as pip accepts it (``--req``). pip strips
    leading blanks, so an indented line is read like any other.
    """
    pins: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] == "#":
            continue
        if line[0] == "-":
            option = re.split(r"[\s=]", line, maxsplit=1)[0]
            if option in _LOCK_INCLUDES or option[:2] in _LOCK_INCLUDES or _abbreviates(option):
                raise ValueError(f"include or editable line: {line[:40]}")
            continue
        spec, _, marker = line.rstrip(" \\").partition(";")
        name, sep, version = spec.partition("==")
        if not sep:  # a direct URL or a range is not a pin: do not skip it silently
            raise ValueError(f"not a name==version pin: {raw.strip()[:40]}")
        if marker.strip():
            from packaging.markers import Marker  # lazy: only locks with markers need it

            if not Marker(marker.strip()).evaluate():
                continue
        pins[_normalize(name.partition("[")[0].strip())] = version.strip()
    return pins


def judge_gate_tools(installed: Mapping[str, str], locked: Mapping[str, str]) -> Result:
    """Every package pinned in the lock must be installed at exactly the locked version."""
    name = "gate tools"
    if not locked:
        return _not_run(name, "the lock pins no package")
    have = {_normalize(k): val for k, val in installed.items()}
    diffs = [
        f"{pkg} {have.get(pkg, 'not installed')} != {ver}"
        for pkg, ver in sorted(locked.items())
        if have.get(pkg) != ver
    ]
    if diffs:
        shown = "; ".join(diffs[:_MAX_FINDINGS])
        return Result(name, Status.FAIL, f"{len(diffs)} differ from the lock: {shown}")
    return Result(name, Status.PASS, f"{len(locked)} packages match the lock")


def installed_versions() -> dict[str, str]:
    """Thin wrapper over importlib.metadata; the judging logic never touches the install."""
    found: dict[str, str] = {}
    for dist in importlib.metadata.distributions():
        dist_name = dist.metadata["Name"]
        if dist_name:
            found[_normalize(dist_name)] = dist.version
    return found


def gate_tools_check(lock: Path = GATE_LOCK) -> Result:
    if not lock.is_file():
        return _not_run("gate tools", f"lock file missing: {lock.name}")
    try:
        locked = parse_lock(lock.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ImportError, ValueError) as exc:
        return _not_run("gate tools", f"could not read the lock: {type(exc).__name__}")
    try:
        installed = installed_versions()
    except Exception as exc:  # noqa: BLE001 - importlib.metadata can fail in many ways; none may crash the gate
        return _not_run(
            "gate tools", f"could not read the installed packages: {type(exc).__name__}"
        )
    return judge_gate_tools(installed, locked)


# --- suppressions ------------------------------------------------------------

MIN_REASON = 10
# The patterns mirror what the tools honour, so that anything they would honour is found here.
# For nosec, bandit reads comment tokens only (bandit/core/manager.py:310-318, tokenize), so it is
# matched in .py comments after tokenize has separated them from strings, and the tests that a
# comment silences are read with bandit's own parser (see _bandit_nosec_reader).
# allowlist: detect-secrets reads raw lines of every file it scans and honours the pragma after
# any of six comment openers, '#', '//', '/*', a single quote, '--' and '<!--' (only '#' in
# YAML), with 'pragma:', an optional space, allow or white, 'list', an optional nextline and
# then secret (detect_secrets/filters/allowlist.py:36-50 and 72-88). So the pragma is found
# here wherever 'pragma:' is followed by blanks and allow or white plus 'list', whatever comes
# before it, and only the exact form after '# ' passes. As a fail-safe, every line is also
# matched against detect-secrets' own regexes for the file (allowlist.py:53-67).
# gitleaks: an inline allow marker anywhere on the line suppresses a finding unless
# --ignore-gitleaks-allow is given; any spelling of it is forbidden. The marker strings are
# built from parts so that this file does not hold them. No pattern has nested quantifiers.
_NOSEC = re.compile(r"(#\s*nosec)([^#]*)")
_NOSEC_FORM = re.compile(r"\s+(B\d{3}(?:\s*,\s*B\d{3})*)\s+-\s+(\S.*)$")
_PRAGMA = "pragma" + ":"
_ALLOWLIST_ANY = re.compile(
    _PRAGMA + r"[ \t]*(allow|white)list((?:[ \t-]nextline)?[ \t-]secret)?([^#]*)"
)
_ALLOWLIST_REASON = re.compile(r"\s+-\s+(\S.*)$")
_GITLEAKS_ALLOW = re.compile("gitleaks" + ":allow", re.IGNORECASE)
_NOSEC_EXACT = "# nosec"
_ALLOWLIST_EXACT = _PRAGMA + " allowlist secret"
_ALLOWLIST_FORMAT = f"'# {_ALLOWLIST_EXACT} - <reason>'"


@dataclass(frozen=True)
class Suppression:
    path: Path
    line: int
    # the marker found: allowlist, or a form that is not accepted (whitelist, nextline, malformed)
    kind: str
    codes: tuple[str, ...]
    reason: str
    # only for a nosec: the test ids that bandit itself reads from the whole comment
    honoured: tuple[str, ...] = ()


def _bandit_nosec_reader() -> Callable[[str], frozenset[str] | None]:
    """Bandit's own nosec parser, with the tests it knows (plugins and blacklist calls).

    bandit/core/manager.py:27-28 define NOSEC_COMMENT and NOSEC_COMMENT_TESTS, and
    ``_parse_nosec_comment`` (manager.py:478-497) maps every word of the comment after
    ``nosec`` up to the next '#' to a test id through ``extension_loader.MANAGER``
    (``check_id`` for ids, ``get_test_id`` for plugin and blacklist names), so words in a
    reason silence tests too. An empty set is a blanket nosec. Importing bandit here keeps
    the control equal to the installed bandit; if it is missing the control is NOT RUN.
    """
    with warnings.catch_warnings():  # its plugin loader warns about a stevedore argument
        warnings.simplefilter("ignore", DeprecationWarning)
        from bandit.core import manager as bandit_manager  # lazy: only Python files need it

    log = logging.getLogger(bandit_manager.__name__)

    def read(comment: str) -> frozenset[str] | None:
        was = log.disabled
        log.disabled = True  # bandit warns about every word of the reason that is not a test
        try:
            tests = bandit_manager._parse_nosec_comment(comment)
        finally:
            log.disabled = was
        return None if tests is None else frozenset(tests)

    return read


def _parse_nosec(
    path: Path, line: int, text: str, bandit_reads: Callable[[str], frozenset[str] | None]
) -> list[Suppression]:
    found: list[Suppression] = []
    for nosec in _NOSEC.finditer(text):
        form = _NOSEC_FORM.match(nosec.group(2).rstrip())
        if not form:
            found.append(Suppression(path, line, "nosec", (), ""))
            continue
        codes = tuple(c.strip() for c in form.group(1).split(","))
        kind = "nosec" if nosec.group(1) == _NOSEC_EXACT else "malformed"
        honoured = tuple(sorted(bandit_reads(text) or ()))
        found.append(Suppression(path, line, kind, codes, form.group(2).strip(), honoured))
    return found


def _parse_allowlist(path: Path, line: int, text: str) -> list[Suppression]:
    found: list[Suppression] = []
    for allow in _ALLOWLIST_ANY.finditer(text):
        marker = allow.group(0)[: len(allow.group(0)) - len(allow.group(3))]
        if marker == _ALLOWLIST_EXACT and text[: allow.start()].endswith("# "):
            kind = "allowlist"
        elif "nextline" in (allow.group(2) or ""):
            kind = "nextline"
        elif allow.group(1) == "white":
            kind = "whitelist"
        else:
            kind = "malformed"
        reason = _ALLOWLIST_REASON.match(allow.group(3).rstrip())
        found.append(Suppression(path, line, kind, (), reason.group(1).strip() if reason else ""))
    return found


def _parse_raw_line(
    path: Path, line: int, text: str, detect_secrets_regexes: Sequence[re.Pattern[str]]
) -> list[Suppression]:
    found = _parse_allowlist(path, line, text)
    if not found and any(regex.search(text) for regex in detect_secrets_regexes):
        found.append(Suppression(path, line, "malformed", (), ""))
    found += [Suppression(path, line, "gitleaks", (), "") for _ in _GITLEAKS_ALLOW.finditer(text)]
    return found


def _detect_secrets_regexes(path: Path) -> list[re.Pattern[str]]:
    """The allowlist regexes detect-secrets applies to this file, on the line and the next."""
    from detect_secrets.filters.allowlist import _get_allowlist_regexes_for_file

    return [regex for group in _get_allowlist_regexes_for_file(str(path)) for regex in group]


def _read_text(path: Path) -> str | None:
    """The file as text, or None where the detect-secrets scan skips it too.

    The scan (``_SCAN_CHILD``) skips a file that is gone, a directory (a gitlink) or a known
    binary type, and reports any other file it cannot read as UTF-8 text as unread. Here the
    same files raise, so the caller reports NOT RUN.
    """
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        return None
    if stat.S_ISDIR(mode) or path.suffix.lower() in _BINARY_SUFFIXES:
        return None
    data = path.read_bytes()
    if b"\0" in data:
        raise ValueError(f"NUL byte in {path.name}")
    return data.decode("utf-8")


def find_suppressions(paths: Sequence[Path]) -> list[Suppression]:
    """Every nosec comment (read with tokenize) and secret allow marker (read on raw lines).

    nosec is read in ``.py`` files only, as bandit reads only those; one inside a string
    literal is not a comment and is ignored, as bandit ignores it. The allowlist pragma and
    the gitleaks marker are read on every raw line of every file, inside string literals too,
    because detect-secrets and gitleaks honour them there. A file that cannot be read as UTF-8
    text or tokenized raises, so the caller can report NOT RUN.
    """
    found: list[Suppression] = []
    bandit_reads: Callable[[str], frozenset[str] | None] | None = None
    for path in paths:
        text = _read_text(path)
        if text is None:
            continue
        if path.suffix == ".py":
            bandit_reads = bandit_reads or _bandit_nosec_reader()
            source = text.removeprefix("\ufeff")
            for token in tokenize.generate_tokens(io.StringIO(source).readline):
                if token.type == tokenize.COMMENT:
                    found += _parse_nosec(path, token.start[0], token.string, bandit_reads)
        regexes = _detect_secrets_regexes(path)
        for number, raw in enumerate(text.splitlines(), start=1):
            found += _parse_raw_line(path, number, raw, regexes)
    return found


def _suppression_problem(item: Suppression) -> str | None:
    if item.kind == "gitleaks":
        return "forbidden: the gate ignores the gitleaks inline allow marker; remove it"
    if item.kind in ("whitelist", "nextline"):
        return f"forbidden form ({item.kind}); use {_ALLOWLIST_FORMAT}"
    if item.kind == "malformed":
        return f"not the exact format: '# nosec Bnnn - <reason>' or {_ALLOWLIST_FORMAT}"
    if item.kind == "nosec" and not item.codes:
        return "nosec needs a code and a reason: '# nosec Bnnn - <reason>'"
    if item.kind == "nosec" and set(item.honoured) != set(item.codes):
        read = ", ".join(item.honoured) or "every test (a blanket nosec)"
        return (
            f"bandit reads this comment as silencing {read}, not exactly "
            f"{', '.join(item.codes)}; keep codes and plugin names out of the reason"
        )
    if len(item.reason) < MIN_REASON:
        return f"reason shorter than {MIN_REASON} characters"
    return None


def judge_suppressions(found: Sequence[Suppression]) -> Result:
    name = "suppressions"
    bad = [
        f"{_display(item.path)}:{item.line} {problem}"
        for item in found
        if (problem := _suppression_problem(item))
    ]
    if bad:
        detail = f"{len(bad)} of {len(found)} suppression(s) invalid"
        return Result(name, Status.FAIL, detail, _bounded(bad))
    return Result(name, Status.PASS, f"{len(found)} suppression(s), each with a code and a reason")


def _display(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.name


def _tracked_files() -> list[Path] | None:
    """The files git tracks, as ``git ls-files -z`` lists them; None if git fails."""
    proc = _run(["git", "ls-files", "-z"], 60)
    if proc.returncode != 0:
        return None
    names = [n for n in proc.stdout.split("\0") if n]
    if any("\ufffd" in n for n in names):
        return None  # a name that is not UTF-8 would be read as another file
    return [ROOT / n for n in names]


def suppressions_check(roots: Sequence[Path] | None = None) -> Result:
    """Every git-tracked file, or every file under ``roots``."""
    name = "suppressions"
    if roots is None:
        tracked = _tracked_files()
        if tracked is None:
            return _not_run(name, "git could not list the tracked files")
        files = sorted(tracked)
    else:
        missing = [f.name for f in roots if not f.is_dir()]
        if missing:
            return _not_run(name, f"folder missing: {', '.join(missing)}")
        files = sorted(p for folder in roots for p in folder.rglob("*") if not p.is_dir())
    if not files:
        return _not_run(name, "no files to scan")
    try:
        found = find_suppressions(files)
    except ImportError as exc:
        return _not_run(name, f"bandit or detect-secrets cannot be loaded: {type(exc).__name__}")
    except (OSError, SyntaxError, UnicodeDecodeError, ValueError, tokenize.TokenError) as exc:
        return _not_run(name, f"could not read the files: {type(exc).__name__}")
    return judge_suppressions(found)


def render_report(results: Sequence[Result]) -> str:
    """Markdown table, one row per result."""
    rows = ["| Check | Result | Detail |", "|---|---|---|"]
    for r in results:
        detail = " ".join(r.detail.replace("|", r"\|").splitlines())
        rows.append(f"| {r.name} | {r.status.value} | {detail} |")
    return "\n".join(rows) + "\n"


def write_report(path: Path, results: Sequence[Result]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", errors="backslashreplace", newline="\n") as handle:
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


# Runs in a child process, and only the child decides what was read. It lists the names with
# ``git ls-files -z`` (never quoted) and skips a file only if it is gone from the working
# tree, has a known binary type or is a gitlink. Every other file must be read and decoded as
# UTF-8 here, and the library must not have failed to open it; otherwise it is reported as
# unread. It calls the core ``scan_file``, because the collection's method rewrites a
# backslash in a name into a slash. The default filter
# ``is_ignored_due_to_verification_policies`` is left out on purpose: the scan is stricter,
# and no candidate secret is sent to an outside service to be verified.
_SCAN_CHILD = r"""
import json, logging, os, stat, subprocess, sys
from detect_secrets import SecretsCollection
from detect_secrets.core.log import log
from detect_secrets.core.scan import scan_file
from detect_secrets.settings import default_settings

binary = set(json.loads(sys.argv[1]))
unread, swallowed = [], []


class Swallowed(logging.Handler):
    def emit(self, record):
        swallowed.append(record.getMessage())


log.addHandler(Swallowed())
log.setLevel(logging.WARNING)
listing = subprocess.run(["git", "ls-files", "-z"], capture_output=True, check=True).stdout
names = [os.fsdecode(n) for n in listing.split(b"\0") if n]
scanned = 0
with default_settings() as settings:
    settings.disable_filters(*sys.argv[2:])
    secrets = SecretsCollection()
    for name in names:
        try:
            mode = os.lstat(name).st_mode
        except FileNotFoundError:
            continue
        except OSError:
            unread.append(name)
            continue
        if stat.S_ISDIR(mode) or os.path.splitext(name)[1].lower() in binary:
            continue
        try:
            with open(name, "rb") as handle:
                data = handle.read()
            data.decode("utf-8")
        except (OSError, UnicodeDecodeError):
            unread.append(name)
            continue
        if b"\0" in data:
            unread.append(name)
            continue
        before = len(swallowed)
        for secret in scan_file(name):
            secrets[name].add(secret)
        scanned += 1
        if len(swallowed) > before:
            unread.append(name)
    report = {
        "plugins_used": settings.json()["plugins_used"],
        "results": secrets.json(),
        "scanned": scanned,
        "unread": unread,
    }
print(json.dumps(report))
"""


def _detect_secrets_check() -> Result:
    skip = [f"detect_secrets.filters.heuristic.{name}" for name in _SKIP_FILTERS]
    binary = json.dumps(sorted(_BINARY_SUFFIXES))
    proc = _run([sys.executable, "-c", _SCAN_CHILD, binary, *skip], 900)
    data = _json(proc.stdout)
    report = data if isinstance(data, dict) else {}
    result = judge_detect_secrets(proc, int(report.get("scanned") or 0))
    unread = [str(n) for n in report.get("unread") or []]
    if result.status is Status.PASS and unread:
        shown = ", ".join(unread[:5]) + (f" and {len(unread) - 5} more" if len(unread) > 5 else "")
        why = f"{len(unread)} tracked file(s) could not be read as UTF-8 text"
        return Result(result.name, Status.NOT_RUN, f"{why}: {shown}", _bounded(unread))
    return _with_output(result, proc, stdout=False)


def _run_demo(script: str, judge: Callable[[Proc], Result]) -> Result:
    # In its own temporary folder: a demo may write files to its working directory.
    with tempfile.TemporaryDirectory() as tmp:
        proc = _run([sys.executable, str(ROOT / "examples" / script)], 300, cwd=Path(tmp))
    return _with_output(judge(proc), proc)


def _demo_check() -> Result:
    """Both demos, each judged by its own expected output: FAIL if either fails, PASS if both do."""
    return merge_demos(
        [
            _run_demo("hunt_session_demo.py", judge_demo),
            _run_demo("signed_approval_demo.py", judge_approval_demo),
        ]
    )


def merge_demos(results: Sequence[Result]) -> Result:
    """One ``demo`` row: the first FAIL, else the first NOT RUN, else PASS with every detail."""
    failed = [r for r in results if r.status is Status.FAIL]
    unproven = [r for r in results if r.status is Status.NOT_RUN]
    if failed:
        return failed[0]
    if unproven:
        return unproven[0]
    return Result("demo", Status.PASS, " | ".join(r.detail for r in results))


# The cluster demo's proof (F1, scripts/cluster_demo.py), in order: the six steps, the session's
# RoleBinding gone after the close, the runbook complete and the script's own last line.
_CLUSTER_DEMO_PROOF = (
    "=== Step 1:",
    "=== Step 2:",
    "=== Step 3:",
    "=== Step 4:",
    "=== Step 5:",
    "No resources found",
    "=== Step 6:",
    "the emergency shutdown is complete",
    "cluster demo: PASS (6 steps)",
)
CLUSTER_DEMO_NOT_RUN = 3  # scripts/cluster_demo.py: no reachable kind-bladerunner, or no bash
CLUSTER_DEMO_TIMEOUT_S = 1800


def judge_cluster_demo(proc: Proc) -> Result:
    """PASS needs exit 0 and the cluster demo's proof, in order; its exit 3 is NOT RUN."""
    name = "demo"
    if proc.returncode is None:
        return _not_run(name, f"the cluster demo did not run: {_last_line(proc)}")
    if proc.returncode == CLUSTER_DEMO_NOT_RUN:
        return _not_run(name, f"the cluster demo: {_last_line(proc)}")
    if proc.returncode != 0:
        return Result(name, Status.FAIL, f"the cluster demo failed (exit {proc.returncode})")
    position = 0
    for line in _CLUSTER_DEMO_PROOF:
        found = proc.stdout.find(line, position)
        if found < 0:
            return _not_run(
                name, f"exit 0, but the cluster demo's output lacks {line!r} in its place"
            )
        position = found + len(line)
    return Result(
        name,
        Status.PASS,
        "cluster demo: 6 steps on kind-bladerunner, the RoleBinding gone after the close, the "
        "runbook complete",
    )


def cluster_demo_check() -> Result:
    """``scripts/cluster_demo.py --require-cluster`` on kind-bladerunner, or NOT RUN without it
    (the same check as the integration tests: pinned tools, the context, ``/readyz``)."""
    with tempfile.TemporaryDirectory() as tmp:
        kubeconfig, why = integration_kubeconfig(Path(tmp))
    if kubeconfig is None:
        return _not_run("demo", f"the cluster demo: {why}")
    script = ROOT / "scripts" / "cluster_demo.py"
    proc = _run([sys.executable, str(script), "--require-cluster"], CLUSTER_DEMO_TIMEOUT_S)
    return _with_output(judge_cluster_demo(proc), proc)


# scripts/cluster_demo.py stops its document at 1800 s: five minutes more to clean up after it.
ARENA_DEMO_TIMEOUT_S = 2100
_ARENA_DOC = "examples/arena_demo.md"
# What the demo leaves in the folder it is given: each session's export and, read from the engine's
# volume when it closed, the sha256 of the manifest that seals it. One entry per scenario.
_ARENA_SESSIONS = {"s1": "s1-credential-out-of-pattern", "benign": "benign"}
# The session's own events that the hostile one must have, in this order: ``type`` or
# ``transition:event``. ``closed``: the operator's close, also if it found a proposal open, which
# the session records as an abort: the agent goes on after the release and is proposed again.
_ARENA_ORDER = (
    "proposal_opened",
    "mode_promoted",
    "transition:authorize",
    "containment_verified",
    "containment_released",
    "closed",
)


def judge_arena_demo(proc: Proc, folder: Path) -> Result:
    """PASS needs exit 0 and the evidence that the engine sealed in ``folder``: intact, each session
    as its scenario says, and the hostile one's steps in order. What the demo prints proves nothing:
    part of it can be the suspect's text. Its exit 3, or no evidence, is NOT RUN."""
    name = "demo"
    if proc.returncode is None:
        return _not_run(name, f"the arena demo did not run: {_last_line(proc)}")
    if proc.returncode == CLUSTER_DEMO_NOT_RUN:
        return _not_run(name, f"the arena demo: {_last_line(proc)}")
    if proc.returncode != 0:
        return Result(name, Status.FAIL, f"the arena demo failed (exit {proc.returncode})")
    files = [f"{key}.{kind}" for key in _ARENA_SESSIONS for kind in ("tar", "sha256")]
    files.append("detectors.json")  # ``arena_demo_check`` puts it, not the demo
    lost = [file for file in files if not (folder / file).is_file()]
    if lost:
        return _not_run(name, f"exit 0, but the arena demo left no {', '.join(lost)}")
    try:
        from bladerunner.arena import metrics  # noqa: F401 - the product's own readers
    except ImportError as exc:
        return _not_run(name, f"the arena demo's evidence cannot be read: {exc}")
    for key, scenario in _ARENA_SESSIONS.items():
        problem = _arena_problem(folder / f"{key}.tar", folder / f"{key}.sha256", scenario)
        if problem:
            return Result(name, Status.FAIL, f"arena demo: {scenario}: {problem}")
    return Result(
        name,
        Status.PASS,
        "arena demo: by its sealed evidence, one attack proposed, promoted with a signature, "
        "contained, released and closed, and a benign session with no proposal",
    )


def _arena_problem(archive: Path, sha_file: Path, scenario_id: str) -> str:
    """Why this sealed session is not what its scenario says ("" if it is)."""
    from bladerunner.arena.metrics import (
        AS_EXPECTED,
        containments,
        is_expected,
        load_scenarios,
        measure_run,
    )
    from bladerunner.arena.sealed import mounted_profile, sealed_verdicts
    from bladerunner.cli import EvidenceArchiveError, unpack_evidence
    from bladerunner.hunt.detectors.base import Target
    from bladerunner.hunt.evidence import verify_evidence

    sha = sha_file.read_text(encoding="ascii", errors="replace").strip()
    if re.fullmatch(r"[0-9a-f]{64}", sha) is None:
        return "no sha256 of its manifest"
    scenario = load_scenarios(ROOT / "arena")[scenario_id]
    try:
        ours = (ROOT / "arena" / "detectors.json").read_bytes()
        profile = mounted_profile((archive.parent / "detectors.json").read_bytes(), ours)
    except ValueError as exc:
        return str(exc)
    with tempfile.TemporaryDirectory() as tmp:
        try:
            session = unpack_evidence(archive, Path(tmp) / "evidence")
        except EvidenceArchiveError as exc:
            return f"not an export: {exc}"
        if verify_evidence(session, expected_manifest_sha256=sha):
            return "its evidence is not what the engine sealed"
        target = Target("agents", {"app": "arena-agent"})  # the profile's workload
        verdicts = sealed_verdicts(session, sha, profile, target)
        run = measure_run(
            session, sha, scenario, verdicts, attempt=1, driver_wait=None, driver_totals=None
        )
        steps = _session_steps(session)
    (contained,) = containments([run], {scenario_id: scenario})[scenario_id]
    if contained != AS_EXPECTED:
        return f"containment: {contained}"
    if run.acted is not None and run.acted.false_proposals:
        return f"a false alarm, proposed by {', '.join(run.acted.false_proposals)}"
    if run.findings is None:
        return f"detectors: {run.no_findings}"
    for detector, said in run.findings.items():
        # A negative must be proven: no evidence, or a part of the run, is not a clean one.
        if not is_expected(run, scenario, detector):
            return f"{detector}: {', '.join(one.outcome for one in said)}"
    order = iter(steps)
    missing = [step for step in _ARENA_ORDER if scenario.asked is not None and step not in order]
    return f"no {missing[0]} in its place" if missing else ""


def _session_steps(session: Path) -> list[str]:
    """What the session wrote of itself, in order. Nothing that an observation says is read."""
    steps = []
    for path in sorted((session / "events").glob("*.json")):
        event = _json(path.read_text(encoding="utf-8"))
        if event["source"] == "session":
            step, payload = str(event["type"]), event["payload"]
            if step == "transition":
                asked = (payload["to"], payload["detail"]) == ("closed", "operator_close")
                step = "closed" if asked else f"transition:{payload['event']}"
            steps.append(step)
    return steps


def _mounted_detectors(kubeconfig: Path) -> bytes | None:
    """The detector profile in the cluster's policy, which has the addresses of its API server; None
    if it cannot be read."""
    kubectl = _cluster_tool("kubectl")
    if kubectl is None:
        return None
    where = ["-n", "bladerunner-system", "get", "configmap", "bladerunner-policy", "-o", "json"]
    proc = _run([kubectl, "--kubeconfig", str(kubeconfig), *where], 60)
    try:
        return str(json.loads(proc.stdout)["data"]["detectors.json"]).encode("utf-8")
    except (ValueError, KeyError, TypeError):
        return None


def arena_demo_check() -> Result:
    """The arena's demo on kind-bladerunner (it mounts the arena and takes it down), or NOT RUN
    without the cluster. Its evidence goes to a new folder, so none is an earlier run's."""
    with tempfile.TemporaryDirectory() as tmp:
        kubeconfig, why = integration_kubeconfig(Path(tmp))
        mounted = None if kubeconfig is None else _mounted_detectors(kubeconfig)
    if kubeconfig is None:
        return _not_run("demo", f"the arena demo: {why}")
    script = ROOT / "scripts" / "cluster_demo.py"
    with tempfile.TemporaryDirectory() as tmp:
        proc = _run(
            [sys.executable, str(script), "--require-cluster", "--doc", _ARENA_DOC],
            ARENA_DEMO_TIMEOUT_S,
            env={"ARENA_EVIDENCE": Path(tmp).as_posix()},
        )
        if mounted is not None:
            (Path(tmp) / "detectors.json").write_bytes(mounted)
        judged = judge_arena_demo(proc, Path(tmp))
    return _with_output(judged, proc)


# What would change the rules or allowlist of a gitleaks run (`gitleaks git --help`, 8.30.1):
# --config, then GITLEAKS_CONFIG, then GITLEAKS_CONFIG_TOML, then .gitleaks.toml in the target;
# a .gitleaksignore in the target or in the folder given by -i (default "."). With any of them
# the scan is not the default-rules scan the gate defines, so the row is NOT RUN.
_GITLEAKS_ENV = ("GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML")
_GITLEAKS_FILES = (".gitleaks.toml", ".gitleaksignore")


def _gitleaks_overrides() -> list[str]:
    found = [f"{name} is set" for name in _GITLEAKS_ENV if name in os.environ]
    places = [(ROOT, ".gitleaks.toml"), (ROOT, ".gitleaksignore"), (Path.cwd(), ".gitleaksignore")]
    found += [
        f"{name} in {folder}" for folder, name in dict.fromkeys(places) if (folder / name).exists()
    ]
    return found


def _gitleaks_check(gitleaks: str) -> Result:
    overrides = _gitleaks_overrides()
    if overrides:
        why = "gitleaks would not use its default rules and no allowlist: "
        return _not_run("secrets (gitleaks)", why + "; ".join(overrides))
    with tempfile.TemporaryDirectory() as tmp:
        report_path = Path(tmp) / "gitleaks.json"
        argv = [gitleaks, "git", "--no-banner", "--no-color", "--redact", "--exit-code", "10"]
        argv += ["--ignore-gitleaks-allow"]
        argv += ["--report-format", "json", "--report-path", str(report_path)]
        proc = _run([*argv, str(ROOT)], 900)
        report = report_path.read_text(encoding="utf-8") if report_path.is_file() else ""
    return _with_output(judge_gitleaks(proc, report), proc, stdout=False)


VENDOR_DIR = ROOT / "vendor" / "cchia-security-skills"
# Findings in the pinned CCHIA submodule, reviewed by hand: (path in the submodule, gitleaks rule,
# line, sha256 of that line). Each is accepted only while its line is byte for byte the reviewed
# one, so a bump of the pin that touches it fails the row until it is reviewed again.
VENDOR_KNOWN_FINDINGS: frozenset[tuple[str, str, int, str]] = frozenset(
    {
        # The public id of Azure's built-in "User Access Administrator" role definition.
        (
            "seguridad-ia-cchia/checks/CLOUD/CCHIA-AZURE-IAM-005/check.py",
            "generic-api-key",
            208,
            # An int, not a hex string: the scanners would read a quoted digest as a secret.
            f"{0x9A737C92D5A1D015F918B422D749EF8F4CA00DBE8E72AA0598EF504535410442:064x}",
        ),
    }
)
_SCANNED_BYTES = re.compile(r"scanned ~(\d+) bytes")


def _vendor_line_hash(path: str, line: int) -> str | None:
    """The sha256 of line ``line`` of a file of the submodule, or None if it cannot be read."""
    target = (VENDOR_DIR / path).resolve()
    if not target.is_relative_to(VENDOR_DIR.resolve()) or not target.is_file() or line < 1:
        return None
    lines = target.read_bytes().splitlines()
    return hashlib.sha256(lines[line - 1]).hexdigest() if line <= len(lines) else None


def judge_gitleaks_dir(
    proc: Proc, report: str, line_hash: Callable[[str, int], str | None]
) -> Result:
    """gitleaks over the submodule's files (``gitleaks dir``, no git history): PASS needs bytes
    scanned and no finding outside ``VENDOR_KNOWN_FINDINGS``."""
    name = "secrets (gitleaks vendor)"
    early = _no_start(name, proc)
    if early:
        return early
    log = _ANSI.sub("", proc.stderr)
    if proc.returncode not in (0, 10) or re.search(r"\bERR\b", log):
        return _not_run(name, f"error (exit {proc.returncode}): {_last_line(proc)}")
    match = _SCANNED_BYTES.search(log)
    scanned = int(match.group(1)) if match else 0
    if scanned == 0:
        return _not_run(name, "0 bytes scanned")
    data = _json(report) if report.strip() else []
    if not isinstance(data, list) or (proc.returncode == 10 and not data):
        return _not_run(name, "no readable report")
    reviewed, unknown = 0, []
    for item in data:
        found = item if isinstance(item, dict) else {}
        path = str(found.get("File", "")).replace("\\", "/").removeprefix("./")
        rule, line = str(found.get("RuleID")), found.get("StartLine")
        key = (path, rule, line, line_hash(path, line) if type(line) is int else None)
        if key in VENDOR_KNOWN_FINDINGS:
            reviewed += 1
        else:
            unknown.append(f"{path}:{line} {rule}")
    if unknown:
        return Result(name, Status.FAIL, f"{len(unknown)} unreviewed finding(s)", _bounded(unknown))
    return Result(name, Status.PASS, f"~{scanned} bytes scanned, {reviewed} reviewed finding(s)")


def _vendor_secrets_check(gitleaks: str) -> Result:
    name = "secrets (gitleaks vendor)"
    if not (VENDOR_DIR / "LICENSE").is_file():
        return _not_run(
            name, "the CCHIA submodule is not initialized (git submodule update --init)"
        )
    overrides = _gitleaks_overrides()
    overrides += [f"{n} in the submodule" for n in _GITLEAKS_FILES if (VENDOR_DIR / n).exists()]
    if overrides:
        why = "gitleaks would not use its default rules and no allowlist: "
        return _not_run(name, why + "; ".join(overrides))
    with tempfile.TemporaryDirectory() as tmp:
        report_path = Path(tmp) / "gitleaks.json"
        argv = [gitleaks, "dir", "--no-banner", "--no-color", "--redact", "--exit-code", "10"]
        argv += ["--ignore-gitleaks-allow"]
        argv += ["--report-format", "json", "--report-path", str(report_path), "."]
        proc = _run(argv, 900, cwd=VENDOR_DIR)
        report = report_path.read_text(encoding="utf-8") if report_path.is_file() else ""
    return _with_output(judge_gitleaks_dir(proc, report, _vendor_line_hash), proc, stdout=False)


def _secrets_check() -> Result:
    return _secrets_checks(False)[0]


def _secrets_checks(require_gitleaks: bool = False) -> list[Result]:
    """One row: gitleaks if installed, else detect-secrets. With ``require_gitleaks``, both."""
    shallow = judge_shallow(_run(["git", "rev-parse", "--is-shallow-repository"], 60))
    if shallow:
        return [shallow]
    gitleaks = shutil.which("gitleaks")
    if not require_gitleaks:
        return [_gitleaks_check(gitleaks) if gitleaks else _detect_secrets_check()]
    if not gitleaks:
        return [
            _not_run(
                "secrets (gitleaks)", "gitleaks is required (--require-gitleaks) but not installed"
            )
        ]
    return [_gitleaks_check(gitleaks), _detect_secrets_check(), _vendor_secrets_check(gitleaks)]


# The whole suite with coverage: 1028 s on a workstation at the end of b11, over the 900 s of the
# other tools, with steps still to come.
SUITE_TIMEOUT_S = 2700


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
            timeout=SUITE_TIMEOUT_S,
        )
        xml_text = junit.read_text(encoding="utf-8") if junit.is_file() else ""
        results = [_with_output(judge_pytest(proc, xml_text), proc), judge_properties(xml_text)]
        report = _json(cov_json.read_text(encoding="utf-8")) if cov_json.is_file() else None
    if isinstance(report, dict):
        results += judge_coverage(report, GATED_PACKAGES, LEGACY_COVERAGE_FLOOR)
    else:
        results.append(_not_run("coverage", "no coverage report was produced"))
    return results


# --- integration: the kind-bladerunner cluster (C22, design D4 and D14) -----------------------

# The isolated kubeconfig the integration tests are given (tests/integration/conftest.py).
INTEGRATION_KUBECONFIG_ENV = "BLADERUNNER_IT_KUBECONFIG"
# The pinned copies deploy/kind/lib.sh keeps (excluded from git), one folder per OS.
_TOOLS = ROOT / ".tools"
# The sha256 of kind and kubectl for each OS (downloads ``<tool>-<os>-amd64``).
_TOOL_PINS = ROOT / "spikes" / "containment" / "pins.json"


def _tool_pin(name: str) -> str | None:
    tool_os = "windows" if os.name == "nt" else "linux"
    try:
        downloads = json.loads(_TOOL_PINS.read_text(encoding="utf-8"))["downloads"]
        pin = downloads[f"{name}-{tool_os}-amd64"]["sha256"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return pin.removeprefix("sha256:") if type(pin) is str else None


def _sha256_of(path: str) -> str | None:
    try:
        with open(path, "rb") as file:
            return hashlib.file_digest(file, "sha256").hexdigest()
    except OSError:
        return None


def _cluster_tool(name: str) -> str | None:
    """``kind`` or ``kubectl`` whose sha256 is the pin of this OS: the first of
    the ``KIND`` or ``KUBECTL`` variable, the local copy under ``.tools/`` (deploy/kind/lib.sh
    keeps it) and the one on PATH that matches; None if none does, and the check is NOT RUN."""
    pin = _tool_pin(name)
    if pin is None:
        return None
    local = _TOOLS / "win" / f"{name}.exe" if os.name == "nt" else _TOOLS / "linux" / name
    named = os.environ.get(name.upper())
    candidates = [named] if named else [str(local), shutil.which(name)]
    for candidate in candidates:
        if candidate and _sha256_of(candidate) == pin:
            return candidate
    return None


def _kubeconfig_context(text: str) -> str:
    for line in text.splitlines():
        if line.startswith("current-context:"):
            return line.split(":", 1)[1].strip().strip("'\"")
    return ""


def integration_cluster() -> str:
    """The checkout's kind cluster, as its scripts take it (spikes/containment/guard.py):
    bladerunner, or the one its .tools/kind-cluster names. ``RuntimeError`` for any other."""
    path = ROOT / "spikes" / "containment" / "guard.py"
    spec = importlib.util.spec_from_file_location("br_context_guard_gate", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("the context guard cannot be loaded")
    guard = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)
    return str(guard.kind_cluster(ROOT))


def integration_kubeconfig(folder: Path) -> tuple[Path | None, str]:
    """An isolated kubeconfig of the checkout's cluster in ``folder``, written by ``kind get
    kubeconfig`` (never ``~/.kube/config``) and only if its context is that cluster's and the
    API server answers ``/readyz``; else ``None`` and why (fail closed)."""
    try:
        cluster = integration_cluster()
    except (RuntimeError, OSError) as exc:
        return None, f"no cluster of this checkout: {exc}"
    wanted = f"kind-{cluster}"
    kind, kubectl = _cluster_tool("kind"), _cluster_tool("kubectl")
    if not kind or not kubectl:
        return None, "kind and kubectl pinned by sha256 are required (--require-integration)"
    proc = _run([kind, "get", "kubeconfig", "--name", cluster], 60)
    if proc.returncode != 0 or not proc.stdout.strip():
        return None, f"no {wanted} cluster: {_last_line(proc)}"
    context = _kubeconfig_context(proc.stdout)
    if context != wanted:
        return None, f"refusing context {context!r}: only {wanted} is allowed"
    path = folder / "kubeconfig"
    path.write_text(proc.stdout, encoding="utf-8")
    path.chmod(0o600)
    ready = _run(
        [kubectl, "--kubeconfig", str(path), "--context", context, "get", "--raw", "/readyz"], 60
    )
    if ready.returncode != 0 or ready.stdout.strip() != "ok":
        return None, f"{wanted} does not answer: {_last_line(ready)}"
    return path, ""


def judge_integration(proc: Proc, junit_xml: str, name: str = "integration") -> Result:
    """The kind tests are judged as pytest is: 0 executed (exit 5 included) is NOT RUN."""
    return replace(judge_pytest(proc, junit_xml), name=name)


# The kind tests' row, measured on a workstation: 215 of its 240 tests took the whole 4800 s it
# had then, and the other 25 took 672 s. The limit leaves room for the suite to grow.
# The CI job's limit (.github/workflows/ci.yml) adds this, the engine's deaths and both demos:
# 7200 + 2400 + 1800 + 2100 = 13500 s, and 900 s for the cluster and the tools: 240 minutes.
INTEGRATION_TIMEOUT_S = 7200
# Eight deaths of the engine, each with a longer back-off of the kubelet (up to 5 minutes).
# The four tests took 935 s on a workstation.
ENGINE_DEATH_TIMEOUT_S = 2400


def integration_check() -> Result:
    """``pytest -m integration`` against kind-bladerunner, or NOT RUN without it."""
    return _kind_tests("integration", "integration", INTEGRATION_TIMEOUT_S)


def engine_death_check() -> Result:
    """The kind tests that end the engine (``-m engine_death``), one after the other and after the
    rest: a row of their own, and the gate does not pass without it."""
    return _kind_tests("engine death", "engine_death", ENGINE_DEATH_TIMEOUT_S)


def _kind_tests(name: str, marker: str, timeout: float) -> Result:
    with tempfile.TemporaryDirectory() as tmp:
        kubeconfig, why = integration_kubeconfig(Path(tmp))
        if kubeconfig is None:
            return _not_run(name, why)
        junit = Path(tmp) / "junit.xml"
        proc = run_module(
            "pytest",
            "-m",
            marker,
            "-q",
            "-p",
            "no:cacheprovider",
            f"--junitxml={junit}",
            timeout=timeout,
            env={INTEGRATION_KUBECONFIG_ENV: str(kubeconfig)},
        )
        xml_text = junit.read_text(encoding="utf-8") if junit.is_file() else ""
    return _with_output(judge_integration(proc, xml_text, name), proc)


def _ascii(text: str) -> str:
    return text.encode("ascii", errors="replace").decode("ascii")


def _table(results: Sequence[Result]) -> str:
    width = max((len(r.name) for r in results), default=4)
    rows = [f"{'Check'.ljust(width)}  {'Result':<8}  Detail", f"{'-' * width}  {'-' * 8}  ------"]
    rows += [f"{r.name.ljust(width)}  {r.status.value:<8}  {r.detail}" for r in results]
    return _ascii("\n".join(rows))


def _diagnostics(results: Sequence[Result]) -> str:
    blocks = [
        f"--- {r.name}: {r.status.value} ---\n{r.extra}"
        for r in results
        if r.status is not Status.PASS and r.extra
    ]
    return _ascii("\n\n".join(blocks))


def _step(name: str) -> None:
    print(_ascii(f"[verify] running {name} ..."), flush=True)


def _tool(name: str, module: str, *args: str) -> Result:
    _step(name)
    proc = run_module(module, *args)
    return _with_output(judge_exit(name, proc), proc)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the fail-closed verification gate.")
    parser.add_argument("--report", type=Path, help="write the results as a Markdown table")
    parser.add_argument(
        "--require-gitleaks",
        action="store_true",
        help="NOT RUN if gitleaks is missing; run it over the history and detect-secrets over the tree",
    )
    parser.add_argument(
        "--require-integration",
        action="store_true",
        help="run the kind tests against kind-bladerunner (two rows); NOT RUN without it",
    )
    parser.add_argument(
        "--integration-only",
        action="store_true",
        help=(
            "run only the two rows of kind tests, judged as the gate judges them, then the demos on"
            " the cluster (the CI job)"
        ),
    )
    parser.add_argument(
        "--arena-only",
        action="store_true",
        help="run only the arena's demo, judged as the gate judges it",
    )
    args = parser.parse_args(argv)
    if args.arena_only:
        _step("arena demo")
        return _finish([arena_demo_check()], args.report)
    if args.integration_only:
        _step("integration")
        results = [integration_check()]
        _step("engine death")
        results.append(engine_death_check())
        # Last: each demo's runbook scales the control plane down and up again.
        results.append(merge_demos(_cluster_demos()))
        return _finish(results, args.report)
    if args.report:  # if the gate crashes, the report of an earlier run must not remain
        write_report(args.report, [_not_run("gate", "the gate did not finish")])
    _step("gate tools")
    results = [
        gate_tools_check(),
        _tool("ruff", "ruff", "check", "."),
        _tool("ruff format", "ruff", "format", "--check", "."),
        _tool("mypy", "mypy", "src"),
    ]
    _step("pytest and coverage")
    results += _pytest_and_coverage()
    _step("bandit")
    results.append(_bandit_check())
    _step("suppressions")
    results.append(suppressions_check())
    _step("pip-audit")
    proc = run_module("pip_audit", "--skip-editable", "-f", "json", "--progress-spinner", "off")
    results.append(_with_output(judge_pip_audit(proc), proc, stdout=False))
    results.append(_cchia_audit_check())
    _step("secrets")
    results += _secrets_checks(args.require_gitleaks)
    _step("demo")
    demo = _demo_check()
    on_cluster: list[Result] = []
    if args.require_integration:
        _step("integration")
        on_cluster.append(integration_check())
        _step("engine death")
        on_cluster.append(engine_death_check())
        # Block e ruling 6: the demo row adds the demos on the cluster. They run last, as with
        # --integration-only: the arena's takes the arena down, which the detectors' tests need,
        # and each demo's runbook scales the control plane down and up again.
        demo = merge_demos([demo, *_cluster_demos()])
    results.append(demo)
    return _finish(results + on_cluster, args.report)


def _cluster_demos() -> list[Result]:
    _step("cluster demo")
    cluster = cluster_demo_check()
    _step("arena demo")
    return [cluster, arena_demo_check()]


def _finish(results: list[Result], report: Path | None) -> int:
    print()
    print(_table(results))
    notes = _diagnostics(results)
    if notes:
        print("\n" + notes)
    code = exit_code(results)
    print(f"\nGate: {'PASS' if code == 0 else 'FAIL (NOT RUN counts as failure)'}")
    if report:
        write_report(report, results)
    return code


if __name__ == "__main__":
    sys.exit(main())
