# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Gate rows for the CCHIA submodule: its own secrets scan and its own dependency audit."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "verify.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("verify_gate_cchia", _SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


v = _load()
Status = v.Status
SCANNED = "INF scanned ~942988 bytes (942.99 KB) in 72.9ms"
KNOWN = next(iter(v.VENDOR_KNOWN_FINDINGS)) if hasattr(v, "VENDOR_KNOWN_FINDINGS") else None


def _gate(name: str):  # type: ignore[no-untyped-def]
    """A function of the gate; a missing one fails on this assertion, not as an AttributeError."""
    assert hasattr(v, name), f"verify.py has no {name}"
    return getattr(v, name)


def _finding(path: str, rule: str, line: int) -> dict[str, object]:
    return {"File": path, "RuleID": rule, "StartLine": line, "Secret": "REDACTED"}


def _hash_of(expected: str | None):  # type: ignore[no-untyped-def]
    return lambda path, line: expected


def test_vendor_scan_passes_with_bytes_scanned_and_no_leaks() -> None:
    result = _gate("judge_gitleaks_dir")(v.Proc(0, "", SCANNED), "[]", _hash_of(None))
    assert result.status is Status.PASS
    assert result.name == "secrets (gitleaks vendor)"


def test_vendor_scan_with_nothing_scanned_is_not_run() -> None:
    result = _gate("judge_gitleaks_dir")(
        v.Proc(0, "", "INF scanned ~0 bytes (0) in 1ms"), "[]", _hash_of(None)
    )
    assert result.status is Status.NOT_RUN


def test_vendor_scan_with_an_unknown_exit_is_not_run() -> None:
    result = _gate("judge_gitleaks_dir")(v.Proc(2, "", SCANNED), "", _hash_of(None))
    assert result.status is Status.NOT_RUN


def test_vendor_scan_with_an_unreviewed_finding_fails() -> None:
    report = json.dumps([_finding("seguridad-ia-cchia/x.py", "generic-api-key", 3)])
    result = _gate("judge_gitleaks_dir")(v.Proc(10, "", SCANNED), report, _hash_of("0" * 64))
    assert result.status is Status.FAIL
    assert "seguridad-ia-cchia/x.py:3 generic-api-key" in result.extra


def test_vendor_scan_accepts_only_reviewed_findings_whose_line_is_unchanged() -> None:
    assert KNOWN is not None
    path, rule, line, digest = KNOWN
    report = json.dumps([_finding(path, rule, line)])
    ok = _gate("judge_gitleaks_dir")(v.Proc(10, "", SCANNED), report, _hash_of(digest))
    assert ok.status is Status.PASS
    assert "1 reviewed" in ok.detail
    changed = _gate("judge_gitleaks_dir")(v.Proc(10, "", SCANNED), report, _hash_of("f" * 64))
    assert changed.status is Status.FAIL


def test_vendor_scan_without_the_submodule_is_not_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(v, "VENDOR_DIR", tmp_path / "missing", raising=False)
    result = _gate("_vendor_secrets_check")("gitleaks")
    assert result.status is Status.NOT_RUN
    assert "submodule" in result.detail


def test_require_gitleaks_adds_the_vendor_row(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(v, "judge_shallow", lambda proc: None)
    monkeypatch.setattr(v.shutil, "which", lambda name: "gitleaks")
    passed = v.Result("x", Status.PASS, "x")
    monkeypatch.setattr(v, "_gitleaks_check", lambda gitleaks: passed)
    monkeypatch.setattr(v, "_detect_secrets_check", lambda: passed)
    monkeypatch.setattr(
        v,
        "_vendor_secrets_check",
        lambda gitleaks: v.Result("vendor", Status.PASS, "x"),
        raising=False,
    )
    names = [r.name for r in v._secrets_checks(True)]
    assert names == ["x", "x", "vendor"]


LOCKED = {"attrs": "26.1.0", "pyyaml": "6.0.4"}


def _audit(*deps: dict[str, object]) -> object:
    return v.Proc(0, json.dumps({"dependencies": list(deps), "fixes": []}), "")


def test_the_cchia_package_is_gated() -> None:
    assert "src/bladerunner/cchia" in v.GATED_PACKAGES


def test_cchia_audit_passes_when_every_pin_is_audited_clean() -> None:
    proc = _audit(
        {"name": "attrs", "version": "26.1.0", "vulns": []},
        {"name": "PyYAML", "version": "6.0.4", "vulns": []},
    )
    result = _gate("judge_cchia_audit")(proc, LOCKED)
    assert result.name == "pip-audit (cchia)"
    assert result.status is Status.PASS


def test_cchia_audit_with_a_pin_left_out_is_not_run() -> None:
    proc = _audit({"name": "attrs", "version": "26.1.0", "vulns": []})
    assert _gate("judge_cchia_audit")(proc, LOCKED).status is Status.NOT_RUN


def test_cchia_audit_with_a_vulnerability_fails() -> None:
    proc = _audit(
        {"name": "attrs", "version": "26.1.0", "vulns": [{"id": "PYSEC-0"}]},
        {"name": "pyyaml", "version": "6.0.4", "vulns": []},
    )
    assert _gate("judge_cchia_audit")(proc, LOCKED).status is Status.FAIL


def test_cchia_audit_without_its_lock_is_not_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(v, "CCHIA_LOCK", tmp_path / "missing.txt", raising=False)
    assert _gate("_cchia_audit_check")().status is Status.NOT_RUN


def test_the_gate_audits_the_cchia_lock_with_hashes(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, ...]] = []

    def fake_module(module: str, *args: str, **kwargs: object) -> object:
        calls.append((module, *args))
        return v.Proc(0, "", "")

    passed = v.Result("stub", Status.PASS, "stub")
    monkeypatch.setattr(v, "run_module", fake_module)
    monkeypatch.setattr(v, "gate_tools_check", lambda: passed)
    monkeypatch.setattr(v, "suppressions_check", lambda: passed)
    monkeypatch.setattr(v, "_secrets_checks", lambda *a, **k: [passed])
    monkeypatch.setattr(v, "_demo_check", lambda: passed)
    v.main([])
    audits = [call for call in calls if call[0] == "pip_audit" and "-r" in call]
    assert len(audits) == 1
    assert audits[0][audits[0].index("-r") + 1].endswith("requirements-cchia.txt")
    assert "--require-hashes" in audits[0]
