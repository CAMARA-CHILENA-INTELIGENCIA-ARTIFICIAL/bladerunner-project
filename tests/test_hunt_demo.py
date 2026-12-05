# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""HuntSession with EvidenceStore, end to end, and the local demo."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import ModuleType

import pytest

from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.evidence import EvidenceStore, verify_evidence
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.session import HuntSession, Mode, Scope, SessionInfo

_DEMO = Path(__file__).resolve().parents[1] / "examples" / "hunt_session_demo.py"
_SCOPE = Scope(namespace="shop", kind="Pod", name="checkout")


def _open(root: Path, clock: ManualClock, mode: Mode = Mode.OBSERVE) -> HuntSession:
    def open_recorder(info: SessionInfo) -> EvidenceStore:
        return EvidenceStore(root, info, clock=clock)

    return HuntSession(
        _SCOPE,
        timedelta(minutes=10),
        opened_by="tester",
        open_recorder=open_recorder,
        mode=mode,
        clock=clock,
    )


def _clock() -> ManualClock:
    return ManualClock(wall=datetime(2026, 1, 1, tzinfo=timezone.utc))


def _check_sealed(root: Path, session: HuntSession) -> None:
    assert session.manifest_sha256 is not None
    path = root / session.info.session_id
    assert verify_evidence(path, expected_manifest_sha256=session.manifest_sha256) == []


def test_closing_by_verification_leaves_intact_evidence(tmp_path: Path) -> None:
    session = _open(tmp_path, _clock(), Mode.ENFORCE)
    for event in (
        Event.PREPARE,
        Event.SENSORS_READY,
        Event.PROPOSE,
        Event.AUTHORIZE,
        Event.ACTION_FINISHED,
        Event.CONTAINMENT_HELD,
    ):
        session.apply(event, actor="tester")
    assert session.state is State.CLOSED
    _check_sealed(tmp_path, session)


def test_closing_by_ttl_leaves_intact_evidence(tmp_path: Path) -> None:
    clock = _clock()
    session = _open(tmp_path, clock)
    session.apply(Event.PREPARE, actor="tester")
    clock.advance(timedelta(minutes=11))
    assert session.state is State.CLOSED
    _check_sealed(tmp_path, session)


def test_closing_by_abort_leaves_intact_evidence(tmp_path: Path) -> None:
    session = _open(tmp_path, _clock())
    session.apply(Event.PREPARE, actor="tester")
    session.apply(Event.ABORT, actor="tester", detail="stop")
    assert session.state is State.CLOSED
    _check_sealed(tmp_path, session)


def test_an_unavailable_sensor_is_recorded_as_unavailable(tmp_path: Path) -> None:
    session = _open(tmp_path, _clock())
    citation = session.record_unavailable("process", "timeout")
    event = json.loads((tmp_path / session.info.session_id / f"{citation}.json").read_text())
    assert event["payload"]["status"] == "UNAVAILABLE"
    assert event["payload"]["reason"] == "timeout"
    assert event["payload"]["sensor"] == "process"


def test_the_demo_runs_and_leaves_intact_evidence(tmp_path: Path) -> None:
    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
    done = subprocess.run(
        [sys.executable, str(_DEMO)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        timeout=120,
        check=False,
    )
    out = done.stdout.decode("cp1252")
    assert done.returncode == 0, out + done.stderr.decode("cp1252", "replace")
    assert out.isascii()
    assert "UNAVAILABLE" in out
    assert "closed" in out
    assert "Result: INTACT" in out
    assert "Result: TAMPERED" in out
    assert out.index("Result: INTACT") < out.index("Result: TAMPERED")
    sessions = list((tmp_path / "evidence").iterdir())
    assert len(sessions) == 1
    assert verify_evidence(sessions[0]) == []


def test_the_evidence_folder_is_ignored_by_git() -> None:
    done = subprocess.run(
        ["git", "check-ignore", "-v", "evidence/hs-0123456789abcdef/manifest.json"],
        cwd=_DEMO.parents[1],
        capture_output=True,
        timeout=60,
        check=False,
    )
    # By the repository's own file, not by the settings of this computer.
    assert done.stdout.startswith(b".gitignore:")


def _load_demo() -> ModuleType:
    spec = importlib.util.spec_from_file_location("hunt_session_demo", _DEMO)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_timeline_does_not_show_a_sensor_event_as_a_transition(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    clock = _clock()
    session = _open(tmp_path, clock)
    session.apply(Event.PREPARE, actor="tester")
    path = tmp_path / session.info.session_id
    forged = json.loads((path / "events" / "000001.json").read_text())
    forged.update(seq=2, source="falco")
    (path / "events" / "000002.json").write_text(json.dumps(forged))
    forged.update(seq=3, type="sensor_status")
    forged["payload"] = {"sensor": "hubble", "status": "OK", "reason": "fine"}
    (path / "events" / "000003.json").write_text(json.dumps(forged))
    _load_demo()._timeline(path)
    out = capsys.readouterr().out
    assert out.count("triggered -> preparing") == 1
    assert "falco: transition" in out
    assert "falco: sensor_status" in out
    assert "hubble" not in out


def test_the_demo_fails_when_a_change_goes_unnoticed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    demo = _load_demo()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(demo, "_tamper", lambda copy: "nothing")
    assert demo.main() == 1
    out = capsys.readouterr().out
    assert "NOT noticed" in out
    assert "Result: TAMPERED" not in out


def test_the_demo_fails_without_a_confirmed_seal(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(HuntSession, "manifest_sha256", None)
    assert _load_demo().main() == 1
    out = capsys.readouterr().out
    assert "Result: NOT INTACT" in out and "no confirmed seal" in out


def test_the_demo_explains_why_the_next_file_is_flagged(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    assert _load_demo().main() == 0
    out = capsys.readouterr().out
    assert "shows up in the next file" in " ".join(out.split())
    assert "times are UTC" in out and "Mode: observe" in out and "15 minutes" in out
