# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""HuntSession with EvidenceStore, end to end, and the local demo."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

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
    assert event["source"] == "process"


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
