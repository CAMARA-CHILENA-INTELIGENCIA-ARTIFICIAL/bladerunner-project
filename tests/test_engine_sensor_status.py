# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The status of a session's pod sensor, declared by the controller's stream reader (TASK-014,
E4): ``session.sensor_status`` on the engine socket records a ``sensor_status`` event of source
``sensors`` (the session's own) with the controller's fixed code, never the sensor's text."""

from __future__ import annotations

from typing import Any

import pytest

from bladerunner.controller.wire import RequestRefused
from bladerunner.engine.sessions import engine_handlers
from tests.hunt_fakes import FakeRecorder
from tests.test_hunt_session import open_session

SESSION = "hs-0123456789abcdef"


def test_a_session_records_a_degraded_or_unavailable_sensor() -> None:
    recorder = FakeRecorder()
    session = open_session(open_recorder=lambda info: recorder)
    session.record_unavailable("pod", "sequence_gap", status="DEGRADED")
    session.record_unavailable("pod", "heartbeat_missing")
    statuses = [
        (p["fields"]["status"], p["fields"]["sensor"]["quoted"])  # type: ignore[index]
        for p in recorder.of_type("sensor_status")
    ]
    assert statuses == [("DEGRADED", "pod"), ("UNAVAILABLE", "pod")]
    with pytest.raises(ValueError):
        session.record_unavailable("pod", "x", status="AVAILABLE")


class _Sessions:
    def __init__(self) -> None:
        self.seen: list[tuple[str, str, str]] = []

    def sensor_status(self, session_id: str, status: str, reason: str) -> str:
        if session_id != SESSION:
            raise KeyError(session_id)
        self.seen.append((session_id, status, reason))
        return "events/000009"


def _handler() -> tuple[Any, _Sessions]:
    sessions = _Sessions()
    return engine_handlers(sessions)["session.sensor_status"], sessions  # type: ignore[arg-type]


def test_the_engine_records_the_controllers_sensor_status() -> None:
    handler, sessions = _handler()
    args = {"session_id": SESSION, "status": "DEGRADED", "reason": "sequence_gap"}
    assert handler(args) == {"citation": "events/000009"}
    assert sessions.seen == [(SESSION, "DEGRADED", "sequence_gap")]


@pytest.mark.parametrize(
    ("args", "code"),
    [
        ({"session_id": "hs-0000000000000000", "status": "DEGRADED", "reason": "x"}, "no_session"),
        ({"session_id": SESSION, "status": "AVAILABLE", "reason": "x"}, "bad_request"),
        ({"session_id": SESSION, "status": "DEGRADED", "reason": "Free text"}, "bad_request"),
        ({"session_id": SESSION, "status": "DEGRADED", "reason": "x" * 65}, "bad_request"),
        ({"session_id": SESSION, "status": "DEGRADED"}, "bad_request"),
        ({"session_id": SESSION, "status": 1, "reason": "x"}, "bad_request"),
        ({"session_id": SESSION, "status": "DEGRADED", "reason": "x", "more": 1}, "bad_request"),
    ],
)
def test_a_bad_status_request_is_refused(args: dict[str, object], code: str) -> None:
    handler, sessions = _handler()
    with pytest.raises(RequestRefused) as refused:
        handler(args)
    assert str(refused.value) == code or getattr(refused.value, "code", None) == code
    assert sessions.seen == []
