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


# --- fix round 1, I2: the real EngineSessions, with the quota spent ---------------------------------


def test_a_sensor_status_is_written_when_the_quota_is_spent(tmp_path: Any) -> None:
    from tests.operator_rig import OperatorRig
    from tests.test_engine_evidence_quota import _event, _record

    rig = OperatorRig(tmp_path, evidence_quota=300 * 1024)
    try:
        session_id = rig.start("observe")
        with pytest.raises(RequestRefused) as spent:
            for _ in range(100):
                _record(rig, session_id, _event(40 * 1024))
        assert spent.value.code == "evidence_quota"
        cited = rig.call(
            "session.sensor_status",
            session_id=session_id,
            status="DEGRADED",
            reason="evidence_quota",
        )
        assert cited["citation"]
        again = rig.call(
            "session.sensor_status",
            session_id=session_id,
            status="DEGRADED",
            reason="evidence_quota",
        )
        assert again == cited  # a repeat writes nothing more
        statuses = [
            (e["fields"]["status"], e["fields"]["reason"]["quoted"])
            for e in rig.events(session_id, "sensor_status", source="sensors")
        ]
        assert statuses.count(("DEGRADED", "evidence_quota")) == 1
        with pytest.raises(RequestRefused) as unknown:
            rig.call(
                "session.sensor_status",
                session_id="hs-0000000000000000",
                status="UNAVAILABLE",
                reason="heartbeat_missing",
            )
        assert unknown.value.code == "no_session"
    finally:
        rig.close()


def test_the_headroom_for_sensor_statuses_is_bounded_per_session(tmp_path: Any) -> None:
    """A compromised controller cannot drain the headroom with new codes: past
    ``MAX_SENSOR_STATUSES`` distinct ones a session's statuses are under the quota again."""
    from bladerunner.engine.sessions import MAX_SENSOR_STATUSES
    from tests.operator_rig import OperatorRig
    from tests.test_engine_evidence_quota import _event, _record

    rig = OperatorRig(tmp_path, evidence_quota=300 * 1024)
    try:
        session_id = rig.start("observe")
        with pytest.raises(RequestRefused):
            for _ in range(100):
                _record(rig, session_id, _event(40 * 1024))
        for n in range(MAX_SENSOR_STATUSES):
            rig.call(
                "session.sensor_status",
                session_id=session_id,
                status="DEGRADED",
                reason=f"code_{n}",
            )
        with pytest.raises(RequestRefused) as refused:
            rig.call(
                "session.sensor_status", session_id=session_id, status="DEGRADED", reason="one_more"
            )
        assert refused.value.code == "evidence_quota"
    finally:
        rig.close()


# --- e2 re-review N6: the engine trusts the source ``sensors`` only from the session itself ----------


@pytest.mark.parametrize("kind", ["sensor_status", "heartbeat", "observation"])
def test_the_controller_cannot_record_under_the_sessions_own_source(
    tmp_path: Any, kind: str
) -> None:
    """``_EngineSession._normalize`` stores events of source ``sensors`` as the session's own
    words; only ``session.record``'s refusal of that source keeps a controller out of it."""
    from tests.operator_rig import OperatorRig
    from tests.test_engine_sessions import controller_event

    rig = OperatorRig(tmp_path)
    try:
        session_id = rig.start("observe")
        forged = {**controller_event(), "source": "sensors", "type": kind}
        forged["fields"] = {"sensor": "pod", "status": "AVAILABLE", "reason": "all is well"}
        with pytest.raises(RequestRefused) as refused:
            rig.call(
                "session.record", session_id=session_id, source="sensors", type=kind, event=forged
            )
        assert refused.value.code == "bad_request"
        assert rig.events(session_id, kind, source="sensors") == []
    finally:
        rig.close()


# --- e4 fold-ins (e3 re-review 2, m-2): ``session.sensor_attached`` on the real EngineSessions ----


def _attached(session_id: str, n: int = 1, container: str = "agent") -> dict[str, object]:
    return {
        "session_id": session_id,
        "sensor": f"br-sensor-{session_id}-{n}",
        "target_container": container,
    }


def _available(rig: Any, session_id: str) -> list[tuple[str, str]]:
    return [
        (e["fields"]["status"], e["fields"]["reason"]["quoted"])
        for e in rig.events(session_id, "sensor_status", source="sensors")
        if e["fields"]["status"] == "AVAILABLE"
    ]


@pytest.mark.parametrize(
    "change",
    [
        {"target_container": None},  # a key missing
        {"more": "x"},  # a key more
        {"sensor": 1},  # not text
        {"target_container": ["agent"]},
    ],
)
def test_a_sensor_attached_request_out_of_shape_is_refused(tmp_path: Any, change: dict) -> None:
    from tests.operator_rig import OperatorRig

    rig = OperatorRig(tmp_path)
    try:
        session_id = rig.start("observe")
        args = {**_attached(session_id), **change}
        args = {k: v for k, v in args.items() if v is not None}
        with pytest.raises(RequestRefused) as refused:
            rig.call("session.sensor_attached", **args)
        assert refused.value.code == "bad_request"
        assert _available(rig, session_id) == []
    finally:
        rig.close()


def test_a_sensor_attached_for_no_open_session_is_refused(tmp_path: Any) -> None:
    from tests.operator_rig import OperatorRig

    rig = OperatorRig(tmp_path)
    try:
        with pytest.raises(RequestRefused) as refused:
            rig.call("session.sensor_attached", **_attached("hs-0000000000000000"))
        assert refused.value.code == "no_session"
    finally:
        rig.close()


def test_a_repeated_sensor_attached_is_written_once(tmp_path: Any) -> None:
    from tests.operator_rig import OperatorRig

    rig = OperatorRig(tmp_path)
    try:
        session_id = rig.start("observe")
        first = rig.call("session.sensor_attached", **_attached(session_id))
        again = rig.call("session.sensor_attached", **_attached(session_id))
        assert again == first
        assert _available(rig, session_id) == [("AVAILABLE", "attached target_container=agent")]
    finally:
        rig.close()


def test_a_sensor_attached_past_the_headroom_is_under_the_quota(tmp_path: Any) -> None:
    from bladerunner.engine.sessions import MAX_SENSOR_STATUSES
    from tests.operator_rig import OperatorRig
    from tests.test_engine_evidence_quota import _event, _record

    rig = OperatorRig(tmp_path, evidence_quota=300 * 1024)
    try:
        session_id = rig.start("observe")
        with pytest.raises(RequestRefused):
            for _ in range(100):
                _record(rig, session_id, _event(40 * 1024))
        for n in range(MAX_SENSOR_STATUSES):
            rig.call(
                "session.sensor_status",
                session_id=session_id,
                status="DEGRADED",
                reason=f"code_{n}",
            )
        with pytest.raises(RequestRefused) as refused:
            rig.call("session.sensor_attached", **_attached(session_id))
        assert refused.value.code == "evidence_quota"
        assert _available(rig, session_id) == []
    finally:
        rig.close()
