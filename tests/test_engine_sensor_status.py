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
SENSOR = f"br-sensor-{SESSION}"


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
        self.seen: list[tuple[str, str, str, str]] = []

    def sensor_status(self, session_id: str, sensor: str, status: str, reason: str) -> str:
        if session_id != SESSION:
            raise KeyError(session_id)
        self.seen.append((session_id, sensor, status, reason))
        return "events/000009"


def _handler() -> tuple[Any, _Sessions]:
    sessions = _Sessions()
    return engine_handlers(sessions)["session.sensor_status"], sessions  # type: ignore[arg-type]


def test_the_engine_records_the_controllers_sensor_status() -> None:
    handler, sessions = _handler()
    args = {"session_id": SESSION, "sensor": SENSOR, "status": "DEGRADED", "reason": "sequence_gap"}
    assert handler(args) == {"citation": "events/000009"}
    assert sessions.seen == [(SESSION, SENSOR, "DEGRADED", "sequence_gap")]


@pytest.mark.parametrize(
    ("args", "code"),
    [
        (
            {
                "session_id": "hs-0000000000000000",
                "sensor": SENSOR,
                "status": "DEGRADED",
                "reason": "x",
            },
            "no_session",
        ),
        (
            {"session_id": SESSION, "sensor": SENSOR, "status": "AVAILABLE", "reason": "x"},
            "bad_request",
        ),
        (
            {"session_id": SESSION, "sensor": SENSOR, "status": "DEGRADED", "reason": "Free"},
            "bad_request",
        ),
        (
            {"session_id": SESSION, "sensor": SENSOR, "status": "DEGRADED", "reason": "x" * 65},
            "bad_request",
        ),
        ({"session_id": SESSION, "status": "DEGRADED", "reason": "x"}, "bad_request"),  # no sensor
        ({"session_id": SESSION, "sensor": 1, "status": "DEGRADED", "reason": "x"}, "bad_request"),
        ({"session_id": SESSION, "sensor": SENSOR, "status": "DEGRADED"}, "bad_request"),
        ({"session_id": SESSION, "sensor": SENSOR, "status": 1, "reason": "x"}, "bad_request"),
        (
            {
                "session_id": SESSION,
                "sensor": SENSOR,
                "status": "DEGRADED",
                "reason": "x",
                "more": 1,
            },
            "bad_request",
        ),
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
            sensor=f"br-sensor-{session_id}",
            status="DEGRADED",
            reason="evidence_quota",
        )
        assert cited["citation"]
        again = rig.call(
            "session.sensor_status",
            session_id=session_id,
            sensor=f"br-sensor-{session_id}",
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
                sensor="br-sensor-hs-0000000000000000",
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
                sensor=f"br-sensor-{session_id}",
                status="DEGRADED",
                reason=f"code_{n}",
            )
        with pytest.raises(RequestRefused) as refused:
            rig.call(
                "session.sensor_status",
                session_id=session_id,
                sensor=f"br-sensor-{session_id}",
                status="DEGRADED",
                reason="one_more",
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


def _rig(tmp_path: Any, **options: Any) -> Any:
    """An operator rig whose sessions accept any extension."""
    from tests.operator_rig import OperatorRig
    from tests.test_engine_session_grants import accept_extension

    return OperatorRig(tmp_path, extension_verifiers=accept_extension, **options)


def _extend(rig: Any, session_id: str) -> None:
    """One accepted extension: its sensor (generation 1) may then be attached."""
    from datetime import timedelta

    from bladerunner.hunt.proposals import ApprovalRequest

    rig.sessions.extend(
        session_id, timedelta(minutes=5), actor="carol", approval=ApprovalRequest(b"{}", ())
    )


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
    rig = _rig(tmp_path)
    try:
        session_id = rig.start("observe")
        _extend(rig, session_id)
        first = rig.call("session.sensor_attached", **_attached(session_id))
        again = rig.call("session.sensor_attached", **_attached(session_id))
        assert again == first
        assert _available(rig, session_id) == [("AVAILABLE", "attached target_container=agent")]
    finally:
        rig.close()


def test_a_sensor_attached_past_the_headroom_is_under_the_quota(tmp_path: Any) -> None:
    from bladerunner.engine.sessions import MAX_SENSOR_STATUSES
    from tests.test_engine_evidence_quota import _event, _record

    rig = _rig(tmp_path, evidence_quota=300 * 1024)
    try:
        session_id = rig.start("observe")
        _extend(rig, session_id)
        with pytest.raises(RequestRefused):
            for _ in range(100):
                _record(rig, session_id, _event(40 * 1024))
        for n in range(MAX_SENSOR_STATUSES):
            rig.call(
                "session.sensor_status",
                session_id=session_id,
                sensor=f"br-sensor-{session_id}-1",
                status="DEGRADED",
                reason=f"code_{n}",
            )
        with pytest.raises(RequestRefused) as refused:
            rig.call("session.sensor_attached", **_attached(session_id))
        assert refused.value.code == "evidence_quota"
        assert _available(rig, session_id) == []
    finally:
        rig.close()


# --- block 0 (I-3): the status names its generation ------------------------------------------------


def _statuses(rig: Any, session_id: str) -> list[tuple[str, str, str]]:
    return [
        (e["fields"]["sensor"]["quoted"], e["fields"]["status"], e["fields"]["reason"]["quoted"])
        for e in rig.events(session_id, "sensor_status", source="sensors")
    ]


def test_a_sensor_status_names_its_generation(tmp_path: Any) -> None:
    from tests.operator_rig import OperatorRig

    rig = OperatorRig(tmp_path)
    try:
        session_id = rig.start("observe")
        sensor = f"br-sensor-{session_id}-1"
        rig.call(
            "session.sensor_status",
            session_id=session_id,
            sensor=sensor,
            status="UNAVAILABLE",
            reason="sensor_terminated",
        )
        assert (sensor, "UNAVAILABLE", "sensor_terminated") in _statuses(rig, session_id)
        assert "pod" not in {name for name, _, _ in _statuses(rig, session_id)}
    finally:
        rig.close()


def test_a_second_generation_sensor_terminated_is_written(tmp_path: Any) -> None:
    from tests.operator_rig import OperatorRig

    rig = OperatorRig(tmp_path)
    try:
        session_id = rig.start("observe")
        names = [f"br-sensor-{session_id}", f"br-sensor-{session_id}-1"]
        cited = [
            rig.call(
                "session.sensor_status",
                session_id=session_id,
                sensor=name,
                status="UNAVAILABLE",
                reason="sensor_terminated",
            )
            for name in names
        ]
        assert cited[0] != cited[1]
        written = [t for t in _statuses(rig, session_id) if t[2] == "sensor_terminated"]
        assert [t[0] for t in written] == names
    finally:
        rig.close()


@pytest.mark.parametrize(
    "sensor",
    ["br-sensor-hs-ffffffffffffffff", "pod", "br-sensor-", "x" * 300, 7],
)
def test_a_sensor_status_of_another_session_is_refused(tmp_path: Any, sensor: object) -> None:
    from tests.operator_rig import OperatorRig

    rig = OperatorRig(tmp_path)
    try:
        session_id = rig.start("observe")
        before = _statuses(rig, session_id)
        with pytest.raises(RequestRefused) as refused:
            rig.call(
                "session.sensor_status",
                session_id=session_id,
                sensor=sensor,
                status="UNAVAILABLE",
                reason="sensor_terminated",
            )
        assert refused.value.code == "bad_request"
        assert _statuses(rig, session_id) == before
    finally:
        rig.close()


def test_sensor_statuses_are_bounded_per_generation_from_the_headroom(tmp_path: Any) -> None:
    """The bound is per generation's sensor: a spent generation does not spend the next one's."""
    from bladerunner.engine.sessions import MAX_SENSOR_STATUSES
    from tests.operator_rig import OperatorRig
    from tests.test_engine_evidence_quota import _event, _record

    rig = OperatorRig(tmp_path, evidence_quota=300 * 1024)
    try:
        session_id = rig.start("observe")
        with pytest.raises(RequestRefused):
            for _ in range(100):
                _record(rig, session_id, _event(40 * 1024))

        def declare(sensor: str, reason: str) -> object:
            return rig.call(
                "session.sensor_status",
                session_id=session_id,
                sensor=sensor,
                status="DEGRADED",
                reason=reason,
            )

        first = f"br-sensor-{session_id}"
        for n in range(MAX_SENSOR_STATUSES):
            declare(first, f"code_{n}")
        with pytest.raises(RequestRefused) as refused:
            declare(first, "one_more")
        assert refused.value.code == "evidence_quota"
        declare(f"br-sensor-{session_id}-1", "code_0")  # another generation: its own headroom
        declare(f"br-sensor-{session_id}-2", "code_0")
    finally:
        rig.close()


# --- an extension's sensor needs a signed extension of the session -----------------------------


def test_an_extension_sensor_without_a_signed_extension_is_refused(tmp_path: Any) -> None:
    from bladerunner.hunt.events.windows import evidence_windows
    from tests.test_engine_sessions import controller_event

    rig = _rig(tmp_path)
    try:
        session_id = rig.start("observe")
        original = f"br-sensor-{session_id}"
        rig.call(
            "session.sensor_status",
            session_id=session_id,
            sensor=original,
            status="UNAVAILABLE",
            reason="sensor_terminated",
        )
        with pytest.raises(RequestRefused) as refused:
            rig.call("session.sensor_attached", **_attached(session_id, 1))
        assert refused.value.code == "no_signed_extension"
        _extend(rig, session_id)
        with pytest.raises(RequestRefused) as refused:  # one extension: generation 1 only
            rig.call("session.sensor_attached", **_attached(session_id, 2))
        assert refused.value.code == "no_signed_extension"
        assert _available(rig, session_id) == []
        rig.sessions.record(session_id, "netflow", "observation", controller_event())
        windows = evidence_windows(rig.root / session_id)
        assert original in windows[-1].sensors_unavailable
        rig.call("session.sensor_attached", **_attached(session_id, 1))
        assert _available(rig, session_id) == [("AVAILABLE", "attached target_container=agent")]
    finally:
        rig.close()
