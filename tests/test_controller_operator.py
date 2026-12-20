# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The controller's operator socket (C18): it relays each command of ``bladerunner-ctl`` to the
engine as it came, opens and closes the session's sensor ingest, and decides nothing itself."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import pytest

from bladerunner.controller.ingest import SensorIngest
from bladerunner.controller.operator import OPERATOR_COMMANDS, operator_handlers
from bladerunner.controller.wire import DeadlineExceeded, RequestRefused
from bladerunner.k8s.ephemeral import Attached, AttachRefused, SensorLeft
from bladerunner.k8s.ephemeral import sensor_name as ephemeral_sensor_name
from tests.test_controller_ingest import FakeWorker

SID = "hs-0123456789abcdef"


class Engine:
    """The engine's side: what it was asked, through which sender, and what it answers."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, object]]] = []
        self.answers: dict[str, object] = {}
        self.open_ids: list[str] = []

    def sender(self, name: str) -> Any:
        def send(kind: str, args: Mapping[str, object]) -> object:
            self.calls.append((name, kind, dict(args)))
            answer = self.answers.get(kind)
            if isinstance(answer, BaseException):
                raise answer
            if answer is not None:
                return answer
            if kind == "status":
                return {"sessions": [{"session_id": i} for i in self.open_ids]}
            if kind == "session.open":
                return {"session_id": SID, "state": "preparing"}
            if kind == "session.sensors_ready":
                return {"session_id": SID, "state": "observing"}
            return {"relayed": kind}

        return send

    def kinds(self) -> list[str]:
        return [kind for _, kind, _ in self.calls]


def rig() -> tuple[Engine, SensorIngest, dict[str, Any]]:
    engine = Engine()
    ingest = SensorIngest(
        lambda kind, args: None,
        worker_factory=lambda: FakeWorker("refused"),  # type: ignore[arg-type,return-value]
    )
    handlers = operator_handlers(engine.sender("plain"), engine.sender("signed"), ingest)
    return engine, ingest, handlers


OPEN = {"namespace": "agents", "kind": "Pod", "name": "a", "ttl_s": 60, "mode": "observe"}


def test_start_opens_the_session_then_its_ingest_then_marks_the_sensors_ready() -> None:
    engine, ingest, handlers = rig()
    answer = handlers["session.open"](dict(OPEN))
    assert answer == {"session_id": SID, "state": "observing"}
    assert engine.kinds() == ["status", "session.open", "session.sensors_ready"]
    assert engine.calls[1][2] == OPEN  # as it came: the engine checks it
    assert engine.calls[2][2] == {"session_id": SID}
    assert ingest.sessions() == [SID]


def test_a_start_whose_ingest_cannot_open_is_aborted() -> None:
    engine, ingest, handlers = rig()
    ingest.open(SID)  # the same id is open already: the ingest refuses it
    engine.open_ids = [SID]
    with pytest.raises(RequestRefused, match="ingest_unavailable"):
        handlers["session.open"](dict(OPEN))
    assert engine.calls[-1] == (
        "plain",
        "session.abort",
        {"session_id": SID, "actor": "controller"},
    )


def test_a_start_closes_the_ingest_of_the_sessions_the_engine_no_longer_has() -> None:
    engine, ingest, handlers = rig()
    ingest.open("hs-aaaaaaaaaaaaaaaa")
    ingest.open("hs-bbbbbbbbbbbbbbbb")
    engine.open_ids = ["hs-bbbbbbbbbbbbbbbb"]
    handlers["session.open"](dict(OPEN))
    assert ingest.sessions() == ["hs-bbbbbbbbbbbbbbbb", SID]


def test_a_refused_start_opens_no_ingest() -> None:
    engine, ingest, handlers = rig()
    engine.answers["session.open"] = RequestRefused("open_is_observe_only")
    with pytest.raises(RequestRefused, match="open_is_observe_only"):
        handlers["session.open"]({**OPEN, "mode": "enforce"})
    assert ingest.sessions() == []


@pytest.mark.parametrize("kind", ["session.abort", "session.close"])
def test_abort_and_close_relay_and_close_the_ingest(kind: str) -> None:
    engine, ingest, handlers = rig()
    ingest.open(SID)
    args = {"session_id": SID, "actor": "alice"}
    assert handlers[kind](dict(args)) == {"relayed": kind}
    assert engine.calls == [("plain", kind, args)]
    assert ingest.sessions() == []


def test_an_abort_of_a_session_the_engine_forgot_still_closes_its_ingest() -> None:
    engine, ingest, handlers = rig()
    ingest.open(SID)
    engine.answers["session.abort"] = RequestRefused("no_session")
    with pytest.raises(RequestRefused, match="no_session"):
        handlers["session.abort"]({"session_id": SID, "actor": "alice"})
    assert ingest.sessions() == []


@pytest.mark.parametrize(
    ("kind", "sender"),
    [
        ("session.status", "plain"),
        ("session.extension_request", "plain"),
        ("session.promotion_request", "plain"),
        ("session.release_request", "plain"),
        ("proposals.list", "plain"),
        ("proposals.show", "plain"),
        ("session.extend", "signed"),
        ("session.promote", "signed"),
        ("session.release", "signed"),
        ("proposals.submit_approval", "signed"),
    ],
)
def test_the_other_commands_are_relayed_as_they_came(kind: str, sender: str) -> None:
    engine, _, handlers = rig()
    args = {"session_id": SID, "signatures": ["-----BEGIN SSH SIGNATURE-----\n"], "x": [1]}
    assert handlers[kind](dict(args)) == {"relayed": kind}
    assert engine.calls == [(sender, kind, args)]


@pytest.mark.parametrize("error", [DeadlineExceeded("late"), ConnectionRefusedError("down")])
def test_an_unreachable_engine_is_a_code(error: BaseException) -> None:
    engine, _, handlers = rig()
    engine.answers["session.status"] = error
    with pytest.raises(RequestRefused, match="engine_unreachable"):
        handlers["session.status"]({"session_id": SID})


def test_a_start_with_an_unreadable_session_id_is_refused() -> None:
    engine, ingest, handlers = rig()
    engine.answers["session.open"] = {"session_id": "../x"}
    with pytest.raises(RequestRefused, match="engine_unreachable"):
        handlers["session.open"](dict(OPEN))
    assert ingest.sessions() == []


def test_the_operator_commands_are_these_and_none_decides_or_executes() -> None:
    _, _, handlers = rig()
    assert set(handlers) == set(OPERATOR_COMMANDS)
    assert set(OPERATOR_COMMANDS) == {
        "session.open",
        "session.status",
        "session.abort",
        "session.close",
        "session.extension_request",
        "session.extend",
        "session.promotion_request",
        "session.promote",
        "session.release_request",
        "session.release",
        "proposals.list",
        "proposals.show",
        "proposals.submit_approval",
    }


def test_the_controller_process_serves_them_next_to_ping_and_status(tmp_path: Any) -> None:
    from bladerunner.controller.controller_process import build_controller
    from tests.k8s_fakes import SpyClient
    from tests.test_controller_processes import _controller_settings

    runtime = build_controller(
        _controller_settings(tmp_path), env={}, client_factory=lambda env: SpyClient()
    )
    assert set(runtime.handlers) == {"ping", "status", *OPERATOR_COMMANDS}
    with pytest.raises(RequestRefused, match="engine_unreachable"):
        runtime.handlers["session.status"]({"session_id": SID})


def test_a_close_the_engine_refuses_keeps_the_ingest() -> None:
    engine, ingest, handlers = rig()
    ingest.open(SID)
    engine.answers["session.close"] = RequestRefused("not_closable")
    with pytest.raises(RequestRefused, match="not_closable"):
        handlers["session.close"]({"session_id": SID, "actor": "alice"})
    assert ingest.sessions() == [SID]


def test_a_status_out_of_shape_is_an_unreachable_engine() -> None:
    engine, _, handlers = rig()
    engine.answers["status"] = {"sessions": "all"}
    with pytest.raises(RequestRefused, match="engine_unreachable"):
        handlers["session.open"](dict(OPEN))
    assert engine.kinds() == ["status"]


def test_an_ingest_failure_is_refused_even_if_the_abort_is() -> None:
    engine, ingest, handlers = rig()
    ingest.open(SID)
    engine.open_ids = [SID]
    engine.answers["session.abort"] = RequestRefused("no_session")
    with pytest.raises(RequestRefused, match="ingest_unavailable"):
        handlers["session.open"](dict(OPEN))


def test_a_close_without_a_session_id_is_relayed_and_closes_nothing() -> None:
    engine, ingest, handlers = rig()
    ingest.open(SID)
    assert handlers["session.abort"]({"session_id": 7}) == {"relayed": "session.abort"}
    engine.answers["session.close"] = RequestRefused("no_session")
    with pytest.raises(RequestRefused, match="no_session"):
        handlers["session.close"]({})
    assert ingest.sessions() == [SID]


# --- a start that fails partway leaves nothing half open ------------------------------------


@pytest.mark.parametrize(
    "error", [RequestRefused("bad_state"), DeadlineExceeded("late"), OSError("gone")]
)
def test_a_start_whose_sensors_are_not_marked_ready_is_rolled_back(error: BaseException) -> None:
    engine, ingest, handlers = rig()
    engine.answers["session.sensors_ready"] = error
    with pytest.raises(RequestRefused, match="not_started"):
        handlers["session.open"](dict(OPEN))
    assert engine.calls[-1] == (
        "plain",
        "session.abort",
        {"session_id": SID, "actor": "controller"},
    )
    assert ingest.sessions() == []


def test_a_rollback_whose_abort_is_refused_still_closes_the_ingest() -> None:
    engine, ingest, handlers = rig()
    engine.answers["session.sensors_ready"] = RequestRefused("bad_state")
    engine.answers["session.abort"] = DeadlineExceeded("late")
    with pytest.raises(RequestRefused, match="not_started"):
        handlers["session.open"](dict(OPEN))
    assert ingest.sessions() == []


def test_the_ctl_waits_for_every_step_of_a_start_and_its_rollback() -> None:
    """status, open, sensors_ready and the rollback's abort: four engine calls of at most
    ``DEFAULT_DEADLINE_S`` each, plus a margin; the operator never sees "unreachable" for a start
    the controller is still finishing."""
    from bladerunner.controller import ctl
    from bladerunner.controller.wire import DEFAULT_DEADLINE_S

    assert ctl.START_DEADLINE_S >= 4 * DEFAULT_DEADLINE_S + 5


# --- TASK-014 E7: the session's pod sensor is attached at the open and stops with the session -----


POD_UID = "1f2e3d4c-0000-4000-8000-000000000001"


class FakeSensors:
    """The controller's pod sensors (``controller.sensors.PodSensors``): what it was asked."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, object]] = []
        self.refuse: BaseException | None = None
        self.refuse_start: BaseException | None = None
        self.refuse_extend: BaseException | None = None
        self.open: list[str] = []
        self.current = 0  # the generation of the sensor last tried

    def generation(self, session_id: str) -> int:
        return self.current

    def attach(self, opened: Mapping[str, object]) -> Attached | None:
        self.calls.append(("attach", dict(opened)))
        if self.refuse is not None:
            raise self.refuse
        return Attached("agent", POD_UID, {"app": "agent"})

    def start(self, session_id: str) -> None:
        self.calls.append(("start", session_id))
        if self.refuse_start is not None:
            raise self.refuse_start
        self.open.append(session_id)

    def stop(self, session_id: str) -> None:
        self.calls.append(("stop", session_id))
        if session_id in self.open:
            self.open.remove(session_id)

    def extend(self, session_id: str, expires_at: object) -> None:
        self.calls.append(("extend", (session_id, expires_at)))
        if self.refuse_extend is not None:
            raise self.refuse_extend

    def sessions(self) -> list[str]:
        return list(self.open)


def sensor_rig() -> tuple[Engine, SensorIngest, FakeSensors, dict[str, Any]]:
    engine = Engine()
    ingest = SensorIngest(
        lambda kind, args: None,
        worker_factory=lambda: FakeWorker("refused"),  # type: ignore[arg-type,return-value]
    )
    sensors = FakeSensors()
    handlers = operator_handlers(
        engine.sender("plain"), engine.sender("signed"), ingest, sensors=sensors
    )
    return engine, ingest, sensors, handlers


OPENED = {
    "session_id": SID,
    "state": "preparing",
    "scope": {"cluster": "c", "namespace": "agents", "kind": "Pod", "name": "a"},
    "expires_at": "2026-12-12T10:00:00+00:00",
}


def test_a_start_attaches_the_sensor_before_the_sensors_are_ready_and_reads_after() -> None:
    engine, ingest, sensors, handlers = sensor_rig()
    engine.answers["session.open"] = OPENED
    order: list[str] = []
    real_send = engine.sender("plain")

    def send(kind: str, args: Mapping[str, object]) -> object:
        order.append(kind)
        return real_send(kind, args)

    handlers = operator_handlers(send, engine.sender("signed"), ingest, sensors=sensors)
    sensors_attach = sensors.attach

    def attach(opened: Mapping[str, object]) -> None:
        order.append("attach")
        assert ingest.sessions() == [SID]  # the ingest is open before anything is read
        sensors_attach(opened)

    sensors.attach = attach  # type: ignore[method-assign]
    handlers["session.open"](dict(OPEN))
    assert order == ["status", "session.open", "attach", "session.sensors_ready"]
    assert sensors.calls == [("attach", OPENED), ("start", SID)]


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (AttachRefused("target_runs_as_sensor_uid"), "target_runs_as_sensor_uid"),
        (RuntimeError("anything else"), "sensor_not_attached"),
    ],
)  # fmt: skip
def test_a_start_whose_sensor_is_not_attached_is_rolled_back(
    error: BaseException, code: str
) -> None:
    engine, ingest, sensors, handlers = sensor_rig()
    engine.answers["session.open"] = OPENED
    sensors.refuse = error
    with pytest.raises(RequestRefused) as refused:
        handlers["session.open"](dict(OPEN))
    assert refused.value.code == code
    assert "session.sensors_ready" not in engine.kinds()
    assert engine.calls[-1] == (
        "plain",
        "session.abort",
        {"session_id": SID, "actor": "controller"},
    )
    assert ingest.sessions() == []
    assert ("start", SID) not in sensors.calls


def test_a_start_whose_sensors_are_not_marked_ready_stops_the_sensor() -> None:
    engine, _ingest, sensors, handlers = sensor_rig()
    engine.answers["session.open"] = OPENED
    engine.answers["session.sensors_ready"] = RequestRefused("bad_state")
    with pytest.raises(RequestRefused, match="not_started"):
        handlers["session.open"](dict(OPEN))
    assert sensors.calls == [("attach", OPENED), ("stop", SID)]


@pytest.mark.parametrize("kind", ["session.abort", "session.close"])
def test_abort_and_close_stop_the_sensor(kind: str) -> None:
    engine, _ingest, sensors, handlers = sensor_rig()
    handlers[kind]({"session_id": SID, "actor": "alice"})
    assert sensors.calls == [("stop", SID)]
    engine.answers[kind] = RequestRefused("no_session")
    with pytest.raises(RequestRefused):
        handlers[kind]({"session_id": SID, "actor": "alice"})
    assert sensors.calls == [("stop", SID)] * 2


def test_a_start_stops_the_sensors_of_the_sessions_the_engine_no_longer_has() -> None:
    engine, _ingest, sensors, handlers = sensor_rig()
    sensors.open = ["hs-aaaaaaaaaaaaaaaa", "hs-bbbbbbbbbbbbbbbb"]
    engine.open_ids = ["hs-bbbbbbbbbbbbbbbb"]
    engine.answers["session.open"] = OPENED
    handlers["session.open"](dict(OPEN))
    assert sensors.calls[0] == ("stop", "hs-aaaaaaaaaaaaaaaa")
    assert sensors.sessions() == ["hs-bbbbbbbbbbbbbbbb", SID]


def test_an_accepted_extension_moves_the_sensors_expiry_and_a_refused_one_does_not() -> None:
    engine, _ingest, sensors, handlers = sensor_rig()
    args = {
        "session_id": SID,
        "actor": "alice",
        "extra_s": 600,
        "request": "r",
        "signatures": ["s"],
    }
    engine.answers["session.extend"] = {"expires_at": "2026-12-12T11:00:00+00:00"}
    assert handlers["session.extend"](dict(args)) == {"expires_at": "2026-12-12T11:00:00+00:00"}
    assert engine.calls == [("signed", "session.extend", args)]
    assert sensors.calls == [("extend", (SID, "2026-12-12T11:00:00+00:00"))]
    engine.answers["session.extend"] = RequestRefused("extension_rejected")
    with pytest.raises(RequestRefused, match="extension_rejected"):
        handlers["session.extend"](dict(args))
    engine.answers["session.extend"] = {"odd": True}
    handlers["session.extend"](dict(args))
    assert len(sensors.calls) == 1


def test_the_ctl_waits_for_the_sensor_attach_too() -> None:
    """The ctl's start deadline covers the controller's worst case, part by part,
    so a start it reports as refused or timed out is never completed silently."""
    from bladerunner.controller import ctl, operator
    from bladerunner.controller.wire import DEFAULT_DEADLINE_S
    from bladerunner.k8s.client import DEFAULT_TIMEOUT_S
    from bladerunner.k8s.ephemeral import ATTACH_WAIT_S

    worst = (
        operator.OPEN_LOCK_WAIT_S  # behind another open
        + DEFAULT_DEADLINE_S  # the engine's status (forget_closed)
        + operator.MAX_LOST_PER_OPEN * 2 * DEFAULT_DEADLINE_S  # reader_lost: declare, abort
        + 3 * DEFAULT_DEADLINE_S  # open, sensors ready, and a roll back's abort
        + 2 * DEFAULT_TIMEOUT_S  # the attach reads the pod and its namespace
        + ATTACH_WAIT_S  # the grant's wait
        + 2 * DEFAULT_TIMEOUT_S  # its last patch, and the read that confirms a lost answer
    )
    assert ctl.START_DEADLINE_S >= worst + 10


# --------------------------------------------------------------------------------------------------


def declaring_rig() -> tuple[Engine, FakeSensors, dict[str, Any], list[tuple[str, object]]]:
    """A rig whose ingest's sends (the sensor statuses) are kept."""
    engine, sensors, declared = Engine(), FakeSensors(), []

    def ingest_send(kind: str, args: Mapping[str, object]) -> object:
        declared.append((kind, dict(args)))
        return {"citation": "events/000001"}

    ingest = SensorIngest(
        ingest_send,
        worker_factory=lambda: FakeWorker("refused"),  # type: ignore[arg-type,return-value]
    )
    handlers = operator_handlers(
        engine.sender("plain"), engine.sender("signed"), ingest, sensors=sensors
    )
    engine.answers["session.open"] = OPENED
    return engine, sensors, handlers, declared


def _left(code: str, generation: int = 0) -> tuple[str, object]:
    sensor = f"br-sensor-{SID}" + (f"-{generation}" if generation else "")
    status = {"session_id": SID, "sensor": sensor, "status": "UNAVAILABLE", "reason": code}
    return ("session.sensor_status", status)


def test_the_sensors_ready_names_the_sensor_its_target_container_and_the_pods_uid() -> None:
    engine, _sensors, handlers, _ = declaring_rig()
    handlers["session.open"](dict(OPEN))
    (ready,) = [args for _, kind, args in engine.calls if kind == "session.sensors_ready"]
    assert ready == {
        "session_id": SID,
        "sensor": f"br-sensor-{SID}",
        "target_container": "agent",
        "pod_uid": POD_UID,
        "labels": {"app": "agent"},  # by which the engine's detectors choose a pattern
    }


def test_a_start_whose_reading_does_not_start_is_rolled_back() -> None:
    """A session is never left observing with nobody reading its sensor."""
    engine, sensors, handlers, declared = declaring_rig()
    sensors.refuse_start = RuntimeError("can't start new thread")
    with pytest.raises(RequestRefused, match="not_started"):
        handlers["session.open"](dict(OPEN))
    assert ("stop", SID) in sensors.calls
    assert engine.calls[-1] == (
        "plain",
        "session.abort",
        {"session_id": SID, "actor": "controller"},
    )
    assert declared == [_left("sensor_left_attached")]


def test_a_start_not_marked_ready_records_the_sensor_it_leaves() -> None:
    """A rolled-back session whose sensor runs on says so in its evidence."""
    engine, _sensors, handlers, declared = declaring_rig()
    engine.answers["session.sensors_ready"] = RequestRefused("bad_state")
    with pytest.raises(RequestRefused, match="not_started"):
        handlers["session.open"](dict(OPEN))
    assert declared == [_left("sensor_left_attached")]


def test_an_attach_not_confirmed_is_recorded_before_the_roll_back() -> None:
    engine, sensors, handlers, declared = declaring_rig()
    sensors.refuse = AttachRefused("attach_unconfirmed")
    with pytest.raises(RequestRefused, match="attach_unconfirmed"):
        handlers["session.open"](dict(OPEN))
    assert declared == [_left("sensor_unconfirmed")]
    assert engine.kinds()[-1] == "session.abort"


def _sensor_left() -> SensorLeft:
    attached = Attached("agent", POD_UID)
    return SensorLeft("sensor_left_attached", "target_identity_unknown", attached, [], {}, True)


def test_an_open_whose_target_exits_after_the_patch_records_the_sensor_it_leaves(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Security review C-I2: the sensor runs on in the pod and blocks the next hunt. The evidence
    and the answer say so, and the controller's log says why."""
    engine, sensors, handlers, declared = declaring_rig()
    sensors.refuse = _sensor_left()
    with caplog.at_level("ERROR"), pytest.raises(RequestRefused, match="sensor_left_attached"):
        handlers["session.open"](dict(OPEN))
    assert declared == [_left("sensor_left_attached")]
    assert engine.kinds()[-1] == "session.abort"
    assert "target_identity_unknown" in caplog.text


def test_a_sensor_left_after_a_racing_close_is_logged_with_its_pod(
    caplog: pytest.LogCaptureFixture,
) -> None:
    engine, ingest, sensors, handlers = sensor_rig()
    engine.answers["session.open"] = OPENED
    sensors.refuse = _sensor_left()

    def refused(session_id: str, sensor: str, status: str, reason: str) -> None:
        raise RequestRefused("no_session")

    ingest.status = refused  # type: ignore[method-assign]
    with caplog.at_level("ERROR"), pytest.raises(RequestRefused, match="sensor_left_attached"):
        handlers["session.open"](dict(OPEN))
    assert ephemeral_sensor_name(SID) in caplog.text
    assert "agents/a" in caplog.text and "not on its record" in caplog.text


def test_a_refused_attach_records_nothing_about_a_sensor() -> None:
    _engine, sensors, handlers, declared = declaring_rig()
    sensors.refuse = AttachRefused("attach_invalid")
    with pytest.raises(RequestRefused, match="attach_invalid"):
        handlers["session.open"](dict(OPEN))
    assert declared == []


# --- --------------------------------------------------------------


def test_an_accepted_extension_whose_sensor_cannot_follow_is_declared_and_answered() -> None:
    engine, sensors, handlers, declared = declaring_rig()
    accepted = {"expires_at": "2026-12-12T11:00:00+00:00", "state": "observing"}
    engine.answers["session.extend"] = accepted
    sensors.refuse_extend = RuntimeError("can't start new thread")
    args = {
        "session_id": SID,
        "actor": "alice",
        "extra_s": 600,
        "request": "r",
        "signatures": ["s"],
    }
    answer = handlers["session.extend"](dict(args))
    # the extension stands: the answer is the engine's, plus what happened to the sensor
    assert answer == {**accepted, "sensor": "extension_sensor_not_attached"}
    assert declared == [_left("extension_sensor_not_attached")]


def test_an_extension_sensor_that_is_not_attached_is_declared_for_the_current_generation() -> None:
    engine, sensors, handlers, declared = declaring_rig()
    sensors.refuse_extend = RuntimeError("can't start new thread")
    sensors.current = 2
    args = {
        "session_id": SID,
        "actor": "alice",
        "extra_s": 600,
        "request": "r",
        "signatures": ["s"],
    }
    engine.answers["session.extend"] = {"expires_at": 1234.0}
    handlers["session.extend"](dict(args))
    assert declared == [_left("extension_sensor_not_attached", 2)]


# --- a session nobody reads is not left open --------------------------------------


def test_an_open_session_with_no_reader_is_declared_reader_lost_and_aborted() -> None:
    """After a controller restart the engine still holds the session, but no
    one reads its sensor: it is declared UNAVAILABLE reader_lost and aborted at the next open."""
    engine, ingest, sensors, handlers = sensor_rig()
    engine.answers["session.open"] = OPENED
    lost, read = "hs-aaaaaaaaaaaaaaaa", "hs-bbbbbbbbbbbbbbbb"
    sensors.open.append(read)
    engine.open_ids = [lost, read]
    statuses: list[tuple[str, str, str]] = []
    ingest.status = lambda s, sn, st, r: statuses.append((s, st, r))  # type: ignore[method-assign]
    handlers["session.open"](dict(OPEN))
    assert statuses == [(lost, "UNAVAILABLE", "reader_lost")]
    aborts = [args for _, kind, args in engine.calls if kind == "session.abort"]
    assert aborts == [{"session_id": lost, "actor": "controller"}]
    assert engine.kinds().index("session.abort") < engine.kinds().index("session.open")


def test_the_reader_check_runs_alone_at_the_controllers_start() -> None:
    from bladerunner.controller.operator import operator_service

    engine = Engine()
    ingest = SensorIngest(
        lambda kind, args: None,
        worker_factory=lambda: FakeWorker("refused"),  # type: ignore[arg-type,return-value]
    )
    statuses: list[tuple[str, str, str]] = []
    ingest.status = lambda s, sn, st, r: statuses.append((s, st, r))  # type: ignore[method-assign]
    engine.open_ids = [SID]
    handlers, forget_lost = operator_service(
        engine.sender("plain"), engine.sender("signed"), ingest, sensors=FakeSensors()
    )
    assert set(handlers) == set(OPERATOR_COMMANDS)
    forget_lost()
    assert statuses == [(SID, "UNAVAILABLE", "reader_lost")]
    assert engine.kinds() == ["status", "session.abort"]


def test_with_no_pod_sensors_no_session_is_reader_lost() -> None:
    engine, _, handlers = rig()  # the relay alone: nothing reads, nothing is lost
    engine.open_ids = ["hs-aaaaaaaaaaaaaaaa"]
    handlers["session.open"](dict(OPEN))
    assert "session.abort" not in engine.kinds()


def test_the_start_check_is_tried_again_until_the_engine_answers() -> None:
    from bladerunner.controller.controller_process import READER_CHECK_S, check_readers

    tries: list[int] = []

    def forget_lost() -> None:
        tries.append(1)
        if len(tries) < 3:
            raise RequestRefused("engine_unreachable")

    pauses: list[float] = []
    assert check_readers(forget_lost, pause=pauses.append) is True
    assert len(tries) == 3 and len(pauses) == 2

    def never() -> None:
        raise RequestRefused("engine_unreachable")

    waited: list[float] = []
    assert check_readers(never, pause=waited.append) is False
    assert 0 < sum(waited) <= READER_CHECK_S


def test_the_controller_runtime_checks_the_readers_at_its_start(tmp_path: Any) -> None:
    from bladerunner.controller.controller_process import build_controller
    from tests.k8s_fakes import SpyClient
    from tests.test_controller_processes import _controller_settings

    runtime = build_controller(
        _controller_settings(tmp_path), env={}, client_factory=lambda env: SpyClient()
    )
    assert callable(runtime.forget_lost)


def test_a_sensor_attached_after_a_racing_close_is_logged_with_its_pod(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A close lands while the open attaches; the engine has closed the
    session, so sensor_left_attached cannot go on its record: the controller's log names the
    session, the sensor and the pod instead (declared in docs/deployment.md)."""
    engine, ingest, _, handlers = sensor_rig()
    engine.answers["session.open"] = OPENED
    engine.answers["session.sensors_ready"] = RequestRefused("no_session")

    def refused(session_id: str, sensor: str, status: str, reason: str) -> None:
        raise RequestRefused("no_session")

    ingest.status = refused  # type: ignore[method-assign]
    with caplog.at_level("ERROR"), pytest.raises(RequestRefused, match="not_started"):
        handlers["session.open"](dict(OPEN))
    logged = " ".join(r.getMessage() for r in caplog.records)
    assert ephemeral_sensor_name(SID) in logged
    assert "agents/a" in logged and "not on its record" in logged


# --- round 2, M6 and M7: a bounded start, and a start check that is tried again -------------------


def test_an_open_behind_another_one_is_refused_after_a_bounded_wait(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import threading

    from bladerunner.controller import operator

    monkeypatch.setattr(operator, "OPEN_LOCK_WAIT_S", 0.2)
    engine, _, _, handlers = sensor_rig()
    engine.answers["session.open"] = OPENED
    entered, release = threading.Event(), threading.Event()
    plain = engine.sender("plain")

    def slow(kind: str, args: Mapping[str, object]) -> object:
        if kind == "session.open":
            entered.set()
            release.wait(5)
        return plain(kind, args)

    slow_handlers = operator_handlers(
        slow,
        engine.sender("signed"),
        SensorIngest(
            lambda kind, args: None,
            worker_factory=lambda: FakeWorker("refused"),  # type: ignore[arg-type,return-value]
        ),
        sensors=FakeSensors(),
    )
    first = threading.Thread(target=lambda: slow_handlers["session.open"](dict(OPEN)))
    first.start()
    try:
        assert entered.wait(5)
        with pytest.raises(RequestRefused, match="open_in_progress"):
            slow_handlers["session.open"](dict(OPEN))
    finally:
        release.set()
        first.join(5)
    assert handlers  # the rig's own handlers are untouched


def test_an_open_aborts_a_bounded_number_of_lost_sessions() -> None:
    from bladerunner.controller import operator

    engine, ingest, _, handlers = sensor_rig()
    engine.answers["session.open"] = OPENED
    lost = [f"hs-{n:016x}" for n in range(1, 5)]
    engine.open_ids = list(lost)
    ingest.status = lambda s, sn, st, r: None  # type: ignore[method-assign]
    handlers["session.open"](dict(OPEN))
    aborted = [a["session_id"] for _, k, a in engine.calls if k == "session.abort"]
    assert aborted == lost[: operator.MAX_LOST_PER_OPEN]


def test_the_start_check_aborts_every_lost_session_and_fails_when_an_abort_fails() -> None:
    """An abort the engine does not take leaves the session unread; the start
    check raises, so ``check_readers`` tries it again."""
    from bladerunner.controller.operator import operator_service

    engine = Engine()
    ingest = SensorIngest(
        lambda kind, args: None,
        worker_factory=lambda: FakeWorker("refused"),  # type: ignore[arg-type,return-value]
    )
    ingest.status = lambda s, sn, st, r: None  # type: ignore[method-assign]
    lost = [f"hs-{n:016x}" for n in range(1, 5)]
    engine.open_ids = list(lost)
    _, forget_lost = operator_service(
        engine.sender("plain"), engine.sender("signed"), ingest, sensors=FakeSensors()
    )
    forget_lost()
    assert [a["session_id"] for _, k, a in engine.calls if k == "session.abort"] == lost
    engine.calls.clear()
    engine.answers["session.abort"] = RequestRefused("busy")
    with pytest.raises(RequestRefused, match="engine_unreachable"):
        forget_lost()


def test_a_start_the_ctl_gave_up_on_points_at_hunt_status() -> None:
    """If the ctl's deadline passes, the open may still complete in the
    controller; the operator is told where to find it, never only 'unreachable'."""
    import io
    import socket
    from contextlib import redirect_stderr, redirect_stdout

    from bladerunner.controller import ctl

    def hang() -> socket.socket:
        raise TimeoutError("timed out")

    err = io.StringIO()
    with redirect_stderr(err), redirect_stdout(io.StringIO()):
        code = ctl.main(
            ["hunt", "start", "--namespace", "agents", "--name", "a", "--actor", "x"],
            connect=hang,
        )
    assert code == 1
    assert "bladerunner-ctl hunt status" in err.getvalue()
