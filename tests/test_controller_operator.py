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
    engine.answers["session.open"] = RequestRefused("enforce_needs_policy")
    with pytest.raises(RequestRefused, match="enforce_needs_policy"):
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
        ("proposals.list", "plain"),
        ("proposals.show", "plain"),
        ("session.extend", "signed"),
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
