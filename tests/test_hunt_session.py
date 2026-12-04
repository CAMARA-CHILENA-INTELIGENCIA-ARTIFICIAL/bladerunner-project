# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
from __future__ import annotations

import contextlib
import logging
import re
import sys
import threading
from collections.abc import Callable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from pydantic import ValidationError

from bladerunner.hunt.clock import ManualClock, SystemClock
from bladerunner.hunt.lifecycle import TRANSITIONS, Event, State
from bladerunner.hunt.session import (
    EvidenceError,
    ExtensionRejected,
    HuntSession,
    Mode,
    Scope,
    SessionInfo,
    TransitionRejected,
    Trigger,
)
from tests.hunt_fakes import FakeRecorder

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
TTL = timedelta(minutes=30)
SCOPE = Scope(namespace="agents", kind="Pod", name="suspect-0")
NON_FINAL = [s for s in State if s is not State.CLOSED]

# Shortest way into each state, in enforce mode.
PATHS: dict[State, list[Event]] = {
    State.TRIGGERED: [],
    State.PREPARING: [Event.PREPARE],
    State.OBSERVING: [Event.PREPARE, Event.SENSORS_READY],
    State.PROPOSAL: [Event.PREPARE, Event.SENSORS_READY, Event.PROPOSE],
    State.CONTAINING: [Event.PREPARE, Event.SENSORS_READY, Event.PROPOSE, Event.AUTHORIZE],
    State.VERIFYING: [
        Event.PREPARE,
        Event.SENSORS_READY,
        Event.PROPOSE,
        Event.AUTHORIZE,
        Event.ACTION_FINISHED,
    ],
    State.CLOSED: [Event.ABORT],
}


class Hunt:
    """A session in the requested state, with its clock and recorder at hand."""

    def __init__(self, state: State = State.TRIGGERED, **options: Any) -> None:
        self.clock = ManualClock(START, 1000.0)
        self.recorder = FakeRecorder()
        options = {"mode": Mode.ENFORCE, **options}
        self.session = HuntSession(
            SCOPE,
            TTL,
            opened_by="alice",
            open_recorder=lambda info: self.recorder,
            clock=self.clock,
            **options,
        )
        for event in PATHS[state]:
            self.apply(event)
        assert self.session.state is state

    def apply(self, event: Event) -> State:
        return self.session.apply(event, actor="alice")

    def extend(self, extra: timedelta = TTL) -> None:
        self.session.extend_ttl(extra, actor="alice", signature=b"sig")

    def transitions(self) -> list[tuple[object, object, object]]:
        return [(p["from"], p["event"], p["to"]) for p in self.recorder.of_type("transition")]


# --- Opening ---------------------------------------------------------------------------


def open_session(**options: Any) -> HuntSession:
    defaults: dict[str, Any] = {
        "scope": SCOPE,
        "ttl": TTL,
        "opened_by": "alice",
        "open_recorder": lambda info: FakeRecorder(),
    }
    return HuntSession(**{**defaults, **options})


def test_defaults_and_info() -> None:
    received: list[SessionInfo] = []

    def open_recorder(info: SessionInfo) -> FakeRecorder:
        received.append(info)
        return FakeRecorder()

    session = open_session(open_recorder=open_recorder, clock=ManualClock(START))
    info = session.info
    assert received == [info]
    assert (info.mode, info.trigger) == (Mode.OBSERVE, Trigger.OPERATOR)
    assert (info.scope, info.opened_by) == (SCOPE, "alice")
    assert (info.created_at, info.expires_at) == (START, START + TTL)
    assert re.fullmatch(r"hs-[0-9a-f]{16}", info.session_id)
    assert session.info.session_id != open_session().info.session_id
    assert session.expires_at == START + TTL
    assert session.manifest_sha256 is None


def test_system_clock_is_the_default() -> None:
    assert SystemClock().now().utcoffset() == timedelta(0)
    assert open_session().state is State.TRIGGERED


def test_info_cannot_be_changed() -> None:
    session = open_session()
    with pytest.raises(ValidationError):
        session.info.mode = Mode.ENFORCE  # type: ignore[misc]
    with pytest.raises(AttributeError):
        session.info = session.info  # type: ignore[misc]


@pytest.mark.parametrize("mode", [Mode.ENFORCE, "enforce"])
@pytest.mark.parametrize("trigger", [Trigger.TRIPWIRE, "tripwire"])
def test_tripwire_cannot_enforce(trigger: object, mode: object) -> None:
    with pytest.raises(ValueError, match="observe"):
        open_session(trigger=trigger, mode=mode)


def test_tripwire_can_observe() -> None:
    assert open_session(trigger=Trigger.TRIPWIRE).info.mode is Mode.OBSERVE


@pytest.mark.parametrize("ttl", [timedelta(0), timedelta(seconds=-1), timedelta.max])
def test_invalid_ttl(ttl: timedelta) -> None:
    with pytest.raises(ValueError, match="ttl"):
        open_session(ttl=ttl)


@pytest.mark.parametrize("field", ["namespace", "kind", "name"])
@pytest.mark.parametrize("value", ["*", "", "../x", "a b", "pod\n", "x" * 254])
def test_scope_rejects_invalid_names(field: str, value: str) -> None:
    with pytest.raises(ValidationError):
        Scope(**{"namespace": "agents", "kind": "Pod", "name": "suspect-0", field: value})


def test_scope_is_strict_on_case_and_allows_dotted_names() -> None:
    with pytest.raises(ValidationError):
        Scope(namespace="Agents", kind="Pod", name="suspect-0")
    assert Scope(namespace="agents", kind="Pod", name="suspect.v1").name == "suspect.v1"


def test_no_session_without_evidence() -> None:
    def broken(info: SessionInfo) -> FakeRecorder:
        raise OSError("read-only disk")

    with pytest.raises(EvidenceError):
        open_session(open_recorder=broken)


# --- Lifecycle -------------------------------------------------------------------------


@pytest.mark.parametrize("event", list(Event))
@pytest.mark.parametrize("state", list(State))
def test_every_state_and_event(state: State, event: Event) -> None:
    hunt = Hunt(state)
    before = list(hunt.recorder.events)
    transition = TRANSITIONS.get((state, event))

    if transition is None or event is Event.TTL_EXPIRED:
        with pytest.raises(TransitionRejected):
            hunt.apply(event)
        assert hunt.session.state is state
        new = hunt.recorder.events[len(before) :]
        assert [e[:2] for e in new] == (
            [] if state is State.CLOSED else [("session", "transition_rejected")]
        )
        return

    assert hunt.apply(event) is transition.target
    assert hunt.session.state is transition.target
    expected: dict[str, object] = {
        "from": state.value,
        "event": event.value,
        "to": transition.target.value,
        "actor": "alice",
        "detail": "",
    }
    if event is Event.ABORT and state in (State.CONTAINING, State.VERIFYING):
        expected["unverified_action"] = True
    assert hunt.recorder.events == [*before, ("session", "transition", expected)]
    assert hunt.recorder.sealed is (transition.target is State.CLOSED)
    assert hunt.session.manifest_sha256 == ("f" * 64 if hunt.recorder.sealed else None)


def test_plain_strings_get_no_special_treatment() -> None:
    hunt = Hunt()
    with pytest.raises(TransitionRejected):
        hunt.session.apply("ttl_expired", actor="mallory")  # type: ignore[arg-type]
    assert hunt.session.state is State.TRIGGERED


def test_observe_never_authorizes() -> None:
    hunt = Hunt(State.PROPOSAL, mode=Mode.OBSERVE)
    with pytest.raises(TransitionRejected):
        hunt.apply(Event.AUTHORIZE)
    assert hunt.session.state is State.PROPOSAL
    assert hunt.recorder.of_type("transition_rejected")


def test_second_abort_is_rejected_and_logged(caplog: pytest.LogCaptureFixture) -> None:
    hunt = Hunt(State.OBSERVING)
    hunt.apply(Event.ABORT)
    with caplog.at_level(logging.WARNING), pytest.raises(TransitionRejected):
        hunt.apply(Event.ABORT)
    assert hunt.session.state is State.CLOSED
    assert hunt.session.info.session_id in caplog.text


# --- TTL -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "state", [State.TRIGGERED, State.PREPARING, State.OBSERVING, State.PROPOSAL]
)
def test_ttl_closes_a_waiting_session_when_state_is_read(state: State) -> None:
    hunt = Hunt(state)
    hunt.clock.advance(TTL - timedelta(microseconds=1))
    assert hunt.session.state is state
    hunt.clock.advance(timedelta(seconds=1))
    assert hunt.session.state is State.CLOSED
    assert hunt.recorder.sealed
    assert hunt.transitions()[-1] == (state.value, "ttl_expired", "closed")


def test_ttl_does_not_interrupt_an_action() -> None:
    hunt = Hunt(State.CONTAINING)
    hunt.clock.advance(TTL)
    assert hunt.session.state is State.CONTAINING
    assert hunt.apply(Event.ACTION_FINISHED) is State.VERIFYING
    assert hunt.session.state is State.VERIFYING


def test_expired_and_containment_held_closes() -> None:
    hunt = Hunt(State.VERIFYING)
    hunt.clock.advance(TTL)
    assert hunt.apply(Event.CONTAINMENT_HELD) is State.CLOSED
    assert hunt.transitions()[-1] == ("verifying", "containment_held", "closed")


def test_expired_and_containment_failed_closes_in_the_same_call() -> None:
    hunt = Hunt(State.VERIFYING)
    hunt.clock.advance(TTL)
    assert hunt.apply(Event.CONTAINMENT_FAILED) is State.CLOSED
    assert hunt.recorder.sealed
    assert hunt.transitions()[-2:] == [
        ("verifying", "containment_failed", "proposal"),
        ("proposal", "ttl_expired", "closed"),
    ]


@pytest.mark.parametrize("clock_that_expires", ["wall", "mono"])
def test_either_clock_expires_the_session(clock_that_expires: str) -> None:
    hunt = Hunt(State.OBSERVING)
    if clock_that_expires == "wall":
        hunt.clock.wall += TTL
    else:
        hunt.clock.mono += TTL.total_seconds()
        hunt.clock.wall -= timedelta(days=1)
    assert hunt.session.state is State.CLOSED


def test_expiry_once_seen_survives_turning_the_wall_clock_back() -> None:
    hunt = Hunt(State.CONTAINING)
    hunt.clock.wall += TTL
    assert hunt.session.state is State.CONTAINING
    hunt.clock.wall = START
    hunt.apply(Event.ACTION_FINISHED)
    assert hunt.apply(Event.CONTAINMENT_FAILED) is State.CLOSED
    assert hunt.session.state is State.CLOSED


@pytest.mark.parametrize(
    ("operation", "error"),
    [
        (lambda h: h.apply(Event.PROPOSE), TransitionRejected),
        (lambda h: h.session.record("sensor", "exec", {}), EvidenceError),
        (lambda h: h.session.record_unavailable("sensor", "down"), EvidenceError),
        (lambda h: h.extend(), ExtensionRejected),
    ],
)
def test_every_operation_applies_the_ttl_first(
    operation: Callable[[Hunt], object], error: type[Exception]
) -> None:
    hunt = Hunt(State.OBSERVING, verify_extension=lambda *args: True)
    hunt.clock.advance(TTL)
    with pytest.raises(error):
        operation(hunt)
    assert hunt.recorder.sealed
    assert hunt.transitions()[-1] == ("observing", "ttl_expired", "closed")


# --- Extensions ------------------------------------------------------------------------


def raising_verifier(*args: object) -> bool:
    raise RuntimeError("no verifier")


@pytest.mark.parametrize(
    "options",
    [
        {},
        {"verify_extension": lambda *args: 1},
        {"verify_extension": raising_verifier},
    ],
    ids=["default", "truthy", "raises"],
)
def test_unverified_extension_is_rejected_and_recorded(options: dict[str, Any]) -> None:
    hunt = Hunt(State.OBSERVING, **options)
    with pytest.raises(ExtensionRejected):
        hunt.extend()
    assert hunt.session.expires_at == START + TTL
    assert len(hunt.recorder.of_type("extension_rejected")) == 1
    hunt.clock.advance(TTL)
    assert hunt.session.state is State.CLOSED


@pytest.mark.parametrize("extra", [timedelta(0), timedelta(seconds=-1), timedelta.max])
def test_invalid_extension(extra: timedelta) -> None:
    hunt = Hunt(verify_extension=lambda *args: True)
    with pytest.raises(ExtensionRejected):
        hunt.extend(extra)
    assert hunt.session.expires_at == START + TTL
    assert hunt.recorder.of_type("extension_rejected")


def test_verified_extension_moves_both_clocks() -> None:
    calls: list[tuple[object, ...]] = []

    def verify(*args: object) -> bool:
        calls.append(args)
        return True

    hunt = Hunt(verify_extension=verify)
    hunt.extend()
    assert calls == [(hunt.session.info, START + 2 * TTL, "alice", b"sig")]
    assert hunt.session.expires_at == START + 2 * TTL
    assert hunt.session.info.expires_at == START + TTL
    assert hunt.recorder.of_type("ttl_extended") == [
        {"actor": "alice", "expires_at": (START + 2 * TTL).isoformat()}
    ]
    hunt.clock.advance(2 * TTL - timedelta(seconds=1))
    assert hunt.session.state is State.TRIGGERED
    hunt.clock.mono += 1
    assert hunt.session.state is State.CLOSED


def test_expired_session_cannot_be_extended_during_containment() -> None:
    calls: list[object] = []
    hunt = Hunt(State.CONTAINING, verify_extension=lambda *args: calls.append(args) or True)
    hunt.clock.advance(TTL)
    with pytest.raises(ExtensionRejected):
        hunt.extend()
    assert calls == []
    assert hunt.session.state is State.CONTAINING
    assert hunt.recorder.of_type("extension_rejected")


@pytest.mark.parametrize("state", [State.OBSERVING, State.CONTAINING])
def test_session_that_expires_while_verifying_is_not_extended(state: State) -> None:
    def slow(*args: object) -> bool:
        hunt.clock.advance(TTL)
        return True

    hunt = Hunt(state, verify_extension=slow)
    with pytest.raises(ExtensionRejected):
        hunt.extend()
    assert hunt.session.expires_at == START + TTL


def test_extension_granted_meanwhile_invalidates_the_pending_one() -> None:
    def verify(info: SessionInfo, expires_at: datetime, actor: str, signature: bytes) -> bool:
        if actor == "alice":
            hunt.session.extend_ttl(timedelta(minutes=1), actor="bob", signature=b"sig")
        return True

    hunt = Hunt(verify_extension=verify)
    with pytest.raises(ExtensionRejected):
        hunt.extend()
    assert hunt.session.expires_at == START + TTL + timedelta(minutes=1)


def test_hung_verifier_cannot_block_abort() -> None:
    finished: list[bool] = []

    def verify(*args: object) -> bool:
        abort = threading.Thread(target=hunt.apply, args=(Event.ABORT,), daemon=True)
        abort.start()
        abort.join(timeout=10)
        finished.append(not abort.is_alive())
        return True

    hunt = Hunt(verify_extension=verify)
    with pytest.raises(ExtensionRejected):
        hunt.extend()
    assert finished == [True]
    assert hunt.session.state is State.CLOSED


# --- Evidence --------------------------------------------------------------------------


def test_record_returns_the_citation() -> None:
    hunt = Hunt()
    assert hunt.session.record("falco", "exec", {"cmd": "sh"}) == "events/000001"
    assert hunt.session.record_unavailable("hubble", "timeout") == "events/000002"
    assert hunt.recorder.events == [
        ("falco", "exec", {"cmd": "sh"}),
        ("hubble", "sensor_status", {"status": "UNAVAILABLE", "reason": "timeout"}),
    ]


def test_sensors_cannot_forge_session_events() -> None:
    hunt = Hunt()
    with pytest.raises(ValueError, match="reserved"):
        hunt.session.record("session", "transition", {"to": "closed"})
    with pytest.raises(ValueError, match="reserved"):
        hunt.session.record_unavailable("session", "down")
    assert hunt.recorder.events == []


@pytest.mark.parametrize(
    "operation",
    [
        lambda h: h.apply(Event.ABORT),
        lambda h: h.apply(Event.TTL_EXPIRED),
        lambda h: h.session.record("sensor", "exec", {}),
        lambda h: h.session.record_unavailable("sensor", "down"),
        lambda h: h.extend(),
    ],
    ids=["transition", "rejection", "record", "unavailable", "extension"],
)
@pytest.mark.parametrize("state", NON_FINAL)
def test_evidence_failure_closes_the_session(
    state: State, operation: Callable[[Hunt], object], caplog: pytest.LogCaptureFixture
) -> None:
    hunt = Hunt(state, verify_extension=lambda *args: True)
    hunt.recorder.fail = True
    with pytest.raises(EvidenceError):
        operation(hunt)
    assert hunt.session.state is State.CLOSED
    assert hunt.session.expires_at == START + TTL
    assert hunt.session.info.session_id in caplog.text
    hunt.recorder.fail = False
    with pytest.raises(TransitionRejected):
        hunt.apply(Event.PREPARE)


def test_seal_failure_closes_the_session(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken() -> str:
        raise OSError("disk full")

    hunt = Hunt(State.OBSERVING)
    monkeypatch.setattr(hunt.recorder, "seal", broken)
    with pytest.raises(EvidenceError):
        hunt.apply(Event.ABORT)
    assert hunt.session.state is State.CLOSED
    assert hunt.session.manifest_sha256 is None


# --- Concurrency -----------------------------------------------------------------------


def test_abort_from_a_signal_handler_is_not_undone(monkeypatch: pytest.MonkeyPatch) -> None:
    """A handler runs in the thread that holds the lock, in the middle of a transition."""
    hunt = Hunt(State.PROPOSAL)
    append = hunt.recorder.append

    def interrupted(source: str, type: str, payload: Mapping[str, object]) -> str:
        citation = append(source, type, payload)
        if payload["event"] == "authorize":
            hunt.apply(Event.ABORT)
        return citation

    monkeypatch.setattr(hunt.recorder, "append", interrupted)
    with pytest.raises(TransitionRejected):
        hunt.apply(Event.AUTHORIZE)
    assert hunt.session.state is State.CLOSED
    assert hunt.recorder.sealed


@pytest.fixture
def eager_thread_switching() -> Iterator[None]:
    previous = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    yield
    sys.setswitchinterval(previous)


@pytest.mark.usefixtures("eager_thread_switching")
def test_concurrent_authorize_and_abort_respect_the_table() -> None:
    for _ in range(50):
        hunt = Hunt(State.PROPOSAL)
        barrier = threading.Barrier(8)

        def run(event: Event, hunt: Hunt = hunt, barrier: threading.Barrier = barrier) -> None:
            barrier.wait(timeout=10)
            with contextlib.suppress(TransitionRejected):
                hunt.apply(event)

        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(run, e) for e in [Event.AUTHORIZE, Event.ABORT] * 4]
        for future in futures:
            future.result()

        current = State.TRIGGERED
        for origin, event, target in hunt.transitions():
            assert origin == current.value
            current = TRANSITIONS[(current, Event(event))].target
            assert target == current.value
        assert current is State.CLOSED
        assert hunt.session.state is State.CLOSED
