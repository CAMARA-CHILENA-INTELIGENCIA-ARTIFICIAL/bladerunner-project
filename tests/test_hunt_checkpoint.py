# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Checkpoints and the current proposal of a hunt session.

A checkpoint records the evidence shown to a human so far, so that what the human signs can later
be checked against it.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from bladerunner.hunt import session as session_module
from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.evidence import EvidenceStore
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.proposals import ProposalDraft, ProposalRecord, TargetRef
from bladerunner.hunt.session import (
    Checkpoint,
    EvidenceError,
    HuntSession,
    Mode,
    Scope,
    TransitionRejected,
)
from tests.hunt_fakes import TEST_POLICY, EngineDriver, FakeRecorder, open_proposal

START = datetime(2026, 1, 1, 12, 30, 45, 123456, tzinfo=timezone.utc)
TTL = timedelta(minutes=30)
SCOPE = Scope(namespace="agents", kind="Pod", name="suspect-0")
NON_FINAL = [s for s in State if s is not State.CLOSED]
TARGET = TargetRef(
    cluster="local",
    namespace="agents",
    kind="Pod",
    name="suspect-0",
    uid="0f6c2b1e-1111-4a2b-9c3d-0123456789ab",
)
DRAFT = ProposalDraft(
    action="isolate_network",
    rung=1,
    target=TARGET,
    evidence_refs=("events/000001",),
    skip_from_rung=None,
    justification_sha256=None,
)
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
HEX32 = re.compile(r"[0-9a-f]{32}")


class Hunt:
    def __init__(self, state: State = State.TRIGGERED, recorder: Any = None) -> None:
        self.clock = ManualClock(START, 1000.25)
        self.recorder = FakeRecorder() if recorder is None else recorder
        self.session = HuntSession(
            SCOPE,
            TTL,
            opened_by="alice",
            open_recorder=lambda info: self.recorder,
            clock=self.clock,
            mode=Mode.ENFORCE,
            policy=TEST_POLICY,
        )
        self.engine = EngineDriver(self.session, actor="alice")
        for event in PATHS[state]:
            self.engine.apply(event, actor="alice")
        assert self.session.state is state

    def open(self, draft: Any = DRAFT) -> ProposalRecord:
        return open_proposal(self.session, draft, actor="engine")

    def checkpoint(self, proposal_id: Any = None) -> Checkpoint:
        return self.session.checkpoint(actor="alice", proposal_id=proposal_id)


def record_of(draft: ProposalDraft, proposal_id: str) -> ProposalRecord:
    return ProposalRecord(proposal_id=proposal_id, **dict(draft))


# --- The current proposal ----------------------------------------------------------------


def test_a_draft_is_a_proposal_without_its_id() -> None:
    assert set(ProposalDraft.model_fields) == set(ProposalRecord.model_fields) - {"proposal_id"}
    with pytest.raises(ValidationError):
        ProposalDraft(proposal_id="pr-1", **dict(DRAFT))  # type: ignore[call-arg]
    assert not isinstance(record_of(DRAFT, "pr-1"), ProposalDraft)


def test_a_session_starts_without_a_proposal() -> None:
    assert Hunt(State.OBSERVING).session.current_proposal is None
    # ``propose`` only goes through ``open_proposal``: every proposal state has its proposal.
    assert Hunt(State.PROPOSAL).session.current_proposal is not None


def test_opening_a_proposal_records_it_then_proposes() -> None:
    hunt = Hunt(State.OBSERVING)
    seen: list[State] = []
    hunt.recorder.on_write = lambda operation: seen.append(hunt.session.state)
    record = hunt.open()
    assert record == record_of(DRAFT, "pr-1")
    assert hunt.session.current_proposal == record
    assert hunt.session.state is State.PROPOSAL
    # The proposal and the transition are both written before the state changes.
    assert seen == [State.OBSERVING, State.OBSERVING]
    assert hunt.recorder.events[-2:] == [
        (
            "session",
            "proposal_opened",
            {
                "actor": "engine",
                **record.model_dump(mode="json"),
                "corroborations": [],
                "skip_justification": None,
            },
        ),
        (
            "session",
            "transition",
            {
                "from": "observing",
                "event": "propose",
                "to": "proposal",
                "actor": "engine",
                "detail": "pr-1",
            },
        ),
    ]


@pytest.mark.parametrize("state", [s for s in State if s is not State.OBSERVING])
def test_a_proposal_is_only_opened_while_observing(state: State) -> None:
    hunt = Hunt(state)
    before = len(hunt.recorder.events)
    current = hunt.session.current_proposal
    opened = hunt.recorder.of_type("proposal_opened")
    with pytest.raises(TransitionRejected, match="proposal"):
        hunt.open()
    assert hunt.session.state is state
    assert hunt.session.current_proposal == current
    assert hunt.recorder.of_type("proposal_opened") == opened
    if state is not State.CLOSED:
        assert hunt.recorder.events[before:] == [
            (
                "session",
                "transition_rejected",
                {
                    "reason": f"a proposal cannot be opened in {state.value}",
                    "actor": "engine",
                    "detail": "",
                },
            )
        ]


@pytest.mark.parametrize("draft", [record_of(DRAFT, "pr-7"), dict(DRAFT), None])
def test_only_a_draft_opens_a_proposal(draft: Any) -> None:
    hunt = Hunt(State.OBSERVING)
    with pytest.raises(TypeError, match="ProposalDraft"):
        hunt.open(draft)
    assert hunt.session.state is State.OBSERVING
    assert hunt.recorder.of_type("proposal_opened") == []


def test_a_blank_actor_cannot_open_a_proposal() -> None:
    hunt = Hunt(State.OBSERVING)
    with pytest.raises(ValueError, match="actor"):
        open_proposal(hunt.session, DRAFT, actor=" ")
    assert hunt.session.state is State.OBSERVING


def test_a_rejected_proposal_is_cleared_and_its_id_never_reused() -> None:
    hunt = Hunt(State.OBSERVING)
    assert hunt.open().proposal_id == "pr-1"
    hunt.session.apply(Event.REJECT, actor="alice")
    assert hunt.session.current_proposal is None
    assert hunt.open().proposal_id == "pr-2"
    assert hunt.session.current_proposal == record_of(DRAFT, "pr-2")


def test_a_failed_containment_keeps_the_proposal() -> None:
    hunt = Hunt(State.OBSERVING)
    record = hunt.open()
    for event in (Event.AUTHORIZE, Event.ACTION_FINISHED, Event.CONTAINMENT_FAILED):
        hunt.engine.apply(event)
        assert hunt.session.current_proposal == record
    assert hunt.session.state is State.PROPOSAL


@pytest.mark.parametrize("failing_write", [1, 2])
def test_a_proposal_that_cannot_be_written_closes_the_session(failing_write: int) -> None:
    hunt = Hunt(State.OBSERVING)
    writes: list[str] = []

    def on_write(operation: str) -> None:
        writes.append(operation)
        if len(writes) == failing_write:
            raise OSError("disk full")

    hunt.recorder.on_write = on_write
    with pytest.raises(EvidenceError):
        hunt.open()
    assert hunt.session.state is State.CLOSED
    assert hunt.session.current_proposal is None


def test_a_closed_session_has_no_current_proposal() -> None:
    hunt = Hunt(State.OBSERVING)
    record = hunt.open()
    assert hunt.session.current_proposal == record
    hunt.session.apply(Event.ABORT, actor="bob")
    assert hunt.session.state is State.CLOSED
    assert hunt.session.current_proposal is None


def test_a_proposal_does_not_survive_any_way_back_to_observing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from bladerunner.hunt.lifecycle import TRANSITIONS, Transition

    extra = {(State.PROPOSAL, Event.SENSORS_READY): Transition(State.OBSERVING)}
    monkeypatch.setattr(session_module, "TRANSITIONS", {**TRANSITIONS, **extra})
    hunt = Hunt(State.OBSERVING)
    hunt.open()
    assert hunt.session.current_proposal is not None
    hunt.session.apply(Event.SENSORS_READY, actor="alice")  # hand-built way back
    assert hunt.session.state is State.OBSERVING
    assert hunt.session.current_proposal is None
    assert hunt.session._proposal is None


def test_no_current_proposal_while_an_abort_is_in_flight() -> None:
    hunt = Hunt(State.OBSERVING)
    record = hunt.open()
    seen: list[ProposalRecord | None] = []

    def handler(operation: str) -> None:
        hunt.recorder.on_write = lambda operation: None
        hunt.session.apply(Event.ABORT, actor="bob")  # registered, applied after this write
        seen.append(hunt.session.current_proposal)

    assert hunt.session.current_proposal == record
    hunt.recorder.on_write = handler
    with pytest.raises(TransitionRejected, match="closed"):
        hunt.checkpoint(record.proposal_id)
    assert seen == [None]
    assert hunt.session.state is State.CLOSED
    assert hunt.session.current_proposal is None


def test_an_abort_while_a_proposal_is_opened_wins() -> None:
    hunt = Hunt(State.OBSERVING)

    def handler(operation: str) -> None:
        hunt.recorder.on_write = lambda operation: None
        hunt.session.apply(Event.ABORT, actor="bob")

    hunt.recorder.on_write = handler
    with pytest.raises(TransitionRejected, match="closed"):
        hunt.open()
    assert hunt.session.state is State.CLOSED


def test_an_expired_session_opens_no_proposal() -> None:
    hunt = Hunt(State.OBSERVING)
    hunt.clock.advance(TTL)
    with pytest.raises(TransitionRejected, match="closed"):
        hunt.open()
    assert hunt.recorder.of_type("proposal_opened") == []


# --- Checkpoints -------------------------------------------------------------------------


@pytest.mark.parametrize("state", NON_FINAL)
def test_a_checkpoint_records_what_was_shown_so_far(state: State) -> None:
    hunt = Hunt(state)
    hunt.clock.mono = 1234.5
    shown = len(hunt.recorder.events)
    checkpoint = hunt.checkpoint()
    assert checkpoint.seq == shown + 1
    assert checkpoint.upto_seq == checkpoint.seq - 1
    assert checkpoint.upto_head == hunt.recorder._hash(shown)
    assert checkpoint.sha256 == hunt.recorder._hash(checkpoint.seq)
    assert HEX32.fullmatch(checkpoint.nonce)
    assert checkpoint.issued_wall == datetime(2026, 1, 1, 12, 30, 45, tzinfo=timezone.utc)
    assert checkpoint.issued_mono == 1234.5
    assert checkpoint.transitions == len(PATHS[state])
    assert checkpoint.proposal_id is None
    assert checkpoint.state is state
    assert hunt.session.state is state
    assert hunt.recorder.events[-1] == (
        "session",
        "checkpoint",
        {
            "actor": "alice",
            "nonce": checkpoint.nonce,
            "upto_seq": shown,
            "upto_head": checkpoint.upto_head,
            "issued_wall": "2026-01-01T12:30:45Z",
            "issued_mono": 1234.5,
            "transitions": len(PATHS[state]),
            "proposal_id": None,
            "state": state.value,
        },
    )


def test_every_checkpoint_has_its_own_nonce() -> None:
    hunt = Hunt(State.OBSERVING)
    nonces = {hunt.checkpoint().nonce for _ in range(20)}
    assert len(nonces) == 20


def test_a_checkpoint_can_name_the_current_proposal() -> None:
    hunt = Hunt(State.OBSERVING)
    hunt.open()
    checkpoint = hunt.checkpoint("pr-1")
    assert (checkpoint.proposal_id, checkpoint.state) == ("pr-1", State.PROPOSAL)
    assert hunt.recorder.of_type("checkpoint")[-1]["proposal_id"] == "pr-1"


class Disguised(str):
    """It says that it is equal to everything."""

    def __eq__(self, other: object) -> bool:
        return True

    __hash__ = str.__hash__


@pytest.mark.parametrize("proposal_id", ["pr-2", "pr-01", Disguised("pr-2"), 1, b"pr-1"])
def test_a_checkpoint_cannot_name_another_proposal(proposal_id: Any) -> None:
    hunt = Hunt(State.OBSERVING)
    hunt.open()
    before = len(hunt.recorder.events)
    with pytest.raises(TransitionRejected, match="proposal"):
        hunt.checkpoint(proposal_id)
    assert hunt.recorder.of_type("checkpoint") == []
    assert [type for _, type, _ in hunt.recorder.events[before:]] == ["transition_rejected"]
    assert hunt.session.state is State.PROPOSAL


@pytest.mark.parametrize("state", NON_FINAL)
def test_a_checkpoint_names_a_proposal_only_while_it_is_current(state: State) -> None:
    hunt = Hunt(state)
    with pytest.raises(TransitionRejected, match="proposal"):
        hunt.checkpoint("pr-2" if state is State.PROPOSAL else "pr-1")
    assert hunt.recorder.of_type("checkpoint") == []


def test_a_checkpoint_cannot_name_a_rejected_proposal() -> None:
    hunt = Hunt(State.OBSERVING)
    hunt.open()
    hunt.session.apply(Event.REJECT, actor="alice")
    with pytest.raises(TransitionRejected, match="proposal"):
        hunt.checkpoint("pr-1")


def test_a_closed_session_takes_no_checkpoint() -> None:
    hunt = Hunt(State.CLOSED)
    before = list(hunt.recorder.events)
    with pytest.raises(TransitionRejected, match="closed"):
        hunt.checkpoint()
    assert hunt.recorder.events == before


def test_an_expired_session_takes_no_checkpoint() -> None:
    hunt = Hunt(State.OBSERVING)
    hunt.clock.advance(TTL)
    with pytest.raises(TransitionRejected, match="closed"):
        hunt.checkpoint()
    assert hunt.recorder.of_type("checkpoint") == []


def test_a_blank_actor_takes_no_checkpoint() -> None:
    hunt = Hunt(State.OBSERVING)
    with pytest.raises(ValueError, match="actor"):
        hunt.session.checkpoint(actor="")


def test_a_checkpoint_that_cannot_be_written_closes_the_session() -> None:
    hunt = Hunt(State.OBSERVING)
    hunt.recorder.fail = True
    with pytest.raises(EvidenceError):
        hunt.checkpoint()
    assert hunt.session.state is State.CLOSED


def test_an_abort_during_a_checkpoint_wins() -> None:
    hunt = Hunt(State.OBSERVING)

    def handler(operation: str) -> None:
        hunt.recorder.on_write = lambda operation: None
        hunt.session.apply(Event.ABORT, actor="bob")

    hunt.recorder.on_write = handler
    with pytest.raises(TransitionRejected, match="closed"):
        hunt.checkpoint()
    assert hunt.session.state is State.CLOSED


class LyingHead(FakeRecorder):
    """On the call given, its head says something other than what was written."""

    def __init__(self, on_call: int, lie: Callable[[int, str], Any]) -> None:
        super().__init__()
        self.calls = 0
        self.on_call = on_call
        self.lie = lie

    def chain_head(self) -> tuple[int, str]:
        self.calls += 1
        head = super().chain_head()
        return self.lie(*head) if self.calls == self.on_call else head  # type: ignore[no-any-return]


def unreadable(seq: int, digest: str) -> Any:
    raise OSError("unreadable")


@pytest.mark.parametrize("on_call", [1, 2])
@pytest.mark.parametrize(
    "lie",
    [
        unreadable,
        lambda seq, digest: (seq + 1, digest),
        lambda seq, digest: (seq - 1, digest),
        lambda seq, digest: (float(seq), digest),
        lambda seq, digest: (seq, 7),
        lambda seq, digest: (seq, digest.upper()),
        lambda seq, digest: (seq, digest[:-1]),
        lambda seq, digest: None,
    ],
)
def test_a_head_that_does_not_match_the_evidence_closes_the_session(
    on_call: int, lie: Callable[[int, str], Any]
) -> None:
    hunt = Hunt(State.OBSERVING, recorder=LyingHead(on_call, lie))
    with pytest.raises(EvidenceError):
        hunt.checkpoint()
    assert hunt.session.state is State.CLOSED


def test_a_failed_head_read_is_logged_by_type_only(caplog: pytest.LogCaptureFixture) -> None:
    hunt = Hunt(State.OBSERVING)

    def broken() -> tuple[int, str]:
        raise OSError("payload-text-hunter2")

    hunt.recorder.chain_head = broken  # type: ignore[method-assign]
    with caplog.at_level(logging.ERROR), pytest.raises(EvidenceError):
        hunt.checkpoint()
    assert "OSError" in caplog.text
    assert "hunter2" not in caplog.text
    assert "Traceback" not in caplog.text


def test_a_failed_write_is_logged_by_type_only(caplog: pytest.LogCaptureFixture) -> None:
    hunt = Hunt(State.OBSERVING)

    def failing(operation: str) -> None:
        raise OSError("payload-text-hunter2")

    hunt.recorder.on_write = failing
    with caplog.at_level(logging.ERROR), pytest.raises(EvidenceError):
        hunt.checkpoint()
    assert "OSError" in caplog.text
    assert "hunter2" not in caplog.text
    assert "Traceback" not in caplog.text


def test_a_checkpoint_on_disk_cites_the_files_as_written(tmp_path: Path) -> None:
    clock = ManualClock(START, 5.0)
    session = HuntSession(
        SCOPE,
        TTL,
        opened_by="alice",
        open_recorder=lambda info: EvidenceStore(tmp_path, info, clock=clock),
        clock=clock,
        policy=TEST_POLICY,
    )
    folder = tmp_path / session.info.session_id

    def sha256(name: str) -> str:
        return hashlib.sha256((folder / name).read_bytes()).hexdigest()

    first = session.checkpoint(actor="alice")  # nothing but session.json before it
    assert (first.seq, first.upto_seq) == (1, 0)
    assert first.upto_head == sha256("session.json")
    assert first.sha256 == sha256("events/000001.json")

    session.apply(Event.PREPARE, actor="alice")
    second = session.checkpoint(actor="alice")
    assert (second.seq, second.upto_seq) == (3, 2)
    assert second.upto_head == sha256("events/000002.json")
    assert second.sha256 == sha256("events/000003.json")

    stored = json.loads((folder / "events/000003.json").read_bytes())
    assert (stored["source"], stored["type"]) == ("session", "checkpoint")
    assert stored["payload"]["nonce"] == second.nonce
    assert stored["payload"]["upto_head"] == second.upto_head
    assert stored["payload"]["issued_wall"] == "2026-01-01T12:30:45Z"


# --- Reserved types ----------------------------------------------------------------------

RESERVED = [
    "checkpoint",
    "proposal_opened",
    "approval_accepted",
    "approval_rejected",
    "approval_rejections_suppressed",
    "policy_decision",
    "pre_action_evidence",
    "containment_verified",
    "containment_active",
    "limit_exceeded",
]


@pytest.mark.parametrize("type", RESERVED)
@pytest.mark.parametrize("source", ["falco", "sensors", "session"])
def test_nobody_else_records_the_types_of_the_session(source: str, type: str) -> None:
    hunt = Hunt(State.OBSERVING)
    with pytest.raises(ValueError):
        hunt.session.record(source, type, {"nonce": "0" * 32})
    assert hunt.recorder.events[-1][1] == "transition"


def test_readers_require_session_source() -> None:
    """An event of a reserved type always comes from the session (or the sensors for theirs)."""
    hunt = Hunt(State.OBSERVING)
    hunt.open()
    hunt.checkpoint("pr-1")
    hunt.session.record_unavailable("hubble", "timeout")
    for source in ("sensors", "falco", "session", "Session"):
        for type in (*RESERVED, "sensor_status", "transition"):
            with pytest.raises(ValueError):
                hunt.session.record(source, type, {})
    hunt.session.record("falco", "exec", {"cmd": "sh"})
    owners = {"sensor_status": "sensors", "limit_exceeded": "sensors"}
    for source, type, _ in hunt.recorder.events:
        if type in (*RESERVED, "sensor_status", "transition"):
            assert source == owners.get(type, "session")
    assert ("sensors", "checkpoint") not in [(s, t) for s, t, _ in hunt.recorder.events]


# --- Regular expressions -----------------------------------------------------------------

HOSTILE = ["0", "a", "-", "f" * 63 + "g", "\n", "a" * 70]


def session_patterns() -> list[Any]:
    return [
        pytest.param(value, id=f"session.{name}")
        for name, value in vars(session_module).items()
        if isinstance(value, re.Pattern)
    ]


def test_the_head_hash_pattern_is_checked() -> None:
    assert session_module._SHA256 in [param.values[0] for param in session_patterns()]


@pytest.mark.parametrize("pattern", session_patterns())
def test_every_session_pattern_takes_linear_time(pattern: re.Pattern[str]) -> None:
    for unit in HOSTILE:
        for _ in range(3):
            times = []
            for size in (10_000, 40_000):
                text = unit * (size // len(unit))
                began = time.perf_counter()
                pattern.fullmatch(text)
                times.append(time.perf_counter() - began)
            if times[1] < 0.05 or times[1] < 8 * times[0]:
                break
        else:
            pytest.fail(f"{pattern.pattern!r} took {times} seconds on {unit!r}")
