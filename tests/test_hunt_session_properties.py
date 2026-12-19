# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Property tests: random sequences of calls, clock moves and extensions on one session."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from hypothesis import settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, precondition, rule

from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.lifecycle import TRANSITIONS, Event, State
from bladerunner.hunt.promotion import PromotionRejected
from bladerunner.hunt.proposals import ApprovalRequest
from bladerunner.hunt.session import (
    GATED_EVENTS,
    EvidenceError,
    ExtensionRejected,
    HuntSession,
    Mode,
    Scope,
    SessionInfo,
    TransitionRejected,
)
from tests.hunt_fakes import TEST_POLICY, TEST_PROMOTION, EngineDriver, FakeRecorder

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
TTL = timedelta(hours=4)
SCOPE = Scope(namespace="agents", kind="Pod", name="suspect-0")
ACTION_STATES = (State.CONTAINING, State.VERIFYING)  # the clock waits for these to finish

REQUEST = ApprovalRequest(b"payload", (b"signature",))


def _accept(info: SessionInfo, expires_at: datetime, actor: str, approval: ApprovalRequest) -> bool:
    return True


class HuntMachine(RuleBasedStateMachine):
    """Drives a session with a working recorder through anything a caller can do."""

    mode = Mode.OBSERVE

    def __init__(self) -> None:
        super().__init__()
        self.phases: list[str] = []
        self.clock = ManualClock(START, 1000.0)
        self.recorder = FakeRecorder()
        self.session = HuntSession(
            SCOPE,
            TTL,
            opened_by="alice",
            open_recorder=lambda info: self.recorder,
            mode=self.mode,
            clock=self.clock,
            verify_extension=_accept,
            policy=TEST_POLICY,
            assessor=self._assess,
        )
        # A signed promotion (ADR-015): ``signature_ok`` says whether the verifier accepts it.
        self.signature_ok = False
        self.session.bind_promotion_verifier(
            lambda info, actor, request: ("carol@security",) if self.signature_ok else None
        )
        self.was_enforce = self.mode is Mode.ENFORCE
        # Gated events go through the engine's steps, as the policy engine takes them.
        self.engine = EngineDriver(self.session, actor="tester")
        self.start_mono = self.clock.mono
        self.rejected = 0
        self.seen_closed = False
        self.seen_expired = False
        self.frozen_expiry: datetime | None = None
        self.states_seen: set[State] = {State.TRIGGERED}
        # The last entry into an action state: transitions recorded then, the state and both clocks.
        self.entry: tuple[int, State, datetime, float] | None = None

    def _assess(
        self, phase: str, info: object, recorder: object, **limits: object
    ) -> tuple[str, dict[str, object]]:
        """A CCHIA stand-in that records the phases it was asked for (ADR-017)."""
        self.phases.append(phase)
        return "cchia_unavailable", {"status": "no_evidence", "reason": "stand_in"}

    # --- Actions ---

    @rule()
    def close(self) -> None:
        """The normal close of ADR-017: from observing only."""
        state = self.session.state
        try:
            self.session.close(actor="tester")
        except TransitionRejected:
            self.rejected += 1
            assert state is not State.OBSERVING or self.session.state is not State.OBSERVING

    @rule(event=st.sampled_from(list(Event)))
    def apply(self, event: Event) -> None:
        try:
            self.engine.apply(event, actor="tester")
        except TransitionRejected:
            self.rejected += 1
        else:
            assert event is not Event.TTL_EXPIRED  # only the clock emits it

    @rule(event=st.sampled_from(sorted(GATED_EVENTS, key=lambda e: e.value)))
    def apply_gated_by_hand(self, event: Event) -> None:
        """Without the engine, a gated event is refused in every state."""
        moves = len(self.recorder.of_type("transition"))
        try:
            self.session.apply(event, actor="mallory")
        except TransitionRejected:
            self.rejected += 1
        else:
            raise AssertionError(f"{event.value} was taken without the engine")
        # The clock may close the session first; the gated event itself is never recorded.
        taken = self.recorder.of_type("transition")[moves:]
        assert all(Event(str(p["event"])) not in GATED_EVENTS for p in taken)

    @rule()
    def apply_forward(self) -> None:
        """The next step of the hunt, so that the deep states are reached often."""
        state = self.session.state
        forward = {
            State.TRIGGERED: Event.PREPARE,
            State.PREPARING: Event.SENSORS_READY,
            State.OBSERVING: Event.PROPOSE,
            State.PROPOSAL: Event.AUTHORIZE,
            State.CONTAINING: Event.ACTION_FINISHED,
            State.VERIFYING: Event.CONTAINMENT_HELD,
        }
        if state in forward:
            self.apply(forward[state])

    @rule()
    def continue_hunt(self) -> None:
        """Back to observing after a verified action, so that the loop is exercised."""
        if self.session.state is State.VERIFYING:
            self.apply(Event.CONTINUE_HUNT)

    @rule(valid=st.booleans())
    def promote(self, valid: bool) -> None:
        self.signature_ok = valid
        try:
            self.session.promote(actor="tester", approval=TEST_PROMOTION)
        except PromotionRejected:
            self.rejected += 1
        else:
            assert valid  # a promotion never passes without an accepted signature

    @rule(seconds=st.sampled_from([0, 1, 60, 600, 7200]))
    def advance(self, seconds: int) -> None:
        self.clock.advance(timedelta(seconds=seconds))

    @rule(seconds=st.sampled_from([-172800, -60, 60, 60, 172800]))
    def move_wall(self, seconds: int) -> None:
        """Set the wall clock forwards or back; the monotonic clock does not follow."""
        self.clock.wall += timedelta(seconds=seconds)

    @precondition(lambda self: self.session.state in ACTION_STATES)
    @rule()
    def wall_passes_expiry_during_an_action(self) -> None:
        """The case the clock cannot close: an action is running when the expiry passes."""
        self.clock.wall = self.session.expires_at + timedelta(seconds=1)

    @precondition(lambda self: self.seen_expired and self.session.state in ACTION_STATES)
    @rule()
    def wall_goes_back_and_the_session_is_extended(self) -> None:
        """Setting the wall clock back must not make an expired session extendable."""
        self.clock.wall = START
        self.extend_ttl(3600)

    @rule()
    def poll(self) -> None:
        self.session.state  # noqa: B018 - reading the state is what applies the TTL

    @rule(name=st.sampled_from(["camera", "netflow"]))
    def record(self, name: str) -> None:
        try:
            self.session.record(name, "observation", {"n": 1})
        except EvidenceError:
            # With a working recorder the only reason is a closed session.
            assert self.session.state is State.CLOSED

    @rule(seconds=st.sampled_from([-60, 0, 60, 3600]))
    def extend_ttl(self, seconds: int) -> None:
        try:
            self.session.extend_ttl(timedelta(seconds=seconds), actor="tester", approval=REQUEST)
        except ExtensionRejected:
            self.rejected += 1  # not positive, expired or closed; the invariants check the rest

    # --- Invariants ---

    # Reading ``session.state`` lets the session abort at a deadline, so every invariant that
    # reads it checks the deadline first: their order does not matter.

    @invariant()
    def closed_is_final_and_sealed(self) -> None:
        self._check_the_action_deadline()
        state = self.session.state
        self.states_seen.add(state)
        if self.seen_closed:
            assert state is State.CLOSED
        if state is State.CLOSED:
            self.seen_closed = True
            assert self.recorder.sealed
            assert self.session.manifest_sha256 is not None
        else:
            assert not self.recorder.sealed

    @invariant()
    def recorded_transitions_are_in_the_table(self) -> None:
        self._check_the_action_deadline()
        enforce = self.mode is Mode.ENFORCE
        for payload in self.recorder.of_type("transition"):
            origin, event = State(str(payload["from"])), Event(str(payload["event"]))
            assert (origin, event) in TRANSITIONS
            assert TRANSITIONS[(origin, event)].target is State(str(payload["to"]))
            # ``authorize`` never in observe: only after a promotion, or in an enforce session.
            assert event is not Event.AUTHORIZE or enforce
            enforce = enforce or event is Event.PROMOTE
        # The state is where the last recorded transition led, never anywhere else.
        moves = self.recorder.of_type("transition")
        expected = State(str(moves[-1]["to"])) if moves else State.TRIGGERED
        assert self.session.state is expected

    @invariant()
    def only_a_normal_close_runs_the_after_pass(self) -> None:
        """``close`` and ``containment_held`` run it, unless too little TTL is left for it
        (``ttl_short``); an abort or an expiry never does."""
        moves = self.recorder.of_type("transition")
        if not self.recorder.sealed:
            assert self.phases == ["before"]
            return
        normal = moves[-1]["event"] in (Event.CLOSE.value, Event.CONTAINMENT_HELD.value)
        skipped = {str(p["phase"]): p["reason"] for p in self.recorder.of_type("cchia_unavailable")}
        short = normal and skipped.get("after") == "ttl_short"
        assert self.phases == (["before", "after"] if normal and not short else ["before"])
        if not normal:
            assert skipped.get("after") in ("aborted", "expired")
        assert all(p["from"] == State.OBSERVING.value for p in moves if p["event"] == "close")

    @invariant()
    def a_containment_is_listed_before_the_close(self) -> None:
        """Once anything was authorized, the closing transition follows containment_active."""
        moves = self.recorder.of_type("transition")
        if not self.recorder.sealed or not any(p["event"] == "authorize" for p in moves):
            return
        # The CCHIA stand-in's event comes between them (the after-pass or why it did not run).
        kept = [e for _, e, _ in self.recorder.events if not str(e).startswith("cchia_")]
        last_types = kept[-2:]
        assert last_types == ["containment_active", "transition"]

    @invariant()
    def a_mode_never_goes_back_from_enforce_to_observe(self) -> None:
        if self.was_enforce:
            assert self.session.mode is Mode.ENFORCE
        self.was_enforce = self.session.mode is Mode.ENFORCE
        promotions = [p for p in self.recorder.of_type("transition") if p["event"] == "promote"]
        assert len(promotions) <= (0 if self.mode is Mode.ENFORCE else 1)
        assert len(self.recorder.of_type("mode_promoted")) == len(promotions)

    @invariant()
    def observe_never_contains(self) -> None:
        if self.session.mode is Mode.OBSERVE:
            assert State.CONTAINING not in self.states_seen
            assert all(
                p["to"] != State.CONTAINING.value for p in self.recorder.of_type("transition")
            )

    @invariant()
    def an_expired_session_never_comes_back(self) -> None:
        """Once either clock passed the expiry, setting the wall clock back changes nothing.

        An action state waits for the TTL, but never past its own deadline.
        """
        self._check_the_action_deadline()
        info = self.session.info
        mono_limit = self.start_mono + (self.session.expires_at - info.created_at).total_seconds()
        expired_now = self.clock.wall >= self.session.expires_at or self.clock.mono >= mono_limit
        state = self.session.state
        if expired_now or self.seen_expired:
            assert state is State.CLOSED or state in ACTION_STATES
        if self.seen_expired:
            assert self.session.expires_at == self.frozen_expiry
        elif expired_now:
            self.seen_expired = True
            self.frozen_expiry = self.session.expires_at
        # A session that is open on both clocks was not closed by the clock.
        if any(p["event"] == Event.TTL_EXPIRED.value for p in self.recorder.of_type("transition")):
            assert self.seen_expired

    def _check_the_action_deadline(self) -> None:
        """Once polled after its deadline on either clock, an action state is aborted."""
        moves = self.recorder.of_type("transition")
        last = State(str(moves[-1]["to"])) if moves else State.TRIGGERED
        if last in ACTION_STATES and (self.entry is None or self.entry[0] != len(moves)):
            # Rules that take a transition never move the clocks: these are the clocks at entry.
            self.entry = (len(moves), last, self.clock.wall, self.clock.mono)
        if self.entry is None or self.entry[0] != len(moves):
            return
        _, entered, wall, mono = self.entry
        limit = TEST_POLICY.deadlines[f"{entered.value}_s"]
        past = self.clock.wall - wall >= timedelta(seconds=limit) or self.clock.mono - mono >= limit
        state = self.session.state
        if past:
            assert state is State.CLOSED
            aborted = self.recorder.of_type("transition")[-1]
            assert aborted["from"] == entered.value
            assert aborted["event"] == Event.ABORT.value
            assert aborted["detail"] == f"{entered.value}_deadline"
            assert aborted["unverified_action"] is True


class ObserveMachine(HuntMachine):
    mode = Mode.OBSERVE


class EnforceMachine(HuntMachine):
    mode = Mode.ENFORCE


_SETTINGS = settings(deadline=None, derandomize=True)
TestObserveMachine = ObserveMachine.TestCase
TestObserveMachine.settings = _SETTINGS
TestEnforceMachine = EnforceMachine.TestCase
TestEnforceMachine.settings = _SETTINGS


def test_observe_machine_can_close_normally() -> None:
    """The observe run is not vacuous for ``close``: its rules reach the after-pass."""
    machine = ObserveMachine()
    for event in (Event.PREPARE, Event.SENSORS_READY):
        machine.engine.apply(event)
    machine.close()
    assert machine.session.state is State.CLOSED
    assert machine.phases == ["before", "after"]
    machine.only_a_normal_close_runs_the_after_pass()


def test_enforce_machine_can_reach_containing() -> None:
    """The enforce run is not vacuous: its rules can get the session to ``containing``."""
    machine = EnforceMachine()
    for event in (Event.PREPARE, Event.SENSORS_READY, Event.PROPOSE, Event.AUTHORIZE):
        machine.engine.apply(event)
    assert machine.session.state is State.CONTAINING
    machine.closed_is_final_and_sealed()
    assert State.CONTAINING in machine.states_seen


STATE_READERS = (
    "closed_is_final_and_sealed",
    "recorded_transitions_are_in_the_table",
    "an_expired_session_never_comes_back",
)


@pytest.mark.parametrize("reader", STATE_READERS)
def test_every_invariant_that_reads_the_state_checks_the_deadline_first(
    reader: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The order of the invariants does not matter: whichever reads the state first (and so
    lets the session abort at its deadline) checks the deadline before it does."""
    machine = EnforceMachine()
    for event in (Event.PREPARE, Event.SENSORS_READY, Event.PROPOSE, Event.AUTHORIZE):
        machine.engine.apply(event)
    machine.an_expired_session_never_comes_back()  # notes the entry into containing
    machine.clock.advance(timedelta(seconds=TEST_POLICY.deadlines["containing_s"]))
    # A session that forgot its deadline: the check must fail, whichever invariant runs first.
    monkeypatch.setattr(machine.session, "_missed_deadline", lambda: None)
    with pytest.raises(AssertionError):
        getattr(machine, reader)()


def test_a_poll_before_the_check_still_asserts_the_abort() -> None:
    machine = EnforceMachine()
    for event in (Event.PREPARE, Event.SENSORS_READY, Event.PROPOSE, Event.AUTHORIZE):
        machine.engine.apply(event)
    machine.an_expired_session_never_comes_back()
    machine.clock.advance(timedelta(seconds=TEST_POLICY.deadlines["containing_s"]))
    checked: list[State] = []
    inner = machine._check_the_action_deadline

    def check() -> None:
        checked.append(State(str(machine.recorder.of_type("transition")[-1]["to"])))
        inner()

    machine._check_the_action_deadline = check  # type: ignore[method-assign]
    machine.closed_is_final_and_sealed()  # reads the state: the session aborts here
    assert checked and checked[0] is State.CONTAINING  # checked before the abort was taken
    assert machine.session.state is State.CLOSED
    assert machine.recorder.of_type("transition")[-1]["detail"] == "containing_deadline"
