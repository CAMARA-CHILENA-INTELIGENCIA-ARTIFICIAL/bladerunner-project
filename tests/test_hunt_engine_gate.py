# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The session's side of the policy engine: one binding, and the steps only it can take (§7.4 bis)."""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import pickle
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.gate import (
    EngineBinding,
    Settlement,
    decision_bytes,
    decision_fields,
    new_binding,
)
from bladerunner.hunt.lifecycle import TRANSITIONS, Event, State
from bladerunner.hunt.redaction import Redacted
from bladerunner.hunt.session import (
    GATED_EVENTS,
    EngineAlreadyBound,
    HuntSession,
    Mode,
    Scope,
    TransitionRejected,
)
from tests.hunt_fakes import (
    FAKE_UID,
    TEST_POLICY,
    EngineDriver,
    FakeDecision,
    FakeRecorder,
    draft_for,
)

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
TTL = timedelta(minutes=30)
SCOPE = Scope(namespace="agents", kind="Pod", name="suspect-0")
WHY = "rung 1 cannot stop an exfiltration under way"
WHY_SHA = hashlib.sha256(WHY.encode("utf-8")).hexdigest()


class Gate:
    """A session in enforce, observing, with an engine driver bound to it."""

    def __init__(self, mode: Mode = Mode.ENFORCE, **options: Any) -> None:
        self.clock = ManualClock(START, 1000.0)
        self.recorder = FakeRecorder()
        self.session = HuntSession(
            SCOPE,
            TTL,
            opened_by="alice",
            open_recorder=lambda info: self.recorder,
            clock=self.clock,
            mode=mode,
            policy=TEST_POLICY,
            **options,
        )
        self.session.apply(Event.PREPARE, actor="alice")
        self.session.apply(Event.SENSORS_READY, actor="alice")
        self.engine = EngineDriver(self.session)

    def rejections(self) -> list[str]:
        return [str(p["reason"]) for p in self.recorder.of_type("transition_rejected")]

    def types(self) -> list[str]:
        return [event_type for _, event_type, _ in self.recorder.events]

    def to(self, state: State) -> Gate:
        steps = {
            State.OBSERVING: [],
            State.PROPOSAL: [Event.PROPOSE],
            State.CONTAINING: [Event.PROPOSE, Event.AUTHORIZE],
            State.VERIFYING: [Event.PROPOSE, Event.AUTHORIZE, Event.ACTION_FINISHED],
        }
        for event in steps[state]:
            self.engine.apply(event)
        assert self.session.state is state
        return self


# --- The binding --------------------------------------------------------------------------


def test_a_session_binds_one_engine_only() -> None:
    gate = Gate()
    with pytest.raises(EngineAlreadyBound):
        gate.session.bind_engine()


def test_the_binding_cannot_be_copied_pickled_or_made_by_hand() -> None:
    binding = Gate().engine.binding
    for attempt in (copy.copy, copy.deepcopy, pickle.dumps):
        with pytest.raises(TypeError):
            attempt(binding)
    assert repr(binding) == "EngineBinding(<opaque>)"
    with pytest.raises(TypeError):
        EngineBinding(object(), b"k" * 32, "hs-0000000000000000")
    with pytest.raises(TypeError):
        binding.mac("text")  # type: ignore[arg-type]


def test_the_binding_names_its_session_and_macs_with_its_own_key() -> None:
    one, two = Gate(), Gate()
    assert one.engine.binding.session_id == one.session.info.session_id
    data = b"the same bytes"
    assert one.engine.binding.mac(data) != two.engine.binding.mac(data)
    assert new_binding(b"k" * 32, "hs-1").mac(data) == new_binding(b"k" * 32, "hs-2").mac(data)


def test_the_key_never_reaches_the_evidence() -> None:
    gate = Gate().to(State.VERIFYING)
    key = gate.engine.binding._key
    gate.engine.apply(Event.CONTAINMENT_HELD)
    assert key.hex() not in repr(gate.recorder.events)
    assert repr(key) not in repr(gate.recorder.events)


# --- Gated events -------------------------------------------------------------------------


@pytest.mark.parametrize("event", sorted(GATED_EVENTS, key=lambda e: e.value))
def test_apply_refuses_every_gated_event_and_records_why(event: Event) -> None:
    origin = next(state for (state, e) in TRANSITIONS if e is event)
    gate = Gate().to(origin)
    with pytest.raises(TransitionRejected):
        gate.session.apply(event, actor="mallory")
    assert gate.session.state is origin
    signed = {Event.PROMOTE: "a signed promotion", Event.RELEASE: "a signed release"}
    gate_name = signed.get(event, "the policy engine")
    assert gate.rejections()[-1] == f"{event.value} only goes through {gate_name}"


def test_the_gated_events_are_the_ones_of_the_plan() -> None:
    assert {event.value for event in GATED_EVENTS} == {
        "propose", "authorize", "action_finished", "containment_held", "containment_failed",
        "continue_hunt", "promote", "release",
    }  # fmt: skip


def test_abort_checkpoint_and_record_stay_open_to_anyone() -> None:
    gate = Gate().to(State.CONTAINING)
    gate.session.record("netflow", "observation", {"n": 1})
    gate.session.checkpoint(actor="alice")
    assert gate.session.apply(Event.ABORT, actor="alice") is State.CLOSED


def test_open_proposal_needs_the_binding() -> None:
    gate = Gate()
    with pytest.raises(TransitionRejected):
        gate.session.open_proposal(draft_for(gate.session), actor="mallory")
    assert gate.rejections() == ["propose only goes through the bound policy engine"]
    with pytest.raises(TypeError):
        gate.session.open_proposal(
            draft_for(gate.session),
            actor="mallory",
            binding="forged",  # type: ignore[arg-type]
        )
    assert gate.rejections()[-1] == "not an engine binding"
    assert gate.session.state is State.OBSERVING
    assert gate.recorder.of_type("proposal_opened") == []


def test_a_second_sessions_binding_is_refused() -> None:
    one, two = Gate(), Gate()
    with pytest.raises(TransitionRejected):
        one.session.open_proposal(
            draft_for(one.session), actor="engine", binding=two.engine.binding
        )
    one.to(State.PROPOSAL)
    with pytest.raises(TransitionRejected):
        one.session.engine_decide(
            two.engine.binding, lambda view: one.engine.make(view), actor="engine"
        )
    with pytest.raises(TransitionRejected):
        one.session.engine_view(two.engine.binding)
    assert one.session.state is State.PROPOSAL


def test_an_unbound_session_refuses_every_engine_step() -> None:
    clock = ManualClock(START, 1000.0)
    session = HuntSession(
        SCOPE, TTL, opened_by="alice", open_recorder=lambda info: FakeRecorder(),
        clock=clock, mode=Mode.ENFORCE, policy=TEST_POLICY,
    )  # fmt: skip
    session.apply(Event.PREPARE, actor="alice")
    session.apply(Event.SENSORS_READY, actor="alice")
    with pytest.raises(TransitionRejected):
        session.open_proposal(draft_for(session), actor="engine", binding=None)
    with pytest.raises(TransitionRejected):
        session.engine_view(None)  # type: ignore[arg-type]


# --- The proposal -------------------------------------------------------------------------


def test_proposal_opened_holds_the_corroborations_and_the_justification() -> None:
    gate = Gate()
    draft = draft_for(gate.session, rung=2, action="isolate_network")
    draft = draft.model_copy(update={"skip_from_rung": 0, "justification_sha256": WHY_SHA})
    verdict = {"detector": "egress_burst", "verdict": "suspicious", "evidence_refs": ["e"]}
    record = gate.engine.propose(draft, corroborations=[verdict], skip_justification=WHY)
    opened = gate.recorder.of_type("proposal_opened")[-1]
    assert opened["proposal_id"] == record.proposal_id
    # Until TASK-026 a verdict is the proposer's claim, and the evidence says so (ADR-012).
    assert opened["corroborations"] == [{**verdict, "declared_by": "proposer"}]
    assert opened["skip_justification"] == WHY
    assert opened["justification_sha256"] == WHY_SHA
    assert opened["target"] == {**SCOPE.model_dump(), "uid": FAKE_UID}
    assert gate.session.engine_view(gate.engine.binding).justifications == {WHY_SHA}


def test_a_justification_must_match_its_hash() -> None:
    gate = Gate()
    plain = draft_for(gate.session)
    skip = plain.model_copy(update={"skip_from_rung": 0, "justification_sha256": WHY_SHA})
    for draft, text in ((skip, "another text"), (skip, None), (plain, WHY), (skip, "\ud800")):
        with pytest.raises(ValueError):
            gate.engine.propose(draft, skip_justification=text)
    with pytest.raises(ValueError):
        gate.engine.propose(skip, skip_justification="x" * 10_001)
    with pytest.raises(ValueError):
        gate.engine.propose(skip, skip_justification=7)
    assert gate.recorder.of_type("proposal_opened") == []


def test_a_proposer_cannot_claim_another_declarer() -> None:
    gate = Gate()
    claimed = {"detector": "d", "verdict": "v", "evidence_refs": [], "declared_by": "detectors"}
    gate.engine.propose(corroborations=[claimed])
    [verdict] = gate.recorder.of_type("proposal_opened")[-1]["corroborations"]
    assert verdict["declared_by"] == "proposer"


def test_corroborations_must_be_plain_json() -> None:
    gate = Gate()
    good = {"detector": "d", "verdict": "v", "evidence_refs": []}
    for bad in (
        [{"n": 1.5}],
        [{"set": {1}}],
        [{"detector": "d", "verdict": "v"}],
        [{**good, "confidence": 1}],
        [{**good, "evidence_refs": [7]}],
    ):
        with pytest.raises(ValueError):
            gate.engine.propose(corroborations=bad)
    for bad_type in ("text", {"a": 1}):
        with pytest.raises(TypeError):
            gate.engine.propose(corroborations=bad_type)


def test_the_view_lists_the_stored_observations_as_evidence() -> None:
    gate = Gate()
    one = gate.session.record("netflow", "observation", {"n": 1})
    two = gate.session.record_unavailable("process", "timeout")
    view = gate.session.engine_view(gate.engine.binding)
    assert view.evidence_ids == {one, two}
    assert (view.state, view.mode, view.scope) == (State.OBSERVING, Mode.ENFORCE, SCOPE)
    assert (view.proposal, view.next_decision_id) == (None, "dc-1")
    assert (view.highest_verified, view.failed_rung) == (0, None)
    assert (view.now_wall, view.now_mono) == (START, 1000.0)
    assert view.expires_wall == START + TTL
    assert view.expires_mono == 1000.0 + TTL.total_seconds()


def test_the_view_applies_the_ttl() -> None:
    gate = Gate()
    gate.clock.advance(TTL)
    assert gate.session.engine_view(gate.engine.binding).state is State.CLOSED


# --- Decisions ----------------------------------------------------------------------------


def test_a_decision_is_recorded_without_its_mac() -> None:
    gate = Gate().to(State.PROPOSAL)
    notes = [{"nonce": "n1", "reason": None}]
    decision = gate.engine.decide(notes=notes)
    recorded = gate.recorder.of_type("policy_decision")[-1]
    assert recorded["decision"] == decision_fields(decision)
    assert recorded["approvals"] == notes
    assert "mac" not in recorded["decision"]
    assert str(decision.mac) not in repr(gate.recorder.events)
    assert gate.session.engine_view(gate.engine.binding).next_decision_id == "dc-2"


def test_a_reject_closes_the_proposal() -> None:
    gate = Gate().to(State.PROPOSAL)
    gate.engine.decide(outcome="reject", reasons=("evidence_missing",))
    assert gate.session.state is State.OBSERVING
    move = gate.recorder.of_type("transition")[-1]
    assert (move["event"], move["decision_id"]) == ("reject", "dc-1")


def test_a_proposal_only_decision_leaves_the_proposal_open() -> None:
    gate = Gate().to(State.PROPOSAL)
    decision = gate.engine.decide(outcome="propose_only")
    assert gate.session.state is State.PROPOSAL
    with pytest.raises(TransitionRejected):
        gate.engine.authorize(decision)
    assert gate.rejections()[-1] == "the decision was not recorded to execute"


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"mac": "0" * 64}, "the decision's MAC does not match"),
        ({"mac": "é" * 64}, "the decision's MAC does not match"),
        ({"decision_id": "dc-9"}, "the decision does not have the next id"),
        ({"outcome": "maybe"}, "the decision has no known outcome"),
        ({"policy_sha256": "a" * 64}, "the decision is for another policy"),
        ({"transitions": 0}, "the session moved since the decision"),
        ({"proposal_id": "pr-9"}, "the decision is not for the current proposal"),
        ({"issued_mono": 5, "mac": "0" * 64}, "the decision is malformed"),
    ],
)
def test_the_session_checks_each_decision(changes: dict[str, Any], reason: str) -> None:
    gate = Gate().to(State.PROPOSAL)
    with pytest.raises(TransitionRejected):
        gate.engine.decide(**changes)
    assert gate.rejections()[-1] == reason
    assert gate.recorder.of_type("policy_decision") == []


def test_a_decision_is_made_only_in_proposal() -> None:
    gate = Gate()
    with pytest.raises(TransitionRejected):
        gate.engine.decide()
    assert gate.rejections() == ["a decision is made in proposal, not in observing"]


def test_a_decision_of_a_closed_session_is_refused() -> None:
    gate = Gate().to(State.PROPOSAL)
    gate.clock.advance(TTL)
    with pytest.raises(TransitionRejected):
        gate.engine.decide()


def test_decide_refuses_a_session_closed_meanwhile() -> None:
    gate = Gate().to(State.PROPOSAL)

    def closing(view: Any) -> FakeDecision:
        gate.session.apply(Event.ABORT, actor="alice")
        return gate.engine.make(view)

    with pytest.raises(TransitionRejected):
        gate.session.engine_decide(gate.engine.binding, closing, actor="engine")
    assert gate.session.state is State.CLOSED


def test_notes_must_be_plain_json() -> None:
    gate = Gate().to(State.PROPOSAL)
    with pytest.raises(ValueError):
        gate.engine.decide(notes=[{"x": 0.5}])


def test_a_proposal_rejected_before_it_opens_is_recorded() -> None:
    gate = Gate()
    gate.session.engine_reject_draft(
        gate.engine.binding, actor="engine", reason="target_out_of_scope",
        proposal={"action": "suspend"},
    )  # fmt: skip
    gate.session.engine_reject_draft(
        gate.engine.binding, actor="engine", reason="invalid_proposal", proposal=None
    )
    first, second = gate.recorder.of_type("policy_decision")
    assert first == {
        "actor": "engine",
        "stage": "propose",
        "outcome": "reject",
        "reasons": ["target_out_of_scope"],
        "proposal": {"action": "suspend"},
    }
    assert second["proposal"] is None
    assert gate.session.state is State.OBSERVING
    with pytest.raises(ValueError):
        gate.session.engine_reject_draft(
            gate.engine.binding, actor="engine", reason="Not A Code", proposal=None
        )
    with pytest.raises(TransitionRejected):
        gate.session.engine_reject_draft(
            None,  # type: ignore[arg-type]
            actor="engine",
            reason="invalid_proposal",
            proposal=None,
        )
    gate.session.apply(Event.ABORT, actor="alice")
    with pytest.raises(TransitionRejected):
        gate.session.engine_reject_draft(
            gate.engine.binding, actor="engine", reason="invalid_proposal", proposal=None
        )


def test_a_rejection_that_closes_the_session_is_reported() -> None:
    gate = Gate()
    gate.recorder.on_write = lambda operation: gate.session.apply(Event.ABORT, actor="alice")
    with pytest.raises(TransitionRejected):
        gate.session.engine_reject_draft(
            gate.engine.binding, actor="engine", reason="invalid_proposal", proposal=None
        )


# --- Authorize ----------------------------------------------------------------------------


def test_authorize_records_the_decision_and_the_transition_count() -> None:
    gate = Gate().to(State.PROPOSAL)
    decision = gate.engine.decide()
    assert gate.engine.authorize() is State.CONTAINING
    move = gate.recorder.of_type("transition")[-1]
    assert move["event"] == "authorize"
    assert move["decision_id"] == decision.decision_id
    assert move["decision_transitions"] == decision.transitions
    assert move["approval_seqs"] == []


def test_a_decision_authorizes_once() -> None:
    gate = Gate().to(State.PROPOSAL)
    decision = gate.engine.decide()
    gate.engine.authorize()
    gate.engine.finish()
    gate.engine.verified(held=False)
    assert gate.session.state is State.PROPOSAL
    with pytest.raises(TransitionRejected):
        gate.engine.authorize(decision)
    assert gate.rejections()[-1] == "the session moved since the decision"


def test_a_decision_refused_once_is_spent() -> None:
    gate = Gate().to(State.PROPOSAL)
    gate.engine.decide()
    with pytest.raises(TransitionRejected):
        gate.engine.authorize(gate=lambda context: "approval_expired")
    assert gate.rejections()[-1] == "the engine refused: approval_expired"
    with pytest.raises(TransitionRejected):
        gate.engine.authorize()
    assert gate.rejections()[-1] == "the decision was used already"
    assert gate.session.state is State.PROPOSAL


def test_a_gate_that_returns_no_text_refuses() -> None:
    gate = Gate().to(State.PROPOSAL)
    gate.engine.decide()
    with pytest.raises(TransitionRejected):
        gate.engine.authorize(gate=lambda context: 7)  # type: ignore[arg-type,return-value]
    assert gate.rejections()[-1] == "the engine refused: [not text]"


def test_the_gate_sees_the_session_under_the_lock() -> None:
    gate = Gate().to(State.PROPOSAL)
    decision = gate.engine.decide()
    seen: list[Any] = []
    gate.engine.authorize(gate=lambda context: seen.append(context))
    (context,) = seen
    assert context.state is State.PROPOSAL
    assert context.transitions == decision.transitions
    assert context.now_mono == 1000.0


def test_a_decision_made_by_hand_never_authorizes() -> None:
    gate = Gate().to(State.PROPOSAL)
    view = gate.session.engine_view(gate.engine.binding)
    forged = gate.engine.make(view)  # MAC'd, but never recorded by decide
    with pytest.raises(TransitionRejected):
        gate.engine.authorize(forged)
    assert gate.rejections()[-1] == "the decision was not recorded to execute"


def test_a_replaced_decision_fails_its_mac() -> None:
    gate = Gate().to(State.PROPOSAL)
    decision = gate.engine.decide(outcome="propose_only")
    forged = dataclasses.replace(decision, outcome="execute")
    with pytest.raises(TransitionRejected):
        gate.engine.authorize(forged)
    assert gate.rejections()[-1] == "the decision's MAC does not match"


def test_an_execute_decision_is_never_recorded_in_observe() -> None:
    gate = Gate(mode=Mode.OBSERVE).to(State.PROPOSAL)
    with pytest.raises(TransitionRejected):
        gate.engine.decide()  # outcome execute, with a valid MAC
    assert gate.rejections()[-1] == "an execute decision needs enforce mode"
    assert gate.recorder.of_type("policy_decision") == []
    assert gate.session.state is State.PROPOSAL
    # Nothing was spent: the next decision still takes the first id.
    assert gate.engine.decide(outcome="propose_only").decision_id == "dc-1"


def test_authorize_is_enforce_only_and_spends_nothing_in_observe() -> None:
    gate = Gate(mode=Mode.OBSERVE).to(State.PROPOSAL)
    gate.engine.decide(outcome="propose_only")
    with pytest.raises(TransitionRejected):
        gate.engine.authorize()
    assert gate.rejections()[-1] == "authorize is not allowed in proposal"
    assert gate.session.state is State.PROPOSAL


class _Nonces:
    def __init__(self) -> None:
        self.spent: set[str] = set()

    def consume(self, session_id: str, nonce: str) -> bool:
        if nonce in self.spent:
            return False
        self.spent.add(nonce)
        return True


def _settlement(nonces: _Nonces, nonce: str = "n1", reason: str | None = None) -> Settlement:
    return Settlement(lambda context: reason, nonce, nonces, {"nonce": nonce})


def test_a_signed_decision_settles_its_approvals_in_the_same_step() -> None:
    gate = Gate().to(State.PROPOSAL)
    gate.engine.decide(requires_signature=True)
    nonces = _Nonces()
    settlements = [_settlement(nonces, "n1"), _settlement(nonces, "n2")]
    assert gate.engine.authorize(settlements=settlements) is State.CONTAINING
    accepted = [
        n for n, (_, t, _) in enumerate(gate.recorder.events, 1) if t == "approval_accepted"
    ]
    assert gate.recorder.of_type("transition")[-1]["approval_seqs"] == accepted
    assert len(accepted) == 2
    assert nonces.spent == {"n1", "n2"}
    assert gate.types()[-4:] == [
        "approval_accepted", "approval_accepted", "pre_action_evidence", "transition",
    ]  # fmt: skip


def test_a_signed_decision_without_approvals_is_refused_and_so_is_the_reverse() -> None:
    gate = Gate().to(State.PROPOSAL)
    gate.engine.decide(requires_signature=True)
    with pytest.raises(TransitionRejected):
        gate.engine.authorize()
    assert gate.rejections()[-1] == "a signed decision needs its approvals, and only it"
    gate.engine.decide()
    with pytest.raises(TransitionRejected):
        gate.engine.authorize(settlements=[_settlement(_Nonces())])
    assert gate.rejections()[-1] == "a signed decision needs its approvals, and only it"


def test_an_approval_that_fails_inside_the_step_authorizes_nothing() -> None:
    gate = Gate().to(State.PROPOSAL)
    gate.engine.decide(requires_signature=True)
    nonces = _Nonces()
    nonces.spent.add("n2")
    with pytest.raises(TransitionRejected):
        gate.engine.authorize(settlements=[_settlement(nonces, "n1"), _settlement(nonces, "n2")])
    assert gate.rejections()[-1] == "an approval was not accepted"
    assert [p["reason"] for p in gate.recorder.of_type("approval_rejected")] == ["nonce_reused"]
    assert gate.session.state is State.PROPOSAL


def test_authorize_checks_its_arguments() -> None:
    gate = Gate().to(State.PROPOSAL)
    gate.engine.decide()
    with pytest.raises(TypeError):
        gate.engine.authorize(settlements=["not one"])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        gate.engine.authorize(gate="not callable")  # type: ignore[arg-type]
    assert gate.engine.authorize() is State.CONTAINING


def test_authorize_reports_a_session_closed_during_the_step() -> None:
    gate = Gate().to(State.PROPOSAL)
    gate.engine.decide()

    def closing(context: Any) -> None:
        gate.session.apply(Event.ABORT, actor="alice")

    with pytest.raises(TransitionRejected):
        gate.engine.authorize(gate=closing)
    assert gate.session.state is State.CLOSED


def test_a_malformed_decision_is_refused() -> None:
    gate = Gate().to(State.PROPOSAL)
    with pytest.raises(TransitionRejected):
        gate.session.engine_authorize(
            gate.engine.binding, object(), actor="engine",  # type: ignore[arg-type]
            gate=lambda context: None,
        )  # fmt: skip
    assert gate.rejections()[-1] == "the decision is malformed"


# --- After authorize ----------------------------------------------------------------------


def test_each_later_step_is_taken_once_in_its_phase() -> None:
    gate = Gate().to(State.PROPOSAL)
    decision = gate.engine.decide()
    gate.engine.authorize()
    with pytest.raises(TransitionRejected):
        gate.engine.verified(decision)  # not finished yet: verifying is not reached
    assert gate.engine.finish(decision, ok=True, detail="spy_ok") is State.VERIFYING
    finished = gate.recorder.of_type("transition")[-1]
    assert (finished["decision_id"], finished["ok"], finished["result"]) == ("dc-1", True, "spy_ok")
    with pytest.raises(TransitionRejected):
        gate.engine.finish(decision)
    with pytest.raises(TransitionRejected):
        gate.engine.continue_hunt(decision)
    assert gate.rejections()[-1] == "continue_hunt is not the next step of dc-1"
    assert gate.engine.verified(decision, held=True) is State.VERIFYING
    with pytest.raises(TransitionRejected):
        gate.engine.verified(decision, held=True)
    assert gate.engine.continue_hunt(decision) is State.OBSERVING
    with pytest.raises(TransitionRejected):
        gate.engine.continue_hunt(decision)


def test_a_later_step_needs_the_decision_in_force() -> None:
    gate = Gate().to(State.CONTAINING)
    other = Gate().to(State.CONTAINING)
    with pytest.raises(TransitionRejected):
        gate.engine.finish(other.engine.decision)
    assert gate.rejections()[-1] == "the decision's MAC does not match"
    view = gate.session.engine_view(gate.engine.binding)
    stranger = gate.engine.make(view, decision_id="dc-7")
    with pytest.raises(TransitionRejected):
        gate.engine.finish(stranger)
    assert gate.rejections()[-1] == "the decision is not the one in force"


def test_finish_checks_what_the_actuator_reported() -> None:
    gate = Gate().to(State.CONTAINING)
    with pytest.raises(TypeError):
        gate.engine.finish(ok="yes")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        gate.engine.finish(detail="Free text!")
    assert gate.engine.finish(ok=False, detail="actuator_error") is State.VERIFYING


def test_verified_needs_a_bool() -> None:
    gate = Gate().to(State.VERIFYING)
    with pytest.raises(TypeError):
        gate.engine.verified(held=1)  # type: ignore[arg-type]


def test_containment_verified_is_written_before_the_choice() -> None:
    gate = Gate().to(State.VERIFYING)
    gate.engine.verified(held=True)
    assert gate.recorder.of_type("containment_verified") == [
        {
            "actor": "engine",
            "decision_id": "dc-1",
            "rung": 1,
            "action": "suspend",
            "target_uid": FAKE_UID,
            "held": True,
            "isolation": "verified",
            "suspension": "verified",
            "suspension_reason": "suspend_stopped",
            "next": {"rung": 2, "action": "isolate_network"},
        }
    ]
    assert gate.session.engine_view(gate.engine.binding).highest_verified == 1
    assert gate.engine.conclude() is State.CLOSED
    assert gate.types()[-2:] == ["containment_active", "transition"]


def test_a_failed_containment_returns_to_the_same_proposal_and_marks_the_rung() -> None:
    gate = Gate().to(State.VERIFYING)
    proposal = gate.session.current_proposal
    assert gate.engine.verified(held=False) is State.PROPOSAL
    assert gate.session.current_proposal == proposal
    view = gate.session.engine_view(gate.engine.binding)
    assert (view.highest_verified, view.failed_rung) == (0, 1)
    assert gate.recorder.of_type("containment_verified")[-1]["held"] is False
    # The same rung again, and this time it holds: the failure is forgotten.
    gate.engine.decide()
    gate.engine.authorize()
    gate.engine.finish()
    gate.engine.verified(held=True)
    view = gate.session.engine_view(gate.engine.binding)
    assert (view.highest_verified, view.failed_rung) == (1, None)


@pytest.mark.parametrize("close", ["reject", "abort"])
def test_a_failed_rung_ends_with_its_proposal(close: str) -> None:
    gate = Gate().to(State.VERIFYING)
    gate.engine.verified(held=False)
    assert gate.session.engine_view(gate.engine.binding).failed_rung == 1
    if close == "reject":
        gate.session.apply(Event.REJECT, actor="alice")
        view = gate.session.engine_view(gate.engine.binding)
        assert (view.state, view.proposal, view.failed_rung) == (State.OBSERVING, None, None)
        gate.engine.propose()  # a new proposal starts with no failed rung
        assert gate.session.engine_view(gate.engine.binding).failed_rung is None
    else:
        gate.session.apply(Event.ABORT, actor="alice")
        assert gate.session._failed_rung is None


def test_a_failure_below_the_highest_verified_rung_marks_nothing() -> None:
    gate = Gate().to(State.VERIFYING)
    gate.engine.verified(held=True)
    gate.engine.continue_hunt()
    gate.engine.propose(draft_for(gate.session, rung=2, action="isolate_network"))
    gate.engine.apply(Event.AUTHORIZE)
    gate.engine.finish()
    gate.engine.verified(held=True)
    gate.engine.continue_hunt()
    gate.engine.propose()  # rung 1 again, below the highest verified
    gate.engine.apply(Event.AUTHORIZE)
    gate.engine.finish()
    gate.engine.verified(held=False)
    view = gate.session.engine_view(gate.engine.binding)
    assert (view.highest_verified, view.failed_rung) == (2, None)


def test_continue_hunt_is_enforce_only() -> None:
    # A session in observe never authorizes, so the check stands behind the others: it is the
    # transition table, checked first.
    gate = Gate(mode=Mode.OBSERVE)
    with pytest.raises(TransitionRejected):
        gate.engine.continue_hunt(FakeDecision("dc-1", "pr-1", "execute", 1, 1, (), False,
                                               "v", "a" * 64, 0, START, 1.0, "0" * 64))  # fmt: skip
    assert gate.rejections()[-1] == "continue_hunt is not allowed in observing"


# --- containment_active -------------------------------------------------------------------


def _active(gate: Gate) -> list[dict[str, object]]:
    (event,) = gate.recorder.of_type("containment_active")
    return list(event["rungs"])  # type: ignore[call-overload]


@pytest.mark.parametrize(
    ("state", "status"),
    [(State.CONTAINING, "authorized"), (State.VERIFYING, "applied")],
)
def test_an_abort_mid_action_lists_the_containment(state: State, status: str) -> None:
    gate = Gate().to(state)
    gate.session.apply(Event.ABORT, actor="alice")
    entry = {
        "decision_id": "dc-1",
        "rung": 1,
        "action": "suspend",
        "target_uid": FAKE_UID,
        "status": status,
    }
    assert _active(gate) == [entry]
    assert gate.types()[-2:] == ["containment_active", "transition"]
    assert gate.recorder.of_type("transition")[-1]["unverified_action"] is True


def test_rungs_accumulate_and_an_abort_after_continue_lists_them_all() -> None:
    gate = Gate().to(State.VERIFYING)
    gate.engine.apply(Event.CONTINUE_HUNT)
    gate.engine.propose(draft_for(gate.session, rung=2, action="isolate_network"))
    gate.engine.apply(Event.AUTHORIZE)
    gate.engine.finish(ok=False, detail="actuator_error")
    gate.engine.verified(held=False)
    gate.session.apply(Event.ABORT, actor="alice")
    assert [(e["rung"], e["status"]) for e in _active(gate)] == [(1, "verified"), (2, "failed")]


def test_a_close_by_ttl_after_continue_lists_the_containment() -> None:
    gate = Gate().to(State.VERIFYING)
    gate.engine.apply(Event.CONTINUE_HUNT)
    gate.clock.advance(TTL)
    assert gate.session.state is State.CLOSED
    assert [e["status"] for e in _active(gate)] == ["verified"]


def test_a_session_without_containment_writes_no_list() -> None:
    gate = Gate().to(State.PROPOSAL)
    gate.session.apply(Event.ABORT, actor="alice")
    assert gate.recorder.of_type("containment_active") == []


def test_the_list_is_a_copy_of_the_state_at_the_close() -> None:
    gate = Gate().to(State.VERIFYING)
    gate.engine.apply(Event.CONTAINMENT_HELD)
    rungs = _active(gate)
    assert rungs[0]["status"] == "verified"


# --- The canonical decision ---------------------------------------------------------------


def test_decision_bytes_are_canonical_and_cover_every_field_but_the_mac() -> None:
    decision = FakeDecision(
        "dc-1", "pr-1", "execute", 1, 1, ("execute_notice",), False, "v1", "a" * 64, 3,
        START, 1000.5, None,
    )  # fmt: skip
    data = decision_bytes(decision)
    assert data == decision_bytes(dataclasses.replace(decision, mac="f" * 64))
    for name, value in (("reasons", ()), ("issued_mono", 1000.25), ("transitions", 4)):
        assert decision_bytes(dataclasses.replace(decision, **{name: value})) != data
    assert decision_fields(decision)["issued_wall"] == "2026-01-01T00:00:00+00:00"


@pytest.mark.parametrize(
    "changes",
    [
        {"issued_wall": datetime(2026, 1, 1)},
        {"issued_mono": float("nan")},
        {"requires_signature": 1},
        {"reasons": "execute_notice"},
        {"requested": True},
        {"outcome": 3},
    ],
)
def test_decision_fields_refuse_a_malformed_decision(changes: dict[str, Any]) -> None:
    decision = FakeDecision(
        "dc-1", "pr-1", "execute", 1, 1, (), False, "v1", "a" * 64, 3, START, 1000.5, None
    )
    with pytest.raises(TypeError):
        decision_fields(dataclasses.replace(decision, **changes))


@pytest.mark.parametrize("step", ["finish", "verified"])
def test_a_step_interrupted_by_an_abort_reports_it(step: str) -> None:
    gate = Gate().to(State.CONTAINING if step == "finish" else State.VERIFYING)

    def abort(operation: str) -> None:
        gate.recorder.on_write = lambda operation: None
        gate.session.apply(Event.ABORT, actor="bob")

    gate.recorder.on_write = abort
    with pytest.raises(TransitionRejected, match="closed during the step"):
        getattr(gate.engine, step)()
    assert gate.session.state is State.CLOSED
    assert gate.recorder.of_type("transition")[-1]["event"] == "abort"


# --- A proposal is opened only if it is stored as it is (I2) ---------------------------------


@pytest.mark.parametrize(
    ("redacted", "reason"),
    [
        (lambda payload: Redacted(None, refused=True), "redaction refused"),
        (lambda payload: Redacted({**payload, "pad": "x" * (256 * 1024)}), "too large"),
        (lambda payload: Redacted({**payload, "actor": "changed"}), "redaction changed"),
    ],
    ids=["refused", "oversize", "changed"],
)
def test_a_proposal_that_would_not_be_stored_as_it_is_is_not_opened(
    redacted: Any, reason: str
) -> None:
    from bladerunner.hunt.session import ProposalNotStorable

    gate = Gate()
    gate.recorder.redact = redacted  # type: ignore[method-assign]
    with pytest.raises(ProposalNotStorable, match=reason):
        gate.engine.propose()
    assert gate.session.state is State.OBSERVING
    assert gate.session.current_proposal is None
    assert "proposal_opened" not in gate.types()
    assert reason in gate.rejections()[-1]


def test_a_proposal_that_redaction_keeps_is_stored_redacted_once() -> None:
    gate = Gate()
    seen: list[object] = []

    def redact(payload: object) -> Redacted:
        seen.append(payload)
        return Redacted(payload)

    gate.recorder.redact = redact  # type: ignore[method-assign]
    record = gate.engine.propose()
    assert len(seen) == 1
    (opened,) = gate.recorder.of_type("proposal_opened")
    assert opened["proposal_id"] == record.proposal_id


# --- a failure after the actuator's first call is "authorized", never apply_failed ----------


@pytest.mark.parametrize(
    "detail",
    ["canceled_partial", "partial_precondition_failed_409", "partial_api_unreachable"],
)
def test_canceled_partial_is_recorded_as_authorized_not_apply_failed(detail: str) -> None:
    gate = Gate().to(State.CONTAINING)
    gate.engine.finish(ok=False, detail=detail)
    gate.session.apply(Event.ABORT, actor="alice")
    assert [e["status"] for e in _active(gate)] == ["authorized"]
    finished = next(t for t in gate.recorder.of_type("transition") if "result" in t)
    assert finished["result"] == detail  # the evidence keeps what the actuator said


def test_a_partial_detail_is_listed_in_containment_active() -> None:
    gate = Gate().to(State.CONTAINING)
    gate.engine.finish(ok=False, detail="partial_actuator_error")
    gate.session.apply(Event.ABORT, actor="alice")
    (entry,) = _active(gate)
    assert (entry["rung"], entry["action"], entry["status"]) == (1, "suspend", "authorized")


def test_a_failure_before_any_call_stays_apply_failed() -> None:
    gate = Gate().to(State.CONTAINING)
    gate.engine.finish(ok=False, detail="precondition_failed_409")
    gate.session.apply(Event.ABORT, actor="alice")
    assert [e["status"] for e in _active(gate)] == ["apply_failed"]


# --- the rung a rung 1 action reached (ADR-016 item 5, D10) ------------------------------------


def _verify(gate: Gate, **fields: Any) -> State:
    decision = gate.engine.decision
    return gate.session.engine_verified(
        gate.engine.binding,
        decision,
        actor="engine",
        held=True,
        **fields,  # type: ignore[arg-type]
    )


def test_a_rung_1_action_that_isolated_and_did_not_suspend_is_recorded_at_rung_2() -> None:
    gate = Gate().to(State.VERIFYING)
    _verify(gate, rung=2, suspension="not_achievable", reason="suspend_not_achievable_pid1")
    assert gate.recorder.of_type("containment_verified") == [
        {
            "actor": "engine",
            "decision_id": "dc-1",
            "rung": 2,
            "action": "suspend",
            "target_uid": FAKE_UID,
            "held": True,
            "isolation": "verified",
            "suspension": "not_achievable",
            "suspension_reason": "suspend_not_achievable_pid1",
            "next": None,
        }
    ]
    assert gate.session.engine_view(gate.engine.binding).highest_verified == 2
    assert gate.engine.continue_hunt() is State.OBSERVING


def test_a_rung_1_action_that_held_names_the_idempotent_rung_2_next() -> None:
    gate = Gate().to(State.VERIFYING)
    _verify(gate, rung=1, suspension="verified", reason="suspend_stopped")
    (verified,) = gate.recorder.of_type("containment_verified")
    assert verified["next"] == {"rung": 2, "action": "isolate_network"}
    assert gate.session.engine_view(gate.engine.binding).highest_verified == 1


@pytest.mark.parametrize(
    "fields",
    [
        {"rung": 1, "suspension": "not_achievable", "reason": "suspend_not_achievable_pid1"},
        {"rung": 2, "suspension": "verified", "reason": "suspend_stopped"},
        {"rung": 3, "suspension": "unverified", "reason": None},
        {"rung": 0, "suspension": "unverified", "reason": None},
        {"rung": 2},
    ],
)
def test_the_session_refuses_a_rung_the_action_cannot_have_reached(fields: dict[str, Any]) -> None:
    gate = Gate().to(State.VERIFYING)
    with pytest.raises(TransitionRejected):
        _verify(gate, **fields)
    assert gate.recorder.of_type("containment_verified") == []


@pytest.mark.parametrize(
    "fields",
    [
        {"rung": 2, "suspension": "held", "reason": None},
        {"rung": 2, "suspension": "unverified", "reason": "Not A Code"},
        {"rung": True, "suspension": "unverified", "reason": None},
    ],
)
def test_a_malformed_rung_or_suspension_is_refused_before_the_step(fields: dict[str, Any]) -> None:
    gate = Gate().to(State.VERIFYING)
    with pytest.raises((TypeError, ValueError)):
        _verify(gate, **fields)
    assert gate.recorder.of_type("containment_verified") == []


def test_only_a_rung_1_action_has_a_suspension_or_another_rung() -> None:
    gate = Gate()
    gate.engine.propose(draft_for(gate.session, action="isolate_network", rung=2))
    gate.engine.decide()
    gate.engine.authorize()
    with pytest.raises(TransitionRejected):
        gate.session.engine_finish(
            gate.engine.binding, gate.engine.decision, actor="engine", ok=True, detail="x",
            signal_sent=False,
        )  # fmt: skip
    gate.engine.finish()
    for fields in ({"rung": 1}, {"rung": 2, "suspension": "unverified", "reason": None}):
        with pytest.raises(TransitionRejected):
            _verify(gate, **fields)
    assert _verify(gate, rung=2) is State.VERIFYING


def test_the_end_of_a_rung_1_action_records_whether_a_signal_was_sent() -> None:
    gate = Gate().to(State.CONTAINING)
    gate.session.engine_finish(
        gate.engine.binding, gate.engine.decision, actor="engine", ok=True,
        detail="isolated_not_suspended", signal_sent=True,
    )  # fmt: skip
    finished = gate.recorder.of_type("transition")[-1]
    assert (finished["event"], finished["signal_sent"]) == ("action_finished", True)


def test_signal_sent_must_be_a_bool() -> None:
    gate = Gate().to(State.CONTAINING)
    with pytest.raises(TypeError):
        gate.session.engine_finish(
            gate.engine.binding, gate.engine.decision, actor="engine", ok=True, detail="x",
            signal_sent=1,  # type: ignore[arg-type]
        )  # fmt: skip
