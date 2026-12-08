# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Property: ``PolicyMachine`` drives the real engine, session and verifier through anything.

A hypothesis state machine over one ``PolicyEngine`` bound to one ``HuntSession`` (enforce, and a
second run in observe), with the five spy actuators, a fake containment checker, a ManualClock and
the real ``ApprovalVerifier`` reading approvals signed by the real ``ssh-keygen``. The rules
propose (in or out of scope, with or without corroboration, a skip with or without its
justification), decide with every kind of approval, execute, verify (held or failed), conclude,
continue the hunt, abort, record and move either clock. After every step the invariants read the
spies' call logs and the session's evidence:

* no call at rungs 3 and 4 without an ``approval_accepted`` of that proposal, rung, action and
  target, two people at rung 4, and a corroboration citing stored evidence;
* no rung above the highest verified + 1 without a signed skip whose justification is stored;
* every decision has ``eligible <= requested``;
* in ``observe`` no spy is ever called;
* every call follows its ``policy_decision`` (execute) and its ``authorize``, before its
  ``action_finished``, and no decision is carried out twice;
* a proposal out of scope or citing nothing stored leaves ``policy_decision`` reject and opens
  nothing.

The stateless ``evaluate`` property against an oracle lives in
``test_policy_evaluate_properties.py``.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Mapping
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, event, settings
from hypothesis import strategies as st
from hypothesis.stateful import (
    RuleBasedStateMachine,
    invariant,
    precondition,
    rule,
    run_state_machine_as_test,
)

from bladerunner.approval import sshsig
from bladerunner.hunt.canonical import canonical
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.proposals import ApprovalRequest, ProposalRecord
from bladerunner.hunt.session import EvidenceError, Mode, TransitionRejected
from bladerunner.policy.actuators import ACTION_RUNGS, ActionOrder, ActionResult
from bladerunner.policy.doubles import SpyActuator
from bladerunner.policy.engine import (
    DecisionRefused,
    NoOpenProposal,
    ProposalRejected,
)
from bladerunner.policy.loader import Policy
from bladerunner.policy.models import ActionName, Decision, Outcome, Proposal, Rung, Verdict
from tests.test_policy_engine import ACTION_OF, TARGET, WHY, WHY_SHA, Rig, signed_policy

OTHER_UID = "0f6c2b1e-9999-4a2b-9c3d-0123456789ab"
OTHER_SESSION = "hs-00000000000000ff"
SIGNED_ACTIONS = frozenset(a for a, rung in ACTION_RUNGS.items() if rung >= Rung.REVOKE)
# What a decide is given. "reused" resubmits the last approval accepted in this session.
APPROVAL_KINDS = (
    "none", "valid", "valid", "valid", "expired_wall", "expired_mono", "other_uid", "other_rung",
    "other_session", "other_proposal", "reused", "unknown_signer", "no_role", "other_evidence",
    "one_of_two",
)  # fmt: skip
TARGET_KINDS = ("scope",) * 12 + ("other_name", "other_cluster", "other_namespace", "uncited")
# What the run reached, over every example: the reachability check reads it at the end.
REACHED: Counter[str] = Counter()
# Every labelled step of the run (hypothesis ``event`` labels), for the report.
SEEN: Counter[str] = Counter()
# Each distinct payload is signed once per module and principal.
_SIGNED: dict[tuple[bytes, str], bytes] = {}


def signature(data: bytes, key: Path, principal: str) -> bytes:
    cached = _SIGNED.get((data, principal))
    if cached is None:
        cached = _SIGNED[(data, principal)] = sshsig.sign(data, key)
    return cached


def note(label: str) -> None:
    event(label)
    SEEN[label] += 1


def rewrite(data: bytes, changes: Mapping[str, Any]) -> bytes:
    """The canonical bytes of a payload with ``changes`` (nested dicts merged)."""
    fields = json.loads(data.decode("utf-8"))
    for name, value in changes.items():
        if isinstance(value, dict):
            fields[name] = {**fields[name], **value}
        else:
            fields[name] = value
    return canonical(fields)


class PolicyMachine(RuleBasedStateMachine):
    """One engine, one session; anything a caller, a clock or an operator can do to them."""

    mode = Mode.ENFORCE
    policy: Policy
    keys: Mapping[str, Path]

    def __init__(self) -> None:
        super().__init__()
        self.rig = Rig(mode=self.mode, policy=self.policy, keys=self.keys)
        self.session_id = self.rig.session.info.session_id
        # (decision_id, action, events stored when the spy was called)
        self.call_log: list[tuple[str, ActionName, int]] = []
        self.signed: dict[str, bytes] = {}  # payload_sha256 -> the bytes built here
        self.decisions: list[tuple[Decision, tuple[ApprovalRequest, ...]]] = []
        self.executed: list[Decision] = []
        self.last_accepted: ApprovalRequest | None = None
        self.failed_proposals: set[str] = set()
        for spy in self.rig.spies.values():
            spy._apply = self._watched(spy)  # type: ignore[method-assign]

    def _watched(self, spy: SpyActuator) -> Any:
        def apply(order: ActionOrder) -> ActionResult:
            self.call_log.append((order.decision_id, spy.action, len(self.rig.recorder.events)))
            return SpyActuator._apply(spy, order)

        return apply

    # --- Helpers ---

    def view(self) -> Any:
        binding = self.rig.engine._binding
        assert binding is not None
        return self.rig.session.engine_view(binding)

    def events(self) -> list[tuple[int, str, dict[str, Any]]]:
        """The session's own events, with their seq."""
        return [
            (seq, kind, payload)
            for seq, (source, kind, payload) in enumerate(self.rig.recorder.events, 1)
            if source == "session"
        ]

    def approvals_for(self, kind: str) -> list[ApprovalRequest]:
        """Real signed approvals of the open proposal, of ``kind``."""
        session = self.rig.session
        record = session.current_proposal
        if kind == "none" or record is None:
            return []
        if kind == "reused" and self.last_accepted is not None:
            return [self.last_accepted]
        try:
            checkpoint = session.checkpoint(actor="alice", proposal_id=record.proposal_id)
        except TransitionRejected:
            return []
        valid_for = timedelta(minutes=1) if kind == "expired_wall" else timedelta(minutes=5)
        data = session.approval_request(
            record.proposal_id,
            checkpoint,
            action=record.action,
            rung=record.rung,
            target=record.target,
            skip_from_rung=record.skip_from_rung,
            justification_sha256=record.justification_sha256,
            valid_for=valid_for,
        )
        changes: dict[str, Any] = {
            "other_uid": {"target": {"uid": OTHER_UID}},
            "other_rung": {"rung": record.rung % 4 + 1},
            "other_session": {"session_id": OTHER_SESSION},
            "other_proposal": {"proposal_id": f"pr-{int(record.proposal_id[3:]) + 1}"},
            "other_evidence": {"evidence": {"sha256": hashlib.sha256(b"other").hexdigest()}},
            "reused": {"nonce": "0" * 32},  # nothing accepted yet: a nonce of no checkpoint
        }.get(kind, {})
        if changes:
            data = rewrite(data, changes)
        signers = {
            "unknown_signer": ("mallory@operator",),
            "no_role": ("alice@operator",),
            "one_of_two": ("carol@security",),
        }.get(
            kind, ("carol@security", "dave@security") if record.rung == 4 else ("carol@security",)
        )
        request = ApprovalRequest(data, tuple(signature(data, self.keys[p], p) for p in signers))
        self.signed[hashlib.sha256(data).hexdigest()] = data
        if kind == "expired_wall":
            self.rig.clock.wall += timedelta(seconds=61)
        elif kind == "expired_mono":
            self.rig.clock.mono += 301.0
        return [request]

    def proposal(
        self, rung: int, action: str, skip: str, verdicts: int, target_kind: str
    ) -> Proposal:
        rig = self.rig
        target = {
            "other_name": TARGET.model_copy(update={"name": "suspect-1"}),
            "other_cluster": TARGET.model_copy(update={"cluster": "prod"}),
            "other_namespace": TARGET.model_copy(update={"namespace": "payments"}),
        }.get(target_kind, TARGET)
        refs = ("events/999999",) if target_kind == "uncited" else (rig.seen,)
        detectors = ("egress_burst", "token_reuse")[:verdicts]
        corroborations = tuple(
            Verdict(detector=name, verdict="suspicious", evidence_refs=(rig.seen,))
            for name in detectors
        )
        fields: dict[str, Any] = {"skip_from_rung": None, "skip_justification": None,
                                  "justification_sha256": None}  # fmt: skip
        if skip != "none":
            highest = self.view().highest_verified
            start = highest if skip == "from_highest" else 0
            if start < rung:
                fields = {"skip_from_rung": start, "skip_justification": WHY,
                          "justification_sha256": WHY_SHA}  # fmt: skip
        return Proposal(
            action=action, rung=rung, target=target, evidence_refs=refs,
            corroborations=corroborations, **fields,
        )  # fmt: skip

    # --- Rules ---

    @rule(
        rung=st.integers(1, 4),
        odd_action=st.sampled_from([None] * 4 + list(ActionName)),
        skip=st.sampled_from(["none", "from_highest", "from_highest", "from_zero"]),
        verdicts=st.sampled_from([0, 1, 1, 2]),
        target_kind=st.sampled_from(TARGET_KINDS),
    )
    def propose(
        self, rung: int, odd_action: ActionName | None, skip: str, verdicts: int, target_kind: str
    ) -> None:
        action = ACTION_OF[rung] if odd_action is None else odd_action.value
        self._propose(self.proposal(rung, action, skip, verdicts, target_kind), target_kind)

    def _propose(self, proposal: Proposal, target_kind: str) -> ProposalRecord | None:
        rig = self.rig
        before = rig.session.state
        opened = len(rig.recorder.of_type("proposal_opened"))
        try:
            record = rig.engine.propose(proposal)
        except ProposalRejected as rejected:
            assert target_kind != "scope"
            seq, kind, payload = self.events()[-1]
            assert kind == "policy_decision" and seq == len(rig.recorder.events)
            assert (payload["stage"], payload["outcome"], payload["reasons"]) == (
                "propose", "reject", [rejected.reason],
            )  # fmt: skip
            assert len(rig.recorder.of_type("proposal_opened")) == opened
            assert rig.session.state is before
            note(f"propose rejected: {rejected.reason}")
            return None
        except TransitionRejected:
            # Out of observing; out of scope too once the session closed.
            assert target_kind == "scope" or rig.session.state is State.CLOSED
            assert len(rig.recorder.of_type("proposal_opened")) == opened
            return None
        assert target_kind == "scope"
        return record

    @rule(kind=st.sampled_from(APPROVAL_KINDS))
    def decide(self, kind: str) -> None:
        self._decide(kind)

    def _decide(self, kind: str) -> Decision | None:
        rig = self.rig
        record = rig.session.current_proposal
        approvals = tuple(self.approvals_for(kind))
        try:
            decision = rig.engine.decide(record.proposal_id if record else "pr-1", approvals)
        except (NoOpenProposal, TransitionRejected):
            return None
        assert decision.eligible <= decision.requested
        if self.mode is Mode.OBSERVE:
            assert decision.outcome is not Outcome.EXECUTE
        if decision.outcome is Outcome.REJECT:
            assert rig.session.state in (State.OBSERVING, State.CLOSED)
        why = "" if decision.outcome is Outcome.EXECUTE else f" {','.join(decision.reasons)}"
        note(f"decide {kind}: rung {int(decision.requested)} {decision.outcome.value}{why}")
        self.decisions.append((decision, approvals))
        return decision

    @precondition(lambda self: bool(self.decisions))
    @rule(
        pick=st.sampled_from(["last"] * 3 + ["first"]),
        given=st.sampled_from(["as_needed"] * 3 + ["same", "none", "fresh"]),
    )
    def execute(self, pick: str, given: str) -> None:
        decision, used = self.decisions[-1 if pick == "last" else 0]
        if given == "as_needed":
            approvals = used if decision.requires_signature else ()
        elif given == "same":
            approvals = used
        elif given == "none":
            approvals = ()
        else:
            approvals = tuple(self.approvals_for("valid"))
        self._execute(decision, approvals)

    def _execute(self, decision: Decision, approvals: tuple[ApprovalRequest, ...]) -> None:
        rig = self.rig
        calls = len(self.call_log)
        view = self.view()
        failed_before = decision.proposal_id in self.failed_proposals
        try:
            rig.engine.execute(decision, approvals)
        except DecisionRefused as refused:
            assert len(self.call_log) == calls
            note(f"execute refused: {refused.reason}")
            return
        self.executed.append(decision)
        if approvals:
            self.last_accepted = approvals[0]
        rung = int(decision.requested)
        if len(self.call_log) > calls:
            if rung >= Rung.REVOKE:
                REACHED[f"signed rung {rung} executed"] += 1
            if rung > view.highest_verified + 1:
                REACHED["signed skip executed"] += 1
            if failed_before:
                REACHED["retry after containment_failed executed"] += 1
            note(f"executed rung {rung}")

    @precondition(lambda self: bool(self.executed))
    @rule(held=st.sampled_from([True, True, False]))
    def verify(self, held: bool) -> None:
        decision = self.executed[-1]
        self.rig.checker.answers[decision.decision_id] = held
        try:
            result = self.rig.engine.verify(decision)
        except DecisionRefused:
            return
        assert result.held is held
        if not held:
            self.failed_proposals.add(decision.proposal_id)
            REACHED["containment_failed"] += 1
        note(f"verified held={held}")

    @precondition(lambda self: bool(self.executed))
    @rule()
    def conclude(self) -> None:
        try:
            self.rig.engine.conclude(self.executed[-1])
        except DecisionRefused:
            return
        assert self.rig.session.state is State.CLOSED
        note("concluded")

    @precondition(lambda self: bool(self.executed))
    @rule()
    def continue_hunt(self) -> None:
        try:
            self.rig.engine.continue_hunt(self.executed[-1])
        except DecisionRefused:
            return
        assert self.mode is Mode.ENFORCE
        REACHED["continue_hunt"] += 1
        note("continue_hunt")

    @rule(
        held=st.sampled_from([True, True, False]),
        goal=st.sampled_from(["next", "skip3", "skip4"]),
        then=st.sampled_from(["continue", "continue", "continue", "conclude"]),
        kind=st.sampled_from(("valid",) * 12 + APPROVAL_KINDS),
        justify=st.sampled_from([True, True, False]),
        verdicts=st.sampled_from([1, 1, 1, 2, 0]),
    )
    def forward(
        self, held: bool, goal: str, then: str, kind: str, justify: bool, verdicts: int
    ) -> None:
        """The next step of a hunt that goes well, so that the deep states are reached."""
        state = self.rig.session.state
        if state is State.OBSERVING:
            highest = self.view().highest_verified
            rung = min(highest + 1, 4)
            if goal != "next":
                rung = max(rung, {"skip3": 3, "skip4": 4}[goal])
            skip = "from_highest" if justify and rung > highest + 1 else "none"
            proposal = self.proposal(rung, ACTION_OF[rung], skip, verdicts, "scope")
            self._propose(proposal, "scope")
        elif state is State.PROPOSAL:
            decision = self._decide(kind)
            if decision is not None and decision.outcome is Outcome.EXECUTE:
                needed = self.decisions[-1][1] if decision.requires_signature else ()
                self._execute(decision, needed)
        elif state is State.VERIFYING and self.executed:
            last = self.executed[-1].decision_id
            verified = [p for _, k, p in self.events() if k == "containment_verified"]
            if not any(p["decision_id"] == last for p in verified):
                self.verify(held)
            elif then == "continue":
                self.continue_hunt()
            else:
                self.conclude()

    @rule(what=st.sampled_from(["abort", "reject", "record", "record"]))
    def interrupt(self, what: str) -> None:
        """An operator aborts or rejects, or a sensor stores an observation."""
        session = self.rig.session
        if what == "abort":
            if session.state is not State.CLOSED:
                session.apply(Event.ABORT, actor="alice")
            assert session.state is State.CLOSED
        elif what == "reject":
            try:
                session.apply(Event.REJECT, actor="alice")
            except TransitionRejected:
                assert session.state is not State.PROPOSAL
        else:
            try:
                session.record("netflow", "observation", {"bytes_out": 1})
            except EvidenceError:
                assert session.state is State.CLOSED

    @rule(
        clock=st.sampled_from(["wall", "mono", "both"]),
        seconds=st.sampled_from([1, 30, 61, 301, 601, 1800]),
    )
    def advance(self, clock: str, seconds: int) -> None:
        """Either clock, or both, moves on: approvals, deadlines and the TTL run out."""
        if clock in ("wall", "both"):
            self.rig.clock.wall += timedelta(seconds=seconds)
        if clock in ("mono", "both"):
            self.rig.clock.mono += float(seconds)

    # --- Invariants ---

    def _decision_of(self, decision_id: str, upto: int) -> dict[str, Any] | None:
        for seq, kind, payload in self.events():
            if seq > upto:
                break
            if kind == "policy_decision" and payload.get("decision", {}).get("decision_id") == (
                decision_id
            ):
                return {"seq": seq, **payload["decision"]}
        return None

    def _authorize_of(self, decision_id: str, upto: int) -> tuple[int, dict[str, Any]] | None:
        for seq, kind, payload in self.events():
            if seq > upto:
                break
            if (kind, payload.get("event"), payload.get("decision_id")) == (
                "transition", "authorize", decision_id,
            ):  # fmt: skip
                return seq, payload
        return None

    def _proposal_of(self, proposal_id: str, upto: int) -> dict[str, Any]:
        opened = [
            payload
            for seq, kind, payload in self.events()
            if seq < upto and kind == "proposal_opened" and payload["proposal_id"] == proposal_id
        ]
        assert opened, f"{proposal_id} was never opened"
        return opened[-1]

    def _accepted(self, seqs: list[int]) -> list[dict[str, Any]]:
        found = []
        for seq in seqs:
            source, kind, payload = self.rig.recorder.events[seq - 1]
            assert (source, kind) == ("session", "approval_accepted")
            found.append(payload)
        return found

    def _signed_fields(self, accepted: Mapping[str, Any]) -> dict[str, Any]:
        data = self.signed[str(accepted["payload_sha256"])]
        fields: dict[str, Any] = json.loads(data.decode("utf-8"))
        return fields

    @invariant()
    def every_call_follows_its_decision_and_authorize(self) -> None:
        spied = sorted(
            (order.decision_id, spy.action, method)
            for spy in self.rig.spies.values()
            for method, order in spy.calls
        )
        assert spied == sorted((d, a, "apply") for d, a, _ in self.call_log)
        ids = [decision_id for decision_id, _, _ in self.call_log]
        assert len(ids) == len(set(ids)), "a decision was carried out twice"
        for decision_id, action, upto in self.call_log:
            decision = self._decision_of(decision_id, upto)
            assert decision is not None and decision["outcome"] == "execute"
            authorize = self._authorize_of(decision_id, upto)
            assert authorize is not None and decision["seq"] < authorize[0]
            assert not any(
                kind == "transition" and p["event"] == "action_finished"
                and p.get("decision_id") == decision_id
                for seq, kind, p in self.events() if seq <= upto
            )  # fmt: skip
            proposal = self._proposal_of(decision["proposal_id"], authorize[0])
            assert proposal["action"] == action.value

    @invariant()
    def signed_rungs_need_an_accepted_approval_and_a_corroboration(self) -> None:
        for decision_id, action, upto in self.call_log:
            if action not in SIGNED_ACTIONS:
                continue
            decision = self._decision_of(decision_id, upto)
            authorize = self._authorize_of(decision_id, upto)
            assert decision is not None and authorize is not None
            seq, transition = authorize
            proposal = self._proposal_of(decision["proposal_id"], seq)
            accepted = self._accepted(list(transition["approval_seqs"]))
            assert accepted, f"{decision_id} ran {action.value} without an approval"
            people: set[str] = set()
            for payload in accepted:
                assert (payload["proposal_id"], payload["action"], payload["rung"]) == (
                    proposal["proposal_id"], action.value, proposal["rung"],
                )  # fmt: skip
                signed = self._signed_fields(payload)
                assert signed["session_id"] == self.session_id
                assert signed["target"] == proposal["target"]
                people.update(payload["principals"])
            if proposal["rung"] in self.policy.two_person_rungs:
                assert len(people) >= 2
            assert proposal["corroborations"], f"{decision_id} ran without a corroboration"
            for verdict in proposal["corroborations"]:
                for ref in verdict["evidence_refs"]:
                    number = int(ref.split("/")[1])
                    assert 1 <= number < seq
                    assert self.rig.recorder.events[number - 1][0] != "session"

    @invariant()
    def no_rung_is_skipped_without_a_signed_justified_skip(self) -> None:
        highest = 0
        for seq, kind, payload in self.events():
            if kind == "containment_verified" and payload["held"] is True:
                highest = max(highest, payload["rung"])
            if not (kind == "transition" and payload["event"] == "authorize"):
                continue
            decision = self._decision_of(payload["decision_id"], seq)
            assert decision is not None
            proposal = self._proposal_of(decision["proposal_id"], seq)
            if proposal["rung"] <= highest + 1:
                continue
            text, digest = proposal["skip_justification"], proposal["justification_sha256"]
            assert text and text.strip() and proposal["skip_from_rung"] is not None
            assert hashlib.sha256(text.encode("utf-8")).hexdigest() == digest
            signing = [
                self._signed_fields(p)
                for s, k, p in self.events()
                if s < seq and k == "approval_accepted"
                and p["proposal_id"] == proposal["proposal_id"]
            ]  # fmt: skip
            assert any(
                fields["skip_from_rung"] == proposal["skip_from_rung"]
                and fields["justification_sha256"] == digest
                for fields in signing
            ), f"rung {proposal['rung']} above {highest} without a signed skip"

    @invariant()
    def eligible_never_exceeds_requested(self) -> None:
        for _, kind, payload in self.events():
            if kind == "policy_decision" and "decision" in payload:
                assert payload["decision"]["eligible"] <= payload["decision"]["requested"]

    @invariant()
    def observe_never_calls_an_actuator(self) -> None:
        if self.mode is Mode.OBSERVE:
            assert self.call_log == []
            assert all(spy.calls == [] for spy in self.rig.spies.values())
            assert not any(
                kind == "transition" and p["event"] == "authorize" for _, kind, p in self.events()
            )


class ObservePolicyMachine(PolicyMachine):
    mode = Mode.OBSERVE


def _settings(examples: int) -> settings:
    return settings(
        max_examples=examples,
        stateful_step_count=20,
        deadline=None,
        derandomize=True,
        # Each example opens a session and runs ssh-keygen: slow by design, not a bad strategy.
        suppress_health_check=[HealthCheck.too_slow],
    )


@pytest.fixture(scope="module")
def signed(tmp_path_factory: pytest.TempPathFactory, approval_keys: dict[str, Path]) -> Policy:
    """The shipped policy with alice (operator), carol and dave (security) as its signers."""
    return signed_policy(tmp_path_factory.mktemp("policy-machine"), approval_keys)


def run(
    machine: type[PolicyMachine], policy: Policy, keys: Mapping[str, Path], examples: int
) -> None:
    class Bound(machine):  # type: ignore[valid-type,misc]
        pass

    Bound.policy, Bound.keys = policy, keys
    run_state_machine_as_test(Bound, settings=_settings(examples))


def test_policy_machine_enforce(signed: Policy, approval_keys: dict[str, Path]) -> None:
    REACHED.clear()
    SEEN.clear()
    run(PolicyMachine, signed, approval_keys, examples=200)
    # The run is not vacuous: it reached the states that matter.
    for state in (
        "signed rung 3 executed",
        "signed rung 4 executed",
        "signed skip executed",
        "containment_failed",
        "retry after containment_failed executed",
        "continue_hunt",
    ):
        assert REACHED[state] > 0, (state, dict(REACHED))
    print(f"\nPolicyMachine reached: {dict(sorted(REACHED.items()))}")
    print("\n".join(f"  {count:5d}  {label}" for label, count in sorted(SEEN.items())))


def test_policy_machine_observe(signed: Policy, approval_keys: dict[str, Path]) -> None:
    run(ObservePolicyMachine, signed, approval_keys, examples=30)
