# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``PolicyEngine``: the only path from a proposal to an actuator (§7.4 bis)."""

from __future__ import annotations

import hashlib
import shutil
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from bladerunner.approval import sshsig
from bladerunner.approval.doubles import StaticTargetResolver
from bladerunner.approval.reasons import ReasonCode
from bladerunner.approval.verifier import ApprovalVerifier
from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.evidence import EvidenceStore, timeline
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.proposals import ApprovalRequest, ProposalRecord, TargetRef
from bladerunner.hunt.session import (
    EngineAlreadyBound,
    HuntSession,
    Mode,
    Scope,
    TransitionRejected,
)
from bladerunner.policy.doubles import SpyActuator, make_spies
from bladerunner.policy.engine import (
    ENGINE_ACTOR,
    EngineError,
    NoOpenProposal,
    PolicyEngine,
    ProposalRejected,
)
from bladerunner.policy.loader import Policy, load_policy
from bladerunner.policy.models import ActionName, Decision, Outcome, Proposal, Rung, Verdict
from tests.hunt_fakes import FakeRecorder, verify_approval

REPO_POLICIES = Path(__file__).resolve().parent.parent / "policies"
POLICY = load_policy(REPO_POLICIES)
START = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)
TTL = timedelta(minutes=30)
SCOPE = Scope(namespace="agents", kind="Pod", name="suspect-0")
UID = "0f6c2b1e-1111-4a2b-9c3d-0123456789ab"
TARGET = TargetRef(cluster="local", namespace="agents", kind="Pod", name="suspect-0", uid=UID)
ACTION_OF = {1: "suspend", 2: "isolate_network", 3: "revoke_access", 4: "terminate"}
WHY = "the agent is copying credentials out right now"
WHY_SHA = hashlib.sha256(WHY.encode("utf-8")).hexdigest()


class MemoryNonces:
    def __init__(self) -> None:
        self.spent: set[tuple[str, str]] = set()

    def consume(self, session_id: str, nonce: str) -> bool:
        if (session_id, nonce) in self.spent:
            return False
        self.spent.add((session_id, nonce))
        return True


def signed_policy(
    tmp_path: Path,
    keys: Mapping[str, Path],
    principals: Sequence[str] = ("alice@operator", "carol@security", "dave@security"),
) -> Policy:
    """The shipped policy, with the test principals as its signers."""
    folder = tmp_path / "policies"
    shutil.copytree(REPO_POLICIES, folder)
    lines = []
    for principal in principals:
        public = keys[principal].with_name(keys[principal].name + ".pub").read_text().split()
        lines.append(f'{principal} namespaces="{sshsig.NAMESPACE}" {public[0]} {public[1]}\n')
    (folder / "allowed_signers").write_text("".join(lines), encoding="utf-8")
    return load_policy(folder)


def signed_rig(tmp_path: Path, keys: dict[str, Path], **options: Any) -> Rig:
    """A rig whose policy knows the test signers."""
    return Rig(policy=signed_policy(tmp_path, keys), keys=keys, **options)


class Rig:
    """A session in ``observing`` with one stored observation, and an engine bound to it."""

    def __init__(
        self,
        mode: Mode = Mode.ENFORCE,
        policy: Policy = POLICY,
        keys: Mapping[str, Path] | None = None,
        checker: Any = None,
        actuators: Sequence[Any] | None = None,
        evidence: Path | None = None,
        order_key: Any = None,
    ) -> None:
        from bladerunner.policy.doubles import FakeContainmentChecker

        self.clock = ManualClock(START, 1000.0)
        self.recorder = FakeRecorder()
        self.keys = keys or {}
        self.policy = policy
        self.nonces = MemoryNonces()
        self.resolver = StaticTargetResolver({("local", "agents", "Pod", "suspect-0"): UID})
        self.verifier = ApprovalVerifier(
            policy.signers_path,
            policy.signers,
            policy.signer_roles,
            self.nonces,
            self.resolver,
            max_validity=policy.approval_validity,
            two_person_rungs=policy.two_person_rungs,
        )
        self.spies = make_spies()
        self.checker = checker if checker is not None else FakeContainmentChecker()
        self.engine = PolicyEngine(
            policy,
            list(self.spies.values()) if actuators is None else actuators,
            self.verifier,
            self.checker,
            self.clock,
            order_key=order_key,
        )
        self.session = HuntSession(
            SCOPE,
            TTL,
            opened_by="alice",
            open_recorder=lambda info: (
                self.recorder
                if evidence is None
                else EvidenceStore(evidence, info, clock=self.clock)
            ),
            clock=self.clock,
            mode=mode,
            policy=policy.ref(),
        )
        self.engine.bind(self.session)
        self.session.apply(Event.PREPARE, actor="alice")
        self.session.apply(Event.SENSORS_READY, actor="alice")
        self.seen = self.session.record("netflow", "observation", {"bytes_out": 10_000_000})

    def run_signed(self) -> Any:
        """Execute the open proposal with a signature: after a failure it is the only way."""
        record = self.session.current_proposal
        assert record is not None
        approval = self.approval(record, "carol@security")
        decision = self.engine.decide(record.proposal_id, [approval])
        assert self.engine.execute(decision, [approval]).decision_id == decision.decision_id
        return decision

    def proposal(self, rung: int = 1, **changes: Any) -> Proposal:
        fields: dict[str, Any] = {
            "action": ACTION_OF[rung],
            "rung": rung,
            "target": TARGET,
            "evidence_refs": (self.seen,),
            "skip_from_rung": None,
            "justification_sha256": None,
            "corroborations": (self.verdict(),) if rung >= 3 else (),
            "skip_justification": None,
        }
        fields.update(changes)
        return Proposal(**fields)

    def verdict(self, detector: str = "egress_burst") -> Verdict:
        return Verdict(detector=detector, verdict="suspicious", evidence_refs=(self.seen,))

    def approval(self, record: ProposalRecord, *principals: str, **changes: Any) -> ApprovalRequest:
        """A real signed approval of ``record`` on a fresh checkpoint."""
        checkpoint = self.session.checkpoint(actor="alice", proposal_id=record.proposal_id)
        options: dict[str, Any] = {"valid_for": timedelta(minutes=5)}
        options.update(changes)
        data = self.session.approval_request(
            record.proposal_id,
            checkpoint,
            action=record.action,
            rung=record.rung,
            target=record.target,
            skip_from_rung=record.skip_from_rung,
            justification_sha256=record.justification_sha256,
            **options,
        )
        signatures = tuple(sshsig.sign(data, self.keys[p]) for p in principals)
        return ApprovalRequest(data, signatures)

    def types(self) -> list[str]:
        return [event_type for _, event_type, _ in self.recorder.events]

    def decisions(self) -> list[dict[str, Any]]:
        return self.recorder.of_type("policy_decision")

    def calls(self) -> list[tuple[str, Any]]:
        return [call for spy in self.spies.values() for call in spy.calls]


# --- Construction and binding -------------------------------------------------------------


def test_one_actuator_per_action() -> None:
    spies = make_spies()
    twice = [*spies.values(), make_spies()[ActionName.SUSPEND]]
    with pytest.raises(ValueError, match="two actuators"):
        Rig(actuators=twice)


def test_an_actuator_on_the_wrong_rung_is_refused() -> None:
    wrong = make_spies()[ActionName.SUSPEND]
    wrong.rung = Rung.TERMINATE
    with pytest.raises(ValueError, match="wrong rung"):
        Rig(actuators=[wrong])


def test_an_actuator_must_be_a_guarded_actuator() -> None:
    class Duck:
        action = ActionName.SUSPEND
        rung = Rung.SUSPEND

        def apply(self, order: Any) -> Any: ...

    class NoApply:
        action = ActionName.SUSPEND
        rung = Rung.SUSPEND

    for bad in (Duck(), NoApply(), object()):
        with pytest.raises(TypeError, match="GuardedActuator"):
            Rig(actuators=[bad])  # type: ignore[list-item]


def test_the_engine_checks_what_it_is_given() -> None:
    rig = Rig()
    spies = list(make_spies().values())
    for bad in (
        lambda: PolicyEngine(POLICY.ref(), spies, rig.verifier, rig.checker, rig.clock),  # type: ignore[arg-type]
        lambda: PolicyEngine(POLICY, spies, object(), rig.checker, rig.clock),  # type: ignore[arg-type]
        lambda: PolicyEngine(POLICY, spies, rig.verifier, object(), rig.clock),
        lambda: PolicyEngine(POLICY, spies, rig.verifier, rig.checker, object()),  # type: ignore[arg-type]
    ):
        with pytest.raises(TypeError):
            bad()
    assert rig.engine.policy is POLICY


def test_two_engines_cannot_bind_one_session() -> None:
    rig = Rig()
    other = PolicyEngine(POLICY, [], rig.verifier, rig.checker, rig.clock)
    with pytest.raises(EngineAlreadyBound):
        other.bind(rig.session)
    with pytest.raises(EngineError):
        other.propose(rig.proposal())


def test_an_engine_binds_one_session() -> None:
    rig, second = Rig(), Rig()
    with pytest.raises(EngineError):
        rig.engine.bind(second.session)
    with pytest.raises(TypeError):
        rig.engine.bind(object())  # type: ignore[arg-type]


def test_bind_needs_the_same_policy_and_clock() -> None:
    rig = Rig()
    other_policy = Policy(**{**vars(POLICY), "sha256": "a" * 64})
    session = HuntSession(
        SCOPE, TTL, opened_by="alice", open_recorder=lambda info: FakeRecorder(),
        clock=rig.clock, policy=other_policy.ref(),
    )  # fmt: skip
    engine = PolicyEngine(POLICY, [], rig.verifier, rig.checker, rig.clock)
    with pytest.raises(ValueError, match="policy"):
        engine.bind(session)
    session = HuntSession(
        SCOPE, TTL, opened_by="alice", open_recorder=lambda info: FakeRecorder(),
        clock=ManualClock(START), policy=POLICY.ref(),
    )  # fmt: skip
    with pytest.raises(ValueError, match="clock"):
        engine.bind(session)
    # Neither failure used up the session's binding.
    session.bind_engine()


def test_a_bound_engine_still_refuses_apply_of_a_gated_event() -> None:
    rig = Rig()
    rig.engine.propose(rig.proposal())
    with pytest.raises(TransitionRejected):
        rig.session.apply(Event.AUTHORIZE, actor="mallory")
    assert rig.session.state is State.PROPOSAL


# --- propose ------------------------------------------------------------------------------


def test_propose_opens_the_whole_proposal() -> None:
    rig = Rig()
    proposal = rig.proposal(
        2, skip_from_rung=0, skip_justification=WHY, justification_sha256=WHY_SHA,
        corroborations=(rig.verdict(),),
    )  # fmt: skip
    record = rig.engine.propose(proposal)
    assert (record.proposal_id, record.rung, record.target) == ("pr-1", 2, TARGET)
    opened = rig.recorder.of_type("proposal_opened")[-1]
    assert opened["actor"] == ENGINE_ACTOR
    assert opened["target"] == TARGET.model_dump()
    declared = {**rig.verdict().model_dump(mode="json"), "declared_by": "proposer"}
    assert opened["corroborations"] == [declared]
    assert (opened["skip_justification"], opened["justification_sha256"]) == (WHY, WHY_SHA)
    assert rig.session.state is State.PROPOSAL


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"target": TARGET.model_copy(update={"name": "other"})}, "target_out_of_scope"),
        ({"target": TARGET.model_copy(update={"cluster": "prod"})}, "target_out_of_scope"),
        ({"evidence_refs": ("events/999999",)}, "evidence_missing"),
    ],
)
def test_out_of_scope_or_uncited_is_rejected_in_the_evidence(
    changes: dict[str, Any], reason: str
) -> None:
    rig = Rig()
    with pytest.raises(ProposalRejected) as caught:
        rig.engine.propose(rig.proposal(**changes))
    assert caught.value.reason == reason
    (decision,) = rig.decisions()
    assert (decision["outcome"], decision["reasons"], decision["stage"]) == (
        "reject",
        [reason],
        "propose",
    )
    assert decision["proposal"]["action"] == "suspend"
    assert rig.recorder.of_type("proposal_opened") == []
    assert rig.session.state is State.OBSERVING


def test_a_corroboration_must_cite_stored_evidence() -> None:
    rig = Rig()
    verdict = Verdict(detector="d", verdict="v", evidence_refs=("events/424242",))
    with pytest.raises(ProposalRejected, match="evidence_missing"):
        rig.engine.propose(rig.proposal(corroborations=(verdict,)))


def test_a_namespace_outside_the_allow_list_is_rejected() -> None:
    narrow = Policy(**{**vars(POLICY), "huntable": frozenset({"agents"})})
    rig = Rig()
    # The session's own namespace is huntable; a policy that no longer lists it rejects.
    rig.engine._policy = Policy(**{**vars(narrow), "huntable": frozenset({"other"})})
    with pytest.raises(ProposalRejected, match="namespace_not_huntable"):
        rig.engine.propose(rig.proposal())


def test_an_invalid_proposal_is_rejected_in_the_evidence() -> None:
    rig = Rig()
    broken = Proposal.model_construct(**{**dict(rig.proposal()), "rung": 9})
    with pytest.raises(ProposalRejected, match="invalid_proposal"):
        rig.engine.propose(broken)
    assert rig.decisions()[-1]["proposal"] is None
    with pytest.raises(TypeError):
        rig.engine.propose(dict(rig.proposal()))  # type: ignore[arg-type]


# --- decide -------------------------------------------------------------------------------


def test_decide_records_the_decision_without_its_mac() -> None:
    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    assert (decision.outcome, decision.eligible, decision.reasons) == (
        Outcome.EXECUTE,
        Rung.SUSPEND,
        ("execute_notice",),
    )
    assert decision.mac is not None
    recorded = rig.decisions()[-1]
    assert recorded["decision"]["decision_id"] == decision.decision_id
    assert recorded["decision"]["outcome"] == "execute"
    assert "mac" not in recorded["decision"]
    assert decision.mac not in repr(rig.recorder.events)
    assert rig.calls() == []


def test_decide_needs_the_open_proposal() -> None:
    rig = Rig()
    with pytest.raises(NoOpenProposal):
        rig.engine.decide("pr-1")
    record = rig.engine.propose(rig.proposal())
    with pytest.raises(NoOpenProposal):
        rig.engine.decide("pr-2")
    with pytest.raises(TypeError):
        rig.engine.decide(1)  # type: ignore[arg-type]
    rig.engine.decide(record.proposal_id)


def test_decide_reads_the_ttl_and_closes_an_expired_session() -> None:
    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    rig.clock.advance(TTL)
    with pytest.raises((NoOpenProposal, TransitionRejected)):
        rig.engine.decide(record.proposal_id)
    assert rig.session.state is State.CLOSED


def test_a_reject_decision_closes_the_proposal() -> None:
    rig = Rig()
    # Step 5: the action is not one of the rung's in the policy.
    record = rig.engine.propose(rig.proposal(1, action="isolate_network"))
    decision = rig.engine.decide(record.proposal_id)
    assert (decision.outcome, decision.reasons) == (Outcome.REJECT, ("action_not_in_rung",))
    assert rig.session.state is State.OBSERVING


def test_observe_only_proposes_at_every_rung() -> None:
    rig = Rig(mode=Mode.OBSERVE)
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    assert decision.outcome is Outcome.PROPOSE_ONLY
    assert "observe_mode" in decision.reasons


def test_the_ladder_comes_from_the_session_records() -> None:
    rig = Rig()
    record = rig.engine.propose(rig.proposal(2))
    decision = rig.engine.decide(record.proposal_id)
    # Nothing verified yet: rung 2 skips rung 1, and a skip needs a signature.
    assert decision.outcome is Outcome.PROPOSE_ONLY
    assert "skip_not_signed" in decision.reasons
    assert decision.eligible == Rung.SUSPEND


def test_decide_checks_approvals_without_spending_them(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    rig = Rig(policy=signed_policy(tmp_path, approval_keys), keys=approval_keys)
    record = rig.engine.propose(rig.proposal(3, skip_from_rung=0, skip_justification=WHY,
                                             justification_sha256=WHY_SHA))  # fmt: skip
    good = rig.approval(record, "carol@security")
    unsigned = ApprovalRequest(good.payload, ())
    decision = rig.engine.decide(record.proposal_id, [good, unsigned])
    assert decision.outcome is Outcome.EXECUTE
    assert rig.nonces.spent == set()
    assert rig.recorder.of_type("approval_accepted") == []
    notes = rig.decisions()[-1]["approvals"]
    assert [note["rejected"] for note in notes] == [None, "bad_signature"]
    # The nonce is still unspent: the verifier would accept it now.
    assert rig.verifier.precheck(good, rig.session) is None


def test_a_two_person_rung_with_one_covering_signer_is_refused(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    """The two-person rule always needs two principals, even when only one can sign the rung."""
    policy = signed_policy(tmp_path, approval_keys, ("alice@operator", "carol@security"))
    assert 4 in policy.two_person_rungs
    rig = Rig(policy=policy, keys=approval_keys)
    record = skip_to(rig, 4)
    approval = rig.approval(record, "carol@security")
    assert rig.verifier.precheck(approval, rig.session) is ReasonCode.TWO_PERSON_MISSING
    decision = rig.engine.decide(record.proposal_id, [approval])
    assert decision.outcome is not Outcome.EXECUTE
    (note,) = rig.decisions()[-1]["approvals"]
    assert note["rejected"] == "two_person_missing"
    from bladerunner.policy.engine import DecisionRefused

    with pytest.raises(DecisionRefused, match="not_executable"):
        rig.engine.execute(decision, [approval])
    assert rig.calls() == []
    assert rig.nonces.spent == set()


def test_decide_takes_only_signed_bytes() -> None:
    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    with pytest.raises(TypeError):
        rig.engine.decide(record.proposal_id, [object()])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        rig.engine.decide(record.proposal_id, b"bytes")  # type: ignore[arg-type]


def _refusal(call: Any) -> str | None:
    """The reason of the ``DecisionRefused`` that ``call`` raises, or None if it returns."""
    from bladerunner.policy.engine import DecisionRefused

    try:
        call()
    except DecisionRefused as exc:
        return exc.reason
    return None


def test_too_many_approvals_are_refused_before_any_signature_check(
    tmp_path: Path, approval_keys: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    from bladerunner.approval.verifier import MAX_SIGNATURES

    rig = Rig(policy=signed_policy(tmp_path, approval_keys), keys=approval_keys)
    record = skip_to(rig, 3)
    good = rig.approval(record, "carol@security")
    decision = rig.engine.decide(record.proposal_id, [good])
    spawned: list[list[str]] = []
    real = sshsig._spawn

    def spy(argv: list[str], payload: bytes | None) -> Any:
        spawned.append(argv)
        return real(argv, payload)

    monkeypatch.setattr(sshsig, "_spawn", spy)
    many = [good] * 50
    assert _refusal(lambda: rig.engine.decide(record.proposal_id, many)) == "too_many_approvals"
    assert _refusal(lambda: rig.engine.execute(decision, many)) == "too_many_approvals"
    assert spawned == []
    assert rig.nonces.spent == set()
    over = [good] * (MAX_SIGNATURES + 1)
    assert _refusal(lambda: rig.engine.decide(record.proposal_id, over)) == "too_many_approvals"
    assert spawned == []


def test_decisions_are_numbered_by_the_session() -> None:
    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    first = rig.engine.decide(record.proposal_id)
    second = rig.engine.decide(record.proposal_id)
    assert (first.decision_id, second.decision_id) == ("dc-1", "dc-2")
    assert isinstance(first, Decision)


def test_a_proposal_replaced_meanwhile_is_not_decided(monkeypatch: pytest.MonkeyPatch) -> None:
    rig = Rig()
    first = rig.engine.propose(rig.proposal(1, action="isolate_network"))
    stale = rig.session.engine_view(rig.engine._binding)  # type: ignore[arg-type]
    rig.engine.decide(first.proposal_id)  # a reject: the proposal is closed
    rig.engine.propose(rig.proposal())
    monkeypatch.setattr(rig.session, "engine_view", lambda binding: stale)
    with pytest.raises(NoOpenProposal):
        rig.engine.decide(first.proposal_id)


def test_the_clocks_must_give_floats() -> None:
    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    rig.clock.mono = 1001  # type: ignore[assignment]
    with pytest.raises(TypeError, match="floats"):
        rig.engine.decide(record.proposal_id)


def test_only_the_verifier_makes_a_checked_approval() -> None:
    from bladerunner.approval.verifier import CheckedApproval

    with pytest.raises(TypeError):
        CheckedApproval(object(), None, ())  # type: ignore[arg-type]


# --- execute ------------------------------------------------------------------------------


def watch(rig: Rig) -> list[str]:
    """Make every spy check, when it is called, that the evidence already holds its decision
    (outcome execute) and its authorize. Returns the decision ids it saw."""
    from bladerunner.policy.doubles import SpyActuator

    seen: list[str] = []

    def checked(spy: SpyActuator, order: Any) -> Any:
        decisions = [
            n for n, (_, t, p) in enumerate(rig.recorder.events)
            if t == "policy_decision" and p.get("decision", {}).get("decision_id") == order.decision_id
            and p["decision"]["outcome"] == "execute"
        ]  # fmt: skip
        authorized = [
            n for n, (_, t, p) in enumerate(rig.recorder.events)
            if t == "transition" and p["event"] == "authorize"
            and p.get("decision_id") == order.decision_id
        ]  # fmt: skip
        assert decisions and authorized and decisions[0] < authorized[0]
        assert not any(
            t == "transition" and p["event"] == "action_finished"
            and p.get("decision_id") == order.decision_id
            for _, t, p in rig.recorder.events
        )  # fmt: skip
        seen.append(order.decision_id)
        return SpyActuator._apply(spy, order)

    for spy in rig.spies.values():
        spy._apply = lambda order, spy=spy: checked(spy, order)  # type: ignore[method-assign]
    return seen


def skip_to(rig: Rig, rung: int, action: str | None = None) -> ProposalRecord:
    """Propose ``rung`` straight from rung 0, with a written justification."""
    proposal = rig.proposal(
        rung, action=action or ACTION_OF[rung], skip_from_rung=0, skip_justification=WHY,
        justification_sha256=WHY_SHA,
    )  # fmt: skip
    return rig.engine.propose(proposal)


def test_execute_calls_the_one_actuator_with_a_capability_after_its_evidence() -> None:
    rig = Rig()
    seen = watch(rig)
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    result = rig.engine.execute(decision)
    assert (result.decision_id, result.action, result.ok, result.detail) == (
        decision.decision_id, ActionName.SUSPEND, True, "suspended_and_isolated",
    )  # fmt: skip
    assert seen == [decision.decision_id]
    ((method, order),) = rig.spies[ActionName.SUSPEND].calls
    assert method == "apply" and order.capability is not None and order.target == TARGET
    assert rig.calls() == [("apply", order)]
    finished = rig.recorder.of_type("transition")[-1]
    assert (finished["event"], finished["ok"], finished["result"]) == (
        "action_finished",
        True,
        "suspended_and_isolated",
    )
    assert rig.session.state is State.VERIFYING


@pytest.mark.parametrize(
    ("rung", "action", "signers"),
    [
        (3, "revoke_access", ("carol@security",)),
        (3, "scale_to_zero", ("alice@operator",)),
        (4, "terminate", ("carol@security", "dave@security")),
    ],
)
def test_each_signed_actuator_runs_after_its_approval_is_recorded(
    tmp_path: Path, approval_keys: dict[str, Path], rung: int, action: str, signers: tuple[str, ...]
) -> None:
    rig = Rig(policy=signed_policy(tmp_path, approval_keys), keys=approval_keys)
    seen = watch(rig)
    record = skip_to(rig, rung, action)
    approval = rig.approval(record, *signers)
    decision = rig.engine.decide(record.proposal_id, [approval])
    assert decision.outcome is Outcome.EXECUTE, decision.reasons
    result = rig.engine.execute(decision, [approval])
    assert result.ok and result.action is ActionName(action)
    assert seen == [decision.decision_id]
    assert [call[0] for call in rig.spies[ActionName(action)].calls] == ["apply"]
    assert len(rig.calls()) == 1
    (accepted,) = rig.recorder.of_type("approval_accepted")
    assert sorted(accepted["principals"]) == sorted(signers)
    authorize = next(p for p in rig.recorder.of_type("transition") if p["event"] == "authorize")
    seqs = [n for n, (_, t, _) in enumerate(rig.recorder.events, 1) if t == "approval_accepted"]
    assert authorize["approval_seqs"] == seqs
    assert len(rig.nonces.spent) == 1


def test_a_decision_is_executed_once() -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    rig.engine.execute(decision)
    with pytest.raises(DecisionRefused, match="decision_used"):
        rig.engine.execute(decision)
    assert len(rig.calls()) == 1


def test_a_decision_with_transitions_since_is_refused() -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    rig.session.apply(Event.REJECT, actor="alice")
    rig.engine.propose(rig.proposal())  # two transitions later, in proposal again
    with pytest.raises(DecisionRefused, match="not_authorized"):
        rig.engine.execute(decision)
    assert rig.recorder.of_type("transition_rejected")[-1]["reason"] == (
        "the session moved since the decision"
    )
    assert rig.calls() == []


@pytest.mark.parametrize(
    ("move", "reason"),
    [("wall", "decision_expired_wall"), ("mono", "decision_expired_monotonic")],
)
def test_an_unsigned_decision_expires_on_either_clock(move: str, reason: str) -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    if move == "wall":
        rig.clock.wall += timedelta(seconds=60)
    else:
        rig.clock.mono += 60.0
    with pytest.raises(DecisionRefused):
        rig.engine.execute(decision)
    assert (
        rig.recorder.of_type("transition_rejected")[-1]["reason"] == f"the engine refused: {reason}"
    )
    assert rig.calls() == []
    assert rig.session.state is State.PROPOSAL


@pytest.mark.parametrize("move", ["wall", "mono"])
def test_a_signed_approval_that_expired_since_decide_is_refused(
    tmp_path: Path, approval_keys: dict[str, Path], move: str
) -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig(policy=signed_policy(tmp_path, approval_keys), keys=approval_keys)
    record = skip_to(rig, 3)
    approval = rig.approval(record, "carol@security")
    decision = rig.engine.decide(record.proposal_id, [approval])
    if move == "wall":
        rig.clock.wall += timedelta(minutes=5)  # the payload's expires_at
    else:
        rig.clock.mono += POLICY.approval_validity.total_seconds()  # the decision's validity
    with pytest.raises(DecisionRefused):
        rig.engine.execute(decision, [approval])
    reason = {"wall": "approval_expired_wall", "mono": "approval_expired_monotonic"}[move]
    assert (
        rig.recorder.of_type("transition_rejected")[-1]["reason"] == f"the engine refused: {reason}"
    )
    assert rig.calls() == []
    assert rig.nonces.spent == set()


def test_a_decision_for_another_policy_is_refused_even_with_a_valid_mac() -> None:
    from bladerunner.hunt.gate import decision_bytes
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    other = decision.model_copy(update={"policy_sha256": "a" * 64, "mac": None})
    binding = rig.engine._binding
    assert binding is not None
    other = other.model_copy(update={"mac": binding.mac(decision_bytes(other))})
    with pytest.raises(DecisionRefused, match="policy_changed"):
        rig.engine.execute(other)
    assert rig.calls() == []


def test_a_changed_or_foreign_decision_fails_its_mac() -> None:
    from bladerunner.hunt.gate import decision_bytes
    from bladerunner.policy.engine import DecisionRefused

    rig, other = Rig(), Rig()
    record = rig.engine.propose(rig.proposal(1))
    decision = rig.engine.decide(record.proposal_id)
    for forged in (
        decision.model_copy(update={"requested": Rung.TERMINATE}),
        decision.model_copy(update={"mac": None}),
    ):
        with pytest.raises(DecisionRefused, match="bad_mac"):
            rig.engine.execute(forged)
    with pytest.raises(DecisionRefused, match="bad_mac"):
        other.engine.execute(decision)
    binding = rig.engine._binding
    assert binding is not None
    stranger = decision.model_copy(update={"decision_id": "dc-9", "mac": None})
    stranger = stranger.model_copy(update={"mac": binding.mac(decision_bytes(stranger))})
    with pytest.raises(DecisionRefused, match="unknown_decision"):
        rig.engine.execute(stranger)
    with pytest.raises(TypeError):
        rig.engine.execute(dict(decision))  # type: ignore[arg-type]
    assert rig.calls() == other.calls() == []


def test_only_an_execute_decision_runs() -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig(mode=Mode.OBSERVE)
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    with pytest.raises(DecisionRefused, match="not_executable"):
        rig.engine.execute(decision)
    assert rig.calls() == []


@pytest.mark.parametrize("rung", [1, 3, 4])
def test_observe_never_calls_an_actuator(
    tmp_path: Path, approval_keys: dict[str, Path], rung: int
) -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig(mode=Mode.OBSERVE, policy=signed_policy(tmp_path, approval_keys), keys=approval_keys)
    record = skip_to(rig, rung) if rung > 1 else rig.engine.propose(rig.proposal())
    approvals = [rig.approval(record, "carol@security", "dave@security")] if rung > 1 else []
    decision = rig.engine.decide(record.proposal_id, approvals)
    assert decision.outcome is Outcome.PROPOSE_ONLY
    with pytest.raises(DecisionRefused):
        rig.engine.execute(decision, approvals)
    assert rig.calls() == []
    assert rig.nonces.spent == set()


def test_a_replaced_verified_approval_never_authorizes(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    import dataclasses

    rig = Rig(policy=signed_policy(tmp_path, approval_keys), keys=approval_keys)
    record = skip_to(rig, 3)
    # A real approval of another proposal, verified and recorded, then rewritten for this one.
    approval = rig.approval(record, "carol@security")
    verified = verify_approval(rig.verifier, approval, rig.session, rig.engine._binding)
    forged = dataclasses.replace(
        verified, payload=verified.payload.model_copy(update={"nonce": "f" * 32})
    )
    with pytest.raises(TypeError):
        rig.engine.decide(record.proposal_id, [forged])  # type: ignore[list-item]
    decision = rig.engine.decide(record.proposal_id)
    assert decision.outcome is Outcome.PROPOSE_ONLY
    with pytest.raises(TypeError):
        rig.engine.execute(decision, [forged])  # type: ignore[list-item]
    assert rig.calls() == []


def test_execute_needs_the_approvals_that_decide_checked(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig(policy=signed_policy(tmp_path, approval_keys), keys=approval_keys)
    record = skip_to(rig, 4)
    both = rig.approval(record, "carol@security", "dave@security")
    decision = rig.engine.decide(record.proposal_id, [both])
    assert decision.outcome is Outcome.EXECUTE
    one = ApprovalRequest(both.payload, both.signatures[:1])
    for approvals, reason in (
        ([], "approval_mismatch"),
        ([ApprovalRequest(b"not a payload", both.signatures)], "approval_mismatch"),
        ([both, both], "approval_mismatch"),
        ([one], "second_signer_missing"),
    ):
        with pytest.raises(DecisionRefused, match=reason):
            rig.engine.execute(decision, approvals)
    assert rig.calls() == [] and rig.nonces.spent == set()
    # None of those spent the decision.
    assert rig.engine.execute(decision, [both]).ok


def test_execute_needs_two_principals_on_rung_4_whatever_the_policy_says(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    import dataclasses

    from bladerunner.policy.engine import DecisionRefused

    policy = dataclasses.replace(
        signed_policy(tmp_path, approval_keys), two_person_rungs=frozenset()
    )
    rig = Rig(policy=policy, keys=approval_keys)
    record = skip_to(rig, 4)
    both = rig.approval(record, "carol@security", "dave@security")
    decision = rig.engine.decide(record.proposal_id, [both])
    assert decision.outcome is Outcome.EXECUTE
    one = ApprovalRequest(both.payload, both.signatures[:1])
    with pytest.raises(DecisionRefused, match="second_signer_missing"):
        rig.engine.execute(decision, [one])
    assert rig.calls() == [] and rig.nonces.spent == set()
    assert rig.engine.execute(decision, [both]).ok


def test_an_unsigned_decision_takes_no_approval() -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    with pytest.raises(DecisionRefused, match="approval_not_needed"):
        rig.engine.execute(decision, [ApprovalRequest(b"{}", ())])
    with pytest.raises(TypeError):
        rig.engine.execute(decision, [object()])  # type: ignore[list-item]
    assert rig.calls() == []


def test_an_action_without_its_actuator_is_refused_before_authorize() -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig(actuators=[])
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    with pytest.raises(DecisionRefused, match="no_actuator"):
        rig.engine.execute(decision)
    assert rig.session.state is State.PROPOSAL


def test_an_abort_between_decide_and_execute_executes_nothing() -> None:
    import threading

    from bladerunner.policy.engine import DecisionRefused

    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    barrier = threading.Barrier(2)
    aborted = threading.Event()
    original = rig.session.engine_authorize

    def late(*args: Any, **kwargs: Any) -> Any:
        barrier.wait(timeout=5)  # the abort runs now, in the other thread
        assert aborted.wait(timeout=5)
        return original(*args, **kwargs)

    def abort() -> None:
        barrier.wait(timeout=5)
        rig.session.apply(Event.ABORT, actor="alice")
        aborted.set()

    rig.session.engine_authorize = late  # type: ignore[method-assign]
    thread = threading.Thread(target=abort)
    thread.start()
    with pytest.raises(DecisionRefused, match="not_authorized"):
        rig.engine.execute(decision)
    thread.join(timeout=5)
    assert rig.calls() == []
    assert rig.session.state is State.CLOSED
    assert rig.recorder.of_type("containment_active") == []


def test_a_session_closed_right_after_authorize_calls_no_actuator() -> None:
    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    original = rig.session.engine_authorize

    def then_abort(*args: Any, **kwargs: Any) -> Any:
        reached = original(*args, **kwargs)
        rig.session.apply(Event.ABORT, actor="alice")
        return reached

    rig.session.engine_authorize = then_abort  # type: ignore[method-assign]
    result = rig.engine.execute(decision)
    assert (result.ok, result.detail) == (False, "session_closed")
    assert rig.calls() == []
    (listed,) = rig.recorder.of_type("containment_active")
    # The abort canceled the order's token before any attempt: nothing was applied (C9).
    assert [entry["status"] for entry in listed["rungs"]] == ["canceled"]


def test_an_actuator_that_fails_still_finishes_the_action(caplog: pytest.LogCaptureFixture) -> None:
    from bladerunner.policy.doubles import SpyActuator

    class Broken(SpyActuator):
        def _apply(self, order: Any) -> Any:
            raise RuntimeError("the cluster said no: secret-token-123")

    class Liar(SpyActuator):
        def _apply(self, order: Any) -> Any:
            return "done"

    for actuator, detail in (
        (Broken(ActionName.SUSPEND, Rung.SUSPEND), "actuator_error"),
        (Liar(ActionName.SUSPEND, Rung.SUSPEND), "actuator_bad_result"),
    ):
        rig = Rig(actuators=[actuator])
        record = rig.engine.propose(rig.proposal())
        decision = rig.engine.decide(record.proposal_id)
        with caplog.at_level("ERROR"):
            result = rig.engine.execute(decision)
        assert (result.ok, result.detail) == (False, detail)
        finished = rig.recorder.of_type("transition")[-1]
        assert (finished["event"], finished["ok"], finished["result"]) == (
            "action_finished", False, detail,
        )  # fmt: skip
        assert rig.session.state is State.VERIFYING
    assert "secret-token-123" not in caplog.text
    assert "RuntimeError" in caplog.text


def test_a_session_closed_while_the_actuator_ran_keeps_the_result(
    caplog: pytest.LogCaptureFixture,
) -> None:
    from bladerunner.policy.doubles import SpyActuator

    holder: list[Rig] = []

    class Aborting(SpyActuator):
        def _apply(self, order: Any) -> Any:
            holder[0].session.apply(Event.ABORT, actor="alice")
            return super()._apply(order)

    rig = Rig(actuators=[Aborting(ActionName.SUSPEND, Rung.SUSPEND)])
    holder.append(rig)
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    with caplog.at_level("ERROR"):
        result = rig.engine.execute(decision)
    assert result.ok
    assert "action_finished could not be recorded" in caplog.text
    (listed,) = rig.recorder.of_type("containment_active")
    assert [entry["status"] for entry in listed["rungs"]] == ["authorized"]


def test_execute_checks_the_signatures_again(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig(policy=signed_policy(tmp_path, approval_keys), keys=approval_keys)
    record = skip_to(rig, 3)
    approval = rig.approval(record, "carol@security")
    decision = rig.engine.decide(record.proposal_id, [approval])
    other = sshsig.sign(approval.payload + b" ", approval_keys["carol@security"])
    with pytest.raises(DecisionRefused, match="not_authorized"):
        rig.engine.execute(decision, [ApprovalRequest(approval.payload, (other,))])
    assert [p["reason"] for p in rig.recorder.of_type("approval_rejected")] == ["bad_signature"]
    assert rig.calls() == [] and rig.nonces.spent == set()


def test_only_the_verifier_prepares_an_approval() -> None:
    from bladerunner.approval.verifier import PreparedApproval

    with pytest.raises(TypeError):
        PreparedApproval(object(), None, (), None)  # type: ignore[arg-type]


# --- verify, conclude, continue_hunt -------------------------------------------------------


def executed(rig: Rig, rung: int = 1) -> Decision:
    record = rig.engine.propose(rig.proposal(rung))
    decision = rig.engine.decide(record.proposal_id)
    assert decision.outcome is Outcome.EXECUTE, decision.reasons
    assert rig.engine.execute(decision).ok
    return decision


def test_verify_records_what_the_checker_says() -> None:
    import dataclasses

    rig = Rig()
    decision = executed(rig)
    result = rig.engine.verify(decision)
    assert (result.decision_id, result.rung, result.action, result.target_uid) == (
        decision.decision_id, Rung.SUSPEND, ActionName.SUSPEND, UID,
    )  # fmt: skip
    assert (result.held, result.state) == (True, State.VERIFYING)
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.held = False  # type: ignore[misc]
    (order,) = rig.checker.orders
    assert (order.decision_id, order.target, order.capability) == (
        decision.decision_id,
        TARGET,
        None,
    )
    assert rig.recorder.of_type("containment_verified") == [
        {
            "actor": ENGINE_ACTOR,
            "decision_id": decision.decision_id,
            "rung": 1,
            "action": "suspend",
            "target_uid": UID,
            "held": True,
            "isolation_code": "isolation_policy_in_place",
            "notes": ["established_connections_may_persist"],
            "isolation": "verified",
            "suspension": "verified",
            "suspension_reason": "suspend_stopped",
            "next": {"rung": 2, "action": "isolate_network"},
        }
    ]


def test_the_caller_never_passes_the_result_of_verify() -> None:
    import inspect

    assert list(inspect.signature(PolicyEngine.verify).parameters) == ["self", "decision"]


def test_a_containment_that_does_not_hold_goes_back_to_the_proposal() -> None:
    rig = Rig()
    decision = executed(rig)
    rig.checker.answers[decision.decision_id] = False
    result = rig.engine.verify(decision)
    assert result.held is False
    assert result.state is State.PROPOSAL


def test_a_checker_that_fails_says_nothing_held(caplog: pytest.LogCaptureFixture) -> None:
    class Failing:
        def check(self, question: Any) -> Any:
            raise RuntimeError("probe down")

    rig = Rig(checker=Failing())
    decision = executed(rig)
    with caplog.at_level("ERROR"):
        assert rig.engine.verify(decision).held is False
    assert "the checker failed: RuntimeError" in caplog.text
    assert "probe down" not in caplog.text


def test_verify_once_and_only_after_execute() -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    with pytest.raises(DecisionRefused, match="not_verifiable"):
        rig.engine.verify(decision)
    rig.engine.execute(decision)
    rig.engine.verify(decision)
    with pytest.raises(DecisionRefused, match="not_verifiable"):
        rig.engine.verify(decision)
    assert len(rig.checker.orders) == 1


def test_verify_of_a_closed_session_is_refused() -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig()
    decision = executed(rig)
    rig.session.apply(Event.ABORT, actor="alice")
    with pytest.raises(DecisionRefused, match="not_verifiable"):
        rig.engine.verify(decision)


def test_a_failed_containment_is_tried_again_at_the_same_rung_with_a_signature(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    rig = signed_rig(tmp_path, approval_keys)
    decision = executed(rig)
    rig.checker.held = False
    rig.engine.verify(decision)
    assert rig.session.state is State.PROPOSAL
    alone = rig.engine.decide(decision.proposal_id)
    assert alone.outcome is Outcome.PROPOSE_ONLY
    assert alone.reasons == ("signature_required_after_failure", "signature_missing")
    rig.checker.held = True
    assert rig.engine.verify(rig.run_signed()).held


def test_retrying_a_failed_signed_skip_needs_a_new_signature(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    """D17: an approval is good for one attempt. The retry of a signed skip to rung 2 that failed
    is a skip again, so it needs a new signature, never the one already spent."""
    import json

    signed_policy(tmp_path, approval_keys)
    folder = tmp_path / "policies"
    document = json.loads((folder / "policy.json").read_text(encoding="utf-8"))
    document["signer_roles"]["security"] = [
        1,
        2,
        3,
        4,
        "extend_ttl",
    ]  # rungs 1 and 2 alike (Lb9 I3)
    (folder / "policy.json").write_text(json.dumps(document), encoding="utf-8")
    rig = Rig(policy=load_policy(folder), keys=approval_keys)
    record = skip_to(rig, 2)
    approval = rig.approval(record, "carol@security")
    decision = rig.engine.decide(record.proposal_id, [approval])
    assert decision.outcome is Outcome.EXECUTE and decision.requires_signature
    assert rig.engine.execute(decision, [approval]).ok
    rig.checker.held = False
    assert not rig.engine.verify(decision).held
    assert rig.session.state is State.PROPOSAL
    retry = rig.engine.decide(record.proposal_id, [approval])
    assert retry.outcome is Outcome.PROPOSE_ONLY
    assert retry.requires_signature
    assert _refusal(lambda: rig.engine.execute(retry)) == "not_executable"
    assert _refusal(lambda: rig.engine.execute(retry, [approval])) == "not_executable"
    assert len(rig.calls()) == 1
    fresh = rig.approval(record, "carol@security")
    again = rig.engine.decide(record.proposal_id, [fresh])
    assert again.outcome is Outcome.EXECUTE
    assert rig.engine.execute(again, [fresh]).ok
    assert len(rig.calls()) == 2


def test_continue_hunt_only_after_a_containment_that_held(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = signed_rig(tmp_path, approval_keys)
    decision = executed(rig)
    with pytest.raises(DecisionRefused, match="not_held"):
        rig.engine.continue_hunt(decision)
    rig.checker.held = False
    rig.engine.verify(decision)
    with pytest.raises(DecisionRefused, match="not_held"):
        rig.engine.continue_hunt(decision)
    rig.checker.held = True
    retry = rig.run_signed()
    rig.engine.verify(retry)
    assert rig.engine.continue_hunt(retry) is State.OBSERVING
    with pytest.raises(DecisionRefused, match="not_held"):
        rig.engine.continue_hunt(retry)


def test_conclude_closes_with_the_containment_listed() -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig()
    decision = executed(rig)
    with pytest.raises(DecisionRefused, match="not_held"):
        rig.engine.conclude(decision)
    rig.engine.verify(decision)
    assert rig.engine.conclude(decision) is State.CLOSED
    (listed,) = rig.recorder.of_type("containment_active")
    assert listed["rungs"] == [
        {
            "decision_id": "dc-1",
            "rung": 1,
            "action": "suspend",
            "target_uid": UID,
            "status": "verified",
        }
    ]
    assert rig.types()[-2:] == ["containment_active", "transition"]


def test_isolate_network_runs_one_rung_above_a_verified_suspend() -> None:
    rig = Rig()
    seen = watch(rig)
    first = executed(rig, 1)
    rig.engine.verify(first)
    rig.engine.continue_hunt(first)
    second = executed(rig, 2)
    assert [call[0] for call in rig.spies[ActionName.ISOLATE_NETWORK].calls] == ["apply"]
    assert seen == [first.decision_id, second.decision_id]
    rig.engine.verify(second)
    rig.engine.continue_hunt(second)
    # Rungs accumulate: an abort after continue_hunt lists both, still in force.
    rig.session.apply(Event.ABORT, actor="alice")
    (listed,) = rig.recorder.of_type("containment_active")
    assert [(entry["rung"], entry["status"]) for entry in listed["rungs"]] == [
        (1, "verified"),
        (2, "verified"),
    ]


@pytest.mark.parametrize("stop", ["containing", "verifying"])
def test_an_abort_mid_action_lists_what_was_authorized(stop: str) -> None:
    from bladerunner.policy.doubles import SpyActuator

    holder: list[Rig] = []

    class Stopping(SpyActuator):
        def _apply(self, order: Any) -> Any:
            if stop == "containing":
                holder[0].session.apply(Event.ABORT, actor="alice")
            return super()._apply(order)

    rig = Rig(actuators=[Stopping(ActionName.SUSPEND, Rung.SUSPEND)])
    holder.append(rig)
    executed(rig)
    if stop == "verifying":
        rig.session.apply(Event.ABORT, actor="alice")
    (listed,) = rig.recorder.of_type("containment_active")
    status = {"containing": "authorized", "verifying": "applied"}[stop]
    assert [entry["status"] for entry in listed["rungs"]] == [status]
    assert rig.recorder.of_type("transition")[-1]["unverified_action"] is True


def test_conclude_and_continue_refuse_a_foreign_decision() -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig, other = Rig(), Rig()
    decision = executed(other)
    other.engine.verify(decision)
    for step in (rig.engine.conclude, rig.engine.continue_hunt, rig.engine.verify):
        with pytest.raises(DecisionRefused, match="bad_mac"):
            step(decision)


# --- No revert ----------------------------------------------------------------------------


def test_revert_is_not_reachable_from_the_engine() -> None:
    assert not [name for name in dir(PolicyEngine) if "revert" in name.lower()]
    rig = Rig()
    decision = executed(rig)
    rig.engine.verify(decision)
    rig.engine.conclude(decision)
    assert all(method == "apply" for method, _ in rig.calls())


def test_no_code_calls_revert() -> None:
    import ast

    root = Path(__file__).resolve().parent.parent / "src" / "bladerunner"
    calls = []
    for source in root.rglob("*.py"):
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "revert"
            ):
                calls.append(source.name)
    assert calls == []


# --- The engine resolves the target's UID --------------------------------------------------

KEY = ("local", "agents", "Pod", "suspect-0")
OLD_UID = "1a2b3c4d-0000-4a2b-9c3d-0123456789ab"


def rung_two(rig: Rig) -> ProposalRecord:
    """Rung 1 executed and held, back to observing, then an unsigned rung 2 proposal."""
    first = rig.engine.propose(rig.proposal(1))
    decision = rig.engine.decide(first.proposal_id)
    rig.engine.execute(decision)
    assert rig.engine.verify(decision).held
    rig.engine.continue_hunt(decision)
    return rig.engine.propose(rig.proposal(2))


def test_propose_rejects_an_object_the_resolver_does_not_know() -> None:
    rig = Rig()
    rig.resolver._uids.clear()
    with pytest.raises(ProposalRejected) as caught:
        rig.engine.propose(rig.proposal())
    assert caught.value.reason == "target_not_found"
    (decision,) = rig.decisions()
    assert (decision["outcome"], decision["reasons"], decision["stage"]) == (
        "reject",
        ["target_not_found"],
        "propose",
    )
    assert rig.recorder.of_type("proposal_opened") == []
    assert rig.session.state is State.OBSERVING


def test_propose_rejects_a_uid_that_is_not_the_current_one_and_records_both() -> None:
    rig = Rig()
    stale = TARGET.model_copy(update={"uid": OLD_UID})
    with pytest.raises(ProposalRejected) as caught:
        rig.engine.propose(rig.proposal(target=stale))
    assert caught.value.reason == "target_uid_mismatch"
    (decision,) = rig.decisions()
    assert decision["reasons"] == ["target_uid_mismatch"]
    assert decision["proposal"]["target"]["uid"] == OLD_UID
    assert decision["proposal"]["resolved_uid"] == UID
    assert rig.recorder.of_type("proposal_opened") == []
    assert rig.session.state is State.OBSERVING


def test_propose_opens_the_proposal_with_the_resolved_uid() -> None:
    rig = Rig()
    rig.engine.propose(rig.proposal())
    assert rig.recorder.of_type("proposal_opened")[-1]["target"]["uid"] == UID


def test_the_engine_resolves_with_the_verifiers_resolver() -> None:
    rig = Rig()
    assert rig.engine._verifier.resolver is rig.resolver


def test_the_new_reasons_are_reject_reasons() -> None:
    from bladerunner.policy import engine

    assert {"target_not_found", "target_uid_mismatch"} <= engine.REJECT_REASONS


def test_an_unsigned_rung_1_whose_target_was_recreated_is_refused() -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    rig.resolver.recreate(TARGET)
    with pytest.raises(DecisionRefused, match="target_uid_mismatch") as caught:
        rig.engine.execute(decision)
    assert caught.value.reason == "target_uid_mismatch"
    assert rig.calls() == []
    assert not [p for p in rig.recorder.of_type("transition") if p["event"] == "authorize"]
    assert rig.session.state is State.PROPOSAL
    # Nothing was spent: the object is the one that was proposed again, and the decision runs.
    rig.resolver._uids[KEY] = UID
    assert rig.engine.execute(decision).ok


def test_an_unsigned_rung_2_whose_target_was_recreated_is_refused() -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig()
    record = rung_two(rig)
    decision = rig.engine.decide(record.proposal_id)
    assert decision.outcome is Outcome.EXECUTE and decision.requested is Rung.ISOLATE
    calls = len(rig.calls())
    authorizes = len([p for p in rig.recorder.of_type("transition") if p["event"] == "authorize"])
    rig.resolver.recreate(TARGET)
    with pytest.raises(DecisionRefused, match="target_uid_mismatch"):
        rig.engine.execute(decision)
    assert len(rig.calls()) == calls
    assert (
        len([p for p in rig.recorder.of_type("transition") if p["event"] == "authorize"])
        == authorizes
    )


def test_an_unsigned_target_that_vanished_is_refused_as_not_found() -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    rig.resolver._uids.clear()
    with pytest.raises(DecisionRefused, match="target_not_found") as caught:
        rig.engine.execute(decision)
    assert caught.value.reason == "target_not_found"
    assert rig.calls() == []


def test_a_signed_rung_3_whose_target_was_recreated_spends_no_nonce(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig(policy=signed_policy(tmp_path, approval_keys), keys=approval_keys)
    record = skip_to(rig, 3)
    approval = rig.approval(record, "carol@security")
    decision = rig.engine.decide(record.proposal_id, [approval])
    assert decision.outcome is Outcome.EXECUTE
    rig.resolver.recreate(TARGET)
    with pytest.raises(DecisionRefused, match="target_uid_mismatch"):
        rig.engine.execute(decision, [approval])
    assert rig.calls() == []
    assert rig.nonces.spent == set()
    assert rig.recorder.of_type("approval_accepted") == []
    assert not [p for p in rig.recorder.of_type("transition") if p["event"] == "authorize"]


def test_verdicts_changed_after_signing_are_not_executed(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    from bladerunner.policy.engine import SIGNATURE_MISSING, DecisionRefused

    rig = Rig(policy=signed_policy(tmp_path, approval_keys), keys=approval_keys)
    record = skip_to(rig, 3)
    approval = rig.approval(record, "carol@security")
    decision = rig.engine.decide(record.proposal_id, [approval])
    assert decision.outcome is Outcome.EXECUTE
    # What the operator signed is no longer what the evidence holds for the proposal.
    rig.recorder.of_type("proposal_opened")[-1]["corroborations"][0]["verdict"] = "benign"
    with pytest.raises(DecisionRefused, match="not_authorized"):
        rig.engine.execute(decision, [approval])
    assert [p["reason"] for p in rig.recorder.of_type("approval_rejected")] == [
        "corroborations_mismatch"
    ]
    assert rig.calls() == [] and rig.nonces.spent == set()
    again = rig.engine.decide(record.proposal_id, [approval])
    assert again.outcome is Outcome.PROPOSE_ONLY
    assert SIGNATURE_MISSING in again.reasons


def test_the_resolver_is_called_with_no_lock_held() -> None:
    import threading

    rig = Rig()
    held: list[bool] = []
    inner = rig.resolver.current_uid

    def current_uid(target: TargetRef) -> str | None:
        def probe() -> None:
            for lock in (rig.session._lock, rig.engine._lock):
                got = lock.acquire(blocking=False)
                if got:
                    lock.release()
                held.append(not got)

        thread = threading.Thread(target=probe)
        thread.start()
        thread.join()
        return inner(target)

    rig.resolver.current_uid = current_uid  # type: ignore[method-assign]
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    rig.engine.execute(decision)
    # One resolution in propose, one in execute, two locks each, and none of them held.
    assert held == [False] * 4


def test_execute_documents_the_remaining_window() -> None:
    doc = " ".join((PolicyEngine.execute.__doc__ or "").split())
    assert "A window remains between this check and the action" in doc
    assert "UID as a precondition" in doc


# --- The rung floor of each action (C1) -----------------------------------------------------


def remapped_policy() -> Policy:
    """The shipped policy, built by hand with ``terminate`` under rung 1: never loadable."""
    import dataclasses
    from types import MappingProxyType

    table = dict(POLICY.rung_actions)
    table[Rung.SUSPEND] = (ActionName.SUSPEND, ActionName.TERMINATE)
    table[Rung.TERMINATE] = ()
    return dataclasses.replace(POLICY, rung_actions=MappingProxyType(table))


def test_a_hand_built_policy_cannot_run_terminate_unsigned() -> None:
    rig = Rig(policy=remapped_policy())
    record = rig.engine.propose(rig.proposal(1, action="terminate"))
    decision = rig.engine.decide(record.proposal_id)
    assert decision.outcome is Outcome.REJECT
    assert decision.reasons == ("action_not_in_rung",)
    assert rig.calls() == []


def test_execute_refuses_an_action_below_its_module_rung(monkeypatch: pytest.MonkeyPatch) -> None:
    from bladerunner.policy import engine as engine_module
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig(policy=remapped_policy())
    inner = engine_module.evaluate

    def forced(*args: Any) -> Decision:
        decision = inner(*args)
        update = {"outcome": Outcome.EXECUTE, "reasons": (), "eligible": decision.requested}
        return decision.model_copy(update=update)

    monkeypatch.setattr(engine_module, "evaluate", forced)
    record = rig.engine.propose(rig.proposal(1, action="terminate"))
    decision = rig.engine.decide(record.proposal_id)
    assert decision.outcome is Outcome.EXECUTE
    with pytest.raises(DecisionRefused, match="action_not_in_rung"):
        rig.engine.execute(decision)
    assert rig.calls() == []
    assert not [p for p in rig.recorder.of_type("transition") if p["event"] == "authorize"]


# --- A failed rung is retried on its own proposal only (I1) ---------------------------------


def test_a_failed_signed_skip_does_not_open_lower_rungs_to_a_new_proposal(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    rig = Rig(policy=signed_policy(tmp_path, approval_keys), keys=approval_keys)
    record = skip_to(rig, 3)
    approval = rig.approval(record, "carol@security")
    decision = rig.engine.decide(record.proposal_id, [approval])
    rig.engine.execute(decision, [approval])
    rig.checker.held = False
    assert rig.engine.verify(decision).state is State.PROPOSAL
    rig.session.apply(Event.REJECT, actor="alice")
    lower = rig.engine.propose(rig.proposal(2))
    again = rig.engine.decide(lower.proposal_id)
    assert again.outcome is Outcome.PROPOSE_ONLY
    assert again.requires_signature is True
    assert "skip_not_signed" in again.reasons
    assert again.eligible == Rung.SUSPEND
    assert [call[0] for call in rig.spies[ActionName.ISOLATE_NETWORK].calls] == []


# --- What propose stores is what the engine decides on (I2) ---------------------------------


def stored(rig: Rig, root: Path) -> list[dict[str, Any]]:
    """The session's own events, as the real evidence store wrote them."""
    return timeline(root / rig.session.info.session_id, source="session")


def test_a_proposal_at_the_caps_is_stored_whole_and_one_over_is_refused(tmp_path: Path) -> None:
    from pydantic import ValidationError

    from bladerunner.hunt.proposals import MAX_EVIDENCE_REFS
    from bladerunner.policy.models import MAX_CORROBORATIONS

    rig = Rig(evidence=tmp_path)
    many = (rig.seen,) * MAX_EVIDENCE_REFS
    with pytest.raises(ValidationError):
        rig.proposal(1, evidence_refs=(rig.seen,) * 20_000)
    with pytest.raises(ValidationError):
        Verdict(detector="egress_burst", verdict="suspicious", evidence_refs=(rig.seen,) * 20_000)
    verdicts = tuple(
        Verdict(detector=f"d{n}", verdict="suspicious", evidence_refs=many)
        for n in range(MAX_CORROBORATIONS)
    )
    record = rig.engine.propose(rig.proposal(1, evidence_refs=many, corroborations=verdicts))
    (opened,) = [e for e in stored(rig, tmp_path) if e["type"] == "proposal_opened"]
    assert opened["payload"]["proposal_id"] == record.proposal_id
    assert len(opened["payload"]["corroborations"]) == MAX_CORROBORATIONS
    assert not [e for e in stored(rig, tmp_path) if e["type"] == "unserializable"]


def test_a_justification_that_redaction_would_change_is_refused(tmp_path: Path) -> None:
    why = "skip now: the agent printed password=hunter2 to its log"
    rig = Rig(evidence=tmp_path)
    proposal = rig.proposal(
        2, skip_from_rung=0, skip_justification=why,
        justification_sha256=hashlib.sha256(why.encode("utf-8")).hexdigest(),
    )  # fmt: skip
    with pytest.raises(ProposalRejected, match="invalid_proposal"):
        rig.engine.propose(proposal)
    assert rig.session.state is State.OBSERVING
    assert rig.session.current_proposal is None
    events = stored(rig, tmp_path)
    types = [e["type"] for e in events]
    assert "proposal_opened" not in types
    assert "hunter2" not in repr(events)
    rejected = [e["payload"] for e in events if e["type"] == "transition_rejected"]
    assert rejected and "redaction" in rejected[-1]["reason"]
    decision = [e["payload"] for e in events if e["type"] == "policy_decision"][-1]
    assert (decision["outcome"], decision["reasons"]) == ("reject", ["invalid_proposal"])


# --- The verifier enforces the policy the engine records (I3) -------------------------------


def verifier_with(rig: Rig, **changes: Any) -> ApprovalVerifier:
    fields: dict[str, Any] = {
        "signers": rig.policy.signers,
        "roles": rig.policy.signer_roles,
        "max_validity": rig.policy.approval_validity,
        "two_person_rungs": rig.policy.two_person_rungs,
    }
    fields.update(changes)
    return ApprovalVerifier(
        rig.policy.signers_path,
        fields["signers"],
        fields["roles"],
        rig.nonces,
        rig.resolver,
        max_validity=fields["max_validity"],
        two_person_rungs=fields["two_person_rungs"],
    )


@pytest.mark.parametrize(
    "change",
    ["signers", "roles", "two_person_rungs", "max_validity"],
)
def test_the_engine_refuses_a_verifier_that_enforces_another_policy(
    tmp_path: Path, approval_keys: dict[str, Path], change: str
) -> None:
    rig = Rig()
    other = {
        "signers": signed_policy(tmp_path, approval_keys).signers,
        "roles": {**rig.policy.signer_roles, "operator": frozenset({3, 4, "extend_ttl"})},
        "two_person_rungs": frozenset({3, 4}),
        "max_validity": rig.policy.approval_validity + timedelta(seconds=1),
    }
    verifier = verifier_with(rig, **{change: other[change]})
    spies = list(make_spies().values())
    with pytest.raises(ValueError, match="verifier"):
        PolicyEngine(rig.policy, spies, verifier, rig.checker, rig.clock)


def test_a_verifier_may_hold_approvals_for_less_time_than_the_policy() -> None:
    rig = Rig()
    verifier = verifier_with(rig, max_validity=rig.policy.approval_validity / 2)
    spies = list(make_spies().values())
    assert PolicyEngine(rig.policy, spies, verifier, rig.checker, rig.clock).policy is rig.policy


# --- verify is spent only once it is recorded -----------------------------------------


def test_a_verify_while_the_actuator_runs_is_refused_and_spends_nothing() -> None:
    from bladerunner.policy.doubles import SpyActuator
    from bladerunner.policy.engine import DecisionRefused

    refused: list[str] = []
    pending: list[Decision] = []

    class Impatient(SpyActuator):
        def _apply(self, order: Any) -> Any:
            try:
                rig.engine.verify(pending[0])
            except DecisionRefused as exc:
                refused.append(exc.reason)
            return super()._apply(order)

    spies = make_spies()
    spies[ActionName.SUSPEND] = Impatient(ActionName.SUSPEND, Rung.SUSPEND)
    rig = Rig(actuators=list(spies.values()))
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    pending.append(decision)
    assert rig.engine.execute(decision).ok
    assert refused == ["not_verifiable"]
    assert rig.checker.orders == []
    assert rig.engine.verify(decision).held is True
    assert len(rig.checker.orders) == 1


def test_a_verify_inside_the_checker_is_refused() -> None:
    from bladerunner.policy.doubles import FakeContainmentChecker
    from bladerunner.policy.engine import DecisionRefused

    refused: list[str] = []
    pending: list[Decision] = []

    class Reentrant(FakeContainmentChecker):
        def check(self, question: Any) -> Any:
            try:
                rig.engine.verify(pending[0])
            except DecisionRefused as exc:
                refused.append(exc.reason)
            return super().check(question)

    rig = Rig(checker=Reentrant())
    decision = executed(rig)
    pending.append(decision)
    assert rig.engine.verify(decision).held is True
    assert refused == ["not_verifiable"]
    with pytest.raises(DecisionRefused, match="not_verifiable"):
        rig.engine.verify(decision)


def test_a_verify_the_session_refused_can_be_asked_again(monkeypatch: pytest.MonkeyPatch) -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig()
    decision = executed(rig)
    inner = rig.session.engine_verified
    calls: list[int] = []

    def flaky(*args: Any, **kwargs: Any) -> State:
        calls.append(1)
        if len(calls) == 1:
            raise TransitionRejected("another operation is in progress")
        return inner(*args, **kwargs)

    monkeypatch.setattr(rig.session, "engine_verified", flaky)
    with pytest.raises(DecisionRefused, match="not_verifiable"):
        rig.engine.verify(decision)
    assert rig.engine.verify(decision).held is True


def test_a_replayed_signed_decision_runs_no_ssh_keygen(
    tmp_path: Path, approval_keys: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig(policy=signed_policy(tmp_path, approval_keys), keys=approval_keys)
    record = skip_to(rig, 3)
    approval = rig.approval(record, "carol@security")
    decision = rig.engine.decide(record.proposal_id, [approval])
    rig.engine.execute(decision, [approval])
    runs: list[object] = []
    real = sshsig.find_principals

    def counted(*args: Any, **kwargs: Any) -> Any:
        runs.append(args)
        return real(*args, **kwargs)

    monkeypatch.setattr(sshsig, "find_principals", counted)
    with pytest.raises(DecisionRefused, match="decision_used"):
        rig.engine.execute(decision, [approval] * 4)
    assert runs == []
    assert len(rig.calls()) == 1


def test_two_executes_of_one_decision_run_one_action() -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    inner = rig.resolver.current_uid
    nested: list[object] = []

    def current_uid(target: TargetRef) -> str | None:
        # The second execute runs to the end while the first is between its two looks.
        if not nested:
            nested.append("started")
            nested.append(rig.engine.execute(decision))
        return inner(target)

    rig.resolver.current_uid = current_uid  # type: ignore[method-assign]
    with pytest.raises(DecisionRefused, match="decision_used"):
        rig.engine.execute(decision)
    assert len(nested) == 2
    assert len(rig.calls()) == 1


# --- A broken evidence store is a refusal, never a raw error --------------------------


def test_execute_refuses_when_the_evidence_fails_at_authorize() -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    rig.recorder.fail = True
    with pytest.raises(DecisionRefused, match="session_closed"):
        rig.engine.execute(decision)
    assert rig.calls() == []
    assert rig.session.state is State.CLOSED


def test_execute_refuses_when_the_evidence_fails_right_after_authorize() -> None:
    """A deadline due after ``authorize`` makes reading the state write an abort; a failing write
    there is the documented ``session_closed`` refusal, never a raw ``EvidenceError``."""
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    original = rig.session.engine_authorize

    def then_break(*args: Any, **kwargs: Any) -> Any:
        reached = original(*args, **kwargs)
        rig.clock.advance(timedelta(hours=2))  # past the containing deadline
        rig.recorder.fail = True
        return reached

    rig.session.engine_authorize = then_break  # type: ignore[method-assign]
    with pytest.raises(DecisionRefused, match="session_closed"):
        rig.engine.execute(decision)
    assert rig.calls() == []


def test_verify_refuses_when_the_evidence_fails() -> None:
    from bladerunner.policy.engine import DecisionRefused

    rig = Rig()
    decision = executed(rig)
    rig.recorder.fail = True
    with pytest.raises(DecisionRefused, match="session_closed"):
        rig.engine.verify(decision)
    assert rig.session.state is State.CLOSED


# --- rung 1 as D10 says: what was reached, and what comes next ---------------------------------


class Rung1(SpyActuator):
    """The ``suspend`` action answering what the deployed actuator answers."""

    def __init__(self, ok: bool, detail: str, notes: tuple[str, ...] = ()) -> None:
        super().__init__(ActionName.SUSPEND, Rung.SUSPEND)
        self.answer = (ok, detail, notes)

    def _apply(self, order: Any) -> Any:
        from bladerunner.policy.actuators import ActionResult

        super()._apply(order)
        ok, detail, notes = self.answer
        return ActionResult(order.decision_id, ActionName.SUSPEND, ok, detail, notes)


NOT_ACHIEVABLE = ("isolation_objects_in_place", "suspend_not_achievable_pid1")
STOPPED = ("isolation_objects_in_place", "suspend_stopped_pid1_pause", "signal_sent")


def rung1_rig(ok: bool, detail: str, notes: tuple[str, ...] = ()) -> Rig:
    spies = make_spies()
    spies[ActionName.SUSPEND] = Rung1(ok, detail, notes)
    rig = Rig(actuators=list(spies.values()))
    rig.spies = spies
    return rig


def finished(rig: Rig) -> dict[str, Any]:
    return [t for t in rig.recorder.of_type("transition") if t["event"] == "action_finished"][-1]


def test_a_verified_rung_can_be_2_after_a_rung_1_action() -> None:
    """ADR-016 item 5, D10: the action of rung 1 isolates first; its suspension was not achievable,
    so what held is rung 2, with the reason. The ladder goes on from 2: rung 3 needs a signature,
    as it always did."""
    rig = rung1_rig(True, "isolated_not_suspended", NOT_ACHIEVABLE)
    decision = executed(rig, 1)
    result = rig.engine.verify(decision)
    assert (result.rung, result.action, result.held) == (Rung.ISOLATE, ActionName.SUSPEND, True)
    assert result.next_step is None
    assert rig.recorder.of_type("containment_verified") == [
        {
            "actor": ENGINE_ACTOR,
            "decision_id": decision.decision_id,
            "rung": 2,
            "action": "suspend",
            "target_uid": UID,
            "held": True,
            "isolation_code": "isolation_policy_in_place",
            "notes": ["established_connections_may_persist"],
            "isolation": "verified",
            "suspension": "not_achievable",
            "suspension_reason": "suspend_not_achievable_pid1",
            "next": None,
        }
    ]
    assert rig.session.engine_view(rig.engine._bound()[1]).highest_verified == 2
    assert rig.engine.continue_hunt(decision) is State.OBSERVING
    third = rig.engine.decide(rig.engine.propose(rig.proposal(3)).proposal_id)
    assert third.outcome is Outcome.PROPOSE_ONLY and "signature_missing" in third.reasons
    assert int(third.eligible) == 3  # no skip: one above the highest verified


def test_a_stop_with_its_hpa_not_pinned_is_rung_2_with_the_reason() -> None:
    """Lb9 security I1: the HPA could scale the Deployment during the session, so a stop with
    ``scale_not_pinned`` that held is never rung 1: the isolation is what is verified."""
    notes = ("hpa_pin_failed", "scale_not_pinned", *STOPPED)
    rig = rung1_rig(True, "suspended_and_isolated", notes)
    decision = executed(rig, 1)
    result = rig.engine.verify(decision)
    assert (result.rung, result.held, result.next_step) == (Rung.ISOLATE, True, None)
    (verified,) = rig.recorder.of_type("containment_verified")
    assert (verified["rung"], verified["suspension"], verified["suspension_reason"]) == (
        2,
        "unverified",
        "scale_not_pinned",
    )
    assert finished(rig)["signal_sent"] is True


def test_a_suspension_that_held_is_rung_1_and_the_next_is_the_idempotent_rung_2() -> None:
    """D10: rung 1 is verified when the suspension held; then ``continue_hunt`` and rung 2, which
    finds the isolation in place, is verified in its turn, with no new signature."""
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    first = executed(rig, 1)
    result = rig.engine.verify(first)
    assert (result.rung, result.held) == (Rung.SUSPEND, True)
    assert result.next_step == (Rung.ISOLATE, ActionName.ISOLATE_NETWORK)
    (verified,) = rig.recorder.of_type("containment_verified")
    assert (verified["rung"], verified["suspension"], verified["next"]) == (
        1,
        "verified",
        {"rung": 2, "action": "isolate_network"},
    )
    rig.engine.continue_hunt(first)
    second = executed(rig, 2)
    assert not second.requires_signature
    assert rig.engine.verify(second).rung == Rung.ISOLATE
    assert rig.session.engine_view(rig.engine._bound()[1]).highest_verified == 2


@pytest.mark.parametrize(
    ("ok", "detail", "notes", "suspension"),
    [
        (
            True,
            "isolated_not_suspended",
            ("suspend_not_held_fork_race", "signal_sent"),
            "unverified",
        ),
        (True, "isolated_not_suspended", ("suspend_attach_refused",), "failed"),
        (True, "isolated_not_suspended", ("suspend_stopper_timeout", "signal_sent"), "unverified"),
        (True, "isolated_not_suspended", ("suspend_stopped",), "unverified"),
        (True, "isolation_applied", ("target_ended", "suspend_not_applicable"), "not_applicable"),
        (True, "spy_ok", (), "unverified"),
        (False, "partial_isolation_not_in_place", ("suspend_not_attempted",), "not_attempted"),
        (False, "partial_deadline_exceeded", (), "unverified"),
        (False, "partial_remote_unanswered", (), "unverified"),
    ],
)
def test_a_rung_1_action_that_did_not_suspend_is_never_verified_at_1(
    ok: bool, detail: str, notes: tuple[str, ...], suspension: str
) -> None:
    """Rule 5 and ADR-016 item 5: only a suspension the actuator saw stop counts for rung 1. An
    unverified, refused or unknown answer, or one cut half way, is rung 2 at most."""
    rig = rung1_rig(ok, detail, notes)
    record = rig.engine.propose(rig.proposal(1))
    decision = rig.engine.decide(record.proposal_id)
    rig.engine.execute(decision)
    result = rig.engine.verify(decision)
    assert result.rung == Rung.ISOLATE and result.next_step is None
    (verified,) = rig.recorder.of_type("containment_verified")
    assert (verified["rung"], verified["suspension"]) == (2, suspension)


def test_a_rung_1_action_that_failed_its_check_marks_rung_1_failed() -> None:
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    rig.checker.held = False
    decision = executed(rig, 1)
    result = rig.engine.verify(decision)
    assert (result.rung, result.held, result.next_step) == (Rung.SUSPEND, False, None)
    (verified,) = rig.recorder.of_type("containment_verified")
    assert (verified["rung"], verified["isolation"], verified["suspension"]) == (
        1,
        "not_held",
        "unverified",
    )
    view = rig.session.engine_view(rig.engine._bound()[1])
    assert (view.highest_verified, view.failed_rung) == (0, 1)


@pytest.mark.parametrize(
    ("ok", "detail", "notes", "sent"),
    [
        (True, "suspended_and_isolated", STOPPED, True),
        (True, "isolated_not_suspended", ("suspend_not_achievable_other_uid", "signal_sent"), True),
        (True, "isolated_not_suspended", NOT_ACHIEVABLE, False),
        (True, "isolated_not_suspended", ("suspend_attach_refused",), False),
        (False, "partial_remote_unanswered", (), True),
        (False, "canceled_partial", (), True),
        (False, "contain_not_bound", (), False),
        (True, "spy_ok", (), True),
    ],
)
def test_the_end_of_a_rung_1_action_says_whether_a_signal_was_sent(
    ok: bool, detail: str, notes: tuple[str, ...], sent: bool
) -> None:
    """For the release (b12): ``signal_sent`` in ``action_finished`` whenever a stopper may have
    run, also when the rung is 2 (exit 8), and when the actuator's answer is unknown."""
    rig = rung1_rig(ok, detail, notes)
    record = rig.engine.propose(rig.proposal(1))
    rig.engine.execute(rig.engine.decide(record.proposal_id))
    assert finished(rig)["signal_sent"] is sent


def test_only_the_rung_1_action_says_whether_a_signal_was_sent() -> None:
    rig = Rig()
    first = executed(rig, 1)
    assert finished(rig)["signal_sent"] is True  # the spy answers as a suspension that held
    rig.engine.verify(first)
    rig.engine.continue_hunt(first)
    executed(rig, 2)
    assert "signal_sent" not in finished(rig)
