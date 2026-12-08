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
from bladerunner.approval.verifier import ApprovalVerifier
from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.proposals import ApprovalRequest, ProposalRecord, TargetRef
from bladerunner.hunt.session import (
    EngineAlreadyBound,
    HuntSession,
    Mode,
    Scope,
    TransitionRejected,
)
from bladerunner.policy.doubles import make_spies
from bladerunner.policy.engine import (
    ENGINE_ACTOR,
    EngineError,
    NoOpenProposal,
    PolicyEngine,
    ProposalRejected,
)
from bladerunner.policy.loader import Policy, load_policy
from bladerunner.policy.models import ActionName, Decision, Outcome, Proposal, Rung, Verdict
from tests.hunt_fakes import FakeRecorder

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


def signed_policy(tmp_path: Path, keys: Mapping[str, Path]) -> Policy:
    """The shipped policy, with the test principals as its signers."""
    folder = tmp_path / "policies"
    shutil.copytree(REPO_POLICIES, folder)
    lines = []
    for principal in ("alice@operator", "carol@security", "dave@security"):
        public = keys[principal].with_name(keys[principal].name + ".pub").read_text().split()
        lines.append(f'{principal} namespaces="{sshsig.NAMESPACE}" {public[0]} {public[1]}\n')
    (folder / "allowed_signers").write_text("".join(lines), encoding="utf-8")
    return load_policy(folder)


class Rig:
    """A session in ``observing`` with one stored observation, and an engine bound to it."""

    def __init__(
        self,
        mode: Mode = Mode.ENFORCE,
        policy: Policy = POLICY,
        keys: Mapping[str, Path] | None = None,
        checker: Any = None,
        actuators: Sequence[Any] | None = None,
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
        )
        self.session = HuntSession(
            SCOPE,
            TTL,
            opened_by="alice",
            open_recorder=lambda info: self.recorder,
            clock=self.clock,
            mode=mode,
            policy=policy.ref(),
        )
        self.engine.bind(self.session)
        self.session.apply(Event.PREPARE, actor="alice")
        self.session.apply(Event.SENSORS_READY, actor="alice")
        self.seen = self.session.record("netflow", "observation", {"bytes_out": 10_000_000})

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
    class Wrong:
        action = ActionName.SUSPEND
        rung = Rung.TERMINATE

        def apply(self, order: Any) -> Any: ...

    with pytest.raises(ValueError, match="wrong rung"):
        Rig(actuators=[Wrong()])

    class NoApply:
        action = ActionName.SUSPEND
        rung = Rung.SUSPEND

    with pytest.raises(TypeError, match="apply"):
        Rig(actuators=[NoApply()])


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
    assert opened["corroborations"] == [rig.verdict().model_dump(mode="json")]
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


def test_decide_takes_only_signed_bytes() -> None:
    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    with pytest.raises(TypeError):
        rig.engine.decide(record.proposal_id, [object()])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        rig.engine.decide(record.proposal_id, b"bytes")  # type: ignore[arg-type]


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
