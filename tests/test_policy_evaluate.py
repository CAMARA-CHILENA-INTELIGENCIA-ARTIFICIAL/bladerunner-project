# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``evaluate``: the pure decision of the policy engine, one test per step and in that order."""

from __future__ import annotations

import dataclasses
import hashlib
import math
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from bladerunner.approval import verifier as verifier_module
from bladerunner.approval.payload import ApprovalPayload
from bladerunner.approval.verifier import VerifiedApproval
from bladerunner.hunt.corroborations import corroborations_sha256
from bladerunner.hunt.proposals import ACTION, ProposalDraft, TargetRef
from bladerunner.hunt.session import Mode, Scope
from bladerunner.policy import engine
from bladerunner.policy.engine import (
    LadderState,
    NoOpenProposal,
    SessionView,
    evaluate,
)
from bladerunner.policy.loader import Policy, load_policy
from bladerunner.policy.models import Decision, Outcome, Proposal, Rung, Verdict

REPO_POLICIES = Path(__file__).resolve().parent.parent / "policies"
POLICY = load_policy(REPO_POLICIES)
SESSION_ID = "hs-00000000000000a1"
UID = "11111111-2222-3333-4444-555555555555"
OTHER_UID = "99999999-2222-3333-4444-555555555555"
NOW = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)
MONO = 1000.0
WHY = "rung 1 cannot stop an exfiltration already under way"
WHY_SHA = hashlib.sha256(WHY.encode("utf-8")).hexdigest()
EMPTY_SHA = hashlib.sha256(b"").hexdigest()
CHECKPOINT_SHA = hashlib.sha256(b"checkpoint").hexdigest()
ACTION_OF = {1: "suspend", 2: "isolate_network", 3: "revoke_access", 4: "terminate"}


def stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def target(**changes: Any) -> TargetRef:
    fields: dict[str, Any] = {
        "cluster": "prod",
        "namespace": "agents",
        "kind": "Pod",
        "name": "web-0",
        "uid": UID,
    }
    fields.update(changes)
    return TargetRef(**fields)


def verdict(detector: str = "egress_burst", *refs: str) -> Verdict:
    return Verdict(detector=detector, verdict="suspicious", evidence_refs=refs or ("ev-1",))


def proposal(**changes: Any) -> Proposal:
    rung = changes.get("rung", 1)
    fields: dict[str, Any] = {
        "action": ACTION_OF[rung],
        "rung": rung,
        "target": target(),
        "evidence_refs": ("ev-1",),
        "skip_from_rung": None,
        "justification_sha256": None,
        "corroborations": (verdict(),) if rung >= 3 else (),
        "skip_justification": None,
    }
    fields.update(changes)
    return Proposal(**fields)


def skipping(rung: int, skip_from: int = 0, **changes: Any) -> Proposal:
    return proposal(
        rung=rung,
        skip_from_rung=skip_from,
        skip_justification=WHY,
        justification_sha256=WHY_SHA,
        **changes,
    )


def session(**changes: Any) -> SessionView:
    fields: dict[str, Any] = {
        "session_id": SESSION_ID,
        "state": "proposal",
        "mode": Mode.ENFORCE,
        "scope": Scope(cluster="prod", namespace="agents", kind="Pod", name="web-0"),
        "expires_wall": NOW + timedelta(hours=1),
        "expires_mono": MONO + 3600.0,
        "proposal_id": "pr-1",
        "next_decision_id": "dc-7",
        "transitions": 5,
        "evidence_ids": frozenset({"ev-1", "ev-2"}),
        "justifications": frozenset({WHY_SHA}),
    }
    fields.update(changes)
    return SessionView(**fields)


def signed_hash(of: Proposal) -> str:
    return corroborations_sha256([verdict.model_dump(mode="json") for verdict in of.corroborations])


def approval(of: Proposal, *principals: str, **changes: Any) -> VerifiedApproval:
    """A ``VerifiedApproval`` as the verifier would return it, without running ssh-keygen."""
    fields: dict[str, Any] = {
        "v": 2,
        "session_id": SESSION_ID,
        "proposal_id": "pr-1",
        "action": of.action,
        "rung": of.rung,
        "target": of.target.model_dump(),
        "evidence": {"seq": 3, "sha256": CHECKPOINT_SHA},
        "skip_from_rung": None,
        "justification_sha256": None,
        "corroborations_sha256": signed_hash(of),
        "nonce": "0" * 32,
        "issued_at": stamp(NOW - timedelta(minutes=1)),
        "expires_at": stamp(NOW + timedelta(minutes=5)),
        "session_expires_at": None,
    }
    fields.update(changes)
    payload = ApprovalPayload.model_validate(fields)
    return VerifiedApproval(verifier_module._TOKEN, payload, principals or ("alice@security",), 3)


def skip_approval(of: Proposal, *principals: str, **changes: Any) -> VerifiedApproval:
    fields: dict[str, Any] = {"skip_from_rung": 0, "justification_sha256": WHY_SHA}
    fields.update(changes)
    return approval(of, *principals, **fields)


def run(
    the_proposal: Proposal | Any,
    *approvals: VerifiedApproval,
    ladder: LadderState | None = None,
    view: SessionView | None = None,
    policy: Policy = POLICY,
    now_wall: datetime = NOW,
    now_mono: float = MONO,
) -> Decision:
    return evaluate(
        the_proposal,
        ladder or LadderState(highest_verified=0, failed_rung=None),
        view or session(),
        policy,
        approvals,
        now_wall,
        now_mono,
    )


def ladder(highest: int, failed: int | None = None) -> LadderState:
    return LadderState(highest_verified=highest, failed_rung=failed)


def with_policy(**changes: Any) -> Policy:
    return dataclasses.replace(POLICY, **changes)


# --- the decision record ---------------------------------------------------------------------


def test_decision_carries_session_policy_and_clock_and_no_mac() -> None:
    decision = run(proposal())
    assert decision.decision_id == "dc-7"
    assert decision.proposal_id == "pr-1"
    assert decision.transitions == 5
    assert decision.policy_version == POLICY.version
    assert decision.policy_sha256 == POLICY.sha256
    assert decision.issued_wall == NOW
    assert decision.issued_mono == MONO
    assert decision.mac is None
    assert decision.requested is Rung.SUSPEND


def test_evaluate_is_deterministic() -> None:
    the_proposal = skipping(4, corroborations=(verdict(),))
    approvals = (skip_approval(the_proposal, "alice@security", "bob@security"),)
    first = run(the_proposal, *approvals)
    assert first == run(the_proposal, *approvals)


def test_no_open_proposal_is_refused_before_any_decision() -> None:
    with pytest.raises(NoOpenProposal):
        run(proposal(), view=session(proposal_id=None, state="observing"))


# --- step 1: proposal schema ---------------------------------------------------------------


def test_step1_a_proposal_that_bypassed_validation_is_rejected() -> None:
    forged = Proposal.model_construct(**{**dict(proposal()), "rung": 9})
    decision = run(forged)
    assert decision.outcome is Outcome.REJECT
    assert decision.reasons == (engine.INVALID_PROPOSAL,)
    assert decision.requested is Rung.OBSERVE
    assert decision.eligible is Rung.OBSERVE


def test_step1_a_draft_without_corroborations_is_rejected() -> None:
    draft = ProposalDraft(
        action="suspend",
        rung=2,
        target=target(),
        evidence_refs=("ev-1",),
        skip_from_rung=None,
        justification_sha256=None,
    )
    decision = run(draft)
    assert decision.outcome is Outcome.REJECT
    assert decision.reasons == (engine.INVALID_PROPOSAL,)
    assert decision.requested is Rung.ISOLATE


def test_step1_a_forgery_that_breaks_serialization_is_rejected() -> None:
    forged = Proposal.model_construct(**{**dict(proposal()), "target": object()})
    decision = run(forged)
    assert decision.reasons == (engine.INVALID_PROPOSAL,)


# --- step 2: session state and expiry --------------------------------------------------------


@pytest.mark.parametrize("state", ["observing", "containing", "verifying", "closed"])
def test_step2_a_session_not_in_proposal_rejects(state: str) -> None:
    decision = run(proposal(), view=session(state=state))
    assert decision.outcome is Outcome.REJECT
    assert decision.reasons == (engine.NOT_IN_PROPOSAL,)


@pytest.mark.parametrize(
    ("wall", "mono"),
    [(NOW + timedelta(hours=1), MONO), (NOW, MONO + 3600.0)],
    ids=["wall", "monotonic"],
)
def test_step2_an_expired_session_rejects_on_either_clock(wall: datetime, mono: float) -> None:
    decision = run(proposal(), now_wall=wall, now_mono=mono)
    assert decision.outcome is Outcome.REJECT
    assert decision.reasons == (engine.SESSION_EXPIRED,)


# --- step 3: scope and huntable namespaces ---------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [{"cluster": "other"}, {"namespace": "kube-system"}, {"kind": "Deployment"}, {"name": "web-1"}],
)
def test_step3_a_target_other_than_the_scope_object_rejects(change: dict[str, str]) -> None:
    decision = run(proposal(target=target(**change)))
    assert decision.outcome is Outcome.REJECT
    assert decision.reasons == (engine.TARGET_OUT_OF_SCOPE,)


def test_step3_a_scope_outside_the_huntable_namespaces_rejects() -> None:
    view = session(scope=Scope(cluster="prod", namespace="payments", kind="Pod", name="web-0"))
    decision = run(proposal(target=target(namespace="payments")), view=view)
    assert decision.outcome is Outcome.REJECT
    assert decision.reasons == (engine.NAMESPACE_NOT_HUNTABLE,)


# --- step 4: evidence ------------------------------------------------------------------------


def test_step4_an_evidence_ref_not_in_the_session_rejects() -> None:
    decision = run(proposal(evidence_refs=("ev-1", "ev-404")))
    assert decision.outcome is Outcome.REJECT
    assert decision.reasons == (engine.EVIDENCE_MISSING,)


def test_step4_a_corroboration_ref_not_in_the_session_rejects() -> None:
    decision = run(proposal(rung=3, corroborations=(verdict("egress_burst", "ev-404"),)))
    assert decision.outcome is Outcome.REJECT
    assert decision.reasons == (engine.EVIDENCE_MISSING,)


# --- step 5: action matches the rung ---------------------------------------------------------


def test_step5_an_action_of_another_rung_rejects() -> None:
    decision = run(proposal(rung=1, action="terminate"))
    assert decision.outcome is Outcome.REJECT
    assert decision.reasons == (engine.ACTION_NOT_IN_RUNG,)
    assert decision.requested is Rung.SUSPEND
    assert decision.eligible is Rung.OBSERVE
    assert decision.requires_signature is False


@pytest.mark.parametrize(
    ("rung", "action", "remapped"),
    [
        (1, "terminate", {1: ("suspend", "terminate"), 4: ()}),
        (2, "scale_to_zero", {2: ("isolate_network", "scale_to_zero"), 3: ("revoke_access",)}),
    ],
    ids=["terminate-under-1", "scale_to_zero-under-2"],
)
def test_step5_an_action_below_its_module_rung_rejects_even_in_a_hand_built_policy(
    rung: int, action: str, remapped: dict[int, tuple[str, ...]]
) -> None:
    table = {key: tuple(value) for key, value in POLICY.rung_actions.items()}
    for key, names in remapped.items():
        table[Rung(key)] = tuple(engine.ActionName(name) for name in names)
    policy = with_policy(rung_actions=MappingProxyType(table))
    decision = run(proposal(rung=rung, action=action), ladder=ladder(rung - 1), policy=policy)
    assert decision.outcome is Outcome.REJECT
    assert decision.reasons == (engine.ACTION_NOT_IN_RUNG,)


# --- step 6: observe mode --------------------------------------------------------------------


@pytest.mark.parametrize("rung", [1, 2, 3, 4])
def test_step6_observe_mode_only_proposes_at_every_rung(rung: int) -> None:
    the_proposal = proposal(rung=rung)
    approvals = (approval(the_proposal, "alice@security", "bob@security"),)
    view = session(mode=Mode.OBSERVE)
    decision = run(the_proposal, *approvals, view=view, ladder=ladder(rung - 1))
    assert decision.outcome is Outcome.PROPOSE_ONLY
    assert decision.reasons == (engine.OBSERVE_MODE,)
    assert decision.eligible == rung


# --- step 7: thresholds ----------------------------------------------------------------------


def test_step7_too_few_corroborations_lower_the_rung() -> None:
    the_proposal = proposal(rung=3, corroborations=())
    decision = run(the_proposal, approval(the_proposal), ladder=ladder(2))
    assert decision.outcome is Outcome.PROPOSE_ONLY
    assert decision.requested is Rung.REVOKE
    assert decision.eligible is Rung.ISOLATE
    assert engine.BELOW_THRESHOLD in decision.reasons


@pytest.mark.parametrize("rung", [1, 2])
def test_step7_a_hand_built_threshold_on_an_unsigned_rung_is_ignored(rung: int) -> None:
    # Until TASK-026 a verdict is declared by the proposer: rungs 1 and 2 may not count one.
    thresholds = MappingProxyType(
        {Rung.SUSPEND: 2, Rung.ISOLATE: 2, Rung.REVOKE: 1, Rung.TERMINATE: 1}
    )
    decision = run(
        proposal(rung=rung, corroborations=()),
        ladder=ladder(rung - 1),
        policy=with_policy(thresholds=thresholds),
    )
    assert decision.outcome is Outcome.EXECUTE
    assert decision.eligible is Rung(rung)
    assert engine.BELOW_THRESHOLD not in decision.reasons


def test_step7_lowers_to_the_highest_rung_whose_threshold_is_met() -> None:
    thresholds = MappingProxyType(
        {Rung.SUSPEND: 0, Rung.ISOLATE: 0, Rung.REVOKE: 2, Rung.TERMINATE: 3}
    )
    the_proposal = proposal(rung=3, corroborations=(verdict("a"),))
    decision = run(
        the_proposal,
        approval(the_proposal),
        ladder=ladder(2),
        policy=with_policy(thresholds=thresholds),
    )
    assert decision.eligible is Rung.ISOLATE
    assert decision.reasons == (engine.BELOW_THRESHOLD,)


def test_step7_never_lowers_below_the_rungs_that_run_unsigned_and_never_raises() -> None:
    thresholds = MappingProxyType(
        {Rung.SUSPEND: 5, Rung.ISOLATE: 5, Rung.REVOKE: 5, Rung.TERMINATE: 5}
    )
    decision = run(proposal(rung=1), policy=with_policy(thresholds=thresholds))
    assert decision.eligible is Rung.SUSPEND
    assert engine.BELOW_THRESHOLD not in decision.reasons
    asked = proposal(rung=3, corroborations=(verdict("a"),))
    lowered = run(
        asked, approval(asked), ladder=ladder(2), policy=with_policy(thresholds=thresholds)
    )
    assert lowered.eligible is Rung.ISOLATE
    assert lowered.reasons == (engine.BELOW_THRESHOLD,)


def test_step7_repeated_verdicts_of_one_detector_count_once() -> None:
    thresholds = MappingProxyType(
        {Rung.SUSPEND: 0, Rung.ISOLATE: 0, Rung.REVOKE: 2, Rung.TERMINATE: 2}
    )
    policy = with_policy(thresholds=thresholds)
    same = proposal(rung=3, corroborations=(verdict("a"), verdict("a", "ev-2")))
    assert run(same, approval(same), ladder=ladder(2), policy=policy).eligible is Rung.ISOLATE
    two = proposal(rung=3, corroborations=(verdict("a"), verdict("b")))
    assert run(two, approval(two), ladder=ladder(2), policy=policy).outcome is Outcome.EXECUTE


# --- step 8: the ladder ----------------------------------------------------------------------


def test_step8_the_rung_after_the_highest_verified_is_eligible() -> None:
    decision = run(proposal(rung=2), ladder=ladder(1))
    assert decision.outcome is Outcome.EXECUTE
    assert decision.eligible is Rung.ISOLATE


def test_step8_a_skip_without_signature_only_proposes_and_says_why() -> None:
    decision = run(skipping(2))
    assert decision.outcome is Outcome.PROPOSE_ONLY
    assert decision.eligible is Rung.SUSPEND
    assert decision.requires_signature is True
    assert engine.SKIP_NOT_SIGNED in decision.reasons


def test_step8_zero_to_two_is_never_allowed_without_a_signature() -> None:
    plain = run(proposal(rung=2))
    assert plain.outcome is Outcome.PROPOSE_ONLY
    assert plain.eligible is Rung.SUSPEND
    assert plain.reasons == (engine.SKIP_NOT_SIGNED, engine.SIGNATURE_MISSING)


def test_step8_a_signed_skip_with_a_stored_justification_executes() -> None:
    the_proposal = skipping(2)
    decision = run(the_proposal, skip_approval(the_proposal))
    assert decision.outcome is Outcome.EXECUTE
    assert decision.eligible is Rung.ISOLATE
    assert decision.requires_signature is True


def test_step8_a_signed_skip_with_an_empty_justification_rejects() -> None:
    the_proposal = skipping(2)
    signed = skip_approval(the_proposal, justification_sha256=EMPTY_SHA)
    decision = run(the_proposal, signed, view=session(justifications=frozenset({WHY_SHA})))
    assert decision.outcome is Outcome.REJECT
    assert decision.reasons == (engine.SKIP_JUSTIFICATION_INVALID,)


def test_step8_an_empty_justification_rejects_even_if_it_was_stored() -> None:
    the_proposal = skipping(2)
    signed = skip_approval(the_proposal, justification_sha256=EMPTY_SHA)
    view = session(justifications=frozenset({WHY_SHA, EMPTY_SHA}))
    assert run(the_proposal, signed, view=view).outcome is Outcome.REJECT


def test_step8_a_signed_skip_whose_justification_was_not_stored_rejects() -> None:
    the_proposal = skipping(2)
    decision = run(
        the_proposal, skip_approval(the_proposal), view=session(justifications=frozenset())
    )
    assert decision.outcome is Outcome.REJECT
    assert decision.reasons == (engine.SKIP_JUSTIFICATION_INVALID,)


@pytest.mark.parametrize(
    ("proposal_from", "approval_from", "approval_sha"),
    [(0, 1, WHY_SHA), (1, 0, WHY_SHA), (0, 0, None)],
    ids=["approval-from", "proposal-from", "other-justification"],
)
def test_step8_a_skip_signed_for_another_start_or_reason_does_not_count(
    proposal_from: int, approval_from: int, approval_sha: str | None
) -> None:
    other = hashlib.sha256(b"another stored reason").hexdigest()
    the_proposal = skipping(3, skip_from=proposal_from)
    signed = skip_approval(
        the_proposal,
        skip_from_rung=approval_from,
        justification_sha256=approval_sha or other,
    )
    view = session(justifications=frozenset({WHY_SHA, other}))
    decision = run(the_proposal, signed, view=view)
    assert decision.outcome is Outcome.PROPOSE_ONLY
    assert decision.eligible is Rung.SUSPEND
    assert engine.SKIP_NOT_SIGNED in decision.reasons


def test_step8_after_a_failed_skip_the_retry_needs_a_new_signed_skip() -> None:
    # D17: rung 2 failed from rung 0, so it was a signed skip; its retry is a skip again.
    the_proposal = skipping(2, skip_from=0)
    unsigned = run(the_proposal, ladder=ladder(0, failed=2))
    assert unsigned.outcome is Outcome.PROPOSE_ONLY
    assert unsigned.requires_signature is True
    assert unsigned.eligible is Rung.SUSPEND
    signed = skip_approval(the_proposal, skip_from_rung=0)
    assert run(the_proposal, signed, ladder=ladder(0, failed=2)).outcome is Outcome.EXECUTE


def test_step8_after_containment_failed_a_higher_rung_needs_a_signed_skip() -> None:
    the_proposal = skipping(3, skip_from=1)
    unsigned = run(the_proposal, approval(the_proposal), ladder=ladder(1, failed=2))
    assert unsigned.outcome is Outcome.PROPOSE_ONLY
    assert unsigned.eligible is Rung.ISOLATE
    assert unsigned.reasons == (engine.SKIP_NOT_SIGNED,)
    signed = skip_approval(the_proposal, skip_from_rung=1)
    assert run(the_proposal, signed, ladder=ladder(1, failed=2)).outcome is Outcome.EXECUTE


@pytest.mark.parametrize("failed", [3, 4])
def test_step8_a_failed_rung_never_makes_a_lower_unverified_rung_reachable(failed: int) -> None:
    # Only the failed rung itself comes back (a retry); rung 2 is still a skip from rung 0.
    decision = run(proposal(rung=2), ladder=ladder(0, failed=failed))
    assert decision.outcome is Outcome.PROPOSE_ONLY
    assert decision.requires_signature is True
    assert decision.eligible is Rung.SUSPEND
    assert decision.reasons == (engine.SKIP_NOT_SIGNED, engine.SIGNATURE_MISSING)


def test_step8_eligible_never_exceeds_requested_after_a_failure() -> None:
    decision = run(proposal(rung=1), ladder=ladder(0, failed=2))
    assert decision.eligible is Rung.SUSPEND
    assert decision.outcome is Outcome.EXECUTE


# --- step 9: corroboration and signatures for rungs 3 and 4 ----------------------------------


def test_step9_rung_three_without_a_signature_only_proposes() -> None:
    decision = run(proposal(rung=3), ladder=ladder(2))
    assert decision.outcome is Outcome.PROPOSE_ONLY
    assert decision.eligible is Rung.REVOKE
    assert decision.requires_signature is True
    assert decision.reasons == (engine.SIGNATURE_MISSING,)


def test_step9_rung_three_with_corroboration_and_a_matching_approval_executes() -> None:
    the_proposal = proposal(rung=3, action="scale_to_zero")
    decision = run(the_proposal, approval(the_proposal), ladder=ladder(2))
    assert decision.outcome is Outcome.EXECUTE
    assert decision.reasons == ()


def test_step9_rung_three_without_corroboration_says_so() -> None:
    the_proposal = proposal(rung=3, corroborations=())
    decision = run(the_proposal, approval(the_proposal), ladder=ladder(2))
    assert engine.CORROBORATION_MISSING in decision.reasons
    assert decision.outcome is Outcome.PROPOSE_ONLY


@pytest.mark.parametrize(
    "change",
    [
        {"session_id": "hs-00000000000000b2"},
        {"proposal_id": "pr-2"},
        {"action": "scale_to_zero"},
        {"rung": 4},
        {"target": target(uid=OTHER_UID).model_dump()},
        {"issued_at": stamp(NOW + timedelta(seconds=1))},
        {"expires_at": stamp(NOW)},
        {"corroborations_sha256": corroborations_sha256([])},
        {"corroborations_sha256": signed_hash(proposal(rung=3, corroborations=(verdict("b"),)))},
    ],
    ids=["session", "proposal", "action", "rung", "uid", "not-yet-valid", "expired", "no-verdicts",
         "other-verdicts"],
)  # fmt: skip
def test_step9_an_approval_for_anything_else_does_not_count(change: dict[str, Any]) -> None:
    the_proposal = proposal(rung=3)
    decision = run(the_proposal, approval(the_proposal, **change), ladder=ladder(2))
    assert decision.outcome is Outcome.PROPOSE_ONLY
    assert decision.reasons == (engine.SIGNATURE_MISSING,)


def test_step9_an_approval_counts_only_for_the_verdicts_it_signed() -> None:
    # Defence in depth (ADR-012): the verifier checks the hash against the evidence, and the
    # engine checks it again against the proposal it decides.
    signed = proposal(rung=3, corroborations=(verdict("egress_burst"),))
    changed = proposal(rung=3, corroborations=(verdict("egress_burst", "ev-2"),))
    assert run(signed, approval(signed), ladder=ladder(2)).outcome is Outcome.EXECUTE
    decision = run(changed, approval(signed), ladder=ladder(2))
    assert decision.outcome is Outcome.PROPOSE_ONLY
    assert decision.reasons == (engine.SIGNATURE_MISSING,)


def test_step9_rung_four_needs_two_distinct_principals() -> None:
    the_proposal = proposal(rung=4)
    one = run(the_proposal, approval(the_proposal, "alice@security"), ladder=ladder(3))
    assert one.outcome is Outcome.PROPOSE_ONLY
    assert one.reasons == (engine.SECOND_SIGNER_MISSING,)
    same = (approval(the_proposal, "alice@security"), approval(the_proposal, "alice@security"))
    assert run(the_proposal, *same, ladder=ladder(3)).reasons == (engine.SECOND_SIGNER_MISSING,)
    two = (approval(the_proposal, "alice@security"), approval(the_proposal, "bob@security"))
    assert run(the_proposal, *two, ladder=ladder(3)).outcome is Outcome.EXECUTE
    joint = approval(the_proposal, "alice@security", "bob@security")
    assert run(the_proposal, joint, ladder=ladder(3)).outcome is Outcome.EXECUTE


def test_step9_rung_four_needs_two_whatever_the_policy_object_says() -> None:
    the_proposal = proposal(rung=4)
    policy = with_policy(two_person_rungs=frozenset())
    one = run(the_proposal, approval(the_proposal), ladder=ladder(3), policy=policy)
    assert one.outcome is Outcome.PROPOSE_ONLY
    assert one.reasons == (engine.SECOND_SIGNER_MISSING,)
    two = (approval(the_proposal, "alice@security"), approval(the_proposal, "bob@security"))
    assert run(the_proposal, *two, ladder=ladder(3), policy=policy).outcome is Outcome.EXECUTE


def test_step9_the_shipped_policy_refuses_rung_four_with_one_signature() -> None:
    assert 4 in POLICY.two_person_rungs
    the_proposal = proposal(rung=4)
    decision = run(the_proposal, approval(the_proposal), ladder=ladder(3))
    assert decision.outcome is Outcome.PROPOSE_ONLY
    assert decision.reasons == (engine.SECOND_SIGNER_MISSING,)


@pytest.mark.parametrize("rung", [3, 4])
def test_step9_rungs_three_and_four_need_a_signature_whatever_the_policy_object_says(
    rung: int,
) -> None:
    policy = with_policy(signature_required_rungs=frozenset(), two_person_rungs=frozenset())
    decision = run(proposal(rung=rung), ladder=ladder(rung - 1), policy=policy)
    assert decision.outcome is Outcome.PROPOSE_ONLY
    assert decision.requires_signature is True
    expected = (engine.SIGNATURE_MISSING,)
    if rung == 4:
        expected += (engine.SECOND_SIGNER_MISSING,)
    assert decision.reasons == expected


@pytest.mark.parametrize("rung", [3, 4])
def test_step7_rungs_three_and_four_need_a_corroboration_whatever_the_policy_object_says(
    rung: int,
) -> None:
    thresholds = MappingProxyType(
        {Rung.SUSPEND: 0, Rung.ISOLATE: 0, Rung.REVOKE: 0, Rung.TERMINATE: 0}
    )
    the_proposal = proposal(rung=rung, corroborations=())
    approvals = (approval(the_proposal, "alice@security", "bob@security"),)
    decision = run(
        the_proposal,
        *approvals,
        ladder=ladder(rung - 1),
        policy=with_policy(thresholds=thresholds),
    )
    assert decision.outcome is Outcome.PROPOSE_ONLY
    assert decision.eligible is Rung.ISOLATE
    assert decision.reasons == (engine.BELOW_THRESHOLD, engine.CORROBORATION_MISSING)


def test_step9_rungs_one_and_two_need_a_signature_when_the_policy_says_so() -> None:
    policy = with_policy(signature_required_rungs=frozenset({1, 2, 3, 4}))
    the_proposal = proposal(rung=1)
    unsigned = run(the_proposal, policy=policy)
    assert unsigned.outcome is Outcome.PROPOSE_ONLY
    assert unsigned.requires_signature is True
    assert unsigned.reasons == (engine.SIGNATURE_MISSING,)
    signed = run(the_proposal, approval(the_proposal), policy=policy)
    assert signed.outcome is Outcome.EXECUTE


# --- step 10: rungs 1 and 2 execute with a notice --------------------------------------------


@pytest.mark.parametrize("rung", [1, 2])
def test_step10_rungs_one_and_two_execute_with_a_notice(rung: int) -> None:
    decision = run(proposal(rung=rung), ladder=ladder(rung - 1))
    assert decision.outcome is Outcome.EXECUTE
    assert decision.reasons == (engine.EXECUTE_NOTICE,)
    assert decision.requires_signature is False


# --- the reason vocabulary and the inputs ----------------------------------------------------


def test_every_reason_is_an_identifier_in_the_vocabulary() -> None:
    assert engine.REJECT_REASONS < engine.REASONS
    for reason in engine.REASONS:
        assert ACTION.fullmatch(reason)


@pytest.mark.parametrize(
    "fields",
    [
        {"highest_verified": -1, "failed_rung": None},
        {"highest_verified": 5, "failed_rung": None},
        {"highest_verified": True, "failed_rung": None},
        {"highest_verified": 1, "failed_rung": 1},
        {"highest_verified": 1, "failed_rung": 5},
        {"highest_verified": 1, "failed_rung": 2.0},
        {"highest_verified": 4, "failed_rung": 4},
    ],
)
def test_ladder_state_refuses_impossible_values(fields: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="ladder"):
        LadderState(**fields)


@pytest.mark.parametrize(
    "change",
    [
        {"session_id": "hs-1"},
        {"session_id": 7},
        {"state": "nowhere"},
        {"mode": "enforce"},
        {"scope": {"namespace": "agents", "kind": "Pod", "name": "web-0"}},
        {"expires_wall": datetime(2026, 12, 8, 13, 0, 0)},
        {"expires_wall": "2026-12-08T13:00:00Z"},
        {"expires_mono": math.inf},
        {"expires_mono": 7},
        {"proposal_id": "proposal-1"},
        {"next_decision_id": "dc-x"},
        {"next_decision_id": None},
        {"transitions": -1},
        {"transitions": False},
        {"evidence_ids": {"ev-1"}},
        {"evidence_ids": frozenset({1})},
        {"justifications": frozenset({"not-a-hash"})},
        {"justifications": [WHY_SHA]},
    ],
)
def test_session_view_refuses_malformed_fields(change: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="session view"):
        session(**change)


@pytest.mark.parametrize(
    ("wall", "mono"),
    [(datetime(2026, 12, 8, 12, 0, 0), MONO), (NOW, math.nan), (NOW, 1000)],
    ids=["naive", "nan", "int"],
)
def test_evaluate_refuses_a_bad_clock(wall: datetime, mono: float) -> None:
    with pytest.raises(ValueError, match="clock"):
        run(proposal(), now_wall=wall, now_mono=mono)


def test_evaluate_refuses_inputs_of_the_wrong_type() -> None:
    with pytest.raises(TypeError):
        evaluate(proposal(), (0, None), session(), POLICY, (), NOW, MONO)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        evaluate(proposal(), ladder(0), {}, POLICY, (), NOW, MONO)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        evaluate(proposal(), ladder(0), session(), {}, (), NOW, MONO)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        run(proposal(), object())  # type: ignore[arg-type]


@pytest.mark.parametrize("rung", [1, 2])
def test_after_a_signed_release_rungs_1_and_2_need_a_signature(rung: int) -> None:
    """ADR-016, amendment of 2026-12-20: the engine does not undo by itself what a person signed."""
    asked, ladder = proposal(rung=rung), LadderState(rung - 1, None)
    stopped = session(automatic_stopped=True)
    decision = evaluate(asked, ladder, stopped, POLICY, (), NOW, MONO)
    assert (decision.outcome, decision.requires_signature) == (Outcome.PROPOSE_ONLY, True)
    assert "signature_required_after_release" in decision.reasons
    signed = evaluate(
        asked, ladder, stopped, POLICY, (approval(asked, "carol@security"),), NOW, MONO
    )
    assert (signed.outcome, signed.requires_signature) == (Outcome.EXECUTE, True)


@pytest.mark.parametrize("rung", [1, 2])
def test_what_the_policy_is_done_running_needs_a_signature(rung: int) -> None:
    asked, ladder = proposal(rung=rung), LadderState(rung - 1, None)
    over = session(automatic_over=True)
    decision = evaluate(asked, ladder, over, POLICY, (), NOW, MONO)
    assert (decision.outcome, decision.requires_signature) == (Outcome.PROPOSE_ONLY, True)
    assert decision.reasons == ("signature_required_after_failure", "signature_missing")
    signed = evaluate(asked, ladder, over, POLICY, (approval(asked, "carol@security"),), NOW, MONO)
    assert (signed.outcome, signed.requires_signature) == (Outcome.EXECUTE, True)


def test_a_release_changes_nothing_of_what_was_already_signed() -> None:
    asked = skipping(3)
    stopped = session(automatic_stopped=True)
    decision = evaluate(asked, LadderState(0, None), stopped, POLICY, (), NOW, MONO)
    assert "signature_required_after_release" not in decision.reasons
