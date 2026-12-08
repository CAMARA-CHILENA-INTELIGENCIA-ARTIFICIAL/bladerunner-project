# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The value types of the policy engine: rungs, actions, proposals, verdicts and decisions."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

import pytest
from pydantic import ValidationError

from bladerunner.hunt.proposals import ProposalDraft, TargetRef
from bladerunner.policy import (
    ActionName,
    Decision,
    Outcome,
    Proposal,
    Rung,
    Verdict,
)
from bladerunner.policy.models import MAX_CORROBORATIONS, MAX_SKIP_JUSTIFICATION

UID = "11111111-2222-3333-4444-555555555555"
SHA = "a" * 64
TEXT = "the operator accepts skipping the earlier rung"


def _target() -> TargetRef:
    return TargetRef(cluster="prod", namespace="agents", kind="Pod", name="web-0", uid=UID)


def _verdict(**changes: Any) -> Verdict:
    fields: dict[str, Any] = {
        "detector": "egress_burst",
        "verdict": "suspicious",
        "evidence_refs": ("ev-1",),
    }
    fields.update(changes)
    return Verdict(**fields)


def _proposal(**changes: Any) -> Proposal:
    fields: dict[str, Any] = {
        "action": "suspend",
        "rung": 1,
        "target": _target(),
        "evidence_refs": ("ev-1",),
        "skip_from_rung": None,
        "justification_sha256": None,
        "corroborations": (),
        "skip_justification": None,
    }
    fields.update(changes)
    return Proposal(**fields)


def _skip(**changes: Any) -> Proposal:
    fields: dict[str, Any] = {
        "action": "isolate_network",
        "rung": 2,
        "skip_from_rung": 0,
        "skip_justification": TEXT,
        "justification_sha256": hashlib.sha256(TEXT.encode()).hexdigest(),
    }
    fields.update(changes)
    return _proposal(**fields)


def _decision(**changes: Any) -> Decision:
    fields: dict[str, Any] = {
        "decision_id": "dc-1",
        "proposal_id": "pr-1",
        "outcome": Outcome.PROPOSE_ONLY,
        "requested": Rung.ISOLATE,
        "eligible": Rung.SUSPEND,
        "reasons": ("observe_mode",),
        "requires_signature": False,
        "policy_version": "2026.12.0",
        "policy_sha256": SHA,
        "transitions": 3,
        "issued_wall": datetime(2026, 12, 8, tzinfo=timezone.utc),
        "issued_mono": 12.5,
        "mac": None,
    }
    fields.update(changes)
    return Decision(**fields)


def test_rungs_are_ordered_integers() -> None:
    assert [int(r) for r in Rung] == [0, 1, 2, 3, 4]
    assert Rung.OBSERVE < Rung.SUSPEND < Rung.ISOLATE < Rung.REVOKE < Rung.TERMINATE
    assert Rung.TERMINATE.name == "TERMINATE"


def test_action_names_and_outcomes() -> None:
    assert [a.value for a in ActionName] == [
        "suspend",
        "isolate_network",
        "revoke_access",
        "scale_to_zero",
        "terminate",
    ]
    assert [o.value for o in Outcome] == ["execute", "propose_only", "reject"]


def test_a_verdict_is_valid_and_frozen() -> None:
    verdict = _verdict()
    assert verdict.evidence_refs == ("ev-1",)
    with pytest.raises(ValidationError):
        verdict.detector = "other"  # type: ignore[misc]


@pytest.mark.parametrize(
    "changes",
    [
        {"evidence_refs": ()},
        {"detector": "Not An Id"},
        {"verdict": "free text with spaces"},
        {"verdict": ""},
        {"evidence_refs": ["ev-1"]},
        {"extra": 1},
    ],
)
def test_bad_verdicts_are_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        _verdict(**changes)


def test_a_proposal_is_a_draft_with_corroborations() -> None:
    proposal = _proposal(corroborations=(_verdict(),))
    assert isinstance(proposal, ProposalDraft)
    assert proposal.corroborations[0].detector == "egress_burst"
    with pytest.raises(ValidationError):
        proposal.rung = 2  # type: ignore[misc]


@pytest.mark.parametrize("action", [a.value for a in ActionName])
def test_every_known_action_is_accepted(action: str) -> None:
    assert _proposal(action=action).action == action


@pytest.mark.parametrize("action", ["delete_everything", "Suspend", ""])
def test_an_unknown_action_is_refused(action: str) -> None:
    with pytest.raises(ValidationError):
        _proposal(action=action)


@pytest.mark.parametrize("rung", [0, 5, -1])
def test_a_rung_outside_one_to_four_is_refused(rung: int) -> None:
    with pytest.raises(ValidationError):
        _proposal(rung=rung)


@pytest.mark.parametrize("rung", [1, 2, 3, 4])
def test_rungs_one_to_four_are_accepted(rung: int) -> None:
    assert _proposal(rung=rung).rung == rung


def test_a_consistent_skip_is_accepted() -> None:
    assert _skip().skip_justification == TEXT


@pytest.mark.parametrize(
    "changes",
    [
        {"skip_from_rung": None},
        {"skip_justification": None},
        {"justification_sha256": None},
        {"skip_from_rung": None, "skip_justification": None},
        {"skip_from_rung": None, "justification_sha256": None},
        {"skip_justification": None, "justification_sha256": None},
        {"justification_sha256": "b" * 64},
        {
            "skip_justification": "   \n",
            "justification_sha256": hashlib.sha256(b"   \n").hexdigest(),
        },
        {"skip_justification": "", "justification_sha256": hashlib.sha256(b"").hexdigest()},
        {"skip_from_rung": 2},
        {"skip_from_rung": 3},
        {
            "skip_justification": "x" * (MAX_SKIP_JUSTIFICATION + 1),
            "justification_sha256": hashlib.sha256(b"x" * (MAX_SKIP_JUSTIFICATION + 1)).hexdigest(),
        },
    ],
)
def test_an_inconsistent_skip_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        _skip(**changes)


def test_a_justification_at_the_cap_is_accepted() -> None:
    text = "x" * MAX_SKIP_JUSTIFICATION
    digest = hashlib.sha256(text.encode()).hexdigest()
    assert _skip(skip_justification=text, justification_sha256=digest)


def test_the_hash_is_over_the_utf8_bytes() -> None:
    text = "justificación"
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    assert _skip(skip_justification=text, justification_sha256=digest)


def test_the_number_of_corroborations_is_bounded() -> None:
    assert _proposal(corroborations=(_verdict(),) * MAX_CORROBORATIONS)
    with pytest.raises(ValidationError):
        _proposal(corroborations=(_verdict(),) * (MAX_CORROBORATIONS + 1))


def test_a_proposal_refuses_extra_fields_and_loose_types() -> None:
    with pytest.raises(ValidationError):
        _proposal(extra=1)
    with pytest.raises(ValidationError):
        _proposal(rung="1")
    with pytest.raises(ValidationError):
        _proposal(corroborations=[_verdict()])


def test_a_decision_is_valid_and_frozen() -> None:
    decision = _decision()
    assert decision.eligible <= decision.requested
    assert decision.mac is None
    with pytest.raises(ValidationError):
        decision.outcome = Outcome.EXECUTE  # type: ignore[misc]


def test_eligible_may_equal_requested() -> None:
    assert _decision(eligible=Rung.ISOLATE).eligible == Rung.ISOLATE


def test_eligible_above_requested_is_refused() -> None:
    with pytest.raises(ValidationError):
        _decision(requested=Rung.SUSPEND, eligible=Rung.ISOLATE)


def test_a_mac_is_lowercase_hex() -> None:
    assert _decision(mac="c" * 64).mac == "c" * 64


@pytest.mark.parametrize(
    "changes",
    [
        {"decision_id": "dc-"},
        {"decision_id": "dc-1234567890"},
        {"decision_id": "pr-1"},
        {"proposal_id": "dc-1"},
        {"policy_sha256": "A" * 64},
        {"policy_sha256": "a" * 63},
        {"mac": "C" * 64},
        {"mac": "c" * 63},
        {"transitions": -1},
        {"issued_wall": datetime(2026, 12, 8)},
        {"issued_mono": float("nan")},
        {"issued_mono": float("inf")},
        {"reasons": ("Not An Id",)},
        {"reasons": ["observe_mode"]},
        {"outcome": "execute"},
        {"requested": 2},
        {"requires_signature": 1},
        {"extra": 1},
    ],
)
def test_bad_decisions_are_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        _decision(**changes)


def test_each_action_has_a_module_rung_that_cannot_be_changed() -> None:
    from types import MappingProxyType

    from bladerunner.policy.models import ACTION_RUNGS

    assert type(ACTION_RUNGS) is MappingProxyType
    assert set(ACTION_RUNGS) == set(ActionName)
    assert ACTION_RUNGS[ActionName.TERMINATE] is Rung.TERMINATE
    assert ACTION_RUNGS[ActionName.SCALE_TO_ZERO] is Rung.REVOKE
    with pytest.raises(TypeError):
        ACTION_RUNGS[ActionName.TERMINATE] = Rung.SUSPEND  # type: ignore[index]


def test_evidence_refs_are_capped_in_a_verdict_and_a_draft() -> None:
    from bladerunner.hunt.proposals import MAX_EVIDENCE_REFS

    assert MAX_EVIDENCE_REFS == 64
    at_cap = tuple(f"ev-{n}" for n in range(MAX_EVIDENCE_REFS))
    assert len(_verdict(evidence_refs=at_cap).evidence_refs) == MAX_EVIDENCE_REFS
    with pytest.raises(ValidationError):
        _verdict(evidence_refs=(*at_cap, "ev-x"))
    draft = {
        "action": "suspend",
        "rung": 1,
        "target": _target(),
        "skip_from_rung": None,
        "justification_sha256": None,
    }
    assert len(ProposalDraft(**draft, evidence_refs=at_cap).evidence_refs) == MAX_EVIDENCE_REFS
    with pytest.raises(ValidationError):
        ProposalDraft(**draft, evidence_refs=(*at_cap, "ev-x"))
