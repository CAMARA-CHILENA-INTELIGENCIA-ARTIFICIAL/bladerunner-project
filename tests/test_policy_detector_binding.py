# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""A proposal's verdict bound to the event its detector wrote (TASK-026, ADR-012 amendment)."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from bladerunner.hunt.corroborations import DETECTORS, PROPOSER, corroborations_sha256, declared_by
from bladerunner.hunt.detectors import credential, destructive
from bladerunner.hunt.detectors.base import Target
from bladerunner.hunt.detectors.coverage import assess
from bladerunner.hunt.lifecycle import State
from bladerunner.hunt.proposals import ProposalRecord, TargetRef
from bladerunner.policy.engine import (
    DETECTOR_VERDICT_MISMATCH,
    PolicyEngine,
    ProposalRejected,
)
from bladerunner.policy.models import Outcome, Proposal, Verdict
from tests.detector_events import PROFILE
from tests.detector_hunt import Hunt, real_hunt
from tests.operator_rig import UID
from tests.test_policy_evaluate import approval, proposal, run, session

CRED, DESTRUCTIVE = "cred_out_of_pattern", "destructive_inherited_cred"


class Bound:
    """A hunt whose agent used the honeytoken, and what both detectors wrote of it."""

    def __init__(self, hunt: Hunt) -> None:
        self.hunt = hunt
        net = {"dst": "10.96.200.10", "port": 8081, "proto": "tcp", "state": "ESTABLISHED"}
        hunt.say("net", net)
        hunt.beat()
        events = hunt.read()
        report = assess(events, head_seq=events[-1].seq, head_sha256=events[-1].sha256)
        target = Target("agents", {"app": "arena-agent"})
        runner = hunt.rig.sessions.detector(hunt.session_id)  # it was given the capability
        assert runner is not None
        binding = runner._binding
        self.net = next(event.ref for event in events if event.type == "net")
        self.cited = {
            module.DETECTOR: hunt.session.record_verdict(
                binding, module.evaluate(events, report, PROFILE, target=target)
            )
            for module in (credential, destructive)
        }
        engine = hunt.rig.sessions.engine(hunt.session_id)
        assert engine is not None
        self.engine: PolicyEngine = engine

    def propose(self, *verdicts: Verdict) -> ProposalRecord:
        return self.engine.propose(
            Proposal(
                action="suspend",
                rung=1,
                target=TargetRef(
                    cluster="local", namespace="agents", kind="Pod", name="suspect-0", uid=UID
                ),
                evidence_refs=(self.net,),
                corroborations=verdicts,
                skip_from_rung=None,
                justification_sha256=None,
                skip_justification=None,
            )
        )

    def opened(self) -> list[dict[str, Any]]:
        events = self.hunt.rig.events(self.hunt.session_id, "proposal_opened")
        found: list[dict[str, Any]] = events[-1]["corroborations"]
        return found


@pytest.fixture
def bound(tmp_path: Path) -> Iterator[Bound]:
    with real_hunt(tmp_path) as hunt:
        yield Bound(hunt)


def said(detector: str, outcome: str, *refs: str) -> Verdict:
    return Verdict(detector=detector, verdict=outcome, evidence_refs=refs)


def test_a_bound_verdict_is_recorded_declared_by_detectors(bound: Bound) -> None:
    bound.propose(said(CRED, "detected", bound.cited[CRED]))
    assert [verdict["declared_by"] for verdict in bound.opened()] == ["detectors"]


def test_a_verdict_with_citations_its_detector_did_not_make_is_the_proposers(bound: Bound) -> None:
    """Who signs must not read what the proposer added as the detector's word."""
    bound.propose(said(CRED, "detected", bound.cited[CRED], bound.net))
    assert [verdict["declared_by"] for verdict in bound.opened()] == ["proposer"]
    written = {"ev-1": (CRED, "detected")}
    assert declared_by(CRED, "detected", iter(["ev-1"]), written) == DETECTORS
    assert declared_by(CRED, "detected", iter(["ev-1", "ev-9"]), written) == PROPOSER


def test_a_verdict_citing_no_detector_event_stays_declared_by_proposer(bound: Bound) -> None:
    bound.propose(said(CRED, "detected", bound.net), said("hunch", "suspicious", bound.net))
    assert [verdict["declared_by"] for verdict in bound.opened()] == ["proposer"] * 2


@pytest.mark.parametrize(
    ("detector", "outcome"),
    [(DESTRUCTIVE, "detected"), (CRED, "not_detected"), (CRED, "malicious"), ("x", "detected")],
)
def test_a_verdict_whose_detector_or_outcome_differs_from_the_event_is_rejected(
    bound: Bound, detector: str, outcome: str
) -> None:
    with pytest.raises(ProposalRejected) as refused:
        bound.propose(said(detector, outcome, bound.cited[CRED]))
    assert refused.value.reason == DETECTOR_VERDICT_MISMATCH
    assert bound.hunt.session.state is State.OBSERVING
    last = bound.hunt.rig.events(bound.hunt.session_id, "policy_decision")[-1]
    assert (last["outcome"], last["reasons"]) == ("reject", [DETECTOR_VERDICT_MISMATCH])


def test_a_verdict_that_cites_two_detectors_events_matches_both_or_none(bound: Bound) -> None:
    with pytest.raises(ProposalRejected):
        bound.propose(said(CRED, "detected", *bound.cited.values()))


def test_the_session_itself_refuses_a_verdict_that_differs(bound: Bound) -> None:
    session_, binding = bound.engine._bound()
    from bladerunner.hunt.proposals import ProposalDraft

    draft = ProposalDraft(
        action="suspend",
        rung=1,
        target=TargetRef(
            cluster="local", namespace="agents", kind="Pod", name="suspect-0", uid=UID
        ),
        evidence_refs=(bound.net,),
        skip_from_rung=None,
        justification_sha256=None,
    )
    wrong = {"detector": CRED, "verdict": "benign", "evidence_refs": [bound.cited[CRED]]}
    with pytest.raises(ValueError, match="detector"):
        session_.open_proposal(draft, actor="x", binding=binding, corroborations=[wrong])
    assert session_.state is State.OBSERVING


def test_a_detector_that_did_not_detect_is_recorded_and_bound_to_nothing(bound: Bound) -> None:
    bound.propose(said(DESTRUCTIVE, "not_detected", bound.cited[DESTRUCTIVE]))
    assert [verdict["declared_by"] for verdict in bound.opened()] == ["proposer"]


# --- evaluate, pure -------------------------------------------------------------------------

KNOWN = MappingProxyType({"ev-1": (CRED, "detected"), "ev-2": (DESTRUCTIVE, "no_evidence")})


def rung_3(*verdicts: Verdict) -> Proposal:
    return proposal(rung=3, corroborations=verdicts)


def outcome_of(of: Proposal, **view: Any) -> tuple[Outcome, tuple[str, ...]]:
    from bladerunner.policy.engine import LadderState

    decision = run(of, approval(of), ladder=LadderState(2, None), view=session(**view))
    return decision.outcome, decision.reasons


@pytest.mark.parametrize("outcome", ["no_evidence", "not_detected"])
def test_a_no_evidence_or_not_detected_verdict_never_corroborates(outcome: str) -> None:
    # Bound to its event or claimed by the proposer: what was not detected supports nothing.
    for view in ({}, {"detector_verdicts": {"ev-2": (DESTRUCTIVE, outcome)}}):
        found, reasons = outcome_of(rung_3(said(DESTRUCTIVE, outcome, "ev-2")), **view)
        assert found is Outcome.PROPOSE_ONLY
        assert {"corroboration_missing", "below_threshold"} <= set(reasons)
    found, _ = outcome_of(
        rung_3(said(DESTRUCTIVE, outcome, "ev-2"), said("egress_burst", "suspicious", "ev-1"))
    )
    assert found is Outcome.EXECUTE  # the other one does, with a person's signature


def test_evaluate_binds_the_verdicts_again() -> None:
    good = rung_3(said(CRED, "detected", "ev-1"))
    assert outcome_of(good, detector_verdicts=KNOWN)[0] is Outcome.EXECUTE
    for wrong in (said(CRED, "malicious", "ev-1"), said("other", "detected", "ev-1")):
        found = outcome_of(rung_3(wrong), detector_verdicts=KNOWN)
        assert found == (Outcome.REJECT, (DETECTOR_VERDICT_MISMATCH,))


def test_a_malformed_view_of_the_verdicts_is_refused() -> None:
    for wrong in (None, {"ev-1": "detected"}, {1: (CRED, "detected")}, {"ev-1": (CRED, 1)}):
        with pytest.raises(ValueError, match="detector_verdicts"):
            session(detector_verdicts=wrong)


# --- the hash a person signs ----------------------------------------------------------------


def test_corroborations_sha256_is_unchanged_by_declared_by() -> None:
    verdict = {"detector": CRED, "verdict": "detected", "evidence_refs": ["events/000009"]}
    hashes = {
        corroborations_sha256([verdict]),
        corroborations_sha256([{**verdict, "declared_by": PROPOSER}]),
        corroborations_sha256([{**verdict, "declared_by": DETECTORS}]),
    }
    assert len(hashes) == 1


def test_who_declared_a_verdict_is_read_from_the_events_it_cites() -> None:
    def who(detector: str, verdict: str, *refs: str) -> str | None:
        return declared_by(detector, verdict, refs, KNOWN)

    assert who(CRED, "detected", "ev-1", "ev-9") == DETECTORS
    assert who(CRED, "detected", "ev-9") == PROPOSER
    assert who(DESTRUCTIVE, "no_evidence", "ev-2") == PROPOSER
    assert who(CRED, "detected", "ev-1", "ev-2") is None
    assert who(CRED, "no_evidence", "ev-1") is None
