# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Property: ``evaluate`` agrees with an oracle written here, from the rules, without its helpers."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from bladerunner.approval import verifier as verifier_module
from bladerunner.approval.payload import ApprovalPayload
from bladerunner.approval.verifier import VerifiedApproval
from bladerunner.hunt.proposals import TargetRef
from bladerunner.hunt.session import Mode, Scope
from bladerunner.policy.engine import LadderState, SessionView, evaluate
from bladerunner.policy.loader import load_policy
from bladerunner.policy.models import Outcome, Proposal, Verdict

POLICY = load_policy(Path(__file__).resolve().parent.parent / "policies")
SID = "hs-0000000000000abc"
UID = "aaaa-1"
NOW = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)
MONO = 50.0
TEXTS = ("the agent is exfiltrating", "suspend did not stop it")
DIGEST = {text: hashlib.sha256(text.encode("utf-8")).hexdigest() for text in TEXTS}
BLANK = hashlib.sha256(b"").hexdigest()
CHECKPOINT = hashlib.sha256(b"cp").hexdigest()
ACTIONS = ("suspend", "isolate_network", "revoke_access", "scale_to_zero", "terminate")
# The repository policy, restated by hand rather than read from the loaded object.
ALLOWED = {
    1: {"suspend"},
    2: {"isolate_network"},
    3: {"revoke_access", "scale_to_zero"},
    4: {"terminate"},
}
MIN_CORROBORATIONS = {0: 0, 1: 0, 2: 0, 3: 1, 4: 1}
SIGNED_RUNGS = {3, 4}
TWO_PERSON = {4}
HUNTABLE = {"agents"}


def stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def usually(good: Any, *bad: Any) -> st.SearchStrategy[Any]:
    """Mostly the value that passes a step, sometimes one that fails it."""
    return st.sampled_from([good] * 6 + list(bad))


@st.composite
def cases(draw: st.DrawFn) -> dict[str, Any]:
    rung = draw(st.integers(1, 4))
    action = draw(st.sampled_from(sorted(ALLOWED[rung])) | st.sampled_from(ACTIONS))
    namespace = draw(usually("agents", "payments"))
    target = TargetRef(
        cluster="prod",
        namespace=namespace,
        kind="Pod",
        name=draw(usually("web-0", "web-1")),
        uid=UID,
    )
    scope_namespace = draw(usually(namespace, "agents"))
    refs = tuple(draw(st.lists(usually("e1", "e2", "e9"), max_size=2)))
    verdicts = tuple(
        Verdict(detector=detector, verdict="bad", evidence_refs=(ref,))
        for detector, ref in draw(
            st.lists(st.tuples(st.sampled_from(["d1", "d2"]), usually("e2", "e9")), max_size=3)
        )
    )
    highest = draw(st.integers(0, 3))
    failed = draw(st.none() | st.integers(highest + 1, 4))
    skip_from = draw(usually(min(highest, rung - 1), *range(rung)))
    skip = draw(st.none() | st.tuples(st.just(skip_from), st.sampled_from(TEXTS)))
    proposal = Proposal(
        action=action,
        rung=rung,
        target=target,
        evidence_refs=refs,
        corroborations=verdicts,
        skip_from_rung=None if skip is None else skip[0],
        skip_justification=None if skip is None else skip[1],
        justification_sha256=None if skip is None else DIGEST[skip[1]],
    )
    view = SessionView(
        session_id=SID,
        state=draw(usually("proposal", "observing", "containing")),
        mode=draw(st.sampled_from([Mode.ENFORCE, Mode.ENFORCE, Mode.OBSERVE])),
        scope=Scope(cluster="prod", namespace=scope_namespace, kind="Pod", name="web-0"),
        expires_wall=NOW + timedelta(seconds=draw(usually(600, -1, 0))),
        expires_mono=MONO + draw(usually(600.0, 0.0)),
        proposal_id="pr-3",
        next_decision_id="dc-3",
        transitions=2,
        evidence_ids=frozenset(draw(usually({"e1", "e2", "e9"}, {"e1"}, {"e1", "e2"}))),
        justifications=frozenset(
            draw(st.sets(st.sampled_from([DIGEST[TEXTS[0]], DIGEST[TEXTS[1]], BLANK])))
        ),
    )
    own_sha = None if skip is None else DIGEST[skip[1]]
    approvals = []
    for _ in range(draw(st.integers(0, 3))):
        signed_skip = draw(
            st.none()
            | st.tuples(
                usually(highest, 0, 1, 3),
                usually(own_sha or BLANK, *DIGEST.values(), BLANK),
            )
        )
        payload = ApprovalPayload.model_validate(
            {
                "v": 1,
                "session_id": draw(usually(SID, "hs-0000000000000def")),
                "proposal_id": draw(usually("pr-3", "pr-4")),
                "action": draw(usually(action, *ACTIONS)),
                "rung": draw(usually(rung, 1, 4)),
                "target": {**target.model_dump(), "uid": draw(usually(UID, "bbbb-2"))},
                "evidence": {"seq": 1, "sha256": CHECKPOINT},
                "skip_from_rung": None if signed_skip is None else signed_skip[0],
                "justification_sha256": None if signed_skip is None else signed_skip[1],
                "nonce": "0" * 32,
                "issued_at": stamp(NOW + timedelta(seconds=draw(usually(-60, 0, 1)))),
                "expires_at": stamp(NOW + timedelta(seconds=draw(usually(300, 0)))),
                "session_expires_at": None,
            }
        )
        people = tuple(draw(st.sets(st.sampled_from(["ann@security", "ben@security"]), min_size=1)))
        approvals.append(VerifiedApproval(verifier_module._TOKEN, payload, people, 1))
    return {
        "proposal": proposal,
        "ladder": LadderState(highest_verified=highest, failed_rung=failed),
        "view": view,
        "approvals": tuple(approvals),
    }


def oracle(case: dict[str, Any]) -> tuple[str, int, bool, frozenset[str]]:
    """(outcome, eligible, requires_signature, reasons), from the rules as written."""
    p: Proposal = case["proposal"]
    ladder: LadderState = case["ladder"]
    s: SessionView = case["view"]

    def rejected(why: str) -> tuple[str, int, bool, frozenset[str]]:
        return ("reject", 0, False, frozenset({why}))

    if s.state != "proposal":
        return rejected("session_not_in_proposal")
    if not (NOW < s.expires_wall and MONO < s.expires_mono):
        return rejected("session_expired")
    t = p.target
    if [t.cluster, t.namespace, t.kind, t.name] != [
        s.scope.cluster,
        s.scope.namespace,
        s.scope.kind,
        s.scope.name,
    ]:
        return rejected("target_out_of_scope")
    if t.namespace not in HUNTABLE:
        return rejected("namespace_not_huntable")
    every_ref = list(p.evidence_refs)
    for v in p.corroborations:
        every_ref.extend(v.evidence_refs)
    if any(ref not in s.evidence_ids for ref in every_ref):
        return rejected("evidence_missing")
    if p.action not in ALLOWED[p.rung]:
        return rejected("action_not_in_rung")

    valid = [
        a
        for a in case["approvals"]
        if a.payload.session_id == SID
        and a.payload.proposal_id == "pr-3"
        and a.payload.action == p.action
        and a.payload.rung == p.rung
        and a.payload.target == p.target
        and a.payload.issued_at <= stamp(NOW) < a.payload.expires_at
    ]
    for a in valid:
        j = a.payload.justification_sha256
        if j is not None and (j == BLANK or j not in s.justifications):
            return rejected("skip_justification_invalid")

    reasons = set()
    if s.mode == Mode.OBSERVE:
        reasons.add("observe_mode")
    detectors = len({v.detector for v in p.corroborations})
    eligible = p.rung
    while MIN_CORROBORATIONS[eligible] > detectors:
        eligible -= 1
    if eligible != p.rung:
        reasons.add("below_threshold")
    top = ladder.failed_rung if ladder.failed_rung is not None else ladder.highest_verified + 1
    if eligible > top:
        signed = [
            a
            for a in valid
            if a.payload.skip_from_rung == ladder.highest_verified == p.skip_from_rung
            and a.payload.justification_sha256 == p.justification_sha256
        ]
        if not signed:
            reasons.add("skip_not_signed")
            eligible = top
    needs_signature = p.rung in SIGNED_RUNGS or p.rung > top
    if p.rung >= 3 and len(p.corroborations) == 0:
        reasons.add("corroboration_missing")
    if needs_signature and len(valid) == 0:
        reasons.add("signature_missing")
    if p.rung in TWO_PERSON:
        people = set()
        for a in valid:
            people.update(a.principals)
        if len(people) < 2:
            reasons.add("second_signer_missing")
    if reasons:
        return ("propose_only", eligible, needs_signature, frozenset(reasons))
    notice = {"execute_notice"} if p.rung <= 2 else set()
    return ("execute", eligible, needs_signature, frozenset(notice))


@settings(deadline=None, max_examples=400)
@given(cases())
def test_evaluate_agrees_with_the_oracle(case: dict[str, Any]) -> None:
    decision = evaluate(
        case["proposal"], case["ladder"], case["view"], POLICY, case["approvals"], NOW, MONO
    )
    expected = oracle(case)
    got = (
        decision.outcome.value,
        int(decision.eligible),
        decision.requires_signature,
        frozenset(decision.reasons),
    )
    assert got == expected
    assert decision.eligible <= decision.requested
    if case["view"].mode is Mode.OBSERVE:
        assert decision.outcome is not Outcome.EXECUTE
    if decision.outcome is Outcome.EXECUTE:
        assert decision.eligible == decision.requested
