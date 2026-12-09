# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Property: ``evaluate`` agrees with an oracle written here, from the rules, without its helpers.

The oracle restates the rulings of the design one for one (distinct detectors, both sides of a
skip naming the highest verified rung), so it catches a wrong coding of them, not a wrong reading.
Two generators feed it: a wide one that draws every field freely, and a coherent one that builds a
case where every step passes, at each rung and through a signed skip, then breaks one thing.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from hypothesis import event, given, settings
from hypothesis import strategies as st

from bladerunner.approval import verifier as verifier_module
from bladerunner.approval.payload import ApprovalPayload
from bladerunner.approval.verifier import VerifiedApproval
from bladerunner.hunt.proposals import TargetRef
from bladerunner.hunt.session import Mode, Scope
from bladerunner.policy.engine import LadderState, SessionView, evaluate
from bladerunner.policy.loader import Policy, load_policy
from bladerunner.policy.models import Outcome, Proposal, Rung, Verdict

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
HUNTABLE = {"agents"}
# Rules a policy may carry: the repository's, a stricter one, and one that only a hand-built
# Policy could hold (load_policy refuses it), which the engine's floors must still override.
REPO_RULES: dict[str, Any] = {"signed": {3, 4}, "two": {4}, "min": {1: 0, 2: 0, 3: 1, 4: 1}}
RULES: tuple[dict[str, Any], ...] = (
    REPO_RULES,
    {"signed": {1, 2, 3, 4}, "two": {3, 4}, "min": {1: 0, 2: 1, 3: 2, 4: 2}},
    {"signed": set(), "two": set(), "min": {1: 0, 2: 0, 3: 0, 4: 0}},
    # More detectors than any case has, on the rungs that run unsigned: ignored, ceiling 0.
    {"signed": {3, 4}, "two": {4}, "min": {1: 3, 2: 3, 3: 1, 4: 1}},
)


def policy_for(rules: dict[str, Any]) -> Policy:
    return dataclasses.replace(
        POLICY,
        signature_required_rungs=frozenset(rules["signed"]),
        two_person_rungs=frozenset(rules["two"]),
        thresholds={Rung(rung): count for rung, count in rules["min"].items()},
    )


def stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def verdicts_sha256(verdicts: tuple[Verdict, ...]) -> str:
    """What an approval signs of the verdicts (ADR-012), written out here rather than imported."""
    listed = [
        {"detector": v.detector, "evidence_refs": list(v.evidence_refs), "verdict": v.verdict}
        for v in verdicts
    ]
    text = json.dumps(listed, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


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
                "v": 2,
                "session_id": draw(usually(SID, "hs-0000000000000def")),
                "proposal_id": draw(usually("pr-3", "pr-4")),
                "action": draw(usually(action, *ACTIONS)),
                "rung": draw(usually(rung, 1, 4)),
                "target": {**target.model_dump(), "uid": draw(usually(UID, "bbbb-2"))},
                "evidence": {"seq": 1, "sha256": CHECKPOINT},
                "skip_from_rung": None if signed_skip is None else signed_skip[0],
                "justification_sha256": None if signed_skip is None else signed_skip[1],
                "corroborations_sha256": draw(usually(verdicts_sha256(verdicts), BLANK)),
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
        "rules": REPO_RULES,
        "kind": "wide",
    }


MUTATIONS = (
    "state", "observe", "wall", "mono", "name", "namespace", "evidence", "verdict_ref", "action",
    "no_verdicts", "one_detector", "no_approvals", "approval_session", "approval_proposal",
    "approval_action", "approval_rung", "approval_uid", "approval_early", "approval_late",
    "one_signer", "blank_skip", "unstored_skip", "skip_from", "ladder_down", "no_failure",
    "approval_verdicts",
)  # fmt: skip
WRONG_ACTION = {1: "terminate", 2: "suspend", 3: "isolate_network", 4: "revoke_access"}


@st.composite
def coherent(draw: st.DrawFn) -> dict[str, Any]:
    """A case where every step passes, at a drawn rung and maybe through a signed skip, with at
    most one thing broken."""
    rung = draw(st.integers(1, 4))
    skip = rung >= 2 and draw(st.booleans())
    if skip:
        highest, failed = draw(st.integers(0, rung - 2)), None
    else:
        highest = draw(st.integers(0, rung - 1))
        failed = None if highest == rung - 1 else rung
    rules = draw(st.sampled_from(RULES))
    broken = draw(st.sampled_from(("none",) * len(MUTATIONS) + MUTATIONS))
    target: dict[str, Any] = {
        "cluster": "prod", "namespace": "agents", "kind": "Pod", "name": "web-0", "uid": UID,
    }  # fmt: skip
    scope = {"cluster": "prod", "namespace": "agents", "kind": "Pod", "name": "web-0"}
    detectors = ("d1", "d1") if broken == "one_detector" else ("d1", "d2")
    proposal: dict[str, Any] = {
        "action": draw(st.sampled_from(sorted(ALLOWED[rung]))),
        "rung": rung,
        "target": target,
        "evidence_refs": ("e1",),
        "corroborations": tuple(
            Verdict(detector=name, verdict="bad", evidence_refs=(ref,))
            for name, ref in zip(detectors, ("e1", "e2"))
        ),
        "skip_from_rung": highest if skip else None,
        "skip_justification": TEXTS[0] if skip else None,
        "justification_sha256": DIGEST[TEXTS[0]] if skip else None,
    }
    view: dict[str, Any] = {
        "session_id": SID,
        "state": "proposal",
        "mode": Mode.ENFORCE,
        "scope": scope,
        "expires_wall": NOW + timedelta(seconds=600),
        "expires_mono": MONO + 600.0,
        "proposal_id": "pr-3",
        "next_decision_id": "dc-3",
        "transitions": 2,
        "evidence_ids": {"e1", "e2"},
        "justifications": {DIGEST[TEXTS[0]], DIGEST[TEXTS[1]]},
    }
    if broken == "state":
        view["state"] = "containing"
    elif broken == "observe":
        view["mode"] = Mode.OBSERVE
    elif broken == "wall":
        view["expires_wall"] = NOW
    elif broken == "mono":
        view["expires_mono"] = MONO
    elif broken == "name":
        target["name"] = "web-1"
    elif broken == "namespace":
        target["namespace"] = scope["namespace"] = "payments"
    elif broken == "evidence":
        view["evidence_ids"] = {"e2"}
    elif broken == "verdict_ref":
        view["evidence_ids"] = {"e1"}
    elif broken == "action":
        proposal["action"] = WRONG_ACTION[rung]
    elif broken == "no_verdicts":
        proposal["corroborations"] = ()
    elif broken == "unstored_skip":
        view["justifications"] = {DIGEST[TEXTS[1]]}
    elif broken == "ladder_down" and highest > 0:
        highest -= 1
    elif broken == "no_failure":
        failed = None
    payload: dict[str, Any] = {
        "v": 2,
        "session_id": SID,
        "proposal_id": "pr-3",
        "action": proposal["action"],
        "rung": rung,
        "target": dict(target),
        "evidence": {"seq": 1, "sha256": CHECKPOINT},
        "skip_from_rung": proposal["skip_from_rung"],
        "justification_sha256": proposal["justification_sha256"],
        "corroborations_sha256": verdicts_sha256(proposal["corroborations"]),
        "nonce": "0" * 32,
        "issued_at": stamp(NOW - timedelta(seconds=60)),
        "expires_at": stamp(NOW + timedelta(seconds=300)),
        "session_expires_at": None,
    }
    changes: dict[str, dict[str, Any]] = {
        "approval_session": {"session_id": "hs-0000000000000def"},
        "approval_proposal": {"proposal_id": "pr-4"},
        "approval_action": {"action": WRONG_ACTION[rung]},
        "approval_rung": {"rung": 1 if rung > 1 else 2},
        "approval_uid": {"target": {**target, "uid": "bbbb-2"}},
        "approval_early": {"issued_at": stamp(NOW + timedelta(seconds=1))},
        "approval_late": {"expires_at": stamp(NOW)},
        "approval_verdicts": {"corroborations_sha256": verdicts_sha256(())},
        "blank_skip": {"skip_from_rung": highest, "justification_sha256": BLANK},
        "skip_from": {
            "skip_from_rung": (highest + 1) % 4,
            "justification_sha256": DIGEST[TEXTS[0]],
        },
    }
    payload.update(changes.get(broken, {}))
    people = ("ann@security",) if broken == "one_signer" else ("ann@security", "ben@security")
    approvals = () if broken == "no_approvals" else (
        VerifiedApproval(verifier_module._TOKEN, ApprovalPayload.model_validate(payload), people, 1),
    )  # fmt: skip
    view["scope"] = Scope(**scope)
    proposal["target"] = TargetRef(**target)
    for key in ("evidence_ids", "justifications"):
        view[key] = frozenset(view[key])
    return {
        "proposal": Proposal(**proposal),
        "ladder": LadderState(highest_verified=highest, failed_rung=failed),
        "view": SessionView(**view),
        "approvals": approvals,
        "rules": rules,
        "kind": f"{'skip' if skip else 'plain'} {broken}",
    }


def oracle(case: dict[str, Any]) -> tuple[str, int, bool, tuple[str, ...]]:
    """(outcome, eligible, requires_signature, reasons), from the rules as written."""
    p: Proposal = case["proposal"]
    ladder: LadderState = case["ladder"]
    s: SessionView = case["view"]

    rules = case["rules"]

    def rejected(why: str) -> tuple[str, int, bool, tuple[str, ...]]:
        return ("reject", 0, False, (why,))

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
        and a.payload.corroborations_sha256 == verdicts_sha256(p.corroborations)
        and a.payload.issued_at <= stamp(NOW) < a.payload.expires_at
    ]
    for a in valid:
        j = a.payload.justification_sha256
        if j is not None and (j == BLANK or j not in s.justifications):
            return rejected("skip_justification_invalid")

    reasons: list[str] = []
    if s.mode == Mode.OBSERVE:
        reasons.append("observe_mode")
    detectors = len({v.detector for v in p.corroborations})
    eligible = p.rung
    # Rungs 3 and 4 need a corroboration whatever the policy object says; rungs 1 and 2 count none
    # whatever it says (a declared verdict is not evidence until TASK-026).
    while eligible > 2 and max(rules["min"][eligible], 1) > detectors:
        eligible -= 1
    if eligible != p.rung:
        reasons.append("below_threshold")
    top = ladder.highest_verified + 1  # the failed rung, only for a retry of that same rung
    if not reachable(ladder, eligible):
        signed = [
            a
            for a in valid
            if a.payload.skip_from_rung == ladder.highest_verified == p.skip_from_rung
            and a.payload.justification_sha256 == p.justification_sha256
        ]
        if not signed:
            reasons.append("skip_not_signed")
            eligible = top
    # Rungs 3 and 4 need a signature whatever the policy object says; so does every skip.
    needs_signature = p.rung >= 3 or p.rung in rules["signed"] or not reachable(ladder, p.rung)
    if p.rung >= 3 and len(p.corroborations) == 0:
        reasons.append("corroboration_missing")
    if needs_signature and len(valid) == 0:
        reasons.append("signature_missing")
    # Rung 4 needs two people whatever the policy object says.
    if p.rung in rules["two"] or p.rung == 4:
        people = set()
        for a in valid:
            people.update(a.principals)
        if len(people) < 2:
            reasons.append("second_signer_missing")
    if reasons:
        return ("propose_only", eligible, needs_signature, tuple(reasons))
    notice = ("execute_notice",) if p.rung <= 2 else ()
    return ("execute", eligible, needs_signature, notice)


def reachable(ladder: LadderState, rung: int) -> bool:
    """ADR-010: one rung above the highest verified, or a retry of the rung that just failed."""
    return rung <= ladder.highest_verified + 1 or rung == ladder.failed_rung


def approves(approval: VerifiedApproval, p: Proposal) -> bool:
    payload = approval.payload
    return (
        (payload.session_id, payload.proposal_id, payload.action, payload.rung)
        == (SID, "pr-3", p.action, p.rung)
        and payload.target == p.target
        and payload.issued_at <= stamp(NOW) < payload.expires_at
    )


@settings(deadline=None, max_examples=600)
@given(st.one_of(coherent(), coherent(), coherent(), cases()))
def test_evaluate_agrees_with_the_oracle(case: dict[str, Any]) -> None:
    p: Proposal = case["proposal"]
    ladder: LadderState = case["ladder"]
    view: SessionView = case["view"]
    decision = evaluate(p, ladder, view, policy_for(case["rules"]), case["approvals"], NOW, MONO)
    event(f"rung {p.rung} {decision.outcome.value} ({case['kind'].split()[0]})")
    got = (
        decision.outcome.value,
        int(decision.eligible),
        decision.requires_signature,
        decision.reasons,
    )
    assert got == oracle(case)

    # Direct properties, independent of the oracle.
    assert decision.eligible <= decision.requested
    if view.mode is Mode.OBSERVE:
        assert decision.outcome is not Outcome.EXECUTE
    if decision.outcome is Outcome.EXECUTE:
        assert decision.eligible == decision.requested
    if decision.outcome is Outcome.EXECUTE and p.rung >= 3:
        assert any(approves(a, p) for a in case["approvals"])
        assert any(set(v.evidence_refs) <= view.evidence_ids for v in p.corroborations)
    if not reachable(ladder, decision.eligible):
        assert any(
            approves(a, p)
            and a.payload.skip_from_rung == ladder.highest_verified
            and a.payload.justification_sha256 == p.justification_sha256
            and p.justification_sha256 in view.justifications
            and p.justification_sha256 != BLANK
            for a in case["approvals"]
        )
