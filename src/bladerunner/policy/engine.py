# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The policy engine's pure decision: ``evaluate`` turns one proposal into a ``Decision``.

``evaluate`` reads no clock, writes nothing and calls nothing: the caller hands it the session as
seen under its lock (``SessionView``), the ladder so far (``LadderState``), the loaded policy,
the approvals the verifier already accepted, and the time on both clocks. The same inputs always
give the same decision. It runs these steps, in this order:

1. the proposal is valid;
2. the session is in ``proposal`` and has not expired on either clock;
3. the target is the session's scope object, and its namespace is huntable;
4. every evidence reference, the proposal's and its corroborations', exists in the session;
5. the action belongs to the rung in the policy;
6. ``observe`` mode only proposes, at every rung;
7. thresholds may lower the rung, never raise it;
8. the ladder: one rung above the highest verified (the same rung after a failed containment),
   higher only with a signed skip whose justification is stored in the evidence;
9. corroboration for rungs 3 and 4, a matching approval wherever a signature is required, and
   two distinct people for the rungs the policy names;
10. rungs 1 and 2 execute with a notice.

A failure in steps 1 to 5, or a signed skip with an empty or unstored justification, rejects the
proposal. Anything else that falls short only proposes. ``execute`` needs every step to pass at
the requested rung.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from bladerunner.approval.verifier import VerifiedApproval
from bladerunner.hunt.lifecycle import State
from bladerunner.hunt.proposals import PROPOSAL_ID
from bladerunner.hunt.session import SESSION_ID, Mode, Scope
from bladerunner.policy.loader import MIN_CORROBORATIONS_FLOOR, MUST_BE_SIGNED, Policy
from bladerunner.policy.models import (
    _DECISION_ID,
    _SHA256,
    ActionName,
    Decision,
    Outcome,
    Proposal,
    Rung,
)

# Reasons that reject the proposal.
INVALID_PROPOSAL = "invalid_proposal"
NOT_IN_PROPOSAL = "session_not_in_proposal"
SESSION_EXPIRED = "session_expired"
TARGET_OUT_OF_SCOPE = "target_out_of_scope"
NAMESPACE_NOT_HUNTABLE = "namespace_not_huntable"
EVIDENCE_MISSING = "evidence_missing"
ACTION_NOT_IN_RUNG = "action_not_in_rung"
SKIP_JUSTIFICATION_INVALID = "skip_justification_invalid"
# Reasons that leave it as a proposal.
OBSERVE_MODE = "observe_mode"
BELOW_THRESHOLD = "below_threshold"
SKIP_NOT_SIGNED = "skip_not_signed"
CORROBORATION_MISSING = "corroboration_missing"
SIGNATURE_MISSING = "signature_missing"
SECOND_SIGNER_MISSING = "second_signer_missing"
# The notice that comes with an unsigned execution at rungs 1 and 2.
EXECUTE_NOTICE = "execute_notice"

REJECT_REASONS = frozenset(
    {
        INVALID_PROPOSAL,
        NOT_IN_PROPOSAL,
        SESSION_EXPIRED,
        TARGET_OUT_OF_SCOPE,
        NAMESPACE_NOT_HUNTABLE,
        EVIDENCE_MISSING,
        ACTION_NOT_IN_RUNG,
        SKIP_JUSTIFICATION_INVALID,
    }
)
REASONS = REJECT_REASONS | {
    OBSERVE_MODE,
    BELOW_THRESHOLD,
    SKIP_NOT_SIGNED,
    CORROBORATION_MISSING,
    SIGNATURE_MISSING,
    SECOND_SIGNER_MISSING,
    EXECUTE_NOTICE,
}

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
_STAMP = "%Y-%m-%dT%H:%M:%SZ"
_STATES = frozenset(state.value for state in State)


class NoOpenProposal(ValueError):
    """The session has no open proposal, so there is nothing a decision could name."""


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def _whole(value: object, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _aware(value: object) -> bool:
    return isinstance(value, datetime) and value.utcoffset() is not None


def _finite(value: object) -> bool:
    return type(value) is float and math.isfinite(value)


@dataclass(frozen=True)
class LadderState:
    """How far the containment ladder went in this session.

    ``highest_verified`` is the highest rung whose containment held (0 if none).
    ``failed_rung`` is the rung whose containment failed last, if the session is retrying it.
    """

    highest_verified: int
    failed_rung: int | None

    # The caller builds it from the session's own ``containment_verified`` and
    # ``containment_failed`` records: ``failed_rung`` makes that rung reachable again unsigned.

    def __post_init__(self) -> None:
        _require(_whole(self.highest_verified, 0, 4), "ladder: highest_verified is a rung 0-4")
        _require(
            self.failed_rung is None or _whole(self.failed_rung, self.highest_verified + 1, 4),
            "ladder: failed_rung is a rung above the highest verified",
        )

    @property
    def next_rung(self) -> int:
        """The highest rung reachable without a signed skip."""
        if self.failed_rung is not None:
            return self.failed_rung
        return min(self.highest_verified + 1, int(Rung.TERMINATE))


@dataclass(frozen=True)
class SessionView:
    """What ``evaluate`` needs from the session, read by the caller under the session's lock."""

    session_id: str
    state: str
    mode: Mode
    scope: Scope
    expires_wall: datetime
    expires_mono: float
    proposal_id: str | None
    next_decision_id: str
    transitions: int
    evidence_ids: frozenset[str]
    justifications: frozenset[str]

    def __post_init__(self) -> None:
        checks: tuple[tuple[bool, str], ...] = (
            (_matches(SESSION_ID.pattern, self.session_id), "session_id"),
            (self.state in _STATES, "state"),
            (isinstance(self.mode, Mode), "mode"),
            (isinstance(self.scope, Scope), "scope"),
            (_aware(self.expires_wall), "expires_wall"),
            (_finite(self.expires_mono), "expires_mono"),
            (
                self.proposal_id is None or _matches(PROPOSAL_ID.pattern, self.proposal_id),
                "proposal_id",
            ),
            (_matches(_DECISION_ID, self.next_decision_id), "next_decision_id"),
            (_whole(self.transitions, 0, 2**63), "transitions"),
            (_strings(self.evidence_ids), "evidence_ids"),
            (
                _strings(self.justifications)
                and all(_matches(_SHA256, item) for item in self.justifications),
                "justifications",
            ),
        )
        for ok, name in checks:
            _require(ok, f"session view: {name} is malformed")


def _matches(pattern: str, value: object) -> bool:
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _strings(value: object) -> bool:
    return type(value) is frozenset and all(type(item) is str for item in value)


def _stamp(text: str) -> datetime:
    return datetime.strptime(text, _STAMP).replace(tzinfo=timezone.utc)


def _requested(proposal: Any) -> Rung:
    rung = getattr(proposal, "rung", None)
    if type(rung) is int and Rung.SUSPEND <= rung <= Rung.TERMINATE:
        return Rung(rung)
    return Rung.OBSERVE


def _revalidated(proposal: Any) -> Proposal | None:
    """The proposal checked again from its fields, or None. ``model_construct`` skips checks."""
    if not isinstance(proposal, Proposal):
        return None
    try:
        return Proposal.model_validate(proposal.model_dump(warnings=False))
    except (ValueError, TypeError):
        return None


def _hard_failure(
    proposal: Proposal, session: SessionView, policy: Policy, now_wall: datetime, now_mono: float
) -> str | None:
    """Steps 2 to 5: the first reason to reject, or None."""
    if session.state != State.PROPOSAL.value:
        return NOT_IN_PROPOSAL
    if now_wall >= session.expires_wall or now_mono >= session.expires_mono:
        return SESSION_EXPIRED
    target, scope = proposal.target, session.scope
    if (target.cluster, target.namespace, target.kind, target.name) != (
        scope.cluster,
        scope.namespace,
        scope.kind,
        scope.name,
    ):
        return TARGET_OUT_OF_SCOPE
    if target.namespace not in policy.huntable:
        return NAMESPACE_NOT_HUNTABLE
    refs = set(proposal.evidence_refs)
    for verdict in proposal.corroborations:
        refs.update(verdict.evidence_refs)
    if not refs <= session.evidence_ids:
        return EVIDENCE_MISSING
    rung = Rung(proposal.rung)
    if ActionName(proposal.action) not in policy.rung_actions.get(rung, ()):
        return ACTION_NOT_IN_RUNG
    return None


def _approves(
    approval: VerifiedApproval, proposal: Proposal, session: SessionView, now_wall: datetime
) -> bool:
    """Whether a verified approval signs this proposal of this session, and is valid now."""
    payload = approval.payload
    return (
        payload.session_id == session.session_id
        and payload.proposal_id == session.proposal_id
        and payload.action == proposal.action
        and payload.rung == proposal.rung
        and payload.target == proposal.target
        and _stamp(payload.issued_at) <= now_wall < _stamp(payload.expires_at)
    )


def _threshold(policy: Policy, rung: Rung) -> int:
    return max(policy.thresholds[rung], MIN_CORROBORATIONS_FLOOR.get(rung, 0))


def _signs_skip(approval: VerifiedApproval, proposal: Proposal, ladder: LadderState) -> bool:
    payload = approval.payload
    return (
        payload.skip_from_rung == ladder.highest_verified
        and proposal.skip_from_rung == ladder.highest_verified
        and payload.justification_sha256 == proposal.justification_sha256
    )


def evaluate(
    proposal: Proposal,
    ladder: LadderState,
    session: SessionView,
    policy: Policy,
    approvals: Sequence[VerifiedApproval],
    now_wall: datetime,
    now_mono: float,
) -> Decision:
    """Decide what the engine does with ``proposal``. Pure: no clock, no I/O, no side effects.

    Raises ``NoOpenProposal`` when the session has no proposal to decide on, ``TypeError`` for
    inputs of the wrong type and ``ValueError`` for a clock reading that is not usable.
    """
    if not isinstance(ladder, LadderState):
        raise TypeError("ladder must be a LadderState")
    if not isinstance(session, SessionView):
        raise TypeError("session must be a SessionView")
    if not isinstance(policy, Policy):
        raise TypeError("policy must be a loaded Policy")
    approvals = tuple(approvals)
    if not all(isinstance(approval, VerifiedApproval) for approval in approvals):
        raise TypeError("approvals must be VerifiedApproval, made by the verifier")
    _require(_aware(now_wall) and _finite(now_mono), "clock: an aware time and a finite float")
    if session.proposal_id is None:
        raise NoOpenProposal("the session has no open proposal")
    proposal_id = session.proposal_id
    requested = _requested(proposal)

    def decision(
        outcome: Outcome, eligible: int, reasons: Sequence[str], requires_signature: bool
    ) -> Decision:
        return Decision(
            decision_id=session.next_decision_id,
            proposal_id=proposal_id,
            outcome=outcome,
            requested=requested,
            eligible=Rung(eligible),
            reasons=tuple(reasons),
            requires_signature=requires_signature,
            policy_version=policy.version,
            policy_sha256=policy.sha256,
            transitions=session.transitions,
            issued_wall=now_wall,
            issued_mono=now_mono,
            mac=None,
        )

    def reject(reason: str) -> Decision:
        return decision(Outcome.REJECT, Rung.OBSERVE, (reason,), False)

    # Step 1.
    valid = _revalidated(proposal)
    if valid is None:
        return reject(INVALID_PROPOSAL)
    # Steps 2 to 5.
    failure = _hard_failure(valid, session, policy, now_wall, now_mono)
    if failure is not None:
        return reject(failure)

    matching = tuple(a for a in approvals if _approves(a, valid, session, now_wall))
    next_rung = ladder.next_rung
    # The module's floors hold even for a Policy built by hand, which load_policy did not check.
    signed_rungs = policy.signature_required_rungs | MUST_BE_SIGNED
    requires_signature = int(requested) in signed_rungs or requested > next_rung
    reasons: list[str] = []
    # Step 6.
    if session.mode is Mode.OBSERVE:
        reasons.append(OBSERVE_MODE)
    # Step 7: distinct detectors, every reference already checked in step 4.
    detectors = len({verdict.detector for verdict in valid.corroborations})
    eligible = int(requested)
    while eligible > Rung.OBSERVE and _threshold(policy, Rung(eligible)) > detectors:
        eligible -= 1
    if eligible < requested:
        reasons.append(BELOW_THRESHOLD)
    # Step 8.
    for approval in matching:
        signed = approval.payload.justification_sha256
        if signed is not None and (signed == EMPTY_SHA256 or signed not in session.justifications):
            return reject(SKIP_JUSTIFICATION_INVALID)
    if eligible > next_rung and not any(_signs_skip(a, valid, ladder) for a in matching):
        eligible = next_rung
        reasons.append(SKIP_NOT_SIGNED)
    # Step 9.
    if requested >= Rung.REVOKE and not valid.corroborations:
        reasons.append(CORROBORATION_MISSING)
    if requires_signature and not matching:
        reasons.append(SIGNATURE_MISSING)
    if int(requested) in policy.two_person_rungs:
        principals = {principal for a in matching for principal in a.principals}
        if len(principals) < 2:
            reasons.append(SECOND_SIGNER_MISSING)
    if reasons:
        return decision(Outcome.PROPOSE_ONLY, eligible, reasons, requires_signature)
    # Step 10.
    notice = (EXECUTE_NOTICE,) if requested <= Rung.ISOLATE else ()
    return decision(Outcome.EXECUTE, eligible, notice, requires_signature)
