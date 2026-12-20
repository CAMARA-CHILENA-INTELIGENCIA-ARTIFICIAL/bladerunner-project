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
4. every evidence reference, the proposal's and its corroborations', exists in the session, and a
   corroboration that cites a detector's verdict says what that verdict says (ADR-012);
5. the action belongs to the rung in the policy, and the rung is not below the action's own
   (``ACTION_RUNGS``), even in a ``Policy`` built by hand;
6. ``observe`` mode only proposes, at every rung;
7. thresholds may lower the rung, never raise it;
8. the ladder: one rung above the highest verified; any other rung only with a signed skip whose
   justification is stored in the evidence. A retry of a skip whose containment failed is a skip
   again and needs a new signature (D17): an approval is good for one attempt;
9. corroboration for rungs 3 and 4, a matching approval (one that also signs the proposal's
   verdicts, ``corroborations_sha256``) wherever a signature is required, and two distinct
   people for the rungs the policy names and always for rung 4;
10. rungs 1 and 2 execute with a notice, unless a signed release was accepted in the session:
    from then on they need a signature in it too (``SIGNATURE_AFTER_RELEASE``), one for each containment.

A failure in steps 1 to 5, or a signed skip with an empty or unstored justification, rejects the
proposal. Anything else that falls short only proposes. ``execute`` needs every step to pass at
the requested rung.

``PolicyEngine`` wraps ``evaluate`` around one hunt session, and is the only path from a proposal
to an actuator. It binds the session once (``HuntSession.bind_engine``), and every step it takes
goes through the session's gated methods, which check its MAC'd decisions:

* ``propose`` checks steps 1, 3 and 4, and that the verifier's ``TargetResolver`` knows the
  target under the UID the proposal names, then opens the proposal; a failure is recorded as a
  ``policy_decision`` with outcome ``reject`` and raises ``ProposalRejected``;
* ``decide`` checks each approval without spending it, runs ``evaluate`` on what the session
  recorded and records the decision (a ``reject`` also closes the proposal);
* ``execute`` checks the decision again, settles its approvals, writes ``pre_action_evidence``
  (the pod sensor's last inventory, or ``no_evidence``: ADR-016 item 10) and authorizes in one step
  under the session's lock, then calls the one actuator of the action, outside the lock, with a one-use
  capability (and, when the engine holds ``K_act``, the order signed for the actuator process,
  ADR-014), and records ``action_finished`` whatever the actuator did;
* before an action that isolates (``ISOLATING_ACTIONS``), ``execute`` settles the form of the
  isolation (ADR-016 items 2 to 4): the one fixed by an earlier action of the session that may have
  created the policy; else the one the granter answered at the promotion, asked again right before
  the action if it is wide (``check_isolation``: it may turn wide into narrow, never the reverse;
  without an answer it is narrow). Each check narrows the form granted, never one checked before:
  an action that created nothing fixes nothing, so the next one asks again and may get wide,
  which is still the granted form. An engine with no grant sender declares the narrow form
  (``no_granter``). If another action of the session fixed another form while this one asked,
  this one is refused (``isolation_changed``) with nothing spent. The order carries it;
  ``isolation_form`` is written after
  ``authorize`` and before the actuator, with ``replacement_not_covered`` for the narrow form,
  which ``action_finished`` repeats in its ``notes``. A regrant of contain never runs at the same
  time as an action of the session: ``execute`` takes the session's turn first, and is refused
  (``regrant_in_progress``) with nothing authorized if a regrant does not end within
  ``TURN_WAIT_S``;
* ``verify`` asks the ``ContainmentChecker`` whether the containment held, with two answers
  (``policy.checker``: the isolation and, for ``suspend``, the suspension), and records it; the
  isolation alone is rung 2 at most, and an isolation nobody could read is
  ``containment_unverified``;
* ``recheck``, again and again while the session lives, writes what was lost since
  (``containment_lost``, once per cause) and what can no longer, or can again, be said
  (``containment_rechecked``): ``policy.watch``;
* ``conclude`` closes with the containment in place, ``continue_hunt`` keeps hunting;
* ``release`` undoes what is in place, only with a person's signed ``release_containment``
  (``policy.release_turn``).

Nothing calls an actuator's ``revert``: a containment stays in place until a person undoes it.
"""

from __future__ import annotations

import hashlib
import hmac
import itertools
import logging
import math
import re
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any, NoReturn, cast

from bladerunner.approval.payload import ApprovalPayload
from bladerunner.approval.verifier import (
    MAX_SIGNATURES,
    MUST_BE_TWO_PERSON,
    ApprovalRejected,
    ApprovalVerifier,
    CheckedApproval,
    PreparedApproval,
    VerifiedApproval,
)
from bladerunner.hunt.clock import Clock
from bladerunner.hunt.corroborations import corroborates, corroborations_sha256, declared_by
from bladerunner.hunt.gate import (
    CANCELED_AFTER_START,
    CancelToken,
    EngineBinding,
    EngineView,
    decision_bytes,
    possibly_applied,
)
from bladerunner.hunt.lifecycle import State
from bladerunner.hunt.proposals import (
    PROPOSAL_ID,
    ApprovalRequest,
    ProposalDraft,
    ProposalRecord,
    TargetRef,
)
from bladerunner.hunt.session import (
    SESSION_ID,
    ApprovalContext,
    EvidenceError,
    HuntSession,
    Mode,
    ProposalNotStorable,
    Scope,
    TransitionRejected,
)
from bladerunner.policy.actuators import (
    CANCELED,
    SEALED,
    ActionOrder,
    ActionResult,
    Actuator,
    GuardedActuator,
    _issue_capability,
)
from bladerunner.policy.capability import (
    CANCEL_ACTION,
    KIND_ACT,
    NARROW,
    OrderIsolation,
    OrderKey,
    OrderObject,
    OrderRelease,
    OrderScope,
    OrderTarget,
    new_order,
    order_ttl_s,
    read_scope,
    sign_order,
)
from bladerunner.policy.checker import (
    APPLIED_NOTHING,
    CHECKER_ERROR,
    ESTABLISHED,
    NOT_CHECKED,
    Answer,
    ContainmentCheck,
    ContainmentChecker,
    ContainmentQuestion,
)
from bladerunner.policy.checker import HELD as ANSWER_HELD
from bladerunner.policy.checker import NOT_HELD as ANSWER_NOT_HELD
from bladerunner.policy.checker import UNVERIFIED as ANSWER_UNVERIFIED
from bladerunner.policy.grants import GRANTED, REFUSED, UNKNOWN, GrantSender
from bladerunner.policy.isolation import NO_GRANTER, WIDE, IsolationChoice, settle
from bladerunner.policy.loader import (
    MAX_DECLARED_CORROBORATIONS,
    MIN_CORROBORATIONS_FLOOR,
    MUST_BE_SIGNED,
    Policy,
)
from bladerunner.policy.models import (
    _DECISION_ID,
    _SHA256,
    ACTION_RUNGS,
    ActionName,
    Decision,
    Outcome,
    Proposal,
    Rung,
)
from bladerunner.policy.notices import _Notices
from bladerunner.policy.release_turn import Releaser, _ReleaseTurn
from bladerunner.policy.remote import (
    CANCEL_TIMEOUT_S,
    FLUX_HELD,
    REMOTE_UNANSWERED,
    parse_url,
    post_envelope,
)
from bladerunner.policy.suspension import (
    SCALE_NOT_PINNED,
    STOPPED,
    UNVERIFIED,
    VERIFIED,
    classify,
    next_step,
    reached_rung_1,
    signal_may_have_been_sent,
    suspension_code,
)
from bladerunner.policy.watch import RELEASED, SUSPENSION, Cited, Loss, Watch

logger = logging.getLogger(__name__)

# Reasons that reject the proposal.
INVALID_PROPOSAL = "invalid_proposal"
NOT_IN_PROPOSAL = "session_not_in_proposal"
SESSION_EXPIRED = "session_expired"
TARGET_OUT_OF_SCOPE = "target_out_of_scope"
NAMESPACE_NOT_HUNTABLE = "namespace_not_huntable"
EVIDENCE_MISSING = "evidence_missing"
DETECTOR_VERDICT_MISMATCH = "detector_verdict_mismatch"
TARGET_NOT_FOUND = "target_not_found"
TARGET_UID_MISMATCH = "target_uid_mismatch"
# The resolver failed (not a 404, which is ``target_not_found``): nothing is opened or authorized.
TARGET_UNRESOLVED = "target_unresolved"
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
# A person released a containment of this session: rungs 1 and 2 need a signature in it from then on
# (ADR-016, amendment of 2026-12-20).
SIGNATURE_AFTER_RELEASE = "signature_required_after_release"
SIGNATURE_AFTER_FAILURE = "signature_required_after_failure"

REJECT_REASONS = frozenset(
    {
        INVALID_PROPOSAL,
        NOT_IN_PROPOSAL,
        SESSION_EXPIRED,
        TARGET_OUT_OF_SCOPE,
        NAMESPACE_NOT_HUNTABLE,
        EVIDENCE_MISSING,
        DETECTOR_VERDICT_MISMATCH,
        TARGET_NOT_FOUND,
        TARGET_UID_MISMATCH,
        TARGET_UNRESOLVED,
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
    ``failed_rung`` is the rung whose containment failed on the open proposal. The session forgets
    it as soon as that proposal ends, so it never reaches another one. It makes no rung reachable
    (D17): a failed rung above ``highest_verified + 1`` was reached by a signed skip, and an
    approval is good for one attempt, so its retry is a skip again and needs a new signature.
    """

    highest_verified: int
    failed_rung: int | None

    # The caller builds it from the session's own ``containment_verified`` and
    # ``containment_failed`` records.

    def __post_init__(self) -> None:
        _require(_whole(self.highest_verified, 0, 4), "ladder: highest_verified is a rung 0-4")
        _require(
            self.failed_rung is None or _whole(self.failed_rung, self.highest_verified + 1, 4),
            "ladder: failed_rung is a rung above the highest verified",
        )

    @property
    def next_rung(self) -> int:
        """The rung one above the highest verified: where an unsigned skip falls back to."""
        return min(self.highest_verified + 1, int(Rung.TERMINATE))

    def reachable(self, rung: int) -> bool:
        """ADR-010: whether ``rung`` is reachable without a signed skip: one rung above the
        highest verified at most. A retry of a failed skip is not (D17): it needs a new one."""
        return rung <= self.highest_verified + 1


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
    detector_verdicts: Mapping[str, tuple[str, str]] = field(default_factory=dict)
    automatic_stopped: bool = False  # a signed release was accepted in the session
    automatic_over: bool = False  # the engine is done trying the proposal by itself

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
            (_verdict_events(self.detector_verdicts), "detector_verdicts"),
            (type(self.automatic_stopped) is bool, "automatic_stopped"),
            (type(self.automatic_over) is bool, "automatic_over"),
        )
        for ok, name in checks:
            _require(ok, f"session view: {name} is malformed")


def _matches(pattern: str, value: object) -> bool:
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _verdict_events(value: object) -> bool:
    return isinstance(value, Mapping) and all(
        type(ref) is str
        and type(said) is tuple
        and len(said) == 2
        and all(type(text) is str for text in said)
        for ref, said in value.items()
    )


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
    if _contradicts(proposal, session.detector_verdicts):
        return DETECTOR_VERDICT_MISMATCH
    rung, action = Rung(proposal.rung), ActionName(proposal.action)
    if action not in policy.rung_actions.get(rung, ()) or rung < ACTION_RUNGS[action]:
        return ACTION_NOT_IN_RUNG
    return None


def _contradicts(proposal: Proposal, written: Mapping[str, tuple[str, str]]) -> bool:
    """Whether a corroboration cites the event of a detector that says something else."""
    return any(
        declared_by(verdict.detector, verdict.verdict, verdict.evidence_refs, written) is None
        for verdict in proposal.corroborations
    )


# What ``evaluate`` reads of an approval: its payload and who signed it. ``decide`` passes
# ``CheckedApproval`` (checked, nothing spent); a ``VerifiedApproval`` (recorded) is accepted too.
Approval = CheckedApproval | VerifiedApproval


def _approves(
    approval: Approval, proposal: Proposal, session: SessionView, now_wall: datetime
) -> bool:
    """Whether a verified approval signs this proposal of this session, and is valid now.

    It must sign the proposal's verdicts too (ADR-012). The verifier already checked them against
    the evidence; this checks them again against the proposal the engine decides.
    """
    payload = approval.payload
    verdicts = [verdict.model_dump(mode="json") for verdict in proposal.corroborations]
    return (
        payload.session_id == session.session_id
        and payload.proposal_id == session.proposal_id
        and payload.action == proposal.action
        and payload.rung == proposal.rung
        and payload.target == proposal.target
        and payload.corroborations_sha256 == corroborations_sha256(verdicts)
        and _stamp(payload.issued_at) <= now_wall < _stamp(payload.expires_at)
    )


def _threshold(policy: Policy, rung: Rung) -> int:
    # The floors and the ceilings of the module hold even for a Policy built by hand: a rung that
    # runs without a signature counts no declared verdict (ADR-012), whatever its threshold says.
    count = max(policy.thresholds[rung], MIN_CORROBORATIONS_FLOOR.get(rung, 0))
    return min(count, MAX_DECLARED_CORROBORATIONS.get(rung, count))


def _signs_skip(approval: Approval, proposal: Proposal, ladder: LadderState) -> bool:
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
    approvals: Sequence[Approval],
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
    if not all(isinstance(approval, (CheckedApproval, VerifiedApproval)) for approval in approvals):
        raise TypeError(
            "approvals must be CheckedApproval or VerifiedApproval, made by the verifier"
        )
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
    # After a signed release the engine does not undo by itself what a person signed: another
    # signature does. And a proposal it already ran, or could not run, is tried again by nobody
    # but a person: one that it would not try and nobody could sign would have no way out.
    by_policy = requested <= Rung.ISOLATE
    stopped = session.automatic_stopped and by_policy
    over = session.automatic_over and by_policy
    requires_signature = (
        stopped or over or int(requested) in signed_rungs or not ladder.reachable(requested)
    )
    reasons: list[str] = []
    # Step 6.
    if session.mode is Mode.OBSERVE:
        reasons.append(OBSERVE_MODE)
    # Step 7: distinct detectors, every reference already checked in step 4. What a detector did
    # not detect supports nothing, whoever says it.
    detectors = len({v.detector for v in valid.corroborations if corroborates(v.verdict)})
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
    if not ladder.reachable(eligible) and not any(_signs_skip(a, valid, ladder) for a in matching):
        eligible = next_rung
        reasons.append(SKIP_NOT_SIGNED)
    # Step 9.
    if requested >= Rung.REVOKE and not detectors:
        reasons.append(CORROBORATION_MISSING)
    if requires_signature and not matching:
        if stopped:
            reasons.append(SIGNATURE_AFTER_RELEASE)
        elif over:
            reasons.append(SIGNATURE_AFTER_FAILURE)
        reasons.append(SIGNATURE_MISSING)
    if int(requested) in policy.two_person_rungs | MUST_BE_TWO_PERSON:
        principals = {principal for a in matching for principal in a.principals}
        if len(principals) < 2:
            reasons.append(SECOND_SIGNER_MISSING)
    if reasons:
        return decision(Outcome.PROPOSE_ONLY, eligible, reasons, requires_signature)
    # Step 10.
    notice = (EXECUTE_NOTICE,) if requested <= Rung.ISOLATE else ()
    return decision(Outcome.EXECUTE, eligible, notice, requires_signature)


# --- The engine around one session ------------------------------------------------------------

ENGINE_ACTOR = "policy_engine"
# How long an unsigned decision (rungs 1 and 2) can wait for ``execute``, on either clock.
UNSIGNED_VALIDITY = timedelta(seconds=60)
# What ``execute`` reports when the actuator raised, or returned something else than its result.
ACTUATOR_ERROR = "actuator_error"
ACTUATOR_BAD_RESULT = "actuator_bad_result"
# The actuator carries a sealed name (apply, revert, _guard) on the instance: it is not called.
ACTUATOR_TAMPERED = "actuator_tampered"
SESSION_CLOSED = "session_closed"
# ``execute`` could not sign the order for the actuator process: nothing was authorized.
ORDER_UNSIGNABLE = "order_unsignable"
# The session holds no contain binding (refused, never asked, or expired): the actuator is not
# called.
CONTAIN_NOT_GRANTED = "contain_not_granted"
# A contain order left and no usable answer came in time, so the binding may exist until the expiry
# it asked for: the actuator is not called either, and the evidence does not say "not granted".
CONTAIN_GRANT_UNKNOWN = "contain_grant_unknown"
CONTAIN_SCOPE_MISSING = "contain_scope_missing"
# How long the promotion waits for the granter's answer to ``grant_contain``.
GRANT_WAIT_S = 5.0
# The actions that create the isolation policy (ADR-016 item 5: ``suspend`` isolates first).
ISOLATING_ACTIONS = frozenset({ActionName.SUSPEND, ActionName.ISOLATE_NETWORK})
# How long ``execute`` waits for the granter's answer to ``check_isolation``, and for a contain
# regrant of the session to end before it takes the session's turn.
CHECK_WAIT_S = 5.0
TURN_WAIT_S = 5.0
# A contain regrant of the session did not end in time: nothing was authorized.
REGRANT_IN_PROGRESS = "regrant_in_progress"
# The form of the isolation could not be written: the actuator is not called.
ISOLATION_NOT_RECORDED = "isolation_not_recorded"
# Another action of the session fixed another form while this one asked the granter.
ISOLATION_CHANGED = "isolation_changed"
REPLACEMENT_NOT_COVERED = "replacement_not_covered"
# Approvals that one ``decide`` or ``execute`` takes: as many as one request may carry signatures,
# which covers the two people of a two-person rung.
MAX_APPROVALS = MAX_SIGNATURES
TOO_MANY_APPROVALS = "too_many_approvals"


class ProposalRejected(ValueError):
    """``propose`` rejected the proposal and recorded why; nothing was opened."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"proposal rejected: {reason}")
        self.reason = reason


class DecisionRefused(PermissionError):
    """The engine refused a step for this decision before any action. ``reason`` is a fixed code."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"decision refused: {reason}")
        self.reason = reason


class EngineError(RuntimeError):
    """The engine is not bound, or is bound already."""


class NoContainmentChecker:
    """There is no containment checker. ``verify`` never calls it: it
    records the containment as unverified, never as held or failed (c4a3 review M2, rule 5)."""

    def check(self, question: ContainmentQuestion) -> ContainmentCheck:
        raise NotImplementedError("there is no containment checker")


@dataclass(frozen=True)
class VerificationResult:
    """What ``verify`` found and recorded (``containment_verified``, or
    ``containment_unverified`` when nobody could say whether it holds: ``checked`` is then
    False). ``code`` is the isolation's (``policy.checker``).

    ``rung`` is the rung reached, or the one that failed: for ``suspend``, rung 1 only when its
    suspension held, rung 2 when only its isolation did (ADR-016 item 5). ``suspension`` is what
    the suspension counted for (``policy.suspension``; None for any other action), and
    ``next_step`` what D10 proposes next: the idempotent rung 2 after a rung 1 that held, with no
    new signature. The engine does not propose it itself: its caller does (``continue_hunt``,
    then a proposal of that rung)."""

    decision_id: str
    rung: Rung
    action: ActionName
    target_uid: str
    held: bool
    state: State
    checked: bool = True
    suspension: str | None = None
    next_step: tuple[Rung, ActionName] | None = None
    code: str | None = None


# What identifies an approval between ``decide`` and ``execute``.
_Identity = tuple[str, str | None, int, str, TargetRef]


def _identity(payload: ApprovalPayload) -> _Identity:
    return (payload.nonce, payload.proposal_id, payload.rung, payload.action, payload.target)


@dataclass
class _Entry:
    """What the engine keeps of one decision."""

    proposal: Proposal
    approvals: frozenset[_Identity]
    used: bool = False
    order: ActionOrder | None = None  # what the checker is shown, once the action finished
    result: ActionResult | None = None  # what the actuator answered, once recorded
    verifying: bool = False  # a verify is in progress
    verified: bool = False  # set once ``containment_verified`` is recorded
    isolation: OrderIsolation | None = None  # the form its order carried
    check: ContainmentCheck | None = None  # what the checker last answered to a verify


def _scope_failure(proposal: Proposal, view: EngineView, policy: Policy) -> str | None:
    """Steps 3 and 4 of ``evaluate``, on the session as it is now."""
    target, scope = proposal.target, view.scope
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
    if not refs <= view.evidence_ids:
        return EVIDENCE_MISSING
    if _contradicts(proposal, view.detector_verdicts):
        return DETECTOR_VERDICT_MISMATCH
    return None


def _check_verifier(verifier: ApprovalVerifier, policy: Policy) -> None:
    """The verifier must enforce the policy that every decision records (``policy_sha256``)."""
    mismatches = [
        name
        for name, same in (
            ("signers", verifier.signers_text == policy.signers.text),
            ("roles", dict(verifier.roles) == dict(policy.signer_roles)),
            (
                "two_person_rungs",
                verifier.two_person_rungs == policy.two_person_rungs | MUST_BE_TWO_PERSON,
            ),
            ("max_validity", verifier.max_validity <= policy.approval_validity),
        )
        if not same
    ]
    if mismatches:
        raise ValueError(f"the verifier does not enforce this policy: {', '.join(mismatches)}")


# The action of a cancel order, which every actuator process executes (``k8s.actuator``).
CANCEL_ORDER = CANCEL_ACTION
MAX_WATCHED = 4096
MAX_CANCEL_OUTCOMES = 256
SEND_FAILED = "send_failed"


@dataclass
class _Watch:
    session_id: str
    decision_id: str
    target: OrderTarget
    until: int | None = None  # of an unanswered order: when it expires, on the sender's clock
    stopped: Callable[[], bool] | None = None  # of the same: whether its session was stopped

    def due(self, token: CancelToken) -> bool:
        return token.canceled or (self.stopped is not None and self.stopped())


class CancelSender:
    """Sends ``cancel(decision_id)``, signed with ``K_act``, to the actuator process for each
    order whose ``CancelToken`` is canceled while its action runs (ADR-014 3, D7.2).

    The abort path never calls it: an abort only flips the token, which takes no lock. The
    engine ``watch``es each signed order just before the actuator is called and ``unwatch``es it
    when the call returns; a thread of this sender (``start``) polls the watched tokens every
    ``poll_s`` and, for each one canceled, signs a fresh cancel order and posts it, at most
    ``timeout_s`` per post, once per decision. An action that finished uncanceled is forgotten.
    One whose answer never came may still be running, so it stays watched until its order expires
    (``keep``): if its session is stopped by then, or is about to act again
    (``cancel_unanswered``), its cancel is sent, once.
    The outcome of each send, the actuator's detail (``canceled_late``, ``canceled_clean``) or
    ``send_failed``, is logged and kept, the last ``MAX_CANCEL_OUTCOMES`` (``outcomes``): the
    session is closed by then and records nothing more. At most ``MAX_WATCHED`` orders are
    watched at a time; past it an order is not watched (logged), and the actuator still stops at
    the order's expiry and the token's own deadline.
    """

    def __init__(
        self,
        key: OrderKey,
        url: str,
        *,
        timeout_s: float = CANCEL_TIMEOUT_S,
        poll_s: float = 0.05,
        clock: Callable[[], float] = time.time,
        post: Callable[[str, bytes, float], tuple[bool, str]] | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if type(key) is not OrderKey:
            raise TypeError("key must be an OrderKey")
        host, port = parse_url(url)
        if not timeout_s > 0 or not poll_s > 0:
            raise ValueError("timeout_s and poll_s must be positive")

        def post_http(url: str, envelope: bytes, timeout_s: float) -> tuple[bool, str]:
            return post_envelope(host, port, envelope, timeout_s)

        self._key = key
        self._url = url
        self._timeout_s = timeout_s
        self._poll_s = poll_s
        self._clock = clock
        self._monotonic = monotonic
        self._post = post if post is not None else post_http
        self._lock = threading.Lock()
        self._watched: dict[CancelToken, _Watch] = {}
        self._outcomes: deque[tuple[str, str]] = deque(maxlen=MAX_CANCEL_OUTCOMES)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def watch(
        self, token: CancelToken, session_id: str, decision_id: str, target: TargetRef
    ) -> None:
        """For the engine: watch ``token`` from just before the actuator is called."""
        watch = _Watch(
            session_id,
            decision_id,
            OrderTarget(
                kind=target.kind, namespace=target.namespace, name=target.name, uid=target.uid
            ),
        )
        with self._lock:
            if len(self._watched) >= MAX_WATCHED:
                logger.error("%s: too many orders watched; no cancel will be sent", decision_id)
                return
            self._watched[token] = watch

    def unwatch(self, token: CancelToken) -> None:
        """For the engine, once the actuator returned: forget an order that was not canceled."""
        with self._lock:
            if not token.canceled:
                self._watched.pop(token, None)

    def keep(self, token: CancelToken, *, until: int, stopped: Callable[[], bool]) -> None:
        """For the engine, instead of ``unwatch``, for an order that was sent and not answered:
        watch it until ``until``, its expiry, past which the actuator makes no further call.
        Its action is over for the session, which cancels its token no more, so ``stopped`` says
        whether the session was: it is asked by this sender's thread and must take no lock."""
        with self._lock:
            watch = self._watched.get(token)
            if watch is not None:  # else its cancel was sent already, or it was never watched
                watch.until, watch.stopped = until, stopped

    def cancel_unanswered(self, session_id: str) -> None:
        """For the engine, before ``session_id`` acts again: send the cancel of each of its orders
        that was never answered and has not expired, so the earlier action makes no further call.

        In the caller's thread, so that the cancel leaves before the new order. No cancel is started
        after ``timeout_s``, and one already started may take twice that (its connection and its
        answer), so three times ``timeout_s`` at most (``remote.CANCEL_UNANSWERED_MAX_S``, 6 s by
        default, which the floor of ``containing_s`` counts): the new order is signed already and
        its life is running. A cancel
        that gets no answer is recorded and the new action goes on; the cancels that did not fit
        are left to this sender's thread. Each is sent once."""
        now = self._clock()
        with self._lock:
            mine = [
                (token, watch)
                for token, watch in self._watched.items()
                if watch.session_id == session_id and watch.until is not None
            ]
            for token, _ in mine:
                del self._watched[token]
        mine = [(t, w) for t, w in mine if w.until is not None and now < w.until]
        started = self._monotonic()
        while mine and self._monotonic() - started < self._timeout_s:
            self._send(mine.pop(0)[1])
        with self._lock:
            for token, watch in mine:
                watch.stopped = lambda: True
                self._watched[token] = watch

    def watched(self) -> int:
        with self._lock:
            return len(self._watched)

    def outcomes(self) -> list[tuple[str, str]]:
        """``(decision_id, outcome)`` of the last sends, oldest first."""
        with self._lock:
            return list(self._outcomes)

    def poll_once(self) -> None:
        """Send the cancel of every watched order that was stopped, and forget the unanswered
        ones whose order has expired."""
        now = self._clock()
        with self._lock:
            expired = [
                t for t, w in self._watched.items() if w.until is not None and now >= w.until
            ]
            for token in expired:
                del self._watched[token]
            due = [token for token, watch in self._watched.items() if watch.due(token)]
            sends = [self._watched.pop(token) for token in due]
        for watch in sends:
            self._send(watch)

    def _send(self, watch: _Watch) -> None:
        try:
            order = new_order(
                kind=KIND_ACT,
                session_id=watch.session_id,
                decision_id=watch.decision_id,
                action=CANCEL_ORDER,
                target=watch.target,
                now=self._clock(),
            )
            _, outcome = self._post(self._url, sign_order(self._key, order), self._timeout_s)
        except Exception as exc:  # noqa: BLE001 - a failed send is recorded, never raised
            logger.error("%s: the cancel was not sent: %s", watch.decision_id, type(exc).__name__)
            outcome = SEND_FAILED
        else:
            logger.info("%s: cancel sent, the actuator answered %s", watch.decision_id, outcome)
        with self._lock:
            self._outcomes.append((watch.decision_id, outcome))

    def start(self) -> None:
        """Poll in a daemon thread until ``close``."""
        with self._lock:
            if self._thread is not None:
                raise RuntimeError("the sender is started once")
            self._thread = threading.Thread(target=self._loop, name="cancel-sender", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.wait(self._poll_s):
            self.poll_once()

    def close(self) -> None:
        """Stop polling; a post in progress ends within its timeout."""
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(self._timeout_s + 1)


class PolicyEngine(_ReleaseTurn, _Notices):
    """The deterministic policy engine of one hunt session: the only caller of an actuator.

    ``actuators`` holds one actuator per action, each on the rung of its action; they are given
    here and nowhere else. Each must be an instance of a ``GuardedActuator`` subclass (its type,
    not what its ``__class__`` claims) that keeps the sealed ``apply``, ``revert`` and ``_guard``
    of the base. ``order_key`` is ``K_act``: with it, every order also carries its signed form
    (``ActionOrder.signed``) for the actuator process. ``verifier`` must enforce ``policy``: the same signers, roles and
    two-person rungs, and approvals valid no longer than the policy allows (``ValueError``). ``clock`` must be the session's clock (``bind`` checks it), so the
    engine and the session measure time alike. With a ``grant_sender`` (the engine process's),
    ``execute`` calls the actuator only if the granter granted the session's contain binding,
    which the engine asks for once, when the session is promoted (ADR-015 item 4; C17).
    """

    def __init__(
        self,
        policy: Policy,
        actuators: Sequence[Actuator],
        verifier: ApprovalVerifier,
        checker: ContainmentChecker,
        clock: Clock,
        *,
        order_key: OrderKey | None = None,
        cancel_sender: CancelSender | None = None,
        grant_sender: GrantSender | None = None,
        on_lost: Callable[[Loss], None] | None = None,
        releaser: Releaser | None = None,
    ) -> None:
        if not isinstance(policy, Policy):
            raise TypeError("policy must be a loaded Policy")
        if not isinstance(verifier, ApprovalVerifier):
            raise TypeError("verifier must be an ApprovalVerifier")
        _check_verifier(verifier, policy)
        if not callable(getattr(checker, "check", None)):
            raise TypeError("checker must have a check(order) method")
        if not callable(getattr(clock, "now", None)) or not callable(
            getattr(clock, "monotonic", None)
        ):
            raise TypeError("clock must have now() and monotonic()")
        if order_key is not None and type(order_key) is not OrderKey:
            raise TypeError("order_key must be an OrderKey")
        if cancel_sender is not None:
            if type(cancel_sender) is not CancelSender:
                raise TypeError("cancel_sender must be a CancelSender")
            if order_key is None:
                raise ValueError("a cancel sender needs the engine to sign its orders (order_key)")
        if grant_sender is not None and type(grant_sender) is not GrantSender:
            raise TypeError("grant_sender must be a GrantSender")
        if releaser is not None and not callable(getattr(releaser, "release", None)):
            raise TypeError("releaser must have a release(signed) method")
        by_action: dict[ActionName, Actuator] = {}
        for actuator in actuators:
            kind = type(actuator)  # not __class__, which an object may fake
            if not issubclass(kind, GuardedActuator):
                raise TypeError("an actuator must be a GuardedActuator")
            if any(getattr(kind, name) is not getattr(GuardedActuator, name) for name in SEALED):
                raise TypeError("an actuator may not redefine apply, revert or _guard")
            if _sealed_on_instance(actuator):
                raise TypeError("an actuator may not carry apply, revert or _guard on its instance")
            action = ActionName(actuator.action)
            if ACTION_RUNGS[action] != actuator.rung:
                raise ValueError(f"the actuator for {action.value} is on the wrong rung")
            if action in by_action:
                raise ValueError(f"two actuators for {action.value}: one per action")
            by_action[action] = actuator
        self._policy = policy
        self._actuators = by_action
        self._verifier = verifier
        self._checker = checker
        self._clock = clock
        self._order_key = order_key
        self._cancel_sender = cancel_sender
        self._grant_sender = grant_sender
        self._releaser = releaser
        self._lock = threading.Lock()
        self._session: HuntSession | None = None
        self._binding: EngineBinding | None = None
        self._proposals: dict[str, Proposal] = {}
        self._entries: dict[str, _Entry] = {}
        # The form of the isolation once an action may have created the policy: fixed from then.
        self._fixed: IsolationChoice | None = None
        self._on_lost = on_lost  # told of each loss once it is in the evidence
        self._watch: Watch | None = None  # what held, watched while the session lives
        self._watched: tuple[TargetRef, OrderIsolation]  # set with it: what to ask about
        self._acting = 0  # actuator calls running
        self._recheck_lock = threading.Lock()

    @property
    def policy(self) -> Policy:
        return self._policy

    def bind(self, session: HuntSession) -> None:
        """Bind ``session``, once. Its policy and clock must be this engine's."""
        if not isinstance(session, HuntSession):
            raise TypeError("session must be a HuntSession")
        with self._lock:
            if self._session is not None:
                raise EngineError("this engine is bound to a session already")
            if session.policy.sha256 != self._policy.sha256:
                raise ValueError("the session was opened under another policy")
            if session.clock is not self._clock:
                raise ValueError("the engine and the session must read the same clock")
            self._binding = session.bind_engine()  # EngineAlreadyBound for a second engine
            self._session = session

    def _bound(self) -> tuple[HuntSession, EngineBinding]:
        session, binding = self._session, self._binding
        if session is None or binding is None:
            raise EngineError("the engine is not bound to a session")
        return session, binding

    # --- propose ---

    def propose(self, proposal: Proposal) -> ProposalRecord:
        """Open ``proposal`` in the session, the only way to ``propose``.

        It checks the proposal (step 1), its target against the scope and the allow-list
        (step 3), and that everything it cites is stored and no detector's verdict it cites says
        something else (step 4). If any fails, the session
        records a ``policy_decision`` with outcome ``reject`` and the reason, nothing is opened,
        and ``ProposalRejected`` is raised. Otherwise ``proposal_opened`` holds the whole
        proposal: its corroborations and its skip justification as well as the draft.

        Then it asks the verifier's resolver (the one source of truth for UIDs) for the target's
        current UID, outside every lock: ``target_not_found`` if the object does not exist, and
        ``target_uid_mismatch`` if the UID the proposal names is not the current one, with both
        UIDs in the evidence. So ``proposal_opened`` holds the UID that was checked.

        The session opens it only if the evidence stores it exactly as it is: one that redaction
        refuses, that is too large, or that redaction would change (a secret in the skip
        justification, whose stored text must still hash to the signed hash) is rejected with
        ``invalid_proposal``, and nothing is opened.
        """
        session, binding = self._bound()
        if not isinstance(proposal, Proposal):
            raise TypeError("proposal must be a Proposal")
        valid = _revalidated(proposal)
        if valid is None:
            self._reject_draft(INVALID_PROPOSAL, None)
        view = session.engine_view(binding)
        failure = _scope_failure(valid, view, self._policy)
        if failure is not None:
            self._reject_draft(failure, valid.model_dump(mode="json"))
        try:
            current = self._verifier.resolver.current_uid(valid.target)
        except Exception as exc:  # any failure of the resolver is a refusal
            logger.error("the target resolver failed at propose: %s", type(exc).__name__)
            session.engine_reject_draft(
                binding,
                actor=ENGINE_ACTOR,
                reason=TARGET_UNRESOLVED,
                proposal=valid.model_dump(mode="json"),
            )
            raise DecisionRefused(TARGET_UNRESOLVED) from exc
        if current is None:
            self._reject_draft(TARGET_NOT_FOUND, valid.model_dump(mode="json"))
        if current != valid.target.uid:
            seen = {**valid.model_dump(mode="json"), "resolved_uid": current}
            self._reject_draft(TARGET_UID_MISMATCH, seen)
        draft = ProposalDraft(**{name: getattr(valid, name) for name in ProposalDraft.model_fields})
        try:
            record = session.open_proposal(
                draft,
                actor=ENGINE_ACTOR,
                binding=binding,
                corroborations=[
                    verdict.model_dump(mode="json") for verdict in valid.corroborations
                ],
                skip_justification=valid.skip_justification,
            )
        except ProposalNotStorable:
            # The session said why in ``transition_rejected``; the proposal itself is left out,
            # since the evidence would not hold it as it is.
            self._reject_draft(INVALID_PROPOSAL, None)
        with self._lock:
            self._proposals[record.proposal_id] = valid
        return record

    def _reject_draft(self, reason: str, proposal: dict[str, object] | None) -> NoReturn:
        session, binding = self._bound()
        session.engine_reject_draft(binding, actor=ENGINE_ACTOR, reason=reason, proposal=proposal)
        raise ProposalRejected(reason)

    # --- decide ---

    def decide(self, proposal_id: str, approvals: Sequence[ApprovalRequest] = ()) -> Decision:
        """Decide on the open proposal ``proposal_id`` and record the decision.

        Each approval is checked by the verifier without spending its nonce or writing anything
        (``ApprovalVerifier.check``); those that fail are left out, and the decision records why.
        Under the session's lock, after its TTL and deadlines, ``evaluate`` runs on what the
        session itself recorded: the stored evidence, the justifications written, and the rungs
        verified or failed. ``policy_decision`` holds the decision without its MAC. Raises
        ``NoOpenProposal`` when ``proposal_id`` is not the open proposal.
        """
        session, binding = self._bound()
        if type(proposal_id) is not str:
            raise TypeError("proposal_id must be text")
        requests = _requests(approvals)
        current = session.engine_view(binding).proposal
        with self._lock:
            proposal = self._proposals.get(proposal_id)
        if current is None or current.proposal_id != proposal_id or proposal is None:
            raise NoOpenProposal(f"{proposal_id!r} is not the open proposal")
        checked: list[CheckedApproval] = []
        notes: list[dict[str, object]] = []
        for request in requests:
            try:
                approval = self._verifier.check(request, session)
            except ApprovalRejected as exc:
                notes.append({"nonce": None, "rejected": exc.reason.value})
                continue
            checked.append(approval)
            notes.append({"nonce": approval.payload.nonce, "rejected": None})

        def build(view: EngineView) -> Decision:
            if view.proposal is None or view.proposal.proposal_id != proposal_id:
                raise NoOpenProposal(f"{proposal_id!r} is no longer the open proposal")
            if type(view.now_mono) is not float or type(view.expires_mono) is not float:
                raise TypeError("the monotonic clock must give floats")
            ladder = LadderState(view.highest_verified, view.failed_rung)
            seen = SessionView(
                session_id=view.session_id,
                state=view.state.value,
                mode=view.mode,
                scope=view.scope,
                expires_wall=view.expires_wall,
                expires_mono=view.expires_mono,
                proposal_id=view.proposal.proposal_id,
                next_decision_id=view.next_decision_id,
                transitions=view.transitions,
                evidence_ids=view.evidence_ids,
                justifications=view.justifications,
                detector_verdicts=view.detector_verdicts,
                automatic_stopped=view.automatic_stopped,
                automatic_over=view.automatic_over,
            )
            decision = evaluate(
                proposal, ladder, seen, self._policy, checked, view.now_wall, view.now_mono
            )
            return decision.model_copy(update={"mac": binding.mac(decision_bytes(decision))})

        decision = session.engine_decide(binding, build, actor=ENGINE_ACTOR, notes=notes)
        identities = frozenset(_identity(approval.payload) for approval in checked)
        with self._lock:
            self._entries[decision.decision_id] = _Entry(proposal, identities)
        return decision

    # --- execute ---

    def _checked(self, decision: Decision) -> _Entry:
        """The entry of a decision whose MAC is this engine's."""
        _, binding = self._bound()
        if type(decision) is not Decision:
            raise TypeError("decision must be a Decision")
        expected = binding.mac(decision_bytes(decision))
        if decision.mac is None or not hmac.compare_digest(decision.mac, expected):
            raise DecisionRefused("bad_mac")
        with self._lock:
            entry = self._entries.get(decision.decision_id)
        if entry is None:
            raise DecisionRefused("unknown_decision")
        return entry

    def not_started(self, decision: Decision, reason: str) -> None:
        """Write that an execution of ``decision`` by policy was not started, or was refused with
        nothing authorized, and why (``automatic_not_started``): nobody else is told."""
        session, binding = self._bound()
        self._checked(decision)
        session.engine_not_started(binding, decision, actor=ENGINE_ACTOR, reason=reason)

    def not_settled(self, decision: Decision, stage: str, reason: str) -> None:
        """Write that an action did not go its whole way and that nothing else in the evidence
        says so (``action_not_settled``): a signed one that did not ``start``, with nothing
        authorized, or one authorized whose ``execute``, ``verify`` or ``continue`` broke."""
        session, binding = self._bound()
        self._checked(decision)
        session.engine_not_started(
            binding, decision, actor=ENGINE_ACTOR, reason=reason, stage=stage
        )

    def automatic_over(self, proposal_id: str, reason: str) -> None:
        """The policy does not try ``proposal_id`` any more, for ``reason``: from now on a decision
        on it needs a signature (``SIGNATURE_AFTER_FAILURE``). One that it authorized needs no
        call: the session marks it then."""
        session, binding = self._bound()
        session.engine_automatic_over(binding, proposal_id, actor=ENGINE_ACTOR, reason=reason)

    def execute(
        self,
        decision: Decision,
        approvals: Sequence[ApprovalRequest] = (),
        *,
        on_authorized: Callable[[], None] | None = None,
    ) -> ActionResult:
        """Carry out ``decision``: the only call to an actuator.

        Before anything: the MAC, that the decision was never used, that it is ``execute``, and
        that the policy hash is the engine's and the session's. A signed decision needs the
        same approvals that ``decide`` checked (nonce, proposal, rung, action, target); an
        unsigned one takes none. Then, in one step under the session's lock, the session
        checks the decision again, the TTL, the deadlines, that no transition happened since,
        and that the approval is still valid on both clocks (until ``expires_at`` and
        ``issued_mono`` + the policy's validity for a signed decision; 60 s from both issue
        times for an unsigned one); it settles each approval (nonce spent, ``approval_accepted``),
        writes ``pre_action_evidence`` (``hunt.pre_action``) and takes ``authorize``. Any failure raises ``DecisionRefused`` with nothing executed; an
        evidence failure, which closes the session, is ``session_closed``.

        Then the actuator of the action gets an order with a one-use capability, outside the
        session's lock, unless the session closed meanwhile. ``action_finished`` follows with
        what it reported; if it raised, with ``ok: false`` and ``actuator_error``, so the
        session goes on to ``verifying`` and its deadline still applies (a ``RemoteActuator``
        that sent the order and got no usable answer reports ``partial_remote_unanswered``
        instead: possibly applied). The result is returned
        in every case. If the session closed while the actuator ran, ``action_finished`` cannot
        be recorded: the error is logged and ``containment_active`` lists the action as
        authorized. The order carries a ``CancelToken`` that the session cancels when it stops the
        action; an actuator that sees it canceled applies nothing and reports ``canceled``.

        For every rung, signed or not, the target is resolved again just before that step, outside
        the session's lock: an object that is gone (``target_not_found``) or has another UID than
        the one ``proposal_opened`` holds (``target_uid_mismatch``) is refused, with nothing
        authorized, no actuator called and no nonce spent. A window remains between this check and
        the action, so the actuator must apply its change with the UID as a precondition: the
        Kubernetes actuator of M1-C has to send it (``metadata.uid``) and let the cluster refuse a
        change to another object.

        ``on_authorized`` is called once, when the action is authorized and before its actuator is
        called, outside the session's lock. The actuator waits for it, so it must answer at once;
        if it raises, that is logged and the action goes on.
        """
        session, binding = self._bound()
        entry = self._checked(decision)
        requests = _requests(approvals)
        if decision.outcome is not Outcome.EXECUTE:
            raise DecisionRefused("not_executable")
        if not decision.policy_sha256 == self._policy.sha256 == session.policy.sha256:
            raise DecisionRefused("policy_changed")
        action = ActionName(entry.proposal.action)
        if entry.proposal.rung < ACTION_RUNGS[action]:
            raise DecisionRefused(ACTION_NOT_IN_RUNG)
        actuator = self._actuators.get(action)
        if actuator is None:
            raise DecisionRefused("no_actuator")
        with self._lock:  # a first look, so a replay costs no ssh-keygen run
            if entry.used:
                raise DecisionRefused("decision_used")
        prepared = tuple(self._verifier.prepare(request) for request in requests)  # ssh-keygen
        self._match_approvals(decision, entry, prepared)
        try:
            current = self._verifier.resolver.current_uid(entry.proposal.target)  # I/O: no lock
        except Exception as exc:  # any failure of the resolver is a refusal
            logger.error("the target resolver failed at execute: %s", type(exc).__name__)
            raise DecisionRefused(TARGET_UNRESOLVED) from exc
        if current is None:
            raise DecisionRefused(TARGET_NOT_FOUND)
        if current != entry.proposal.target.uid:
            raise DecisionRefused(TARGET_UID_MISMATCH)
        grants = self._grant_sender
        if grants is not None and not grants.begin_action(binding.session_id, wait_s=TURN_WAIT_S):
            raise DecisionRefused(REGRANT_IN_PROGRESS)  # nothing authorized, nothing spent
        held: list[float] = []  # an unanswered action keeps the turn until its order expires
        try:
            return self._execute_in_turn(
                session, binding, decision, entry, action, actuator, prepared, held, on_authorized
            )
        finally:
            if grants is not None:
                grants.end_action(binding.session_id, until=held[0] if held else None)

    def _execute_in_turn(
        self,
        session: HuntSession,
        binding: EngineBinding,
        decision: Decision,
        entry: _Entry,
        action: ActionName,
        actuator: Actuator,
        prepared: tuple[PreparedApproval, ...],
        held: list[float],
        on_authorized: Callable[[], None] | None,
    ) -> ActionResult:
        """``execute`` from the signing of the order on, with the session's turn taken."""
        isolation = self._isolation(binding.session_id, action)
        choice = None if isolation is None else isolation[0]
        entry.isolation = None if choice is None else choice.order()
        made = self._order(
            binding, decision.decision_id, action.value, entry.proposal.target, choice
        )
        signed, expires = made if made is not None else (None, 0)
        with self._lock:  # the look that counts, taken with the mark
            if entry.used:
                raise DecisionRefused("decision_used")
            if choice is not None and self._fixed is not None and self._fixed != choice:
                raise DecisionRefused(ISOLATION_CHANGED)  # not spent: it may be run again
            entry.used = True
        token = CancelToken()  # the session cancels it if it stops the action
        try:
            session.engine_authorize(
                binding,
                decision,
                actor=ENGINE_ACTOR,
                gate=self._gate(decision, prepared),
                settlements=[approval.settlement for approval in prepared],
                cancel=token,
            )
        except TransitionRejected as exc:
            raise DecisionRefused("not_authorized") from exc
        except EvidenceError as exc:  # the session closed: no actuator is called
            raise DecisionRefused(SESSION_CLOSED) from exc
        if on_authorized is not None:
            try:
                on_authorized()
            except Exception as exc:  # noqa: BLE001 - whoever is told never stops an action
                logger.error("an authorized action was not told: %s", type(exc).__name__)
        target = entry.proposal.target
        shown = ActionOrder(decision.decision_id, target, None)  # what the checker will see
        try:
            closed = session.state is State.CLOSED  # may write a due abort
        except EvidenceError as exc:  # that write failed and closed the session: nothing runs
            raise DecisionRefused(SESSION_CLOSED) from exc
        if closed:
            entry.order = shown  # nothing ran; verify is refused by the closed session
            return ActionResult(decision.decision_id, action, False, SESSION_CLOSED)
        try:
            refusal = self._contain_refusal(session, binding.session_id)
        except Exception as exc:  # noqa: BLE001 - authorized: it must end in the evidence
            logger.error("%s: no action: %s", decision.decision_id, type(exc).__name__)
            refusal = ACTUATOR_ERROR
        if refusal is None and self._order_key is not None and signed is None:
            # Granted, but its scope was not known when the order was to be signed.
            logger.error("%s: no action without the contain scope", decision.decision_id)
            refusal = CONTAIN_SCOPE_MISSING
        if refusal is None and isolation is not None:
            refusal = self._declare(session, binding, decision, *isolation)
        if refusal is None:
            capability = _issue_capability(decision.decision_id, action, target)
            order = ActionOrder(decision.decision_id, target, capability, token, signed)
            sender = self._cancel_sender
            if sender is not None and signed is not None:
                sender.cancel_unanswered(binding.session_id)  # an earlier action may still run
                sender.watch(token, binding.session_id, decision.decision_id, target)
            unanswered = False
            with self._lock:
                self._acting += 1
                self._after = None  # what a release left is this action's now
            try:
                result = self._apply(actuator, order)
                unanswered = result.detail == REMOTE_UNANSWERED
            finally:
                with self._lock:
                    self._acting -= 1
                if unanswered and signed is not None:
                    held.append(float(expires))
                if sender is not None and signed is not None:
                    if unanswered:  # the actuator may still be working
                        sender.keep(token, until=expires, stopped=session.engine_stopped)
                    else:
                        sender.unwatch(token)
            if choice is not None and _may_have_applied(result):
                with self._lock:  # the policy may exist: its form is fixed from now on
                    self._fixed = choice
        else:
            result = ActionResult(decision.decision_id, action, False, refusal)
        notes: tuple[str, ...] = ()
        if refusal is None and choice is not None and choice.form != WIDE:
            notes = (REPLACEMENT_NOT_COVERED,)
        notes += tuple(note for note in result.notes if note not in notes)  # the actuator's
        signal: bool | None = None
        if action is ActionName.SUSPEND:  # for the release (ADR-016 item 9)
            unknown = refusal is None and _may_have_applied(result)
            signal = signal_may_have_been_sent(
                result.ok, result.detail, result.notes, unknown=unknown
            )
        try:
            session.engine_finish(
                binding,
                decision,
                actor=ENGINE_ACTOR,
                ok=result.ok,
                detail=result.detail,
                notes=notes,
                signal_sent=signal,
            )
        except (TransitionRejected, EvidenceError) as exc:
            logger.error(
                "%s: action_finished could not be recorded: %s",
                decision.decision_id,
                type(exc).__name__,
            )
            return result
        entry.result = result
        entry.order = shown  # only now can the containment be verified
        return result

    def _isolation(self, session_id: str, action: ActionName) -> tuple[IsolationChoice, str] | None:
        """The form of the isolation for an action that isolates, and where it came from
        (``fixed``, ``granted``, ``checked``, or ``engine`` without a grant sender); None for any
        other action. See the module."""
        grants = self._grant_sender
        if action not in ISOLATING_ACTIONS:
            return None
        if grants is None:  # nothing decided a form: narrow, and declared as any narrow one
            return IsolationChoice.narrow(NO_GRANTER), "engine"
        with self._lock:
            fixed = self._fixed
        if fixed is not None:
            return fixed, "fixed"
        granted = grants.contain_isolation(session_id)
        if granted is None or granted.form != WIDE:
            return settle(granted, None), "granted"  # narrow never turns wide: not asked again
        checked = grants.check_isolation(session_id, wait_s=CHECK_WAIT_S)
        return settle(granted, checked), "checked"

    @staticmethod
    def _declare(
        session: HuntSession,
        binding: EngineBinding,
        decision: Decision,
        choice: IsolationChoice,
        source: str,
    ) -> str | None:
        """Write the form before the actuator is called (``isolation_form`` and, if narrow,
        ``replacement_not_covered``); ``isolation_not_recorded`` if it could not be written."""
        try:
            session.engine_isolation(
                binding, decision, actor=ENGINE_ACTOR, isolation=choice.answer(), source=source
            )
        except (TransitionRejected, EvidenceError) as exc:
            logger.error(
                "%s: the isolation form was not recorded: %s",
                decision.decision_id,
                type(exc).__name__,
            )
            return ISOLATION_NOT_RECORDED
        return None

    def _contain_refusal(self, session: HuntSession, session_id: str) -> str | None:
        """Why no actuator may be called, or None. With a grant sender, what the granter answered
        when the session was promoted (ADR-015 item 4: asked once, then, never here):
        ``contain_grant_unknown`` if the binding may exist, ``contain_not_granted`` if it was not
        granted. Without one, None: nothing to grant in this deployment."""
        grants = self._grant_sender
        if grants is None:
            return None
        answer = grants.contain_answer(session_id) if session.mode is Mode.ENFORCE else REFUSED
        if answer == GRANTED:
            return None
        logger.error("%s: no action without the contain binding: %s", session_id, answer)
        return CONTAIN_GRANT_UNKNOWN if answer == UNKNOWN else CONTAIN_NOT_GRANTED

    def _match_approvals(
        self, decision: Decision, entry: _Entry, prepared: tuple[PreparedApproval, ...]
    ) -> None:
        if not decision.requires_signature:
            if prepared:
                raise DecisionRefused("approval_not_needed")
            return
        identities = [
            _identity(approval.payload) for approval in prepared if approval.payload is not None
        ]
        distinct = set(identities)
        if len(identities) != len(prepared) or len(distinct) != len(identities):
            raise DecisionRefused("approval_mismatch")  # unparsed, or the same one twice
        if distinct != entry.approvals:
            raise DecisionRefused("approval_mismatch")
        if int(decision.requested) in self._policy.two_person_rungs | MUST_BE_TWO_PERSON:
            principals = {principal for approval in prepared for principal in approval.principals}
            if len(principals) < 2:
                raise DecisionRefused("second_signer_missing")

    def _gate(
        self, decision: Decision, prepared: tuple[PreparedApproval, ...]
    ) -> Callable[[ApprovalContext], str | None]:
        """The checks of time that the session runs under its lock, just before ``authorize``."""
        validity = self._policy.approval_validity.total_seconds()
        expiries = [
            _stamp(approval.payload.expires_at)
            for approval in prepared
            if approval.payload is not None
        ]

        def gate(context: ApprovalContext) -> str | None:
            if decision.requires_signature:
                if any(not context.now_wall < expiry for expiry in expiries):
                    return "approval_expired_wall"
                if not context.now_mono < decision.issued_mono + validity:
                    return "approval_expired_monotonic"
                return None
            if not context.now_wall < decision.issued_wall + UNSIGNED_VALIDITY:
                return "decision_expired_wall"
            if not context.now_mono < decision.issued_mono + UNSIGNED_VALIDITY.total_seconds():
                return "decision_expired_monotonic"
            return None

        return gate

    def _order(
        self,
        binding: EngineBinding,
        decision_id: str,
        action: str,
        target: TargetRef,
        choice: IsolationChoice | None = None,
        release: OrderRelease | None = None,
    ) -> tuple[bytes, int] | None:
        """The order signed with ``K_act`` for the actuator process, if the engine holds it, and
        its expiry.

        Made before ``authorize``: an order that cannot be signed refuses the decision with
        nothing authorized (``order_unsignable``). It expires ``order_ttl_s(action)`` later
        (``DEFAULT_ORDER_TTL_S``, or ``SUSPEND_ORDER_TTL_S`` for ``suspend`` and a release).

        It carries the scope the granter answered to the session's contain grant (ADR-015 item
        5), and no order is made while there is none: ``execute`` then calls no actuator. Without
        a grant sender nobody resolved the owners and the scope is the target pod alone. The
        isolation form is ``choice``, as ``_isolation`` settled it, or ``narrow`` without one: it
        covers the pod and never its replacement (ADR-016 item 2).
        """
        if self._order_key is None:
            return None
        grants = self._grant_sender
        granted = None if grants is None else grants.contain_scope(binding.session_id)
        if grants is not None and granted is None:
            return None
        try:
            if granted is None:
                scope = OrderScope(pod=OrderObject(target.name, target.uid))
            else:
                # The policy's name is for the evidence, no part of the order.
                parts = {k: v for k, v in granted.items() if k != "isolation_policy"}
                flux = cast("dict[str, object]", parts.get("gitops", {}))
                declared = [name for name in ("deployment", "hpa") if flux.get(name) == FLUX_HELD]
                scope = read_scope({**parts, "gitops": declared})
            order = new_order(
                kind=KIND_ACT,
                session_id=binding.session_id,
                decision_id=decision_id,
                action=action,
                target=OrderTarget(
                    kind=target.kind,
                    namespace=target.namespace,
                    name=target.name,
                    uid=target.uid,
                ),
                now=self._clock.now().timestamp(),
                ttl_s=order_ttl_s(action),
                scope=scope,
                isolation=OrderIsolation(NARROW) if choice is None else choice.order(),
                release=release,
            )
        except ValueError as exc:
            raise DecisionRefused(ORDER_UNSIGNABLE) from exc
        return sign_order(self._order_key, order), order.exp

    @staticmethod
    def _apply(actuator: Actuator, order: ActionOrder) -> ActionResult:
        action = ActionName(actuator.action)
        if _sealed_on_instance(actuator):  # set after the engine was built: nothing is called
            logger.error("%s: the %s actuator was tampered with", order.decision_id, action.value)
            return ActionResult(order.decision_id, action, False, ACTUATOR_TAMPERED)
        try:
            # The sealed path of the base, never an ``apply`` the instance carries.
            result = GuardedActuator.apply(actuator, order)  # type: ignore[arg-type]
        except Exception as exc:  # noqa: BLE001 - any failure is a failed action, never a crash
            logger.error(
                "%s: the %s actuator failed: %s",
                order.decision_id,
                action.value,
                type(exc).__name__,
            )
            return ActionResult(order.decision_id, action, False, ACTUATOR_ERROR)
        if (
            type(result) is not ActionResult
            or result.decision_id != order.decision_id
            or result.action is not action
        ):
            return ActionResult(order.decision_id, action, False, ACTUATOR_BAD_RESULT)
        if result.detail == CANCELED and not order.cancel.canceled_before_start:
            # A ``canceled`` counts only for a cancel before the base started the hook (or sent
            # the order, for a remote actuator). A hook's own cancel, or an abort while it ran,
            # may have come after a change: the action may have been applied.
            return ActionResult(order.decision_id, action, False, CANCELED_AFTER_START)
        return result

    # --- verify, conclude, continue_hunt ---

    def verify(self, decision: Decision) -> VerificationResult:
        """Ask the checker whether the containment of ``decision`` held, and record its answer.

        Only once ``action_finished`` is recorded, and once: a verify while the actuator runs, or
        while another verify is in progress, is refused and spends nothing; a verify the session
        refused can be asked again. The checker runs outside the session's lock, and may take its
        time (``policy.checker``). Its isolation decides whether the containment held:
        ``containment_verified`` is written, and one that does not hold takes ``containment_failed``
        back to ``proposal``, while one that held stays in ``verifying`` for ``conclude`` or
        ``continue_hunt`` and is watched from then on (``recheck``). Its suspension decides whether a
        ``suspend`` that held is rung 1; with any other answer it is rung 2, with the code, and one
        that says something ran is also written as ``containment_lost``.

        An isolation nobody could say anything of, a checker that raised or answered something else
        and a ``NoContainmentChecker``, which is not asked, are ``containment_unverified``: the
        session stays in ``verifying`` (no rung is reached or failed, and it cannot be
        concluded), and its verifying deadline closes it with ``unverified_action``. Until then it
        may be verified again, unless there is no checker at all. An action that
        applied nothing did not contain anything: it is not held, with no question.
        """
        session, binding = self._bound()
        entry = self._checked(decision)
        with self._lock:
            order = entry.order
            if order is None or entry.verified or entry.verifying:
                raise DecisionRefused("not_verifiable")
            entry.verifying = True
        if type(self._checker) is NoContainmentChecker:
            return self._unverified(session, binding, entry, decision, None)
        try:
            question = self._question(session, binding, entry, decision.decision_id)
            check = entry.check = self._ask(question, entry)
            if check.isolation.state == ANSWER_UNVERIFIED:
                return self._unverified(session, binding, entry, decision, check)
            held = check.isolation.state == ANSWER_HELD
            proposal = entry.proposal
            rung, suspension, reason = _reached(proposal, entry.result, held, check.suspension)
            fields: dict[str, Any] = {"found": _found(check)}
            if suspension is not None:
                fields |= {"rung": int(rung), "suspension": suspension, "reason": reason}
            try:
                state = session.engine_verified(
                    binding, decision, actor=ENGINE_ACTOR, held=held, **fields
                )
            except TransitionRejected as exc:
                raise DecisionRefused("not_verifiable") from exc
            except EvidenceError as exc:  # the session closed before the result was recorded
                raise DecisionRefused(SESSION_CLOSED) from exc
            entry.verified = True  # recorded: this decision is verified once
            if held and question.isolation is not None:
                self._start_watch(session, binding, entry, check, rung, decision.decision_id)
        finally:
            with self._lock:
                entry.verifying = False
        after = next_step(int(rung), held)
        return VerificationResult(
            decision.decision_id,
            rung,
            ActionName(proposal.action),
            proposal.target.uid,
            held,
            state,
            suspension=suspension,
            next_step=None if after is None else (Rung(after[0]), ActionName(after[1])),
            code=check.isolation.code,
        )

    def _question(
        self, session: HuntSession, binding: EngineBinding, entry: _Entry, decision_id: str
    ) -> ContainmentQuestion:
        """What to ask of an action: its suspension too, only if its answer may be a rung 1."""
        result = entry.result
        suspended = (
            ActionName(entry.proposal.action) is ActionName.SUSPEND
            and result is not None
            and reached_rung_1(result.ok, result.detail, result.notes)
        )
        return ContainmentQuestion(
            session_id=binding.session_id,
            decision_id=decision_id,
            target=entry.proposal.target,
            isolation=entry.isolation,
            suspension=suspended,
            beats=lambda: session.engine_beats(binding),
            stopped=session.engine_stopped,
        )

    def _ask(self, question: ContainmentQuestion, entry: _Entry) -> ContainmentCheck:
        result = entry.result
        if result is None or not (_may_have_applied(result) or result.notes):
            return ContainmentCheck(Answer(ANSWER_NOT_HELD, APPLIED_NOTHING))
        try:
            found = self._checker.check(question)
        except Exception as exc:  # noqa: BLE001 - a checker that fails says nothing
            logger.error("%s: the checker failed: %s", question.decision_id, type(exc).__name__)
            return ContainmentCheck(Answer(ANSWER_UNVERIFIED, CHECKER_ERROR))
        return _checked_answer(found)

    # --- recheck ---

    def _start_watch(
        self,
        session: HuntSession,
        binding: EngineBinding,
        entry: _Entry,
        check: ContainmentCheck,
        rung: Rung,
        decision_id: str,
    ) -> None:
        """Watch from now on what ``verify`` found held; what its suspension lost meanwhile is
        written at once."""
        proposal, result = entry.proposal, entry.result
        cited = Cited(
            decision_id, int(rung), ActionName(proposal.action).value, proposal.target.uid
        )
        notes = () if result is None else result.notes
        now = self._clock.monotonic()
        watch = Watch(cited, check, notes, suspended=rung is Rung.SUSPEND, now=now)
        with self._lock:
            if self._watch is not None:
                watch.follow(self._watch)
            self._watch = watch
            self._watched = (proposal.target, cast(OrderIsolation, entry.isolation))
        suspension = check.suspension
        if suspension is not None and suspension.state == ANSWER_NOT_HELD:
            loss = Loss(SUSPENSION, suspension.code, cited)
            try:
                self._tell(session, binding, watch, loss, check)
            except (TransitionRejected, EvidenceError) as exc:  # the session closed meanwhile
                logger.error("%s: a loss was not written: %s", decision_id, type(exc).__name__)

    @property
    def watching(self) -> bool:
        """Whether ``recheck`` has something to ask: a containment of the session held, or one was
        released a moment ago."""
        return self._watch is not None or self._after is not None

    def recheck(self) -> None:
        """Look again at what held, once, and write what changed (``policy.watch``). Nothing while
        an action or a ``verify`` runs, once the session is closing, or while another ``recheck``
        runs. The reading has no lock: an abort, the TTL and any other step go on meanwhile, and a
        look that another action overtook is dropped. Never raises."""
        if not self._recheck_lock.acquire(blocking=False):
            return
        try:
            self._recheck()
            self._follow_release()
        except (TransitionRejected, EvidenceError) as exc:  # closed meanwhile, or on the record
            logger.warning("a containment was not looked at again: %s", type(exc).__name__)
        except Exception as exc:  # noqa: BLE001 - the watch must go on
            logger.error("the containment could not be looked at: %s", type(exc).__name__)
        finally:
            self._recheck_lock.release()

    def _undisturbed(self, watch: Watch) -> bool:
        with self._lock:
            verifying = any(entry.verifying for entry in self._entries.values())
            return self._watch is watch and not self._acting and not verifying

    def _recheck(self) -> None:
        session, binding = self._bound()
        watch = self._watch
        look = getattr(self._checker, "look", None)
        if watch is None or look is None or session.engine_stopped():
            return
        if not self._undisturbed(watch):
            return
        target, isolation = self._watched
        question = ContainmentQuestion(
            session_id=binding.session_id,
            decision_id=watch.isolation.decision_id,
            target=target,
            isolation=isolation,
            suspension=watch.suspension is not None,
            beats=lambda: session.engine_beats(binding),
            stopped=session.engine_stopped,
        )
        try:
            check = _checked_answer(look(question, watch.baseline))
        except Exception as exc:  # noqa: BLE001 - a checker that fails says nothing
            logger.error("%s: the checker failed: %s", binding.session_id, type(exc).__name__)
            check = ContainmentCheck(Answer(ANSWER_UNVERIFIED, CHECKER_ERROR))
        if question.suspension and check.suspension is None:
            check = replace(check, suspension=Answer(ANSWER_UNVERIFIED, NOT_CHECKED))
        doubts = watch.doubts(check)
        if session.engine_stopped() or not self._undisturbed(watch):
            return
        losses = watch.losses(check)
        if watch.silent_anew:  # an earlier containment used all the room
            watch.silent_anew = False
            self._notify_silence(watch.isolation.decision_id, doubts)
        for loss in losses:
            self._tell(session, binding, watch, loss, check)
        says: dict[str, object] | None = None
        changed = watch.changed(check, losses)
        silent = changed and watch.last_change
        flux = watch.flux(check, self._clock.monotonic(), self._policy.gitops_reverify)
        if changed or flux is not None:
            suspension = check.suspension
            says = {
                "isolation": check.isolation.state if watch.isolated else RELEASED,
                "suspension": None if suspension is None else suspension.state,
                "suspension_reason": None if suspension is None else suspension.code,
                "lost": watch.lost,
                **_found(check),
            }
            if silent:
                says["last_change"] = True
            if flux is not None:
                says["gitops"] = flux
        if says is not None or doubts != watch.doubted:
            session.engine_rechecked(
                binding,
                watch.isolation.decision_id,
                actor=ENGINE_ACTOR,
                doubts=doubts,
                says=says,
                suspension_of=None if watch.suspension is None else watch.suspension.decision_id,
            )
            watch.doubted = doubts
            if changed:
                codes, told = watch.doubt_codes(check), watch.doubts_told
                came = {part: code for part, code in codes.items() if told.get(part) != code}
                watch.doubts_told = codes
                if came:
                    self._notify_doubt(watch.isolation.decision_id, came, check)
            if silent:
                self._notify_silence(watch.isolation.decision_id, doubts)
        if flux is not None:
            watch.flux_said()
        if losses or changed:
            watch.said(check, counted=changed)

    def _tell(
        self,
        session: HuntSession,
        binding: EngineBinding,
        watch: Watch,
        loss: Loss,
        check: ContainmentCheck,
    ) -> None:
        """Write ``loss``, and only then tell whoever is to be told. One that could not be written
        is found again by the next look."""
        session.engine_lost(
            binding,
            loss.cited.decision_id,
            actor=ENGINE_ACTOR,
            part=loss.part,
            code=loss.code,
            object=loss.object,
            found=_found(check),
        )
        watch.wrote(loss)
        self._notify_loss(loss, check)
        if self._on_lost is None:
            return
        try:
            self._on_lost(loss)
        except Exception as exc:  # noqa: BLE001 - the loss is in the evidence already
            logger.error("nobody was told of a lost containment: %s", type(exc).__name__)

    def _unverified(
        self,
        session: HuntSession,
        binding: EngineBinding,
        entry: _Entry,
        decision: Decision,
        check: ContainmentCheck | None,
    ) -> VerificationResult:
        said: dict[str, Any] = {}
        if check is not None:
            said = {"reason": check.isolation.code, "found": _found(check)}
            if check.suspension is not None:
                said["suspension"] = (check.suspension.state, check.suspension.code)
        try:
            try:
                state = session.engine_unverified(binding, decision, actor=ENGINE_ACTOR, **said)
            except TransitionRejected as exc:
                raise DecisionRefused("not_verifiable") from exc
            except EvidenceError as exc:
                raise DecisionRefused(SESSION_CLOSED) from exc
            entry.verified = check is None  # with no checker there is nothing to ask again
        finally:
            with self._lock:
                entry.verifying = False
        proposal = entry.proposal
        return VerificationResult(
            decision.decision_id,
            Rung(proposal.rung),
            ActionName(proposal.action),
            proposal.target.uid,
            False,
            state,
            checked=False,
            code=None if check is None else check.isolation.code,
        )

    def conclude(self, decision: Decision) -> State:
        """Close the session with the containment of ``decision`` in place, once it held."""
        session, binding = self._bound()
        self._checked(decision)
        try:
            return session.engine_conclude(binding, decision, actor=ENGINE_ACTOR)
        except TransitionRejected as exc:
            raise DecisionRefused("not_held") from exc

    def continue_hunt(self, decision: Decision) -> State:
        """Back to ``observing`` after the containment of ``decision`` held. Enforce only."""
        session, binding = self._bound()
        self._checked(decision)
        try:
            return session.engine_continue(binding, decision, actor=ENGINE_ACTOR)
        except TransitionRejected as exc:
            raise DecisionRefused("not_held") from exc


def _sealed_on_instance(actuator: object) -> bool:
    """Whether ``actuator`` carries ``apply``, ``revert`` or ``_guard`` in its own ``__dict__``."""
    return bool(SEALED & set(getattr(actuator, "__dict__", {})))


def _requests(approvals: Sequence[ApprovalRequest]) -> tuple[ApprovalRequest, ...]:
    """Only signed bytes: an approval object, even a verified one, never stands for them.

    At most ``MAX_APPROVALS`` per call: more is ``too_many_approvals``, before any signature is
    checked, so a hostile list costs no ``ssh-keygen`` run. Only one past the cap is read.
    """
    if isinstance(approvals, (str, bytes)):
        raise TypeError("approvals must be a sequence of ApprovalRequest")
    requests = tuple(itertools.islice(approvals, MAX_APPROVALS + 1))
    if len(requests) > MAX_APPROVALS:
        raise DecisionRefused(TOO_MANY_APPROVALS)
    if any(type(request) is not ApprovalRequest for request in requests):
        raise TypeError("approvals must be ApprovalRequest: the signed bytes, not a result")
    return requests


def _checked_answer(found: object) -> ContainmentCheck:
    """What a checker answered, if it is an answer: anything else says nothing."""
    if (
        type(found) is ContainmentCheck
        and type(found.isolation) is Answer
        and (found.suspension is None or type(found.suspension) is Answer)
    ):
        return found
    return ContainmentCheck(Answer(ANSWER_UNVERIFIED, NOT_CHECKED))


def _found(check: ContainmentCheck) -> dict[str, object]:
    """What a check found, as the evidence holds it (``hunt.engine_gate.FOUND``)."""
    held = check.isolation.state == ANSWER_HELD
    found: dict[str, object] = {
        "isolation_code": check.isolation.code,
        "notes": [ESTABLISHED] if held else [],
    }
    reading = check.reading
    if reading is not None:
        found |= {
            "others": reading.others,
            "others_open": reading.others_open,
            "other_pods": list(reading.other_pods),
            "others_known": reading.others_known,
            "earlier": reading.earlier,
            "earlier_policies": list(reading.earlier_policies),
            "earlier_open": reading.earlier_open,
            "earlier_known": reading.earlier_known,
        }
    return found


def _reached(
    proposal: Proposal, result: ActionResult | None, held: bool, stopped: Answer | None
) -> tuple[Rung, str | None, str | None]:
    """The rung a verified action reached, what its suspension counted for and its code. Any
    action but ``suspend`` reaches its own rung and has no suspension. ``suspend`` isolates
    before it suspends (ADR-016 item 5, D10): it reaches rung 1 only when it held, its answer
    was a stop (``suspended_and_isolated``) with its HPA pinned, and the checker's second answer
    (``stopped``) is that the suspension holds too; when it held otherwise it reached
    rung 2, the isolation, with the reason (``scale_not_pinned`` for a stop whose HPA was not
    pinned); when it failed it is rung 1 that failed. An unverified, refused or unknown
    suspension is never rung 1 (rule 5)."""
    rung = Rung(proposal.rung)
    if ActionName(proposal.action) is not ActionName.SUSPEND:
        return rung, None, None
    ok, detail, notes = (
        (False, "", ()) if result is None else (result.ok, result.detail, result.notes)
    )
    code = suspension_code(notes)
    kind = classify(code)
    if kind == STOPPED:
        still = stopped is not None and stopped.state == ANSWER_HELD
        kind = VERIFIED if held and still and reached_rung_1(ok, detail, notes) else UNVERIFIED
        if SCALE_NOT_PINNED in notes:  # a stop whose HPA could scale the workload: the reason
            code = SCALE_NOT_PINNED
        elif stopped is not None and not still:
            code = stopped.code
    if held and kind != VERIFIED:
        rung = Rung(int(rung) + 1)
    return rung, kind, code


def _may_have_applied(result: ActionResult) -> bool:
    """Whether the isolation policy may exist after ``result``: an ok, a call that may have
    applied, or an actuator that raised or answered nonsense, which says nothing of its calls."""
    detail = result.detail
    return result.ok or possibly_applied(detail) or detail in (ACTUATOR_ERROR, ACTUATOR_BAD_RESULT)
