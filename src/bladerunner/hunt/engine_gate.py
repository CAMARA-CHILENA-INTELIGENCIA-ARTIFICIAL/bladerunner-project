# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The policy engine's gate of a hunt session: ``bind_engine`` and the ``engine_*`` steps.

``HuntSession`` inherits it; the module docstring of ``hunt.session`` describes what it does. The
steps read the names of the session module (its constants, helpers and exceptions) from that module
when they run, so they see exactly what the rest of the session sees.
"""

from __future__ import annotations

import copy
import hmac
import re
from collections.abc import Callable, Mapping, Sequence
from types import MappingProxyType
from typing import TYPE_CHECKING, Final, NoReturn, TypeVar, cast

from bladerunner.hunt.canonical import canonical
from bladerunner.hunt.gate import (
    CancelToken,
    EngineBinding,
    EngineView,
    GatedDecision,
    Settlement,
    decision_fields,
    new_binding,
    possibly_applied,
)
from bladerunner.hunt.heartbeats import HEARTBEAT, Beat, add_beat, read_beat, with_lost
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.pre_action import (
    INVENTORY,
    PRE_ACTION_EVIDENCE,
    Inventory,
    pre_action_payload,
    read_inventory,
)

if TYPE_CHECKING:
    import threading
    from datetime import datetime

    from bladerunner.hunt.clock import Clock
    from bladerunner.hunt.proposals import NonceConsumer, PolicyRef, ProposalRecord, TargetRef
    from bladerunner.hunt.session import ApprovalCheck, ApprovalContext, Mode, SessionInfo

    T = TypeVar("T")

D = TypeVar("D", bound=GatedDecision)
# The phase of an action whose containment no checker could verify: neither held nor failed.
_UNVERIFIED = "unverified"
# The phase of an action whose containment held and was lost while it was the one in force: the
# session may go on hunting, but never close with the containment in place.
_LOST = "lost"
# The phase of one whose last look could not verify everything its rung says: neither held nor lost.
# The next look may take it back; until then the session does not close as contained.
_DOUBTED = "doubted"
# What the narrow form does not cover (ADR-016 item 4); its event type is in ``ISOLATION_TYPES``.
REPLACEMENT_NOT_COVERED: Final = "replacement_not_covered"
# ``engine``: an engine with no grant sender, which declares the narrow form itself.
_ISOLATION_SOURCES: Final = frozenset({"granted", "checked", "fixed", "engine"})
_TEMPLATE_HASH: Final = re.compile(r"^[a-z0-9]{1,63}$")
# The action of rung 1, which isolates before it suspends (ADR-016 item 5, D10), and what its
# suspension may count for in ``containment_verified`` (``policy.suspension``, which this package
# does not import; a test keeps both equal).
_SUSPEND: Final = "suspend"
_SUSPENSION_VERIFIED: Final = "verified"
SUSPENSIONS: Final = frozenset(
    {"verified", "not_achievable", "not_applicable", "failed", "not_attempted", "unverified"}
)
_AFTER_RUNG_1: Final = {"rung": 2, "action": "isolate_network"}
NO_CHECKER: Final = "no_containment_checker"
# What a verification found besides its answer, written with it (ADR-016 item 7): the isolation's
# code and notes, the other live pods of the target's ReplicaSet and the Calico policies that are
# evaluated before the session's.
FOUND: Final = frozenset(
    {"isolation_code", "notes", "others", "others_open", "other_pods"}
    | {"others_known", "earlier", "earlier_policies", "earlier_open", "earlier_known"}
)
# The parts of a containment that can be lost: ``policy.watch``, which a test keeps equal.
LOST_PARTS: Final = frozenset({"isolation", "suspension", "pin"})
# The events these steps write: the session reserves them, so no sensor can.
ENGINE_TYPES: Final = (
    "policy_decision",
    PRE_ACTION_EVIDENCE,
    "containment_verified",
    "containment_unverified",
    "containment_active",
    "containment_lost",
    "containment_rechecked",
    "automatic_not_started",
    "automatic_over",
    "action_not_settled",
)


class _EngineGate:
    """The steps of the bound policy engine. Mixed into ``HuntSession``, which holds the state."""

    # The pod sensor's last inventory, which ``authorize`` cites (``hunt.pre_action``).
    _inventory: Inventory | None = None
    _inventory_dropped = False  # one came after it and was not stored
    _beats: tuple[Beat, ...] = ()  # the pod sensor's last heartbeats, stored (``hunt.heartbeats``)
    _beats_lost: Mapping[str | None, float] = MappingProxyType({})  # when, by sensor

    # The suspensions whose own last look could not verify them (``engine_rechecked``).
    _unsettled: frozenset[str] = frozenset()

    # The last proposal that the policy ran, or is done trying to run, with no signature.
    _automatic_over: str | None = None

    if TYPE_CHECKING:  # what the session defines
        _lock: threading.RLock
        _info: SessionInfo
        _policy: PolicyRef
        _clock: Clock
        _binding: EngineBinding | None
        _position: State
        _closing: list[tuple[Event, str, str]]
        _close_begun: bool
        _proposal: ProposalRecord | None
        _transitions: int
        _stored: int
        _decisions: int
        _executable: dict[str, str]
        _releasing: str | None
        _released_at: int
        _spent_decisions: set[str]

        @property
        def mode(self) -> Mode: ...

        _active: _session._Active | None
        _containment: list[dict[str, object]]
        _in_doubt: frozenset[str]
        _highest_verified: int
        _failed_rung: int | None
        _citations: set[str]
        _verdicts: Mapping[str, tuple[str, str]]
        _justifications: set[str]
        _expires_at: datetime
        _deadline: float
        _action: tuple[State, datetime, float] | None
        _action_limits: dict[State, int]

        def _run(self, operation: Callable[[], T], rejection: type[Exception]) -> T: ...
        def _claim_close(self) -> tuple[Event, str, str] | None: ...
        def _carry_out_close(self) -> None: ...
        def _current(self) -> State: ...
        def _observe(
            self,
            source: str,
            type: str,
            payload: Mapping[str, object],
            *,
            sensor: str | None = None,
        ) -> str: ...
        def _apply_ttl(self) -> None: ...
        def _advance(
            self,
            event: Event,
            actor: str,
            detail: str = "",
            request: tuple[Event, str, str] | None = None,
            extra: Mapping[str, object] | None = None,
        ) -> None: ...
        def _write(
            self,
            source: str,
            type: str,
            payload: object,
            target: State | None = None,
            observed: Mapping[str, object] | None = None,
        ) -> str: ...
        def _record_rejection(
            self, type: str, reason: str, actor: str, detail: str = ""
        ) -> None: ...
        def _approval_context(self) -> ApprovalContext: ...
        def _note_applied(
            self,
            decision_id: str,
            target: TargetRef,
            notes: Sequence[str],
            signal: bool | None,
        ) -> None: ...
        def _settle(
            self,
            check: ApprovalCheck,
            nonce: str,
            nonces: NonceConsumer,
            summary: dict[str, object],
        ) -> bool: ...

    # --- The policy engine, bound to the session ---

    def bind_engine(self) -> EngineBinding:
        """Bind the one policy engine of this session and return its binding, which holds a fresh
        random HMAC key. A second call raises ``EngineAlreadyBound``."""
        with self._lock:
            if self._binding is not None:
                raise _session.EngineAlreadyBound(
                    "a policy engine is already bound to this session"
                )
            self._binding = new_binding(_session.secrets.token_bytes(32), self._info.session_id)
            return self._binding

    def engine_view(self, binding: EngineBinding) -> EngineView:
        """The session as the engine sees it, under the lock, once the TTL and the deadlines are
        applied. It writes nothing unless the binding is refused."""
        with self._lock:
            return self._run(lambda: self._engine_view(binding), _session.TransitionRejected)

    def engine_reject_draft(
        self,
        binding: EngineBinding,
        *,
        actor: str,
        reason: str,
        proposal: Mapping[str, object] | None,
    ) -> None:
        """Record that the engine rejected a proposal before opening it: ``policy_decision`` with
        outcome ``reject``, the ``reason`` (an identifier) and the proposal as plain JSON."""
        _session._require_text("actor", actor)
        actor = _session._recordable(actor)
        if type(reason) is not str or not _session._CODE.fullmatch(reason):
            raise ValueError("reason must be an identifier")
        plain = None if proposal is None else _session._plain_json(dict(proposal), "proposal")
        payload = {
            "actor": actor,
            "stage": "propose",
            "outcome": _session._REJECT,
            "reasons": [reason],
            "proposal": plain,
        }
        with self._lock:
            self._run(
                lambda: self._engine_record(binding, actor, payload), _session.TransitionRejected
            )
            if self._current() is State.CLOSED:
                raise _session.TransitionRejected("the session was closed during the rejection")

    def engine_decide(
        self,
        binding: EngineBinding,
        decide: Callable[[EngineView], D],
        *,
        actor: str,
        notes: Sequence[Mapping[str, object]] = (),
    ) -> D:
        """Make a decision on the current proposal and record it, in one step under the lock.

        ``decide`` receives the view (TTL and deadlines applied) and returns the decision, MAC'd
        with the binding. The session checks the MAC, the id (the view's ``next_decision_id``),
        the transitions, the proposal and the policy hash, then writes ``policy_decision`` with
        the decision (never its MAC) and ``notes`` as plain JSON. A ``reject`` takes ``reject``.
        An ``execute`` decision is refused unless the session is in ``enforce``.
        Only in ``proposal``; anything else raises ``TransitionRejected`` and records why.
        """
        _session._require_text("actor", actor)
        actor = _session._recordable(actor)
        plain = _session._plain_json([dict(note) for note in notes], "notes")
        with self._lock:
            decision = self._run(
                lambda: self._engine_decide(binding, decide, actor, plain),
                _session.TransitionRejected,
            )
            if self._current() is State.CLOSED:
                raise _session.TransitionRejected("the session was closed during the decision")
            return decision

    def engine_authorize(
        self,
        binding: EngineBinding,
        decision: GatedDecision,
        *,
        actor: str,
        gate: ApprovalCheck,
        settlements: Sequence[Settlement] = (),
        cancel: CancelToken | None = None,
    ) -> State:
        """Authorize ``decision``, in one step under the lock (M3).

        It checks the binding, the state and mode, and the decision: its MAC, that it was
        recorded with outcome ``execute`` and never used, that no transition happened since,
        that it is for the current proposal and policy, and that it has approvals exactly when
        it needs a signature. Then ``gate`` (the engine's checks of time) runs with the session
        as it is, each approval is settled as ``settle_approval`` does (nonce spent,
        ``approval_accepted`` written), ``pre_action_evidence`` says what the pod held by the pod
        sensor's last inventory, or ``no_evidence`` (ADR-016 item 10; ``hunt.pre_action``), and
        ``authorize`` is taken with the decision id, the seq
        of each ``approval_accepted`` and the transition count. Any failure raises
        ``TransitionRejected`` with nothing authorized, and the decision is spent once its MAC
        checks out.

        ``cancel`` is the token of the order that the engine will give the actuator. The session
        keeps it with the authorized decision, gives it the action's deadline (the earlier of the
        TTL and the ``containing`` deadline, on the monotonic clock) and cancels it when it stops
        the action: a close requested, the TTL due, the deadline passed. An entry of
        ``containment_active`` whose token was canceled before the actuator started says
        ``canceled``; ``authorized`` still means that the action may have been applied.
        """
        _session._require_text("actor", actor)
        actor = _session._recordable(actor)
        settled = tuple(settlements)
        if any(type(settlement) is not Settlement for settlement in settled):
            raise TypeError("settlements must be Settlement")
        if not callable(gate):
            raise TypeError("gate must be callable")
        if cancel is not None and type(cancel) is not CancelToken:
            raise TypeError("cancel must be a CancelToken")
        with self._lock:
            reached = self._run(
                lambda: self._engine_authorize(binding, decision, actor, gate, settled, cancel),
                _session.TransitionRejected,
            )
            if self._current() is State.CLOSED:
                raise _session.TransitionRejected("the session was closed during the authorization")
            return reached

    def engine_not_started(
        self,
        binding: EngineBinding,
        decision: GatedDecision,
        *,
        actor: str,
        reason: str,
        stage: str | None = None,
    ) -> None:
        """Write ``automatic_not_started``: the engine did not start, or was refused, the execution
        by policy of ``decision``, for ``reason`` (an identifier code). It moves nothing.
        With a ``stage`` (a code), ``action_not_settled``: ``PolicyEngine.not_settled``."""
        _session._require_text("actor", actor)
        actor = _session._recordable(actor)
        if type(reason) is not str or not _session._CODE.fullmatch(reason):
            raise ValueError("reason must be an identifier code")
        payload: dict[str, object] = {
            "actor": actor,
            "proposal_id": decision.proposal_id,
            "decision_id": decision.decision_id,
            "reason": reason,
        }
        kind = "automatic_not_started"
        if stage is not None:
            if type(stage) is not str or not _session._CODE.fullmatch(stage):
                raise ValueError("stage must be an identifier code")
            kind, payload["stage"] = "action_not_settled", stage

        def write() -> None:
            self._apply_ttl()
            self._check_binding(binding, actor, "not_started")
            if self._current() is State.CLOSED:
                self._refuse("the session is closed", actor, "not_started")
            self._write(_session._SESSION, kind, payload)

        self._run(write, _session.TransitionRejected)

    def engine_automatic_over(
        self, binding: EngineBinding, proposal_id: str, *, actor: str, reason: str
    ) -> None:
        """Write ``automatic_over``: the policy does not try the open proposal any more, for
        ``reason`` (an identifier code). A decision on it needs a signature from then on."""
        _session._require_text("actor", actor)
        actor = _session._recordable(actor)
        if type(reason) is not str or not _session._CODE.fullmatch(reason):
            raise ValueError("reason must be an identifier code")

        def write() -> None:
            self._apply_ttl()
            self._check_binding(binding, actor, "automatic_over")
            if self._current() is not State.PROPOSAL or self._proposal is None:
                self._refuse("no proposal is open", actor, "automatic_over")
            if self._proposal.proposal_id != proposal_id:
                self._refuse("another proposal is open", actor, "automatic_over")
            payload = {"actor": actor, "proposal_id": proposal_id, "reason": reason}
            self._write(_session._SESSION, "automatic_over", payload)
            self._automatic_over = proposal_id

        self._run(write, _session.TransitionRejected)

    def engine_finish(
        self,
        binding: EngineBinding,
        decision: GatedDecision,
        *,
        actor: str,
        ok: bool,
        detail: str,
        notes: Sequence[str] = (),
        signal_sent: bool | None = None,
    ) -> State:
        """Take ``action_finished`` for the authorized decision, with what the actuator reported:
        ``ok`` and ``detail`` (an identifier code), and the engine's ``notes`` on it (identifier
        codes, such as ``replacement_not_covered``), if any. For ``suspend``, and only for it,
        ``signal_sent`` says whether a stopper may have signalled, for the release (ADR-016
        item 9): it is required there and refused elsewhere."""
        _session._require_text("actor", actor)
        actor = _session._recordable(actor)
        if type(ok) is not bool:
            raise TypeError("ok must be a bool")
        if type(detail) is not str or not _session._CODE.fullmatch(detail):
            raise ValueError("detail must be an identifier code")
        noted = tuple(notes)
        if any(type(n) is not str or not _session._CODE.fullmatch(n) for n in noted):
            raise ValueError("notes must be identifier codes")
        if signal_sent is not None and type(signal_sent) is not bool:
            raise TypeError("signal_sent must be a bool")
        return self._engine_step(
            lambda: self._engine_finish(binding, decision, actor, ok, detail, noted, signal_sent)
        )

    def engine_isolation(
        self,
        binding: EngineBinding,
        decision: GatedDecision,
        *,
        actor: str,
        isolation: Mapping[str, object],
        source: str,
    ) -> None:
        """Write the form of the isolation for the authorized decision, before its actuator is
        called (ADR-016 items 2 and 4): ``isolation_form`` with ``form``, ``hash``, ``reason`` and
        where it came from (``granted``, ``checked``, ``fixed``, or ``engine`` for an engine with
        no grant sender), and, for the narrow form, ``replacement_not_covered`` with its reason."""
        _session._require_text("actor", actor)
        actor = _session._recordable(actor)
        payload = _isolation_payload(isolation, source)
        self._engine_step(lambda: self._engine_isolation(binding, decision, actor, payload))

    def engine_verified(
        self,
        binding: EngineBinding,
        decision: GatedDecision,
        *,
        actor: str,
        held: bool,
        rung: int | None = None,
        suspension: str | None = None,
        reason: str | None = None,
        found: Mapping[str, object] | None = None,
    ) -> State:
        """Write ``containment_verified`` for the action of ``decision``, which finished. A
        containment that held stays in ``verifying`` until ``engine_conclude`` or
        ``engine_continue``; one that failed takes ``containment_failed`` back to ``proposal``.

        For ``suspend`` (rung 1, which isolates first: ADR-016 item 5, D10) the engine says the
        ``rung`` it reached and what the ``suspension`` counts for (``SUSPENSIONS``), with the
        suspension's code as ``reason``: a containment that held is rung 1 only with a
        suspension ``verified``, and rung 2 with any other; one that failed is rung 1's, never
        ``verified``. The record adds ``isolation``, ``suspension``, ``suspension_reason`` and
        ``next``, the idempotent rung 2 after a rung 1 that held (D10). Any other action has no
        suspension and no rung but its own. ``found`` is what the check found besides (``FOUND``),
        written as it is."""
        _session._require_text("actor", actor)
        actor = _session._recordable(actor)
        if type(held) is not bool:
            raise TypeError("held must be a bool")
        if rung is not None and type(rung) is not int:
            raise ValueError("rung must be an int")
        if suspension is not None and suspension not in SUSPENSIONS:
            raise ValueError("unknown suspension")
        if reason is not None and (type(reason) is not str or not _session._CODE.fullmatch(reason)):
            raise ValueError("reason must be an identifier code")
        reached = (rung, suspension, reason)
        extra = _found_payload(found)
        return self._engine_step(
            lambda: self._engine_verified(binding, decision, actor, held, reached, extra)
        )

    def engine_unverified(
        self,
        binding: EngineBinding,
        decision: GatedDecision,
        *,
        actor: str,
        reason: str = NO_CHECKER,
        found: Mapping[str, object] | None = None,
        suspension: tuple[str, str] | None = None,
    ) -> State:
        """Write ``containment_unverified`` for the action of ``decision``, which finished, when
        nobody could say whether it holds: there is no containment checker, or it did not get its
        isolation read (``reason``). ``suspension`` is what it did say of the suspension, if it was
        asked: its state and code. The session stays in ``verifying``: nothing is reached
        or failed, and its verifying deadline closes it with ``unverified_action``. A later
        verification of the same action may still say one or the other."""
        _session._require_text("actor", actor)
        actor = _session._recordable(actor)
        if type(reason) is not str or not _session._CODE.fullmatch(reason):
            raise ValueError("reason must be an identifier code")
        extra = _found_payload(found)
        if suspension is not None:
            if not all(type(v) is str and _session._CODE.fullmatch(v) for v in suspension):
                raise ValueError("the suspension must be a state and a code")
            extra |= {"suspension": suspension[0], "suspension_reason": suspension[1]}
        return self._engine_step(
            lambda: self._engine_unverified(binding, decision, actor, reason, extra)
        )

    def engine_beats(self, binding: EngineBinding) -> tuple[Beat, ...]:
        """The pod sensor's last heartbeats, as they were stored or lost. No lock and no write: the
        checker asks for them again and again while it waits."""
        if binding is None or binding is not self._binding:
            raise _session.TransitionRejected("the heartbeats are the bound policy engine's")
        return with_lost(self._beats, dict(self._beats_lost))

    def engine_lost(
        self,
        binding: EngineBinding,
        decision_id: str,
        *,
        actor: str,
        part: str,
        code: str,
        object: str | None = None,
        found: Mapping[str, object] | None = None,
    ) -> State:
        """Write ``containment_lost``: ``part`` (``LOST_PARTS``) of the containment of
        ``decision_id`` does not hold any more, or what it stopped ran again, with its ``code``.
        ``containment_active`` then no longer says ``verified`` for what depended on it, and the
        session cannot conclude on it. The state and the ladder do not move."""
        _session._require_text("actor", actor)
        actor = _session._recordable(actor)
        if part not in LOST_PARTS:
            raise ValueError("unknown part of a containment")
        for value in (code, object):
            if value is not None and (
                type(value) is not str or not _session._CODE.fullmatch(value)
            ):
                raise ValueError("code and object must be identifiers")
        if code is None:
            raise ValueError("a loss has its code")
        lost = {"part": part, "code": code, "object": object, **_found_payload(found)}
        return self._engine_step(lambda: self._engine_lost(binding, decision_id, actor, lost))

    @property
    def containment(self) -> list[dict[str, object]]:
        """What the session authorized and how far each got, as ``containment_active`` would list
        it now, with every loss and doubt of the later looks. A copy."""
        with self._lock:
            return [copy.deepcopy(entry) for entry in self._containment]

    def engine_rechecked(
        self,
        binding: EngineBinding,
        decision_id: str,
        *,
        actor: str,
        doubts: frozenset[str],
        says: Mapping[str, object] | None,
        suspension_of: str | None = None,
    ) -> State:
        """Take what a later look at the containment of ``decision_id`` could not verify
        (``doubts``, of ``LOST_PARTS``): what rests on those parts is ``unverified`` in
        ``containment_active``, with them as its ``doubt``, and the session cannot conclude on it,
        until a look without that doubt. ``suspension_of`` is the decision whose suspension was
        looked at: an earlier one that was in doubt of its own stays so, whatever holds now (a later
        stop says nothing of the time before it). ``says`` (plain JSON) is written as
        ``containment_rechecked``; None when nothing changed since the last one written. It is no
        second verification of the decision, and the state and the ladder do not move."""
        _session._require_text("actor", actor)
        actor = _session._recordable(actor)
        if not doubts <= LOST_PARTS:
            raise ValueError("unknown part of a containment")
        plain = None
        if says is not None:
            plain = cast("dict[str, object]", _session._plain_json(dict(says), "says"))
        return self._engine_step(
            lambda: self._engine_rechecked(
                binding, decision_id, actor, doubts, plain, suspension_of
            )
        )

    def engine_conclude(
        self, binding: EngineBinding, decision: GatedDecision, *, actor: str
    ) -> State:
        """Close with the containment in place: ``containment_held``, after it was verified."""
        _session._require_text("actor", actor)
        actor = _session._recordable(actor)
        return self._engine_step(
            lambda: self._engine_after_held(binding, decision, actor, Event.CONTAINMENT_HELD)
        )

    def engine_continue(
        self, binding: EngineBinding, decision: GatedDecision, *, actor: str
    ) -> State:
        """Keep hunting: ``continue_hunt``, after the containment was verified. Enforce only."""
        _session._require_text("actor", actor)
        actor = _session._recordable(actor)
        return self._engine_step(
            lambda: self._engine_after_held(binding, decision, actor, Event.CONTINUE_HUNT)
        )

    def _engine_step(self, step: Callable[[], State]) -> State:
        with self._lock:
            reached = self._run(step, _session.TransitionRejected)
            if reached is not State.CLOSED and self._current() is State.CLOSED:
                raise _session.TransitionRejected("the session was closed during the step")
            claimed = self._claim_close()
        if claimed is not None:  # a close behind observations: answered once sealed (ADR-017)
            self._carry_out_close()
        return reached

    # --- The policy engine's steps; inside _run ---

    def _check_binding(self, binding: object, actor: str, step: str) -> None:
        """Refuse a step of the engine without this session's binding, and record why."""
        if binding is not None and not isinstance(binding, EngineBinding):
            self._record_rejection("transition_rejected", "not an engine binding", actor, step)
            raise TypeError("binding must be an EngineBinding")
        if binding is None or binding is not self._binding:
            self._refuse(f"{step} only goes through the bound policy engine", actor, step)

    def _refuse(self, reason: str, actor: str, step: str) -> NoReturn:
        self._record_rejection("transition_rejected", reason, actor, step)
        raise _session.TransitionRejected(reason)

    def _check_transition(self, event: Event, actor: str) -> None:
        state = self._current()
        transition = _session.TRANSITIONS.get((state, event))
        if transition is None or (
            transition.enforce_only and self.mode is not _session.Mode.ENFORCE
        ):
            self._refuse(f"{event.value} is not allowed in {state.value}", actor, event.value)

    def _engine_view(self, binding: object) -> EngineView:
        self._apply_ttl()
        self._check_binding(binding, _session._ENGINE, "view")
        return self._view()

    def _view(self) -> EngineView:
        return EngineView(
            session_id=self._info.session_id,
            state=self._current(),
            mode=self.mode,
            scope=self._info.scope,
            expires_wall=self._expires_at,
            expires_mono=self._deadline,
            proposal=self._proposal,
            next_decision_id=f"dc-{self._decisions + 1}",
            transitions=self._transitions,
            evidence_ids=frozenset(self._citations),
            justifications=frozenset(self._justifications),
            highest_verified=self._highest_verified,
            failed_rung=self._failed_rung,
            now_wall=self._clock.now(),
            now_mono=self._clock.monotonic(),
            detector_verdicts=self._verdicts,
            automatic_stopped=self._released_at > 0,
            automatic_over=self._is_over(),
        )

    def _is_over(self) -> bool:
        proposal = self._proposal
        return proposal is not None and proposal.proposal_id == self._automatic_over

    @property
    def automatic_over(self) -> bool:
        """Whether the open proposal waits for a signature because the policy ran it and it did
        not hold, or could not run it."""
        with self._lock:
            return self._current() is State.PROPOSAL and self._is_over()

    def _engine_record(self, binding: object, actor: str, payload: dict[str, object]) -> None:
        self._apply_ttl()
        self._check_binding(binding, actor, "decide")
        if self._current() is State.CLOSED:
            self._refuse("the session is closed", actor, "decide")
        self._write(_session._SESSION, "policy_decision", payload)

    def _verified_fields(self, decision: object, actor: str, step: str) -> dict[str, object]:
        """The decision's fields, once its MAC under this session's key checks out."""
        try:
            fields = decision_fields(cast(GatedDecision, decision))
            data = canonical(fields)
            mac = cast(GatedDecision, decision).mac
        except (AttributeError, TypeError, ValueError):
            self._refuse("the decision is malformed", actor, step)
        assert self._binding is not None  # nosec B101 - _check_binding ran first
        expected = self._binding.mac(data)
        if type(mac) is not str or not mac.isascii() or not hmac.compare_digest(mac, expected):
            self._refuse("the decision's MAC does not match", actor, step)
        return fields

    def _checked_decision(self, decision: object, actor: str, step: str) -> dict[str, object]:
        """A decision of this session's engine, for its current proposal, policy and history."""
        fields = self._verified_fields(decision, actor, step)
        if fields["outcome"] not in _session._OUTCOMES:
            self._refuse("the decision has no known outcome", actor, step)
        if fields["policy_sha256"] != self._policy.sha256:
            self._refuse("the decision is for another policy", actor, step)
        if fields["transitions"] != self._transitions:
            self._refuse("the session moved since the decision", actor, step)
        if self._proposal is None or fields["proposal_id"] != self._proposal.proposal_id:
            self._refuse("the decision is not for the current proposal", actor, step)
        return fields

    def _engine_decide(
        self,
        binding: object,
        decide: Callable[[EngineView], D],
        actor: str,
        notes: object,
    ) -> D:
        self._apply_ttl()
        self._check_binding(binding, actor, "decide")
        state = self._current()
        if state is not State.PROPOSAL:
            self._refuse(f"a decision is made in proposal, not in {state.value}", actor, "decide")
        decision = decide(self._view())
        fields = self._checked_decision(decision, actor, "decide")
        decision_id = cast(str, fields["decision_id"])
        if decision_id != f"dc-{self._decisions + 1}":
            self._refuse("the decision does not have the next id", actor, "decide")
        if fields["outcome"] == _session._EXECUTE and self.mode is not _session.Mode.ENFORCE:
            # A second line: ``evaluate`` never decides to execute in observe either.
            self._refuse("an execute decision needs enforce mode", actor, "decide")
        payload = {"actor": actor, "decision": fields, "approvals": notes}
        self._write(_session._SESSION, "policy_decision", payload)
        self._decisions += 1
        if fields["outcome"] == _session._EXECUTE:
            self._executable[decision_id] = cast(str, decision.mac)
        elif fields["outcome"] == _session._REJECT:
            self._advance(Event.REJECT, actor, decision_id, extra={"decision_id": decision_id})
            self._apply_ttl()
        return decision

    def _note_inventory(
        self,
        pair: tuple[str, str],
        citation: str,
        stored: object,
        accepted: Mapping[str, object],
    ) -> None:
        """Keep what an observation just stored says, if it is an inventory or a heartbeat of the
        pod sensor."""
        if pair == HEARTBEAT:
            beat = read_beat(stored, accepted, self._clock.monotonic())
            self._beats = add_beat(self._beats, beat)
        if pair == INVENTORY:
            now = self._clock.monotonic()
            self._inventory = read_inventory(citation, stored, accepted, now)
            self._inventory_dropped = False

    def _observe_noting_drops(
        self, source: str, type: str, payload: Mapping[str, object], sensor: str | None
    ) -> str:
        """Store an observation; an inventory or a heartbeat that is refused is remembered as
        dropped."""
        try:
            return self._observe(source, type, payload, sensor=sensor)
        except Exception:
            if (source, type) == HEARTBEAT:
                self._beats_lost = {**self._beats_lost, sensor: self._clock.monotonic()}
            self._inventory_dropped = self._inventory_dropped or (source, type) == INVENTORY
            raise

    def _engine_authorize(
        self,
        binding: object,
        decision: GatedDecision,
        actor: str,
        gate: ApprovalCheck,
        settlements: tuple[Settlement, ...],
        cancel: CancelToken | None = None,
    ) -> State:
        self._apply_ttl()
        self._check_binding(binding, actor, "authorize")
        self._check_transition(Event.AUTHORIZE, actor)
        if self._releasing is not None:
            self._refuse("a release is in progress", actor, "authorize")
        fields = self._checked_decision(decision, actor, "authorize")
        decision_id = cast(str, fields["decision_id"])
        if (
            fields["outcome"] != _session._EXECUTE
            or self._executable.get(decision_id) != decision.mac
        ):
            self._refuse("the decision was not recorded to execute", actor, "authorize")
        if decision_id in self._spent_decisions:
            self._refuse("the decision was used already", actor, "authorize")
        self._spent_decisions.add(decision_id)
        if fields["requires_signature"] is not bool(settlements):
            self._refuse("a signed decision needs its approvals, and only it", actor, "authorize")
        reason = gate(self._approval_context())
        if reason is not None:
            shown = _session._recordable(reason) if type(reason) is str else "[not text]"
            self._refuse(f"the engine refused: {shown}", actor, "authorize")
        accepted: list[int] = []
        for settlement in settlements:
            summary = dict(settlement.summary)
            if not self._settle(settlement.check, settlement.nonce, settlement.nonces, summary):
                self._refuse("an approval was not accepted", actor, "authorize")
            accepted.append(self._stored)
        proposal = cast("ProposalRecord", self._proposal)
        extra = {
            "decision_id": decision_id,
            "decision_transitions": fields["transitions"],
            "approval_seqs": accepted,
        }
        held = pre_action_payload(
            decision_id,
            proposal.target.uid,
            self._inventory,
            self._clock.now(),
            self._clock.monotonic(),
            dropped=self._inventory_dropped,
        )
        self._write(_session._SESSION, PRE_ACTION_EVIDENCE, held)
        self._advance(Event.AUTHORIZE, actor, decision_id, extra=extra)
        if not settlements:  # the policy runs a proposal once: if it fails, a person signs
            self._automatic_over = proposal.proposal_id
        self._apply_ttl()
        reached = self._reached(Event.AUTHORIZE)
        entry: dict[str, object] = {
            "decision_id": decision_id,
            "rung": proposal.rung,
            "action": proposal.action,
            "target_uid": proposal.target.uid,
            "status": "authorized",
        }
        self._containment.append(entry)
        self._active = _session._Active(
            decision_id, cast(str, decision.mac), proposal.rung, proposal.action,
            proposal.target.uid, _session._AUTHORIZED, entry, cancel,
        )  # fmt: skip
        if cancel is not None:
            # ``authorize`` entered ``containing``, which set the action's entry on both clocks.
            state, _, entered = cast("tuple[State, datetime, float]", self._action)
            deadline = min(self._deadline, entered + self._action_limits[state])
            cancel.set_deadline(self._clock.monotonic, deadline)
        return reached

    def engine_stopped(self) -> bool:
        """Whether the session is closed, a close was requested or a close is writing its passes
        (its after-pass, N-4). No lock, and it applies no TTL: the sender of cancels asks it again
        and again for an order whose answer never came."""
        return bool(self._closing) or self._close_begun or self._position is State.CLOSED

    def _cancel_action(self) -> None:
        """Cancel the order of the authorized action that has not finished, if it has a token.
        If no attempt of the actuator had started, its entry says ``canceled``. No lock, no
        write: an abort runs it."""
        active = self._active
        if active is None or active.phase != _session._AUTHORIZED or active.cancel is None:
            return
        if active.cancel.cancel():
            active.entry["status"] = "canceled"

    def _checked_active(
        self, decision: object, phases: str | tuple[str, ...], actor: str, step: str
    ) -> _session._Active:
        """The authorized decision, presented again, at the step it has reached."""
        fields = self._verified_fields(decision, actor, step)
        active = self._active
        if active is None or fields["decision_id"] != active.decision_id:
            self._refuse("the decision is not the one in force", actor, step)
        if active.phase not in ((phases,) if isinstance(phases, str) else phases):
            self._refuse(f"{step} is not the next step of {active.decision_id}", actor, step)
        return active

    def _engine_isolation(
        self, binding: object, decision: GatedDecision, actor: str, payload: dict[str, object]
    ) -> State:
        self._apply_ttl()
        self._check_binding(binding, actor, "isolation_form")
        if self._current() is State.CLOSED:
            self._refuse("the session is closed", actor, "isolation_form")
        active = self._checked_active(decision, _session._AUTHORIZED, actor, "isolation_form")
        self._write(
            _session._SESSION, "isolation_form", {"decision_id": active.decision_id, **payload}
        )
        if payload["form"] != "wide":
            uncovered = {"decision_id": active.decision_id, "reason": payload["reason"]}
            self._write(_session._SESSION, REPLACEMENT_NOT_COVERED, uncovered)
        return self._current()

    def _engine_finish(
        self,
        binding: object,
        decision: GatedDecision,
        actor: str,
        ok: bool,
        detail: str,
        notes: tuple[str, ...] = (),
        signal_sent: bool | None = None,
    ) -> State:
        self._apply_ttl()
        self._check_binding(binding, actor, "action_finished")
        self._check_transition(Event.ACTION_FINISHED, actor)
        active = self._checked_active(decision, _session._AUTHORIZED, actor, "action_finished")
        if (active.action == _SUSPEND) != (signal_sent is not None):
            self._refuse("signal_sent is said for suspend, only", actor, "action_finished")
        extra: dict[str, object] = {"decision_id": active.decision_id, "ok": ok, "result": detail}
        if notes:
            extra["notes"] = list(notes)
        if signal_sent is not None:
            extra["signal_sent"] = signal_sent
        self._advance(Event.ACTION_FINISHED, actor, active.decision_id, extra=extra)
        self._apply_ttl()
        active.phase = _session._FINISHED
        if not ok and possibly_applied(detail):  # a call was made: it may have applied
            active.entry["status"] = "authorized"
        else:
            active.entry["status"] = "applied" if ok else "apply_failed"
        if active.entry["status"] != "apply_failed" and self._proposal is not None:
            self._note_applied(active.decision_id, self._proposal.target, notes, signal_sent)
        return self._reached(Event.ACTION_FINISHED)

    def _engine_verified(
        self,
        binding: object,
        decision: GatedDecision,
        actor: str,
        held: bool,
        reached: tuple[int | None, str | None, str | None] = (None, None, None),
        found: Mapping[str, object] | None = None,
    ) -> State:
        self._apply_ttl()
        self._check_binding(binding, actor, "containment_verified")
        self._check_transition(Event.CONTAINMENT_FAILED, actor)  # only from verifying
        active = self._checked_active(
            decision, (_session._FINISHED, _UNVERIFIED), actor, "containment_verified"
        )
        rung, suspension, reason = reached
        if not _reachable(active.action, active.rung, held, rung, suspension, reason):
            self._refuse("not a rung this action reached", actor, "containment_verified")
        verified: dict[str, object] = {
            "actor": actor,
            "decision_id": active.decision_id,
            "rung": active.rung if rung is None else rung,
            "action": active.action,
            "target_uid": active.target_uid,
            "held": held,
            **(found or {}),
        }
        if active.action == _SUSPEND:
            verified["isolation"] = "verified" if held else "not_held"
            verified["suspension"] = suspension
            verified["suspension_reason"] = reason
            verified["next"] = dict(_AFTER_RUNG_1) if held and rung == 1 else None
        self._write(_session._SESSION, "containment_verified", verified)
        if held:
            active.phase = _session._HELD
            active.entry["status"] = "verified"
            if rung is not None and rung != active.rung:
                active.entry["verified_rung"] = rung
            self._highest_verified = max(self._highest_verified, cast(int, verified["rung"]))
            if self._failed_rung is not None and self._failed_rung <= self._highest_verified:
                self._failed_rung = None
            return self._position
        active.entry["status"] = "failed"
        if active.rung > self._highest_verified:
            self._failed_rung = active.rung
        self._active = None
        extra = {"decision_id": active.decision_id}
        self._advance(Event.CONTAINMENT_FAILED, actor, active.decision_id, extra=extra)
        self._apply_ttl()
        return self._reached(Event.CONTAINMENT_FAILED)

    def _engine_unverified(
        self,
        binding: object,
        decision: GatedDecision,
        actor: str,
        reason: str,
        found: Mapping[str, object],
    ) -> State:
        self._apply_ttl()
        self._check_binding(binding, actor, "containment_unverified")
        self._check_transition(Event.CONTAINMENT_FAILED, actor)  # only from verifying
        active = self._checked_active(
            decision, (_session._FINISHED, _UNVERIFIED), actor, "containment_unverified"
        )
        unverified = {
            "actor": actor,
            "decision_id": active.decision_id,
            "rung": active.rung,
            "action": active.action,
            "target_uid": active.target_uid,
            "reason": reason,
            **found,
        }
        self._write(_session._SESSION, "containment_unverified", unverified)
        active.phase = _UNVERIFIED
        active.entry["status"] = "unverified"
        return self._position

    def _verified_entry(self, binding: object, decision_id: str, actor: str, step: str) -> None:
        """Refuse a later look at a containment that no action of this open session made."""
        self._apply_ttl()
        self._check_binding(binding, actor, step)
        if self._current() is State.CLOSED:
            self._refuse("the session is closed", actor, step)
        if not any(entry["decision_id"] == decision_id for entry in self._containment):
            self._refuse("no containment of this session has that decision", actor, step)

    def _engine_lost(
        self, binding: object, decision_id: str, actor: str, lost: dict[str, object]
    ) -> State:
        self._verified_entry(binding, decision_id, actor, "containment_lost")
        payload = {"actor": actor, "decision_id": decision_id, **lost}
        self._write(_session._SESSION, "containment_lost", payload)
        code = cast(str, lost["code"])
        for entry in self._containment:
            depends = _looked_at(entry) and _depends(entry, cast(str, lost["part"]))
            if depends or entry["decision_id"] == decision_id:
                known = cast("list[str]", entry.setdefault("lost", []))
                if code not in known:
                    known.append(code)
            if depends:
                entry.pop("doubt", None)
                entry["status"] = _LOST
                self._phase_of(entry, _LOST)
        return self._position

    def _engine_rechecked(
        self,
        binding: object,
        decision_id: str,
        actor: str,
        doubts: frozenset[str],
        says: dict[str, object] | None,
        suspension_of: str | None,
    ) -> State:
        self._verified_entry(binding, decision_id, actor, "containment_rechecked")
        if says is not None:
            payload = {**says, "actor": actor, "decision_id": decision_id}
            self._write(_session._SESSION, "containment_rechecked", payload)
        self._in_doubt = doubts
        if suspension_of is not None:
            self._unsettled -= {suspension_of}
            if "suspension" in doubts:
                self._unsettled |= {suspension_of}
        for entry in self._containment:
            if not _looked_at(entry):
                continue
            unsettled = {"suspension"} if entry["decision_id"] in self._unsettled else set()
            parts = sorted(part for part in doubts | unsettled if _depends(entry, part))
            entry.pop("doubt", None)
            if parts:
                entry["doubt"] = parts
            entry["status"] = "unverified" if parts else "verified"
            self._phase_of(entry, _DOUBTED if parts else _session._HELD)
        return self._position

    def _phase_of(self, entry: Mapping[str, object], phase: str) -> None:
        """The phase of ``entry``'s action, if it is the one in force."""
        active = self._active
        if active is not None and active.decision_id == entry["decision_id"]:
            active.phase = phase

    def _engine_after_held(
        self, binding: object, decision: GatedDecision, actor: str, event: Event
    ) -> State:
        self._apply_ttl()
        self._check_binding(binding, actor, event.value)
        self._check_transition(event, actor)
        phases: tuple[str, ...] = (_session._HELD,)
        if event is Event.CONTINUE_HUNT:
            # What was lost, or is in doubt, is answered by another action, so the hunt may go on;
            # it never closes as a containment that held.
            phases = (_session._HELD, _LOST, _DOUBTED)
        active = self._checked_active(decision, phases, actor, event.value)
        self._active = None
        self._advance(event, actor, active.decision_id, extra={"decision_id": active.decision_id})
        self._apply_ttl()
        return self._reached(event)

    def _reached(self, event: Event) -> State:
        """Where a step led, as ``_transition`` reports it: a close that waits for an
        observation has already happened for the caller; a close requested meanwhile has not."""
        waiting = self._closing and self._closing[0][0] in (event, Event.TTL_EXPIRED)
        return State.CLOSED if waiting else self._position


# Last: the session module imports this one, and the methods above read its names when they run.
from bladerunner.hunt import session as _session


def _reachable(
    action: str,
    proposed: int,
    held: bool,
    rung: int | None,
    suspension: str | None,
    reason: str | None,
) -> bool:
    """Whether ``containment_verified`` may record ``rung`` and ``suspension`` (``reason`` its
    code) for an action of rung ``proposed``: see ``engine_verified``."""
    if action != _SUSPEND:
        return suspension is None and reason is None and rung in (None, proposed)
    if suspension is None or rung is None:
        return False
    if not held:
        return rung == proposed and suspension != _SUSPENSION_VERIFIED
    if suspension == _SUSPENSION_VERIFIED:
        return rung == proposed
    return rung == proposed + 1


def _looked_at(entry: Mapping[str, object]) -> bool:
    """Whether an entry of ``containment_active`` was verified and not lost since: a later look
    still says something of it. One that nobody ever verified has no ``doubt``."""
    return entry["status"] == "verified" or "doubt" in entry


def _depends(entry: Mapping[str, object], part: str) -> bool:
    """Whether a verified entry of ``containment_active`` rests on ``part``: rungs 1 and 2 on the
    isolation, and rung 1, when it was reached, on its suspension."""
    if part == "isolation":
        return cast(int, entry["rung"]) <= 2
    reached_1 = entry["action"] == _SUSPEND and "verified_rung" not in entry
    return part == "suspension" and reached_1


def _found_payload(found: Mapping[str, object] | None) -> dict[str, object]:
    """``found`` as plain JSON; ``ValueError`` for a field that is not one of ``FOUND``."""
    if found is None:
        return {}
    if not set(found) <= FOUND:
        raise ValueError("unknown field of a verification")
    return cast("dict[str, object]", _session._plain_json(dict(found), "found"))


def _isolation_payload(isolation: Mapping[str, object], source: str) -> dict[str, object]:
    """The fields of ``isolation_form``, checked: ``wide`` with a hash and no reason, or
    ``narrow`` with no hash and a reason code; ``ValueError`` otherwise."""
    if not isinstance(isolation, Mapping) or set(isolation) != {"form", "hash", "reason"}:
        raise ValueError("isolation fields")
    form, found, reason = isolation["form"], isolation["hash"], isolation["reason"]
    if form == "wide":
        ok = type(found) is str and _TEMPLATE_HASH.fullmatch(found) is not None and reason is None
    else:
        ok = form == "narrow" and found is None and type(reason) is str
        ok = ok and _session._CODE.fullmatch(cast(str, reason)) is not None
    if not ok or source not in _ISOLATION_SOURCES:
        raise ValueError("malformed isolation form")
    return {"form": form, "hash": found, "reason": reason, "source": source}
