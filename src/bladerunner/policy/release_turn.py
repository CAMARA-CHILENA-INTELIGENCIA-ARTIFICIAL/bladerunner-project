# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""How the engine carries a signed release (ADR-016 item 9). ``PolicyEngine`` inherits it.

``release`` is ``authorize_release``, which answers the person at once, and ``carry_release``, which
may take as long as a suspension:

* ``authorize_release`` refuses, with nothing spent, an engine that has no releaser or no order key,
  a session without its contain rights, and one whose rights are being made fresh. Only then does
  the session check the signature (``HuntSession.engine_release``). The session's turn is kept until
  the release ends.
* ``carry_release`` signs one ``release_containment`` order with the values the evidence holds, sends
  it and writes how it ended. An answer counts as a release only if it is an ok **and** every step
  says it was done; one that came broken, or never, is ``known: false``: any of it may be undone. An
  abort, the TTL or a close while it runs sends its cancel: what is in place stays (the runbook).

What a release undid is not watched any more (``policy.watch``): the processes run again because a
person asked. What a partial one left in place still is.

Then, for ``FOLLOW_S`` at most, ``recheck`` also looks at what was released and writes
``release_rechecked`` when what it says changes, ``MAX_FOLLOWS`` times at most: whether the sensor saw
the pod run again (``seen``; ``not_seen`` for a whole scan that still finds it stopped; otherwise
``unverified``, which is never read as resumed), whether a stopper came late and stopped it again,
and what is in place again (``hpa_unread`` for an HPA that could not be read). That includes a policy
and a label the release found absent, and the pins nobody answered for: the action that had no
answer may have come late.

A release whose answer is not whole is looked at with no ``FOLLOW_S``, up to ``MAX_FOLLOWS`` changes
while the session lives: any of the four parts
may still be in place, so ``in_place`` names those that are, None until something was read, and a
part that goes later is seen there. None of them is said to be lost: the release may have undone
it."""

from __future__ import annotations

import logging
import math
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Final, Protocol

from bladerunner.hunt.gate import CancelToken, EngineBinding, possibly_applied
from bladerunner.hunt.proposals import ApprovalRequest, TargetRef
from bladerunner.hunt.release import ReleasePlan
from bladerunner.hunt.session import EvidenceError, HuntSession, TransitionRejected
from bladerunner.policy.capability import (
    NARROW,
    RELEASE_ACTION,
    OrderIsolation,
    OrderRelease,
)
from bladerunner.policy.checker import CLOCK_SKEW_S, ContainmentCheck, ContainmentQuestion
from bladerunner.policy.containment import (
    LIVE,
    MISSING,
    NO_STOPPER,
    PINNED,
    RUNNING,
    UNREAD,
    Reading,
)
from bladerunner.policy.release import (
    LABEL_ABSENT,
    LABEL_RELEASED,
    NOT_COMPLETE,
    POLICY_ABSENT,
    POLICY_RELEASED,
    RESUME_NOT_APPLICABLE,
    StepsRead,
    read_steps,
)
from bladerunner.policy.remote import REMOTE_UNANSWERED

if TYPE_CHECKING:
    import threading

    from bladerunner.hunt.clock import Clock
    from bladerunner.policy.capability import OrderKey
    from bladerunner.policy.checker import ContainmentChecker
    from bladerunner.policy.engine import CancelSender
    from bladerunner.policy.grants import GrantSender
    from bladerunner.policy.isolation import IsolationChoice
    from bladerunner.policy.watch import Watch

logger = logging.getLogger(__name__)

NO_RELEASER: Final = "no_releaser"
ORDER_UNSIGNABLE: Final = "order_unsignable"
NOT_STARTED: Final = "release_not_started"
FOLLOW_S: Final = 600.0
MAX_FOLLOWS: Final = 10
# The only failed answer whose notes are the whole of what was done.
_WHOLE_FAILURES: Final = frozenset({NOT_COMPLETE, f"partial_{NOT_COMPLETE}"})

SEEN: Final = "seen"
NOT_SEEN: Final = "not_seen"
UNVERIFIED: Final = "unverified"
NOT_APPLICABLE: Final = "not_applicable"
LATE: Final = "late"
NONE: Final = "none"
UNKNOWN: Final = "unknown"


class Releaser(Protocol):
    """Carries a signed release to the actuator and answers ``(ok, detail, notes)``."""

    def release(self, signed: bytes) -> tuple[bool, str, tuple[str, ...]]: ...


@dataclass(frozen=True)
class ReleaseResult:
    """How a release ended. ``recorded`` is False if the session closed before it did."""

    release_id: str
    complete: bool
    detail: str
    recorded: bool = True


@dataclass
class After:
    """What is looked at after a release."""

    release_id: str
    target: TargetRef
    isolation: OrderIsolation
    ended_wall: float
    ended_mono: float
    released: frozenset[str]  # of ``policy``, ``label``, ``deployment`` and ``hpa``
    resumes: bool  # there was something to resume
    known: bool = True  # False: ``released`` is what may be in place, for nobody knows
    last: dict[str, object] = field(default_factory=dict)
    written: int = 0


class _ReleaseTurn:
    """Mixed into ``PolicyEngine``. See the module."""

    _releaser: Releaser | None = None
    _after: After | None = None

    if TYPE_CHECKING:  # what the engine defines
        _lock: threading.Lock
        _clock: Clock
        _order_key: OrderKey | None
        _checker: ContainmentChecker
        _cancel_sender: CancelSender | None
        _grant_sender: GrantSender | None
        _acting: int
        _fixed: IsolationChoice | None
        _watch: Watch | None

        def _bound(self) -> tuple[HuntSession, EngineBinding]: ...
        def _notify_release(self, complete: bool) -> None: ...
        def _contain_refusal(self, session: HuntSession, session_id: str) -> str | None: ...
        def _order(
            self,
            binding: EngineBinding,
            decision_id: str,
            action: str,
            target: TargetRef,
            choice: IsolationChoice | None = None,
            release: OrderRelease | None = None,
        ) -> tuple[bytes, int] | None: ...

    def release(self, approval: ApprovalRequest, *, actor: str) -> ReleaseResult:
        """Release what the session holds, if ``approval`` is a person's signed release of it.
        Raises ``ReleaseRejected`` with nothing undone."""
        return self.carry_release(self.authorize_release(approval, actor=actor))

    def authorize_release(self, approval: ApprovalRequest, *, actor: str) -> ReleasePlan:
        """Take the release the person signed. ``carry_release`` must follow: until then the
        session authorizes no action. Raises ``ReleaseRejected`` with nothing undone."""
        session, binding = self._bound()
        if type(approval) is not ApprovalRequest:
            raise TypeError("approval must be an ApprovalRequest: the signed bytes")
        session_id, grants = binding.session_id, self._grant_sender
        if self._releaser is None or self._order_key is None:
            refusal: str | None = NO_RELEASER
        else:
            refusal = self._contain_refusal(session, session_id)
        if refusal is None and grants is not None:
            if grants.contain_scope(session_id) is None:
                refusal = engine.CONTAIN_SCOPE_MISSING
            elif not grants.begin_action(session_id, wait_s=engine.TURN_WAIT_S):
                refusal = engine.REGRANT_IN_PROGRESS
        if refusal is not None:
            session.refuse_release(refusal, actor)
        try:
            plan = session.engine_release(binding, actor=actor, approval=approval)
        except BaseException:
            if grants is not None:
                grants.end_action(session_id)
            raise
        with self._lock:  # no look at what is being undone
            self._acting += 1
            self._after = None
        return plan

    def carry_release(self, plan: ReleasePlan) -> ReleaseResult:
        """Undo what ``plan`` says and write how it ended. Never raises for what the actuator
        did or failed to do."""
        session, binding = self._bound()
        with self._lock:
            choice = self._fixed
        until: float | None = None
        try:
            releaser = self._releaser  # ``authorize_release`` refuses without one
            made = None if releaser is None else self._release_order(binding, plan, choice)
            if releaser is None or made is None:
                answer: tuple[bool, str, tuple[str, ...]] = (False, ORDER_UNSIGNABLE, ())
            else:
                answer = self._send_release(releaser, session, binding, plan, *made)
                until = float(made[1]) if answer[1] == REMOTE_UNANSWERED else None
            return self._settle_release(session, binding, plan, choice, *answer)
        finally:
            with self._lock:
                self._acting -= 1
            if self._grant_sender is not None:
                self._grant_sender.end_action(binding.session_id, until=until)

    def abandon_release(self, plan: ReleasePlan) -> ReleaseResult:
        """End a release that nothing carried (its thread did not start) as not done: its
        signature is spent, and another may be signed."""
        session, binding = self._bound()
        try:
            return self._settle_release(session, binding, plan, None, False, NOT_STARTED, ())
        finally:
            with self._lock:
                self._acting -= 1
            if self._grant_sender is not None:
                self._grant_sender.end_action(binding.session_id)

    def _release_order(
        self, binding: EngineBinding, plan: ReleasePlan, choice: IsolationChoice | None
    ) -> tuple[bytes, int] | None:
        try:
            return self._order(
                binding,
                plan.release_id,
                RELEASE_ACTION,
                plan.target,
                choice,
                OrderRelease(
                    plan.signal,
                    plan.deployment,
                    plan.hpa,
                    plan.uncertain,
                    plan.gitops,
                    plan.gitops_uncertain,
                ),
            )
        except (ValueError, PermissionError) as exc:
            logger.error("%s: no order for the release: %s", plan.release_id, type(exc).__name__)
            return None

    def _send_release(
        self,
        releaser: Releaser,
        session: HuntSession,
        binding: EngineBinding,
        plan: ReleasePlan,
        signed: bytes,
        expires: int,
    ) -> tuple[bool, str, tuple[str, ...]]:
        sender, token = self._cancel_sender, CancelToken()
        if sender is not None:
            sender.cancel_unanswered(binding.session_id)  # an earlier action may still run
            sender.watch(token, binding.session_id, plan.release_id, plan.target)
            sender.keep(token, until=expires, stopped=session.engine_stopped)
        try:
            ok, detail, notes = releaser.release(signed)
        except Exception as exc:  # noqa: BLE001 - whatever it did, it may have undone something
            logger.error("%s: the releaser failed: %s", plan.release_id, type(exc).__name__)
            ok, detail, notes = False, REMOTE_UNANSWERED, ()
        if sender is not None and detail != REMOTE_UNANSWERED:
            sender.unwatch(token)
        return ok, detail, notes

    def _settle_release(
        self,
        session: HuntSession,
        binding: EngineBinding,
        plan: ReleasePlan,
        choice: IsolationChoice | None,
        ok: bool,
        detail: str,
        notes: tuple[str, ...],
    ) -> ReleaseResult:
        read = read_steps(notes)
        known = read is not None and ok is read.complete
        if known and not ok and possibly_applied(detail):
            known = detail in _WHOLE_FAILURES
        if read is None:
            read = StepsRead((), frozenset(), ())
        try:
            complete = session.engine_released(
                binding,
                plan.release_id,
                actor=engine.ENGINE_ACTOR,
                detail=detail,
                steps=read.steps,
                lifted=read.lifted,
                notes=read.notes,
                known=known,
            )
        except (TransitionRejected, EvidenceError) as exc:  # closed meanwhile
            logger.error(
                "%s: the end of the release could not be recorded: %s; it answered %s %s",
                plan.release_id,
                type(exc).__name__,
                detail,
                [step["code"] for step in read.steps],
            )
            return ReleaseResult(plan.release_id, False, detail, recorded=False)
        self._disarm(read, known=known, complete=complete)
        self._notify_release(complete)
        # What was found absent may come after: an action nobody answered for.
        released = {POLICY_RELEASED: "policy", LABEL_RELEASED: "label"}
        released |= {POLICY_ABSENT: "policy", LABEL_ABSENT: "label"}
        released |= {f"{pin}_released": pin for pin in ("deployment", "hpa")}
        released |= {f"{pin}_pin_absent": pin for pin in plan.uncertain}
        codes = [str(step["code"]) for step in read.steps]
        self._after = After(
            plan.release_id,
            plan.target,
            OrderIsolation(NARROW) if choice is None else choice.order(),
            self._clock.now().timestamp(),
            self._clock.monotonic(),
            frozenset(released[code] for code in codes if code in released)
            if known
            else frozenset(released.values()),
            RESUME_NOT_APPLICABLE not in codes,
            known,
        )
        return ReleaseResult(plan.release_id, complete, detail)

    def _disarm(self, read: StepsRead, *, known: bool, complete: bool) -> None:
        """Stop watching what the release undid, or may have."""
        with self._lock:
            watch = self._watch
            if complete:
                self._fixed = None  # the policy is gone: the next action may settle its form again
            if watch is None:
                return
            if complete or not known:
                self._watch = None
                return
            pins = [pin for pin in ("deployment", "hpa") if read.lifts_pin(pin)]
            watch.released(read.lifted, pins, gitops=read.code("gitops") is not None)
            if not watch.anything:
                self._watch = None

    # --- afterwards ---

    def _follow_release(self) -> None:
        """Look once at what was released, and write what changed."""
        after = self._after
        look: Callable[[ContainmentQuestion], ContainmentCheck] | None
        look = getattr(self._checker, "look", None)
        session, binding = self._bound()
        if after is None or look is None or session.engine_stopped():
            return
        with self._lock:
            if self._acting:
                return
        question = ContainmentQuestion(
            session_id=binding.session_id,
            decision_id=after.release_id,
            target=after.target,
            isolation=after.isolation,
            suspension=False,
            beats=lambda: session.engine_beats(binding),
            stopped=session.engine_stopped,
        )
        try:
            reading = look(question).reading
        except Exception as exc:  # noqa: BLE001 - a checker that fails says nothing
            logger.error("%s: the checker failed: %s", after.release_id, type(exc).__name__)
            reading = None
        says = _says(after, reading, question)
        over = self._clock.monotonic() - after.ended_mono >= FOLLOW_S and after.known
        with self._lock:
            if self._after is not after or self._acting:
                return  # another release, or an action, came meanwhile
        news = says != (after.last or (_NO_NEWS if after.known else {}))
        if (news and (reading is not None or not (after.known or after.last))) or (
            over and not after.written
        ):
            session.engine_release_checked(
                binding, after.release_id, actor=engine.ENGINE_ACTOR, says=says
            )
            after.last = says
            after.written += 1
        if over or after.written >= MAX_FOLLOWS:
            self._after = None


_NO_NEWS: Final[dict[str, object]] = {
    "resume": UNVERIFIED,
    "stopper": NONE,
    "in_place": [],
    "target": RUNNING,
}


def _says(
    after: After, reading: Reading | None, question: ContainmentQuestion
) -> dict[str, object]:
    resume = _resumed(after, reading, question)
    if reading is None:
        return {"resume": resume, "stopper": UNKNOWN, "in_place": None, "target": None}
    late = reading.target == RUNNING and (
        reading.stopper == LIVE or (reading.stopper != NO_STOPPER and not reading.resumed)
    )
    found = {
        "policy": reading.policy != MISSING,
        "label": reading.labelled,
        "deployment": reading.deployment_pin == PINNED,
        "hpa": reading.hpa_pin == PINNED,
    }
    unread = ["hpa_unread"] if reading.hpa_pin == UNREAD and "hpa" in after.released else []
    return {
        "resume": resume,
        "stopper": LATE if late else NONE,
        "in_place": sorted(
            [*(part for part, there in found.items() if there and part in after.released), *unread]
        ),
        "target": reading.target,
    }


def _resumed(after: After, reading: Reading | None, question: ContainmentQuestion) -> str:
    """What the sensor says of the pod since the release. Once seen, it was seen."""
    if after.last.get("resume") == SEEN:
        return SEEN
    if not after.resumes or (reading is not None and reading.target != RUNNING):
        return NOT_APPLICABLE
    stored = question.beats()
    beats = [b for b in stored if b.readable]
    since = after.ended_wall + 1.0
    if any(b.still_problem is not None and b.scan_start >= since for b in beats):
        return SEEN
    # A node's clock ahead of ours must not make a scan from before the release say "stopped".
    whole = [b for b in beats if b.complete and b.scan_start >= after.ended_wall + CLOCK_SKEW_S]
    # One that nobody can read, as a dropped one, may be the one that saw it run.
    blind = max((b.stored_mono for b in stored if not b.readable), default=-math.inf)
    return NOT_SEEN if any(b.stored_mono > blind for b in whole) else UNVERIFIED


# Last: the engine module imports this one.
from bladerunner.policy import engine
