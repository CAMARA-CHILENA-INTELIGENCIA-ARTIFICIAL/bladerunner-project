# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""How a hunt session runs its CCHIA passes (TASK-013, ADR-017): ``Assessor``, ``assess_before``,
the before- and after-pass, and the session's lock, which refuses at once while a pass runs.

``HuntSession`` inherits ``_Assessment``; the module docstring of ``hunt.session`` describes the
session. Each pass gets what is left of the TTL, on whichever clock is shorter, minus
``AFTER_PASS_MARGIN_S``, so the seal and the revoke still fall within the session's rights; with
less than ``AFTER_PASS_MIN_S`` left it does not run and records ``ttl_short``.

While the assessor runs, every public entry point that would take the session's lock from another
thread is refused at once with ``SessionBusy`` (``session_busy`` on the engine's socket), before it
is accepted: ``SessionLock`` checks before taking the lock and again while it waits for it, so a
call that arrives just before a pass begins does not wait for the pass either. An abort takes no
lock: it sets the pass's ``cancel``. A step of an operation already accepted (the later steps of an
observation, the granter's answers) is never refused: it is handed to the pass, which runs it as
soon as the assessor returns, before anything else is written; nothing accepted is lost, and no
observation stays in progress for ever. The observations refused meanwhile are counted without the
session's lock, and once the pass ends the session declares them: an ``observation_gap`` event with
reason ``cchia_assessment``, the counts by kind and the window (rule 5: no data is never "nothing
happened").

A close that runs the after-pass and finds observations in progress is carried out by the thread
that asked for it (R-I1): it waits for them without the lock, at most ``CLOSE_WAIT_S``, then runs
the pass and seals, and only then answers. Past that wait it aborts (``close_deadline``, recorded
with the close: the pass is cancelled and the redactions stop) and raises ``CloseDeadline`` (of
``hunt.session``); the session seals as soon as the observations end. Until the seal,
``after_pass_pending`` says that the session's rights are still in use. The methods read the names of the session module (its logger,
its source and ``SessionBusy``) from that module when they run.
"""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from datetime import datetime
from typing import TYPE_CHECKING, Any, Protocol, TypeVar, cast

from bladerunner.hunt.clock import Clock
from bladerunner.hunt.lifecycle import Event, State

if TYPE_CHECKING:
    from bladerunner.hunt.session import Recorder, SessionInfo

AFTER_PASS_MARGIN_S = 5.0
AFTER_PASS_MIN_S = 10.0
CCHIA_TYPES = ("cchia_assessment", "cchia_unavailable")
# How CCHIA's own rights went with a grant order, as the granter answered (ADR-017 item 2).
CCHIA_RIGHTS = "cchia_rights"
CCHIA_OFF = "cchia_off"  # the configuration turned CCHIA off: it was not run, nothing was looked at
_RIGHTS_ORDERS = ("grant_observe", "regrant")
_RIGHTS_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
OBSERVATION_GAP = "observation_gap"
# The session's own event types that this module writes (``hunt.session`` reserves them).
ASSESSMENT_TYPES = (*CCHIA_TYPES, CCHIA_RIGHTS, CCHIA_OFF, OBSERVATION_GAP)
GAP_REASON = "cchia_assessment"
MAX_GAP_KINDS = 32  # kinds counted one by one; the rest are counted as ``other``
# An abort or an expiry waits for nobody: it never runs the assessment, it records why not.
NO_AFTER_PASS = {Event.ABORT: "aborted", Event.TTL_EXPIRED: "expired"}
_POLL_S = 0.01  # how often a call waiting for the lock checks whether a pass has begun
# How long a close waits for the observations in progress before its after-pass (R-I1). The
# controller's relay covers it: ``controller.operator.CLOSE_DEADLINE_S``.
CLOSE_WAIT_S = 5.0
CLOSE_DEADLINE = "close_deadline"  # the detail of the abort of a close past that wait

Request = tuple[Event, str, str]


class _Handed:
    """A step of an accepted operation, handed to the pass of another thread, which runs it."""

    def __init__(self, operation: Callable[[], Any]) -> None:
        self._operation = operation
        self._done = threading.Event()
        self._result: Any = None
        self._error: BaseException | None = None

    def run(self) -> None:
        try:
            self._result = self._operation()
        except BaseException as exc:
            self._error = exc
            if not isinstance(exc, Exception):
                raise
        finally:
            self._done.set()

    def fail(self) -> None:
        self._error = RuntimeError("the pass that held this step was interrupted")
        self._done.set()

    def outcome(self) -> Any:
        self._done.wait()
        if self._error is not None:
            raise self._error
        return self._result


T = TypeVar("T")


class Assessor(Protocol):
    """Runs the CCHIA assessment of ``phase`` (``before`` or ``after``) and says what to record.

    It returns the type, ``cchia_assessment`` or ``cchia_unavailable``, and the payload of the
    session event. Whatever it raises or returns otherwise is recorded as ``cchia_unavailable``.
    It runs with the session's lock held, so it must end: it bounds its own time, and never past
    ``deadline_s`` when that is not None (the after-pass's share of the TTL, ADR-017). Any other
    call on the session meanwhile is refused at once, or handed to the pass if it is a step of an
    operation already accepted. ``cancel`` is set by an abort: the run must
    stop at once. ``before`` runs when the session opens and ``after`` on a normal close only: an
    abort or an expiry never waits for it, and records ``cchia_unavailable`` with ``reason``
    ``aborted`` or ``expired``.
    """

    def __call__(
        self,
        phase: str,
        info: SessionInfo,
        recorder: Recorder,
        *,
        deadline_s: float | None = None,
        cancel: threading.Event | None = None,
    ) -> tuple[str, Mapping[str, object]]: ...


class SessionLock:
    """The session's reentrant lock, which never waits for a CCHIA pass of another thread.

    ``with lock`` (or ``lock.entered(kind)``, for an observation of ``kind``) refuses at once with
    ``SessionBusy`` while another thread runs the assessor, and checks again every ``_POLL_S``
    while it waits for the lock. ``lock.entered(kind, step)`` instead hands the step to that pass
    and yields it: it is not refused. ``acquire`` and ``release`` are the plain lock's.
    """

    def __init__(self, session: _Assessment) -> None:
        self._lock = threading.RLock()
        self._session = session

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        return self._lock.acquire(blocking, timeout)

    def release(self) -> None:
        self._lock.release()

    def _is_owned(self) -> bool:
        """Whether this thread holds it (``threading.RLock``'s own check, which tests use)."""
        return bool(self._lock._is_owned())  # type: ignore[attr-defined]

    def __enter__(self) -> None:
        self._enter(None)

    def __exit__(self, *_: object) -> None:
        self._lock.release()

    @contextmanager
    def entered(
        self, kind: str | None, step: Callable[[], Any] | None = None
    ) -> Iterator[_Handed | None]:
        """None with the lock held; with ``step``, if a pass of another thread runs, the step
        handed to it (no lock then): its ``outcome()`` waits for it."""
        hand = None if step is None else _Handed(step)
        if not self._enter(kind, hand):
            yield hand
            return
        try:
            yield None
        finally:
            self._lock.release()

    def _enter(self, kind: str | None, hand: _Handed | None = None) -> bool:
        me = threading.get_ident()
        while True:
            if self._session._assessing not in (None, me):
                if hand is None:
                    self._session._refuse_busy(kind)  # raises, unless the pass has just ended
                elif self._session._hand_over(hand):
                    return False
            if self._lock.acquire(timeout=_POLL_S):
                return True


class _Assessment:
    """The session's CCHIA passes. Mixed into ``HuntSession``."""

    if TYPE_CHECKING:  # what the session defines
        _assessor: Assessor | None
        _assess_cancel: threading.Event
        _assessing: int | None
        _before_asked: bool
        _before_ran: bool
        _gap_lock: threading.Lock
        _gap: dict[str, Any] | None
        _handed: list[_Handed]
        _close_waiter: Request | None
        _closing: list[Request]
        _observing: dict[object, Any]
        _position: State
        _info: SessionInfo
        _recorder: Recorder
        _clock: Clock
        _expires_at: datetime
        _deadline: float

        def _run(
            self,
            operation: Callable[[], T],
            rejection: type[Exception],
            *,
            kind: str | None = None,
            wait: bool = False,
        ) -> T: ...

        def _abort(self, actor: str, detail: str) -> State: ...

        def _current(self) -> State: ...

        def _write(self, source: str, type: str, payload: object) -> str: ...

    def _init_assessment(self) -> None:
        """The lock and what the passes keep. Called first by the session's constructor."""
        self._lock = cast("threading.RLock", SessionLock(self))
        # Set by an abort, without the lock: a CCHIA run in progress stops (ADR-017 item 6).
        self._assess_cancel = threading.Event()
        self._assessing: int | None = None  # the thread running the assessor, while it runs
        self._before_ran = False  # the before-pass ran or recorded why not
        self._gap_lock = threading.Lock()  # never held while anything else is waited for
        self._gap: dict[str, Any] | None = None  # what was refused during the pass in progress
        self._handed: list[_Handed] = []  # accepted steps that wait for the pass in progress
        self._close_waiter: Request | None = None  # the close its own thread carries out
        self._close_begun = False  # a close is writing its passes: the engine is stopped (N-4)

    @property
    def after_pass_pending(self) -> bool:
        """Closed for its callers, but its close, the after-pass and the seal, is still to be
        written: whoever holds the session's rights keeps them until then (R-I1)."""
        return (
            self._assessor is not None
            and self._position is not State.CLOSED
            and bool(self._closing)
            and self._closing[0][0] not in NO_AFTER_PASS
        )

    def _claim_close(self) -> Request | None:
        """Under the lock, right after an operation that may have left its close waiting for
        observations in progress: that close, which this thread then carries out
        (``_carry_out_close``), so the after-pass never runs in an observation's thread."""
        if not self.after_pass_pending or self._close_waiter is not None:
            return None
        self._close_waiter = self._closing[0]
        return self._close_waiter

    def _carry_out_close(self) -> None:
        """Without the lock: wait for the observations in progress, at most ``CLOSE_WAIT_S``,
        then take the close (its after-pass and seal) in this thread. Past the wait, abort
        (``close_deadline``, recorded with the close) and raise ``CloseDeadline``. An abort that
        comes meanwhile ends the wait at once: the close answers, and the session seals once the
        observations end (the pass is cancelled)."""
        end = time.monotonic() + CLOSE_WAIT_S
        late = False
        try:
            while self._observing and not late and not self._assess_cancel.is_set():
                late = time.monotonic() >= end
                if not late:
                    time.sleep(_POLL_S)
            if late:  # cancels the pass and stops the redactions; recorded with the close
                self._abort("session", CLOSE_DEADLINE)
        finally:
            # This thread now, or the observation that ends last, takes the close.
            self._run(self._release_close, _session.EvidenceError, wait=True)
        if late:
            raise _session.CloseDeadline("the observations in progress did not end in time")

    def _release_close(self) -> None:
        self._close_waiter = None

    def _hand_over(self, hand: _Handed) -> bool:
        """Give ``hand`` to the pass of another thread; False if no pass runs any more."""
        with self._gap_lock:
            if self._assessing in (None, threading.get_ident()):
                return False
            self._handed.append(hand)
            return True

    def _refuse_busy(self, kind: str | None) -> None:
        """Refuse a call during a pass of another thread, counting it if it is an observation.
        Returns, refusing nothing, if the pass has just ended."""
        with self._gap_lock:
            if self._assessing in (None, threading.get_ident()):
                return
            gap = self._gap
            if kind is not None and gap is not None:
                at = self._clock.now().isoformat()
                gap["refused"] += 1
                gap.setdefault("first_at", at)
                gap["last_at"] = at
                kinds = gap["kinds"]
                if kind not in kinds and len(kinds) >= MAX_GAP_KINDS:
                    kind = "other"
                kinds[kind] = kinds.get(kind, 0) + 1
        _session.logger.warning("%s: rejected a call during the CCHIA pass", self._info.session_id)
        raise _session.SessionBusy("another operation is in progress (the CCHIA assessment)")

    def _begin_pass(self, phase: str) -> None:
        with self._gap_lock:
            self._gap = {"phase": phase, "refused": 0, "kinds": {}, "from": self._clock.now()}
            self._assessing = threading.get_ident()

    def _end_pass(self) -> dict[str, object] | None:
        """End the pass and run the steps handed to it; the ``observation_gap`` payload, if
        anything was refused during it."""
        with self._gap_lock:
            self._assessing = None
            gap, self._gap = self._gap, None
            handed, self._handed = self._handed, []
        for number, hand in enumerate(handed):
            try:
                hand.run()
            except BaseException:
                for rest in handed[number + 1 :]:
                    rest.fail()
                raise
        if gap is None or not gap["refused"]:
            return None
        window = {"from": gap.pop("from").isoformat(), "to": self._clock.now().isoformat()}
        return {"reason": GAP_REASON, **gap, "window": window}

    def _close_passes(self, event: Event) -> None:
        """At the close: the after-pass, or why it did not run; and why the before-pass did not,
        if the session closed before it (a deferred before-pass and an abort, say)."""
        self._close_begun = True  # from here on no regrant leaves for the session (N-4)
        reason = NO_AFTER_PASS.get(event)
        if not self._before_ran:
            self._before_ran = True
            self._skip_assess(reason or "closed", phase="before")
        if reason is not None:
            self._skip_assess(reason)
        else:
            self._assess("after")

    def record_cchia_rights(self, order: str, outcome: str, expires_at: int) -> str:
        """Write how CCHIA's own rights went with ``order`` (``grant_observe`` or ``regrant``, until
        ``expires_at``), as the granter's code (``cchia_rights``). Not an assessment: without those
        rights a pass has no credential, and says so itself. A step of an order already accepted:
        it is handed to a pass in progress. ``EvidenceError`` once the session is closed."""
        if order not in _RIGHTS_ORDERS or type(expires_at) is not int or expires_at <= 0:
            raise ValueError("not a grant order with its expiry")
        if type(outcome) is not str or not _RIGHTS_CODE.fullmatch(outcome):
            raise ValueError("outcome must be a code")
        payload = {"order": order, "outcome": outcome, "expires_at": expires_at}

        def write() -> str:
            if self._position is State.CLOSED:
                raise _session.EvidenceError("the session is closed")
            return self._write(_session._SESSION, CCHIA_RIGHTS, payload)

        return self._run(write, _session.EvidenceError, wait=True)

    def record_cchia_off(self) -> str:
        """Write that the configuration turned CCHIA off (``cchia_off``): neither an assessment nor a
        pass that failed (``cchia_unavailable``). ``EvidenceError`` once the session is closed."""

        def write() -> str:
            if self._position is State.CLOSED:
                raise _session.EvidenceError("the session is closed")
            payload = {"status": "not_run", "reason": "disabled_by_configuration"}
            return self._write(_session._SESSION, CCHIA_OFF, payload)

        return self._run(write, _session.EvidenceError)

    def assess_before(self) -> None:
        """Run the before-pass of a session built with ``assess_before=False``: once, with the
        session's lock, and only while the session is open (a closed one records why the after-pass
        did not run, and nothing about the before-pass)."""
        self._run(self._assess_before_once, _session.EvidenceError)

    def _assess_before_once(self) -> None:
        if self._before_asked:
            return
        self._before_asked = True
        if self._current() is not State.CLOSED:
            self._assess("before")

    def _assess(self, phase: str) -> None:
        """Run the assessor, if there is one, and record what it found or that it gave nothing."""
        if phase == "before":
            self._before_ran = True
        if self._assessor is None:
            return
        left = min(
            (self._expires_at - self._clock.now()).total_seconds(),
            self._deadline - self._clock.monotonic(),
        )
        deadline_s = left - AFTER_PASS_MARGIN_S
        if deadline_s < AFTER_PASS_MIN_S:
            self._skip_assess("ttl_short", phase=phase)
            return
        gap: dict[str, object] | None = None
        try:
            self._begin_pass(phase)
            try:
                kind, found = self._assessor(
                    phase,
                    self._info,
                    self._recorder,
                    deadline_s=deadline_s,
                    cancel=self._assess_cancel,
                )
            finally:
                gap = self._end_pass()
            if kind not in CCHIA_TYPES:
                raise ValueError("the assessor returned another event type")
            payload: dict[str, object] = {**dict(found), "phase": phase}
        except Exception as exc:  # noqa: BLE001 - CCHIA never stops a session: it is no evidence
            _session.logger.warning(
                "%s: CCHIA %s gave no evidence (%s)",
                self._info.session_id,
                phase,
                exc.__class__.__name__,
            )
            kind = "cchia_unavailable"
            payload = {"phase": phase, "status": "no_evidence", "reason": "assessor_failed"}
        if gap is not None:  # first: what the pass kept out of the evidence
            self._write(_session._SESSION, OBSERVATION_GAP, gap)
        self._write(_session._SESSION, kind, payload)

    def _skip_assess(self, reason: str, *, phase: str = "after") -> None:
        """Record that a pass did not run, if there is an assessor."""
        if self._assessor is not None:
            payload = {"phase": phase, "status": "no_evidence", "reason": reason}
            self._write(_session._SESSION, "cchia_unavailable", payload)


# Last: the session module imports this one, and the methods above read its names when they run.
from bladerunner.hunt import session as _session
