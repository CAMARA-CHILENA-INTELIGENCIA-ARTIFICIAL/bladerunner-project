# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Hunt session: a hunt with a fixed scope and mode that always ends.

The session closes when its TTL expires, when someone aborts it, or when its evidence
cannot be written, and it never reopens. The TTL is evaluated when the session is used,
so whoever owns the session must poll ``state``.

A signal handler runs in the thread it interrupts, so the lock does not keep it out: it can
call the session in the middle of another operation. ``_run`` and ``_abort_request`` exist
for that case.
"""

from __future__ import annotations

import logging
import re
import secrets
import threading
from collections.abc import Callable, Mapping
from contextlib import suppress
from datetime import datetime, timedelta
from enum import Enum
from typing import Annotated, NoReturn, Protocol, TypeVar

from pydantic import BaseModel, StringConstraints

from bladerunner.hunt.clock import Clock, SystemClock
from bladerunner.hunt.lifecycle import TRANSITIONS, Event, State

logger = logging.getLogger(__name__)

T = TypeVar("T")

# Source and types of the events the session writes about itself. Sensors cannot use them.
_SESSION = "session"
_SESSION_TYPES = (
    "transition",
    "transition_rejected",
    "ttl_extended",
    "extension_rejected",
    "record_rejected",
)

# Source of the events that say that a sensor gave no data. Only ``record_unavailable`` uses it.
_SENSORS = "sensors"

# Sources and types. Only ASCII, so that none has characters that look like others.
_NAME = re.compile(r"[a-z][a-z0-9_.-]{0,62}")

# Longest text that the session accepts in those events, in characters.
_MAX_TEXT = 10_000

_MAX_LOGGED_ACTOR = 200

# Provisional: TASK-027 will measure what a hunt needs.
MAX_TTL = timedelta(hours=4)
MAX_EXTENSION = timedelta(hours=1)

_LABEL = r"[a-z0-9]([-a-z0-9]*[a-z0-9])?"


class Mode(str, Enum):
    OBSERVE = "observe"
    ENFORCE = "enforce"


class Trigger(str, Enum):
    OPERATOR = "operator"
    TRIPWIRE = "tripwire"


class Scope(BaseModel, frozen=True, revalidate_instances="always"):
    """The one Kubernetes object under investigation. Wildcards are not valid names."""

    namespace: Annotated[str, StringConstraints(pattern=rf"^{_LABEL}$", max_length=63)]
    kind: Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9]*$", max_length=63)]
    name: Annotated[str, StringConstraints(pattern=rf"^{_LABEL}(\.{_LABEL})*$", max_length=253)]


class SessionInfo(BaseModel, frozen=True):
    """What was decided when the session was opened. Extensions do not change it."""

    session_id: str
    scope: Scope
    mode: Mode
    trigger: Trigger
    opened_by: str
    created_at: datetime
    expires_at: datetime


class Recorder(Protocol):
    """Where the evidence of one session goes."""

    def append(self, source: str, type: str, payload: Mapping[str, object]) -> str:
        """Store an event and return its citation."""

    def seal(self) -> str:
        """Accept no more events and return the SHA-256 of the manifest."""


class TransitionRejected(Exception):
    """The event is not allowed in the current state or mode."""


class ExtensionRejected(Exception):
    """The TTL was not extended."""


class EvidenceError(Exception):
    """Evidence could not be written. The session, if there is one, is closed."""


# Receives the session, the resulting expiry, the actor and the signature. Signing the
# resulting expiry, not the added time, means a signature cannot extend a session twice.
ExtensionVerifier = Callable[[SessionInfo, datetime, str, bytes], bool]


def deny_extension(info: SessionInfo, expires_at: datetime, actor: str, signature: bytes) -> bool:
    return False


def _require_text(name: str, value: object) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be text and not blank")


def _require_timedelta(name: str, value: object) -> None:
    if type(value) is not timedelta:  # a subclass can change how it is compared
        raise ValueError(f"{name} must be a timedelta")


def _is_name(value: object) -> bool:
    # A subclass of str can say that it is not equal to a reserved name.
    return type(value) is str and _NAME.fullmatch(value) is not None


def _recordable(text: object) -> str:
    """Replace what could make the recorder discard a whole event of the session.

    It is not truncated: half a secret may no longer be recognized.
    """
    if not isinstance(text, str):
        return "[not text]"
    text = str.__str__(text)  # a subclass can change its length
    return text if len(text) <= _MAX_TEXT else "[too long]"


class HuntSession:
    def __init__(
        self,
        scope: Scope,
        ttl: timedelta,
        *,
        opened_by: str,
        open_recorder: Callable[[SessionInfo], Recorder],
        trigger: Trigger = Trigger.OPERATOR,
        mode: Mode = Mode.OBSERVE,
        clock: Clock | None = None,
        verify_extension: ExtensionVerifier = deny_extension,
        max_ttl: timedelta = MAX_TTL,
        max_extension: timedelta = MAX_EXTENSION,
    ) -> None:
        """``max_ttl`` and ``max_extension`` can lower the limits of this module, not raise them."""
        _require_timedelta("ttl", ttl)
        _require_timedelta("max_ttl", max_ttl)
        _require_timedelta("max_extension", max_extension)
        self._clock = clock or SystemClock()
        self._verify_extension = verify_extension
        self._max_extension = min(max_extension, MAX_EXTENSION)
        self._lock = threading.RLock()
        self._busy = False
        # The session is closed if either of these says so, and neither can be undone:
        # the table has no way out of CLOSED, and a request is never withdrawn.
        self._position = State.TRIGGERED  # where the recorded transitions lead
        self._abort_request: tuple[str, str] | None = None  # actor and detail
        self._writing = False  # still set after a write means that it was interrupted
        self._manifest_sha256: str | None = None

        _require_text("opened_by", opened_by)
        created_at = self._clock.now()
        if ttl <= timedelta(0):
            raise ValueError("ttl must be positive")
        if ttl > min(max_ttl, MAX_TTL):
            raise ValueError("ttl is too long")
        try:
            self._expires_at = created_at + ttl
        except OverflowError as exc:
            raise ValueError("ttl ends after the last possible date") from exc
        self._deadline = self._clock.monotonic() + ttl.total_seconds()
        self._overdue = False

        self._info = SessionInfo(
            session_id=f"hs-{secrets.token_hex(8)}",
            scope=scope,
            mode=mode,
            trigger=trigger,
            opened_by=opened_by,
            created_at=created_at,
            expires_at=self._expires_at,
        )
        if self._info.trigger is Trigger.TRIPWIRE and self._info.mode is not Mode.OBSERVE:
            raise ValueError("a session opened by a tripwire can only observe")
        try:
            self._recorder = open_recorder(self._info)
        except Exception as exc:
            raise EvidenceError("cannot open the evidence; the session was not created") from exc
        if self._recorder is None:
            raise EvidenceError("open_recorder returned no recorder; the session was not created")

    @property
    def info(self) -> SessionInfo:
        return self._info

    @property
    def state(self) -> State:
        """Current state. Reading it applies the TTL, so it may close the session."""
        with self._lock:
            if not self._busy:
                self._run(self._apply_ttl, EvidenceError)
            return self._current()

    @property
    def expires_at(self) -> datetime:
        return self._expires_at

    @property
    def manifest_sha256(self) -> str | None:
        """Set once the evidence is sealed. Keep a copy outside the evidence directory.

        None means that there is no confirmed seal, and ``verify_evidence`` reports it.
        """
        return self._manifest_sha256

    def apply(self, event: Event, *, actor: str, detail: str = "") -> State:
        """Take a transition, or raise ``TransitionRejected``.

        A signal handler should abort and return. If it raises during a write, the session
        closes but its evidence stays unsealed.
        """
        event = Event(event)
        if event is Event.ABORT and not (isinstance(actor, str) and actor.strip()):
            actor = "unknown"  # an abort is never refused for this
        _require_text("actor", actor)
        actor, detail = _recordable(actor), _recordable(detail)
        with self._lock:
            if self._busy and event is Event.ABORT and self._current() is not State.CLOSED:
                # Closed from here on. The interrupted operation records it when it ends.
                self._abort_request = (actor, detail)
                shown = actor[:_MAX_LOGGED_ACTOR]
                logger.warning("%s: aborted by %r mid-operation", self._info.session_id, shown)
                return State.CLOSED
            reached = self._run(lambda: self._transition(event, actor, detail), TransitionRejected)
            if reached is not State.CLOSED and self._current() is State.CLOSED:
                raise TransitionRejected("the session was closed during the transition")
            return reached

    def record(self, source: str, type: str, payload: Mapping[str, object]) -> str:
        """Store an observation and return its citation.

        Readers must tell the events of the session by their source, not only by their type.
        """
        if not _is_name(source) or source.startswith(_SESSION) or source == _SENSORS:
            raise ValueError(f"source must match {_NAME.pattern} and not be a reserved one")
        if not _is_name(type) or type in _SESSION_TYPES:
            raise ValueError(f"type must match {_NAME.pattern} and not be one of the session's")
        return self._run(lambda: self._observe(source, type, payload), EvidenceError)

    def record_unavailable(self, sensor: str, reason: str) -> str:
        """Record that a sensor gave no data, which is never the same as no activity.

        Any name is accepted, so that this is never lost.
        """
        payload = {
            "sensor": _recordable(sensor),
            "status": "UNAVAILABLE",
            "reason": _recordable(reason),
        }
        return self._run(lambda: self._observe(_SENSORS, "sensor_status", payload), EvidenceError)

    def extend_ttl(self, extra: timedelta, *, actor: str, signature: bytes) -> None:
        _require_text("actor", actor)
        recorded = _recordable(actor)  # the verifier needs the real one
        current, proposed = self._run(
            lambda: self._propose_extension(extra, recorded), ExtensionRejected
        )
        # Outside the lock: a slow or hung verifier must never block an abort.
        try:
            accepted = self._verify_extension(self._info, proposed, actor, signature)
        except Exception as exc:  # noqa: BLE001 - whatever it is, the extension is rejected
            # Only its type: the message or the traceback could hold the signature.
            name = type(exc).__name__
            logger.error("%s: the extension verifier failed: %s", self._info.session_id, name)
            accepted = False
        with self._lock:
            self._run(
                lambda: self._extend(current, proposed, recorded, accepted is True),
                ExtensionRejected,
            )
            if self._current() is State.CLOSED:
                raise ExtensionRejected("the session was closed during the extension")

    # --- One operation at a time ---

    def _run(self, operation: Callable[[], T], rejection: type[Exception]) -> T:
        """Run one operation. A call that arrives in the middle of another is rejected."""
        with self._lock:
            if self._busy:
                logger.warning("%s: rejected a nested operation", self._info.session_id)
                raise rejection("another operation is in progress")
            # ``_busy`` is cleared twice, so that a Ctrl-C during one cleanup leaves the other.
            try:
                try:
                    self._busy = True
                    self._close_if_interrupted()
                    result = operation()
                finally:
                    self._busy = False
                self._finish()
                return result
            except BaseException:
                with suppress(EvidenceError):  # already logged; do not hide the first error
                    self._finish()
                raise

    def _finish(self) -> None:
        """End the operation and record an abort that arrived during it."""
        self._busy = False  # first, so that a later abort is recorded by its own call
        self._close_if_interrupted()
        if self._abort_request is not None:
            self._busy = True
            if self._position is not State.CLOSED:
                self._advance(Event.ABORT, *self._abort_request)
            self._busy = False

    def _close_if_interrupted(self) -> None:
        """A second signal can stop ``_write`` before it closes the session itself."""
        if self._writing:
            self._position = State.CLOSED

    def _current(self) -> State:
        return State.CLOSED if self._abort_request is not None else self._position

    # --- Everything below runs inside _run ---

    def _transition(self, event: Event, actor: str, detail: str) -> State:
        if event is not Event.ABORT:  # an abort must work even if the clock does not
            self._apply_ttl()
        state = self._current()
        transition = TRANSITIONS.get((state, event))
        if (
            transition is None
            or event is Event.TTL_EXPIRED  # only the clock emits it
            or (transition.enforce_only and self._info.mode is not Mode.ENFORCE)
        ):
            reason = f"{event.value} is not allowed in {state.value}"
            self._record_rejection("transition_rejected", reason, actor, detail)
            raise TransitionRejected(reason)
        self._advance(event, actor, detail)
        self._apply_ttl()
        return self._position

    def _observe(self, source: str, type: str, payload: Mapping[str, object]) -> str:
        self._apply_ttl()
        if self._current() is State.CLOSED:
            self._record_rejection("record_rejected", "the session is closed", source)
            raise EvidenceError("the session is closed")
        return self._write(source, type, payload)

    def _propose_extension(self, extra: timedelta, actor: str) -> tuple[datetime, datetime]:
        current = self._expires_at
        self._check_extendable(current, actor)
        if type(extra) is not timedelta:
            self._reject_extension("the extension must be a timedelta", actor)
        if extra <= timedelta(0):
            self._reject_extension("the extension must be positive", actor)
        if extra > self._max_extension:
            self._reject_extension("the extension is too long", actor)
        try:
            return current, current + extra
        except OverflowError:
            self._reject_extension("the extension ends after the last possible date", actor)

    def _extend(self, current: datetime, proposed: datetime, actor: str, accepted: bool) -> None:
        self._check_extendable(current, actor)
        if not accepted:
            self._reject_extension("the signature was not accepted", actor)
        payload = {"actor": actor, "expires_at": proposed.isoformat()}
        self._write(_SESSION, "ttl_extended", payload)
        self._expires_at = proposed
        self._deadline += (proposed - current).total_seconds()

    def _apply_ttl(self) -> None:
        """Close the session if it is overdue, unless an action is in progress."""
        if self._current() is State.CLOSED:
            return
        # Whichever clock expires first decides, and setting a clock back does not undo it.
        if self._clock.now() >= self._expires_at or self._clock.monotonic() >= self._deadline:
            self._overdue = True
        if self._overdue and (self._current(), Event.TTL_EXPIRED) in TRANSITIONS:
            self._advance(Event.TTL_EXPIRED, actor="clock")

    def _advance(self, event: Event, actor: str, detail: str = "") -> None:
        """Record a transition from the table and take it."""
        origin = self._position
        target = TRANSITIONS[(origin, event)].target
        payload: dict[str, object] = {
            "from": origin.value,
            "event": event.value,
            "to": target.value,
            "actor": actor,
            "detail": detail,
        }
        if event is Event.ABORT and origin in (State.CONTAINING, State.VERIFYING):
            payload["unverified_action"] = True
        self._write(_SESSION, "transition", payload, target)

    def _write(
        self, source: str, type: str, payload: Mapping[str, object], target: State | None = None
    ) -> str:
        """Write evidence, then move to ``target``. If anything interrupts it, close.

        After an interruption nobody knows what was stored, so nothing else is written.
        """
        try:
            self._writing = True
            citation = self._recorder.append(source, type, payload)
            if target is State.CLOSED:
                self._manifest_sha256 = self._recorder.seal()
            if target is not None:
                self._position = target
            self._writing = False
            return citation
        except BaseException as exc:
            self._position = State.CLOSED
            logger.exception("%s: evidence failure, session closed", self._info.session_id)
            if isinstance(exc, Exception):
                raise EvidenceError("cannot write evidence; the session is closed") from exc
            raise

    def _check_extendable(self, expected_expiry: datetime, actor: str) -> None:
        self._apply_ttl()
        if self._overdue or self._current() is State.CLOSED:
            self._reject_extension("the session is expired or closed", actor)
        if self._expires_at != expected_expiry:
            self._reject_extension("the expiry changed since the request", actor)

    def _reject_extension(self, reason: str, actor: str) -> NoReturn:
        self._record_rejection("extension_rejected", reason, actor)
        raise ExtensionRejected(reason)

    def _record_rejection(self, type: str, reason: str, actor: str, detail: str = "") -> None:
        if self._current() is State.CLOSED:
            # The evidence is sealed. The detail stays out of the log: it is not redacted.
            shown = actor[:_MAX_LOGGED_ACTOR]
            logger.warning("%s: %s by %r: %s", self._info.session_id, type, shown, reason)
            return
        self._write(_SESSION, type, {"reason": reason, "actor": actor, "detail": detail})
