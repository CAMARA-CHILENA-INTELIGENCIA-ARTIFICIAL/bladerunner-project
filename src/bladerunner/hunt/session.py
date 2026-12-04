# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Hunt session: a hunt with a fixed scope and mode that always ends.

The session closes when its TTL expires, when someone aborts it, or when its evidence
cannot be written, and it never reopens. The TTL is evaluated when the session is used,
so whoever owns the session must poll ``state``.
"""

from __future__ import annotations

import logging
import secrets
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from datetime import datetime, timedelta
from enum import Enum
from typing import Annotated, NoReturn, Protocol

from pydantic import BaseModel, StringConstraints

from bladerunner.hunt.clock import Clock, SystemClock
from bladerunner.hunt.lifecycle import TRANSITIONS, Event, State

logger = logging.getLogger(__name__)

# Source of the events the session writes about itself. Sensors cannot use it.
_SESSION = "session"

_LABEL = r"[a-z0-9]([-a-z0-9]*[a-z0-9])?"


class Mode(str, Enum):
    OBSERVE = "observe"
    ENFORCE = "enforce"


class Trigger(str, Enum):
    OPERATOR = "operator"
    TRIPWIRE = "tripwire"


class Scope(BaseModel, frozen=True):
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
    ) -> None:
        self._clock = clock or SystemClock()
        self._verify_extension = verify_extension
        self._lock = threading.RLock()
        self._state = State.TRIGGERED
        self._manifest_sha256: str | None = None

        created_at = self._clock.now()
        if ttl <= timedelta(0):
            raise ValueError("ttl must be positive")
        try:
            self._expires_at = created_at + ttl
        except OverflowError as exc:
            raise ValueError("ttl is too long") from exc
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

    @property
    def info(self) -> SessionInfo:
        return self._info

    @property
    def state(self) -> State:
        """Current state. Reading it applies the TTL, so it may close the session."""
        with self._lock:
            self._apply_ttl()
            return self._state

    @property
    def expires_at(self) -> datetime:
        return self._expires_at

    @property
    def manifest_sha256(self) -> str | None:
        """Set once the evidence is sealed. Keep a copy outside the evidence directory."""
        return self._manifest_sha256

    def apply(self, event: Event, *, actor: str, detail: str = "") -> State:
        event = Event(event)
        with self._lock:
            self._apply_ttl()
            transition = TRANSITIONS.get((self._state, event))
            if (
                transition is None
                or event is Event.TTL_EXPIRED  # only the clock emits it
                or (transition.enforce_only and self._info.mode is not Mode.ENFORCE)
            ):
                reason = f"{event.value} is not allowed in {self._state.value}"
                self._record_rejection("transition_rejected", reason, actor, detail)
                raise TransitionRejected(reason)
            self._advance(event, actor, detail)
            self._apply_ttl()
            return self._state

    def record(self, source: str, type: str, payload: Mapping[str, object]) -> str:
        """Store an observation and return its citation."""
        with self._lock:
            self._apply_ttl()
            if source == _SESSION:
                raise ValueError(f"source {_SESSION!r} is reserved")
            if self._state is State.CLOSED:
                self._record_rejection("record_rejected", "the session is closed", source)
                raise EvidenceError("the session is closed")
            with self._evidence() as recorder:
                citation = recorder.append(source, type, payload)
            return citation

    def record_unavailable(self, sensor: str, reason: str) -> str:
        """Record that a sensor gave no data, which is never the same as no activity."""
        return self.record(sensor, "sensor_status", {"status": "UNAVAILABLE", "reason": reason})

    def extend_ttl(self, extra: timedelta, *, actor: str, signature: bytes) -> None:
        with self._lock:
            current = self._expires_at
            self._check_extendable(current, actor)
            try:
                proposed = current + extra
            except OverflowError:
                self._reject_extension("the extension is too long", actor)
            if proposed <= current:
                self._reject_extension("the extension must be positive", actor)

        # Outside the lock: a slow or hung verifier must never block an abort.
        try:
            accepted = self._verify_extension(self._info, proposed, actor, signature)
        except Exception:
            logger.exception("%s: the extension verifier failed", self._info.session_id)
            accepted = False

        with self._lock:
            self._check_extendable(current, actor)
            if accepted is not True:
                self._reject_extension("the signature was not accepted", actor)
            with self._evidence() as recorder:
                payload = {"actor": actor, "expires_at": proposed.isoformat()}
                recorder.append(_SESSION, "ttl_extended", payload)
            self._expires_at = proposed
            self._deadline += extra.total_seconds()

    # Everything below runs with the lock held.

    def _apply_ttl(self) -> None:
        """Close the session if it is overdue, unless an action is in progress."""
        # Whichever clock expires first decides, and setting a clock back does not undo it.
        if self._clock.now() >= self._expires_at or self._clock.monotonic() >= self._deadline:
            self._overdue = True
        if self._overdue and (self._state, Event.TTL_EXPIRED) in TRANSITIONS:
            self._advance(Event.TTL_EXPIRED, actor="clock")

    def _advance(self, event: Event, actor: str, detail: str = "") -> None:
        """Take a transition from the table: evidence first, then the state."""
        target = TRANSITIONS[(self._state, event)].target
        payload: dict[str, object] = {
            "from": self._state.value,
            "event": event.value,
            "to": target.value,
            "actor": actor,
            "detail": detail,
        }
        if event is Event.ABORT and self._state in (State.CONTAINING, State.VERIFYING):
            payload["unverified_action"] = True
        with self._evidence() as recorder:
            recorder.append(_SESSION, "transition", payload)
            if target is State.CLOSED:
                self._manifest_sha256 = recorder.seal()
        if self._state is State.CLOSED and target is not State.CLOSED:
            # A signal handler can abort here, because the lock is reentrant. Never reopen.
            raise TransitionRejected("the session was closed during the transition")
        self._state = target

    @contextmanager
    def _evidence(self) -> Iterator[Recorder]:
        """Give access to the recorder. Any failure closes the session."""
        try:
            yield self._recorder
        except Exception as exc:
            self._state = State.CLOSED
            logger.exception("%s: evidence failure, session closed", self._info.session_id)
            raise EvidenceError("cannot write evidence; the session is closed") from exc

    def _check_extendable(self, expected_expiry: datetime, actor: str) -> None:
        self._apply_ttl()
        if self._overdue or self._state is State.CLOSED:
            self._reject_extension("the session is expired or closed", actor)
        if self._expires_at != expected_expiry:
            self._reject_extension("the expiry changed since the request", actor)

    def _reject_extension(self, reason: str, actor: str) -> NoReturn:
        self._record_rejection("extension_rejected", reason, actor)
        raise ExtensionRejected(reason)

    def _record_rejection(self, type: str, reason: str, actor: str, detail: str = "") -> None:
        if self._state is State.CLOSED:
            # The evidence is sealed. The detail stays out of the log: it is not redacted.
            logger.warning("%s: %s by %r: %s", self._info.session_id, type, actor, reason)
            return
        with self._evidence() as recorder:
            payload = {"reason": reason, "actor": actor, "detail": detail}
            recorder.append(_SESSION, type, payload)
