# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""How a hunt session runs its CCHIA passes (TASK-013, ADR-017): ``Assessor``, ``assess_before``
and the before- and after-pass.

``HuntSession`` inherits ``_Assessment``; the module docstring of ``hunt.session`` describes the
session. The after-pass gets what is left of the TTL, on whichever clock is shorter, minus
``AFTER_PASS_MARGIN_S``, so the seal and the revoke still fall within the session's rights; with
less than ``AFTER_PASS_MIN_S`` left it does not run and records ``ttl_short``. While the assessor
runs, any other call on the session is refused at once (``HuntSession._run``), and an abort sets
the pass's ``cancel`` without the lock. The methods read the names of the session module (its
logger and the session's source) from that module when they run.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import TYPE_CHECKING, Protocol, TypeVar

from bladerunner.hunt.clock import Clock
from bladerunner.hunt.lifecycle import State

if TYPE_CHECKING:
    from bladerunner.hunt.session import Recorder, SessionInfo

AFTER_PASS_MARGIN_S = 5.0
AFTER_PASS_MIN_S = 10.0
CCHIA_TYPES = ("cchia_assessment", "cchia_unavailable")

T = TypeVar("T")


class Assessor(Protocol):
    """Runs the CCHIA assessment of ``phase`` (``before`` or ``after``) and says what to record.

    It returns the type, ``cchia_assessment`` or ``cchia_unavailable``, and the payload of the
    session event. Whatever it raises or returns otherwise is recorded as ``cchia_unavailable``.
    It runs with the session's lock held, so it must end: it bounds its own time, and never past
    ``deadline_s`` when that is not None (the after-pass's share of the TTL, ADR-017). Any other
    call on the session meanwhile is refused at once. ``cancel`` is set by an abort: the run must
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


class _Assessment:
    """The session's CCHIA passes. Mixed into ``HuntSession``."""

    if TYPE_CHECKING:  # what the session defines
        _assessor: Assessor | None
        _assess_cancel: threading.Event
        _assessing: int | None
        _before_asked: bool
        _info: SessionInfo
        _recorder: Recorder
        _clock: Clock
        _expires_at: datetime
        _deadline: float

        def _run(self, operation: Callable[[], T], rejection: type[Exception]) -> T: ...

        def _current(self) -> State: ...

        def _write(self, source: str, type: str, payload: object) -> str: ...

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
        if self._assessor is None:
            return
        deadline_s = None
        if phase == "after":
            left = min(
                (self._expires_at - self._clock.now()).total_seconds(),
                self._deadline - self._clock.monotonic(),
            )
            deadline_s = left - AFTER_PASS_MARGIN_S
            if deadline_s < AFTER_PASS_MIN_S:
                self._skip_assess("ttl_short")
                return
        try:
            self._assessing = threading.get_ident()
            try:
                kind, found = self._assessor(
                    phase,
                    self._info,
                    self._recorder,
                    deadline_s=deadline_s,
                    cancel=self._assess_cancel,
                )
            finally:
                self._assessing = None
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
        self._write(_session._SESSION, kind, payload)

    def _skip_assess(self, reason: str) -> None:
        """Record that the after-pass did not run, if there is an assessor."""
        if self._assessor is not None:
            payload = {"phase": "after", "status": "no_evidence", "reason": reason}
            self._write(_session._SESSION, "cchia_unavailable", payload)


# Last: the session module imports this one, and the methods above read its names when they run.
from bladerunner.hunt import session as _session
