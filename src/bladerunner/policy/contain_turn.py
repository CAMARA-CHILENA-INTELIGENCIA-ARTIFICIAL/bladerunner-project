# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""A regrant of contain and an action of the same session never at the same time (ADR-016 item 3).

A regrant deletes the session's contain Role and creates it again. While it is gone, admission
refuses the isolation policy (``bladerunner-isolation-policy`` takes that Role as its parameter),
and the actuator's rights are gone with it. So the engine keeps one turn per session:

* an action takes the turn with ``begin_action``, which waits, at most ``wait_s``, for the contain
  regrants of the session that are queued or on their way; past it the action is not attempted;
* it gives the turn back with ``end_action``. An action whose answer never came may still be
  running in the actuator process until its order expires: ``until`` keeps the turn until then;
* while the turn is taken (``in_force``), the sender holds back a contain regrant of the session
  and sends it once the turn is free.

Times are on the sender's clock (seconds since the epoch, as an order's expiry). This module does
no I/O.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable


class ContainTurn:
    """The turn of each session between its actions and its contain regrants. See the module."""

    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._changed = threading.Condition()
        self._running: dict[str, int] = {}  # actions of the session that hold the turn
        self._until: dict[str, float] = {}  # an unanswered action holds it until then
        self._regrants: dict[str, int] = {}  # contain regrants queued or on their way

    def in_force(self, session_id: str) -> bool:
        """Whether an action of the session holds the turn now."""
        with self._changed:
            return self._in_force(session_id)

    def _in_force(self, session_id: str) -> bool:
        if self._running.get(session_id, 0) > 0:
            return True
        until = self._until.get(session_id)
        if until is not None and not self._clock() < until:
            del self._until[session_id]
            return False
        return until is not None

    def regrant_queued(self, session_id: str) -> None:
        with self._changed:
            self._regrants[session_id] = self._regrants.get(session_id, 0) + 1

    def regrant_done(self, session_id: str) -> None:
        with self._changed:
            left = self._regrants.get(session_id, 0) - 1
            if left > 0:
                self._regrants[session_id] = left
            else:
                self._regrants.pop(session_id, None)
            self._changed.notify_all()

    def begin_action(self, session_id: str, *, wait_s: float) -> bool:
        """Take the turn once no contain regrant of the session is queued or on its way, waiting
        at most ``wait_s``. False if it could not be taken: the action is not attempted."""
        deadline = time.monotonic() + wait_s
        with self._changed:
            while self._regrants.get(session_id, 0) > 0:
                left = deadline - time.monotonic()
                if left <= 0:
                    return False
                self._changed.wait(left)
            self._running[session_id] = self._running.get(session_id, 0) + 1
            return True

    def end_action(self, session_id: str, *, until: float | None = None) -> None:
        """Give the turn back; an action that may still run keeps it ``until`` that time."""
        with self._changed:
            left = self._running.get(session_id, 0) - 1
            if left > 0:
                self._running[session_id] = left
            else:
                self._running.pop(session_id, None)
            if until is not None and self._clock() < until:
                self._until[session_id] = max(until, self._until.get(session_id, until))
            self._changed.notify_all()
