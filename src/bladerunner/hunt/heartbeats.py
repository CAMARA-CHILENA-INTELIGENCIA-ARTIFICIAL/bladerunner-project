# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The pod sensor's last heartbeats, as the session stored them (ADR-016 item 7).

The bound engine judges a suspension from them, and only from those that were stored. One that the
session's limits dropped could say that something woke, so until the same sensor's next one is
stored its last heartbeat is one that nobody can read (``with_lost``): ``unverified``. The session keeps the last ``MAX_BEATS`` in a tuple that each new one replaces, so a reader needs no
lock.

A heartbeat reaches the engine through the controller: a compromised one can forge it, as it can
an inventory (``hunt.pre_action``)."""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final

HEARTBEAT: Final = ("pod", "heartbeat")
MAX_BEATS: Final = 64  # about half an hour of one sensor


@dataclass(frozen=True)
class Beat:
    """One stored heartbeat. A field of another shape than the sensor's makes it not
    ``readable``: it then says nothing, and it still stands where it came."""

    sensor: str | None  # the sensor's container, by the session's word
    stored_mono: float
    accepted_at: float | None  # epoch seconds; None if the session did not say
    readable: bool
    scan_start: float = 0.0  # by the node's clock
    complete: bool = False
    not_stopped: int | None = None
    still_since: float | None = None
    still_breaks: int = 0
    still_problem: str | None = None


def _count(value: object) -> bool:
    return type(value) is int and value >= 0


def _time(value: object) -> bool:
    if type(value) is int or type(value) is float:
        return math.isfinite(value) and value >= 0
    return False


def _readable(fields: Mapping[str, Any]) -> bool:
    complete, count = fields["complete"], fields["not_stopped"]
    since, problem = fields["still_since"], fields["still_problem"]
    if not (_time(fields["scan_start"]) and _count(fields["still_breaks"])):
        return False
    if complete is False:  # a partial scan has neither a count nor a reason
        return count is None and since is None and problem is None
    if complete is not True or not _count(count):
        return False
    # A whole scan found the pod still, since some time and with nothing left to stop, or says why
    # not.
    if problem is None:
        return _time(since) and count == 0
    return since is None and type(problem) is str


def read_beat(stored: object, accepted: Mapping[str, object], now_mono: float) -> Beat:
    """What the session keeps of a heartbeat it stored: ``stored`` is the event as the evidence
    holds it (or its ``Redacted``) and ``accepted`` the session's own words about it."""
    event = getattr(stored, "content", stored)
    found = event.get("fields") if isinstance(event, Mapping) else None
    names = ("scan_start", "complete", "not_stopped", "still_since", "still_breaks")
    fields: dict[str, Any] = {
        name: found.get(name) if isinstance(found, Mapping) else None
        for name in (*names, "still_problem")
    }
    at, sensor = accepted.get("accepted_at"), accepted.get("sensor")
    readable = _readable(fields)
    return Beat(
        sensor=sensor if type(sensor) is str else None,
        stored_mono=now_mono,
        accepted_at=datetime.fromisoformat(at).timestamp() if type(at) is str else None,
        readable=readable,
        **(fields if readable else {}),
    )


def with_lost(beats: tuple[Beat, ...], lost: Mapping[str | None, float]) -> tuple[Beat, ...]:
    """``beats`` and, for each sensor whose last heartbeat was dropped (``lost``: when, by the
    monotonic clock), one that says nothing in its place."""
    last = {beat.sensor: beat.stored_mono for beat in beats}
    return beats + tuple(
        Beat(sensor=sensor, stored_mono=at, accepted_at=None, readable=False)
        for sensor, at in lost.items()
        if at >= last.get(sensor, at)
    )


def add_beat(beats: tuple[Beat, ...], beat: Beat) -> tuple[Beat, ...]:
    return (*beats, beat)[-MAX_BEATS:]
