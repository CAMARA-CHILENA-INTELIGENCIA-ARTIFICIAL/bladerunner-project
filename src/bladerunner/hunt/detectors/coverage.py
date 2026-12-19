"""What a window of evidence proves about its own completeness.

A window is the events a detector is given, from the first to the last by number. It is covered
(no gap) only when every observation in it was made by an attached sensor generation that was
never DEGRADED or UNAVAILABLE, nothing was lost, cut or over a limit, and a chain of proofs runs
through it: the generation's start and then its heartbeats, each no further than
``HEARTBEAT_TIMEOUT_S`` after the one before, the last one after the last observation and no
further than that before the latest event of the window (a silent stretch at its end, closed by a
session event, is not covered). Anything
else is a gap with a fixed code, cited by the events that show it, and a detector then says
``no_evidence``: absence of data is never absence of activity.

A generation is one sensor name (``br-sensor-<session>[-<n>]``). Its first ``AVAILABLE`` starts
it; a ``DEGRADED`` (or a state that is not one of the three) holds for the rest of it, a later
``AVAILABLE`` of the same name does not lift it; ``UNAVAILABLE`` ends it. Only a new name starts
again. Heartbeats are ``session`` events of type ``sensor_heartbeat`` naming the generation.
"""

from __future__ import annotations

import itertools
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from bladerunner.hunt.detectors.reader import ReadEvent
from bladerunner.hunt.detectors.verdicts import Coverage, EvidenceRef, VerdictError

HEARTBEAT_TYPE = "sensor_heartbeat"
HEARTBEAT_TIMEOUT_S = 90  # the engine writes one every 60 s
MAX_HEARTBEAT_TIMEOUT_S = 3600
MAX_CITATIONS = 32  # of a coverage report: room is left in a verdict for what a detector saw
MAX_ARGV_ITEMS = 256  # as many as the pod sensor keeps
_AVAILABLE, _DEGRADED, _UNAVAILABLE = "AVAILABLE", "DEGRADED", "UNAVAILABLE"
_SESSION = "session"
_STATUS = ("sensors", "sensor_status")
_LIMIT = ("sensors", "limit_exceeded")
_EXEC = ("pod", "exec")


class CoverageError(ValueError):
    """The events given cannot be assessed (none, repeated, or after the head): no verdict."""


@dataclass(frozen=True)
class CoverageReport:
    """The window, its gaps (sorted) and the events that show them, or its proof when it has none."""

    coverage: Coverage
    gaps: tuple[str, ...]
    citations: tuple[EvidenceRef, ...]
    assessed: tuple[tuple[int, str], ...] = ()  # (seq, sha256) of each event assessed

    @property
    def complete(self) -> bool:
        return not self.gaps


def quoted(slot: object) -> str | None:
    """The text of an untrusted-text slot, or None when it was cut or is not one."""
    if not isinstance(slot, Mapping) or slot.get("truncated") is not False:
        return None
    text = slot.get("quoted")
    return text if type(text) is str else None


def fields_of(event: ReadEvent) -> Mapping[str, Any]:
    fields = event.payload.get("fields") if event.payload is not None else None
    return fields if isinstance(fields, Mapping) else {}


def argv_of(event: ReadEvent) -> tuple[tuple[str | None, ...], bool]:
    """The argv items of a ``(pod, exec)`` (None for an item that was cut or lost), and whether
    the argv is whole: not cut by the sensor or the normalizer, every item kept."""
    if event.payload is None or (event.source, event.type) != _EXEC:
        return (), False
    fields = fields_of(event)
    argv = fields.get("argv")
    if not isinstance(argv, tuple):
        return (), False
    items = tuple(quoted(slot) for slot in argv)
    hits = event.payload.get("limits_hit")
    whole = ("truncated" not in fields or fields["truncated"] is False) and len(
        items
    ) <= MAX_ARGV_ITEMS
    whole = whole and None not in items and not _mentions_argv(hits)
    return items, whole


def _mentions_argv(hits: object) -> bool:
    if not isinstance(hits, tuple):
        return True
    return any(type(note) is not str or "argv" in note for note in hits)


def _sorted(events: Iterable[ReadEvent]) -> list[ReadEvent]:
    ordered = sorted(events, key=lambda event: event.seq)
    if not ordered:
        raise CoverageError("no events: nothing to assess")
    if len({event.seq for event in ordered}) != len(ordered):
        raise CoverageError("one event is given twice")
    return ordered


def assess(
    events: Iterable[ReadEvent],
    *,
    head_seq: int,
    head_sha256: str,
    heartbeat_timeout_s: int = HEARTBEAT_TIMEOUT_S,
) -> CoverageReport:
    """Assess the window of ``events`` read up to the head ``head_seq``/``head_sha256``."""
    if type(heartbeat_timeout_s) is not int or not 1 <= heartbeat_timeout_s <= (
        MAX_HEARTBEAT_TIMEOUT_S
    ):
        raise CoverageError(f"heartbeat_timeout_s is an int in [1, {MAX_HEARTBEAT_TIMEOUT_S}]")
    ordered = _sorted(events)
    try:
        coverage = Coverage(ordered[0].seq, ordered[-1].seq, head_seq, head_sha256)
    except VerdictError as error:
        raise CoverageError(str(error)) from None
    state = _State()
    for event in ordered:
        state.see(event)
    state.prove(ordered[0], heartbeat_timeout_s * 1_000_000)
    assessed = tuple((event.seq, event.sha256) for event in ordered)
    return CoverageReport(coverage, tuple(sorted(state.gaps)), state.citations(), assessed)


class _State:
    def __init__(self) -> None:
        self.gaps: dict[str, list[ReadEvent]] = {}
        self.generations: dict[str, str] = {}
        self.current: str | None = None
        self.proofs: list[ReadEvent] = []
        self.last_observed = 0
        self.proven: list[ReadEvent] = []
        self.latest: int | None = None
        self.undated = False

    def gap(self, code: str, event: ReadEvent) -> None:
        self.gaps.setdefault(code, []).append(event)

    def see(self, event: ReadEvent) -> None:
        if event.accepted_at is None:
            self.undated = True
        else:
            self.latest = max(self.latest or event.accepted_at, event.accepted_at)
        if event.gap is not None:
            self.last_observed = event.seq
            self.gap(event.gap, event)
            return
        pair = (event.source, event.type)
        if event.source == _SESSION:
            if event.type == HEARTBEAT_TYPE and self._is_proof(event):
                self.proofs.append(event)
            return
        self.last_observed = event.seq
        if pair == _STATUS:
            self._status(event)
        elif pair == _LIMIT:
            self.gap("limit_exceeded", event)
        else:
            self._observation(event)

    def _is_proof(self, event: ReadEvent) -> bool:
        named = event.payload.get("sensor") if event.payload is not None else None
        return (
            self.current is not None
            and named == self.current
            and self.generations[self.current] == _AVAILABLE
        )

    def _status(self, event: ReadEvent) -> None:
        fields = fields_of(event)
        name, status = quoted(fields.get("sensor")), fields.get("status")
        if name is None:
            self.gap("sensor_name_invalid", event)
            self.current = None  # which generation it speaks of is unknown: nothing proves on
            return
        known = self.generations.get(name)
        if status == _AVAILABLE:
            if known is None:
                self.generations[name] = _AVAILABLE
                self.current = name
                self.proofs.append(event)
            return
        if status == _UNAVAILABLE:
            self.generations[name] = _UNAVAILABLE
            self.gap("sensor_unavailable", event)
            return
        if known != _UNAVAILABLE:
            self.generations[name] = _DEGRADED
        self.gap("sensor_degraded", event)

    def _observation(self, event: ReadEvent) -> None:
        if self.current is None:
            self.gap("no_sensor_attached", event)
        hits = event.payload.get("limits_hit") if event.payload is not None else None
        if hits != ():
            self.gap("event_limits_hit", event)
        if (event.source, event.type) == _EXEC and not argv_of(event)[1]:
            self.gap("argv_truncated", event)

    def prove(self, first: ReadEvent, timeout_us: int) -> None:
        if not self.generations:
            self.gap("no_sensor_attached", first)
        chain = self.proofs
        broken = not chain or chain[-1].seq < self.last_observed or self.undated
        end = chain[-1].accepted_at if chain else None
        if end is None or self.latest is None or self.latest - end > timeout_us:
            broken = True  # a silent stretch at the end of the window
        for before, after in itertools.pairwise(chain):
            start, end = before.accepted_at, after.accepted_at
            if start is None or end is None or not 0 <= end - start <= timeout_us:
                broken = True
        if broken:
            self.gap("no_heartbeat_proof", chain[-1] if chain else first)
        elif not self.gaps:
            self.proven = [chain[0], chain[-1]]

    def citations(self) -> tuple[EvidenceRef, ...]:
        first = {events[0].seq: events[0] for events in self.gaps.values()}
        rest = sorted(
            (event for events in self.gaps.values() for event in events[1:]),
            key=lambda event: event.seq,
        )
        chosen = dict(sorted(first.items()))
        for event in rest + self.proven:
            if len(chosen) >= MAX_CITATIONS:
                break
            chosen.setdefault(event.seq, event)
        return tuple(EvidenceRef(e.ref, e.sha256) for _, e in sorted(chosen.items()))
