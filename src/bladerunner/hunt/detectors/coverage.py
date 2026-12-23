"""What a window of evidence proves about its own completeness.

A window is the events a detector is given, from the first to the last by number. It has no gap
only when every observation in it was made by an attached sensor generation that was never
DEGRADED or UNAVAILABLE, nothing was lost, cut or over a limit, every scan its heartbeats tell of
was whole, and a chain of proofs runs through it: the generation's start and then its heartbeats,
each no further than ``HEARTBEAT_TIMEOUT_S`` after the one before, and the last one no further
than that before the latest event of the window. Anything else is a gap with a fixed code, cited
by the events that show it, and a detector then says ``no_evidence``: absence of data is never
absence of activity.

A window without a gap is proven up to its last heartbeat (``proven_seq``), not to its end: what
came after it (the tail) voids nothing, and a ``not_detected`` claims nothing of it.

A heartbeat is the pod sensor's ``(pod, heartbeat)``, under the name the session gave its sensor
(the event's ``sensor``, never a field of the pod's). It proves only if it can be read
(``hunt.heartbeats``), was stored whole, its scan was whole and began within
``HEARTBEAT_TIMEOUT_S`` of its acceptance (it counted what was there then), and its generation is
the current one and AVAILABLE.

A generation is one sensor name (``br-sensor-<session>[-<n>]``), started only by the session's
word: the ``sensors_ready`` transition names the open's sensor, and an ``AVAILABLE`` of source
``sensors`` an extension's. A ``DEGRADED`` (or a state that is not one of the three) holds for the
rest of it, a later ``AVAILABLE`` of the same name does not lift it; ``UNAVAILABLE`` ends it. Only
a new name starts again. What the sensor says of itself (``(pod, sensor_report)``) starts nothing
and proves nothing; a word of its own that is not ``AVAILABLE`` is a gap.

The sensor's cap on destinations used again (``REPEAT_CAP``) is a gap only in a window with a
release: each was reported before, so with none nothing went by unseen, and after one the same
attack may have no event.
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from bladerunner.hunt.detectors.reader import ReadEvent
from bladerunner.hunt.detectors.verdicts import Coverage, EvidenceRef, VerdictError
from bladerunner.hunt.heartbeats import HEARTBEAT, read_beat

HEARTBEAT_TIMEOUT_S = 90  # as the stream's reader: three of the sensor's
MAX_HEARTBEAT_TIMEOUT_S = 3600
MAX_CITATIONS = 32  # of a coverage report: room is left in a verdict for what a detector saw
MAX_ARGV_ITEMS = 256  # as many as the pod sensor keeps
REPEAT_CAP = "repeat cap reached"  # how the sensor's report of it starts (``podsensor.sensor``)
REPEAT_CAP_REACHED = "repeat_cap_reached"
_AVAILABLE, _DEGRADED, _UNAVAILABLE = "AVAILABLE", "DEGRADED", "UNAVAILABLE"
_SESSION = "session"
_DETECTORS = "detectors"
_STATUS = ("sensors", "sensor_status")
_LIMIT = ("sensors", "limit_exceeded")
_EXEC = ("pod", "exec")
_REPORT = ("pod", "sensor_report")
_READY = re.compile(
    r"sensor=([a-z0-9][a-z0-9-]{0,62}) target_container=([a-z0-9][a-z0-9-]{0,62})"
    r"(?: pod_uid=([0-9A-Za-z-]{1,64}))?"
)
# What the session says of observations that it did not store.
_LOST_TYPES = frozenset({"observation_gap", "record_rejected", "engine_restarted"})


class CoverageError(ValueError):
    """The events given cannot be assessed (none, repeated, or after the head): no verdict."""


@dataclass(frozen=True)
class CoverageReport:
    """The window, its gaps (sorted) and the events that show them, or its proof when it has none:
    ``proven_seq`` is the last heartbeat that proves it, None with a gap."""

    coverage: Coverage
    gaps: tuple[str, ...]
    citations: tuple[EvidenceRef, ...]
    assessed: tuple[tuple[int, str], ...] = ()  # (seq, sha256) of each event assessed
    proven_seq: int | None = None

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
    state = _State(heartbeat_timeout_s * 1_000_000)
    for event in ordered:
        state.see(event)
    state.prove(ordered[0])
    assessed = tuple((event.seq, event.sha256) for event in ordered)
    proven = state.proven[-1].seq if state.proven else None
    return CoverageReport(coverage, tuple(sorted(state.gaps)), state.citations(), assessed, proven)


def is_repeat_cap(event: ReadEvent) -> bool:
    """Whether the sensor says here that destinations used again wait to be reported."""
    if (event.source, event.type) != _REPORT:
        return False
    return (quoted(fields_of(event).get("reason")) or "").startswith(REPEAT_CAP)


def ready_sensor(event: ReadEvent) -> tuple[str, str | None] | None:
    """The sensor that the session's ``sensors_ready`` names and the uid of its pod (None if the
    engine did not know it), or None for any other event."""
    if (event.source, event.type) != (_SESSION, "transition") or event.payload is None:
        return None
    detail = event.payload.get("detail")
    if event.payload.get("event") != "sensors_ready" or type(detail) is not str:
        return None
    match = _READY.fullmatch(detail)
    return None if match is None else (match[1], match[3])


class _State:
    def __init__(self, timeout_us: int) -> None:
        self.timeout_us = timeout_us
        self.gaps: dict[str, list[ReadEvent]] = {}
        self.generations: dict[str, str] = {}
        self.current: str | None = None
        self.proofs: list[ReadEvent] = []  # the starts, and the heartbeats that prove
        self.beat: ReadEvent | None = None  # the last of those, if of the current generation
        self.last: ReadEvent | None = None
        self.proven: list[ReadEvent] = []
        self.latest: int | None = None
        self.undated = False
        self.capped: ReadEvent | None = None  # the first report of the cap on repeated uses
        self.released = False

    def gap(self, code: str, event: ReadEvent) -> None:
        self.gaps.setdefault(code, []).append(event)

    def see(self, event: ReadEvent) -> None:
        self.last = event
        if event.accepted_at is None:
            self.undated = True
        else:
            self.latest = max(self.latest or event.accepted_at, event.accepted_at)
        if event.gap is not None:
            self.gap(event.gap, event)
            return
        pair = (event.source, event.type)
        if event.source == _SESSION:
            self._session(event)
        elif pair == _STATUS:
            self._status(event)
        elif event.source == _DETECTORS:
            return  # what was said of the evidence is not an observation
        elif pair == _LIMIT:
            self.gap("limit_exceeded", event)
        else:
            self._observation(event)

    def _session(self, event: ReadEvent) -> None:
        if event.type in _LOST_TYPES:
            self.gap("evidence_lost", event)
        self.released = self.released or event.type == "release_started"
        ready = ready_sensor(event)
        if ready is not None and ready[0] not in self.generations:
            self._start(ready[0], event)

    def _start(self, name: str, event: ReadEvent) -> None:
        self.generations[name] = _AVAILABLE
        self.current, self.beat = name, None
        self.proofs.append(event)

    def _heartbeat(self, event: ReadEvent) -> None:
        beat = read_beat(event.payload, {}, 0.0)
        if not beat.readable:
            self.gap("heartbeat_invalid", event)
        elif not beat.complete:
            self.gap("scan_incomplete", event)
        elif (
            event.sensor == self.current
            and self.generations.get(event.sensor or "") == _AVAILABLE
            and event.accepted_at is not None
            and abs(event.accepted_at - beat.scan_start * 1_000_000) <= self.timeout_us
        ):
            self.proofs.append(event)
            self.beat = event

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
                self._start(name, event)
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
        if (event.source, event.type) == HEARTBEAT:
            self._heartbeat(event)
        elif (event.source, event.type) == _REPORT:
            if self.capped is None and is_repeat_cap(event):
                self.capped = event
            said = quoted(fields_of(event).get("status"))
            if said != _AVAILABLE:
                self.gap("sensor_unavailable" if said == _UNAVAILABLE else "sensor_degraded", event)

    def prove(self, first: ReadEvent) -> None:
        timeout_us = self.timeout_us
        if self.released and self.capped is not None:
            self.gap(REPEAT_CAP_REACHED, self.capped)
        if not self.generations:
            self.gap("no_sensor_attached", first)
        chain, beat, last = self.proofs, self.beat, self.last
        broken = beat is None or self.undated
        if beat is not None and beat.accepted_at is not None:
            ends = (self.latest, last.accepted_at if last is not None else None)
            # A silent stretch after the last heartbeat, or a clock that went back.
            broken = broken or any(
                end is None or not 0 <= end - beat.accepted_at <= timeout_us for end in ends
            )
        for before, after in itertools.pairwise(chain):
            start, end = before.accepted_at, after.accepted_at
            if start is None or end is None or not 0 <= end - start <= timeout_us:
                broken = True
        if broken:
            self.gap("no_heartbeat_proof", chain[-1] if chain else first)
        elif not self.gaps and beat is not None:
            self.proven = [chain[0], beat]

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
