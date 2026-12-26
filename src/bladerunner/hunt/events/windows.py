# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Evidence windows: bounded, deterministic slices of a session's evidence for the hunter.

``evidence_windows`` reads the head of the chain once (``chain_head``), checks the prefix up to it
(``verify_prefix``) and, if the evidence is sealed, the whole evidence and its manifest
(``verify_evidence``). It then reads events 0 to the head again and checks that what it read is that
same chain: each event says its number, its session and the hash of the one before, and the last
one has the hash of the head. Any failure raises ``EvidenceError`` and no window is returned. The
last event of evidence still in progress has nothing to be compared with; the windows name its
hash (``head_sha256``), so whoever later checks a signature against that head catches a change.

Events are put in the order of ``timeline``: an observation where it was accepted
(``accepted_seq``, then ``accepted_order``), any other event at its own number. The events that
the session writes about itself (``source == "session"``) are neither cited nor noted. Any other
event is cited only if its pair of source and type is registered, its payload is a valid normalized
event of that same pair, and its acceptance time can be read (``accepted_at`` for an observation,
``recorded_at`` for an event that the session wrote directly). Otherwise it is not cited and does
not count, but it is never dropped silently: a note of a fixed vocabulary (``events/NNNNNN:
<kind>``) goes to the window's ``limits_hit``, without any text from the event.

A window is cut before a cited event when it already holds ``max_events``, when that event was
accepted ``max_seconds`` or more after the first cited event of the window (or before it: a clock
that went back), or when the event would push the signals, notes or unavailable sensors over the
caps of ``window.v1``. Skipped events never start a window by time. The same evidence always gives
the same windows, byte for byte (``window_bytes``, canonical JSON). A window's identity is
``(head_sha256, window_id)``: window ids are stable only for one head, because an observation
stored later can be placed before others and shift the windows that follow it.

Each event is classified as soon as it is read and its content is dropped before the next one is
read, so the memory used grows with the number of events, not with the size of their payloads.

``sensors/limit_exceeded`` (events of a sensor that the session did not store because they went
over a limit) is a registered pair: the session writes it, and it is cited like ``sensor_status``.

Stored signals that have no canonical form (a lone surrogate) are left out of the window and the
event is still cited, with an ``invalid_signals`` note. ``evidence_windows`` raises nothing but
``EvidenceError`` for what the evidence holds (``ValueError`` only for its own limits).

A sensor whose ``sensor_status`` says ``UNAVAILABLE`` is listed in ``sensors_unavailable``. A name
that is not a plain one (``[a-z][a-z0-9_.-]{0,62}``, checked without a regular expression) is
listed as ``INVALID_SENSOR`` with a ``sensor_name_invalid`` note, so it is never lost.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from bladerunner.hunt.canonical import CanonicalError, canonical
from bladerunner.hunt.events.directed_text import Signal
from bladerunner.hunt.events.normalizer import REGISTERED_PAIRS
from bladerunner.hunt.events.schema import load_schema, validate, validate_event
from bladerunner.hunt.evidence import (
    REASONS_NOT_STORED,
    chain_head,
    read_event,
    verify_evidence,
    verify_prefix,
)
from bladerunner.hunt.sensor_names import parse_sensor_name
from bladerunner.hunt.session import EvidenceError

MAX_EVENTS = 1024  # window.v1: events maxItems
MAX_SIGNALS = 1024  # window.v1: signals maxItems
MAX_NOTES = 1024  # window.v1: limits_hit maxItems
MAX_SENSORS = 64  # window.v1: sensors_unavailable maxItems
INVALID_SENSOR = "~invalid"  # never a plain sensor name

_VERSION = 1
_SESSION = "session"
_UNAVAILABLE = "UNAVAILABLE"
_DEGRADED = "DEGRADED"
_AVAILABLE = "AVAILABLE"
_LEGACY_SENSOR = "pod"  # the name the engine used for every sensor before it named generations
_MANIFEST = "manifest.json"
_EVENTS_PREFIX = "events/"
_WINDOW_PREFIX = "w-"
_SESSION_PREFIX = "hs-"
_MAX_WINDOW_ID = 24  # window.v1: window_id maxLength
_MAX_STAMP = 64
_DIGITS = frozenset("0123456789")
_HEX = frozenset("0123456789abcdef")
_NAME_FIRST = frozenset("abcdefghijklmnopqrstuvwxyz")
_NAME_REST = _NAME_FIRST | _DIGITS | frozenset("_.-")
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MICROSECOND = timedelta(microseconds=1)

_SCHEMA = load_schema("window.v1")
# What the evidence stores in place of a payload it could not store (see ``evidence``).
_UNSERIALIZABLE = "unserializable"
_MARKER_KEYS = frozenset({"type", "reason"})


def _is_digits(text: str) -> bool:
    return bool(text) and all(c in _DIGITS for c in text)


def _is_sha256(value: object) -> bool:
    """64 lowercase hex digits."""
    return type(value) is str and len(value) == 64 and all(c in _HEX for c in value)


def _is_session_id(value: object) -> bool:
    """``hs-`` and 16 lowercase hex digits, like ``session.SESSION_ID``."""
    return (
        type(value) is str
        and len(value) == 19
        and value.startswith(_SESSION_PREFIX)
        and all(c in _HEX for c in value[3:])
    )


def _is_window_id(value: object) -> bool:
    """``w-`` and a decimal number without leading zeros, within the schema's length."""
    if type(value) is not str or len(value) > _MAX_WINDOW_ID:
        return False
    if not value.startswith(_WINDOW_PREFIX):
        return False
    number = value[len(_WINDOW_PREFIX) :]
    return _is_digits(number) and (number == "0" or number[0] != "0")


def _is_ref(value: object) -> bool:
    """``events/`` and the number of an event as evidence writes it: six digits, or more without
    a leading zero."""
    if type(value) is not str or not value.startswith(_EVENTS_PREFIX):
        return False
    number = value[len(_EVENTS_PREFIX) :]
    return _is_digits(number) and (len(number) == 6 or (len(number) > 6 and number[0] != "0"))


def _is_name(text: str) -> bool:
    """A plain sensor name, as the session accepts sources: ``[a-z][a-z0-9_.-]{0,62}``."""
    return 0 < len(text) <= 63 and text[0] in _NAME_FIRST and all(c in _NAME_REST for c in text[1:])


@dataclass(frozen=True)
class Citation:
    """A reference to a stored event, with the hash of its file."""

    ref: str
    sha256: str
    source: str
    type: str

    def __post_init__(self) -> None:
        if not _is_ref(self.ref):
            raise ValueError("ref must be events/NNNNNN")
        if not _is_sha256(self.sha256):
            raise ValueError("sha256 must be 64 lowercase hex digits")

    def as_dict(self) -> dict[str, object]:
        return {"ref": self.ref, "sha256": self.sha256, "source": self.source, "type": self.type}


@dataclass(frozen=True)
class Window:
    """A window of ``window.v1``. It is checked when it is built: formats, schema and canonical
    form, so ``window_bytes`` never fails."""

    session_id: str
    window_id: str
    from_seq: int
    to_seq: int
    from_accepted: int
    to_accepted: int
    events: tuple[Citation, ...]
    sources: tuple[str, ...]
    signals: tuple[Signal, ...]
    sensors_unavailable: tuple[str, ...]
    limits_hit: tuple[str, ...]
    head_seq: int
    head_sha256: str
    v: int = _VERSION
    sensors_degraded: tuple[str, ...] = ()  # optional in window.v1; absent when empty

    def __post_init__(self) -> None:
        if not _is_session_id(self.session_id):
            raise ValueError("session_id must be hs- and 16 lowercase hex digits")
        if not _is_window_id(self.window_id):
            raise ValueError("window_id must be w-<n>")
        if not _is_sha256(self.head_sha256):
            raise ValueError("head_sha256 must be 64 lowercase hex digits")
        if any(type(c) is not Citation for c in self.events):
            raise ValueError("events must be citations")
        if any(type(s) is not Signal for s in self.signals):
            raise ValueError("signals must be signals")
        content = self.as_dict()
        if validate(content, _SCHEMA):
            raise ValueError("the window does not match the window.v1 schema")
        try:
            canonical(content)
        except CanonicalError:
            raise ValueError("the window has no canonical form") from None

    def as_dict(self) -> dict[str, object]:
        """The window as ``window.v1`` describes it."""
        content: dict[str, object] = {
            "v": self.v,
            "session_id": self.session_id,
            "window_id": self.window_id,
            "from_seq": self.from_seq,
            "to_seq": self.to_seq,
            "from_accepted": self.from_accepted,
            "to_accepted": self.to_accepted,
            "events": [c.as_dict() for c in self.events],
            "sources": list(self.sources),
            "signals": [s.as_event_signal() for s in self.signals],
            "sensors_unavailable": list(self.sensors_unavailable),
            "limits_hit": list(self.limits_hit),
            "head_seq": self.head_seq,
            "head_sha256": self.head_sha256,
        }
        if self.sensors_degraded:
            content["sensors_degraded"] = list(self.sensors_degraded)
        return content


def window_bytes(w: Window) -> bytes:
    """The canonical JSON of a window: the same window always gives the same bytes."""
    return canonical(w.as_dict())


@dataclass(frozen=True)
class _Entry:
    """One event of the chain, placed where ``timeline`` puts it."""

    key: tuple[int, int, int]
    seq: int
    accepted: int
    citation: Citation | None  # None: not cited, ``notes`` says why
    time: int  # microseconds since the epoch; only meaningful when cited
    notes: tuple[str, ...]
    signals: tuple[Signal, ...] = ()
    sensor: str | None = None  # the sensor of an UNAVAILABLE status
    degraded: str | None = None  # the sensor of a DEGRADED status
    attached: str | None = None  # the sensor of an AVAILABLE status


def _check_limit(name: str, value: object, high: int | None) -> int:
    if type(value) is not int or value < 1 or (high is not None and value > high):
        bound = "" if high is None else f" up to {high}"
        raise ValueError(f"{name} must be a positive int{bound}")
    return value


def evidence_windows(path: Path, *, max_events: int = 50, max_seconds: int = 60) -> list[Window]:
    """The windows of a session's evidence, sealed or in progress, up to the head read now.

    Raises ``EvidenceError`` if the evidence cannot be read or is not intact, and ``ValueError``
    for a limit that is not a positive ``int`` (``max_events`` at most ``MAX_EVENTS``).
    """
    _check_limit("max_events", max_events, MAX_EVENTS)
    _check_limit("max_seconds", max_seconds, None)
    path = Path(os.path.abspath(path))
    head_seq, head_sha = chain_head(path)
    if verify_prefix(path, head_seq) != head_sha:
        raise EvidenceError("the evidence is not intact")
    if os.path.lexists(path / _MANIFEST) and verify_evidence(path):
        raise EvidenceError("the sealed evidence is not intact")
    session_id, entries = _read_chain(path, head_seq, head_sha)
    entries.sort(key=lambda e: e.key)
    return _cut(entries, session_id, head_seq, head_sha, max_events, max_seconds * 1_000_000)


def _read_chain(path: Path, head_seq: int, head_sha: str) -> tuple[str, list[_Entry]]:
    """Events 0 to the head, checked to be the chain that was verified, as small entries.

    Each event is classified as soon as it is read and its content is dropped before the next one
    is read: only the entry stays, so memory does not grow with the size of the payloads.
    """
    entries: list[_Entry] = []
    previous = ""
    session_id: object = None
    for seq in range(head_seq + 1):
        try:
            digest, content = read_event(path, seq)
        except OSError as exc:
            raise EvidenceError("cannot read the evidence") from exc
        if seq == 0:
            session_id = content.get("session_id")
            if not _is_session_id(session_id):
                raise EvidenceError("the evidence has no valid session id")
        else:
            link = {"v": _VERSION, "seq": seq, "session_id": session_id, "prev_hash": previous}
            if any(content.get(k) != value for k, value in link.items()):
                raise EvidenceError("the evidence changed while it was read")
            entry = _entry((seq, digest, content))
            if entry is not None:
                entries.append(entry)
        previous = digest
        del content  # not kept while the next event is read
    if previous != head_sha:
        raise EvidenceError("the evidence changed while it was read")
    return session_id, entries  # type: ignore[return-value]  # checked by _is_session_id


def _time(stamp: object) -> int | None:
    """Microseconds since the epoch of an ISO 8601 time with its offset, or None."""
    if type(stamp) is not str or len(stamp) > _MAX_STAMP:
        return None
    try:
        moment = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    if moment.utcoffset() is None:
        return None
    return (moment - _EPOCH) // _MICROSECOND


def _entry(event: tuple[int, str, dict[str, Any]]) -> _Entry | None:
    seq, digest, content = event
    source, kind, payload = content.get("source"), content.get("type"), content.get("payload")
    if source == _SESSION:
        return None
    accepted_seq, order = content.get("accepted_seq"), content.get("accepted_order")
    if type(accepted_seq) is int and type(order) is int:
        key, accepted, stamp = (accepted_seq, 0, order), accepted_seq, content.get("accepted_at")
    else:
        key, accepted, stamp = (seq, 1, 0), seq, content.get("recorded_at")
    ref = f"{_EVENTS_PREFIX}{seq:06d}"

    def skipped(note: str) -> _Entry:
        return _Entry(key, seq, accepted, None, 0, (f"{ref}: {note}",))

    if kind == _UNSERIALIZABLE and type(payload) is dict and payload.keys() == _MARKER_KEYS:
        reason = payload["reason"]
        if type(reason) is str and reason in REASONS_NOT_STORED:
            return skipped(reason)  # the evidence did not store it, and says why
    if type(source) is not str or type(kind) is not str or (source, kind) not in REGISTERED_PAIRS:
        return skipped("unregistered_pair")
    if (
        type(payload) is not dict
        or payload.get("source") != source
        or payload.get("type") != kind
        or validate_event(payload)
    ):
        return skipped("invalid_event")
    time = _time(stamp)
    if time is None:
        return skipped("invalid_acceptance_time")
    notes = [f"{ref}: event_limits_hit"] if payload["limits_hit"] else []
    sensor = degraded = attached = None
    fields = payload["fields"]
    status = fields.get("status") if kind == "sensor_status" else None
    if status in (_UNAVAILABLE, _DEGRADED, _AVAILABLE):
        name = _sensor_name(fields.get("sensor"))
        if name == INVALID_SENSOR and status != _AVAILABLE:
            notes.append(f"{ref}: sensor_name_invalid")
        if status == _UNAVAILABLE:
            sensor = name
        elif status == _DEGRADED:
            degraded = name
        else:
            attached = name
    try:
        canonical(payload["signals"])
    except CanonicalError:  # a text a window could not hold: the event is still cited
        notes.append(f"{ref}: invalid_signals")
        payload["signals"] = []
    signals = tuple(
        Signal(s["kind"], s["ngram"], s["position"], s["list_version"]) for s in payload["signals"]
    )
    citation = Citation(ref, digest, source, kind)
    return _Entry(
        key, seq, accepted, citation, time, tuple(notes), signals, sensor, degraded, attached
    )


def _sensor_name(slot: object) -> str:
    """The plain name in a sensor's text slot, or ``INVALID_SENSOR``."""
    if type(slot) is dict and slot.get("truncated") is False:
        quoted = slot.get("quoted")
        if type(quoted) is str and _is_name(quoted):
            return quoted
    return INVALID_SENSOR


class _Builder:
    """The window being filled."""

    def __init__(
        self,
        unavailable: frozenset[str] = frozenset(),
        degraded: frozenset[str] = frozenset(),
        lost: bool = False,
    ) -> None:
        self.entries: list[_Entry] = []
        self.citations: list[Citation] = []
        self.signals: list[Signal] = []
        # A name the carry could not hold is told in every later window, never dropped silently.
        self.notes: list[str] = ["carried: sensors_omitted"] if lost else []
        self.sensors: set[str] = set(unavailable)  # carried in, then this window's own
        self.degraded: set[str] = set(degraded)
        self.start: int | None = None  # time of the first cited event

    def fits(self, entry: _Entry, max_events: int, max_micros: int) -> bool:
        if len(self.notes) + len(entry.notes) > MAX_NOTES:
            return False
        if entry.citation is None:
            return True
        if len(self.citations) >= max_events:
            return False
        if self.start is not None and not 0 <= entry.time - self.start < max_micros:
            return False
        if len(self.signals) + len(entry.signals) > MAX_SIGNALS:
            return False
        return not (
            entry.sensor is not None
            and entry.sensor not in self.sensors
            and len(self.sensors) >= MAX_SENSORS
        ) and not (
            entry.degraded is not None
            and entry.degraded not in self.degraded
            and len(self.degraded) >= MAX_SENSORS
        )

    def add(self, entry: _Entry) -> None:
        self.entries.append(entry)
        self.notes.extend(entry.notes)
        if entry.citation is None:
            return
        if self.start is None:
            self.start = entry.time
        self.citations.append(entry.citation)
        self.signals.extend(entry.signals)
        if entry.sensor is not None:
            self._list(self.sensors, entry.sensor, entry.citation.ref)
        if entry.degraded is not None:
            self._list(self.degraded, entry.degraded, entry.citation.ref)

    def _list(self, names: set[str], name: str, ref: str) -> None:
        if name in names or len(names) < MAX_SENSORS:
            names.add(name)
        else:  # only the first event of a window after a full carry can get here
            self.notes.append(f"{ref}: sensors_omitted")

    def build(self, session_id: str, number: int, head_seq: int, head_sha: str) -> Window:
        seqs = [e.seq for e in self.entries]
        accepted = [e.accepted for e in self.entries]
        return Window(
            session_id=session_id,
            window_id=f"{_WINDOW_PREFIX}{number}",
            from_seq=min(seqs),
            to_seq=max(seqs),
            from_accepted=min(accepted),
            to_accepted=max(accepted),
            events=tuple(self.citations),
            sources=tuple(sorted({c.source for c in self.citations})),
            signals=tuple(self.signals),
            sensors_unavailable=tuple(sorted(self.sensors)),
            sensors_degraded=tuple(sorted(self.degraded)),
            limits_hit=tuple(self.notes),
            head_seq=head_seq,
            head_sha256=head_sha,
        )


def _later(attached: str, name: str) -> bool:
    """Whether the attach of ``attached`` ends the unavailability of ``name``."""
    if attached == INVALID_SENSOR:
        return False  # two different bad names are not the same sensor
    if attached == name:
        return True
    if name == _LEGACY_SENSOR:
        return True
    old, new = parse_sensor_name(name), parse_sensor_name(attached)
    return old is not None and new is not None and old[0] == new[0] and new[1] > old[1]


def _track(down: set[str], weak: set[str], entry: _Entry) -> bool:
    """Carry what a status says to the windows that follow: a sensor stays down or degraded
    until a later sensor is attached, and a source over its limits stays degraded to the end; the
    absence of data is never "covered". True when a name did not fit the carry."""
    lost = False
    if entry.sensor is not None:
        lost = entry.sensor not in down and len(down) >= MAX_SENSORS
        if not lost:
            down.add(entry.sensor)
    if entry.degraded is not None and not lost:
        lost = entry.degraded not in weak and len(weak) >= MAX_SENSORS
        if not lost:
            weak.add(entry.degraded)
    elif entry.degraded is not None and entry.degraded not in weak and len(weak) < MAX_SENSORS:
        weak.add(entry.degraded)
    if entry.attached is not None:
        down.difference_update({n for n in down if _later(entry.attached, n)})
        # In a DEGRADED, ``pod`` is the source that went over its limits: no sensor ends that.
        weak.difference_update({n for n in weak - {_LEGACY_SENSOR} if _later(entry.attached, n)})
    return lost


def _cut(
    entries: list[_Entry],
    session_id: str,
    head_seq: int,
    head_sha: str,
    max_events: int,
    max_micros: int,
) -> list[Window]:
    result: list[Window] = []
    down: set[str] = set()  # sensors unavailable since their status, until a later attach
    weak: set[str] = set()
    lost = False  # a name did not fit the carry: later windows say so
    current = _Builder()
    try:
        for entry in entries:
            if current.entries and not current.fits(entry, max_events, max_micros):
                result.append(current.build(session_id, len(result), head_seq, head_sha))
                current = _Builder(frozenset(down), frozenset(weak), lost)
            current.add(entry)
            if entry.citation is not None:
                lost = _track(down, weak, entry) or lost
        if current.entries:
            result.append(current.build(session_id, len(result), head_seq, head_sha))
    except ValueError as exc:  # stored content that no window can hold: never another error
        raise EvidenceError("the evidence gives a window that is not valid") from exc
    return result
