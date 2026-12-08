# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""One-pass normalizer: a sensor's raw payload becomes bounded, JSON-typed data.

The payload comes from the observed agent, so nothing in it is trusted. The normalizer reads
it once, measuring and copying together, and stores only the copy. It accepts the exact JSON
types (``dict``, ``list``, ``str``, ``int``, finite ``float``, ``bool``, ``None``); any other
value, including subclasses and custom mappings, is replaced by ``None`` and a note, and is
never touched: no method of it runs, not even ``len`` or ``type(x).__name__``.

Every string kept in ``fields`` is wrapped as an untrusted-text record, short or long, so a
record in the output can only have been built here: a dict taken from the payload has its own
strings wrapped and never equals one. Keys stay plain text and are bounded. The size of the
event is counted as the bytes of its compact JSON form with ASCII escapes, an upper bound of
any other serialization, so the stored event never exceeds ``Limits.event``.

``limits_hit`` holds notes of a fixed vocabulary (``kind: path``). The path is made only of
validated keys cut to 32 characters, so a note can carry a fragment of a hostile key.
The result has not been through the redactor: ``raw_view`` is for memory only.
"""

from __future__ import annotations

import json
import math
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

_MAX_NOTES = 64
_MAX_NOTE = 256
_MAX_PATH = 160
_SEGMENT = 32
_KEY_MAX = 256
_MAX_INT_BITS = 64
_KEY_PREFIX = 256
_KEY_MARK = "PRIVATE KEY"
_MAX_SOURCE = 32
_MAX_TYPE = 64
_NOTES_RESERVE = (_MAX_NOTES + 1) * (_MAX_NOTE + 3)
MIN_EVENT = _NOTES_RESERVE + 512
_SHORT_RESERVE = 16 * 1024
_BIG_TEXT = 512
_RECORD_OVERHEAD = 120
_HALT = object()
_type_of = type  # normalize() has a parameter named ``type``


@dataclass(frozen=True)
class Limits:
    """Hard caps of one normalization."""

    text: int = 64 * 1024
    event: int = 256 * 1024
    nodes: int = 10_000
    depth: int = 16
    items: int = 1024

    def __post_init__(self) -> None:
        if self.event < MIN_EVENT:
            raise ValueError(
                f"event must be at least {MIN_EVENT}: room for the notes and a minimal event"
            )


@dataclass(frozen=True)
class Normalized:
    """The bounded event, the same data for memory-only use, and what was cut."""

    event: dict[str, object]
    raw_view: dict[str, object]
    limits_hit: tuple[str, ...]


def _size(value: object) -> int:
    return len(json.dumps(value, separators=(",", ":"), allow_nan=False))


def _segment(key: str) -> str:
    """A key as ASCII without quotes or backslashes, cut to 32 characters.

    A key that was cut or changed gets a short checksum so that two different keys do not
    produce the same note.
    """
    cut = key[:_SEGMENT]
    clean = "".join(
        c if c.isascii() and c.isprintable() and c not in "'\"" + chr(92) else "?" for c in cut
    )
    if clean != key:
        clean += "~" + format(zlib.crc32(key.encode("utf-8", "surrogatepass")) & 0xFFFF, "04x")
    return clean


def _render(path: Any) -> str:
    parts: list[str] = []
    while path is not None:
        parent, segment = path
        if parent is None:
            parts.append(segment)  # the root name is ours: "fields" or "payload"
        else:
            parts.append(f"[{segment}]" if isinstance(segment, int) else f"['{_segment(segment)}']")
        path = parent
    return "".join(reversed(parts))[:_MAX_PATH]


class _State:
    def __init__(self, fingerprint: Callable[[str], str], limits: Limits, budget: int) -> None:
        self.fingerprint = fingerprint
        self.limits = limits
        self.budget = budget
        self.reserve = min(_SHORT_RESERVE, budget // 4)
        self.notes: list[str] = []
        self.nodes = 0
        self.size = 0
        self.halted = False

    def note(self, kind: str, path: tuple[object, ...] | None) -> None:
        if len(self.notes) < _MAX_NOTES:
            note = f"{kind}: {_render(path)}"[:_MAX_NOTE]
            if note not in self.notes:  # the same cut at the same place is told once
                self.notes.append(note)
        elif len(self.notes) == _MAX_NOTES:
            self.notes.append("notes_omitted")

    def halt(self, kind: str, path: tuple[object, ...] | None) -> None:
        self.halted = True
        self.note(kind, path)

    def charge(self, cost: int, path: tuple[object, ...] | None) -> bool:
        if self.size + cost > self.budget:
            self.halt("event_size", path)
            return False
        self.size += cost
        return True


_Pair = tuple[object, object]


def _scalar(state: _State, value: object, cost: int, path: tuple[object, ...] | None) -> object:
    return (value, value) if state.charge(cost, path) else _HALT


def _omit(state: _State, kind: str, path: tuple[object, ...] | None) -> object:
    state.note(kind, path)
    return _scalar(state, None, 4, path)


def _record(state: _State, kept: str, length: int, path: tuple[object, ...] | None) -> object:
    """The untrusted-text record of ``kept``, cut again if it does not fit in what is left.

    A text may use the whole room that is left, except the last ``reserve`` bytes: those are
    for short values, so a huge field cannot push out the short fields (``cmd``, ``exe``,
    ``pid``) that sit after it. A big text with no allowance left keeps an empty ``quoted``;
    it is dropped only when not even that fits.
    """
    room = state.budget - state.size
    escaped = len(json.dumps(kept)) - 2
    allowance = room
    if escaped > _BIG_TEXT:
        allowance = max(room - state.reserve, _RECORD_OVERHEAD + len(str(length)) + 16)
    allowance = min(allowance, room)
    overhead = _RECORD_OVERHEAD + len(str(length))
    if escaped + overhead > allowance:
        if overhead > allowance:
            state.halt("event_size", path)
            return _HALT
        kept = kept[: _fitting_prefix(kept, allowance - overhead)]
    truncated = length > len(kept)
    if truncated:
        state.note("text_truncated", path)
    record = {
        "untrusted": True,
        "quoted": kept,
        "truncated": truncated,
        "length": length,
        "fingerprint": state.fingerprint(kept),
    }
    if not state.charge(_size(record), path):
        return _HALT
    return record, kept


def _fitting_prefix(text: str, room: int) -> int:
    """Longest prefix of ``text`` whose escaped size is at most ``room`` (binary search)."""
    low, high = 0, len(text)
    while low < high:
        mid = (low + high + 1) // 2
        if len(json.dumps(text[:mid])) - 2 <= room:
            low = mid
        else:
            high = mid - 1
    return low


def _joined_key(
    state: _State, items: list[object], path: tuple[object, ...] | None
) -> object | None:
    """Join a list of lines holding a private key, so the redactor sees it as one text."""
    first = items[0] if items else None
    if type(first) is not str:
        return None
    prefix = first[:_KEY_PREFIX]
    if "BEGIN" not in prefix or _KEY_MARK not in prefix:
        return None
    head = items[: state.limits.items]
    lines = [line for line in head if type(line) is str]
    if len(lines) != len(head):
        return None
    if len(items) > len(head):
        state.note("items", path)
    cap = state.limits.text
    # length covers the lines that were joined (the first ``items`` ones)
    length = sum(len(line) for line in lines) + len(lines) - 1
    pieces: list[str] = []
    room = cap
    for line in lines:
        if room <= 0:
            break
        piece = line[:room]
        pieces.append(piece)
        room -= len(piece) + 1
    return _record(state, "\n".join(pieces)[:cap], length, path)


def _value(state: _State, value: object, path: tuple[object, ...] | None, depth: int) -> object:
    state.nodes += 1
    limits = state.limits
    if state.nodes > limits.nodes:
        state.halt("nodes", path)
        return _HALT
    kind = type(value)
    if value is None:
        return _scalar(state, None, 4, path)
    if kind is bool:
        return _scalar(state, value, 5, path)
    if kind is int:
        if value.bit_length() > _MAX_INT_BITS:  # type: ignore[attr-defined]
            return _omit(state, "int_too_large", path)
        return _scalar(state, value, len(str(value)), path)
    if kind is float:
        if not math.isfinite(value):  # type: ignore[arg-type]
            return _omit(state, "non_finite_float", path)
        return _scalar(state, value, len(repr(value)), path)
    if kind is str:
        text: str = value  # type: ignore[assignment]
        return _record(state, text[: limits.text], len(text), path)
    if kind is dict or kind is list:
        if depth > limits.depth:
            return _omit(state, "depth", path)
        if kind is dict:
            return _mapping(state, value, path, depth)  # type: ignore[arg-type]
        return _sequence(state, value, path, depth)  # type: ignore[arg-type]
    return _omit(state, "unsupported_type", path)


def _mapping(
    state: _State, value: dict[object, object], path: tuple[object, ...] | None, depth: int
) -> object:
    if not state.charge(2, path):
        return _HALT
    out: dict[str, object] = {}
    raw: dict[str, object] = {}
    seen = 0
    entries = iter(value.items())
    while not state.halted:
        try:
            key, item = next(entries)
        except StopIteration:
            break
        except RuntimeError:  # the dict was resized by someone else while it was read
            state.note("changed_while_read", path)
            break
        seen += 1
        state.nodes += 1
        if seen > state.limits.items:
            state.note("items", path)
            break
        if state.nodes > state.limits.nodes:
            state.halt("nodes", path)
            break
        if type(key) is not str:
            state.note("non_str_key", path)
            continue
        if len(key) > _KEY_MAX:
            state.note("key_too_long", path)
            continue
        if not state.charge(_size(key) + 2, path):
            break
        child = _value(state, item, (path, key), depth + 1)
        if child is _HALT:
            break
        out[key], raw[key] = child  # type: ignore[misc]
    return out, raw


def _sequence(
    state: _State, value: list[object], path: tuple[object, ...] | None, depth: int
) -> object:
    if not state.charge(2, path):
        return _HALT
    joined = _joined_key(state, value, path)
    if joined is not None:
        return joined
    out: list[object] = []
    raw: list[object] = []
    for index, item in enumerate(value):
        if state.halted:
            break
        if index >= state.limits.items:
            state.note("items", path)
            break
        if not state.charge(1, path):
            break
        child = _value(state, item, (path, index), depth + 1)
        if child is _HALT:
            break
        out.append(child[0])  # type: ignore[index]
        raw.append(child[1])  # type: ignore[index]
    return out, raw


def normalize(
    source: str,
    type: str,
    payload: object,
    *,
    fingerprint: Callable[[str], str],
    limits: Limits = Limits(),
) -> Normalized:
    """Normalize ``payload`` in one pass; the original is read, never modified or stored."""
    if _type_of(source) is not str or _type_of(type) is not str:
        raise TypeError("source and type must be text")
    if not 1 <= len(source) <= _MAX_SOURCE:
        raise ValueError(f"source must have 1 to {_MAX_SOURCE} characters")
    if not 1 <= len(type) <= _MAX_TYPE:
        raise ValueError(f"type must have 1 to {_MAX_TYPE} characters")
    envelope = _size(
        {"v": 1, "source": source, "type": type, "fields": {}, "signals": [], "limits_hit": []}
    )
    state = _State(fingerprint, limits, limits.event - envelope - _NOTES_RESERVE)
    root: tuple[object, ...] = (None, "fields")
    fields: object = {}
    raw_fields: object = {}
    if _type_of(payload) is dict:
        # the budget always holds the two bytes of the root, see MIN_EVENT
        fields, raw_fields = _mapping(state, payload, root, 1)  # type: ignore[arg-type, misc]
    else:
        state.note("unsupported_type", (None, "payload"))
    hit = tuple(state.notes)
    event: dict[str, object] = {
        "v": 1,
        "source": source,
        "type": type,
        "fields": fields,
        "signals": [],
        "limits_hit": list(hit),
    }
    raw_view: dict[str, object] = {"v": 1, "source": source, "type": type, "fields": raw_fields}
    return Normalized(event=event, raw_view=raw_view, limits_hit=hit)
