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

Reserves: before the walk, the normalizer looks once at the top-level entries only (the exact
type of each key and value and ``len`` of an exact ``str``, never deeper) and reserves for each
field what it needs, at most a fair share (the budget divided by the number of top-level
fields): a scalar its exact size, a text a bound of its escaped size, a container the fair
share. The event and node budgets work alike. Each field may use everything except what the
later fields reserved, so an early big field (``argv``) takes the room the short ones leave,
and a value that outgrows that ceiling closes its container with a note while the walk goes on
with the next field. An observed agent therefore cannot push out the short fields that come
after its own (``exe``, ``pid``, ``uid``), and every later container keeps its fair share.

``limits_hit`` holds notes of a fixed vocabulary (``kind: path``). A path looks like
``fields['env']['KEY'][3]``; each key is ASCII, cut to 32 characters, without quotes or
backslashes, and any key that was changed (cut, or holding ``?``, ``~`` or a non-printable or
non-ASCII character) ends in ``~`` and 8 hex digits of its SHA-256, so a literal key cannot
render like a changed one. Notes are best-effort locators: a note can carry a fragment of a
hostile key, and ``None`` in ``fields`` may be a value that was cut.
The result has not been through the redactor: ``raw_view`` is for memory only.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Callable
from dataclasses import dataclass
from itertools import islice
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
_RECORD_OVERHEAD = 120
_ESCAPED_MAX = 12  # bytes of one code point in JSON with ASCII escapes (a surrogate pair)
_OVER = object()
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

    A key that was cut or changed, or that holds ``?`` or ``~``, ends in ``~`` and 8 hex digits
    of its SHA-256: an unchanged key never has them, so no literal key renders like a cut one.
    """
    cut = key[:_SEGMENT]
    clean = "".join(
        c if c.isascii() and c.isprintable() and c not in "'\"?~" + chr(92) else "?" for c in cut
    )
    if clean != key:
        digest = hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()
        clean += "~" + digest[:8]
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
        self.notes: list[str] = []
        self.nodes = 0
        self.size = 0
        # ceilings of the top-level field being walked
        self.size_cap = budget
        self.node_cap = limits.nodes
        self.field_over = False

    def note(self, kind: str, path: tuple[object, ...] | None) -> None:
        if len(self.notes) < _MAX_NOTES:
            note = f"{kind}: {_render(path)}"[:_MAX_NOTE]
            if note not in self.notes:  # the same cut at the same place is told once
                self.notes.append(note)
        elif len(self.notes) == _MAX_NOTES:
            self.notes.append("notes_omitted")

    def overflow(self, kind: str, path: tuple[object, ...] | None) -> None:
        """The current top-level field outgrew its share: its containers close, the walk goes on."""
        self.field_over = True
        self.note(kind, path)

    def charge(self, cost: int, path: tuple[object, ...] | None) -> bool:
        if self.size + cost > self.size_cap:
            self.overflow("event_size", path)
            return False
        self.size += cost
        return True


_Pair = tuple[object, object]


def _scalar(state: _State, value: object, cost: int, path: tuple[object, ...] | None) -> object:
    return (value, value) if state.charge(cost, path) else _OVER


def _omit(state: _State, kind: str, path: tuple[object, ...] | None) -> object:
    state.note(kind, path)
    return _scalar(state, None, 4, path)


def _record(state: _State, text: str, length: int, path: tuple[object, ...] | None) -> object:
    """The untrusted-text record of ``text`` up to the cap, cut to fit the field's ceiling.

    The cut keeps the start of the text, marks ``truncated`` and fingerprints what was kept.
    Only ``room + 1`` characters are read and measured: each escapes to at least one byte, so a
    longer prefix cannot fit. The value is dropped only when not even an empty record fits.
    """
    overhead = _RECORD_OVERHEAD + len(str(length))
    room = state.size_cap - state.size - overhead
    if room < 0:
        state.overflow("event_size", path)
        return _OVER
    kept = text[: min(state.limits.text, room + 1)]
    if len(json.dumps(kept)) - 2 > room:
        kept = kept[: _fitting_prefix(kept, room)]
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
        return _OVER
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
    limits = state.limits
    if state.nodes >= state.node_cap:  # a node that is not stored is not counted
        state.overflow("nodes", path)
        return _OVER
    state.nodes += 1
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
        return _record(state, text, len(text), path)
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
        return _OVER
    out: dict[str, object] = {}
    raw: dict[str, object] = {}
    seen = 0
    entries = iter(value.items())
    while not state.field_over:
        try:
            key, item = next(entries)
        except StopIteration:
            break
        except RuntimeError:  # the dict was resized by someone else while it was read
            state.note("changed_while_read", path)
            break
        seen += 1
        if seen > state.limits.items:
            state.note("items", path)
            break
        if state.nodes >= state.node_cap:
            state.overflow("nodes", path)
            break
        state.nodes += 1
        if type(key) is not str:
            state.note("non_str_key", path)
            continue
        if len(key) > _KEY_MAX:
            state.note("key_too_long", path)
            continue
        if not state.charge(_size(key) + 2, path):
            break
        child = _value(state, item, (path, key), depth + 1)
        if child is _OVER:
            break
        out[key], raw[key] = child  # type: ignore[misc]
    return out, raw


def _demand(item: object, text_cap: int) -> int:
    """Bytes a scalar or a text needs once stored, read from its type and length only."""
    kind = type(item)
    if kind is bool:
        return 5
    if kind is int:
        number: int = item  # type: ignore[assignment]
        return len(str(number)) if number.bit_length() <= _MAX_INT_BITS else 4
    if kind is float:
        real: float = item  # type: ignore[assignment]
        return len(repr(real)) if math.isfinite(real) else 4
    if kind is str:
        length = len(item)  # type: ignore[arg-type]
        return _RECORD_OVERHEAD + len(str(length)) + _ESCAPED_MAX * min(length, text_cap)
    return 4  # None, or a value that becomes None


def _reserves(
    head: list[tuple[object, object]], share: int, node_share: int, limits: Limits
) -> tuple[list[int], list[int]]:
    """What each top-level field needs of the event and node budgets, at most a fair share.

    Only the exact type of each key and value and the length of an exact ``str`` are read.
    """
    sizes: list[int] = []
    nodes: list[int] = []
    for key, item in head:
        if type(key) is not str or len(key) > _KEY_MAX:
            size, node = 0, 1  # skipped with a note: only its slot is counted
        elif type(item) is dict or type(item) is list:
            size, node = share, node_share
        else:
            size, node = _size(key) + 2 + _demand(item, limits.text), 2
        sizes.append(min(size, share))
        nodes.append(min(node, node_share))
    return sizes, nodes


def _fields(state: _State, value: dict[object, object], path: tuple[object, ...]) -> _Pair:
    """The top-level dict: each field may use all but what the later fields reserved."""
    state.size += 2  # the braces; MIN_EVENT guarantees the room
    limits = state.limits
    if len(value) > limits.items:
        state.note("items", path)  # told first, so later notes cannot crowd it out
    head = list(islice(value.items(), limits.items))
    count = max(len(head), 1)
    sizes, nodes = _reserves(
        head, (state.budget - state.size) // count, limits.nodes // count, limits
    )
    later_size, later_nodes = sum(sizes), sum(nodes)
    out: dict[str, object] = {}
    raw: dict[str, object] = {}
    seen = 0
    entries = iter(value.items())
    while seen < len(head):
        try:
            key, item = next(entries)
        except (StopIteration, RuntimeError):  # the dict changed while it was read
            state.note("changed_while_read", path)
            break
        later_size -= sizes[seen]
        later_nodes -= nodes[seen]
        seen += 1
        state.size_cap = state.budget - later_size
        state.node_cap = limits.nodes - later_nodes
        state.field_over = False
        if state.nodes >= state.node_cap:
            state.note("nodes", path)
            continue
        state.nodes += 1
        if type(key) is not str:
            state.note("non_str_key", path)
            continue
        if len(key) > _KEY_MAX:
            state.note("key_too_long", path)
            continue
        before = state.size
        if not state.charge(_size(key) + 2, path):
            continue
        child = _value(state, item, (path, key), 2)
        if child is _OVER:
            state.size = before  # the field is dropped: give back its key too
            continue
        out[key], raw[key] = child  # type: ignore[misc]
    return out, raw


def _sequence(
    state: _State, value: list[object], path: tuple[object, ...] | None, depth: int
) -> object:
    if not state.charge(2, path):
        return _OVER
    joined = _joined_key(state, value, path)
    if joined is not None:
        return joined
    out: list[object] = []
    raw: list[object] = []
    for index, item in enumerate(value):
        if state.field_over:
            break
        if index >= state.limits.items:
            state.note("items", path)
            break
        if not state.charge(1, path):
            break
        child = _value(state, item, (path, index), depth + 1)
        if child is _OVER:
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
        fields, raw_fields = _fields(state, payload, root)  # type: ignore[arg-type, misc]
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
