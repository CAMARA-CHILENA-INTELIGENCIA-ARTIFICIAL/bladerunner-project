# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""One-pass normalizer: a sensor's raw payload becomes bounded, JSON-typed data.

The payload comes from the observed agent, so nothing in it is trusted. The normalizer reads
it once, measuring and copying together, and stores only the copy. It accepts the exact JSON
types (``dict``, ``list``, ``str``, ``int``, finite ``float``, ``bool``, ``None``); any other
value, including subclasses and custom mappings, is replaced by ``None`` and a note, and is
never touched: no method of it runs, not even ``len`` or ``type(x).__name__``. The one exception
is an exact pydantic ``SecretStr``: it is rejected the same way, but ``get_secret_value`` runs so
that its length counts toward the event cap as a text of the same characters would; nothing of it
is stored.

Every string kept in ``fields`` is wrapped as an untrusted-text record, short or long, so a
record in the output can only have been built here: a dict taken from the payload has its own
strings wrapped and never equals one. Keys stay plain text and are bounded. The size of the
event is counted as the bytes of its compact JSON form with ASCII escapes, an upper bound of
any other serialization, so the stored event never exceeds ``Limits.event``.

Reserves: before the walk, the normalizer looks once at the top-level entries only (the exact
type of each key and value and ``len`` of an exact ``str``, never deeper) and reserves for each
field what it needs, at most a fair share (the budget divided by the number of top-level
fields): a scalar its exact size (at least the 4 bytes of the ``None`` that a typed field can
become), a text a bound of its escaped size, a container the fair share. The event and node budgets work alike. Each field may use everything except what the
later fields reserved, so an early big field (``argv``) takes the room the short ones leave,
and a value that outgrows that ceiling closes its container with a note while the walk goes on
with the next field. An observed agent therefore cannot push out the short fields that come
after its own (``exe``, ``pid``, ``uid``), and every later container keeps its fair share.

``limits_hit`` holds notes of a fixed vocabulary (``kind: path``). A path looks like
``fields['env']['KEY'][3]``; each key is ASCII, cut to 32 characters, without quotes or
backslashes, and any key that was changed (cut, or holding ``?``, ``~`` or a non-printable or
non-ASCII character) ends in ``~`` and 8 hex digits of its keyed fingerprint, so a literal key
cannot render like a changed one. Notes are best-effort locators: a note can carry a fragment of
a hostile key (the redactor hides every changed key, and one that the path cuts), and ``None`` in
``fields`` may be a value that was cut.
The result has not been through the redactor: ``raw_view`` is for memory only.

The vocabulary: this module writes ``text_truncated``, ``event_size``, ``nodes``, ``depth``,
``items``, ``key_too_long``, ``non_str_key``, ``unknown_field``, ``unsupported_type``,
``wrong_type``, ``out_of_range``, ``int_too_large``, ``non_finite_float``, ``argv_truncated`` (the sensor's ``truncated`` flag of an
exec was true: the argv is partial), ``changed_while_read`` and, past the cap of notes, ``notes_omitted``. Others add to the same list: the session
``normalization_failed: payload``, ``signals_omitted: signals`` and
``signals_omitted: sensor_signals``, and the redactor ``key_collision: fields``.

Registered pairs: a few pairs of source and type have closed, typed fields (``REGISTERED_PAIRS``;
``pod`` is the sensor container in the observed pod, ``node`` the node agent, ``sensors`` the
session writing about its own sensors). A field that is not one of the pair's is dropped with an
``unknown_field`` note and reserves no room. Identifiers stay plain only when the original value is
of the exact type and shape: ``pid``, ``uid``, ``port`` and the counters of ``limit_exceeded`` an
exact ``int`` in range (``bool`` is not one), ``namespace`` an RFC 1123 label (checked without a regular expression), ``proto``,
``op``, ``status`` and ``stream`` one of a few names. The decision is taken on the original value,
never on the kept prefix of a truncated text. Any other text stays untrusted text; a value of
another JSON type becomes ``None`` with a ``wrong_type`` note (``out_of_range`` for an integer out
of range). A time, a flag and a list of records (the processes and connections of ``(pod,
inventory)``, each record closed and typed the same way) are only that: any other value, a text
included, becomes ``None`` with a ``wrong_type`` note. Any other pair is generic: JSON types only,
every string untrusted text.

``observed_at`` is the sensor's own time stamp, untrusted text of at most 64 characters. The
schema ``event.v1`` describes normalized events only, never raw payloads.

Small limits: each top-level field is guaranteed about ``budget / number of fields`` (about 239
bytes with the defaults and 1 024 fields), which holds a minimal text record under a short key.
With a custom ``Limits`` whose ``event`` divided by ``items`` is under about 150 bytes, a field
past the others' reserves can be dropped with its key (noted ``event_size``).
"""

from __future__ import annotations

import json
import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from itertools import islice
from typing import Any

from pydantic import SecretStr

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
_RECORD_OVERHEAD = 120
_ESCAPED_MAX = 12  # bytes of one code point in JSON with ASCII escapes (a surrogate pair)
_OBSERVED_MAX = 64  # characters of observed_at that are kept
# A note is at most 18 + 2 + _MAX_PATH = 180 characters, so the reserve of 259 per note leaves
# 65 * 79 bytes over: more than the largest envelope (source, type and an observed_at record of
# emoji, about 2 200 bytes). The 512 bytes are the room of a minimal event.
MIN_EVENT = _NOTES_RESERVE + 512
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
class _Kind:
    """How a field of a registered pair is read."""

    name: str  # text, texts, int, seconds, choice, namespace, flag, bool or records
    low: int = 0
    high: int = 0  # for a choice: the length of its longest name
    choices: frozenset[str] = frozenset()
    fields: Mapping[str, _Kind] | None = None  # of each record; ``high`` is how many


_TEXT = _Kind("text")
_TEXTS = _Kind("texts")
_NAMESPACE = _Kind("namespace")
_FLAG = _Kind("flag")  # exactly ``True`` or ``False``; anything else is ``wrong_type``
_BOOL = _Kind("bool")  # the same, and a true one says nothing of an argv
_SECONDS = _Kind("seconds", 0, 10**11)  # a time or a duration: a finite number in range


def _int(high: int) -> _Kind:
    return _Kind("int", 0, high)


_COUNT = _int(2**53 - 1)  # a count of the session, exact in any JSON reader


def _choice(*names: str) -> _Kind:
    return _Kind("choice", high=max(map(len, names)), choices=frozenset(names))


_STATES = (
    "ESTABLISHED",
    "SYN_SENT",
    "SYN_RECV",
    "FIN_WAIT1",
    "FIN_WAIT2",
    "TIME_WAIT",
    "CLOSE",
    "CLOSE_WAIT",
    "LAST_ACK",
    "LISTEN",
    "CLOSING",
    "OTHER",
)

# What ended the stillness, or why there is none: the pod sensor's codes.
_STILL = _choice(
    "context_switches",
    "cpu_time",
    "no_process",
    "not_stopped",
    "pid1_state",
    "thread_appeared",
    "thread_gone",
    "traced",
)

_PAIRS: dict[tuple[str, str], dict[str, _Kind]] = {
    ("pod", "exec"): {
        "argv": _TEXTS,
        "exe": _TEXT,
        "pid": _int(4_194_303),  # under PID_MAX_LIMIT (2**22) of Linux
        "uid": _int(4_294_967_294),  # 2^32 - 1 is the invalid uid
        "cwd": _TEXT,
        "namespace": _NAMESPACE,
        "truncated": _FLAG,  # the sensor cut the argv: it is partial, never the whole command
    },
    ("node", "net"): {
        "dst": _TEXT,
        "port": _int(65_535),
        "proto": _choice("tcp", "udp", "icmp", "icmpv6", "sctp"),
        "namespace": _NAMESPACE,
    },
    # A TCP connection the pod sensor read in /proc/net/tcp* (TASK-014, E4): the peer, or the
    # local address of a listening socket, and the kernel's state name.
    ("pod", "net"): {
        "dst": _TEXT,
        "port": _int(65_535),
        "proto": _choice("tcp", "udp", "icmp", "icmpv6", "sctp"),
        "state": _choice(*_STATES),
        "namespace": _NAMESPACE,
    },
    ("pod", "file"): {
        "path": _TEXT,
        "op": _choice("open", "read", "write", "create", "delete", "rename", "chmod", "chown"),
        "namespace": _NAMESPACE,
    },
    ("sensors", "sensor_status"): {
        "sensor": _TEXT,
        "status": _choice("AVAILABLE", "DEGRADED", "UNAVAILABLE"),
        "reason": _TEXT,
    },
    # What one scan of the pod sensor counted (ADR-016 item 7): the codes are the sensor's.
    ("pod", "heartbeat"): {
        "poll_s": _SECONDS,
        "scan_start": _SECONDS,
        "complete": _BOOL,
        "partial": _choice("process_cap", "slow", "thread_cap", "unreadable"),
        "not_stopped": _COUNT,
        "stopped": _COUNT,
        "pid1_start": _COUNT,
        "sensor_pid": _int(4_194_303),
        "sensor_start": _COUNT,
        "still_since": _SECONDS,
        "still_breaks": _COUNT,
        "still_break": _STILL,
        "still_break_at": _SECONDS,
        "still_problem": _STILL,
    },
    # The live processes and current connections of the pod (ADR-016 item 10), with the sensor's
    # caps: 256 processes and 128 connections.
    ("pod", "inventory"): {
        "processes": _Kind(
            "records",
            high=256,
            fields={
                "pid": _int(4_194_303),
                "uid": _int(4_294_967_294),
                "state": _choice(*"RSDTtIKWP"),  # the kernel's letter; a zombie is not listed
                "start": _COUNT,
                "threads": _COUNT,
            },
        ),
        "processes_total": _COUNT,
        "connections": _Kind(
            "records",
            high=128,
            fields={
                "dst": _TEXT,
                "port": _int(65_535),
                "proto": _choice("tcp"),
                "state": _choice(*_STATES),
            },
        ),
        "connections_total": _COUNT,
        "truncated": _BOOL,
        "pod_uid": _TEXT,  # the controller's, never the sensor's
    },
    ("pod", "text"): {"text": _TEXT, "stream": _choice("stdout", "stderr")},
    # The pod sensor's own words about itself: text of the observed pod, never its state.
    ("pod", "sensor_report"): {"status": _TEXT, "reason": _TEXT},
    ("sensors", "limit_exceeded"): {
        "sensor": _TEXT,
        "dropped_rate": _COUNT,
        "dropped_sensor_bytes": _COUNT,
        "dropped_session_bytes": _COUNT,
        "dropped_sources": _COUNT,
        "dropped_total": _COUNT,
        "window_seconds": _COUNT,
    },
}

# The source of the detectors' verdicts, which only their runner's capability writes
# (``hunt.detector_records``): no sensor and no controller has it, so nothing of it comes here.
_DETECTORS = "detectors"

REGISTERED_PAIRS: Mapping[tuple[str, str], frozenset[str]] = {
    **{pair: frozenset(spec) for pair, spec in _PAIRS.items()},
    (_DETECTORS, "verdict"): frozenset(  # ``DetectorVerdict.to_dict``
        {
            *("v", "detector", "version", "outcome", "rule", "pattern_id", "evidence_refs"),
            *("coverage", "gaps", "coverage_scope", "profile_sha256"),
        }
    ),
}

_LABEL_EDGE = frozenset("abcdefghijklmnopqrstuvwxyz0123456789")
_LABEL_INNER = _LABEL_EDGE | {"-"}


def _is_label(text: str) -> bool:
    """An RFC 1123 label (a Kubernetes namespace name), checked without a regular expression."""
    return (
        0 < len(text) <= 63
        and text[0] in _LABEL_EDGE
        and text[-1] in _LABEL_EDGE
        and all(c in _LABEL_INNER for c in text)
    )


@dataclass(frozen=True)
class Normalized:
    """The bounded event, the same data for memory-only use, and what was cut."""

    event: dict[str, object]
    raw_view: dict[str, object]
    limits_hit: tuple[str, ...]


def _size(value: object) -> int:
    return len(json.dumps(value, separators=(",", ":"), allow_nan=False))


def _segment(key: str, fingerprint: Callable[[str], str]) -> str:
    """A key as ASCII without quotes or backslashes, cut to 32 characters.

    A key that was cut or changed, or that holds ``?`` or ``~``, ends in ``~`` and the first 8 hex
    digits of its keyed fingerprint (never an unkeyed hash, which anyone could test a guess
    against): an unchanged key never has them, so no literal key renders like a cut one. What is
    left of a cut key can still be part of a secret, so the redactor hides it.
    """
    cut = key[:_SEGMENT]
    clean = "".join(
        c if c.isascii() and c.isprintable() and c not in "'\"?~" + chr(92) else "?" for c in cut
    )
    if clean != key:
        clean += "~" + fingerprint(key)[-16:-8]
    return clean


def _render(path: Any, fingerprint: Callable[[str], str]) -> str:
    parts: list[str] = []
    while path is not None:
        parent, segment = path
        if parent is None:
            parts.append(segment)  # the root name is ours: "fields" or "payload"
        else:
            parts.append(
                f"[{segment}]"
                if isinstance(segment, int)
                else f"['{_segment(segment, fingerprint)}']"
            )
        path = parent
    return "".join(reversed(parts))[:_MAX_PATH]


class _State:
    def __init__(
        self,
        fingerprint: Callable[[str], str],
        limits: Limits,
        budget: int,
        spec: dict[str, _Kind] | None,
    ) -> None:
        self.fingerprint = fingerprint
        self.spec = spec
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
            note = f"{kind}: {_render(path, self.fingerprint)}"[:_MAX_NOTE]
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


def _node(state: _State, path: tuple[object, ...] | None) -> bool:
    if state.nodes >= state.node_cap:  # a node that is not stored is not counted
        state.overflow("nodes", path)
        return False
    state.nodes += 1
    return True


def _typed(state: _State, kind: _Kind, value: object, path: tuple[object, ...]) -> object:
    """A field of a registered pair, decided on the original value and its exact type."""
    vtype = type(value)
    if kind is _FLAG:
        if vtype is bool:
            if value:
                state.note("argv_truncated", (path[0], "argv"))
            return _value(state, value, path, 2)
        state.note("wrong_type", path)
        return _value(state, None, path, 2)
    if kind.name in ("bool", "seconds", "records"):
        return _strict(state, kind, value, path)
    if vtype is str:
        text: str = value  # type: ignore[assignment]
        if (kind.name == "choice" and len(text) <= kind.high and text in kind.choices) or (
            kind.name == "namespace" and _is_label(text)
        ):
            return _scalar(state, text, _size(text), path) if _node(state, path) else _OVER
        return _value(state, text, path, 2)  # untrusted text
    if vtype is int and kind.name == "int":
        if kind.low <= value <= kind.high:  # type: ignore[operator]
            return _value(state, value, path, 2)
        state.note("out_of_range", path)
        return _value(state, None, path, 2)
    if vtype is list and kind is _TEXTS:
        if not _node(state, path):
            return _OVER
        return _sequence(state, value, path, 2, texts=True)  # type: ignore[arg-type]
    if _is_json(value):
        state.note("wrong_type", path)
        return _value(state, None, path, 2)
    return _value(state, value, path, 2)  # None, or a type that is noted and never touched


def _strict(state: _State, kind: _Kind, value: object, path: tuple[object, ...]) -> object:
    """A flag, a time or a list of records: that exact JSON type, or ``None`` with a note."""
    vtype = type(value)
    if kind.name == "records" and vtype is list:
        return _records(state, kind, value, path)  # type: ignore[arg-type]
    if kind.name == "bool" and vtype is bool:
        return _value(state, value, path, 2)
    if kind.name == "seconds" and (vtype is int or vtype is float):
        if vtype is float and not math.isfinite(value):  # type: ignore[arg-type]
            return _value(state, value, path, 2)  # noted as non-finite
        if kind.low <= value <= kind.high:  # type: ignore[operator]
            return _value(state, value, path, 2)
        state.note("out_of_range", path)
        return _value(state, None, path, 2)
    if vtype is str or _is_json(value):
        state.note("wrong_type", path)
        value = None
    return _value(state, value, path, 2)  # None, or a type that is noted and never touched


def _records(state: _State, kind: _Kind, value: list[object], path: tuple[object, ...]) -> object:
    """A list of records, each with the closed, typed fields of ``kind``."""
    if not _node(state, path) or not state.charge(2, path):
        return _OVER
    out: list[object] = []
    raw: list[object] = []
    for index, item in enumerate(value):
        if index >= kind.high:
            state.note("items", path)
            break
        if not state.charge(1, path):
            break
        child = _one_record(state, kind.fields or {}, item, (path, index))
        if child is _OVER:
            break
        out.append(child[0])  # type: ignore[index]
        raw.append(child[1])  # type: ignore[index]
        if state.field_over:  # this record was cut: it is the last one
            break
    return out, raw


def _one_record(
    state: _State, spec: Mapping[str, _Kind], item: object, path: tuple[object, ...]
) -> object:
    if type(item) is not dict:
        if type(item) is str or _is_json(item):
            state.note("wrong_type", path)
            item = None
        return _value(state, item, path, 3)
    if not _node(state, path) or not state.charge(2, path):
        return _OVER
    out: dict[str, object] = {}
    raw: dict[str, object] = {}
    entries = list(islice(item.items(), 2 * len(spec) + 1))
    for seen, (key, entry) in enumerate(entries):
        if seen == 2 * len(spec):  # far more keys than a record has
            state.note("items", path)
            break
        if type(key) is not str:
            state.note("non_str_key", path)
            continue
        kind = spec.get(key) if len(key) <= _KEY_MAX else None
        if kind is None:
            state.note("unknown_field", (path, key))
            continue
        if not state.charge(_size(key) + 2, path):
            break
        child = _typed(state, kind, entry, (path, key))
        if child is _OVER:
            break
        out[key], raw[key] = child  # type: ignore[misc]
    return out, raw


def _omit(state: _State, kind: str, path: tuple[object, ...] | None) -> object:
    state.note(kind, path)
    return _scalar(state, None, 4, path)


def _record(
    state: _State,
    text: str,
    length: int,
    path: tuple[object, ...] | None,
    *,
    secret: bool = False,
) -> object:
    """The untrusted-text record of ``text`` up to the cap, cut to fit the field's ceiling.

    The cut keeps the start of the text, marks ``truncated`` and fingerprints what was kept.
    Only ``room + 1`` characters are read and measured: each escapes to at least one byte, so a
    longer prefix cannot fit. The value is dropped only when not even an empty record fits.

    With ``secret`` the record is only measured and charged, never kept: the value stored is
    ``None``, there is no ``text_truncated`` note, and the fingerprint is not taken of the text.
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
    if truncated and not secret:
        state.note("text_truncated", path)
    record = {
        "untrusted": True,
        "quoted": kept,
        "truncated": truncated,
        "length": length,
        "fingerprint": state.fingerprint("" if secret else kept),
    }
    if not state.charge(_size(record), path):
        return _OVER
    if secret:
        return None, None
    return record, kept


def _secret(state: _State, value: SecretStr, path: tuple[object, ...] | None) -> object:
    """An exact pydantic ``SecretStr``: rejected with a note, charged as the text it holds.

    Its field becomes ``None``, but it costs the event budget what a text of the same characters
    would (design 6.2: its length counts toward the cap), so an oversized secret runs out of room
    the way that text would. Only ``get_secret_value`` runs, on the exact type; nothing of the
    secret, not even its length, is stored or noted.
    """
    state.note("unsupported_type", path)
    held = value.get_secret_value()
    if type(held) is not str:
        return _scalar(state, None, 4, path)
    return _record(state, held, len(held), path, secret=True)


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
    if not _node(state, path):
        return _OVER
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
    if kind is SecretStr:
        return _secret(state, value, path)  # type: ignore[arg-type]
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


def _takes(kind: _Kind, itype: type) -> bool:
    """Whether a field of ``kind`` keeps a container of type ``itype``."""
    return kind is _TEXTS or (kind.name == "records" and itype is list)


def _reserves(
    head: list[tuple[object, object]],
    share: int,
    node_share: int,
    limits: Limits,
    spec: dict[str, _Kind] | None,
) -> tuple[list[int], list[int]]:
    """What each top-level field needs of the event and node budgets, at most a fair share.

    Only the exact type of each key and value and the length of an exact ``str``, ``dict`` or
    ``list`` are read.
    """
    sizes: list[int] = []
    nodes: list[int] = []
    for key, item in head:
        itype = type(item)
        if type(key) is not str or len(key) > _KEY_MAX or (spec is not None and key not in spec):
            size, node = 0, 1  # skipped with a note: only its slot is counted
        elif (itype is dict or itype is list) and spec is not None and not _takes(spec[key], itype):
            size, node = _size(key) + 2 + 4, 2  # the wrong type: it becomes None
        elif itype is dict or itype is list:
            empty = len(item) == 0  # type: ignore[arg-type]
            size, node = (_size(key) + 2 + 2, 2) if empty else (share, node_share)
        else:
            demand = _demand(item, limits.text)
            if spec is not None:
                demand = max(demand, 4)  # a typed scalar out of range or type becomes None
            size, node = _size(key) + 2 + demand, 2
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
        head, (state.budget - state.size) // count, limits.nodes // count, limits, state.spec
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
        kind = None if state.spec is None else state.spec.get(key)
        if state.spec is not None and kind is None:
            state.note("unknown_field", (path, key))
            continue
        before = state.size
        if not state.charge(_size(key) + 2, path):
            continue
        place = (path, key)
        child = _value(state, item, place, 2) if kind is None else _typed(state, kind, item, place)
        if child is _OVER:
            state.size = before  # the field is dropped: give back its key too
            continue
        out[key], raw[key] = child  # type: ignore[misc]
    return out, raw


def _sequence(
    state: _State,
    value: list[object],
    path: tuple[object, ...] | None,
    depth: int,
    *,
    texts: bool = False,
) -> object:
    """A list; with ``texts`` (a text list of a registered pair) other values become ``None``."""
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
        if texts and item is not None and type(item) is not str and _is_json(item):
            state.note("wrong_type", (path, index))
            item = None
        child = _value(state, item, (path, index), depth + 1)
        if child is _OVER:
            break
        out.append(child[0])  # type: ignore[index]
        raw.append(child[1])  # type: ignore[index]
    return out, raw


def _is_json(value: object) -> bool:
    """An exact JSON container, number or boolean; compared by identity, so no metaclass runs."""
    kind = type(value)
    return kind is dict or kind is list or kind is int or kind is float or kind is bool


def normalize(
    source: str,
    type: str,
    payload: object,
    *,
    fingerprint: Callable[[str], str],
    limits: Limits = Limits(),
    observed_at: object = None,
) -> Normalized:
    """Normalize ``payload`` in one pass; the original is read, never modified or stored.

    ``observed_at`` is the sensor's time stamp, kept as untrusted text when it is an exact ``str``.
    """
    if _type_of(source) is not str or _type_of(type) is not str:
        raise TypeError("source and type must be text")
    if not 1 <= len(source) <= _MAX_SOURCE:
        raise ValueError(f"source must have 1 to {_MAX_SOURCE} characters")
    if source.startswith(_DETECTORS):
        raise ValueError(f"the source {_DETECTORS} is reserved: nobody observes it")
    if not 1 <= len(type) <= _MAX_TYPE:
        raise ValueError(f"type must have 1 to {_MAX_TYPE} characters")
    head: dict[str, object] = {"v": 1, "source": source, "type": type}
    raw_head = dict(head)
    stamp_cut = False
    if _type_of(observed_at) is str:
        stamp: str = observed_at  # type: ignore[assignment]
        kept = stamp[:_OBSERVED_MAX]
        stamp_cut = len(stamp) > len(kept)
        raw_head["observed_at"] = kept
        head["observed_at"] = {
            "untrusted": True,
            "quoted": kept,
            "truncated": stamp_cut,
            "length": len(stamp),
            "fingerprint": fingerprint(kept),
        }
    envelope = _size({**head, "fields": {}, "signals": [], "limits_hit": []})
    spec = _PAIRS.get((source, type))
    state = _State(fingerprint, limits, limits.event - envelope - _NOTES_RESERVE, spec)
    if observed_at is not None and "observed_at" not in head:
        state.note("unsupported_type", (None, "observed_at"))
    if stamp_cut:
        state.note("text_truncated", (None, "observed_at"))
    root: tuple[object, ...] = (None, "fields")
    fields: object = {}
    raw_fields: object = {}
    if _type_of(payload) is dict:
        fields, raw_fields = _fields(state, payload, root)  # type: ignore[arg-type, misc]
    else:
        state.note("unsupported_type", (None, "payload"))
    hit = tuple(state.notes)
    event: dict[str, object] = {
        **head,
        "fields": fields,
        "signals": [],
        "limits_hit": list(hit),
    }
    raw_view: dict[str, object] = {**raw_head, "fields": raw_fields}
    return Normalized(event=event, raw_view=raw_view, limits_hit=hit)
