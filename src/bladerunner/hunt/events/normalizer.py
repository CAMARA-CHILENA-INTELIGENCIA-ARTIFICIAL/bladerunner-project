# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""One-pass normalizer: a sensor's raw payload becomes bounded, JSON-typed data.

The payload comes from the observed agent, so nothing in it is trusted. The normalizer reads
it once, measuring and copying together, and stores only the copy. It accepts the exact JSON
types (``dict``, ``list``, ``str``, ``int``, finite ``float``, ``bool``, ``None``); any other
value, including subclasses and custom mappings, is replaced by a note and never walked, and
its siblings are kept. Text over the cap keeps its start and a keyed fingerprint of what was
read. The result has not been through the redactor: ``raw_view`` is for memory only.
"""

from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import dataclass

_MAX_NOTES = 64
_MAX_PATH = 96
_MAX_INT_BITS = 64
_NODE_COST = 8
_KEY_MARK = "PRIVATE KEY"
_type_of = type  # normalize() has a parameter named ``type``


@dataclass(frozen=True)
class Limits:
    """Hard caps of one normalization."""

    text: int = 64 * 1024
    event: int = 256 * 1024
    nodes: int = 10_000
    depth: int = 16
    items: int = 1024


@dataclass(frozen=True)
class Normalized:
    """The bounded event, the same data for memory-only use, and what was cut."""

    event: dict[str, object]
    raw_view: dict[str, object]
    limits_hit: tuple[str, ...]


class _State:
    def __init__(self, fingerprint: Callable[[str], str], limits: Limits) -> None:
        self.fingerprint = fingerprint
        self.limits = limits
        self.notes: list[str] = []
        self.nodes = 0
        self.size = 0
        self.halted = False

    def note(self, path: str, reason: str) -> None:
        if len(self.notes) < _MAX_NOTES:
            self.notes.append(f"{path[:_MAX_PATH]}: {reason}")
        elif len(self.notes) == _MAX_NOTES:
            self.notes.append("limits_hit: further notes omitted")

    def halt(self, path: str, reason: str) -> str:
        if not self.halted:
            self.halted = True
            self.note(path, reason)
        return f"[omitted: {reason}]"

    def omit(self, path: str, reason: str) -> str:
        self.note(path, reason)
        return f"[omitted: {reason}]"


def _text(state: _State, text: str, length: int) -> object:
    """A kept string, or the record of a cut one (``length`` is the original length)."""
    cap = state.limits.text
    if length <= cap:
        return text
    kept = text[:cap]
    return {
        "untrusted": True,
        "quoted": kept,
        "truncated": True,
        "length": length,
        "fingerprint": state.fingerprint(kept),
    }


def _string(state: _State, path: str, text: str) -> object:
    state.size += min(len(text), state.limits.text)
    if len(text) > state.limits.text:
        state.note(path, f"text over {state.limits.text} characters, truncated")
    return _text(state, text, len(text))


def _joined_key(state: _State, path: str, items: list[object]) -> object | None:
    """Join a list of lines holding a private key, so the redactor sees it as one text."""
    first = items[0] if items else None
    if not isinstance(first, str) or "BEGIN" not in first or _KEY_MARK not in first:
        return None
    head = items[: state.limits.items]
    lines = [line for line in head if type(line) is str]
    if len(lines) != len(head):
        return None
    cap = state.limits.text
    length = sum(len(line) for line in lines) + len(lines) - 1
    pieces: list[str] = []
    room = cap
    for line in lines:
        if room <= 0:
            break
        piece = line[:room]
        pieces.append(piece)
        room -= len(piece) + 1
    joined = "\n".join(pieces)[:cap]
    state.size += len(joined)
    if len(items) > len(head):
        state.note(path, f"more than {state.limits.items} items, cut")
    if length > cap:
        state.note(path, f"text over {cap} characters, truncated")
    return _text(state, joined, length) if length > cap else joined


def _value(state: _State, value: object, path: str, depth: int) -> object:
    state.nodes += 1
    state.size += _NODE_COST
    limits = state.limits
    if state.nodes > limits.nodes:
        return state.halt(path, f"more than {limits.nodes} nodes")
    if state.size > limits.event:
        return state.halt(path, f"event over {limits.event} bytes")
    kind = type(value)
    if value is None or kind is bool:
        return value
    if kind is int:
        if value.bit_length() > _MAX_INT_BITS:  # type: ignore[attr-defined]
            return state.omit(path, f"integer over {_MAX_INT_BITS} bits")
        return value
    if kind is float:
        if not math.isfinite(value):  # type: ignore[arg-type]
            return state.omit(path, "non-finite number")
        return value
    if kind is str:
        return _string(state, path, value)  # type: ignore[arg-type]
    if kind is dict or kind is list:
        if depth > limits.depth:
            return state.omit(path, f"depth over {limits.depth}")
        if kind is dict:
            return _mapping(state, value, path, depth)  # type: ignore[arg-type]
        return _sequence(state, value, path, depth)  # type: ignore[arg-type]
    return state.omit(path, f"unsupported type {kind.__name__}")


def _mapping(
    state: _State, value: dict[object, object], path: str, depth: int
) -> dict[str, object]:
    out: dict[str, object] = {}
    count = 0
    for key, item in list(value.items()):
        if state.halted:
            break
        if type(key) is not str:
            state.note(path, f"key of type {type(key).__name__} dropped")
            continue
        if count >= state.limits.items:
            state.note(path, f"more than {state.limits.items} items, cut")
            break
        if len(key) > state.limits.text:
            state.note(path, "key too long, dropped")
            continue
        count += 1
        state.size += len(key)
        out[key] = _value(state, item, f"{path}.{key[:32]}", depth + 1)
    return out


def _sequence(state: _State, value: list[object], path: str, depth: int) -> object:
    joined = _joined_key(state, path, value)
    if joined is not None:
        return joined
    out: list[object] = []
    for index, item in enumerate(value):
        if state.halted:
            break
        if index >= state.limits.items:
            state.note(path, f"more than {state.limits.items} items, cut")
            break
        out.append(_value(state, item, f"{path}[{index}]", depth + 1))
    return out


def _copy(node: object) -> object:
    """Deep copy of data that is already JSON-typed and depth-bounded."""
    if type(node) is dict:
        return {key: _copy(item) for key, item in node.items()}  # type: ignore[attr-defined]
    if type(node) is list:
        return [_copy(item) for item in node]  # type: ignore[attr-defined]
    return node


def normalize(
    source: str,
    type: str,
    payload: object,
    *,
    fingerprint: Callable[[str], str],
    limits: Limits = Limits(),
) -> Normalized:
    """Normalize ``payload`` in one pass; the original is read, never modified or stored."""
    if not isinstance(source, str) or not isinstance(type, str):
        raise TypeError("source and type must be text")
    state = _State(fingerprint, limits)
    fields: dict[str, object]
    if _type_of(payload) is dict:
        fields = _mapping(state, payload, "fields", 1)  # type: ignore[arg-type]
    else:
        state.note("payload", f"unsupported type {_type_of(payload).__name__}, fields left empty")
        fields = {}
    hit = tuple(state.notes)
    event: dict[str, object] = {
        "v": 1,
        "source": source,
        "type": type,
        "fields": fields,
        "signals": [],
        "limits_hit": list(hit),
    }
    raw_view: dict[str, object] = {"v": 1, "source": source, "type": type, "fields": _copy(fields)}
    return Normalized(event=event, raw_view=raw_view, limits_hit=hit)
