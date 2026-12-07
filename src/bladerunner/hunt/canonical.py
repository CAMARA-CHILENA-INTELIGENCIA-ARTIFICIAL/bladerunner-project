# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Strict canonical JSON: the RFC 8785 subset used to sign approvals.

Only exact ``dict``, ``list``, ``str``, ``int``, ``bool`` and ``None`` are accepted.
Integers stay within the range every JSON implementation reads exactly, object keys
are ASCII (so sorting by code point equals sorting by UTF-16 unit), and floats are
refused, so two honest encoders cannot disagree on a byte. Anything else raises
``CanonicalError``: a signature is never made over a value we could not pin down.
"""

from __future__ import annotations

import json
from typing import cast

MAX_SAFE_INT = 2**53 - 1
_MAX_DEPTH = 32
MAX_NODES = 100_000  # counted per visit, so a shared sub-list repeated many times still adds up


class CanonicalError(ValueError):
    """The value is outside the canonical subset."""


def _check_str(text: str, what: str) -> None:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise CanonicalError(f"{what} holds a lone surrogate") from None


def _check(value: object, depth: int, seen: list[int]) -> None:
    if depth > _MAX_DEPTH:
        raise CanonicalError("value is nested too deeply")
    seen[0] += 1
    if seen[0] > MAX_NODES:
        raise CanonicalError("value has too many nodes")
    kind = type(value)
    if value is None or kind is bool:
        return
    if kind is int:
        if not -MAX_SAFE_INT <= cast(int, value) <= MAX_SAFE_INT:
            raise CanonicalError("integer outside the safe range")
    elif kind is str:
        _check_str(cast(str, value), "string")
    elif kind is list:
        for item in cast(list[object], value):
            _check(item, depth + 1, seen)
    elif kind is dict:
        for key, item in cast(dict[object, object], value).items():
            if type(key) is not str:
                raise CanonicalError("object key is not an exact str")
            if not cast(str, key).isascii():
                raise CanonicalError("object key is not ASCII")
            _check(item, depth + 1, seen)
    else:
        raise CanonicalError(f"type {kind.__name__[:40]} is not allowed")


def canonical(value: object) -> bytes:
    """Return the canonical UTF-8 encoding of ``value``, or raise ``CanonicalError``."""
    _check(value, 0, [0])
    text = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    return text.encode("utf-8")
