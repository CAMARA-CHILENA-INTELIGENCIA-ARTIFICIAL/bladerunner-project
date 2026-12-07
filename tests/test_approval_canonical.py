# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Strict canonical JSON: the RFC 8785 subset used to sign approvals."""

from __future__ import annotations

import enum

import pytest

from bladerunner.approval.canonical import MAX_SAFE_INT, CanonicalError, canonical
from bladerunner.hunt.canonical import MAX_NODES


class _Color(enum.IntEnum):
    RED = 1


class _MyDict(dict):  # type: ignore[type-arg]
    pass


class _MyStr(str):
    __slots__ = ()


class _MyList(list):  # type: ignore[type-arg]
    pass


def test_max_safe_int_value() -> None:
    assert MAX_SAFE_INT == 2**53 - 1


def test_error_is_a_value_error() -> None:
    assert issubclass(CanonicalError, ValueError)


def test_keys_are_sorted_and_output_is_compact() -> None:
    assert canonical({"b": 1, "a": [1, 2], "c": None}) == b'{"a":[1,2],"b":1,"c":null}'


def test_nested_keys_are_sorted() -> None:
    assert canonical({"z": {"y": 1, "x": 2}}) == b'{"z":{"x":2,"y":1}}'


def test_scalars() -> None:
    assert canonical(None) == b"null"
    assert canonical("hi") == b'"hi"'
    assert canonical(-5) == b"-5"
    assert canonical([]) == b"[]"
    assert canonical({}) == b"{}"


def test_bool_is_true_not_one() -> None:
    assert canonical(True) == b"true"
    assert canonical(False) == b"false"
    assert canonical([True, 1]) == b"[true,1]"


@pytest.mark.parametrize("code", range(0x20))
def test_control_characters_are_escaped(code: int) -> None:
    out = canonical(chr(code))
    short = {8: b"\\b", 9: b"\\t", 10: b"\\n", 12: b"\\f", 13: b"\\r"}
    expected = short.get(code, b"\\u%04x" % code)
    assert out == b'"' + expected + b'"'


def test_quote_and_backslash_are_escaped() -> None:
    assert canonical('"\\') == b'"\\"\\\\"'


def test_line_separator_is_not_escaped() -> None:
    assert canonical("\u2028") == b'"' + "\u2028".encode() + b'"'


def test_non_ascii_is_raw_utf8() -> None:
    assert canonical("é") == b'"\xc3\xa9"'


def test_non_bmp_is_raw_utf8() -> None:
    assert canonical("\U0001f600") == b'"\xf0\x9f\x98\x80"'


def test_integer_bounds_are_inclusive() -> None:
    assert canonical(MAX_SAFE_INT) == b"9007199254740991"
    assert canonical(-MAX_SAFE_INT) == b"-9007199254740991"


@pytest.mark.parametrize("value", [2**53, -(2**53), 2**100])
def test_integers_out_of_range_are_rejected(value: int) -> None:
    with pytest.raises(CanonicalError):
        canonical(value)


@pytest.mark.parametrize(
    "value",
    [
        1.0,
        0.5,
        float("nan"),
        float("inf"),
        _Color.RED,
        "\ud800",
        ["\udfff"],
        {"\ud800": 1},
        (1, 2),
        b"x",
        bytearray(b"x"),
        {1, 2},
        object(),
        _MyDict(a=1),
        _MyStr("a"),
        _MyList([1]),
        {_MyStr("a"): 1},
        {"é": 1},
        {1: 1},
        {None: 1},
        {"a": 1.5},
        [[(1,)]],
    ],
)
def test_rejected_values(value: object) -> None:
    with pytest.raises(CanonicalError):
        canonical(value)


def test_error_message_does_not_echo_large_values() -> None:
    with pytest.raises(CanonicalError) as info:
        canonical({"é" * 5000: 1})
    assert len(str(info.value)) < 200


def test_depth_bomb_is_rejected() -> None:
    value: object = []
    for _ in range(5000):
        value = [value]
    with pytest.raises(CanonicalError):
        canonical(value)


def test_cycle_is_rejected() -> None:
    cyc: list[object] = []
    cyc.append(cyc)
    with pytest.raises(CanonicalError):
        canonical(cyc)


def test_output_is_bytes() -> None:
    assert isinstance(canonical({"a": "b"}), bytes)


def _nested(levels: int) -> object:
    value: object = []
    for _ in range(levels):
        value = [value]
    return value


def test_depth_cap_boundary() -> None:
    assert canonical(_nested(32)) == b"[" * 33 + b"]" * 33
    with pytest.raises(CanonicalError):
        canonical(_nested(33))


def test_nested_non_ascii_key_is_rejected() -> None:
    with pytest.raises(CanonicalError):
        canonical({"a": [{"b": {"é": 1}}]})


def test_dag_bomb_fails_fast() -> None:
    shared: list[object] = []
    for _ in range(40):  # 2**40 paths, 41 distinct lists
        shared = [shared, shared]
    with pytest.raises(CanonicalError):
        canonical(shared)


def test_node_cap_boundary() -> None:
    assert canonical([0] * (MAX_NODES - 1)).startswith(b"[0,")
    with pytest.raises(CanonicalError):
        canonical([0] * MAX_NODES)
