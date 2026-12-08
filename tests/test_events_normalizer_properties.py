# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Property test: whatever goes in, JSON under the limits comes out and the input is untouched."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from bladerunner.hunt.events.normalizer import Limits, normalize

LIMITS = Limits(text=64, event=24_000, nodes=60, depth=5, items=8)


class _Str(str):
    pass


class _Odd:
    def __repr__(self) -> str:
        return "Odd()"


_leaf = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(10**30), max_value=10**30),
    st.floats(allow_nan=True, allow_infinity=True),
    st.text(max_size=200),
    st.binary(max_size=20),
    st.builds(_Str, st.text(max_size=20)),
    st.just(_Odd()),
    st.just(type("N" * 5000, (), {"__repr__": lambda self: "N"})()),
)
_keys = st.one_of(st.text(max_size=10), st.integers(), st.builds(_Str, st.text(max_size=5)))
_values = st.recursive(
    _leaf,
    lambda children: st.one_of(
        st.lists(children, max_size=12),
        st.tuples(children, children),
        st.dictionaries(_keys, children, max_size=12),
    ),
    max_leaves=60,
)


def _fp(text: str) -> str:
    digest = hmac.new(b"k", text.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()
    return f"secret:hmac-sha256:{digest[:16]}"


def _depth(node: object) -> int:
    if (
        isinstance(node, dict)
        and node.get("untrusted") is True
        and isinstance(node.get("quoted"), str)
    ):
        return 0  # an untrusted-text record counts as a leaf
    if isinstance(node, dict):
        return 1 + max((_depth(v) for v in node.values()), default=0)
    if isinstance(node, list):
        return 1 + max((_depth(v) for v in node), default=0)
    return 0


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(payload=st.dictionaries(st.text(max_size=10), _values, max_size=10))
def test_output_is_bounded_json_and_input_untouched(payload: dict[str, object]) -> None:
    before = copy.deepcopy(payload)
    result = normalize("s", "text", payload, fingerprint=_fp, limits=LIMITS)
    assert repr(payload) == repr(before)
    for view in (result.event, result.raw_view):
        text = json.dumps(view, allow_nan=False)
        assert json.loads(text) == view
    assert _depth(result.event["fields"]) <= LIMITS.depth
    assert len(json.dumps(result.event, separators=(",", ":"))) <= LIMITS.event
    assert all(len(note) <= 256 for note in result.limits_hit)
    assert result.event["limits_hit"] == list(result.limits_hit)


@settings(max_examples=25, deadline=None)
@given(width=st.integers(min_value=0, max_value=3000))
def test_wide_dicts_of_odd_keys_stay_within_the_caps(width: int) -> None:
    payload: dict[object, object] = {i: 0 for i in range(width)}
    result = normalize("s", "text", payload, fingerprint=_fp, limits=LIMITS)
    assert len(json.dumps(result.event, separators=(",", ":"))) <= LIMITS.event


_hostile = st.one_of(
    st.text(max_size=70_000),
    st.lists(st.text(max_size=600), max_size=1500),
    st.dictionaries(st.text(min_size=1, max_size=255), st.integers(), max_size=1100),
)


@settings(
    max_examples=15,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
@given(siblings=st.lists(_hostile, max_size=25))
def test_a_short_field_after_hostile_siblings_is_always_kept(siblings: list[object]) -> None:
    payload: dict[str, object] = {f"h{i}": value for i, value in enumerate(siblings)}
    payload["exe"] = "/bin/sh"
    payload["pid"] = 42
    result = normalize("s", "exec", payload, fingerprint=_fp)
    fields = result.event["fields"]
    assert fields["pid"] == 42  # type: ignore[index]
    assert fields["exe"]["quoted"] == "/bin/sh"  # type: ignore[index]
    assert len(json.dumps(result.event, sort_keys=True, separators=(",", ":"))) <= Limits().event
