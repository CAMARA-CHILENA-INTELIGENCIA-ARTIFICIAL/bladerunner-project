# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Property tests: canonical form is stable under a parse and re-encode round trip."""

from __future__ import annotations

import json

from hypothesis import given
from hypothesis import strategies as st

from bladerunner.approval.canonical import MAX_SAFE_INT, canonical

_text = st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=20)
_keys = st.text(alphabet=st.characters(min_codepoint=0, max_codepoint=127), max_size=10)
_ints = st.integers(min_value=-MAX_SAFE_INT, max_value=MAX_SAFE_INT)
_scalars = st.none() | st.booleans() | _ints | _text
_values = st.recursive(
    _scalars,
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(_keys, inner, max_size=4),
    max_leaves=20,
)


@given(_values)
def test_canonical_is_idempotent(value: object) -> None:
    once = canonical(value)
    assert canonical(json.loads(once)) == once


@given(_values)
def test_canonical_output_is_valid_json_equal_to_input(value: object) -> None:
    assert json.loads(canonical(value)) == value
