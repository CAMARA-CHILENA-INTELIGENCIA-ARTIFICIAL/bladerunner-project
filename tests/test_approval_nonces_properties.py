# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Property: a (session, nonce) pair is consumed at most once, whatever the order."""

from __future__ import annotations

import tempfile
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from bladerunner.approval.nonces import NonceStore

sessions = st.sampled_from(["hs-0000000000000000", "hs-1111111111111111", "hs-abcdefabcdefabcd"])
nonce_values = st.sampled_from(["0" * 32, "f" * 32, "0123456789abcdef" * 2])


@settings(deadline=None, max_examples=50)
@given(st.lists(st.tuples(sessions, nonce_values), max_size=30))
def test_each_pair_is_true_at_most_once_and_first_time_is_true(
    sequence: list[tuple[str, str]],
) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        store = NonceStore(Path(tmp))
        seen: set[tuple[str, str]] = set()
        for pair in sequence:
            assert store.consume(*pair) is (pair not in seen)
            seen.add(pair)
