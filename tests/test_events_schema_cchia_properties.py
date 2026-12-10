# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Properties of the pattern, format and uniqueItems checks over hostile strings."""

from __future__ import annotations

import re
from datetime import timedelta, timezone

from hypothesis import given
from hypothesis import strategies as st

from bladerunner.hunt.events import schema as s

ID = {"type": "string", "pattern": "^CCHIA-[A-F0-9]{12}$"}
STAMP = {"type": "string", "format": "date-time"}


@given(st.text(max_size=40))
def test_the_id_pattern_agrees_with_a_full_ascii_match(text: str) -> None:
    expected = re.fullmatch(r"CCHIA-[A-F0-9]{12}", text, re.ASCII) is not None
    assert (s.validate(text, ID) == []) is expected


@given(st.from_regex(r"\ACCHIA-[A-F0-9]{12}\Z"))
def test_every_well_formed_id_passes(text: str) -> None:
    assert s.validate(text, ID) == []


@given(st.text(max_size=60))
def test_date_time_never_raises_and_accepts_only_rfc_3339_shapes(text: str) -> None:
    errors = s.validate(text, STAMP)
    if not errors:
        assert re.fullmatch(
            r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})", text, re.ASCII
        )


ZONES = st.sampled_from(
    [timezone.utc, timezone(timedelta(hours=-3)), timezone(timedelta(hours=5, minutes=30))]
)


@given(st.datetimes(timezones=ZONES))
def test_every_aware_datetime_in_iso_form_passes(moment: object) -> None:
    text = moment.isoformat(timespec="seconds")  # type: ignore[attr-defined]
    assert s.validate(text, STAMP) == []


@given(
    st.lists(
        st.recursive(
            st.none() | st.booleans() | st.integers() | st.text(max_size=3),
            lambda inner: st.lists(inner, max_size=3),
            max_leaves=6,
        ),
        max_size=6,
    )
)
def test_unique_items_agrees_with_pairwise_json_equality(items: list[object]) -> None:
    def same(a: object, b: object) -> bool:
        if type(a) is bool or type(b) is bool:
            return type(a) is type(b) and a == b
        if isinstance(a, list) and isinstance(b, list):
            return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
        return type(a) is type(b) and a == b

    duplicated = any(same(a, b) for i, a in enumerate(items) for b in items[i + 1 :])
    errors = s.validate(items, {"type": "array", "uniqueItems": True})
    assert bool(errors) is duplicated
