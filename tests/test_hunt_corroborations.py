# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``corroborations_sha256``: the hash of a proposal's verdicts that the operator signs."""

from __future__ import annotations

import hashlib
from typing import Any

import pytest

from bladerunner.hunt.canonical import canonical
from bladerunner.hunt.corroborations import corroborations_sha256, signed_verdicts

ONE = {"detector": "egress_burst", "verdict": "suspicious", "evidence_refs": ["events/000001"]}
TWO = {"detector": "credential_use", "verdict": "malicious", "evidence_refs": []}


def test_the_hash_is_of_the_canonical_list_of_the_three_fields_in_order() -> None:
    expected = hashlib.sha256(canonical([ONE, TWO])).hexdigest()
    assert corroborations_sha256([ONE, TWO]) == expected
    assert corroborations_sha256([TWO, ONE]) != expected


def test_no_verdicts_hash_the_empty_list() -> None:
    assert corroborations_sha256([]) == hashlib.sha256(b"[]").hexdigest()


def test_declared_by_is_recorded_but_not_signed() -> None:
    declared = [{**ONE, "declared_by": "proposer"}, {**TWO, "declared_by": "proposer"}]
    assert corroborations_sha256(declared) == corroborations_sha256([ONE, TWO])
    assert signed_verdicts(declared) == [ONE, TWO]


def test_every_field_counts() -> None:
    base = corroborations_sha256([ONE])
    for change in (
        {"detector": "egress_burstx"},
        {"verdict": "benign"},
        {"evidence_refs": ["events/000002"]},
        {"evidence_refs": []},
    ):
        assert corroborations_sha256([{**ONE, **change}]) != base


@pytest.mark.parametrize(
    "verdicts",
    [
        None,
        "text",
        (ONE,),
        {"0": ONE},
        [None],
        [["egress_burst"]],
        [{"detector": "a", "verdict": "b"}],
        [{**ONE, "confidence": 1}],
        [{**ONE, "detector": 7}],
        [{**ONE, "verdict": None}],
        [{**ONE, "evidence_refs": "events/000001"}],
        [{**ONE, "evidence_refs": ("events/000001",)}],
        [{**ONE, "evidence_refs": [1]}],
        [{**ONE, "detector": "\ud800"}],
    ],
)
def test_anything_that_is_not_a_list_of_verdicts_is_refused(verdicts: Any) -> None:
    with pytest.raises(ValueError):
        corroborations_sha256(verdicts)
