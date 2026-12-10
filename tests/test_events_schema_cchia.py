# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The validator of hunt/events/schema.py, extended to read the CCHIA schemas fail-closed."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from bladerunner.hunt.events import schema as s

CCHIA_SCHEMAS = (
    Path(__file__).resolve().parents[1]
    / "vendor"
    / "cchia-security-skills"
    / "seguridad-ia-cchia"
    / "schemas"
)
NAMES = sorted(path.name for path in CCHIA_SCHEMAS.glob("*.schema.json"))
SHA = "a" * 64


def _schema(name: str) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((CCHIA_SCHEMAS / name).read_text(encoding="utf-8"))
    return loaded


def valid_assessment() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "assessment_id": "CCHIA-0123456789AB",
        "generated_at": "2026-12-10T13:40:34Z",
        "scope": {},
        "applicability": [],
        "summary": {"statuses": {}, "score": {}},
        "results": [],
        "collector_evidence": [],
        "findings": [],
        "target_integrity": {
            "mode": "read_only",
            "unchanged": True,
            "before_sha256": SHA,
            "after_sha256": SHA,
        },
        "limitations": [],
    }


def test_the_submodule_has_the_ten_cchia_schemas() -> None:
    assert len(NAMES) == 10


@pytest.mark.parametrize("name", NAMES)
def test_check_schema_accepts_every_cchia_schema(name: str) -> None:
    s.check_schema(_schema(name))


def test_the_valid_assessment_passes() -> None:
    assert s.validate(valid_assessment(), _schema("assessment.schema.json")) == []


@pytest.mark.parametrize(
    "field, value",
    [
        ("assessment_id", "CCHIA-0123456789ab"),
        ("assessment_id", "CCHIA-0123456789AB\n"),
        ("assessment_id", "x CCHIA-0123456789AB"),
        ("generated_at", "2026-12-10 13:40:34"),
        ("generated_at", "2026-13-10T13:40:34Z"),
        ("generated_at", "2026-12-10T13:40:34"),
        ("generated_at", "2026-12-10T13:40:34Z\n"),
    ],
)
def test_an_assessment_with_a_bad_id_or_date_is_rejected(field: str, value: str) -> None:
    bad = valid_assessment()
    bad[field] = value
    assert s.validate(bad, _schema("assessment.schema.json"))


@pytest.mark.parametrize("field", sorted(valid_assessment()))
def test_an_assessment_without_a_required_key_is_rejected(field: str) -> None:
    bad = valid_assessment()
    del bad[field]
    assert any(
        f"{field} is required" in e for e in s.validate(bad, _schema("assessment.schema.json"))
    )


def test_a_bad_hash_in_target_integrity_is_rejected() -> None:
    bad = valid_assessment()
    bad["target_integrity"]["after_sha256"] = "A" * 64
    assert s.validate(bad, _schema("assessment.schema.json"))


@pytest.mark.parametrize(
    "pattern",
    [
        "(?=a)",
        "(?!a)",
        "(?<=a)b",
        "(?P<x>a)",
        "(a)\\1",
        "(?i)a",
        "\\w+",
        "\\s",
        "\\bword",
        "a.b",
        "[[a]]",
        "[a&&b]",
        "a{",
        "\\Aa",
        "\\x41",
        "\\u0041",
        "a++",
        "a*?",
        "[]",
        "(",
        ")",
    ],
)
def test_a_pattern_outside_the_common_subset_fails_closed(pattern: str) -> None:
    with pytest.raises(s.SchemaError):
        s.check_schema({"type": "string", "pattern": pattern})


@pytest.mark.parametrize("fmt", ["email", "ipv4", "regex", "time", 3])
def test_an_unknown_format_fails_closed(fmt: object) -> None:
    with pytest.raises(s.SchemaError):
        s.check_schema({"type": "string", "format": fmt})


@pytest.mark.parametrize(
    "fmt, good, bad",
    [
        ("date-time", "2026-12-10T13:40:34.5+03:00", "2026-12-10T25:00:00Z"),
        ("date", "2026-02-28", "2026-02-30"),
        ("uri", "https://cchia.cl/a?b=c#d", "not a uri"),
    ],
)
def test_formats_are_checked(fmt: str, good: str, bad: str) -> None:
    node = {"type": "string", "format": fmt}
    assert s.validate(good, node) == []
    assert s.validate(bad, node)


def test_a_pattern_is_searched_not_matched() -> None:
    node = {"type": "string", "pattern": "[0-9]{3}"}
    assert s.validate("ab123cd", node) == []
    assert s.validate("ab12cd", node)


def test_a_pattern_is_not_run_over_an_overlong_string() -> None:
    node = {"type": "string", "pattern": "^a+$"}
    assert s.validate("a" * getattr(s, "MAX_PATTERN_INPUT", 0), node) == []
    assert s.validate("a" * (getattr(s, "MAX_PATTERN_INPUT", 0) + 1), node)


def test_unique_items_tells_types_apart() -> None:
    node = {"type": "array", "uniqueItems": True}
    assert s.validate([1, True, "1", [1], {"a": 1}], node) == []
    assert s.validate([1, 1.0], node)
    assert s.validate([{"a": [1]}, {"a": [1]}], node)
    assert s.validate([1, 1], {"type": "array", "uniqueItems": False}) == []


def test_unique_items_takes_a_boolean() -> None:
    with pytest.raises(s.SchemaError):
        s.check_schema({"uniqueItems": 1})


def test_all_of_applies_every_subschema() -> None:
    node = {"allOf": [{"type": "string"}, {"maxLength": 2}]}
    assert s.validate("ab", node) == []
    assert s.validate("abc", node)
    with pytest.raises(s.SchemaError):
        s.check_schema({"allOf": []})


def test_if_then_applies_then_only_when_if_holds() -> None:
    node = {
        "if": {"properties": {"case": {"const": "x"}}, "required": ["case"]},
        "then": {"properties": {"n": {"const": 1}}},
    }
    assert s.validate({"case": "x", "n": 1}, node) == []
    assert s.validate({"case": "x", "n": 2}, node)
    assert s.validate({"case": "y", "n": 2}, node) == []


def test_if_needs_then_and_else_is_refused() -> None:
    with pytest.raises(s.SchemaError):
        s.check_schema({"if": {}})
    with pytest.raises(s.SchemaError):
        s.check_schema({"then": {}})
    with pytest.raises(s.SchemaError):
        s.check_schema({"if": {}, "then": {}, "else": {}})


def test_additional_properties_can_be_a_schema() -> None:
    node = {"properties": {"a": {}}, "additionalProperties": {"type": "integer"}}
    assert s.validate({"a": "x", "b": 1}, node) == []
    assert s.validate({"a": "x", "b": "y"}, node)


def test_the_depth_limit_still_holds_through_the_new_keywords() -> None:
    node: dict[str, Any] = {"type": "string"}
    for _ in range(s.MAX_SCHEMA_DEPTH):
        node = {"allOf": [copy.deepcopy(node)]}
    with pytest.raises(s.SchemaError):
        s.check_schema(node)


def test_a_pattern_that_re_refuses_is_a_schema_error() -> None:
    with pytest.raises(s.SchemaError):
        s.check_schema({"pattern": "a{2,1}"})


def test_a_pattern_is_compiled_once_and_reused() -> None:
    node = {"type": "string", "pattern": "^z[0-9]$"}
    assert s.validate("z1", node) == [] and s.validate("z2", node) == []


def test_unique_items_on_values_json_never_gives_compares_by_identity() -> None:
    item = object()
    assert s.validate([item, item], {"uniqueItems": True})
    assert s.validate([object(), object()], {"uniqueItems": True}) == []


def test_unique_items_over_a_too_deep_item_is_an_error_not_a_crash() -> None:
    deep: list[object] = []
    for _ in range(5000):
        deep = [deep]
    assert s.validate([deep], {"type": "array", "uniqueItems": True})


def test_a_pattern_must_be_a_string() -> None:
    with pytest.raises(s.SchemaError):
        s.check_schema({"pattern": 3})
