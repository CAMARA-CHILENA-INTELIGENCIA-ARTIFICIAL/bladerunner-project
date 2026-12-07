# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The minimal JSON Schema validator and the event and window schemas."""

from __future__ import annotations

import copy
import json
from importlib import resources
from typing import Any

import pytest

from bladerunner.hunt.events import schema as events_schema
from bladerunner.hunt.events.schema import (
    MAX_SCHEMA_DEPTH,
    SUPPORTED_KEYWORDS,
    SchemaError,
    check_schema,
    load_schema,
    validate,
)

SCHEMA_NAMES = ("event.v1", "window.v1")
SHA = "a" * 64


def _walk(node: object, found: set[str], *, names: bool = False) -> None:
    """Collect every schema keyword; keys of ``properties`` and ``$defs`` are names."""
    if isinstance(node, dict):
        for key, value in node.items():
            if not names:
                found.add(key)
            if key in ("properties", "$defs") and not names:
                for sub in value.values():
                    _walk(sub, found)
            elif key in ("const", "enum", "required"):
                continue
            else:
                _walk(value, found)
    elif isinstance(node, list):
        for item in node:
            _walk(item, found)


@pytest.mark.parametrize("name", SCHEMA_NAMES)
def test_schemas_use_only_supported_keywords(name: str) -> None:
    text = (
        resources.files("bladerunner.hunt.events")
        .joinpath(f"schemas/{name}.json")
        .read_text(encoding="utf-8")
    )
    found: set[str] = set()
    _walk(json.loads(text), found)
    assert found <= SUPPORTED_KEYWORDS, found - SUPPORTED_KEYWORDS
    check_schema(load_schema(name))


def test_supported_keywords_are_the_documented_set() -> None:
    assert {"type", "properties", "required", "additionalProperties", "maxLength", "maxItems"} <= (
        SUPPORTED_KEYWORDS
    )
    assert {"enum", "const", "minimum", "maximum", "$defs", "$ref", "$schema", "$id"} <= (
        SUPPORTED_KEYWORDS
    )
    assert "pattern" not in SUPPORTED_KEYWORDS
    assert "oneOf" not in SUPPORTED_KEYWORDS


@pytest.mark.parametrize("keyword", ["pattern", "oneOf", "format", "anyOf", "patternProperties"])
def test_unsupported_keyword_is_refused(keyword: str) -> None:
    with pytest.raises(SchemaError):
        check_schema({"type": "string", keyword: "x"})
    with pytest.raises(SchemaError):
        validate("x", {"type": "string", keyword: "x"})


def test_load_schema_unknown_name_and_traversal() -> None:
    for bad in ("nope", "../schema", "event.v1/../x", "", "event.v2"):
        with pytest.raises(SchemaError):
            load_schema(bad)


def test_load_schema_returns_independent_copies() -> None:
    first = load_schema("event.v1")
    first["title"] = "changed"  # type: ignore[index]
    assert load_schema("event.v1").get("title") != "changed"


@pytest.mark.parametrize(
    ("schema", "good", "bad"),
    [
        ({"type": "string"}, ["", "a"], [1, None, b"x", ["a"]]),
        ({"type": "integer"}, [0, -3], [True, 1.5, "1", None]),
        ({"type": "number"}, [1, 1.5], [True, "1", float("nan"), float("inf")]),
        ({"type": "boolean"}, [True, False], [0, 1, "true"]),
        ({"type": "null"}, [None], [0, "", False]),
        ({"type": "object"}, [{}, {"a": 1}], [[], "x", None]),
        ({"type": "array"}, [[], [1]], [{}, "x", (1,)]),
        ({"type": ["string", "null"]}, ["a", None], [1, {}]),
        ({"enum": ["a", 1]}, ["a", 1], ["b", True, 2]),
        ({"const": 1}, [1], [True, 2, "1"]),
        ({"const": True}, [True], [1, False]),
        ({"minimum": 2}, [2, 3, 2.5], [1, 1.99]),
        ({"maximum": 2}, [2, 1], [3, 2.01]),
        ({"maxLength": 3}, ["abc", ""], ["abcd"]),
        ({"minLength": 2}, ["ab"], ["a", ""]),
        ({"maxItems": 2}, [[], [1, 2]], [[1, 2, 3]]),
        ({"minItems": 1}, [[1]], [[]]),
        ({"type": "array", "items": {"type": "integer"}}, [[1, 2]], [[1, "a"]]),
    ],
)
def test_each_keyword_accepts_and_rejects(
    schema: dict[str, Any], good: list[object], bad: list[object]
) -> None:
    for value in good:
        assert validate(value, schema) == [], value
    for value in bad:
        assert validate(value, schema) != [], value


def test_minimum_and_maximum_ignore_non_numbers() -> None:
    assert validate("x", {"minimum": 2}) == []
    assert validate(True, {"minimum": 2, "maximum": 3}) == []


def test_max_length_counts_code_points() -> None:
    assert validate("😀" * 3, {"type": "string", "maxLength": 3}) == []
    assert validate("😀" * 4, {"type": "string", "maxLength": 3}) != []
    assert validate("é" * 2, {"type": "string", "maxLength": 4}) == []
    assert validate("é" * 3, {"type": "string", "maxLength": 4}) != []


def test_required_and_properties() -> None:
    schema = {
        "type": "object",
        "required": ["a"],
        "properties": {"a": {"type": "integer"}, "b": {"type": "string"}},
    }
    assert validate({"a": 1}, schema) == []
    assert validate({"a": 1, "b": "x", "extra": 1}, schema) == []
    errors = validate({"b": 1}, schema)
    assert any("a" in e and "required" in e for e in errors)
    assert any(e.startswith("$.b") for e in errors)


def test_additional_properties_false_rejects_extra_keys() -> None:
    schema = {
        "type": "object",
        "properties": {"a": {"type": "integer"}},
        "additionalProperties": False,
    }
    assert validate({"a": 1}, schema) == []
    errors = validate({"a": 1, "zzz": 2}, schema)
    assert errors and "zzz" in errors[0]
    assert validate({"zzz": 2}, {"additionalProperties": False}) != []


def test_additional_properties_only_false_or_true() -> None:
    assert validate({"x": 1}, {"additionalProperties": True}) == []
    with pytest.raises(SchemaError):
        validate({"x": 1}, {"additionalProperties": {"type": "string"}})


def test_non_string_keys_are_rejected() -> None:
    assert validate({1: "x"}, {"type": "object"}) != []


def test_subclasses_and_exotic_types_are_not_accepted() -> None:
    class D(dict):  # type: ignore[type-arg]
        pass

    class S(str):
        pass

    class I(int):
        pass

    assert validate(D(), {"type": "object"}) != []
    assert validate(S("x"), {"type": "string"}) != []
    assert validate(I(1), {"type": "integer"}) != []


def test_error_paths_and_cap() -> None:
    schema = {"type": "array", "items": {"type": "integer"}}
    errors = validate(["a"], schema)
    assert errors[0].startswith("$[0]")
    many = validate(["a"] * 1000, schema)
    assert 0 < len(many) <= events_schema.MAX_ERRORS


def test_local_ref() -> None:
    schema = {
        "$defs": {"id": {"type": "string", "maxLength": 3}},
        "type": "object",
        "properties": {"a": {"$ref": "#/$defs/id"}},
    }
    assert validate({"a": "abc"}, schema) == []
    assert validate({"a": "abcd"}, schema) != []


@pytest.mark.parametrize(
    "ref", ["#/$defs/missing", "http://x/y", "#/properties/a", "#", "other.json#/$defs/a"]
)
def test_bad_refs_are_refused(ref: str) -> None:
    schema = {"$defs": {"a": {"type": "string"}}, "properties": {"a": {"$ref": ref}}}
    with pytest.raises(SchemaError):
        validate({"a": "x"}, schema)


def test_ref_cycle_is_bounded() -> None:
    schema = {"$defs": {"a": {"$ref": "#/$defs/a"}}, "$ref": "#/$defs/a"}
    with pytest.raises(SchemaError):
        validate(1, schema)


def test_schema_depth_is_bounded() -> None:
    node: dict[str, Any] = {"type": "string"}
    for _ in range(MAX_SCHEMA_DEPTH + 2):
        node = {"type": "object", "properties": {"a": node}}
    with pytest.raises(SchemaError):
        check_schema(node)
    instance: Any = "x"
    for _ in range(MAX_SCHEMA_DEPTH + 2):
        instance = {"a": instance}
    with pytest.raises(SchemaError):
        validate(instance, node)


def test_schema_at_the_depth_limit_works() -> None:
    node: dict[str, Any] = {"type": "string"}
    instance: Any = "x"
    for _ in range(MAX_SCHEMA_DEPTH - 1):
        node = {"type": "object", "properties": {"a": node}}
        instance = {"a": instance}
    check_schema(node)
    assert validate(instance, node) == []


def test_malformed_schemas_are_refused() -> None:
    for bad in (
        {"type": "wat"},
        {"type": 1},
        {"properties": []},
        {"required": "a"},
        {"maxLength": -1},
        {"maxLength": True},
        {"enum": "a"},
        {"items": []},
        {"$defs": 1},
    ):
        with pytest.raises(SchemaError):
            check_schema(bad)


# --- event.v1 -------------------------------------------------------------------------------------

UNTRUSTED = {
    "untrusted": True,
    "quoted": "hello",
    "truncated": False,
    "length": 5,
    "fingerprint": SHA,
}


def _event() -> dict[str, Any]:
    return {
        "v": 1,
        "source": "session",
        "type": "exec",
        "fields": {"pid": 12},
        "signals": [],
        "limits_hit": [],
    }


def test_event_schema_accepts_the_envelope() -> None:
    schema = load_schema("event.v1")
    assert validate(_event(), schema) == []
    full = _event()
    full["observed_at"] = copy.deepcopy(UNTRUSTED)
    full["signals"] = [{"kind": "analyzer_directed_text", "ngram": "x", "position": 3}]
    full["limits_hit"] = ["fields.a: replaced"]
    assert validate(full, schema) == []


@pytest.mark.parametrize(
    "mutate",
    [
        lambda e: e.pop("v"),
        lambda e: e.pop("source"),
        lambda e: e.pop("type"),
        lambda e: e.pop("fields"),
        lambda e: e.pop("signals"),
        lambda e: e.pop("limits_hit"),
        lambda e: e.update(v=2),
        lambda e: e.update(extra=1),
        lambda e: e.update(source="s" * 100),
        lambda e: e.update(type=""),
        lambda e: e.update(fields=[]),
        lambda e: e.update(signals="x"),
        lambda e: e.update(signals=[{"kind": "k"}] * 65),
        lambda e: e.update(limits_hit=["x"] * 1025),
        lambda e: e.update(observed_at="2026-01-01T00:00:00Z"),
        lambda e: e.update(observed_at={**UNTRUSTED, "untrusted": False}),
    ],
)
def test_event_schema_rejects_bad_envelopes(mutate: Any) -> None:
    event = _event()
    mutate(event)
    assert validate(event, load_schema("event.v1")) != []


def test_untrusted_text_shape_is_strict() -> None:
    schema = load_schema("event.v1")
    base = _event()
    for patch in (
        {"extra": 1},
        {"quoted": "x" * 65537},
        {"length": -1},
        {"fingerprint": "a" * 63},
        {"truncated": "no"},
    ):
        event = copy.deepcopy(base)
        event["observed_at"] = {**UNTRUSTED, **patch}
        assert validate(event, schema) != [], patch
    event = copy.deepcopy(base)
    event["observed_at"] = {k: v for k, v in UNTRUSTED.items() if k != "quoted"}
    assert validate(event, schema) != []


# --- window.v1 ------------------------------------------------------------------------------------


def _window() -> dict[str, Any]:
    return {
        "v": 1,
        "session_id": "hs-0123456789abcdef",
        "window_id": "w-0",
        "from_seq": 1,
        "to_seq": 2,
        "from_accepted": 1,
        "to_accepted": 2,
        "events": [{"ref": "events/000001", "sha256": SHA, "source": "session", "type": "exec"}],
        "sources": ["session"],
        "signals": [],
        "sensors_unavailable": [],
        "limits_hit": [],
        "head_seq": 2,
        "head_sha256": SHA,
    }


def test_window_schema_accepts_a_window() -> None:
    assert validate(_window(), load_schema("window.v1")) == []


@pytest.mark.parametrize(
    "key",
    [
        "v",
        "session_id",
        "window_id",
        "from_seq",
        "to_seq",
        "from_accepted",
        "to_accepted",
        "events",
        "sources",
        "signals",
        "sensors_unavailable",
        "limits_hit",
        "head_seq",
        "head_sha256",
    ],
)
def test_window_schema_requires_every_field(key: str) -> None:
    window = _window()
    del window[key]
    assert validate(window, load_schema("window.v1")) != []


@pytest.mark.parametrize(
    "mutate",
    [
        lambda w: w.update(extra=1),
        lambda w: w.update(v=2),
        lambda w: w.update(session_id="hs-1"),
        lambda w: w.update(window_id="w-" + "9" * 40),
        lambda w: w.update(from_seq=-1),
        lambda w: w.update(from_seq=True),
        lambda w: w.update(head_sha256="a" * 65),
        lambda w: w.update(events=[{"ref": "events/000001"}]),
        lambda w: w["events"][0].update(extra=1),
        lambda w: w["events"][0].update(sha256="short"),
        lambda w: w.update(events=[w["events"][0]] * 1025),
        lambda w: w.update(sources=["s"] * 65),
        lambda w: w.update(sensors_unavailable=[1]),
        lambda w: w.update(signals=[{"kind": "k"}] * 1025),
    ],
)
def test_window_schema_rejects_bad_windows(mutate: Any) -> None:
    window = _window()
    mutate(window)
    assert validate(window, load_schema("window.v1")) != []


def test_schema_files_are_valid_json_with_a_dialect() -> None:
    for name in SCHEMA_NAMES:
        text = (
            resources.files("bladerunner.hunt.events")
            .joinpath(f"schemas/{name}.json")
            .read_text(encoding="utf-8")
        )
        data = json.loads(text)
        assert data["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert data["$id"].endswith(f"{name}.json")
        assert data["additionalProperties"] is False


def test_remaining_schema_refusals_and_edges() -> None:
    for bad in ({"minimum": "1"}, {"maximum": True}, {"title": 1}, {"$schema": 1}, {"enum": []}):
        with pytest.raises(SchemaError):
            check_schema(bad)
    with pytest.raises(SchemaError):
        validate(1, [])  # type: ignore[arg-type]
    with pytest.raises(SchemaError):
        check_schema([])


def test_non_finite_numbers_fail_range_keywords() -> None:
    assert validate(float("nan"), {"minimum": 0}) != []
    assert validate(float("inf"), {"maximum": 5}) != []
    assert validate(float("inf"), {}) == []


def test_error_cap_holds_for_objects_too() -> None:
    schema = {"type": "object", "additionalProperties": False}
    errors = validate({str(i): i for i in range(1000)}, schema)
    assert len(errors) == events_schema.MAX_ERRORS
