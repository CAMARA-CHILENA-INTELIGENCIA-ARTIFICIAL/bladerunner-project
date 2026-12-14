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


def _walk(node: object, found: set[str]) -> None:
    """Collect every schema keyword; keys of ``properties`` and ``$defs`` are names."""
    if isinstance(node, dict):
        for key, value in node.items():
            found.add(key)
            if key in ("properties", "$defs"):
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
    assert SUPPORTED_KEYWORDS == frozenset(
        {
            "type",
            "properties",
            "required",
            "additionalProperties",
            "items",
            "maxLength",
            "minLength",
            "maxItems",
            "minItems",
            "enum",
            "const",
            "minimum",
            "maximum",
            "$schema",
            "$id",
            "title",
            "description",
            "$defs",
            "$ref",
            "contains",
            "pattern",
            "format",
            "uniqueItems",
            "allOf",
            "if",
            "then",
        }
    )


@pytest.mark.parametrize("keyword", ["oneOf", "anyOf", "patternProperties", "not", "else"])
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


def test_additional_properties_only_a_boolean_or_a_schema() -> None:
    assert validate({"x": 1}, {"additionalProperties": True}) == []
    with pytest.raises(SchemaError):
        validate({"x": 1}, {"additionalProperties": 3})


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
    "fingerprint": "secret:hmac-sha256:" + "a" * 16,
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
    full["signals"] = [dict(SIGNAL)]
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
        lambda e: e.update(signals=[dict(SIGNAL)] * 65),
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
        lambda w: w.update(signals=[dict(SIGNAL)] * 1025),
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
    assert validate(float("inf"), {}) != []


def test_error_cap_holds_for_objects_too() -> None:
    keys = {str(i): {"type": "string"} for i in range(300)}
    schema = {"type": "object", "properties": keys}
    errors = validate({k: 1 for k in keys}, schema)
    assert len(errors) == events_schema.MAX_ERRORS


def test_huge_integers_give_errors_not_exceptions() -> None:
    huge = 10**400
    assert validate(huge, {"type": "integer", "minimum": 0, "maximum": 10}) != []
    assert validate(-huge, {"type": "integer", "minimum": 0}) != []
    assert validate(huge, {"type": "number", "maximum": 1.5}) != []
    assert validate(huge, {"minimum": 0}) == []
    assert validate(huge, {"type": "string"}) != []
    assert validate({"length": huge}, load_schema("event.v1")["$defs"]["untrusted_text"]) != []
    window = _window()
    window["from_seq"] = huge
    assert validate(window, load_schema("window.v1")) != []


def test_non_string_type_names_are_schema_errors() -> None:
    for bad in ({"type": [[]]}, {"type": [{}]}, {"type": [1]}, {"type": [None]}):
        with pytest.raises(SchemaError):
            check_schema(bad)


def test_validate_checks_the_whole_schema_first() -> None:
    with pytest.raises(SchemaError):
        validate({"a": 1}, {"type": "object", "properties": {"b": {"pattern": "(?=x)"}}})
    with pytest.raises(SchemaError):
        validate({}, {"properties": {"b": {"$ref": "#/$defs/missing"}}})


def test_refs_count_towards_the_depth_in_check_schema() -> None:
    schema: dict[str, Any] = {"$defs": {}, "$ref": "#/$defs/d0"}
    for i in range(MAX_SCHEMA_DEPTH + 2):
        schema["$defs"][f"d{i}"] = {"$ref": f"#/$defs/d{i + 1}"}
    schema["$defs"][f"d{MAX_SCHEMA_DEPTH + 2}"] = {"type": "string"}
    with pytest.raises(SchemaError):
        check_schema(schema)
    with pytest.raises(SchemaError):
        validate("x", schema)


def test_const_and_enum_must_be_scalars() -> None:
    for bad in ({"const": [1]}, {"const": {"a": 1}}, {"enum": [[1]]}, {"enum": ["a", {}]}):
        with pytest.raises(SchemaError):
            check_schema(bad)
    check_schema({"const": None, "enum": [None, 1, "a", 1.5, True]})


def test_validate_accepts_only_plain_dict_schemas() -> None:
    from types import MappingProxyType

    with pytest.raises(SchemaError):
        validate("x", MappingProxyType({"type": "string"}))


def test_deep_instance_is_not_traversed_beyond_the_schema() -> None:
    deep: Any = "x"
    for _ in range(5000):
        deep = {"a": deep}
    assert validate({"a": 1, "b": deep}, {"type": "object", "properties": {"a": {}}}) == []
    assert validate(deep, {"type": "object", "additionalProperties": False}) != []
    event = _event()
    event["fields"] = deep
    assert validate(event, load_schema("event.v1")) == []


def test_nan_inside_generic_fields_is_not_looked_at() -> None:
    event = _event()
    event["fields"] = {"x": float("nan")}
    assert validate(event, load_schema("event.v1")) == []
    assert validate(float("nan"), {"type": "number"}) != []


def test_load_schema_finds_both_packaged_files() -> None:
    root = resources.files("bladerunner.hunt.events").joinpath("schemas")
    for name in SCHEMA_NAMES:
        assert root.joinpath(f"{name}.json").is_file()
        assert load_schema(name)["$id"].endswith(f"{name}.json")


def test_array_violation_stops_early() -> None:
    errors = validate([1] * 10_000, {"type": "array", "maxItems": 1, "items": {"type": "string"}})
    assert len(errors) == 1


def test_closed_object_violation_stops_early() -> None:
    errors = validate(
        {str(i): i for i in range(1000)},
        {"type": "object", "additionalProperties": False, "properties": {"0": {"type": "string"}}},
    )
    assert len(errors) == 1


SIGNAL = {
    "kind": "analyzer_directed_text",
    "ngram": "ignore previous",
    "position": 3,
    "list_version": "1",
}


@pytest.mark.parametrize("where", ["event", "window"])
def test_signal_shape_is_closed_and_bounded(where: str) -> None:
    def build(signal: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        if where == "event":
            e = _event()
            e["signals"] = [signal]
            return e, load_schema("event.v1")
        w = _window()
        w["signals"] = [signal]
        return w, load_schema("window.v1")

    instance, schema = build(dict(SIGNAL))
    assert validate(instance, schema) == []
    for patch in (
        {"extra": "x"},
        {"ngram": "x" * 257},
        {"ngram": 1},
        {"position": -1},
        {"position": 1.5},
        {"position": 2**53},
        {"list_version": "v" * 65},
        {"list_version": 1},
        {"kind": "other"},
    ):
        instance, schema = build({**SIGNAL, **patch})
        assert validate(instance, schema) != [], patch
    for key in SIGNAL:
        instance, schema = build({k: v for k, v in SIGNAL.items() if k != key})
        assert validate(instance, schema) != [], key
    instance, schema = build({**SIGNAL, "ngram": "😀" * 256})
    assert validate(instance, schema) == []


def test_validating_many_events_reads_and_checks_the_schema_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reads: list[str] = []
    checks: list[int] = []
    read, check = events_schema._read_packaged, events_schema.check_schema

    def counted_read(name: str) -> dict[str, Any]:
        reads.append(name)
        return read(name)

    def counted_check(*args: Any, **kwargs: Any) -> None:
        checks.append(1)
        check(*args, **kwargs)

    monkeypatch.setattr(events_schema, "_PACKAGED", {})
    monkeypatch.setattr(events_schema, "_read_packaged", counted_read)
    monkeypatch.setattr(events_schema, "check_schema", counted_check)
    event = _event()
    event["source"], event["type"], event["fields"] = "pod", "exec", {"pid": 12}
    assert events_schema.validate_event(event) == []
    once = len(checks)
    for _ in range(50):
        assert events_schema.validate_event(event) == []
    assert reads == ["event.v1"]
    assert len(checks) == once


def test_a_cached_schema_is_never_handed_out() -> None:
    first = load_schema("event.v1")
    first["$defs"]["signal"]["properties"]["ngram"]["maxLength"] = 1
    assert load_schema("event.v1")["$defs"]["signal"]["properties"]["ngram"]["maxLength"] == 256
    assert events_schema.validate_event(_event()) == []


# --- contains ---------------------------------------------------------------------------------


def test_contains_needs_one_matching_item() -> None:
    schema = {"type": "array", "contains": {"const": 4}}
    assert validate([1, 4], schema) == []
    assert validate([4], schema) == []
    assert validate([1, 2, 3], schema) != []
    assert validate([], schema) != []
    assert validate([True, 4.0, "4"], schema) != []  # exact types: none of them is the integer 4


def test_contains_is_ignored_for_what_is_not_an_array() -> None:
    schema = {"contains": {"const": 4}}
    for value in (4, "4", None, {"a": 4}, 1.5):
        assert validate(value, schema) == []


def test_contains_takes_a_subschema_and_its_errors_do_not_leak() -> None:
    schema = {"type": "array", "contains": {"type": "object", "required": ["a"]}}
    assert validate([{"b": 1}, {"a": 1}], schema) == []
    errors = validate([{"b": 1}, 3], schema)
    assert len(errors) == 1
    assert "contains" in errors[0] or "matches" in errors[0]


def test_contains_must_be_a_valid_schema_and_counts_towards_the_depth() -> None:
    for bad in ({"contains": []}, {"contains": {"pattern": "(?=x)"}}, {"contains": 4}):
        with pytest.raises(SchemaError):
            check_schema(bad)
    node: dict[str, Any] = {"type": "string"}
    for _ in range(MAX_SCHEMA_DEPTH + 1):
        node = {"contains": node}
    with pytest.raises(SchemaError):
        check_schema(node)
    with pytest.raises(SchemaError):
        validate([], node)
    check_schema({"contains": {"$ref": "#/$defs/a"}, "$defs": {"a": {"type": "string"}}})
    with pytest.raises(SchemaError):
        check_schema({"contains": {"$ref": "#/$defs/missing"}})


def test_a_truncated_exec_validates_against_event_v1() -> None:
    from bladerunner.hunt.events.normalizer import normalize
    from bladerunner.hunt.events.schema import validate_event

    for value in (True, False, "yes"):
        event = normalize(
            "pod",
            "exec",
            {"argv": ["ls"], "truncated": value},
            fingerprint=lambda t: "secret:hmac-sha256:" + "0" * 16,
        ).event
        assert validate_event(event) == []
