# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""A minimal JSON Schema validator, and the loader of the event and window schemas.

It understands a fixed set of keywords (``SUPPORTED_KEYWORDS``) and refuses any other one, so a
schema cannot quietly mean more than this module checks. There is no ``pattern``, ``format`` or
combinator: nothing here can run a regular expression over hostile text. ``contains`` holds if at least one item of an array matches its subschema (other values ignore
it). The only reference is a
local ``#/$defs/<name>``. Types are exact (``type(x) is dict``): a subclass, a tuple or a
``bool`` where an integer is expected is not valid. The depth of a schema, references included, is
bounded, so a cyclic ``$ref`` or a deep schema cannot recurse without end, and the instance can only
be walked as deep as the schema is.

``event.v1`` describes normalized events only, never the raw payload of a sensor. Its envelope
cannot tell the pairs of source and type apart (there is no combinator), so the closed fields
schema of each registered pair lives in ``$defs`` and ``validate_event`` applies it.
"""

from __future__ import annotations

import copy
import json
import math
from collections.abc import Mapping
from importlib import resources
from typing import Any

SUPPORTED_KEYWORDS = frozenset(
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
    }
)

MAX_SCHEMA_DEPTH = 8  # nesting of subschemas, references included
MAX_ERRORS = 100  # a hostile instance cannot make the list of errors grow without bound
SCHEMA_NAMES = frozenset({"event.v1", "window.v1"})

# Registered pairs of (source, type) and the ``$defs`` entry of event.v1 that closes their fields.
# ``pod`` is the sensor container in the observed pod, ``node`` the node agent and ``sensors`` the
# session writing about its own sensors. Any other pair is generic.
PAIR_SCHEMAS: Mapping[tuple[str, str], str] = {
    ("pod", "exec"): "fields_exec",
    ("node", "net"): "fields_net",
    ("pod", "file"): "fields_file",
    ("sensors", "sensor_status"): "fields_sensor_status",
    ("pod", "text"): "fields_text",
    ("sensors", "limit_exceeded"): "fields_limit_exceeded",
}

_TYPES = frozenset({"string", "integer", "number", "boolean", "null", "object", "array"})
_REF_PREFIX = "#/$defs/"


class SchemaError(ValueError):
    """The schema itself is not one this validator accepts (not a problem of the instance)."""


def _is_int(value: object) -> bool:
    return type(value) is int


def _is_number(value: object) -> bool:
    return type(value) is int or (type(value) is float and math.isfinite(value))


def _has_type(value: object, name: str) -> bool:
    if name == "string":
        return type(value) is str
    if name == "integer":
        return type(value) is int
    if name == "number":
        return _is_number(value)
    if name == "boolean":
        return type(value) is bool
    if name == "null":
        return value is None
    if name == "object":
        return type(value) is dict
    return type(value) is list  # "array"


def _same(left: object, right: object) -> bool:
    return type(left) is type(right) and left == right


def _shallow_check(schema: object) -> dict[str, Any]:
    """Check one schema node without descending into its subschemas."""
    if type(schema) is not dict:
        raise SchemaError("a schema must be an object")
    unknown = set(schema) - SUPPORTED_KEYWORDS
    if unknown:
        raise SchemaError(f"unsupported keyword: {min(map(str, unknown))}")
    kind = schema.get("type")
    if "type" in schema:
        names = [kind] if type(kind) is str else kind
        if (
            type(names) is not list
            or not names
            or any(type(n) is not str or n not in _TYPES for n in names)
        ):
            raise SchemaError("type must be a known type name or a list of them")
    for key in ("maxLength", "minLength", "maxItems", "minItems"):
        if key in schema and (not _is_int(schema[key]) or schema[key] < 0):
            raise SchemaError(f"{key} must be a non-negative integer")
    for key in ("minimum", "maximum"):
        if key in schema and not _is_number(schema[key]):
            raise SchemaError(f"{key} must be a number")
    if "required" in schema:
        required = schema["required"]
        if type(required) is not list or any(type(n) is not str for n in required):
            raise SchemaError("required must be a list of names")
    if "enum" in schema and (type(schema["enum"]) is not list or not schema["enum"]):
        raise SchemaError("enum must be a non-empty list")
    options = schema.get("enum", []) if "enum" in schema else []
    if "const" in schema:
        options = [*options, schema["const"]]
    if any(type(option) in (list, dict) for option in options):
        raise SchemaError("const and enum take only scalar values")
    for key in ("properties", "$defs"):
        if key in schema:
            table = schema[key]
            if type(table) is not dict or any(type(k) is not str for k in table):
                raise SchemaError(f"{key} must be an object of schemas")
    if "additionalProperties" in schema and type(schema["additionalProperties"]) is not bool:
        raise SchemaError("additionalProperties must be true or false")
    if "$ref" in schema:
        ref = schema["$ref"]
        if (
            type(ref) is not str
            or not ref.startswith(_REF_PREFIX)
            or "/" in ref[len(_REF_PREFIX) :]
        ):
            raise SchemaError("$ref must be a local #/$defs/<name>")
    for key in ("$schema", "$id", "title", "description"):
        if key in schema and type(schema[key]) is not str:
            raise SchemaError(f"{key} must be a string")
    return schema


def check_schema(schema: object, _depth: int = 1, _root: dict[str, Any] | None = None) -> None:
    """Raise ``SchemaError`` unless every node uses only supported keywords, within the depth.

    Every ``$ref`` must resolve, and a reference counts one level of depth, as it does when the
    schema is used to validate: a schema that passes here cannot overflow the depth later.
    """
    if _depth > MAX_SCHEMA_DEPTH:
        raise SchemaError("schema is nested too deep")
    node = _shallow_check(schema)
    root = node if _root is None else _root
    for key in ("properties", "$defs"):
        for sub in node.get(key, {}).values():
            check_schema(sub, _depth + 1, root)
    for key in ("items", "contains"):
        if key in node:
            check_schema(node[key], _depth + 1, root)
    if "$ref" in node:
        check_schema(_resolve(node, root), _depth + 1, root)


def _resolve(node: dict[str, Any], root: dict[str, Any]) -> dict[str, Any]:
    defs = root.get("$defs", {})
    target = defs.get(node["$ref"][len(_REF_PREFIX) :]) if type(defs) is dict else None
    if target is None:
        raise SchemaError("$ref points to nothing")
    return target  # type: ignore[no-any-return]


# The packaged schemas, each read and checked once. They are never handed out: only copies are.
_PACKAGED: dict[str, dict[str, Any]] = {}


def _read_packaged(name: str) -> dict[str, Any]:
    text = resources.files("bladerunner.hunt.events").joinpath(f"schemas/{name}.json")
    schema: dict[str, Any] = json.loads(text.read_text(encoding="utf-8"))
    check_schema(schema)
    return schema


def _packaged(name: str) -> dict[str, Any]:
    schema = _PACKAGED.get(name)
    if schema is None:
        schema = _PACKAGED[name] = _read_packaged(name)
    return schema


def load_schema(name: str) -> dict[str, Any]:
    """A fresh copy of the packaged schema ``name`` (``event.v1`` or ``window.v1``), checked."""
    if type(name) is not str or name not in SCHEMA_NAMES:
        raise SchemaError("unknown schema")
    return copy.deepcopy(_packaged(name))


def validate(instance: object, schema: Mapping[str, object]) -> list[str]:
    """The reasons ``instance`` does not match ``schema``; an empty list means it does.

    ``schema`` must be a plain ``dict`` (as ``json.loads`` gives it), not another ``Mapping``. The
    whole schema is checked first, so an unsupported keyword or a dangling ``$ref`` anywhere in it
    is refused even in a branch the instance never reaches.

    At most ``MAX_ERRORS`` reasons are returned. A schema this module does not accept raises
    ``SchemaError`` instead.
    """
    errors: list[str] = []
    if type(schema) is not dict:
        raise SchemaError("a schema must be an object")
    check_schema(schema)
    _walk(instance, schema, schema, "$", errors)
    return errors[:MAX_ERRORS]


def validate_event(event: object) -> list[str]:
    """The reasons ``event`` is not a valid normalized event; an empty list means it is.

    The envelope is checked against event.v1 and, for a registered pair, ``fields`` against the
    closed schema of that pair. At most ``MAX_ERRORS`` reasons are returned. The packaged schema
    is read and checked once, the first time, and never again.
    """
    schema = _packaged("event.v1")
    errors: list[str] = []
    _walk(event, schema, schema, "$", errors)
    if errors:
        return errors[:MAX_ERRORS]
    envelope: dict[str, Any] = event  # type: ignore[assignment]  # validated: an exact dict
    name = PAIR_SCHEMAS.get((envelope["source"], envelope["type"]))
    if name is None:
        return errors
    pair = {"$defs": schema["$defs"], "$ref": f"{_REF_PREFIX}{name}"}
    _walk(envelope["fields"], pair, pair, "$", errors)
    return ["$.fields" + error[1:] for error in errors[:MAX_ERRORS]]


def _add(errors: list[str], path: str, message: str) -> None:
    if len(errors) < MAX_ERRORS:
        errors.append(f"{path}: {message}")


def _walk(
    value: object,
    schema: dict[str, Any],
    root: dict[str, Any],
    path: str,
    errors: list[str],
) -> None:
    node = schema  # the whole schema was checked, depth and references included
    if "$ref" in node:
        _walk(value, _resolve(node, root), root, path, errors)
    if "type" in node:
        names = [node["type"]] if type(node["type"]) is str else node["type"]
        if not any(_has_type(value, n) for n in names):
            _add(errors, path, f"expected {' or '.join(names)}")
            return
    if "const" in node and not _same(value, node["const"]):
        _add(errors, path, "does not equal the required constant")
    if "enum" in node and not any(_same(value, option) for option in node["enum"]):
        _add(errors, path, "not one of the allowed values")
    if type(value) is str:
        if "maxLength" in node and len(value) > node["maxLength"]:
            _add(errors, path, f"longer than {node['maxLength']} characters")
        if "minLength" in node and len(value) < node["minLength"]:
            _add(errors, path, f"shorter than {node['minLength']} characters")
    elif type(value) in (int, float):
        _check_number(value, node, path, errors)
    elif type(value) is list:
        _check_array(value, node, root, path, errors)
    elif type(value) is dict:
        _check_object(value, node, root, path, errors)


def _check_number(value: Any, node: dict[str, Any], path: str, errors: list[str]) -> None:
    # Only a float can be NaN or infinite; ``math.isfinite`` on a huge int would raise.
    if type(value) is float and not math.isfinite(value):
        _add(errors, path, "not a finite number")
        return
    if "minimum" in node and value < node["minimum"]:
        _add(errors, path, f"below the minimum {node['minimum']}")
    if "maximum" in node and value > node["maximum"]:
        _add(errors, path, f"above the maximum {node['maximum']}")


def _check_array(
    value: list[Any],
    node: dict[str, Any],
    root: dict[str, Any],
    path: str,
    errors: list[str],
) -> None:
    if "maxItems" in node and len(value) > node["maxItems"]:
        _add(errors, path, f"more than {node['maxItems']} items")
        return
    if "minItems" in node and len(value) < node["minItems"]:
        _add(errors, path, f"fewer than {node['minItems']} items")
    if "items" in node:
        for index, item in enumerate(value):
            if len(errors) >= MAX_ERRORS:
                return
            _walk(item, node["items"], root, f"{path}[{index}]", errors)
    if "contains" in node:
        for item in value:
            found: list[str] = []
            _walk(item, node["contains"], root, path, found)
            if not found:
                return
        _add(errors, path, "no item matches the required subschema (contains)")


def _check_object(
    value: dict[Any, Any],
    node: dict[str, Any],
    root: dict[str, Any],
    path: str,
    errors: list[str],
) -> None:
    if any(type(key) is not str for key in value):
        _add(errors, path, "keys must be strings")
        return
    for name in node.get("required", ()):
        if name not in value:
            _add(errors, path, f"{name} is required")
    properties = node.get("properties", {})
    if node.get("additionalProperties") is False:
        for key in value:
            if key not in properties:
                _add(errors, path, f"unexpected property {key[:64]!r}")
                return
    for key, sub in properties.items():
        if key in value:
            _walk(value[key], sub, root, f"{path}.{key}", errors)
