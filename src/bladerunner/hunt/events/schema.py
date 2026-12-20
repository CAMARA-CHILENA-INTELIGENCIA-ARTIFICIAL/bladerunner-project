# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""A minimal JSON Schema validator, and the loader of the event and window schemas.

It understands a fixed set of keywords (``SUPPORTED_KEYWORDS``) and refuses any other one, so a
schema cannot quietly mean more than this module checks. ``contains`` holds if at least one item of
an array matches its subschema (other values ignore it). The only reference is a local
``#/$defs/<name>``. Types are exact (``type(x) is dict``): a subclass, a tuple or a ``bool`` where an
integer is expected is not valid. The depth of a schema, references included, is bounded, so a
cyclic ``$ref`` or a deep schema cannot recurse without end, and the instance can only be walked as
deep as the schema is.

For the CCHIA schemas it also reads ``pattern``, ``format``, ``uniqueItems``, ``allOf``, ``if`` with
``then`` (never ``else``) and ``additionalProperties`` as a schema. A ``pattern`` must stay inside a
small subset whose meaning is the same in ECMA-262 and in Python's ``re`` (``_PATTERN_TOKEN``);
anything else fails closed. It is searched (``re.search``, ASCII), never over a string longer than
``MAX_PATTERN_INPUT``, and ``$`` is the end of the string only. ``format`` knows ``date-time`` and
``date`` (RFC 3339) and ``uri`` (an absolute URI, RFC 3986 characters only); any other fails closed.

``event.v1`` describes normalized events only, never the raw payload of a sensor. Its envelope
cannot tell the pairs of source and type apart, so the closed fields schema of each registered pair
lives in ``$defs`` and ``validate_event`` applies it.
"""

from __future__ import annotations

import copy
import datetime
import json
import math
import re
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
        "pattern",
        "format",
        "uniqueItems",
        "allOf",
        "if",
        "then",
    }
)

MAX_SCHEMA_DEPTH = 8  # nesting of subschemas, references included
MAX_ERRORS = 100  # a hostile instance cannot make the list of errors grow without bound
MAX_PATTERN_INPUT = 4096  # the longest string a pattern is run over
FORMATS = frozenset({"date-time", "date", "uri"})
SCHEMA_NAMES = frozenset({"event.v1", "window.v1"})

# Registered pairs of (source, type) and the ``$defs`` entry of event.v1 that closes their fields.
# ``pod`` is the sensor container in the observed pod, ``node`` the node agent and ``sensors`` the
# session writing about its own sensors; ``detectors`` is its detectors' runner. Any other pair is generic.
PAIR_SCHEMAS: Mapping[tuple[str, str], str] = {
    ("pod", "exec"): "fields_exec",
    ("node", "net"): "fields_net",
    ("pod", "net"): "fields_pod_net",
    ("pod", "file"): "fields_file",
    ("sensors", "sensor_status"): "fields_sensor_status",
    ("pod", "text"): "fields_text",
    ("pod", "sensor_report"): "fields_sensor_report",
    ("pod", "heartbeat"): "fields_heartbeat",
    ("pod", "inventory"): "fields_inventory",
    ("sensors", "limit_exceeded"): "fields_limit_exceeded",
    ("detectors", "verdict"): "fields_detector_verdict",
}

_TYPES = frozenset({"string", "integer", "number", "boolean", "null", "object", "array"})
_REF_PREFIX = "#/$defs/"


class SchemaError(ValueError):
    """The schema itself is not one this validator accepts (not a problem of the instance)."""


# One token of the pattern subset: an escaped metacharacter or ``\d``; a character class of plain
# characters, ranges and such escapes; a group opener ``(`` or ``(?:``; ``)``, ``|``, ``^``, ``$``;
# a quantifier ``*``, ``+``, ``?`` or ``{n}``, ``{n,}``, ``{n,m}``; or a plain character. Lazy,
# possessive and repeated quantifiers, lookarounds, named groups, backreferences, flags, ``.``,
# ``\w``, ``\s``, ``\b`` and nested classes are not in it: their meaning differs or they cost.
_ESCAPED = r"\\[\\^$.|?*+()\[\]{}/\-d]"
_CLASS_ITEM = r"(?:\\[\\\]\[^\-/.d]|[^\\\[\]])"
_PATTERN_TOKEN = re.compile(
    rf"(?P<escape>{_ESCAPED})"
    rf"|(?P<cls>\[\^?{_CLASS_ITEM}+\])"
    r"|(?P<open>\((?:\?:)?)|(?P<close>\))|(?P<alt>\|)|(?P<anchor>[\^$])"
    r"|(?P<quant>[*+?]|\{[0-9]{1,4}(?:,[0-9]{0,4})?\})"
    r"|(?P<char>[^\\^$.|?*+()\[\]{}])",
    re.ASCII,
)
_SET_OPERATORS = ("&&", "--", "~~", "||")
_PATTERNS: dict[str, re.Pattern[str]] = {}
_DATE = r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
_DATE_TIME = re.compile(
    rf"({_DATE})[Tt]([0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}})(\.[0-9]{{1,9}})?([Zz]|[+-][0-9]{{2}}:[0-9]{{2}})",
    re.ASCII,
)
_FULL_DATE = re.compile(_DATE, re.ASCII)
_URI = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*:[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+", re.ASCII)


def _compile_pattern(pattern: object) -> re.Pattern[str]:
    """The pattern compiled as ``re`` must read it to mean what ECMA-262 means, or SchemaError."""
    if type(pattern) is not str:
        raise SchemaError("pattern must be a string")
    cached = _PATTERNS.get(pattern)
    if cached is not None:
        return cached
    parts: list[str] = []
    position, depth, quantifiable = 0, 0, False
    while position < len(pattern):
        token = _PATTERN_TOKEN.match(pattern, position)
        if token is None:
            raise SchemaError("pattern uses a construction outside the common subset")
        kind, text = token.lastgroup, token.group()
        if kind == "cls" and any(op in text for op in _SET_OPERATORS):
            raise SchemaError("pattern uses a class set operator")
        if kind == "quant" and not quantifiable:
            raise SchemaError("pattern has a quantifier with nothing to repeat")
        if kind == "open":
            depth += 1
        elif kind == "close":
            depth -= 1
            if depth < 0:
                raise SchemaError("pattern has an unbalanced parenthesis")
        parts.append(r"\Z" if text == "$" else text)
        quantifiable = kind in ("escape", "cls", "close", "char")
        position = token.end()
    if depth:
        raise SchemaError("pattern has an unbalanced parenthesis")
    try:
        compiled = re.compile("".join(parts), re.ASCII)
    except re.error as exc:
        raise SchemaError("pattern does not compile") from exc
    _PATTERNS[pattern] = compiled
    return compiled


def _has_format(value: str, name: str) -> bool:
    if name == "uri":
        return _URI.fullmatch(value) is not None
    if name == "date":
        found = _FULL_DATE.fullmatch(value)
        stamp = value
    else:
        found = _DATE_TIME.fullmatch(value)
        stamp = ""
        if found is not None:
            # Python 3.10 reads 3 or 6 digits of fraction only: pad or cut to microseconds.
            fraction = (found[3] or "")[1:]
            zone = "+00:00" if found[4] in ("Z", "z") else found[4]
            stamp = f"{found[1]}T{found[2]}" + (f".{(fraction + '000000')[:6]}" if fraction else "")
            stamp += zone
    if found is None:
        return False
    try:
        if name == "date":
            datetime.date.fromisoformat(stamp)
        else:
            datetime.datetime.fromisoformat(stamp)
    except ValueError:
        return False
    return True


def _unique_key(value: object) -> object:
    """A hashable form in which two values are equal exactly when JSON Schema calls them equal."""
    if type(value) is bool or value is None:
        return ("b", value)
    if type(value) in (int, float):
        return ("n", value)
    if type(value) is str:
        return ("s", value)
    if type(value) is list:
        return ("l", tuple(_unique_key(item) for item in value))
    if type(value) is dict:
        return ("o", frozenset((key, _unique_key(item)) for key, item in value.items()))
    return ("x", id(value))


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
    if "pattern" in schema:
        _compile_pattern(schema["pattern"])
    if "format" in schema and (
        type(schema["format"]) is not str or schema["format"] not in FORMATS
    ):
        raise SchemaError("format must be one of " + ", ".join(sorted(FORMATS)))
    if "uniqueItems" in schema and type(schema["uniqueItems"]) is not bool:
        raise SchemaError("uniqueItems must be true or false")
    if "allOf" in schema and (type(schema["allOf"]) is not list or not schema["allOf"]):
        raise SchemaError("allOf must be a non-empty list of schemas")
    if ("if" in schema) is not ("then" in schema):
        raise SchemaError("if and then go together")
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
    for key in ("items", "contains", "if", "then"):
        if key in node:
            check_schema(node[key], _depth + 1, root)
    for sub in node.get("allOf", ()):
        check_schema(sub, _depth + 1, root)
    if type(node.get("additionalProperties")) is not bool and "additionalProperties" in node:
        check_schema(node["additionalProperties"], _depth + 1, root)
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
    for sub in node.get("allOf", ()):
        _walk(value, sub, root, path, errors)
    if "if" in node:
        trial: list[str] = []
        _walk(value, node["if"], root, path, trial)
        if not trial:
            _walk(value, node["then"], root, path, errors)
    if type(value) is str:
        if "maxLength" in node and len(value) > node["maxLength"]:
            _add(errors, path, f"longer than {node['maxLength']} characters")
        if "minLength" in node and len(value) < node["minLength"]:
            _add(errors, path, f"shorter than {node['minLength']} characters")
        _check_string(value, node, path, errors)
    elif type(value) in (int, float):
        _check_number(value, node, path, errors)
    elif type(value) is list:
        _check_array(value, node, root, path, errors)
    elif type(value) is dict:
        _check_object(value, node, root, path, errors)


def _check_string(value: str, node: dict[str, Any], path: str, errors: list[str]) -> None:
    if "pattern" in node:
        if len(value) > MAX_PATTERN_INPUT:
            _add(errors, path, f"longer than {MAX_PATTERN_INPUT} characters to match a pattern")
        elif _compile_pattern(node["pattern"]).search(value) is None:
            _add(errors, path, "does not match the required pattern")
    if "format" in node and not _has_format(value, node["format"]):
        _add(errors, path, f"not a valid {node['format']}")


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
    if node.get("uniqueItems") is True:
        try:
            keys = [_unique_key(item) for item in value]
        except RecursionError:
            _add(errors, path, "items too deep to compare (uniqueItems)")
            return
        if len(set(keys)) != len(keys):
            _add(errors, path, "items are not unique")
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
    extra = node.get("additionalProperties", True)
    if extra is False:
        for key in value:
            if key not in properties:
                _add(errors, path, f"unexpected property {key[:64]!r}")
                return
    elif extra is not True:
        for key, item in value.items():
            if key not in properties:
                _walk(item, extra, root, f"{path}.{key[:64]}", errors)
    for key, sub in properties.items():
        if key in value:
            _walk(value[key], sub, root, f"{path}.{key}", errors)
