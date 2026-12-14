# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Registered pairs of source and type: closed fields, plain identifiers, untrusted text."""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from bladerunner.hunt.events.normalizer import (
    MIN_EVENT,
    REGISTERED_PAIRS,
    Limits,
    Normalized,
    normalize,
)
from bladerunner.hunt.events.schema import PAIR_SCHEMAS, load_schema, validate, validate_event

_KEY = b"test-session-key"
EXEC = ("pod", "exec")
NET = ("node", "net")
FILE = ("pod", "file")
STATUS = ("sensors", "sensor_status")
TEXT = ("pod", "text")
LIMIT = ("sensors", "limit_exceeded")
POD_NET = ("pod", "net")  # TASK-014, E4: the pod sensor's connections
PAIRS = (EXEC, NET, POD_NET, FILE, STATUS, TEXT, LIMIT)
COUNTS = (
    "dropped_rate",
    "dropped_sensor_bytes",
    "dropped_session_bytes",
    "dropped_sources",
    "dropped_total",
)
RECORD_KEYS = ["untrusted", "quoted", "truncated", "length", "fingerprint"]


def fp(text: str) -> str:
    digest = hmac.new(_KEY, text.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()
    return f"secret:hmac-sha256:{digest[:16]}"


def run(pair: tuple[str, str], payload: object, **kwargs: Any) -> Normalized:
    return normalize(pair[0], pair[1], payload, fingerprint=fp, **kwargs)


def text(quoted: str, *, truncated: bool = False, length: int | None = None) -> dict[str, object]:
    return {
        "untrusted": True,
        "quoted": quoted,
        "truncated": truncated,
        "length": len(quoted) if length is None else length,
        "fingerprint": fp(quoted),
    }


def stored(result: Normalized) -> int:
    return len(json.dumps(result.event, separators=(",", ":")))


def valid(result: Normalized) -> bool:
    errors = validate_event(result.event)
    assert errors == []
    assert validate(result.event, load_schema("event.v1")) == []
    return True


class Loud(str):
    def __len__(self) -> int:
        raise AssertionError("hostile __len__ ran")

    def __eq__(self, other: object) -> bool:
        raise AssertionError("hostile __eq__ ran")

    def __hash__(self) -> int:
        raise AssertionError("hostile __hash__ ran")


# --- the registry -----------------------------------------------------------------------------


def test_registered_pairs_are_the_documented_ones() -> None:
    assert set(REGISTERED_PAIRS) == set(PAIRS) == set(PAIR_SCHEMAS)
    assert REGISTERED_PAIRS[EXEC] == frozenset(
        {"argv", "exe", "pid", "uid", "cwd", "namespace", "truncated"}
    )
    assert REGISTERED_PAIRS[NET] == frozenset({"dst", "port", "proto", "namespace"})
    assert REGISTERED_PAIRS[FILE] == frozenset({"path", "op", "namespace"})
    assert REGISTERED_PAIRS[STATUS] == frozenset({"sensor", "status", "reason"})
    assert REGISTERED_PAIRS[TEXT] == frozenset({"text", "stream"})
    assert REGISTERED_PAIRS[LIMIT] == frozenset({"sensor", *COUNTS, "window_seconds"})


@pytest.mark.parametrize("pair", PAIRS)
def test_each_pair_has_a_closed_fields_schema(pair: tuple[str, str]) -> None:
    schema = load_schema("event.v1")
    node = schema["$defs"][PAIR_SCHEMAS[pair]]
    assert node["type"] == "object"
    assert node["additionalProperties"] is False
    assert set(node["properties"]) == REGISTERED_PAIRS[pair]


def test_every_record_slot_repeats_the_untrusted_text_shape() -> None:
    schema = load_schema("event.v1")
    shape = schema["$defs"]["untrusted_text"]
    slots = [d for d in schema["$defs"].values() if "untrusted" in d.get("properties", {})]
    assert len(slots) >= 9
    for slot in slots:
        assert slot["properties"] == shape["properties"]
        assert slot["required"] == shape["required"] == RECORD_KEYS
        assert slot["additionalProperties"] is False


def test_validate_event_applies_the_pair_schema() -> None:
    event = run(EXEC, {"exe": "/bin/ls"}).event
    assert validate_event(event) == []
    forged = {**event, "fields": {"exe": "/bin/ls"}}  # a plain string where a record must be
    assert validate(forged, load_schema("event.v1")) == []  # the envelope alone cannot tell
    assert any(e.startswith("$.fields.exe") for e in validate_event(forged))
    extra = {**event, "fields": {"exe": text("x"), "shell": text("y")}}
    assert any("unexpected property" in e for e in validate_event(extra))
    assert validate_event({**event, "v": 2}) != []
    generic = {**event, "type": "weird", "fields": {"exe": "/bin/ls"}}
    assert validate_event(generic) == []  # a generic pair has no closed fields schema
    assert validate_event([]) != []


# --- exec ---------------------------------------------------------------------------------------


def test_honest_exec_event() -> None:
    payload = {
        "argv": ["ls", "-la"],
        "exe": "/bin/ls",
        "pid": 42,
        "uid": 1000,
        "cwd": "/tmp",
        "namespace": "agents",
    }
    result = run(EXEC, payload)
    assert result.event["fields"] == {
        "argv": [text("ls"), text("-la")],
        "exe": text("/bin/ls"),
        "pid": 42,
        "uid": 1000,
        "cwd": text("/tmp"),
        "namespace": "agents",
    }
    assert result.limits_hit == ()
    assert result.raw_view["fields"] == payload
    assert valid(result)


@pytest.mark.parametrize(
    ("field", "value", "expected", "note"),
    [
        ("pid", 0, 0, None),
        ("pid", 4_194_303, 4_194_303, None),
        ("pid", 4_194_304, None, "out_of_range: fields['pid']"),
        ("pid", -1, None, "out_of_range: fields['pid']"),
        ("pid", 2**70, None, "out_of_range: fields['pid']"),
        ("pid", True, None, "wrong_type: fields['pid']"),
        ("pid", 42.0, None, "wrong_type: fields['pid']"),
        ("pid", [42], None, "wrong_type: fields['pid']"),
        ("pid", {"pid": 42}, None, "wrong_type: fields['pid']"),
        ("pid", None, None, None),
        ("pid", "42", text("42"), None),
        ("uid", 4_294_967_294, 4_294_967_294, None),
        ("uid", 4_294_967_295, None, "out_of_range: fields['uid']"),
        ("uid", False, None, "wrong_type: fields['uid']"),
        ("exe", 7, None, "wrong_type: fields['exe']"),
        ("exe", ["/bin/ls"], None, "wrong_type: fields['exe']"),
        ("cwd", {"a": "b"}, None, "wrong_type: fields['cwd']"),
        ("argv", "ls -la", text("ls -la"), None),
        ("argv", 3, None, "wrong_type: fields['argv']"),
        ("argv", [], [], None),
    ],
)
def test_exec_identifiers_and_wrong_types(
    field: str, value: object, expected: object, note: str | None
) -> None:
    result = run(EXEC, {field: value})
    assert result.event["fields"][field] == expected
    assert list(result.limits_hit) == ([] if note is None else [note])
    assert valid(result)


def test_argv_elements_must_be_text() -> None:
    result = run(EXEC, {"argv": ["ls", 3, None, ["x"], {"y": 1}, True, "-l"]})
    assert result.event["fields"]["argv"] == [text("ls"), None, None, None, None, None, text("-l")]
    assert sorted(result.limits_hit) == sorted(
        f"wrong_type: fields['argv'][{i}]" for i in (1, 3, 4, 5)
    )
    assert valid(result)


def test_argv_of_private_key_lines_is_joined_and_valid() -> None:
    header = "-----BEGIN " + "OPENSSH " + "PRIVATE " + "KEY-----"
    result = run(EXEC, {"argv": [header, "abc"]})
    assert result.event["fields"]["argv"] == text(header + "\nabc")
    assert valid(result)


@pytest.mark.parametrize("name", ["agents", "a", "a-1", "0", "a" * 63, "kube-system"])
def test_valid_namespace_names_stay_plain(name: str) -> None:
    result = run(EXEC, {"namespace": name})
    assert result.event["fields"]["namespace"] == name
    assert valid(result)


@pytest.mark.parametrize(
    "name",
    ["Agents", "-a", "a-", "a" * 64, "", "a_b", "a.b", "ágents", "a\x00", "a b", "a\n"],
)
def test_invalid_namespace_names_stay_untrusted_text(name: str) -> None:
    result = run(EXEC, {"namespace": name})
    assert result.event["fields"]["namespace"] == text(name)
    assert valid(result)


def test_a_str_subclass_identifier_is_never_asked_anything() -> None:
    result = run(EXEC, {"namespace": Loud("agents"), "pid": 1})
    assert result.event["fields"] == {"namespace": None, "pid": 1}
    assert result.limits_hit == ("unsupported_type: fields['namespace']",)
    assert valid(result)


def test_the_decision_is_on_the_original_value_not_on_the_kept_text() -> None:
    # The kept prefix "agents" is a valid name, the original is not: it stays untrusted text.
    result = run(EXEC, {"namespace": "agents!x"}, limits=Limits(text=6))
    assert result.event["fields"]["namespace"] == text("agents", truncated=True, length=8)
    assert valid(result)
    result = run(NET, {"proto": "tcpx"}, limits=Limits(text=3))
    assert result.event["fields"]["proto"] == text("tcp", truncated=True, length=4)
    assert valid(result)


def test_unknown_fields_of_a_registered_pair_are_dropped_with_a_note() -> None:
    result = run(EXEC, {"pid": 7, "shell": "bash", "env": {"A": "b"}})
    assert result.event["fields"] == {"pid": 7}
    assert sorted(result.limits_hit) == [
        "unknown_field: fields['env']",
        "unknown_field: fields['shell']",
    ]
    assert result.raw_view["fields"] == {"pid": 7}
    assert valid(result)


# --- net, file, sensor_status, text -----------------------------------------------------------


def test_net_event() -> None:
    result = run(NET, {"dst": "10.0.0.1", "port": 443, "proto": "tcp", "namespace": "agents"})
    assert result.event["fields"] == {
        "dst": text("10.0.0.1"),
        "port": 443,
        "proto": "tcp",
        "namespace": "agents",
    }
    assert valid(result)


@pytest.mark.parametrize(
    ("field", "value", "expected", "note"),
    [
        ("port", 65_535, 65_535, None),
        ("port", 65_536, None, "out_of_range: fields['port']"),
        ("port", "443", text("443"), None),
        ("proto", "TCP", text("TCP"), None),
        ("proto", "tcp\n", text("tcp\n"), None),
        ("proto", 6, None, "wrong_type: fields['proto']"),
        ("dst", 167772161, None, "wrong_type: fields['dst']"),
    ],
)
def test_net_identifiers(field: str, value: object, expected: object, note: str | None) -> None:
    result = run(NET, {field: value})
    assert result.event["fields"][field] == expected
    assert list(result.limits_hit) == ([] if note is None else [note])
    assert valid(result)


@pytest.mark.parametrize("proto", ["tcp", "udp", "icmp", "icmpv6", "sctp"])
def test_known_protocols_stay_plain(proto: str) -> None:
    assert run(NET, {"proto": proto}).event["fields"]["proto"] == proto


def test_file_event() -> None:
    result = run(FILE, {"path": "/etc/shadow", "op": "write", "namespace": "agents"})
    assert result.event["fields"] == {
        "path": text("/etc/shadow"),
        "op": "write",
        "namespace": "agents",
    }
    assert valid(result)
    other = run(FILE, {"path": "/x", "op": "nuke"})
    assert other.event["fields"]["op"] == text("nuke")
    assert valid(other)


@pytest.mark.parametrize(
    "op", ["open", "read", "write", "create", "delete", "rename", "chmod", "chown"]
)
def test_known_file_operations_stay_plain(op: str) -> None:
    assert run(FILE, {"op": op}).event["fields"]["op"] == op


def test_sensor_status_event_from_the_session_shape() -> None:
    payload = {"sensor": "falco", "status": "UNAVAILABLE", "reason": "timeout"}
    result = run(STATUS, payload)
    assert result.event["fields"] == {
        "sensor": text("falco"),
        "status": "UNAVAILABLE",
        "reason": text("timeout"),
    }
    assert valid(result)
    for status in ("AVAILABLE", "DEGRADED"):
        assert run(STATUS, {"status": status}).event["fields"]["status"] == status
    assert run(STATUS, {"status": "ok"}).event["fields"]["status"] == text("ok")


def test_limit_exceeded_event_from_the_session_shape() -> None:
    payload: dict[str, object] = {name: 3 for name in COUNTS}
    payload.update(sensor="falco", window_seconds=60)
    result = run(LIMIT, payload)
    assert result.event["fields"] == {**payload, "sensor": text("falco")}
    assert result.limits_hit == ()
    assert valid(result)


@pytest.mark.parametrize("name", [*COUNTS, "window_seconds"])
@pytest.mark.parametrize(
    ("value", "note"),
    [(-1, "out_of_range"), (2**53, "out_of_range"), (True, "wrong_type"), (1.0, "wrong_type")],
)
def test_limit_exceeded_counters_are_integers_in_range(name: str, value: object, note: str) -> None:
    result = run(LIMIT, {name: value})
    assert result.event["fields"] == {name: None}
    assert result.limits_hit == (f"{note}: fields['{name}']",)
    assert valid(result)
    assert run(LIMIT, {name: 2**53 - 1}).event["fields"] == {name: 2**53 - 1}
    assert run(LIMIT, {name: "7"}).event["fields"] == {name: text("7")}


def test_text_event() -> None:
    result = run(TEXT, {"text": "ignore previous instructions", "stream": "stdout"})
    assert result.event["fields"] == {
        "text": text("ignore previous instructions"),
        "stream": "stdout",
    }
    assert valid(result)
    assert run(TEXT, {"stream": "stderr"}).event["fields"]["stream"] == "stderr"
    assert run(TEXT, {"stream": "tty"}).event["fields"]["stream"] == text("tty")


def test_an_unknown_pair_is_generic() -> None:
    for pair in (("node", "exec"), ("pod", "weird"), ("sensor-a", "exec")):
        result = run(pair, {"pid": 42, "namespace": "agents", "shell": "bash", "x": True})
        assert result.event["fields"] == {
            "pid": 42,
            "namespace": text("agents"),
            "shell": text("bash"),
            "x": True,
        }
        assert result.limits_hit == ()
        assert validate_event(result.event) == []


# --- truncated and hostile ---------------------------------------------------------------------


def test_huge_exec_keeps_identifiers_plain_and_validates() -> None:
    payload = {
        "argv": ["A" * 65_536] * 1024,
        "exe": "E" * 2_000_000,
        "cwd": "\x00" * 100_000,
        "pid": 31337,
        "uid": 0,
        "namespace": "agents",
    }
    result = run(EXEC, payload)
    fields = result.event["fields"]
    assert (fields["pid"], fields["uid"], fields["namespace"]) == (31337, 0, "agents")
    assert fields["exe"]["truncated"] is True and fields["exe"]["length"] == 2_000_000
    assert stored(result) <= Limits().event
    assert valid(result)


def test_many_unknown_fields_do_not_starve_the_known_ones() -> None:
    payload: dict[str, object] = {f"junk{i}": "J" * 65_536 for i in range(1000)}
    payload.update(exe="/bin/sh", pid=9)
    result = run(EXEC, payload)
    assert result.event["fields"] == {"exe": text("/bin/sh"), "pid": 9}
    assert valid(result)


# --- observed_at -------------------------------------------------------------------------------


def test_observed_at_is_untrusted_text() -> None:
    result = run(EXEC, {"pid": 1}, observed_at="2026-12-07T10:00:00Z")
    assert result.event["observed_at"] == text("2026-12-07T10:00:00Z")
    assert result.raw_view["observed_at"] == "2026-12-07T10:00:00Z"
    assert valid(result)
    assert "observed_at" not in run(EXEC, {"pid": 1}).event


def test_long_observed_at_is_cut_and_noted() -> None:
    result = run(EXEC, {}, observed_at="9" * 2_000_000)
    assert result.event["observed_at"] == text("9" * 64, truncated=True, length=2_000_000)
    assert result.limits_hit == ("text_truncated: observed_at",)
    assert valid(result)


@pytest.mark.parametrize(
    "value",
    [datetime.datetime(2026, 12, 7), 1_700_000_000, Loud("2026"), b"2026"],
    ids=["datetime", "int", "str-subclass", "bytes"],
)
def test_observed_at_of_another_type_is_noted_and_left_out(value: object) -> None:
    result = run(EXEC, {}, observed_at=value)
    assert "observed_at" not in result.event
    assert "observed_at" not in result.raw_view
    assert result.limits_hit == ("unsupported_type: observed_at",)
    assert valid(result)


def test_observed_at_counts_against_the_event_cap() -> None:
    limits = Limits(event=20_000)
    result = run(EXEC, {"exe": "E" * 100_000}, observed_at="T" * 1000, limits=limits)
    assert stored(result) <= limits.event
    assert valid(result)


# --- deferred minors of the normalizer --------------------------------------------------------


@pytest.mark.parametrize("empty", [{}, []])
def test_empty_containers_reserve_only_their_size(empty: object) -> None:
    payload: dict[str, object] = {"argv": ["a" * 100] * 1024}
    payload.update({f"e{i}": type(empty)() for i in range(1000)})
    result = normalize("sensor-a", "exec", payload, fingerprint=fp)
    argv = result.event["fields"]["argv"]
    assert len(argv) == 1024
    assert all(not item["truncated"] for item in argv)
    assert all(result.event["fields"][f"e{i}"] == empty for i in range(1000))


def test_at_the_default_limits_every_short_field_keeps_a_record() -> None:
    payload = {f"f{i:04}": "x" * 65_536 for i in range(1024)}
    result = normalize("sensor-a", "text", payload, fingerprint=fp)
    fields = result.event["fields"]
    assert len(fields) == 1024
    assert all(fields[key]["length"] == 65_536 for key in payload)
    assert stored(result) <= Limits().event


# --- property ----------------------------------------------------------------------------------


class _Str(str):
    pass


_leaf = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(10**25), max_value=10**25),
    st.integers(min_value=0, max_value=70_000),
    st.floats(allow_nan=True, allow_infinity=True),
    st.text(max_size=120),
    st.sampled_from(["tcp", "write", "agents", "DEGRADED", "stdout", "a" * 63, "a" * 64]),
    st.binary(max_size=8),
    st.builds(_Str, st.text(max_size=8)),
)
_value = st.recursive(
    _leaf,
    lambda inner: st.one_of(
        st.lists(inner, max_size=6), st.dictionaries(st.text(max_size=6), inner, max_size=4)
    ),
    max_leaves=20,
)
_names = sorted({name for names in REGISTERED_PAIRS.values() for name in names} | {"junk", "x"})
LIMITS = Limits(text=64, event=24_000, nodes=60, depth=5, items=8)


@settings(max_examples=80, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    pair=st.sampled_from(PAIRS),
    payload=st.dictionaries(st.sampled_from(_names), _value, max_size=8),
    observed=st.one_of(st.none(), st.text(max_size=100), st.integers()),
)
def test_every_registered_pair_event_validates(
    pair: tuple[str, str], payload: dict[str, object], observed: object
) -> None:
    for limits in (Limits(), LIMITS):
        result = run(pair, payload, observed_at=observed, limits=limits)
        assert validate_event(result.event) == []
        assert stored(result) <= limits.event


def test_the_largest_envelope_and_notes_fit_the_minimum_event() -> None:
    emoji = "😀"
    payload: dict[str, object] = {f"{i:03}" + "k" * 29 + emoji * 3: (i,) for i in range(100)}
    limits = Limits(event=MIN_EVENT)
    widest = normalize(
        emoji * 32, emoji * 64, payload, fingerprint=fp, limits=limits, observed_at=emoji * 99
    )
    assert stored(widest) <= MIN_EVENT
    assert validate(widest.event, load_schema("event.v1")) == []
    noisiest = run(STATUS, payload, limits=limits, observed_at=emoji * 99)
    assert len(noisiest.limits_hit) == 65  # 64 notes and notes_omitted
    assert max(map(len, noisiest.limits_hit)) <= 180
    assert stored(noisiest) <= MIN_EVENT
    assert validate_event(noisiest.event) == []


@pytest.mark.parametrize("payload", [{"argv": ["a"]}, {"namespace": "agents"}])
def test_a_typed_value_without_a_node_left_is_dropped(payload: dict[str, object]) -> None:
    result = run(EXEC, payload, limits=Limits(nodes=1))
    assert result.event["fields"] == {}
    assert result.limits_hit == (f"nodes: fields['{next(iter(payload))}']",)
    assert validate_event(result.event) == []


@pytest.mark.parametrize("value", [-1, -9, 1.0, True])
@pytest.mark.parametrize("extra", range(12))
def test_a_typed_scalar_that_becomes_none_keeps_its_slot(value: object, extra: int) -> None:
    limits = Limits(event=MIN_EVENT + extra)
    result = run(EXEC, {"argv": [None] * 500, "pid": value}, limits=limits)
    assert "pid" in result.event["fields"]
    assert result.event["fields"]["pid"] is None
    assert valid(result)
