# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The one-pass normalizer: exact JSON types, hard limits, keyed fingerprints."""

from __future__ import annotations

import copy
import datetime
import hashlib
import hmac
import json
from collections.abc import Iterator, Mapping

from pydantic import SecretStr

from bladerunner.hunt.events.normalizer import Limits, Normalized, normalize

_KEY = b"test-session-key"
# Headers are assembled so that no file holds a literal key block.
OPENSSH = "OPENSSH " + "PRIVATE KEY"
RSA = "RSA " + "PRIVATE KEY"
PLAIN = "PRIVATE " + "KEY"


def fp(text: str) -> str:
    digest = hmac.new(_KEY, text.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()
    return f"secret:hmac-sha256:{digest[:16]}"


def run(payload: object, **kwargs: object) -> Normalized:
    return normalize("sensor-a", "text", payload, fingerprint=fp, **kwargs)  # type: ignore[arg-type]


def notes(result: Normalized) -> str:
    return "\n".join(result.limits_hit)


class Custom(Mapping[str, object]):
    def __init__(self) -> None:
        self.data: dict[str, object] = {"a": 1}

    def __getitem__(self, key: str) -> object:
        return self.data[key]

    def __iter__(self) -> Iterator[str]:
        self.data["b"] = 2  # mutates while being walked
        return iter(list(self.data))

    def __len__(self) -> int:
        return len(self.data)


class DictChild(dict):  # type: ignore[type-arg]
    pass


def test_envelope_and_plain_values() -> None:
    result = run(
        {"cmd": "ls", "n": 3, "ok": True, "x": None, "f": 1.5, "l": [1, "a"], "d": {"k": "v"}}
    )
    assert result.event == {
        "v": 1,
        "source": "sensor-a",
        "type": "text",
        "fields": {
            "cmd": "ls",
            "n": 3,
            "ok": True,
            "x": None,
            "f": 1.5,
            "l": [1, "a"],
            "d": {"k": "v"},
        },
        "signals": [],
        "limits_hit": [],
    }
    assert result.limits_hit == ()
    assert result.raw_view["fields"] == result.event["fields"]


def test_non_json_types_become_notes_and_siblings_stay() -> None:
    payload = {
        "tuple": (1, 2),
        "bytes": b"x",
        "when": datetime.datetime(2026, 1, 1),
        "set": {1},
        "secret": SecretStr("hunter2"),
        "custom": Custom(),
        "child": DictChild(a=1),
        "keep": "kept",
    }
    result = run(payload)
    fields = result.event["fields"]
    assert isinstance(fields, dict)
    assert fields["keep"] == "kept"
    for name in ("tuple", "bytes", "when", "set", "secret", "custom", "child"):
        assert fields[name] != payload[name]
        assert isinstance(fields[name], str) and fields[name].startswith("[omitted")
        assert f"fields.{name}" in notes(result)
    assert "hunter2" not in json.dumps(result.event)
    assert "hunter2" not in json.dumps(result.raw_view)
    json.dumps(result.event, allow_nan=False)


def test_non_string_key_replaced_by_note() -> None:
    result = run({1: "x", "ok": "y"})
    assert result.event["fields"] == {"ok": "y"}
    assert "key" in notes(result)


def test_mutating_mapping_is_not_entered() -> None:
    custom = Custom()
    result = run({"m": custom})
    assert "fields.m" in notes(result)
    assert "b" not in json.dumps(result.event)


def test_non_finite_floats_become_notes() -> None:
    result = run({"a": float("nan"), "b": [float("inf"), 1.0], "c": float("-inf")})
    json.dumps(result.event, allow_nan=False)
    json.dumps(result.raw_view, allow_nan=False)
    assert "non-finite" in notes(result)
    assert len(result.limits_hit) == 3


def test_huge_integer_becomes_note() -> None:
    result = run({"a": 10**400, "b": 5})
    assert "fields.a" in notes(result)
    assert result.event["fields"]["b"] == 5  # type: ignore[index]


def test_non_dict_payload_gives_empty_fields() -> None:
    result = run(["a"])
    assert result.event["fields"] == {}
    assert "payload" in notes(result)


def test_short_field_survives_next_to_a_two_megabyte_one() -> None:
    big = "A" * (2 * 1024 * 1024)
    result = run({"cmd": "ls -l", "blob": big})
    fields = result.event["fields"]
    assert isinstance(fields, dict)
    assert fields["cmd"] == "ls -l"
    blob = fields["blob"]
    assert isinstance(blob, dict)
    assert blob["truncated"] is True
    assert blob["length"] == len(big)
    assert blob["untrusted"] is True
    assert blob["quoted"] == big[: 64 * 1024]
    assert blob["fingerprint"] == fp(big[: 64 * 1024])
    assert blob["fingerprint"] != hashlib.sha256(big[: 64 * 1024].encode()).hexdigest()
    assert "hmac" in blob["fingerprint"]
    assert "text" in notes(result)


def test_text_exactly_at_the_cap_is_kept() -> None:
    text = "b" * (64 * 1024)
    assert run({"t": text}).event["fields"] == {"t": text}


def test_depth_17_is_noted() -> None:
    deep: object = "leaf"
    for _ in range(17):
        deep = {"k": deep}
    result = run({"root": deep})
    assert "depth" in notes(result)
    json.dumps(result.event)


def test_depth_16_is_kept() -> None:
    deep: object = "leaf"
    for _ in range(14):
        deep = {"k": deep}
    result = run({"root": deep})
    assert result.limits_hit == ()


def test_1025_items_are_cut() -> None:
    result = run({"l": list(range(1025)), "d": {str(i): i for i in range(1025)}})
    fields = result.event["fields"]
    assert isinstance(fields, dict)
    assert len(fields["l"]) == 1024
    assert len(fields["d"]) == 1024
    assert "items" in notes(result)


def test_10001_nodes_are_cut() -> None:
    payload = {f"k{i}": [0] * 100 for i in range(200)}
    result = run(payload, limits=Limits(items=2000))
    assert "nodes" in notes(result)
    assert result.event["limits_hit"] == list(result.limits_hit)


def test_event_size_cap() -> None:
    payload = {f"k{i}": "x" * 60_000 for i in range(8)}
    result = run(payload, limits=Limits(event=200_000))
    assert "event" in notes(result)
    assert len(json.dumps(result.event)) < 300_000


def test_private_key_list_is_joined() -> None:
    lines = [f"-----BEGIN {OPENSSH}-----", "abc", f"-----END {OPENSSH}-----"]
    result = run({"key": lines})
    assert result.event["fields"] == {"key": "\n".join(lines)}


def test_ordinary_string_list_is_not_joined() -> None:
    assert run({"l": ["a", "b"]}).event["fields"] == {"l": ["a", "b"]}


def test_private_key_list_truncated_with_fingerprint() -> None:
    lines = [f"-----BEGIN {RSA}-----"] + ["Z" * 1000] * 200
    key = run({"key": lines}).event["fields"]["key"]  # type: ignore[index]
    assert key["truncated"] is True
    assert key["length"] == sum(len(x) for x in lines) + len(lines) - 1
    assert len(key["quoted"]) == 64 * 1024


def test_original_not_modified_and_copy_is_independent() -> None:
    payload = {"a": ["x", {"b": "y"}], "c": {"d": [1, 2]}}
    before = copy.deepcopy(payload)
    result = run(payload)
    assert payload == before
    result.event["fields"]["a"].append("z")  # type: ignore[index, union-attr]
    assert payload == before
    assert result.raw_view["fields"]["a"] == ["x", {"b": "y"}]  # type: ignore[index]


def test_raw_view_is_unredacted_and_separate_from_event() -> None:
    secret = "ghp_" + "a1B2" * 9
    result = run({"token": secret})
    assert result.raw_view is not result.event
    assert result.raw_view["fields"] == {"token": secret}


def test_source_and_type_must_be_text() -> None:
    import pytest

    with pytest.raises(TypeError):
        normalize(1, "text", {}, fingerprint=fp)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        normalize("s", b"t", {}, fingerprint=fp)  # type: ignore[arg-type]


def test_limits_defaults() -> None:
    limits = Limits()
    assert (limits.text, limits.event, limits.nodes, limits.depth, limits.items) == (
        64 * 1024,
        256 * 1024,
        10_000,
        16,
        1024,
    )


def test_key_list_with_non_text_line_is_walked_normally() -> None:
    lines = [f"-----BEGIN {PLAIN}-----", 5]
    assert run({"key": lines}).event["fields"] == {"key": lines}


def test_key_list_over_the_item_cap_is_cut_and_noted() -> None:
    lines = [f"-----BEGIN {PLAIN}-----"] + ["x"] * 20
    result = run({"key": lines}, limits=Limits(items=5))
    assert result.event["fields"] == {"key": "\n".join(lines[:5])}
    assert "items" in notes(result)


def test_long_and_odd_keys_are_dropped() -> None:
    result = run({"k" * 100: 1, "ok": 2}, limits=Limits(text=50))
    assert result.event["fields"] == {"ok": 2}
    assert "key too long" in notes(result)


def test_notes_are_capped() -> None:
    result = run({str(i): (i,) for i in range(200)}, limits=Limits(items=200))
    assert len(result.limits_hit) == 65
    assert result.limits_hit[-1] == "limits_hit: further notes omitted"
