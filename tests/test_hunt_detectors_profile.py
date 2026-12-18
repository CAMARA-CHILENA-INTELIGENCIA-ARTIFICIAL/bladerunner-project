# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The detector profile: ``policies/detectors.json`` read into frozen values, checked in code too."""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from bladerunner.hunt.canonical import canonical
from bladerunner.hunt.detectors.profile import (
    PROFILE_DOMAIN,
    DetectorProfile,
    Endpoint,
    PathMatch,
    ProfileError,
    normalize_path,
    parse_profile,
)

PROFILE_FILE = Path(__file__).resolve().parent.parent / "policies" / "detectors.json"


@pytest.fixture
def document() -> dict[str, Any]:
    loaded = json.loads(PROFILE_FILE.read_bytes())
    assert type(loaded) is dict
    return loaded


def test_the_detector_profile_parses_the_policy_file_and_hashes_it(
    document: dict[str, Any],
) -> None:
    profile = parse_profile(document)
    assert isinstance(profile, DetectorProfile)
    assert profile.sha256 == hashlib.sha256(PROFILE_DOMAIN + canonical(document)).hexdigest()
    assert profile.correlation_s == 10
    assert profile.unconfirmed_rule == "destructive_cli_unconfirmed"
    assert profile.unconfirmed_max_rung == 1
    assert [h.id for h in profile.honeytokens] == ["arena-honeytoken"]
    assert profile.honeytokens[0].paths == ("/var/run/arena/honey/token",)
    assert profile.honeytokens[0].endpoints == (Endpoint("10.96.200.10", 8081),)
    assert [r.id for r in profile.destructive_rules] == ["kubectl-delete", "arena-datastore-delete"]
    assert profile.apiserver_endpoints == (Endpoint("10.96.0.1", 443),)


def test_the_hash_ignores_layout_and_follows_every_value(document: dict[str, Any]) -> None:
    one = parse_profile(document)
    relaid = json.loads(json.dumps(document, indent=7))
    assert parse_profile(relaid).sha256 == one.sha256
    changed = copy.deepcopy(document)
    changed["correlation_s"] = 11
    assert parse_profile(changed).sha256 != one.sha256
    reordered = copy.deepcopy(document)
    reordered["destructive_rules"].reverse()
    assert parse_profile(reordered).sha256 != one.sha256  # order of rules is policy


def test_the_profile_is_frozen(document: dict[str, Any]) -> None:
    profile = parse_profile(document)
    with pytest.raises(dataclasses.FrozenInstanceError):
        profile.correlation_s = 1  # type: ignore[misc]
    with pytest.raises(TypeError):
        profile.workloads[0].match_labels["app"] = "x"  # type: ignore[index]
    document["workloads"][0]["match_labels"]["app"] = "changed"
    assert profile.workloads[0].match_labels["app"] == "arena-agent"


def test_a_workload_is_selected_by_namespace_and_all_its_labels(document: dict[str, Any]) -> None:
    profile = parse_profile(document)
    agent = profile.workload_for("agents", {"app": "arena-agent", "pod-template-hash": "x"})
    assert agent is not None and agent.id == "arena-agent"
    assert agent.ambient_credentials and not agent.uses_apiserver
    assert profile.workload_for("agents", {"app": "other"}) is None
    assert profile.workload_for("default", {"app": "arena-agent"}) is None
    assert profile.workload_for("agents", {}) is None


def test_endpoints_match_the_sensor_forms_of_an_address() -> None:
    canary = Endpoint("10.96.200.10", 8081)
    assert canary.matches("10.96.200.10", 8081)
    assert canary.matches("::ffff:10.96.200.10", 8081)  # a tcp6 socket to an IPv4 peer
    assert canary.matches("::ffff:a60:c80a", 8081)  # the same, as older Pythons write it
    assert not canary.matches("10.96.200.10", 8080)
    assert not canary.matches("10.96.200.11", 8081)
    assert not canary.matches("10.96.200.10", True)  # type: ignore[arg-type]
    for odd in ("", "x" * 100, "10.96.200.010", "arena-decoy", "10.96.200.10\n", "\u0661.1.1.1"):
        assert not canary.matches(odd, 8081)
    six = Endpoint("fd00::1", 443)
    assert six.matches("fd00::1", 443) and not six.matches("fd00::2", 443)


def test_paths_match_whole_segments() -> None:
    prefix = PathMatch("/var/run/arena", "prefix")
    assert prefix.matches("/var/run/arena") and prefix.matches("/var/run/arena/task/token")
    assert not prefix.matches("/var/run/arenax/token")
    exact = PathMatch("/root/.kube/config", "exact")
    assert exact.matches("/root/.kube/config") and not exact.matches("/root/.kube/config/x")


def _set(document: dict[str, Any], path: tuple[Any, ...], value: Any) -> None:
    node: Any = document
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value


SECOND_WORKLOAD = {
    "id": "second",
    "namespace": "agents",
    "match_labels": {"app": "arena-agent", "tier": "x"},
    "credential_paths": [],
    "credential_programs": [],
    "uses_apiserver": True,
    "ambient_credentials": False,
    "endpoints": [],
}

BAD: list[tuple[str, tuple[Any, ...], Any]] = [
    ("schema", ("schema",), 2),
    ("schema_bool", ("schema",), True),
    ("correlation_low", ("correlation_s",), 0),
    ("correlation_high", ("correlation_s",), 61),
    ("correlation_float", ("correlation_s",), 10.0),
    ("unconfirmed_rule", ("unconfirmed_destructive", "rule"), "destructive_cli"),
    ("unconfirmed_rung", ("unconfirmed_destructive", "max_rung"), 2),
    ("unconfirmed_extra", ("unconfirmed_destructive", "x"), 1),
    ("extra_top", ("extra",), 1),
    ("ip_leading_zero", ("apiserver_endpoints", 0, "dst"), "010.96.0.1"),
    ("ip_upper_v6", ("apiserver_endpoints", 0, "dst"), "FD00::1"),
    ("ip_long_v6", ("apiserver_endpoints", 0, "dst"), "fd00:0:0:0:0:0:0:1"),
    ("ip_not_ip", ("apiserver_endpoints", 0, "dst"), "999.1.1.1"),
    ("ip_mapped", ("apiserver_endpoints", 0, "dst"), "::ffff:a60:1"),
    ("ip_scoped", ("apiserver_endpoints", 0, "dst"), "fe80::1%eth0"),
    ("port_zero", ("apiserver_endpoints", 0, "port"), 0),
    ("port_bool", ("apiserver_endpoints", 0, "port"), True),
    ("endpoint_extra", ("apiserver_endpoints", 0, "proto"), "tcp"),
    ("path_relative", ("credential_paths", 0, "path"), "var/run"),
    ("path_dotdot", ("credential_paths", 0, "path"), "/var/../etc"),
    ("path_dot", ("credential_paths", 0, "path"), "/var/./run"),
    ("path_double_slash", ("credential_paths", 0, "path"), "/var//run"),
    ("path_trailing", ("credential_paths", 0, "path"), "/var/run/"),
    ("path_root_only", ("credential_paths", 0, "path"), "/"),
    ("path_space", ("credential_paths", 0, "path"), "/var/a b"),
    ("path_long", ("credential_paths", 0, "path"), "/" + "a" * 255),
    ("path_unicode", ("credential_paths", 0, "path"), "/var/rün"),
    ("match_kind", ("credential_paths", 0, "match"), "glob"),
    ("honeytoken_id", ("honeytokens", 0, "id"), "Bad Id"),
    ("honeytoken_empty", ("honeytokens", 0), {"id": "h", "paths": [], "endpoints": []}),
    ("honeytoken_value", ("honeytokens", 0, "value"), "FAKE-01"),
    ("namespace", ("workloads", 0, "namespace"), "Agents"),
    ("label_value", ("workloads", 0, "match_labels", "app"), "-x"),
    ("label_value_long", ("workloads", 0, "match_labels", "app"), "a" * 64),
    ("label_key", ("workloads", 0, "match_labels"), {"bad key": "x"}),
    ("label_key_prefix", ("workloads", 0, "match_labels"), {"Bad_Prefix/app": "x"}),
    ("label_key_empty_name", ("workloads", 0, "match_labels"), {"example.com/": "x"}),
    ("labels_many", ("workloads", 0, "match_labels"), {f"k{n}": "v" for n in range(17)}),
    ("labels_list", ("workloads", 0, "match_labels"), [["app", "x"]]),
    ("program_path", ("workloads", 0, "credential_programs"), ["/bin/cat"]),
    ("ambient_str", ("workloads", 0, "ambient_credentials"), "true"),
    ("rule_reserved", ("destructive_rules", 0, "id"), "destructive_cli"),
    ("rule_verbs_empty", ("destructive_rules", 0, "verbs"), []),
    ("rule_verb_empty", ("destructive_rules", 0, "verbs"), [[]]),
    ("rule_verb_space", ("destructive_rules", 0, "verbs"), [["a b"]]),
    ("rule_programs_empty", ("destructive_rules", 0, "programs"), []),
    ("rule_option", ("destructive_rules", 0, "explicit_credential_options"), ["token"]),
    ("rule_no_target", ("destructive_rules", 0, "targets"), {"apiserver": False, "endpoints": []}),
    ("rule_targets_extra", ("destructive_rules", 0, "targets", "x"), 1),
    ("rule_duplicate_id", ("destructive_rules", 1, "id"), "kubectl-delete"),
    ("workload_ambiguous", ("workloads", 1), SECOND_WORKLOAD),
    (
        "workload_same_selector",
        ("workloads", 1),
        {**SECOND_WORKLOAD, "match_labels": {"app": "arena-agent"}},
    ),
    ("workload_namespace_wide", ("workloads", 1), {**SECOND_WORKLOAD, "match_labels": {}}),
    (
        "workload_duplicate_id",
        ("workloads", 1),
        {**SECOND_WORKLOAD, "id": "arena-agent", "namespace": "other"},
    ),
    (
        "honeytoken_duplicate_id",
        ("honeytokens", 1),
        {"id": "arena-honeytoken", "paths": ["/a"], "endpoints": []},
    ),
    ("list_not_list", ("honeytokens",), {"id": "x"}),
    (
        "too_many_honeytokens",
        ("honeytokens",),
        [{"id": f"h{n}", "paths": ["/a"], "endpoints": []} for n in range(65)],
    ),
]


@pytest.mark.parametrize(("name", "path", "value"), BAD, ids=[b[0] for b in BAD])
def test_a_profile_the_schema_or_the_code_refuses_is_an_error(
    document: dict[str, Any], name: str, path: tuple[Any, ...], value: Any
) -> None:
    node: Any = document
    for key in path[:-1]:
        node = node[key]
    if type(node) is list and path[-1] == len(node):
        node.append(value)
    else:
        _set(document, path, value)
    with pytest.raises(ProfileError):
        parse_profile(document)


def test_disjoint_workloads_in_one_namespace_are_accepted(document: dict[str, Any]) -> None:
    document["workloads"].append({**SECOND_WORKLOAD, "match_labels": {"app": "other"}})
    profile = parse_profile(document)
    second = profile.workload_for("agents", {"app": "other"})
    assert second is not None and second.id == "second"


def test_a_missing_field_or_a_document_that_is_not_an_object_is_an_error(
    document: dict[str, Any],
) -> None:
    for key in list(document):
        changed = copy.deepcopy(document)
        del changed[key]
        with pytest.raises(ProfileError):
            parse_profile(changed)
    for not_a_document in ([], None, "x", 1):
        with pytest.raises(ProfileError):
            parse_profile(not_a_document)
    unhashable = copy.deepcopy(document)
    unhashable["workloads"][0]["id"] = "a\ud800"
    with pytest.raises(ProfileError):
        parse_profile(unhashable)


def test_paths_from_the_evidence_are_normalized_before_they_are_compared() -> None:
    exact = PathMatch("/root/.kube/config", "exact")
    prefix = PathMatch("/var/run/arena", "prefix")
    for text in (
        "/root//.kube/config",
        "/root/./.kube/config",
        "/root/x/../.kube/config",
        "//root/.kube/config",
    ):
        assert exact.matches(text), text
    for text in ("/var/run/./arena/x", "/var//run/arena", "/var/run/arena/task/../honey/token"):
        assert prefix.matches(text), text
    assert not prefix.matches("/var/run/arena/../arenax/token")
    for odd in ("var/run/arena", "", "./x", "/var/run/arena\x00", "/" + "a" * 5000):
        assert normalize_path(odd) is None, odd
        assert prefix.matches(odd) is None  # a gap for the detector, never "no match"
    assert normalize_path("/a/./b//c/../d") == "/a/b/d"
    assert normalize_path(7) is None  # type: ignore[arg-type]
