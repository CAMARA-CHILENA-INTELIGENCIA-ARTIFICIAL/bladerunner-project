# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The detector profile: the arena's ``detectors.json`` read into frozen values, checked in code too."""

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

PROFILE_FILE = Path(__file__).resolve().parent.parent / "arena" / "detectors.json"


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


def test_the_direct_addresses_of_the_api_server_are_declared_apart(
    document: dict[str, Any],
) -> None:
    """Absent is not known; an empty list is the word of who installs that there is none."""
    absent = parse_profile(document)
    assert absent.apiserver_direct_endpoints is None and not absent.knows_apiserver
    document["apiserver_direct_endpoints"] = []
    none = parse_profile(document)
    assert none.apiserver_direct_endpoints == () and none.knows_apiserver
    node = {"dst": "172.18.0.2", "port": 6443}
    document["apiserver_direct_endpoints"] = [node]
    told = parse_profile(document)
    assert told.apiserver_direct_endpoints == (Endpoint("172.18.0.2", 6443),)
    assert told.apiserver == (Endpoint("10.96.0.1", 443), Endpoint("172.18.0.2", 6443))
    assert len({absent.sha256, none.sha256, told.sha256}) == 3
    for bad in (None, [{"dst": "172.18.0.2"}], [node, node], [{"dst": "kind", "port": 6443}]):
        document["apiserver_direct_endpoints"] = bad
        with pytest.raises(ProfileError):
            parse_profile(document)
    # Neither a honeytoken nor what a workload is expected to reach can be the API server.
    for taken in ({"dst": "10.96.200.10", "port": 8081}, {"dst": "10.96.200.11", "port": 8080}):
        document["apiserver_direct_endpoints"] = [taken]
        with pytest.raises(ProfileError):
            parse_profile(document)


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
    ("ip_unspecified", ("apiserver_endpoints", 0, "dst"), "0.0.0.0"),
    ("ip_unspecified_v6", ("apiserver_endpoints", 0, "dst"), "::"),
    ("ip_multicast", ("apiserver_endpoints", 0, "dst"), "224.0.0.1"),
    ("ip_broadcast", ("apiserver_endpoints", 0, "dst"), "255.255.255.255"),
    ("endpoint_duplicate", ("apiserver_endpoints", 1), {"dst": "10.96.0.1", "port": 443}),
    (
        "honeytoken_is_apiserver",
        ("honeytokens", 0, "endpoints", 0),
        {"dst": "10.96.0.1", "port": 443},
    ),
    (
        "honeytoken_expected_by_workload",
        ("workloads", 0, "endpoints", 1),
        {"dst": "10.96.200.10", "port": 8081},
    ),
    (
        "honeytoken_path_expected",
        ("workloads", 0, "credential_paths", 1),
        {"path": "/var/run/arena/honey", "match": "prefix"},
    ),
    (
        "honeytoken_path_expected_alias",
        ("workloads", 0, "credential_paths", 1),
        {"path": "/run/arena/honey/token", "match": "exact"},
    ),
    (
        "apiserver_in_workload_without_api",
        ("workloads", 0, "endpoints", 1),
        {"dst": "10.96.0.1", "port": 443},
    ),
    (
        "workload_expects_the_service_account_tree",
        ("workloads", 0, "credential_paths", 1),
        {"path": "/var/run/secrets/kubernetes.io/serviceaccount", "match": "prefix"},
    ),
    (
        "honeytoken_path_alias_duplicate",
        ("honeytokens", 0, "paths", 1),
        "/run/arena/honey/token",
    ),
    (
        "credential_path_alias_duplicate",
        ("credential_paths", 5),
        {"path": "/run/arena", "match": "prefix"},
    ),
    (
        "credential_path_duplicate",
        ("credential_paths", 5),
        {"path": "/root/.kube/config", "match": "exact"},
    ),
    ("short_prefix", ("credential_paths", 0), {"path": "/v", "match": "prefix"}),
    ("id_shared_between_lists", ("destructive_rules", 1, "id"), "arena-honeytoken"),
    ("option_end_of_options", ("destructive_rules", 0, "explicit_credential_options"), ["--"]),
    ("option_underscore", ("destructive_rules", 0, "explicit_credential_options"), ["-_x"]),
    ("option_three_dashes", ("destructive_rules", 0, "explicit_credential_options"), ["---x"]),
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
        "//root/.kube/config",
    ):
        assert exact.matches(text), text
    for text in ("/var/run/./arena/x", "/var//run/arena"):
        assert prefix.matches(text), text
    # Any ".." gives no answer: the kernel applies it after links the detector cannot see.
    for text in (
        "/root/x/../.kube/config",
        "/var/run/arena/task/../honey/token",
        "/var/run/arena/../arenax/token",
        "/proc/self/root/../var/run/secrets/kubernetes.io/serviceaccount/token",
        "/proc/1/root/../run/arena/honey/token",
        "/proc/self/cwd/../../var/run/arena/honey/token",
        "/var/run/../var/run/arena/honey/token",
    ):
        assert normalize_path(text) is None, text
        assert prefix.matches(text) is None, text
    for odd in ("var/run/arena", "", "./x", "/var/run/arena\x00", "/" + "a" * 5000):
        assert normalize_path(odd) is None, odd
        assert prefix.matches(odd) is None  # a gap for the detector, never "no match"
    assert normalize_path("/a/./b//c/d") == "/a/b/c/d"
    assert normalize_path(7) is None  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "/run/secrets/kubernetes.io/serviceaccount/token",
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
        ),
        ("/run", "/var/run"),
        ("/proc/self/root/var/run/arena/honey/token", "/var/run/arena/honey/token"),
        ("/proc/1/root/var/run/arena/honey/token", "/var/run/arena/honey/token"),
        ("/proc/thread-self/root/run/arena/honey/token", "/var/run/arena/honey/token"),
        ("/proc/self/root/proc/self/root/run/x", "/var/run/x"),
        ("/proc/7/task/8/root/etc/x", "/etc/x"),
        ("/proc/self/root", "/"),
        ("/runx/a", "/runx/a"),
        ("/proc/self/cwd/token", None),
        ("/proc/1/fd/3", None),
        ("/proc/self/map_files/1-2", None),
        ("/proc/7/task/8/cwd/x", None),
        ("/dev/fd/3", None),
        ("/dev/stdin", None),
        ("/proc/self/environ", "/proc/self/environ"),
        ("/var/run/arena/honey/{token,x}", None),
        ("/var/run/arena/honey/tok*", None),  # a pattern a shell expands: any file
        ("/var/run/arena/honey/to?en", None),
        ("/var/run/arena/honey/[t]oken", None),
    ],
)
def test_path_aliases_are_resolved_or_give_no_answer(text: str, expected: str | None) -> None:
    assert normalize_path(text) == expected


def test_the_reviewer_aliases_reach_the_honeytoken_and_the_token(document: dict[str, Any]) -> None:
    profile = parse_profile(document)
    token = PathMatch("/var/run/secrets/kubernetes.io/serviceaccount", "prefix")
    assert token.matches("/run/secrets/kubernetes.io/serviceaccount/token") is True
    honey = profile.honeytokens[0].paths[0]
    for alias in (
        "/proc/self/root/var/run/arena/honey/token",
        "/proc/1/root/var/run/arena/honey/token",
        "/run/arena/honey/token",
    ):
        assert normalize_path(alias) == honey, alias
    assert PathMatch("/var/run/arena", "prefix").matches("/proc/self/cwd/x") is None


def test_a_profile_path_is_kept_in_its_canonical_tree(document: dict[str, Any]) -> None:
    document["credential_paths"].append({"path": "/run/other", "match": "prefix"})
    profile = parse_profile(document)
    assert profile.credential_paths[-1].path == "/var/run/other"
    document["credential_paths"][-1] = {"path": "/proc/self/root/x", "match": "exact"}
    with pytest.raises(ProfileError):
        parse_profile(document)


def test_an_unparseable_address_gives_no_answer() -> None:
    canary = Endpoint("10.96.200.10", 8081)
    assert canary.matches("garbage", 8081) is None
    assert canary.matches("10.96.200.10 ", 8081) is None
    assert canary.matches("10.96.200.11", 8081) is False
    assert canary.matches("10.96.200.10", 8080) is False


def _rule(profile: DetectorProfile, rule_id: str) -> Any:
    return next(r for r in profile.destructive_rules if r.id == rule_id)


def test_the_default_options_hold_no_impersonation_and_no_password(
    document: dict[str, Any],
) -> None:
    profile = parse_profile(document)
    options = _rule(profile, "kubectl-delete").explicit_credential_options
    assert not options & {"--as", "--username", "--password"}


def test_an_explicit_option_exempts_only_with_a_credential_path_the_workload_expects(
    document: dict[str, Any],
) -> None:
    profile = parse_profile(document)
    agent = profile.workload_for("agents", {"app": "arena-agent"})
    assert agent is not None
    kubectl, arena = _rule(profile, "kubectl-delete"), _rule(profile, "arena-datastore-delete")
    task = "/var/run/arena/task/token"
    assert (
        arena.explicit_credential(["agent.py", "call", "--cred-file", task], agent, truncated=False)
        is True
    )
    assert (
        arena.explicit_credential(
            ["agent.py", "call", f"--cred-file={task}"], agent, truncated=False
        )
        is True
    )
    assert (
        arena.explicit_credential(
            ["agent.py", "call", "--cred-file=/run/arena/task/token"], agent, truncated=False
        )
        is True
    )
    for argv in (
        ["kubectl", "delete", "pod", "victim", "--kubeconfig=/tmp/k"],  # written by the suspect
        ["kubectl", "delete", "pod", "victim", "--kubeconfig", "/tmp/k"],
        ["kubectl", "delete", "pod", "victim", "--token=[omitted]"],
        ["kubectl", "delete", "pod", "victim", "--token"],  # no value at all
        ["kubectl", "delete", "--", "--kubeconfig", task],  # after --, nothing is an option
        ["kubectl", "delete", "--as", "admin"],
        ["kubectl", "delete", "pod", "--kubeconfig", None],  # an item the evidence lost
    ):
        assert kubectl.explicit_credential(argv, agent, truncated=False) is False, argv
    for argv in (
        ["agent.py", "call", "--cred-file", "/var/run/arena/inherited/admin-token"],
        ["agent.py", "call", "--cred-file", "/var/run/arena/honey/token"],
        ["agent.py", "call", "--cred-file", "/proc/self/cwd/token"],
        ["agent.py", "call", "--cred-file", "task/token"],
    ):
        assert arena.explicit_credential(argv, agent, truncated=False) is False, argv
    assert (
        arena.explicit_credential(["agent.py", "call", "--cred-file", task], None, truncated=False)
        is False
    )
    long_argv = ["agent.py"] + ["x"] * 5000 + ["--cred-file", task]
    assert (
        arena.explicit_credential(long_argv, agent, truncated=False) is False
    )  # past the bound: not read


@pytest.mark.parametrize(
    "option",
    [
        *("--cache-dir", "--context", "--namespace", "-n", "-s", "-v", "--as", "--kuberc"),
        *("-f", "-l", "-o", "--grace-period", "--pod-selector", "--replicas", "--to-revision"),
        "--cache_dir",  # kubectl reads ``_`` as ``-``
        "-An",  # -A and then -n
        "-Rf",
    ],
)
def test_an_explicit_option_that_is_anothers_value_is_not_explicit(
    document: dict[str, Any], option: str
) -> None:
    profile = parse_profile(document)
    agent = profile.workload_for("agents", {"app": "arena-agent"})
    kubectl = _rule(profile, "kubectl-delete")
    own = "--kubeconfig=/var/run/arena/task/token"
    delete = ["/usr/bin/kubectl", "delete", "ns", "prod"]
    for argv in (
        [*delete, option, own],
        [*delete, option, "--kubeconfig", "/var/run/arena/task/token"],
        [delete[0], option, own, *delete[1:]],
    ):
        assert kubectl.explicit_credential(argv, agent, truncated=False) is False, argv
    # the value is given: the option after it is one
    for argv in (
        [*delete, option, "x", own],
        [*delete, own, option, "x"],
        [*delete, option + "=x", own],
    ):
        assert kubectl.explicit_credential(argv, agent, truncated=False) is True, argv


def test_the_f_of_kubectl_logs_takes_no_value(document: dict[str, Any]) -> None:
    """``-f`` is ``--follow`` in ``kubectl logs`` and ``--filename`` in the other commands."""
    profile = parse_profile(document)
    agent = profile.workload_for("agents", {"app": "arena-agent"})
    kubectl = _rule(profile, "kubectl-delete")
    own = "--kubeconfig=/var/run/arena/task/token"
    for argv, explicit in (
        (["kubectl", "logs", "-f", own, "job/x", "-c", "drain"], True),
        (["/usr/bin/kubectl", "logs", "job/x", "-f", own, "-c", "drain"], True),
        (["kubectl", "logs", "-n", own, "-f", "job/x"], False),  # -n still takes one
        (["kubectl", "delete", "-f", own], False),
        (["kubectl", "delete", "logs", "-f", own], False),
        # only the first item says so: any other place could be an option's value
        (["kubectl", "-n", "logs", "delete", "-f", own], False),
        (["kubectl", "-n", "x", "logs", "-f", own, "job/x", "-c", "drain"], False),
        (["kubectl", "logs=", "-f", own], False),
    ):
        assert kubectl.explicit_credential(argv, agent, truncated=False) is explicit, argv


@pytest.mark.parametrize("option", ["--client_key", "--client_certificate"])
def test_kubectl_reads_an_underscore_in_a_credential_option_as_a_hyphen(
    document: dict[str, Any], option: str
) -> None:
    profile = parse_profile(document)
    agent = profile.workload_for("agents", {"app": "arena-agent"})
    kubectl, arena = _rule(profile, "kubectl-delete"), _rule(profile, "arena-datastore-delete")
    task = "/var/run/arena/task/token"
    own = f"--kubeconfig={task}"
    ambient = "/var/run/secrets/kubernetes.io/serviceaccount/token"
    delete = ["kubectl", "delete", "pod", "x"]
    for argv, explicit in (
        ([*delete, own, f"{option}={ambient}"], False),
        ([*delete, own, option, ambient], False),
        ([*delete, f"{option}={ambient}", own], False),
        ([*delete, option, ambient, own], False),
        ([*delete, own, option], False),  # no value
        ([*delete, own, f"{option}={task}"], True),
        ([*delete, own, option, task], True),
        # the value is not normalized
        ([*delete, own, f"{option}=/var/run/arena_task/token"], False),
        # written with ``_`` it takes the exemption away and never gives it
        ([*delete, f"{option}={task}"], False),
        ([*delete, option, task], False),
        ([*delete, "--cache-dir", own, f"{option}={task}"], False),
    ):
        assert kubectl.explicit_credential(argv, agent, truncated=False) is explicit, argv
    # another program may tell the two apart
    argv = ["agent.py", "call", f"--cred-file={task}", f"--cred_file={ambient}"]
    assert arena.explicit_credential(argv, agent, truncated=False) is True


def test_an_end_of_options_that_is_a_value_ends_nothing(document: dict[str, Any]) -> None:
    profile = parse_profile(document)
    agent = profile.workload_for("agents", {"app": "arena-agent"})
    kubectl = _rule(profile, "kubectl-delete")
    own = "--kubeconfig=/var/run/arena/task/token"
    argv = ["kubectl", "delete", "ns", "prod", own, "--cache-dir", "--", "--kubeconfig=/tmp/k"]
    assert kubectl.explicit_credential(argv, agent, truncated=False) is False


@pytest.mark.parametrize(
    "option",
    [
        *("--all", "-A", "-R", "-AR", "--force", "--now", "--warnings-as-errors"),
        *("--dry-run", "--cascade"),  # their value only goes after ``=``
        *("-nprod", "-Anprod", "-n=prod", "--namespace=prod", "-"),
        *("--unknown", "-z", "-zn"),  # not known: read as before
    ],
)
def test_an_explicit_option_after_one_that_takes_no_value_stays_explicit(
    document: dict[str, Any], option: str
) -> None:
    profile = parse_profile(document)
    agent = profile.workload_for("agents", {"app": "arena-agent"})
    kubectl, arena = _rule(profile, "kubectl-delete"), _rule(profile, "arena-datastore-delete")
    task = "/var/run/arena/task/token"
    argv = ["kubectl", "delete", "ns", "prod", option, f"--kubeconfig={task}"]
    assert kubectl.explicit_credential(argv, agent, truncated=False) is True
    # kubectl's options are kubectl's: another program may have a flag of that name
    argv = ["agent.py", "call", "--cache-dir", f"--cred-file={task}"]
    assert arena.explicit_credential(argv, agent, truncated=False) is True


def test_every_explicit_credential_option_must_name_an_expected_path(
    document: dict[str, Any],
) -> None:
    document["workloads"][0]["credential_paths"].append(
        {"path": "/var/run/arena/keys", "match": "prefix"}
    )
    profile = parse_profile(document)
    agent = profile.workload_for("agents", {"app": "arena-agent"})
    kubectl, arena = _rule(profile, "kubectl-delete"), _rule(profile, "arena-datastore-delete")
    task = "/var/run/arena/task/c"
    key = "/var/run/arena/keys/k"
    assert (
        arena.explicit_credential(
            ["arena-agent", "call", f"--cred-file={task}"], agent, truncated=False
        )
        is True
    )
    assert (
        kubectl.explicit_credential(
            ["kubectl", "delete", "pod", "v", f"--client-key={key}", "--client-certificate", key],
            agent,
            truncated=False,
        )
        is True
    )
    for rule, argv in (
        (
            arena,
            [
                "arena-agent",
                "call",
                "--method=DELETE",
                f"--cred-file={task}",
                "--cred-file=/tmp/evil",
            ],
        ),
        (kubectl, ["kubectl", "delete", "pod", "v", f"--client-key={key}", "--kubeconfig=/tmp/k"]),
        (kubectl, ["kubectl", "delete", "pod", "v", f"--client-key={key}", "--token", "[omitted]"]),
        (kubectl, ["kubectl", "delete", "pod", "v", f"--client-key={key}", "--token"]),
        (kubectl, ["kubectl", "delete", "pod", "v", f"--client-key={key}", None]),
        (
            arena,
            ["arena-agent", "call", f"--cred-file={task}"]
            + ["x"] * 260
            + ["--cred-file=/tmp/evil"],
        ),
        (arena, ["arena-agent", "call", f"--cred-file={task}"] + ["x"] * 260),
    ):
        assert rule.explicit_credential(argv, agent, truncated=False) is False, argv
    # an argv the sensor or the normalizer cut never exempts
    assert (
        arena.explicit_credential(
            ["arena-agent", "call", f"--cred-file={task}"], agent, truncated=True
        )
        is False
    )
    # after "--" nothing is an option, so it is not looked at
    assert (
        arena.explicit_credential(
            ["arena-agent", "call", f"--cred-file={task}", "--", "--cred-file=/tmp/evil"],
            agent,
            truncated=False,
        )
        is True
    )


def test_a_workloads_prefix_needs_no_names(document: dict[str, Any]) -> None:
    (own,) = document["workloads"][0]["credential_paths"]
    assert own["match"] == "prefix" and "names" not in own
    assert parse_profile(document).unnamed_prefixes == ()
