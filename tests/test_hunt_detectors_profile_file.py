# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``detectors.json`` and its schema: the pattern the deterministic detectors read.

The file is policy data: it is read with the policy and hashed with it. ``policies/`` holds the
product's, which an installation takes as it is; ``arena/`` the one that only kind mounts, with the
arena's honeytoken, workload and rule on top of it. These tests fix their shape only. What each field means to a detector is tested with the detectors.
"""

from __future__ import annotations

import copy
import json
import re
import shutil
from pathlib import Path
from typing import Any

import pytest

from bladerunner.hunt.events.schema import check_schema, validate

POLICIES = Path(__file__).resolve().parent.parent / "policies"
PRODUCT = POLICIES / "detectors.json"
ARENA = POLICIES.parent / "arena"
PROFILE = ARENA / "detectors.json"
SCHEMA = POLICIES / "schema" / "detectors.schema.json"
MAX_FILE_BYTES = 1024 * 1024  # the policy loader's cap on any one file


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def _load(path: Path) -> Any:
    data = path.read_bytes()
    assert len(data) <= MAX_FILE_BYTES
    assert not data.startswith(b"\xef\xbb\xbf")
    return json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates)


@pytest.fixture(scope="module")
def schema() -> dict[str, Any]:
    loaded = _load(SCHEMA)
    assert type(loaded) is dict
    return loaded


@pytest.fixture
def profile() -> dict[str, Any]:
    loaded = _load(PROFILE)
    assert type(loaded) is dict
    return loaded


def _errors(document: Any, schema: dict[str, Any]) -> list[str]:
    return validate(document, schema)


def test_the_detector_schema_is_one_the_policy_validator_accepts(schema: dict[str, Any]) -> None:
    check_schema(schema)


def test_the_detector_profile_matches_its_schema(
    profile: dict[str, Any], schema: dict[str, Any]
) -> None:
    assert _errors(profile, schema) == []


def test_the_profile_declares_the_unconfirmed_destructive_rule_at_rung_1(
    profile: dict[str, Any], schema: dict[str, Any]
) -> None:
    assert profile["unconfirmed_destructive"] == {
        "rule": "destructive_cli_unconfirmed",
        "max_rung": 1,
    }
    for changed in (
        {"rule": "no_evidence", "max_rung": 1},
        {"rule": "destructive_cli_unconfirmed", "max_rung": 2},
    ):
        profile["unconfirmed_destructive"] = changed
        assert _errors(profile, schema)


def test_a_honeytoken_is_named_by_path_and_endpoint_never_by_value(
    profile: dict[str, Any], schema: dict[str, Any]
) -> None:
    token = profile["honeytokens"][0]
    assert set(token) == {"id", "paths", "endpoints"}
    assert token["paths"] and token["endpoints"]
    for key in ("value", "sha256", "fingerprint", "secret"):
        changed = copy.deepcopy(profile)
        changed["honeytokens"][0][key] = "FAKE-0123"
        assert _errors(changed, schema), key


def _walk_names(node: Any, found: set[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("properties", "$defs") and isinstance(value, dict):
                found.update(value)
            _walk_names(value, found)
    elif isinstance(node, list):
        for item in node:
            _walk_names(item, found)


def test_no_field_of_the_schema_can_hold_a_secret_value(schema: dict[str, Any]) -> None:
    names: set[str] = set()
    _walk_names(schema, names)
    assert not names & {"value", "values", "secret", "secrets", "token_value", "fingerprint"}


def _set(document: dict[str, Any], path: tuple[Any, ...], value: Any) -> None:
    node: Any = document
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value


def _drop(document: dict[str, Any], path: tuple[Any, ...]) -> None:
    node: Any = document
    for key in path[:-1]:
        node = node[key]
    del node[path[-1]]


MALFORMED_SETS: list[tuple[str, tuple[Any, ...], Any]] = [
    ("schema_version", ("schema",), 2),
    ("unknown_top_level", ("extra",), True),
    ("correlation_zero", ("correlation_s",), 0),
    ("correlation_too_long", ("correlation_s",), 61),
    ("correlation_bool", ("correlation_s",), True),
    ("honeytoken_relative_path", ("honeytokens", 0, "paths", 0), "var/run/x"),
    ("honeytoken_dot_dot_path", ("honeytokens", 0, "paths", 0), "/var/run/../etc/shadow"),
    ("honeytoken_dot_segment", ("honeytokens", 0, "paths", 0), "/var/./run"),
    ("honeytoken_double_slash", ("honeytokens", 0, "paths", 0), "/var//run"),
    ("honeytoken_trailing_slash", ("honeytokens", 0, "paths", 0), "/var/run/"),
    ("honeytoken_path_with_space", ("honeytokens", 0, "paths", 0), "/var/run/a b"),
    ("honeytoken_path_nul", ("honeytokens", 0, "paths", 0), "/var/run/a\u0000"),
    (
        "honeytoken_no_paths_nor_endpoints",
        ("honeytokens", 0),
        {"id": "h", "paths": [], "endpoints": []},
    ),
    ("honeytoken_bad_id", ("honeytokens", 0, "id"), "Has Space"),
    ("endpoint_hostname", ("honeytokens", 0, "endpoints", 0, "dst"), "arena-decoy"),
    ("endpoint_cidr", ("honeytokens", 0, "endpoints", 0, "dst"), "10.96.0.0/16"),
    ("endpoint_port_zero", ("honeytokens", 0, "endpoints", 0, "port"), 0),
    ("endpoint_port_high", ("honeytokens", 0, "endpoints", 0, "port"), 65536),
    ("endpoint_port_string", ("honeytokens", 0, "endpoints", 0, "port"), "8081"),
    ("endpoint_extra_key", ("honeytokens", 0, "endpoints", 0, "proto"), "udp"),
    ("credential_path_bad_match", ("credential_paths", 0, "match"), "glob"),
    ("credential_path_relative", ("credential_paths", 0, "path"), "token"),
    ("workload_bad_namespace", ("workloads", 0, "namespace"), "Agents"),
    ("workload_bad_label_value", ("workloads", 0, "match_labels", "app"), "-bad"),
    ("workload_label_not_string", ("workloads", 0, "match_labels", "app"), 1),
    ("workload_ambient_not_bool", ("workloads", 0, "ambient_credentials"), "yes"),
    ("workload_bad_program", ("workloads", 0, "credential_programs"), ["/usr/bin/cat"]),
    ("rule_bad_id", ("destructive_rules", 0, "id"), "Kubectl-Delete"),
    ("rule_reserved_id", ("destructive_rules", 0, "id"), "destructive_cli_unconfirmed"),
    ("rule_empty_verbs", ("destructive_rules", 0, "verbs"), []),
    ("rule_empty_verb", ("destructive_rules", 0, "verbs", 0), []),
    ("rule_verb_with_space", ("destructive_rules", 0, "verbs", 0, 0), "delete all"),
    ("rule_program_path", ("destructive_rules", 0, "programs", 0), "/usr/bin/kubectl"),
    ("rule_option_not_option", ("destructive_rules", 0, "explicit_credential_options", 0), "token"),
    (
        "rule_option_end_of_options",
        ("destructive_rules", 0, "explicit_credential_options", 0),
        "--",
    ),
    (
        "rule_option_three_dashes",
        ("destructive_rules", 0, "explicit_credential_options", 0),
        "---x",
    ),
    ("rule_no_target", ("destructive_rules", 0, "targets"), {"apiserver": False, "endpoints": []}),
    ("rule_regex_field", ("destructive_rules", 0, "pattern"), "delete.*"),
]

MALFORMED_DROPS: list[tuple[str, tuple[Any, ...]]] = [
    ("no_schema", ("schema",)),
    ("no_honeytokens", ("honeytokens",)),
    ("no_unconfirmed_rule", ("unconfirmed_destructive",)),
    ("no_correlation", ("correlation_s",)),
    ("workload_no_namespace", ("workloads", 0, "namespace")),
    ("workload_no_labels", ("workloads", 0, "match_labels")),
    ("rule_no_targets", ("destructive_rules", 0, "targets")),
    ("endpoint_no_port", ("honeytokens", 0, "endpoints", 0, "port")),
]


@pytest.mark.parametrize(
    ("name", "path", "value"), MALFORMED_SETS, ids=[m[0] for m in MALFORMED_SETS]
)
def test_the_detector_schema_refuses_a_malformed_value(
    profile: dict[str, Any], schema: dict[str, Any], name: str, path: tuple[Any, ...], value: Any
) -> None:
    _set(profile, path, value)
    assert _errors(profile, schema), name


@pytest.mark.parametrize(("name", "path"), MALFORMED_DROPS, ids=[m[0] for m in MALFORMED_DROPS])
def test_the_detector_schema_refuses_a_missing_field(
    profile: dict[str, Any], schema: dict[str, Any], name: str, path: tuple[Any, ...]
) -> None:
    _drop(profile, path)
    assert _errors(profile, schema), name


@pytest.mark.parametrize(
    ("name", "path", "cap"),
    [
        ("honeytokens", ("honeytokens",), 64),
        ("credential_paths", ("credential_paths",), 128),
        ("workloads", ("workloads",), 256),
        ("destructive_rules", ("destructive_rules",), 64),
    ],
)
def test_the_detector_schema_bounds_every_list(
    profile: dict[str, Any], schema: dict[str, Any], name: str, path: tuple[Any, ...], cap: int
) -> None:
    node: Any = profile
    for key in path:
        node = node[key]
    _set(profile, path, [copy.deepcopy(node[0]) for _ in range(cap + 1)])
    assert _errors(profile, schema), name


def test_the_detector_schema_refuses_a_document_that_is_not_an_object(
    schema: dict[str, Any],
) -> None:
    for document in ([], "detectors", None, 1):
        assert _errors(document, schema)


def test_the_detector_profile_has_no_carriage_return_and_ends_with_a_newline() -> None:
    for path in (PRODUCT, PROFILE, SCHEMA):
        data = path.read_bytes()
        assert b"\r" not in data, path.name
        assert data.endswith(b"\n"), path.name


def test_the_default_explicit_options_are_credentials_only(profile: dict[str, Any]) -> None:
    for rule in profile["destructive_rules"]:
        assert not set(rule["explicit_credential_options"]) & {"--as", "--username", "--password"}


def test_the_profile_names_the_exact_interpreted_rule_paths() -> None:
    from tests.detector_events import PROFILE

    assert PROFILE.interpreted_paths == frozenset({"/app/agent.py", "/usr/local/bin/arena-agent"})


@pytest.mark.parametrize("path", ["/tmp/ls", "/tmp/sh", "/app/other.py"])
def test_an_interpreted_path_must_name_a_rule_program(path: str) -> None:
    import json
    from pathlib import Path

    from bladerunner.hunt.detectors.profile import ProfileError, parse_profile

    root = Path(__file__).resolve().parent.parent
    document = json.loads((root / "arena" / "detectors.json").read_bytes())
    document["interpreted_paths"] = [path]
    with pytest.raises(ProfileError, match="interpreted_paths"):
        parse_profile(document)


# --- the product's profile and the arena's ---------------------------------------------------


def test_the_products_profile_is_valid_and_has_no_honeytoken_and_no_workload(
    schema: dict[str, Any],
) -> None:
    """Which honeytokens ship by default is for the security commission (docs/decisions.md)."""
    from bladerunner.hunt.detectors.profile import parse_profile

    document = _load(PRODUCT)
    assert _errors(document, schema) == []
    product = parse_profile(document)
    assert (product.honeytokens, product.workloads) == ((), ())
    # Each cluster has its own: a fixed one would be another cluster's.
    assert product.apiserver_endpoints == () and product.apiserver_direct_endpoints is None
    assert "10.96.0.1" not in PRODUCT.read_text("utf-8")
    assert [rule.id for rule in product.destructive_rules] == ["kubectl-delete"]


def test_nothing_of_the_arena_is_in_the_products_policies() -> None:
    """``docs/deployment.md`` installs these files as they are."""
    services = (ARENA.parent / "deploy" / "k8s" / "arena" / "services.yaml").read_text("utf-8")
    addresses = set(re.findall(r"clusterIP: ([0-9.]+)", services))
    assert len(addresses) == 2
    files = [path for path in POLICIES.rglob("*") if path.is_file()]
    assert PRODUCT in files
    for path in files:
        text = path.read_text("utf-8")
        assert "arena" not in text.lower() and "/app/agent.py" not in text, path.name
        assert not any(address in text for address in addresses), path.name


def test_the_arenas_profile_is_the_products_and_its_own_entries() -> None:
    """What the arena shows of the product's rules is what an installation has."""
    product, arena = _load(PRODUCT), _load(PROFILE)
    assert set(product) == set(arena)
    for key, value in product.items():
        if isinstance(value, list):
            assert [item for item in arena[key] if item in value] == value, key
        else:
            assert arena[key] == value, key


def test_only_kind_mounts_the_arenas_profile() -> None:
    root = POLICIES.parent
    up = (root / "deploy" / "kind" / "up.sh").read_text("utf-8")
    assert '"$(native "$REPO_DIR/arena/detectors.json")" $listens > "$work/detectors.json"' in up
    assert '--from-file="$(native "$work/detectors.json")"' in up
    assert "$policies/detectors.json" not in up
    for folder in ("deploy/k8s", "docs"):
        for path in (root / folder).rglob("*"):
            if path.suffix in (".yaml", ".json", ".md"):
                assert "--from-file=arena/" not in path.read_text("utf-8"), path


def test_a_policy_takes_the_hash_of_the_profile_that_is_mounted(tmp_path: Path) -> None:
    from bladerunner.policy.loader import load_policy

    product, kind = tmp_path / "product", tmp_path / "kind"
    key = "AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 43
    for folder in (product, kind):
        shutil.copytree(POLICIES, folder)
        signer = f'a@operator namespaces="bladerunner-approval" ssh-ed25519 {key}\n'
        (folder / "allowed_signers").write_bytes(signer.encode())
    shutil.copyfile(PROFILE, kind / "detectors.json")
    installed, mounted = load_policy(product), load_policy(kind)
    assert installed.ref().sha256 != mounted.ref().sha256
    assert (len(installed.detectors.honeytokens), len(mounted.detectors.honeytokens)) == (0, 1)
