# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Policy as code: ``load_policy`` reads, validates and fingerprints the ``policies/`` directory."""

from __future__ import annotations

import base64
import dataclasses
import inspect
import json
import logging
import math
import re
import shutil
import struct
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.approval.verifier import MAX_VALIDITY
from bladerunner.hunt.detectors.profile import parse_profile
from bladerunner.hunt.proposals import PolicyRef
from bladerunner.hunt.session import MAX_EXTENSIONS
from bladerunner.policy import loader as loader_module
from bladerunner.policy.loader import Policy, PolicyError, load_policy
from bladerunner.policy.models import ActionName, Rung

REPO_POLICIES = Path(__file__).resolve().parent.parent / "policies"
NS = 'namespaces="bladerunner-approval"'
FILES = (
    "policy.json",
    "namespaces.json",
    "thresholds.json",
    "detectors.json",
    "allowed_signers",
    "schema/policy.schema.json",
    "schema/namespaces.schema.json",
    "schema/thresholds.schema.json",
    "schema/detectors.schema.json",
)
JSON_NAMES = ["policy.json", "namespaces.json", "thresholds.json", "detectors.json"]


def ed_key(seed: int) -> str:
    raw = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + bytes([seed]) * 32
    return base64.b64encode(raw).decode()


SIGNERS = (
    f"alice@operator {NS} ssh-ed25519 {ed_key(1)}\nbob@security {NS} ssh-ed25519 {ed_key(2)}\n"
)


@pytest.fixture
def policy_dir(tmp_path: Path) -> Path:
    target = tmp_path / "policies"
    shutil.copytree(REPO_POLICIES, target)
    (target / "allowed_signers").write_bytes(SIGNERS.encode())
    return target


def edit(directory: Path, name: str, change: Any) -> None:
    path = directory / name
    data = json.loads(path.read_text(encoding="utf-8"))
    change(data)
    path.write_text(json.dumps(data), encoding="utf-8")


def refused(directory: Path, name: str) -> str:
    with pytest.raises(PolicyError) as caught:
        load_policy(directory)
    assert name in str(caught.value)
    return str(caught.value)


# ---- a valid policy -------------------------------------------------------------------------


def test_the_shipped_policy_loads(policy_dir: Path) -> None:
    policy = load_policy(policy_dir)
    assert isinstance(policy, Policy)
    assert policy.version == "2026.12.0"
    assert re.fullmatch(r"[0-9a-f]{64}", policy.sha256)
    assert policy.rung_actions[Rung.SUSPEND] == (ActionName.SUSPEND,)
    assert policy.rung_actions[Rung.REVOKE] == (ActionName.REVOKE_ACCESS, ActionName.SCALE_TO_ZERO)
    assert Rung.OBSERVE not in policy.rung_actions
    assert policy.signer_roles["operator"] == frozenset(
        {1, 2, 3, "extend_ttl", "promote_enforce", "release_containment"}
    )
    assert policy.signer_roles["security"] == frozenset(
        {1, 2, 3, 4, "extend_ttl", "promote_enforce", "release_containment"}
    )
    assert policy.signature_required_rungs == frozenset({3, 4})
    assert policy.two_person_rungs == frozenset({4})
    assert policy.approval_validity == timedelta(seconds=600)
    assert policy.approval_validity <= MAX_VALIDITY
    assert policy.deadlines == {
        "containing_s": timedelta(seconds=600),
        "verifying_s": timedelta(seconds=600),
    }
    assert policy.max_ttl_extensions == 4
    assert policy.huntable == frozenset({"agents"})
    assert policy.thresholds == {
        Rung.SUSPEND: 0,
        Rung.ISOLATE: 0,
        Rung.REVOKE: 1,
        Rung.TERMINATE: 1,
    }
    assert [s.principal for s in policy.signers.signers] == ["alice@operator", "bob@security"]
    assert policy.signers_path == policy_dir / "allowed_signers"


def test_the_policy_directory_may_be_a_string_path_or_a_path(policy_dir: Path) -> None:
    assert load_policy(policy_dir).sha256 == load_policy(Path(str(policy_dir))).sha256


def test_every_action_sits_under_exactly_one_rung(policy_dir: Path) -> None:
    policy = load_policy(policy_dir)
    listed = [action for actions in policy.rung_actions.values() for action in actions]
    assert sorted(listed) == sorted(ActionName)


def test_the_shipped_policy_directory_loads_with_no_signers() -> None:
    policy = load_policy(REPO_POLICIES)
    assert policy.signers.signers == ()
    assert policy.sha256 == load_policy(REPO_POLICIES).sha256


def test_zero_signers_fail_closed_for_every_role() -> None:
    from datetime import timedelta as delta

    from bladerunner.approval.doubles import StaticTargetResolver
    from bladerunner.approval.verifier import ApprovalVerifier

    policy = load_policy(REPO_POLICIES)
    for role in ("operator", "security"):
        assert policy.signers.principals_for(frozenset({role})) == ()
    ApprovalVerifier(
        policy.signers_path,
        policy.signers,
        policy.signer_roles,
        _NoNonces(),
        StaticTargetResolver({}),
        max_validity=policy.approval_validity,
        skew=delta(seconds=60),
        two_person_rungs=policy.two_person_rungs,
    )  # builds: nobody can sign, so no approval can ever be accepted


class _NoNonces:
    def consume(self, session_id: str, nonce: str) -> bool:
        return False


ONLY_COMMENTS = [
    b"",
    b"\n",
    b"# only a comment\n",
    b"  \t\n# a\n\n   # b\r\n",
    b"#c\r\n#d",
]


@pytest.mark.parametrize("text", ONLY_COMMENTS)
def test_comments_and_blank_lines_only_mean_zero_signers(policy_dir: Path, text: bytes) -> None:
    (policy_dir / "allowed_signers").write_bytes(text)
    assert load_policy(policy_dir).signers.signers == ()


def test_a_file_that_is_not_utf8_is_not_taken_for_comments(policy_dir: Path) -> None:
    (policy_dir / "allowed_signers").write_bytes(b"# caf\xe9\n")
    assert "UTF-8" in refused(policy_dir, "allowed_signers")


def test_zero_signers_still_change_the_hash(policy_dir: Path) -> None:
    (policy_dir / "allowed_signers").write_text("# one\n", encoding="utf-8")
    first = load_policy(policy_dir).sha256
    (policy_dir / "allowed_signers").write_text("# two\n", encoding="utf-8")
    assert load_policy(policy_dir).sha256 != first


def test_anything_else_still_goes_through_the_strict_loader(policy_dir: Path) -> None:
    (policy_dir / "allowed_signers").write_text("# fine\nnot a signer\n", encoding="utf-8")
    assert "line 2" in refused(policy_dir, "allowed_signers")


def test_the_policy_is_immutable(policy_dir: Path) -> None:
    policy = load_policy(policy_dir)
    with pytest.raises(dataclasses.FrozenInstanceError):
        policy.version = "x"  # type: ignore[misc]
    for table in (policy.rung_actions, policy.signer_roles, policy.deadlines, policy.thresholds):
        with pytest.raises(TypeError):
            table["new"] = 1  # type: ignore[index]
    assert type(policy.huntable) is frozenset
    assert type(policy.signer_roles["operator"]) is frozenset


def test_policy_ref_carries_what_the_session_records(policy_dir: Path) -> None:
    policy = load_policy(policy_dir)
    ref = policy.ref()
    assert isinstance(ref, PolicyRef)
    assert ref.version == policy.version
    assert ref.sha256 == policy.sha256
    assert ref.huntable == frozenset({"agents"})
    assert dict(ref.deadlines) == {"containing_s": 600, "verifying_s": 600}
    assert ref.max_extensions == 4


# ---- the detector profile (TASK-026, ADR-012 amendment item 1) ------------------------------


def test_the_loader_accepts_the_detector_profile_and_hashes_it(policy_dir: Path) -> None:
    policy = load_policy(policy_dir)
    document = json.loads((policy_dir / "detectors.json").read_text(encoding="utf-8"))
    assert policy.detectors.sha256 == parse_profile(document).sha256
    assert [rule.id for rule in policy.detectors.destructive_rules] == ["kubectl-delete"]
    edit(policy_dir, "detectors.json", lambda d: d.update(correlation_s=11))
    changed = load_policy(policy_dir)
    assert changed.sha256 != policy.sha256
    assert changed.detectors.sha256 != policy.detectors.sha256


def test_a_detector_profile_the_schema_refuses_is_refused(policy_dir: Path) -> None:
    edit(policy_dir, "detectors.json", lambda d: d.update(correlation_s=61))
    refused(policy_dir, "detectors.json")


def test_a_detector_profile_only_the_code_refuses_is_a_policy_error(policy_dir: Path) -> None:
    """An interpreted path must name a rule's program (Lc-B M16): a check across fields that the
    schema does not make, so only ``parse_profile`` refuses it, and the loader says which file."""
    edit(policy_dir, "detectors.json", lambda d: d.update(interpreted_paths=["/tmp/ls"]))
    assert refused(policy_dir, "detectors.json").startswith("detectors.json: ")


# ---- the hash -------------------------------------------------------------------------------


@pytest.mark.parametrize("name", FILES)
def test_one_changed_byte_in_any_file_changes_the_hash(policy_dir: Path, name: str) -> None:
    before = load_policy(policy_dir).sha256
    path = policy_dir / name
    if name.endswith(".json"):
        path.write_bytes(path.read_bytes() + b"\n\n")  # still valid, one more byte
    else:
        path.write_bytes(path.read_bytes() + b"# note\n")
    assert load_policy(policy_dir).sha256 != before


def test_the_hash_is_the_same_with_crlf_and_lf_checkouts(policy_dir: Path, tmp_path: Path) -> None:
    lf = load_policy(policy_dir).sha256
    crlf_dir = tmp_path / "crlf"
    shutil.copytree(policy_dir, crlf_dir)
    for name in FILES:
        path = crlf_dir / name
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    crlf = load_policy(crlf_dir)
    assert crlf.sha256 == lf
    assert [s.principal for s in crlf.signers.signers] == ["alice@operator", "bob@security"]


def test_the_hash_does_not_depend_on_where_the_directory_is(
    policy_dir: Path, tmp_path: Path
) -> None:
    other = tmp_path / "elsewhere" / "p"
    shutil.copytree(policy_dir, other)
    assert load_policy(other).sha256 == load_policy(policy_dir).sha256


def test_a_lone_carriage_return_is_refused(policy_dir: Path) -> None:
    path = policy_dir / "namespaces.json"
    path.write_bytes(path.read_bytes().replace(b"\n", b"\r", 1))
    assert "carriage return" in refused(policy_dir, "namespaces.json")


def test_the_hash_frames_each_file_so_content_cannot_move_between_files(policy_dir: Path) -> None:
    files = {name: (policy_dir / name).read_bytes() for name in FILES}
    swapped = dict(files)
    swapped["policy.json"], swapped["namespaces.json"] = (
        files["namespaces.json"],
        files["policy.json"],
    )
    assert loader_module._digest(files) != loader_module._digest(swapped)
    merged = dict(files)
    merged["allowed_signers"] = files["allowed_signers"] + files["policy.json"]
    del merged["policy.json"]
    assert loader_module._digest(files) != loader_module._digest(merged)


# ---- module caps are errors, never clamped --------------------------------------------------


def test_the_validity_cap_cannot_be_raised(policy_dir: Path) -> None:
    edit(policy_dir, "policy.json", lambda d: d.update(approval_validity_s=900))
    assert load_policy(policy_dir).approval_validity == MAX_VALIDITY
    edit(policy_dir, "policy.json", lambda d: d.update(approval_validity_s=901))
    refused(policy_dir, "policy.json")


@pytest.mark.parametrize("value", [0, -1, 1.5, True, "600", None])
def test_validity_must_be_a_positive_integer(policy_dir: Path, value: object) -> None:
    edit(policy_dir, "policy.json", lambda d: d.update(approval_validity_s=value))
    refused(policy_dir, "policy.json")


@pytest.mark.parametrize("key", ["containing_s", "verifying_s"])
@pytest.mark.parametrize("value", [0, -5, 3601, 86400, 1.5, True, "600"])
def test_deadlines_are_in_zero_to_one_hour(policy_dir: Path, key: str, value: object) -> None:
    edit(policy_dir, "policy.json", lambda d: d["deadlines"].update({key: value}))
    refused(policy_dir, "policy.json")


def test_a_deadline_of_exactly_one_hour_is_accepted(policy_dir: Path) -> None:
    edit(policy_dir, "policy.json", lambda d: d["deadlines"].update(containing_s=3600))
    assert load_policy(policy_dir).deadlines["containing_s"] == timedelta(hours=1)


def test_verifying_has_a_floor_that_a_verification_fits_in(policy_dir: Path) -> None:
    """Lb11 review M-3: ``verify`` may take the whole wait of the checker and its last reading."""
    from bladerunner.policy.checker import POLL_S, READ_TIMEOUT_S, SUSPENSION_WAIT_S
    from bladerunner.policy.loader import MIN_VERIFYING_S, VERIFYING_MARGIN_S

    total = SUSPENSION_WAIT_S + POLL_S + READ_TIMEOUT_S + VERIFYING_MARGIN_S
    assert MIN_VERIFYING_S == math.ceil(total) == 90
    edit(policy_dir, "policy.json", lambda d: d["deadlines"].update(verifying_s=MIN_VERIFYING_S))
    assert load_policy(policy_dir).deadlines["verifying_s"].total_seconds() == MIN_VERIFYING_S
    edit(
        policy_dir, "policy.json", lambda d: d["deadlines"].update(verifying_s=MIN_VERIFYING_S - 1)
    )
    assert "verifying_s" in refused(policy_dir, "policy.json")
    schema = json.loads((policy_dir / "schema" / "policy.schema.json").read_text(encoding="utf-8"))
    said = schema["properties"]["deadlines"]["properties"]["verifying_s"]["minimum"]
    assert said == MIN_VERIFYING_S


def test_extensions_are_capped_by_the_module(policy_dir: Path) -> None:
    edit(policy_dir, "policy.json", lambda d: d.update(max_ttl_extensions=0))
    assert load_policy(policy_dir).max_ttl_extensions == 0
    edit(policy_dir, "policy.json", lambda d: d.update(max_ttl_extensions=MAX_EXTENSIONS + 1))
    refused(policy_dir, "policy.json")
    edit(policy_dir, "policy.json", lambda d: d.update(max_ttl_extensions=-1))
    refused(policy_dir, "policy.json")


def test_a_policy_cannot_drop_the_signature_for_rungs_three_and_four(policy_dir: Path) -> None:
    for rungs in ([], [3], [4], [1, 2]):
        edit(policy_dir, "policy.json", lambda d, r=rungs: d.update(signature_required_rungs=r))
        assert "signature_required_rungs" in refused(policy_dir, "policy.json")


def test_a_policy_may_require_a_signature_for_rungs_one_and_two_too(policy_dir: Path) -> None:
    edit(policy_dir, "policy.json", lambda d: d.update(signature_required_rungs=[1, 2, 3, 4]))
    assert load_policy(policy_dir).signature_required_rungs == frozenset({1, 2, 3, 4})


@pytest.mark.parametrize("rungs", [[0], [5], ["4"], [True], [1, 1.5]])
def test_two_person_rungs_are_rungs_one_to_four(policy_dir: Path, rungs: list[object]) -> None:
    edit(policy_dir, "policy.json", lambda d: d.update(two_person_rungs=rungs))
    refused(policy_dir, "policy.json")


def test_two_person_rungs_may_be_wider_but_not_narrower_than_rung_four(policy_dir: Path) -> None:
    edit(policy_dir, "policy.json", lambda d: d.update(two_person_rungs=[3, 4]))
    assert load_policy(policy_dir).two_person_rungs == frozenset({3, 4})


@pytest.mark.parametrize("rungs", [[], [3], [1, 2, 3]])
def test_a_policy_cannot_drop_two_persons_for_rung_four(policy_dir: Path, rungs: list[int]) -> None:
    edit(policy_dir, "policy.json", lambda d: d.update(two_person_rungs=rungs))
    assert "two_person_rungs" in refused(policy_dir, "policy.json")


@pytest.mark.parametrize("rungs", [[], [3]])
def test_the_code_floor_holds_when_the_schema_is_loosened(
    policy_dir: Path, rungs: list[int]
) -> None:
    def loosen(schema: dict[str, Any]) -> None:
        schema["properties"]["two_person_rungs"] = {"$ref": "#/$defs/rungs"}

    edit(policy_dir, "schema/policy.schema.json", loosen)
    edit(policy_dir, "policy.json", lambda d: d.update(two_person_rungs=rungs))
    assert "two_person_rungs must include rung 4" in refused(policy_dir, "policy.json")


def test_the_two_person_floor_is_rung_four() -> None:
    assert loader_module.MUST_BE_TWO_PERSON == frozenset({int(Rung.TERMINATE)})
    assert type(loader_module.MUST_BE_TWO_PERSON) is frozenset


def test_caps_hold_even_if_the_schema_file_is_loosened(policy_dir: Path) -> None:
    """The schema is policy data too: the module's own checks are what hold the caps."""
    schema = json.loads((policy_dir / "schema/policy.schema.json").read_text(encoding="utf-8"))
    schema["properties"]["approval_validity_s"].pop("maximum")
    schema["properties"]["deadlines"]["properties"]["containing_s"].pop("maximum")
    schema["properties"]["max_ttl_extensions"].pop("maximum")
    (policy_dir / "schema/policy.schema.json").write_text(json.dumps(schema), encoding="utf-8")
    for change in (
        lambda d: d.update(approval_validity_s=7200),
        lambda d: d["deadlines"].update(containing_s=7200),
        lambda d: d.update(max_ttl_extensions=99),
    ):
        edit(policy_dir, "policy.json", change)
        refused(policy_dir, "policy.json")
        shutil.copy(REPO_POLICIES / "policy.json", policy_dir / "policy.json")


def test_a_loosened_schema_cannot_let_a_non_object_policy_through(policy_dir: Path) -> None:
    (policy_dir / "schema/policy.schema.json").write_text("{}", encoding="utf-8")
    (policy_dir / "policy.json").write_text("[1]", encoding="utf-8")
    refused(policy_dir, "policy.json")


# ---- shape of each file ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "name, change",
    [
        ("policy.json", lambda d: d.pop("version")),
        ("policy.json", lambda d: d.update(extra=1)),
        ("policy.json", lambda d: d.update(schema=2)),
        ("policy.json", lambda d: d.update(version="")),
        ("policy.json", lambda d: d.update(version="x" * 65)),
        ("policy.json", lambda d: d.update(version="has space")),
        ("policy.json", lambda d: d.update(version=None)),
        ("policy.json", lambda d: d["rung_actions"].pop("2")),
        ("policy.json", lambda d: d["rung_actions"].update({"0": ["suspend"]})),
        ("policy.json", lambda d: d["rung_actions"].update({"1": []})),
        ("policy.json", lambda d: d["rung_actions"].update({"1": ["delete_everything"]})),
        ("policy.json", lambda d: d["signer_roles"].update({"intern": [3]})),
        ("policy.json", lambda d: d["signer_roles"].update({"operator": [0]})),
        ("policy.json", lambda d: d["signer_roles"].update({"operator": [5]})),
        ("policy.json", lambda d: d["signer_roles"].update({"operator": ["extend"]})),
        ("policy.json", lambda d: d["signer_roles"].update({"operator": ["promote"]})),
        ("policy.json", lambda d: d["signer_roles"].update({"operator": [True]})),
        ("policy.json", lambda d: d["deadlines"].pop("verifying_s")),
        ("policy.json", lambda d: d["deadlines"].update(extra=1)),
        ("namespaces.json", lambda d: d.update(huntable=[])),
        ("namespaces.json", lambda d: d.pop("huntable")),
        ("namespaces.json", lambda d: d.update(huntable="agents")),
        ("namespaces.json", lambda d: d.update(huntable=[1])),
        ("namespaces.json", lambda d: d.update(schema=2)),
        ("namespaces.json", lambda d: d.update(extra=[])),
        ("thresholds.json", lambda d: d.pop("rungs")),
        ("thresholds.json", lambda d: d["rungs"].pop("3")),
        ("thresholds.json", lambda d: d["rungs"].update({"5": {"min_corroborations": 0}})),
        ("thresholds.json", lambda d: d["rungs"]["1"].update(confidence=0.5)),
        ("thresholds.json", lambda d: d["rungs"]["1"].update(min_corroborations=-1)),
        ("thresholds.json", lambda d: d["rungs"]["1"].update(min_corroborations=1.5)),
        ("thresholds.json", lambda d: d["rungs"]["1"].update(min_corroborations=65)),
        ("thresholds.json", lambda d: d["rungs"]["1"].pop("min_corroborations")),
        ("thresholds.json", lambda d: d.update(schema=True)),
    ],
)
def test_a_file_that_does_not_match_its_schema_is_refused(
    policy_dir: Path, name: str, change: Any
) -> None:
    edit(policy_dir, name, change)
    refused(policy_dir, name)


def test_the_error_names_the_field(policy_dir: Path) -> None:
    edit(policy_dir, "policy.json", lambda d: d["deadlines"].update(containing_s=0))
    assert "containing_s" in refused(policy_dir, "policy.json")


def test_thresholds_for_rungs_three_and_four_cannot_go_below_one(policy_dir: Path) -> None:
    for rung in ("3", "4"):
        edit(
            policy_dir,
            "thresholds.json",
            lambda d, r=rung: d["rungs"][r].update(min_corroborations=0),
        )
        assert "corroboration" in refused(policy_dir, "thresholds.json")
        shutil.copy(REPO_POLICIES / "thresholds.json", policy_dir / "thresholds.json")


def test_thresholds_may_raise_the_bar(policy_dir: Path) -> None:
    edit(policy_dir, "thresholds.json", lambda d: d["rungs"]["3"].update(min_corroborations=2))
    assert load_policy(policy_dir).thresholds[Rung.REVOKE] == 2


@pytest.mark.parametrize("rung", ["1", "2"])
@pytest.mark.parametrize("count", [1, 2, 64])
def test_rungs_one_and_two_count_no_declared_verdicts(
    policy_dir: Path, rung: str, count: int
) -> None:
    # Until TASK-026 a verdict is the proposer's claim: it cannot guard an automatic action.
    edit(policy_dir, "thresholds.json", lambda d: d["rungs"][rung].update(min_corroborations=count))
    assert "thresholds.json" in refused(policy_dir, "thresholds.json")


@pytest.mark.parametrize("rung", [Rung.SUSPEND, Rung.ISOLATE])
def test_rungs_one_and_two_count_no_declared_verdicts_even_with_a_loosened_schema(
    policy_dir: Path, rung: Rung
) -> None:
    def loosen(schema: dict[str, Any]) -> None:
        for entry in schema["properties"]["rungs"]["properties"].values():
            entry.clear()
            entry["$ref"] = "#/$defs/threshold"

    edit(policy_dir, "schema/thresholds.schema.json", loosen)
    load_policy(policy_dir)  # the loosened schema alone is valid
    key = str(int(rung))
    edit(policy_dir, "thresholds.json", lambda d: d["rungs"][key].update(min_corroborations=1))
    message = refused(policy_dir, "thresholds.json")
    assert f"rung {key}" in message and "min_corroborations" in message
    assert loader_module.MAX_DECLARED_CORROBORATIONS[rung] == 0


def test_an_action_may_not_sit_under_two_rungs(policy_dir: Path) -> None:
    edit(
        policy_dir,
        "policy.json",
        lambda d: d["rung_actions"].update({"4": ["terminate", "suspend"]}),
    )
    assert "suspend is listed more than once" in refused(policy_dir, "policy.json")


def test_every_action_must_be_listed(policy_dir: Path) -> None:
    edit(policy_dir, "policy.json", lambda d: d["rung_actions"].update({"3": ["revoke_access"]}))
    assert "scale_to_zero" in refused(policy_dir, "policy.json")


@pytest.mark.parametrize(
    "rungs",
    [
        {"1": ["terminate"], "4": ["suspend"]},
        {"3": ["revoke_access"], "2": ["isolate_network", "scale_to_zero"]},
    ],
    ids=["terminate-under-1", "scale_to_zero-under-2"],
)
def test_an_action_may_not_move_below_its_module_rung(
    policy_dir: Path, rungs: dict[str, list[str]]
) -> None:
    edit(policy_dir, "policy.json", lambda d: d["rung_actions"].update(rungs))
    message = refused(policy_dir, "policy.json")
    assert "below" in message


def test_an_action_may_move_to_a_higher_rung(policy_dir: Path) -> None:
    edit(
        policy_dir,
        "policy.json",
        lambda d: d["rung_actions"].update(
            {"3": ["revoke_access"], "4": ["terminate", "scale_to_zero"]}
        ),
    )
    assert load_policy(policy_dir).rung_actions[Rung.TERMINATE] == (
        ActionName.TERMINATE,
        ActionName.SCALE_TO_ZERO,
    )


@pytest.mark.parametrize("label", ["Agents", "a_b", "-a", "a-", "a b", "a.b", "x" * 64, "ñ", "a\n"])
def test_huntable_entries_must_be_namespace_labels(policy_dir: Path, label: str) -> None:
    edit(policy_dir, "namespaces.json", lambda d: d.update(huntable=["agents", label]))
    refused(policy_dir, "namespaces.json")


def test_huntable_accepts_several_labels_and_ignores_repeats(policy_dir: Path) -> None:
    edit(policy_dir, "namespaces.json", lambda d: d.update(huntable=["a", "b-1", "a", "9"]))
    assert load_policy(policy_dir).huntable == frozenset({"a", "b-1", "9"})


def test_a_signer_role_must_have_a_grant_entry(policy_dir: Path) -> None:
    edit(policy_dir, "policy.json", lambda d: d["signer_roles"].pop("security"))
    assert "security" in refused(policy_dir, "allowed_signers")


def test_a_role_without_signers_is_fine(policy_dir: Path) -> None:
    (policy_dir / "allowed_signers").write_text(SIGNERS.splitlines()[0] + "\n", encoding="utf-8")
    policy = load_policy(policy_dir)
    assert set(policy.signer_roles) == {"operator", "security"}


def test_bad_signers_are_refused_by_name(policy_dir: Path) -> None:
    (policy_dir / "allowed_signers").write_text("not a signer\n", encoding="utf-8")
    assert "line 1" in refused(policy_dir, "allowed_signers")


def test_signers_that_changed_between_the_reads_are_refused(
    policy_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = loader_module.load_allowed_signers

    def swapped(path: Path) -> Any:
        path.write_text(SIGNERS.splitlines()[0] + "\n", encoding="utf-8")
        return real(path)

    monkeypatch.setattr(loader_module, "load_allowed_signers", swapped)
    assert "changed" in refused(policy_dir, "allowed_signers")


# ---- reading --------------------------------------------------------------------------------


@pytest.mark.parametrize("name", FILES)
def test_a_missing_file_is_refused_by_name(policy_dir: Path, name: str) -> None:
    (policy_dir / name).unlink()
    refused(policy_dir, name)


@pytest.mark.parametrize("name", FILES)
def test_a_directory_in_place_of_a_file_is_refused(policy_dir: Path, name: str) -> None:
    (policy_dir / name).unlink()
    (policy_dir / name).mkdir()
    assert "regular file" in refused(policy_dir, name)


@pytest.mark.parametrize("name", FILES)
def test_a_symlink_is_refused(policy_dir: Path, tmp_path: Path, name: str) -> None:
    real = tmp_path / "real"
    real.write_bytes((policy_dir / name).read_bytes())
    (policy_dir / name).unlink()
    try:
        (policy_dir / name).symlink_to(real)
    except (OSError, NotImplementedError):
        pytest.skip("this platform or account cannot create symlinks")
    assert "regular file" in refused(policy_dir, name)


def test_a_missing_directory_is_refused(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="not a directory"):
        load_policy(tmp_path / "nowhere")


def test_a_file_in_place_of_the_directory_is_refused(tmp_path: Path) -> None:
    (tmp_path / "f").write_text("x", encoding="utf-8")
    with pytest.raises(PolicyError, match="not a directory"):
        load_policy(tmp_path / "f")


def test_a_non_path_argument_is_refused() -> None:
    with pytest.raises(PolicyError, match="path"):
        load_policy(123)  # type: ignore[arg-type]


def test_an_unreadable_file_is_refused_by_name(
    policy_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = Path.open

    def deny(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self.name == "thresholds.json":
            raise PermissionError("denied")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", deny)
    refused(policy_dir, "thresholds.json")


@pytest.mark.parametrize("name", FILES)
def test_an_oversized_file_is_refused(policy_dir: Path, name: str) -> None:
    (policy_dir / name).write_bytes(b"#" * (1024 * 1024 + 1))
    assert "too large" in refused(policy_dir, name)


def test_a_file_of_exactly_the_cap_is_read(policy_dir: Path) -> None:
    (policy_dir / "allowed_signers").write_bytes(
        SIGNERS.encode() + b"#" * (1024 * 1024 - len(SIGNERS) - 1) + b"\n"
    )
    assert load_policy(policy_dir).signers.signers


@pytest.mark.parametrize("name", FILES)
def test_a_bom_is_refused(policy_dir: Path, name: str) -> None:
    path = policy_dir / name
    path.write_bytes(b"\xef\xbb\xbf" + path.read_bytes())
    assert "BOM" in refused(policy_dir, name)


@pytest.mark.parametrize("name", JSON_NAMES)
def test_invalid_utf8_is_refused(policy_dir: Path, name: str) -> None:
    (policy_dir / name).write_bytes(b'{"a": "\xff"}')
    assert "UTF-8" in refused(policy_dir, name)


@pytest.mark.parametrize("name", JSON_NAMES)
@pytest.mark.parametrize(
    "text", ["", "{", "nope", "{'a': 1}", '{"a": NaN}', '{"a": Infinity}', "[1] x"]
)
def test_malformed_json_is_refused_without_a_raw_traceback(
    policy_dir: Path, name: str, text: str
) -> None:
    (policy_dir / name).write_text(text, encoding="utf-8")
    refused(policy_dir, name)


@pytest.mark.parametrize("name", JSON_NAMES)
def test_duplicate_keys_are_refused(policy_dir: Path, name: str) -> None:
    (policy_dir / name).write_text('{"schema": 1, "schema": 1}', encoding="utf-8")
    assert "duplicate" in refused(policy_dir, name)


def test_deeply_nested_json_is_refused_not_crashed(policy_dir: Path) -> None:
    (policy_dir / "policy.json").write_text("[" * 200_000 + "]" * 200_000, encoding="utf-8")
    refused(policy_dir, "policy.json")


def test_a_huge_integer_is_refused(policy_dir: Path) -> None:
    (policy_dir / "policy.json").write_text('{"schema": ' + "9" * 6000 + "}", encoding="utf-8")
    refused(policy_dir, "policy.json")


@pytest.mark.parametrize("name", FILES[5:])
def test_a_schema_the_validator_does_not_accept_is_refused(policy_dir: Path, name: str) -> None:
    (policy_dir / name).write_text('{"oneOf": []}', encoding="utf-8")
    refused(policy_dir, name)


def test_extra_files_in_the_directory_are_neither_read_nor_hashed(policy_dir: Path) -> None:
    before = load_policy(policy_dir).sha256
    (policy_dir / "notes.txt").write_text("anything", encoding="utf-8")
    (policy_dir / "schema" / "stray.json").write_text("{", encoding="utf-8")
    assert load_policy(policy_dir).sha256 == before


def test_load_policy_only_raises_policy_error(policy_dir: Path) -> None:
    (policy_dir / "policy.json").write_bytes(b"\x00\x01\x02")
    with pytest.raises(PolicyError) as caught:
        load_policy(policy_dir)
    assert isinstance(caught.value, ValueError)


# ---- PolicyRef ------------------------------------------------------------------------------

GOOD = {
    "version": "2026.12.0",
    "sha256": "a" * 64,
    "huntable": frozenset({"agents"}),
    "deadlines": {"containing_s": 600, "verifying_s": 600},
    "max_extensions": 4,
}


def ref(**changes: Any) -> PolicyRef:
    return PolicyRef(**{**GOOD, **changes})


def test_policy_ref_is_frozen_and_copies_its_deadlines() -> None:
    deadlines = {"containing_s": 600, "verifying_s": 600}
    made = ref(deadlines=deadlines)
    deadlines["containing_s"] = 1
    assert made.deadlines["containing_s"] == 600
    with pytest.raises(TypeError):
        made.deadlines["containing_s"] = 1  # type: ignore[index]
    with pytest.raises(dataclasses.FrozenInstanceError):
        made.version = "x"  # type: ignore[misc]


@pytest.mark.parametrize(
    "changes",
    [
        {"sha256": "A" * 64},
        {"sha256": "a" * 63},
        {"sha256": "a" * 64 + "\n"},
        {"sha256": 5},
        {"version": ""},
        {"version": 5},
        {"huntable": frozenset()},
        {"huntable": frozenset({"Bad_Label"})},
        {"huntable": frozenset({5})},
        {"huntable": ["agents"]},
        {"deadlines": {"containing_s": 600}},
        {"deadlines": {"containing_s": 600, "verifying_s": 600, "x": 1}},
        {"deadlines": {"containing_s": 0, "verifying_s": 600}},
        {"deadlines": {"containing_s": 600, "verifying_s": 3601}},
        {"deadlines": {"containing_s": True, "verifying_s": 600}},
        {"deadlines": {"containing_s": 1.5, "verifying_s": 600}},
        {"deadlines": [("containing_s", 1)]},
        {"max_extensions": -1},
        {"max_extensions": MAX_EXTENSIONS + 1},
        {"max_extensions": True},
        {"max_extensions": "4"},
    ],
)
def test_policy_ref_validates_its_fields(changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        ref(**changes)


def test_policy_ref_accepts_the_limits() -> None:
    made = ref(deadlines={"containing_s": 3600, "verifying_s": 1}, max_extensions=0)
    assert made.max_extensions == 0
    assert ref(max_extensions=MAX_EXTENSIONS).max_extensions == MAX_EXTENSIONS


def test_hunt_does_not_import_policy() -> None:
    root = Path(__file__).resolve().parent.parent / "src" / "bladerunner" / "hunt"
    for source in root.rglob("*.py"):
        text = source.read_text(encoding="utf-8")
        assert "bladerunner.policy" not in text, source


# ---- regular expressions --------------------------------------------------------------------


def new_patterns() -> list[re.Pattern[str]]:
    return [
        value for name, value in vars(loader_module).items()
        if name.startswith("_") and isinstance(value, re.Pattern)
    ]  # fmt: skip


HOSTILE = ["a", "a-", "-", "0", "a.", "\n", "x" * 7, "A"]


@pytest.mark.parametrize("pattern", new_patterns())
def test_every_loader_pattern_takes_linear_time(pattern: re.Pattern[str]) -> None:
    assert new_patterns()
    for unit in HOSTILE:
        for _ in range(3):
            times = []
            for size in (10_000, 40_000):
                text = unit * (size // len(unit))
                began = time.perf_counter()
                pattern.fullmatch(text)
                times.append(time.perf_counter() - began)
            if times[1] < 0.05 or times[1] < 12 * max(times[0], 1e-4):
                break
        else:
            pytest.fail(f"{pattern.pattern!r} looks superlinear on {unit!r}")


# ---- the module's own checks hold when the schemas say nothing ------------------------------


def policy_with(**changes: Any) -> dict[str, Any]:
    document = json.loads((REPO_POLICIES / "policy.json").read_text(encoding="utf-8"))
    document.update(changes)
    return document


@pytest.mark.parametrize(
    "name, document",
    [
        ("policy.json", []),
        ("policy.json", policy_with(version=5)),
        ("policy.json", policy_with(version="has space")),
        ("policy.json", policy_with(signature_required_rungs="34")),
        ("policy.json", policy_with(signature_required_rungs=[3, 4, 9])),
        ("policy.json", policy_with(signature_required_rungs=[3, 4, True])),
        ("policy.json", policy_with(approval_validity_s=901)),
        ("policy.json", policy_with(approval_validity_s="600")),
        ("policy.json", policy_with(two_person_rungs=None)),
        ("policy.json", policy_with(max_ttl_extensions=5)),
        ("policy.json", policy_with(max_ttl_extensions=None)),
        ("policy.json", policy_with(rung_actions=[])),
        ("policy.json", policy_with(rung_actions={"1": ["suspend"]})),
        ("policy.json", policy_with(rung_actions={"1": "suspend", "2": [], "3": [], "4": []})),
        ("policy.json", policy_with(rung_actions={"1": [], "2": [], "3": [], "4": []})),
        ("policy.json", policy_with(rung_actions={"1": ["nuke"], "2": [], "3": [], "4": []})),
        ("policy.json", policy_with(rung_actions={"1": [["suspend"]], "2": [], "3": [], "4": []})),
        ("policy.json", policy_with(signer_roles=[])),
        ("policy.json", policy_with(signer_roles={"root": [3]})),
        ("policy.json", policy_with(signer_roles={"operator": "3"})),
        ("policy.json", policy_with(signer_roles={"operator": [7]})),
        ("policy.json", policy_with(deadlines=[])),
        ("policy.json", policy_with(deadlines={"containing_s": 5})),
        ("policy.json", policy_with(deadlines={"containing_s": 5, "verifying_s": 7200})),
        ("namespaces.json", {"huntable": []}),
        ("namespaces.json", {"huntable": "agents"}),
        ("namespaces.json", {"huntable": [5]}),
        ("namespaces.json", {"huntable": ["x" * 64]}),
        ("namespaces.json", {"huntable": ["Bad"]}),
        ("namespaces.json", [1]),
        ("thresholds.json", {"rungs": []}),
        ("thresholds.json", {"rungs": {}}),
        ("thresholds.json", {"rungs": {"1": 0, "2": 0, "3": 0, "4": 0}}),
        ("thresholds.json", {"rungs": {r: {"min_corroborations": 0} for r in "1234"}}),
        ("thresholds.json", {"rungs": {r: {"min_corroborations": "1"} for r in "1234"}}),
    ],
)
def test_checks_in_code_hold_with_empty_schemas(
    policy_dir: Path, name: str, document: object
) -> None:
    for schema in FILES[4:]:
        (policy_dir / schema).write_text("{}", encoding="utf-8")
    (policy_dir / name).write_text(json.dumps(document), encoding="utf-8")
    refused(policy_dir, name)


def test_the_module_floors_cannot_be_changed_at_run_time() -> None:
    from types import MappingProxyType

    floor = loader_module.MIN_CORROBORATIONS_FLOOR
    assert type(floor) is MappingProxyType
    assert dict(floor) == {Rung.REVOKE: 1, Rung.TERMINATE: 1}
    with pytest.raises(TypeError):
        floor[Rung.TERMINATE] = 0  # type: ignore[index]
    assert type(loader_module.MUST_BE_SIGNED) is frozenset


def test_promote_enforce_is_a_signer_right(policy_dir: Path) -> None:
    # ADR-015: who may promote a session to enforce is a right of its own, by role.
    edit(policy_dir, "policy.json", lambda d: d["signer_roles"].update({"operator": [3]}))
    policy = load_policy(policy_dir)
    assert "promote_enforce" not in policy.signer_roles["operator"]
    assert "promote_enforce" in policy.signer_roles["security"]


def test_release_containment_is_a_signer_right_of_its_own(policy_dir: Path) -> None:
    # ADR-016 item 9: not an effect of a rung or of the right to promote.
    edit(
        policy_dir,
        "policy.json",
        lambda d: d["signer_roles"].update({"operator": [1, 2, 3, 4, "promote_enforce"]}),
    )
    policy = load_policy(policy_dir)
    assert "release_containment" not in policy.signer_roles["operator"]
    assert "release_containment" in policy.signer_roles["security"]


# ---- rungs 1 and 2 (ADR-016 item 5) and the time an action may take --------------------------


@pytest.mark.parametrize(
    ("key", "rungs"),
    [
        ("signature_required_rungs", [1, 3, 4]),
        ("signature_required_rungs", [2, 3, 4]),
        ("two_person_rungs", [1, 4]),
        ("two_person_rungs", [2, 4]),
    ],
)
def test_rungs_1_and_2_need_the_same_authority(
    policy_dir: Path, key: str, rungs: list[int]
) -> None:
    """The action ``suspend`` isolates too: a policy that signs one of rungs 1 and 2 and not the
    other would let the unsigned one do what the signed one guards."""
    edit(policy_dir, "policy.json", lambda d: d.update({key: rungs}))
    assert "rungs 1 and 2" in refused(policy_dir, "policy.json")


@pytest.mark.parametrize(
    "grants", [[1, 3], [2, 3], [1, "extend_ttl"], [2]], ids=["1", "2", "1-session", "2-alone"]
)
def test_a_signer_role_has_the_same_authority_on_rungs_1_and_2(
    policy_dir: Path, grants: list[int | str]
) -> None:
    """Lb9 review I3: a role that may sign rung 1 and not rung 2 would sign a ``suspend`` that
    isolates (and counts for rung 2) where it could not sign ``isolate_network``; and the reverse."""

    def change(document: dict[str, Any]) -> None:
        document.update(signature_required_rungs=[1, 2, 3, 4])
        document["signer_roles"]["operator"] = grants

    edit(policy_dir, "policy.json", change)
    message = refused(policy_dir, "policy.json")
    assert "signer_roles[operator]" in message and "rungs 1 and 2" in message


def test_a_signer_role_may_sign_rungs_1_and_2_together(policy_dir: Path) -> None:
    def change(document: dict[str, Any]) -> None:
        document.update(signature_required_rungs=[1, 2, 3, 4])
        document["signer_roles"]["operator"] = [1, 2, 3]

    edit(policy_dir, "policy.json", change)
    assert load_policy(policy_dir).signer_roles["operator"] == frozenset({1, 2, 3})


def test_rungs_1_and_2_may_both_be_signed(policy_dir: Path) -> None:
    edit(policy_dir, "policy.json", lambda d: d.update(signature_required_rungs=[1, 2, 3, 4]))
    assert load_policy(policy_dir).signature_required_rungs == frozenset({1, 2, 3, 4})


def test_a_session_can_wait_for_its_longest_action(policy_dir: Path) -> None:
    """``containing_s`` below the engine's wait for ``suspend`` would abort a session while its
    actuator still works (Lb8 review R1): refused."""
    from bladerunner.policy import engine, remote
    from bladerunner.policy.loader import CONTAINING_MARGIN_S, MIN_CONTAINING_S

    # What runs in ``containing`` after the authorization (Lb9 review I2, re-review R1): the
    # cancels of earlier orders left unanswered, then the order's connection to the actuator
    # (``_post`` connects within ``CONNECT_TIMEOUT_S`` before the answer's wait starts), then the
    # wait for ``suspend``'s answer, then the margin for the evidence written around them. A
    # summand that changes without the floor fails here.
    assert remote.CANCEL_TIMEOUT_S == 2.0
    assert remote.CANCEL_UNANSWERED_MAX_S == 3 * remote.CANCEL_TIMEOUT_S
    assert remote.CONNECT_TIMEOUT_S == 5.0
    assert remote.SUSPEND_WAIT_S == 41.0
    assert CONTAINING_MARGIN_S == 3.0
    total = (
        remote.CANCEL_UNANSWERED_MAX_S
        + remote.CONNECT_TIMEOUT_S
        + remote.SUSPEND_WAIT_S
        + CONTAINING_MARGIN_S
    )
    assert MIN_CONTAINING_S == math.ceil(total) == 55
    assert inspect.signature(engine.CancelSender).parameters["timeout_s"].default == (
        remote.CANCEL_TIMEOUT_S
    )
    edit(policy_dir, "policy.json", lambda d: d["deadlines"].update(containing_s=54))
    assert "containing_s" in refused(policy_dir, "policy.json")
    edit(policy_dir, "policy.json", lambda d: d["deadlines"].update(containing_s=55))
    assert load_policy(policy_dir).deadlines["containing_s"] == timedelta(seconds=55)


def test_the_schema_says_the_same_floor(policy_dir: Path) -> None:
    from bladerunner.policy.loader import MIN_CONTAINING_S

    schema = json.loads((policy_dir / "schema" / "policy.schema.json").read_text(encoding="utf-8"))
    floor = schema["properties"]["deadlines"]["properties"]["containing_s"]["minimum"]
    assert floor == MIN_CONTAINING_S


@pytest.mark.parametrize(
    "rungs",
    [
        {"1": ["suspend", "isolate_network"], "2": []},
        {"2": ["suspend", "isolate_network"], "1": []},
        {"2": [], "3": ["revoke_access", "scale_to_zero", "isolate_network"]},
    ],
    ids=["isolate_network-under-1", "suspend-under-2", "isolate_network-under-3"],
)
def test_suspend_and_isolate_network_keep_their_rungs(
    policy_dir: Path, rungs: dict[str, list[str]]
) -> None:
    """ADR-016 item 5: ``suspend`` isolates first and counts for rung 2 when it does not suspend;
    that holds only with ``suspend`` alone at rung 1 and ``isolate_network`` alone at rung 2. The
    rules already there keep it so (a rung is never empty, an action never moves down)."""
    edit(policy_dir, "policy.json", lambda d: d["rung_actions"].update(rungs))
    refused(policy_dir, "policy.json")


# ---- a credential prefix with no names --------------------------------------------------------


def test_a_credential_prefix_with_no_names_is_warned_about(
    policy_dir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    bare = [{"path": path, "match": "prefix"} for path in ("/var/run/arena/honey", "/srv/keys")]
    edit(policy_dir, "detectors.json", lambda d: d["credential_paths"].extend(bare))
    with caplog.at_level(logging.WARNING, logger=loader_module.__name__):
        policy = load_policy(policy_dir)
    assert policy.detectors.unnamed_prefixes == ("/var/run/arena/honey", "/srv/keys")
    (record,) = caplog.records
    assert record.levelno == logging.WARNING
    said = record.getMessage()
    assert "'/var/run/arena/honey', '/srv/keys'" in said
    assert "not_detected" in said
    assert "serviceaccount" not in said  # it has names; an exact path needs none


def test_the_delivered_profiles_give_no_warning(
    policy_dir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    arena = REPO_POLICIES.parent / "arena" / "detectors.json"
    with caplog.at_level(logging.WARNING, logger=loader_module.__name__):
        product = load_policy(policy_dir)
        shutil.copy(arena, policy_dir / "detectors.json")
        in_arena = load_policy(policy_dir)
    assert product.detectors.unnamed_prefixes == in_arena.detectors.unnamed_prefixes == ()
    assert not caplog.records
