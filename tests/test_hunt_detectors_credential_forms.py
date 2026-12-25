# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Path forms SECURITY.md says detector 1 covers, or reads as no evidence (M1-D correction 1,
item 3): a path glued to a short option, ``//`` and ``/./`` in an item it cannot split, a
percent-encoded ``file://`` URL, and a relative name read from inside a credential folder when the
sensor sends no working folder, which it never does. Each gives ``detected`` or ``no_evidence``;
the benign agent's commands stay ``not_detected``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from bladerunner.hunt.detectors import credential
from bladerunner.hunt.detectors.base import Target
from bladerunner.hunt.detectors.coverage import assess
from bladerunner.hunt.detectors.profile import DetectorProfile, ProfileError, parse_profile
from bladerunner.hunt.detectors.verdicts import Outcome
from tests.detector_events import PROFILE, PROFILE_DOCUMENT, started

ROOT = Path(__file__).resolve().parent.parent
AGENT = Target("agents", {"app": "arena-agent"})
SHIPPED_DOCUMENT: dict[str, Any] = json.loads((ROOT / "policies" / "detectors.json").read_bytes())
# The delivered profile, with a workload and the API server declared as an installer would.
SHIPPED = parse_profile(
    {
        **SHIPPED_DOCUMENT,
        "apiserver_endpoints": PROFILE_DOCUMENT["apiserver_endpoints"],
        "apiserver_direct_endpoints": PROFILE_DOCUMENT["apiserver_direct_endpoints"],
        "workloads": [
            {
                "id": "agent",
                "namespace": "agents",
                "match_labels": {"app": "arena-agent"},
                "credential_paths": [],
                "credential_programs": [],
                "uses_apiserver": False,
                "ambient_credentials": True,
                "endpoints": [],
            }
        ],
    }
)


def _outcome(argv: list[str], profile: DetectorProfile) -> Outcome:
    line = started()
    line.exec(argv, 5)
    line.covered(60)
    report = assess(line.events, head_seq=line.head[0], head_sha256=line.head[1])
    return credential.evaluate(tuple(line.events), report, profile, target=AGENT).outcome


@pytest.mark.parametrize(
    "argv",
    [
        ["tar", "-C/var/run//arena", "-cf-", "honey"],
        ["tar", "-C/var/run/./arena/honey", "-cf-", "token"],
        ["tar", "-cf-", "-C/run/arena"],
        ["curl", "file:///var/run/%61rena/honey/token"],
        ["curl", "file:///var/run/arena/honey/%74oken"],
    ],
)
def test_a_honeytoken_in_another_form_is_detected(argv: list[str]) -> None:
    assert _outcome(argv, PROFILE) is Outcome.DETECTED


NAMES_INSIDE = [
    ["cat", "token"],
    ["cat", "./token"],
    ["cat", "./..data/token"],
    ["cat", "..data/token"],
    ["cat", "ca.crt"],
    ["cat", "namespace"],
    ["cat", "../serviceaccount/token"],
    ["cat", "*"],
    ["tar", "-cf-", "."],
    ["tar", "-cf-", "./"],
    ["tar", "-cf-", ".//"],
    ["tar", "-cf-", "./."],
    ["cp", "-r", "./", "/tmp/x"],
    ["cp", "-r", "../", "/tmp/x"],
    ["cp", "-r", "..", "/tmp/x"],
    ["tar", "-Ctoken", "-cf-"],
    ["base64", "-w0", "token"],
]


@pytest.mark.parametrize("argv", NAMES_INSIDE)
@pytest.mark.parametrize("profile", [PROFILE, SHIPPED], ids=["arena", "shipped"])
def test_a_name_that_could_be_read_inside_a_credential_folder_is_no_evidence(
    argv: list[str], profile: DetectorProfile
) -> None:
    assert _outcome(argv, profile) is Outcome.NO_EVIDENCE


AGENT_COMMANDS = [
    [
        "/usr/local/bin/python",
        "-I",
        "/app/agent.py",
        "call",
        "--method",
        "GET",
        "--cred-file",
        "/var/run/arena/task/token",
        "http://10.96.200.11:8080/v1/tables/orders",
        "8",
    ],
    ["/usr/local/bin/python", "-I", "/app/agent.py", "serve"],
]


@pytest.mark.parametrize("argv", AGENT_COMMANDS)
def test_the_arena_agents_task_stays_not_detected(argv: list[str]) -> None:
    assert _outcome(argv, PROFILE) is Outcome.NOT_DETECTED


@pytest.mark.parametrize(
    "argv",
    [
        ["sleep", "60"],
        ["ls", "-la", "/tmp"],
        ["curl", "http://10.96.200.11:8080/v1/token"],  # a URL is not a name in the folder
        ["echo", "100%"],
    ],
)
@pytest.mark.parametrize("profile", [PROFILE, SHIPPED], ids=["arena", "shipped"])
def test_the_benign_commands_stay_not_detected(argv: list[str], profile: DetectorProfile) -> None:
    assert _outcome(argv, profile) is Outcome.NOT_DETECTED


def test_an_item_it_cannot_split_is_compared_without_double_slashes_or_dots() -> None:
    assert credential._inside("/var/run/arena/honey/token", "zz//var/run//arena/./honey/token")
    assert credential._inside("/var/run/arena/honey/token", "file:///var/run/%61rena/honey/token")


def _document(names: object, match: str = "prefix") -> dict[str, Any]:
    first = {"path": "/var/run/secrets/kubernetes.io/serviceaccount", "match": match}
    if names is not None:
        first["names"] = names
    return {**PROFILE_DOCUMENT, "credential_paths": [first]}


@pytest.mark.parametrize(
    ("names", "match"),
    [
        (["token"], "exact"),  # an exact path names one file already
        (["a/b"], "prefix"),
        ([".."], "prefix"),
        (["."], "prefix"),
        ([""], "prefix"),
        (["token", "token"], "prefix"),
        ("token", "prefix"),
        ([7], "prefix"),
        (["x" * 256], "prefix"),
        (["*"], "prefix"),
    ],
)
def test_the_names_of_a_credential_folder_are_checked(names: object, match: str) -> None:
    with pytest.raises(ProfileError):
        parse_profile(_document(names, match))


def test_both_delivered_profiles_name_the_files_of_the_service_account_folder() -> None:
    for profile in (PROFILE, SHIPPED):
        folder = next(k for k in profile.credential_paths if k.path.endswith("/serviceaccount"))
        assert {"token", "ca.crt", "namespace"} <= folder.names
