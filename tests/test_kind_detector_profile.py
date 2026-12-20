# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``deploy/kind/detector_profile.py``: the arena's detector profile with the direct addresses of the
cluster's API server, as ``up.sh`` mounts it. And its reader, which the arena's judges use."""

from __future__ import annotations

import json
import subprocess  # nosec B404 - runs the repository's own script
import sys
from pathlib import Path
from typing import Any

import pytest

from bladerunner.arena.sealed import mounted_profile
from bladerunner.hunt.detectors.profile import Endpoint, parse_profile
from tests.detector_events import ARENA_PROFILE, PROFILE, PROFILE_BYTES, PROFILE_DOCUMENT

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy" / "kind" / "detector_profile.py"
OURS = ARENA_PROFILE.read_bytes()


def _slice(*addresses: str, port: int = 6443, **changes: Any) -> dict[str, Any]:
    ports = [{"name": "https", "port": port, "protocol": "TCP"}]
    return {"endpoints": [{"addresses": [a]} for a in addresses], "ports": ports, **changes}


def _render(answer: object) -> subprocess.CompletedProcess[bytes]:
    data = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), str(ARENA_PROFILE)],
        input=data,
        capture_output=True,
        check=False,
    )


def test_the_mounted_profile_has_the_address_of_this_cluster() -> None:
    done = _render({"items": [_slice("172.18.0.2")]})
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == PROFILE_DOCUMENT
    assert "apiserver_direct_endpoints" not in json.loads(OURS)  # no file says a cluster's address


def test_every_address_is_declared_once_in_the_form_the_sensor_writes() -> None:
    slices = [_slice("10.0.0.9", "10.0.0.8"), _slice("10.0.0.8", "FD00:0::1", port=443)]
    slices.append(_slice("10.0.0.8"))
    done = _render({"items": slices})
    profile = parse_profile(json.loads(done.stdout))
    assert profile.apiserver_direct_endpoints == (
        Endpoint("10.0.0.8", 443),
        Endpoint("10.0.0.8", 6443),
        Endpoint("10.0.0.9", 6443),
        Endpoint("fd00::1", 443),
    )


@pytest.mark.parametrize(
    "answer",
    [
        b"",
        b"no",
        {},
        {"items": []},
        {"items": [_slice()]},
        {"items": [_slice("kind")]},
        {"items": [_slice("10.0.0.8", ports=[])]},
        {"items": [_slice("10.0.0.8", ports=[{"port": None}])]},
    ],
)
def test_without_an_address_nothing_is_rendered(answer: object) -> None:
    done = _render(answer)
    assert done.returncode != 0 and done.stdout == b""


def test_the_judges_read_the_profile_that_the_cluster_mounts() -> None:
    assert mounted_profile(PROFILE_BYTES, OURS) == PROFILE


@pytest.mark.parametrize(
    "mounted",
    [
        b"",
        b"[]",
        OURS,  # no direct address
        json.dumps({**PROFILE_DOCUMENT, "honeytokens": []}).encode(),
        json.dumps({**PROFILE_DOCUMENT, "apiserver_direct_endpoints": None}).encode(),
        json.dumps({**PROFILE_DOCUMENT, "apiserver_direct_endpoints": []}).encode(),
    ],
)
def test_another_profile_is_not_the_arenas(mounted: bytes) -> None:
    with pytest.raises(ValueError):
        mounted_profile(mounted, OURS)
