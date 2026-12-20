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
from tests.test_spike_scripts import _bash

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy" / "kind" / "detector_profile.py"
OURS = ARENA_PROFILE.read_bytes()


def _slice(*addresses: str, port: int = 6443, **changes: Any) -> dict[str, Any]:
    ports = [{"name": "https", "port": port, "protocol": "TCP"}]
    return {"endpoints": [{"addresses": [a]} for a in addresses], "ports": ports, **changes}


def _render(answer: object, *listens: str) -> subprocess.CompletedProcess[bytes]:
    data = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), str(ARENA_PROFILE), *listens],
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


def test_the_other_addresses_of_the_node_are_declared_too() -> None:
    done = _render({"items": [_slice("172.18.0.2")]}, "172.18.0.2", "fc00:f853::2", "192.168.7.1")
    profile = parse_profile(json.loads(done.stdout))
    assert profile.apiserver_direct_endpoints == (
        Endpoint("172.18.0.2", 6443),
        Endpoint("192.168.7.1", 6443),
        Endpoint("fc00:f853::2", 6443),
    )
    assert _render({"items": [_slice("172.18.0.2")]}, "kind").returncode != 0


NODE_ADDRESSES = r"""
1: lo    inet6 ::1/128 scope host
2: eth0    inet 172.18.0.2/16 brd 172.18.255.255 scope global eth0\       valid_lft forever
2: eth0    inet6 fc00:f853::2/64 scope global nodad \       valid_lft forever
3: tunl0    inet 192.168.7.1/32 scope global tunl0\       valid_lft forever
4: other    inet 10.9.9.9/32 scope global other\       valid_lft forever
""".replace("1: lo    inet6 ::1/128 scope host\n", "").strip()


def _listens(tmp_path: Path, **codes: int) -> subprocess.CompletedProcess[str]:
    """``apiserver_addresses`` of lib.sh, with the node played by a function."""
    (tmp_path / "addresses").write_bytes((NODE_ADDRESSES + "\n").encode())
    script = f"""
source deploy/kind/lib.sh
KIND=fake_kind
fake_kind() {{ [ "$1 $2" = "get nodes" ] && echo bladerunner-control-plane; }}
docker() {{
  [ "$1 $2" = "exec bladerunner-control-plane" ] || return 99
  case "$3" in
    ip) [ "$*" = "$1 $2 ip -o addr show scope global" ] || return 99
        cat "{(tmp_path / "addresses").as_posix()}"; return {codes.get("ip", 0)} ;;
    curl) echo "${{!#}}" >> "{(tmp_path / "asked").as_posix()}"
        case "${{!#}}" in *10.9.9.9*)
          [ "$(grep -c 10.9.9.9 "{(tmp_path / "asked").as_posix()}")" -gt {codes.get("slow", 0)} ] || return 28
          return {codes.get("curl", 7)} ;;
        esac; echo ok ;;
  esac
}}
found="$(apiserver_addresses 6443)"
printf '%s\n' "$found"
"""
    return subprocess.run(
        [_bash(), "-c", script], cwd=ROOT, capture_output=True, text=True, check=False
    )


def test_only_where_the_api_server_answers_is_an_address_of_it(tmp_path: Path) -> None:
    done = _listens(tmp_path)
    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == ["172.18.0.2", "fc00:f853::2", "192.168.7.1"]
    asked = (tmp_path / "asked").read_text("utf-8").split()
    hosts = ("172.18.0.2", "[fc00:f853::2]", "192.168.7.1", "10.9.9.9")
    assert asked == [f"https://{host}:6443/livez" for host in hosts]


def test_an_address_that_is_slow_is_asked_again(tmp_path: Path) -> None:
    done = _listens(tmp_path, slow=2, curl=0)
    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == ["172.18.0.2", "fc00:f853::2", "192.168.7.1", "10.9.9.9"]


def test_an_address_that_never_answers_is_not_left_out_in_silence(tmp_path: Path) -> None:
    done = _listens(tmp_path, slow=99)
    assert done.returncode != 0 and done.stdout == ""
    assert "10.9.9.9:6443" in done.stderr and "3 times" in done.stderr
    assert (tmp_path / "asked").read_text("utf-8").count("10.9.9.9") == 3


@pytest.mark.parametrize("codes", [{"curl": 127}, {"ip": 1}])
def test_a_node_that_cannot_be_asked_stops_the_script(
    tmp_path: Path, codes: dict[str, int]
) -> None:
    assert _listens(tmp_path, **codes).returncode != 0


def test_up_declares_what_the_node_answers() -> None:
    up = (ROOT / "deploy" / "kind" / "up.sh").read_text("utf-8")
    assert 'listens="$(apiserver_addresses "$port")"' in up
    assert up.index("ds/calico-node") < up.index("apiserver_addresses")  # its tunnel is there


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
