# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The groups of kind tests by the state of CCHIA (ADR-017, amendment 2), without a cluster: which
ones the gate selects, and that the others fail, never skip, on a deployment with CCHIA off."""

from __future__ import annotations

import subprocess
import sys
from typing import Any

import pytest

from tests.integration import cchia_rig, conftest
from tests.integration.cluster import ROOT


class Deployment:
    """A cluster whose controller pod has ``containers``."""

    def __init__(self, *containers: str) -> None:
        self._containers = containers

    def get(self, *args: str) -> dict[str, Any]:
        assert args[:2] == ("deployment", "bladerunner-controller")
        found = [{"name": name} for name in self._containers]
        return {"spec": {"template": {"spec": {"containers": found}}}}


OFF: Any = Deployment("controller", "engine")
ON: Any = Deployment("controller", "engine", "cchia")


class Request:
    """A test marked ``marker``, on ``cluster``."""

    def __init__(self, marker: str, cluster: Any) -> None:
        self.node = self
        self._marker, self._cluster = marker, cluster

    def get_closest_marker(self, name: str) -> object:
        return name if name == self._marker else None

    def getfixturevalue(self, name: str) -> Any:
        assert name == "cluster"
        return self._cluster


@pytest.mark.parametrize("marker", ["cchia_on", "cchia_turn_off"])
def test_a_test_that_needs_cchia_on_fails_and_says_how_to_turn_it_on(marker: str) -> None:
    with pytest.raises(pytest.fail.Exception, match="CCHIA=on bash deploy/kind/up.sh"):
        conftest.check_cchia_is_as_asked(Request(marker, OFF))  # type: ignore[arg-type]
    conftest.check_cchia_is_as_asked(Request(marker, ON))  # type: ignore[arg-type]


def test_the_other_kind_tests_do_not_ask_for_cchia() -> None:
    conftest.check_cchia_is_as_asked(Request("integration", OFF))  # type: ignore[arg-type]


def test_a_test_of_the_default_deployment_fails_where_cchia_is_on() -> None:
    with pytest.raises(pytest.fail.Exception, match="without CCHIA=on"):
        cchia_rig.require_cchia_off(ON)
    cchia_rig.require_cchia_off(OFF)


def _listed(files: str, *selection: str) -> list[tuple[str, str]]:
    """The (file, test) that ``pytest <selection>`` would run among ``files``, in their order."""
    found = sorted(str(p) for p in (ROOT / "tests" / "integration").glob(files))
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"]
        + [*selection, *found],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode in (0, 5), done.stdout + done.stderr
    lines = [line.rpartition("/")[2] for line in done.stdout.splitlines() if "::" in line]
    return [(line.partition("::")[0], line.partition("::")[2]) for line in lines]


def _collected(*selection: str) -> set[tuple[str, str]]:
    """The (file, test) that ``pytest <selection>`` would run among those about CCHIA."""
    return set(_listed("*cchia*_kind.py", *selection))


def test_the_gate_selects_the_tests_of_the_default_deployment_only() -> None:
    gate = _collected("-m", "integration")  # as scripts/verify.py runs it
    on, turn_off = _collected("-m", "cchia_on"), _collected("-m", "cchia_turn_off")
    assert {file for file, _ in gate} == {"test_cchia_off_kind.py"}
    assert {file for file, _ in on} == {"test_cchia_kind.py", "test_cchia_on_kind.py"}
    assert {file for file, _ in turn_off} == {"test_cchia_turn_off_kind.py"}
    assert not gate & on and not (gate | on) & turn_off
    assert _collected() == set()  # nor does a plain pytest run any


def test_the_tests_that_end_the_engine_are_a_group_of_their_own_in_their_order() -> None:
    """The kubelet makes a container that keeps dying wait longer each time, so the one that needs a
    quick restart is first, the six deaths follow, and the new pod, whose count starts again, ends
    the group: what runs after it finds a fresh control plane."""
    group = _listed("test_*_kind.py", "-m", "engine_death")
    assert {file for file, _ in group} == {"test_engine_death_kind.py"}
    assert [name for _, name in group] == [
        "test_the_revoke_of_an_orphan_waits_for_a_granter_that_is_down",
        "test_an_engine_that_dies_leaves_its_session_revoked_contained_and_declared",
        "test_engine_restart_revokes_orphan_session_bindings_and_roles_in_kind",
        "test_a_controller_pod_made_again_leaves_the_containment_and_the_reaper_ends_the_rights",
    ]
    assert _listed("test_engine_death_kind.py", "-m", "integration") == []
    assert _listed("test_engine_death_kind.py") == []


def test_the_cluster_reads_what_kubectl_says_as_utf_8(monkeypatch: pytest.MonkeyPatch) -> None:
    """Not as the locale's code page: on Windows that is cp1252, which cannot read every character
    of a CRD's text, so the output came back as None (flux_kind.py)."""
    from pathlib import Path

    from tests.integration import cluster as module

    said = "\u201cquoted\u201d \u2713"
    seen: dict[str, Any] = {}

    def run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen.update(kwargs)
        return subprocess.CompletedProcess(argv, 0, said, "")

    monkeypatch.setattr(module.subprocess, "run", run)
    made = object.__new__(module.Cluster)
    made._kubectl, made.kubeconfig = "kubectl", Path("kubeconfig")
    assert made.kubectl("get", "crd").stdout == said
    assert seen.get("encoding") == "utf-8"
