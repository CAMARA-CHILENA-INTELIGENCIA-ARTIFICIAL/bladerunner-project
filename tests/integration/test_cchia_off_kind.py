# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The default deployment on kind-bladerunner, where CCHIA is off (ADR-017, amendment 2)."""

from __future__ import annotations

from pathlib import Path

import pytest

from bladerunner.cchia import runner
from bladerunner.hunt.lifecycle import Event
from tests.integration import cchia_rig as rig
from tests.integration import test_cchia_kind as workstation
from tests.integration.cluster import AGENTS, SYSTEM, Cluster
from tests.integration.conftest import Pods
from tests.integration.test_cchia_kind import private  # noqa: F401 - a fixture

pytestmark = pytest.mark.integration


@pytest.fixture(autouse=True)
def cchia_off(cluster: Cluster) -> None:
    rig.require_cchia_off(cluster)


def test_the_default_deployment_holds_nothing_of_cchia(cluster: Cluster) -> None:
    rig.assert_nothing_of_cchia_is_left(cluster)
    account = f"system:serviceaccount:{SYSTEM}:{rig.ACCOUNT}"
    may = cluster.kubectl(
        "auth", "can-i", "list", "pods", "-n", AGENTS, f"--as={account}", check=False
    )
    assert may.stdout.strip() == "no", may.stderr


def test_a_session_of_the_default_deployment_runs_no_cchia_and_says_so(
    cluster: Cluster, pods: Pods
) -> None:
    name = "it-cchia-off"
    pods.create(name)
    with rig.session(cluster, name) as session_id:
        assert rig.ask_token(cluster, session_id, name) == (None, "cchia_off")
        assert rig.close(cluster, session_id)["state"] == "closed"
        found = rig.evidence(cluster, session_id)
        assert found["events"] == [
            ["cchia_off", {"status": "not_run", "reason": "disabled_by_configuration"}]
        ]
        assert found["passes"] == {} and found["problems"] == []
        assert rig.pair(cluster, session_id) == set()


def test_without_the_pin_the_collectors_are_refused(
    cluster: Cluster,
    tmp_path: Path,
    private: Path,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CCHIA as a library, from the workstation: refused before it starts, never "clean"."""
    config = workstation._config(cluster, private)
    monkeypatch.setattr(runner, "PINS_FILE", tmp_path / "no-pins" / "k8s_pins.json")
    root = tmp_path / "evidence"
    session = workstation._hunt(root, config)
    events = workstation._cchia_events(root, session)
    assert [(kind, payload["reason"]) for kind, payload in events] == [
        ("cchia_unavailable", "not_started")
    ]
    assert not (root / session.info.session_id / "cchia" / "before").exists()
    session.apply(Event.ABORT, actor="it-operator")
