# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Fixtures of the integration tests: kind-bladerunner or a failure, never a skip.

The tests here carry ``pytestmark = pytest.mark.integration`` and are deselected by default
(``addopts``); ``pytest -m integration`` or ``scripts/verify.py --require-integration`` runs
them against the cluster ``deploy/kind/up.sh`` brings up, where CCHIA is off.

The tests marked ``cchia_on`` or ``cchia_turn_off`` need CCHIA turned on and are not marked
``integration``: the gate neither runs nor counts them. Asked for (``pytest -m cchia_on``) on a
deployment with CCHIA off, they fail and say how to turn it on.
"""

from __future__ import annotations

import json
import secrets
from collections.abc import Iterator, Mapping
from typing import Any

import pytest

from tests.integration.cchia_rig import require_cchia_on
from tests.integration.cluster import (
    AGENTS,
    Cluster,
    ClusterUnavailable,
    agent_pod,
    isolated_kubeconfig,
    tool,
)


@pytest.fixture(scope="session")
def cluster(tmp_path_factory: pytest.TempPathFactory) -> Cluster:
    try:
        kubeconfig = isolated_kubeconfig()
    except ClusterUnavailable as exc:
        pytest.fail(f"kind-bladerunner is required (deploy/kind/up.sh): {exc}")
    kubectl = tool("kubectl")
    if kubectl is None:
        pytest.fail("kubectl is required for the integration tests")
    found = Cluster(kubeconfig, kubectl, tmp_path_factory.mktemp("cluster"))
    ready = found.kubectl("get", "--raw", "/readyz", check=False)
    if ready.returncode != 0 or ready.stdout.strip() != "ok":
        pytest.fail(f"kind-bladerunner does not answer: {ready.stderr.strip()}")
    return found


def check_cchia_is_as_asked(request: pytest.FixtureRequest) -> None:
    if any(request.node.get_closest_marker(name) for name in ("cchia_on", "cchia_turn_off")):
        require_cchia_on(request.getfixturevalue("cluster"))


@pytest.fixture(autouse=True)
def cchia_as_asked(request: pytest.FixtureRequest) -> None:
    """A test that needs CCHIA turned on fails, never skips, where it is off."""
    check_cchia_is_as_asked(request)


class Pods:
    """Pods of the huntable namespace made by one test, and removed after it."""

    def __init__(self, cluster: Cluster) -> None:
        self._cluster = cluster
        self._image = cluster.image()
        self._names: set[str] = set()

    def create(
        self,
        name: str | None = None,
        labels: Mapping[str, str] | None = None,
        limits: Mapping[str, str] | None = None,
    ) -> str:
        """Create a pod and return its uid."""
        name = name or f"it-{secrets.token_hex(4)}"
        done = self._cluster.create(agent_pod(name, self._image, labels, limits))
        assert done.returncode == 0, done.stderr
        self._names.add(name)
        return str(json.loads(done.stdout)["metadata"]["uid"])

    def run(self, name: str) -> str:
        """Create a pod and wait until it runs, as a hunt needs (D25: the attach refuses a container
        whose identity nobody reports yet). Return its uid."""
        uid = self.create(name)
        self._cluster.kubectl(
            "wait", "--for=condition=Ready", f"pod/{name}", "-n", AGENTS, "--timeout=120s"
        )
        return uid

    def delete(self, name: str) -> None:
        self._cluster.kubectl(
            "delete",
            "pod",
            name,
            "-n",
            AGENTS,
            "--grace-period=0",
            "--force",
            "--wait=true",
            "--ignore-not-found",
        )

    def recreate(self, name: str, labels: Mapping[str, str] | None = None) -> str:
        """Delete the pod and create another under the same name: its new uid."""
        self.delete(name)
        return self.create(name, labels)

    def get(self, name: str) -> dict[str, Any]:
        return self._cluster.get("pod", name, "-n", AGENTS)

    def remove_all(self) -> None:
        for name in sorted(self._names):
            self.delete(name)


@pytest.fixture
def pods(cluster: Cluster) -> Iterator[Pods]:
    made = Pods(cluster)
    try:
        yield made
    finally:
        made.remove_all()
