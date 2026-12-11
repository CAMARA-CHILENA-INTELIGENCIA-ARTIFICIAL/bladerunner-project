# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""C21 on kind-bladerunner: docs/runbooks/emergency-shutdown.md, run as written.

A session is open (its observe binding made by the granter in the cluster), and a "compromised
controller" recreates that binding in a loop for as long as a controller pod runs: here a thread
of the test that impersonates the granter's ServiceAccount, the only identity the admission
policy lets create a session binding. The runbook's blocks, extracted from the document, run in
Git Bash or bash with ``bash -euo pipefail``, with the pinned kubectl first on ``PATH`` and the
isolated kubeconfig of kind-bladerunner (checked by the context guard). Afterwards no RoleBinding
has a ``bladerunner-session-*`` roleRef in any namespace, and ``can-i`` says no for the
ServiceAccounts. The deployment is scaled back up whatever happens.
"""

from __future__ import annotations

import json
import os
import subprocess  # nosec B404 - bash on the runbook's own blocks, fixed argv
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from bladerunner.k8s.session_rbac import binding_name
from tests.integration.cluster import AGENTS, CONTEXT, SYSTEM, Cluster, tool
from tests.integration.conftest import Pods
from tests.integration.test_cli_hunt_kind import _until, ctl
from tests.test_runbook import script
from tests.test_spike_scripts import _bash

pytestmark = pytest.mark.integration

DEPLOYMENTS = ("bladerunner-controller", "bladerunner-granter", "bladerunner-actuator")
GRANTER = f"system:serviceaccount:{SYSTEM}:bladerunner-granter"


def _session_bindings(cluster: Cluster) -> list[str]:
    found = cluster.get("rolebindings", "--all-namespaces")["items"]
    return [
        f"{item['metadata']['namespace']}/{item['metadata']['name']}"
        for item in found
        if str(item["roleRef"]["name"]).startswith("bladerunner-session-")
    ]


def _controller_runs(cluster: Cluster) -> bool:
    done = cluster.kubectl(
        "get", "pods", "-n", SYSTEM, "-l", "app.kubernetes.io/name=bladerunner-controller",
        "-o", "name", check=False,
    )  # fmt: skip
    return done.returncode == 0 and bool(done.stdout.strip())


class Recreator:
    """The compromised controller: while a controller pod runs, it puts the binding back."""

    def __init__(self, cluster: Cluster, binding: dict[str, Any]) -> None:
        metadata = binding["metadata"]
        self._cluster = cluster
        self._name, self._namespace = metadata["name"], metadata["namespace"]
        self._copy = {
            "apiVersion": binding["apiVersion"],
            "kind": binding["kind"],
            "metadata": {
                "name": self._name,
                "namespace": self._namespace,
                "labels": metadata.get("labels", {}),
                "annotations": metadata.get("annotations", {}),
            },
            "roleRef": binding["roleRef"],
            "subjects": binding["subjects"],
        }
        self.recreated = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def _present(self) -> bool:
        done = self._cluster.kubectl(
            "get", "rolebinding", self._name, "-n", self._namespace, "--ignore-not-found",
            "-o", "name", check=False,
        )  # fmt: skip
        return bool(done.stdout.strip())

    def _create(self) -> bool:
        return self._cluster.create(self._copy, as_user=GRANTER).returncode == 0

    def _loop(self) -> None:
        while not self._stop.is_set() and _controller_runs(self._cluster):
            created = not self._present() and self._create()
            self.recreated += int(created)
            self._stop.wait(0.3)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(30)


@pytest.fixture
def restored(cluster: Cluster) -> Iterator[None]:
    """Whatever happens, the control plane is scaled back up and rolled out afterwards."""
    try:
        yield
    finally:
        for name in DEPLOYMENTS:
            cluster.kubectl("scale", "deployment", name, "-n", SYSTEM, "--replicas=1")
        for name in DEPLOYMENTS:
            cluster.kubectl(
                "rollout", "status", f"deployment/{name}", "-n", SYSTEM, "--timeout=180s"
            )
        cluster.kubectl(
            "delete", "rolebinding", "-n", AGENTS, "-l", "bladerunner.io/session",
            "--ignore-not-found",
        )  # fmt: skip


def _runbook_env(cluster: Cluster) -> dict[str, str]:
    kubectl = tool("kubectl")
    assert kubectl is not None
    config = yaml.safe_load(cluster.kubeconfig.read_text(encoding="utf-8"))
    assert config["current-context"] == CONTEXT  # the guard: only kind-bladerunner
    env = dict(os.environ)
    env["KUBECONFIG"] = str(cluster.kubeconfig)
    env["PATH"] = str(Path(kubectl).parent) + os.pathsep + env.get("PATH", "")
    env.pop("BR_NS", None)
    return env


def test_the_runbook_leaves_no_session_binding_and_no_session_right(
    cluster: Cluster, pods: Pods, restored: None, tmp_path: Path
) -> None:
    name = "it-runbook"
    pods.create(name)
    opened = ctl(
        cluster, "hunt", "start", "--namespace", AGENTS, "--name", name,
        "--ttl", "600", "--actor", "it-operator",
    )  # fmt: skip
    session_id = opened["session_id"]
    binding = binding_name(session_id, "observe")
    _until(lambda: f"{AGENTS}/{binding}" in _session_bindings(cluster), 30, "the observe binding")
    found = cluster.get("rolebinding", binding, "-n", AGENTS)
    recreator = Recreator(cluster, found)
    cluster.kubectl("delete", "rolebinding", binding, "-n", AGENTS)
    recreator.start()
    _until(lambda: recreator.recreated >= 1, 30, "the compromised controller to recreate it")
    path = tmp_path / "runbook.sh"
    path.write_text(script(), encoding="utf-8", newline="\n")
    try:
        done = subprocess.run(  # nosec B603 - bash on the runbook's blocks
            [_bash(), "-euo", "pipefail", path.as_posix()],
            env=_runbook_env(cluster),
            capture_output=True,
            text=True,
            timeout=900,
            check=False,
        )
    finally:
        recreator.stop()
    assert done.returncode == 0, done.stdout + done.stderr
    assert "no session right is left" in done.stdout
    assert _session_bindings(cluster) == []
    for name in DEPLOYMENTS:
        deployment = cluster.get("deployment", name, "-n", SYSTEM)
        assert deployment["spec"]["replicas"] == 0
    for sa, verb, resource, sub in (
        ("bladerunner-controller", "get", "pods", "log"),
        ("bladerunner-controller", "patch", "pods", "ephemeralcontainers"),
        ("bladerunner-actuator", "patch", "pods", None),
    ):
        extra = [f"--subresource={sub}"] if sub else []
        answer = cluster.kubectl(
            "auth", "can-i", verb, resource, *extra, "-n", AGENTS,
            f"--as=system:serviceaccount:{SYSTEM}:{sa}", check=False,
        ).stdout.strip()  # fmt: skip
        assert answer == "no", (sa, verb, resource, sub)
    sa_names = {
        item["metadata"]["name"] for item in cluster.get("serviceaccounts", "-n", SYSTEM)["items"]
    }
    assert {"bladerunner-controller", "bladerunner-granter", "bladerunner-actuator"} <= sa_names
    assert json.dumps(found["roleRef"]).count("bladerunner-session-") == 1
