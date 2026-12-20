# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The test Deployments of rungs 1 and 2 (``deploy/k8s/test-agent/workloads``) on the cluster, with
the digest of the test agent's image that ``deploy/kind/up.sh`` loaded, for one test at a time."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import yaml

from tests.integration.cluster import AGENTS, ROOT, Cluster
from tests.integration.contain import until
from tests.integration.test_suspend_kind import STATES

SHARED = "contain-shared"  # it can be suspended, and has an HPA
PROBED = "contain-probed"  # it cannot: it has a liveness probe
LABEL = "bladerunner.io/test-workload=contain"
FOLDER = ROOT / "deploy" / "k8s" / "test-agent" / "workloads"
RENDERED = ROOT / ".tools" / "kind-bladerunner" / "test-agent.yaml"
PYTHON = "/usr/bin/python3"  # the image is distroless: it has no PATH to trust


def _image() -> str:
    assert RENDERED.is_file(), "run deploy/kind/up.sh: it keeps the rendered test agent"
    objects = yaml.safe_load_all(RENDERED.read_text(encoding="utf-8"))
    (pod,) = [o for o in objects if o and o["kind"] == "Pod"]
    return str(pod["spec"]["containers"][0]["image"])


def _remove(cluster: Cluster) -> None:
    kinds = (
        "deployments.apps,horizontalpodautoscalers.autoscaling,networkpolicies.networking.k8s.io"
    )
    cluster.kubectl(
        "delete", kinds, "-n", AGENTS, "-l", LABEL, "--ignore-not-found", "--wait=true"
    )  # fmt: skip
    cluster.kubectl(
        "delete", "pods", "-n", AGENTS, "-l", LABEL, "--grace-period=0", "--force",
        "--ignore-not-found", "--wait=true",
    )  # fmt: skip


@contextmanager
def contain_workloads(cluster: Cluster) -> Iterator[None]:
    """Both Deployments, running. Everything they made goes afterwards."""
    image = _image()
    _remove(cluster)  # of a run that was cut
    try:
        for obj in yaml.safe_load_all((FOLDER / "deployments.yaml").read_text(encoding="utf-8")):
            if obj["kind"] == "Deployment":
                obj["spec"]["template"]["spec"]["containers"][0]["image"] = image
            done = cluster.create(obj)
            assert done.returncode == 0, done.stderr
        for name in (SHARED, PROBED):
            cluster.kubectl(
                "rollout", "status", f"deployment/{name}", "-n", AGENTS, "--timeout=120s"
            )
        yield
    finally:
        _remove(cluster)


def pod_of(cluster: Cluster, name: str) -> dict[str, Any]:
    """The one live pod of the Deployment ``name``, running."""
    found: list[dict[str, Any]] = []

    def ready() -> bool:
        items = cluster.get("pods", "-n", AGENTS, "-l", f"app={name}")["items"]
        found[:] = [
            p
            for p in items
            if not p["metadata"].get("deletionTimestamp") and p["status"]["phase"] == "Running"
        ]
        return len(found) == 1

    until(ready, 120, f"the pod of {name}")
    return found[0]


def states(cluster: Cluster, pod: str) -> set[str]:
    """The states of the agent's processes, PID 1 (the pause process) apart."""
    done = cluster.kubectl(
        "exec", "-n", AGENTS, pod, "-c", "agent", "--", PYTHON, "-I", "-c", STATES, timeout=60
    )
    return {word.split(":")[1] for word in done.stdout.split()}


def containment_of(cluster: Cluster, name: str, pod: str) -> dict[str, Any]:
    """What a containment would have changed on the workload ``name`` and its pod."""
    live = cluster.get("pod", pod, "-n", AGENTS)
    hpa = cluster.kubectl(
        "get", "hpa", name, "-n", AGENTS, "--ignore-not-found",
        "-o", "jsonpath={.spec.behavior.scaleUp.selectPolicy}/{.spec.behavior.scaleDown.selectPolicy}",
    ).stdout  # fmt: skip
    deployment = cluster.get("deployment", name, "-n", AGENTS)
    return {
        "label": live["metadata"].get("labels", {}).get("bladerunner.io/quarantine"),
        "stoppers": [
            c["name"]
            for c in live["spec"].get("ephemeralContainers", [])
            if c["name"].startswith(("br-stop-", "br-cont-"))
        ],
        "paused": deployment["spec"].get("paused") is True,
        "hpa": hpa == "Disabled/Disabled",
    }


UNTOUCHED = {"label": None, "stoppers": [], "paused": False, "hpa": False}
