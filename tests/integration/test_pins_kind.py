# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""K9 (TASK-016) on kind-bladerunner: the pins of rung 1, written by the actuator's own
credentials through ``ScopedCluster`` (``k8s.pins``), hold a rollout restart and an HPA
scale-down, and the Deployment's release restores it. A pin undone by the namespace's owner is
read back as reverted, never as present (security review I1), and an HPA with no behaviour gets
both directions Disabled with the API's defaults (review m3).

Two Deployments of two replicas, each with an HPA (CPU, ``minReplicas: 2``), in ``agents``: one
pinned by the actuator under a contain Role made from the granter's reads, the other the control.
Then, as the cluster's administrator, a template change (what ``kubectl rollout restart`` writes)
and ``minReplicas: 1``, which makes each HPA scale down once metrics-server reports (up.sh
installs it). The control loses its pods; the pinned one keeps both, by uid. The HPA pin's
release is refused by ``bladerunner-actuator-writes``, which admits only the pin until the
admission of ADR-016 item 9 exists: measured, and answered as a failure code."""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from bladerunner.k8s import pins
from bladerunner.k8s.contain import ScopedCluster
from bladerunner.k8s.contain_scope import resolve_scope
from bladerunner.k8s.session_rbac import CONTAIN, contain_role, session_binding
from bladerunner.policy.capability import (
    DEFAULT_ORDER_TTL_S,
    KIND_ACT,
    NARROW,
    OrderIsolation,
    OrderObject,
    OrderScope,
    OrderTarget,
    new_order,
)
from tests.integration.cluster import AGENTS, SYSTEM, Cluster, agent_pod

pytestmark = pytest.mark.integration

GRANTER = f"system:serviceaccount:{SYSTEM}:bladerunner-granter"
ACTUATOR = f"system:serviceaccount:{SYSTEM}:bladerunner-actuator"
MAX = {"scaleDown": "Max", "scaleUp": "Max"}
WINDOW_S = 60  # four HPA sync periods of 15 s
METRICS_S = 180  # metrics-server reports a new pod within about a minute


@dataclass
class Workload:
    name: str
    pods: dict[str, str]  # name -> uid


def _deployment(name: str, image: str) -> dict[str, Any]:
    pod = agent_pod(name, image, labels={"app": name}, limits={"cpu": "50m", "memory": "64Mi"})
    template = {"metadata": {"labels": {"app": name}}, "spec": pod["spec"]}
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "namespace": AGENTS},
        "spec": {
            "replicas": 2,
            "selector": {"matchLabels": {"app": name}},
            "template": template,
        },
    }


def _hpa(name: str, *, behaviour: bool = True) -> dict[str, Any]:
    hpa: dict[str, Any] = {
        "apiVersion": "autoscaling/v2",
        "kind": "HorizontalPodAutoscaler",
        "metadata": {"name": name, "namespace": AGENTS},
        "spec": {
            "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": name},
            "minReplicas": 2,
            "maxReplicas": 3,
            "metrics": [
                {
                    "type": "Resource",
                    "resource": {
                        "name": "cpu",
                        "target": {"type": "Utilization", "averageUtilization": 80},
                    },
                }
            ],
            # No stabilization: without the pin the scale-down comes at the next sync.
            "behavior": {"scaleDown": {"stabilizationWindowSeconds": 0}},
        },
    }
    if not behaviour:
        del hpa["spec"]["behavior"]
    return hpa


def _pods(cluster: Cluster, app: str) -> dict[str, str]:
    """The live pods of ``app``, by name, with their uids."""
    found = cluster.get("pods", "-n", AGENTS, "-l", f"app={app}")["items"]
    return {
        str(p["metadata"]["name"]): str(p["metadata"]["uid"])
        for p in found
        if "deletionTimestamp" not in p["metadata"]
    }


def _wait_ready(cluster: Cluster, app: str, count: int) -> dict[str, str]:
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        found = cluster.get("pods", "-n", AGENTS, "-l", f"app={app}")["items"]
        ready = [
            p
            for p in found
            if any(
                c.get("type") == "Ready" and c.get("status") == "True"
                for c in p.get("status", {}).get("conditions", [])
            )
        ]
        if len(ready) == count == len(found):
            return {str(p["metadata"]["name"]): str(p["metadata"]["uid"]) for p in ready}
        time.sleep(1)
    raise AssertionError(f"{app} has not {count} ready pods")


def _make(cluster: Cluster, name: str, *, behaviour: bool = True) -> Workload:
    assert cluster.create(_deployment(name, cluster.image())).returncode == 0
    pods = _wait_ready(cluster, name, 2)
    assert cluster.create(_hpa(name, behaviour=behaviour)).returncode == 0
    return Workload(name, pods)


def _delete(cluster: Cluster, name: str) -> None:
    cluster.kubectl("delete", "hpa", name, "-n", AGENTS, "--ignore-not-found")
    cluster.kubectl("delete", "deployment", name, "-n", AGENTS, "--ignore-not-found")


@dataclass
class Pinned:
    session_id: str
    workload: Workload
    control: Workload
    scoped: ScopedCluster
    codes: dict[str, pins.PinResult]


def _scoped(cluster: Cluster, session_id: str, pod: str, uid: str) -> ScopedCluster:
    """The actuator's own client behind ``ScopedCluster``, for an order of the granter's scope."""
    scope = resolve_scope(cluster.client("bladerunner-granter", SYSTEM), AGENTS, pod, uid)
    assert scope.hpa is not None and scope.deployment is not None, scope

    def named(owner: Any) -> OrderObject | None:
        return None if owner is None else OrderObject(owner.name, owner.uid)

    order = new_order(
        kind=KIND_ACT,
        session_id=session_id,
        decision_id="dc-1",
        action="suspend",
        target=OrderTarget(kind="Pod", namespace=AGENTS, name=pod, uid=uid),
        now=time.time(),
        ttl_s=DEFAULT_ORDER_TTL_S,
        scope=OrderScope(
            OrderObject(pod, uid),
            named(scope.replicaset),
            named(scope.deployment),
            named(scope.hpa),
        ),
        isolation=OrderIsolation(NARROW),
    )
    expires = int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp())
    role = contain_role(session_id=session_id, namespace=AGENTS, scope=scope, expires_at=expires)
    binding = session_binding(
        session_id=session_id, mode=CONTAIN, namespace=AGENTS, target_pod=pod, expires_at=expires
    )
    for obj in (role, binding):
        done = cluster.create(obj, as_user=GRANTER)
        assert done.returncode == 0, done.stderr
    actuator = cluster.client("bladerunner-actuator", SYSTEM)
    return ScopedCluster(actuator, order, lambda _write: None, lambda: None, lambda _exc: None)


@pytest.fixture(scope="module")
def pinned(cluster: Cluster) -> Iterator[Pinned]:
    suffix = secrets.token_hex(3)
    name, control = f"it-pin-{suffix}", f"it-pin-c-{suffix}"
    session_id = f"hs-{secrets.token_hex(8)}"
    try:
        workload, other = _make(cluster, name), _make(cluster, control)
        pod, uid = min(workload.pods.items())
        scoped = _scoped(cluster, session_id, pod, uid)
        codes = {
            "deployment": pins.pin_deployment(scoped, session_id),
            "hpa": pins.pin_hpa(scoped, session_id),
            "replicaset": pins.pin_replicaset(scoped, session_id),
        }
        yield Pinned(session_id, workload, other, scoped, codes)
    finally:
        for kind in ("rolebinding", "role"):
            cluster.kubectl(
                "delete", kind, f"br-{session_id}-contain", "-n", AGENTS, "--ignore-not-found"
            )
        _delete(cluster, name)
        _delete(cluster, control)


def _metrics_active(cluster: Cluster, name: str) -> None:
    deadline = time.monotonic() + METRICS_S
    while time.monotonic() < deadline:
        status = cluster.get("hpa", name, "-n", AGENTS).get("status", {})
        if any(
            c.get("type") == "ScalingActive" and c.get("status") == "True"
            for c in status.get("conditions", [])
        ):
            return
        time.sleep(3)
    raise AssertionError(f"the HPA {name} got no metrics in {METRICS_S} s")


def test_the_pins_record_their_prior_values_on_the_cluster(
    cluster: Cluster, pinned: Pinned
) -> None:
    assert pinned.codes == {
        "deployment": pins.PinResult(pins.DEPLOYMENT_PINNED, False),
        "hpa": pins.PinResult(pins.HPA_PINNED, MAX),
        "replicaset": pins.PinResult(pins.PIN_REPLICASET_NOT_ADMITTED, None),  # never written
    }
    key = pins.pin_key(pinned.session_id)
    deployment = cluster.get("deployment", pinned.workload.name, "-n", AGENTS)
    assert deployment["spec"]["paused"] is True
    assert deployment["metadata"]["annotations"][key] == '{"paused":false}'
    hpa = cluster.get("hpa", pinned.workload.name, "-n", AGENTS)
    behavior = hpa["spec"]["behavior"]
    assert (
        behavior["scaleUp"]["selectPolicy"] == behavior["scaleDown"]["selectPolicy"] == ("Disabled")
    )
    assert behavior["scaleDown"]["stabilizationWindowSeconds"] == 0  # the owner's, kept
    assert hpa["metadata"]["annotations"][key] == '{"scaleDown":"Max","scaleUp":"Max"}'
    assert (hpa["spec"]["minReplicas"], hpa["spec"]["maxReplicas"]) == (2, 3)
    assert pins.pin_deployment(pinned.scoped, pinned.session_id) == pins.PinResult(
        pins.DEPLOYMENT_PIN_PRESENT, False
    )
    assert pins.pin_hpa(pinned.scoped, pinned.session_id) == pins.PinResult(
        pins.HPA_PIN_PRESENT, MAX
    )
    for pod in pinned.workload.pods:
        annotations = cluster.get("pod", pod, "-n", AGENTS)["metadata"].get("annotations", {})
        assert "controller.kubernetes.io/pod-deletion-cost" not in annotations


def test_a_rollout_restart_and_an_hpa_scale_down_do_not_remove_the_contained_pod(
    cluster: Cluster, pinned: Pinned
) -> None:
    """K9: the paused Deployment holds a template change and the pinned HPA a scale-down, both
    made by the administrator; the control Deployment loses its pods to each."""
    restarted = json.dumps(
        {
            "spec": {
                "template": {
                    "metadata": {
                        "annotations": {"kubectl.kubernetes.io/restartedAt": str(time.time())}
                    }
                }
            }
        }
    )
    lower = json.dumps({"spec": {"minReplicas": 1}})
    for workload in (pinned.workload, pinned.control):
        cluster.kubectl(
            "patch", "deployment", workload.name, "-n", AGENTS, "--type=merge", "-p", restarted
        )
    # The control rolls out at once: its first pods are replaced.
    deadline = time.monotonic() + 90
    while set(_pods(cluster, pinned.control.name).values()) & set(pinned.control.pods.values()):
        assert time.monotonic() < deadline, "the control kept its pods through a restart"
        time.sleep(1)
    rolled = _wait_ready(cluster, pinned.control.name, 2)
    for workload in (pinned.workload, pinned.control):
        cluster.kubectl("patch", "hpa", workload.name, "-n", AGENTS, "--type=merge", "-p", lower)
    _metrics_active(cluster, pinned.workload.name)
    _metrics_active(cluster, pinned.control.name)
    deadline = time.monotonic() + METRICS_S
    while len(_pods(cluster, pinned.control.name)) > 1:
        assert time.monotonic() < deadline, "the control HPA did not scale down"
        time.sleep(2)
    assert set(_pods(cluster, pinned.control.name).values()) < set(rolled.values())
    end = time.monotonic() + WINDOW_S
    while time.monotonic() < end:
        assert _pods(cluster, pinned.workload.name) == pinned.workload.pods
        time.sleep(2)
    deployment = cluster.get("deployment", pinned.workload.name, "-n", AGENTS)
    assert deployment["spec"]["replicas"] == 2


def test_the_deployment_release_restores_it_once(cluster: Cluster, pinned: Pinned) -> None:
    """The release resumes the Deployment (which then rolls out the pending template, ADR-013
    item 1), removes its record and is a no-op the second time."""
    released = pins.release_deployment(pinned.scoped, pinned.session_id, False)
    assert released == pins.DEPLOYMENT_RELEASED
    deployment = cluster.get("deployment", pinned.workload.name, "-n", AGENTS)
    assert deployment["spec"].get("paused", False) is False
    key = pins.pin_key(pinned.session_id)
    assert key not in deployment["metadata"].get("annotations", {})
    again = pins.release_deployment(pinned.scoped, pinned.session_id, False)
    assert again == pins.DEPLOYMENT_PIN_ABSENT


def test_the_release_of_the_hpa_pin_is_not_admitted_yet(cluster: Cluster, pinned: Pinned) -> None:
    """``bladerunner-actuator-writes`` admits the HPA pin and nothing else that moves its
    behaviour: the release waits for the admission of ADR-016 item 9 (the prior behaviour kept
    by the granter in the contain Role). Until then a person releases it (runbook). The verb
    answers a code, so the rest of a release goes on (security review M1)."""
    assert pins.release_hpa(pinned.scoped, pinned.session_id, MAX) == pins.HPA_RELEASE_FAILED
    hpa = cluster.get("hpa", pinned.workload.name, "-n", AGENTS)
    assert hpa["spec"]["behavior"]["scaleDown"]["selectPolicy"] == "Disabled"
    assert pins.pin_key(pinned.session_id) in hpa["metadata"]["annotations"]
    # The 422 is the admission policy's, not a failed test of the patch: the same restore as a
    # server dry run names the policy.
    restore = {"spec": {"behavior": {"scaleUp": {"selectPolicy": "Max"}}}}
    done = cluster.kubectl(
        "patch", "hpa", pinned.workload.name, "-n", AGENTS, "--type=merge",
        "-p", json.dumps(restore), f"--as={ACTUATOR}", "--dry-run=server", check=False,
    )  # fmt: skip
    assert done.returncode != 0 and "bladerunner-actuator-writes" in done.stderr, done.stderr


@dataclass
class Bare:
    session_id: str
    workload: Workload
    scoped: ScopedCluster


@pytest.fixture(scope="module")
def bare(cluster: Cluster) -> Iterator[Bare]:
    """A Deployment whose HPA has no behaviour, for the actuator's own pins."""
    name = f"it-pin-b-{secrets.token_hex(3)}"
    session_id = f"hs-{secrets.token_hex(8)}"
    try:
        workload = _make(cluster, name, behaviour=False)
        pod, uid = min(workload.pods.items())
        yield Bare(session_id, workload, _scoped(cluster, session_id, pod, uid))
    finally:
        for kind in ("rolebinding", "role"):
            cluster.kubectl(
                "delete", kind, f"br-{session_id}-contain", "-n", AGENTS, "--ignore-not-found"
            )
        _delete(cluster, name)


def test_an_hpa_with_no_behaviour_is_pinned_with_both_directions_disabled(
    cluster: Cluster, bare: Bare
) -> None:
    """Review m3: the JSON patch tests ``/spec/behavior`` against null (the API server's JSON
    patch passes it while the member is absent), adds both directions Disabled, and the API fills
    in the rest; ``bladerunner-actuator-writes`` admits it."""
    hpa = cluster.get("hpa", bare.workload.name, "-n", AGENTS)
    assert "behavior" not in hpa["spec"]
    assert pins.pin_hpa(bare.scoped, bare.session_id) == pins.PinResult(pins.HPA_PINNED, {})
    hpa = cluster.get("hpa", bare.workload.name, "-n", AGENTS)
    behavior = hpa["spec"]["behavior"]
    assert (
        behavior["scaleUp"]["selectPolicy"] == behavior["scaleDown"]["selectPolicy"] == ("Disabled")
    )
    assert behavior["scaleUp"].get("policies") and behavior["scaleDown"].get("policies")
    assert hpa["metadata"]["annotations"][pins.pin_key(bare.session_id)] == '{"behavior":null}'
    assert pins.release_hpa(bare.scoped, bare.session_id, {}) == pins.HPA_RELEASE_FAILED


def test_a_pin_undone_by_the_owner_is_read_back_as_reverted(cluster: Cluster, bare: Bare) -> None:
    """Security review I1: the namespace's owner resumes the Deployment and moves the HPA's
    policy back (both admitted); a retried pin says reverted, writes nothing, and the release
    leaves the value the owner set."""
    pinned = pins.pin_deployment(bare.scoped, bare.session_id)
    assert pinned == pins.PinResult(pins.DEPLOYMENT_PINNED, False)
    name = bare.workload.name
    cluster.kubectl("rollout", "resume", f"deployment/{name}", "-n", AGENTS)
    moved = {"spec": {"behavior": {"scaleUp": {"selectPolicy": "Max"}}}}
    cluster.kubectl("patch", "hpa", name, "-n", AGENTS, "--type=merge", "-p", json.dumps(moved))
    version = cluster.get("deployment", name, "-n", AGENTS)["metadata"]["resourceVersion"]
    deployment = pins.pin_deployment(bare.scoped, bare.session_id)
    hpa = pins.pin_hpa(bare.scoped, bare.session_id)
    assert deployment == pins.PinResult(pins.DEPLOYMENT_PIN_REVERTED, None)
    assert hpa == pins.PinResult(pins.HPA_PIN_REVERTED, None)
    assert not deployment.pinned and not hpa.pinned
    found = cluster.get("deployment", name, "-n", AGENTS)
    assert found["metadata"]["resourceVersion"] == version  # nothing written
    changed = pins.release_deployment(bare.scoped, bare.session_id, False)
    assert changed == pins.DEPLOYMENT_PIN_CHANGED
    found = cluster.get("deployment", name, "-n", AGENTS)
    assert found["spec"].get("paused", False) is False
    assert pins.pin_key(bare.session_id) not in found["metadata"].get("annotations", {})
