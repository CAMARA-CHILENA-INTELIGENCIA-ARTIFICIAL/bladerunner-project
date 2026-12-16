# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The actuator's scoped path to the cluster, on kind, with its own ServiceAccount (ADR-015 item 5).

With no contain binding the API answers "no" to the actuator's review of its own rights and the
action ends ``contain_not_bound``. With the contain Role and binding of a session on a pod with no
owner, the reads the scope check needs are allowed and the one write lands. A scope that names an
owner the pod does not have is refused with nothing written.

On a pod of a Deployment with an HPA (the one of ``test_actuator_writes_kind``), the Role the granter
would make lets the actuator read the four objects and write the pod, the Deployment and the HPA,
and an owner named with another uid is refused."""

from __future__ import annotations

import secrets
import time
from typing import Any

import pytest

from bladerunner.k8s.actuator import (
    QUARANTINE_ACTION,
    QUARANTINE_LABEL,
    KubernetesActuator,
    Outcome,
    QuarantineLabelActuator,
)
from bladerunner.k8s.contain import ScopedCluster
from bladerunner.k8s.session_rbac import (
    CONTAIN,
    ContainScope,
    Owner,
    contain_role,
    session_binding,
)
from bladerunner.policy.capability import (
    KIND_ACT,
    NARROW,
    Order,
    OrderIsolation,
    OrderKey,
    OrderObject,
    OrderScope,
    OrderTarget,
    new_order,
    sign_order,
)
from tests.integration.cluster import AGENTS, SYSTEM, Cluster
from tests.integration.conftest import Pods
from tests.integration.test_actuator_writes_kind import Contained, contained

__all__ = ["contained"]  # the fixture, used here by its name

pytestmark = pytest.mark.integration

GRANTER = f"system:serviceaccount:{SYSTEM}:bladerunner-granter"
K_ACT = OrderKey(secrets.token_bytes(32))


def _order(session_id: str, name: str, uid: str, replicaset: OrderObject | None = None) -> bytes:
    order = new_order(
        kind=KIND_ACT,
        session_id=session_id,
        decision_id=f"dc-{secrets.randbelow(10**9)}",
        action=QUARANTINE_ACTION,
        target=OrderTarget(kind="Pod", namespace=AGENTS, name=name, uid=uid),
        now=time.time() + 1,  # its time is in whole seconds: never before the actuator started
        scope=OrderScope(pod=OrderObject(name, uid), replicaset=replicaset),
        isolation=OrderIsolation(NARROW),
    )
    return sign_order(K_ACT, order)


def test_the_actuator_acts_only_while_its_contain_role_is_bound(
    cluster: Cluster, pods: Pods
) -> None:
    session_id = f"hs-{secrets.token_hex(8)}"
    name = f"it-{secrets.token_hex(4)}"
    uid = pods.create(name, {"app": "agent"})
    actuator = QuarantineLabelActuator(cluster.client("bladerunner-actuator", SYSTEM), K_ACT)
    assert actuator.perform(_order(session_id, name, uid)) == Outcome(False, "contain_not_bound")
    assert QUARANTINE_LABEL not in pods.get(name)["metadata"]["labels"]

    expires = int(time.time()) + 600
    parts = {"session_id": session_id, "namespace": AGENTS, "expires_at": expires}
    role = contain_role(scope=ContainScope(pod=Owner(name, uid)), **parts)  # type: ignore[arg-type]
    binding = session_binding(mode=CONTAIN, target_pod=name, **parts)  # type: ignore[arg-type]
    try:
        for obj in (role, binding):
            done = cluster.create(obj, as_user=GRANTER)
            assert done.returncode == 0, done.stderr
        deadline = time.monotonic() + 30  # the authorizer may take a moment to see the binding
        while True:
            named = _order(session_id, name, uid, OrderObject("nobody", "1111-2222"))
            outcome = actuator.perform(named)
            if outcome.detail != "contain_not_bound" or time.monotonic() > deadline:
                break
            time.sleep(0.5)
        assert outcome == Outcome(False, "scope_mismatch")
        assert QUARANTINE_LABEL not in pods.get(name)["metadata"]["labels"]
        assert actuator.perform(_order(session_id, name, uid)) == Outcome(True, "quarantined")
        assert pods.get(name)["metadata"]["labels"][QUARANTINE_LABEL] == session_id
    finally:
        for kind in ("rolebinding", "role"):
            cluster.kubectl(
                "delete", kind, f"br-{session_id}-contain", "-n", AGENTS, "--ignore-not-found"
            )


# --- a pod of a Deployment with an HPA -------------------------------------------------------

MARK = "bladerunner.io/it-scope"


class _EveryObject(KubernetesActuator):
    """Reads the four objects of the scope and writes the three it may write, within what the
    admission policy of the actuator's writes allows."""

    actions = frozenset({"every_object_test"})

    def _run(self, order: Order, cluster: ScopedCluster) -> str:
        for read in (cluster.read_pod, cluster.read_replicaset):
            read()
        annotations = cluster.read_deployment()["metadata"].get("annotations", {})
        key = MARK.replace("/", "~1")
        marked = {**annotations, MARK: order.session_id}
        cluster.patch_deployment(
            [
                {"op": "add", "path": "/spec/paused", "value": True},
                {"op": "add", "path": "/metadata/annotations", "value": marked},
            ]
        )
        if "annotations" in cluster.read_hpa()["metadata"]:
            path, value = f"/metadata/annotations/{key}", order.session_id
            cluster.patch_hpa([{"op": "add", "path": path, "value": value}])
        else:
            whole = {MARK: order.session_id}
            cluster.patch_hpa([{"op": "add", "path": "/metadata/annotations", "value": whole}])
        label = QUARANTINE_LABEL.replace("/", "~1")
        cluster.patch_pod(
            [{"op": "add", "path": f"/metadata/labels/{label}", "value": order.session_id}]
        )
        return "every_object_written"


def _owned_order(session_id: str, pod: str, scope: OrderScope) -> bytes:
    target = OrderTarget(kind="Pod", namespace=AGENTS, name=pod, uid=scope.pod.uid)
    order = new_order(
        kind=KIND_ACT,
        session_id=session_id,
        decision_id=f"dc-{secrets.randbelow(10**9)}",
        action="every_object_test",
        target=target,
        now=time.time() + 1,
        scope=scope,
        isolation=OrderIsolation(NARROW),
    )
    return sign_order(K_ACT, order)


def test_the_actuator_reads_and_writes_the_owners_of_its_scope(
    cluster: Cluster,
    contained: Contained,
) -> None:
    def named(kind: str, name: str) -> OrderObject:
        return OrderObject(name, cluster.get(kind, name, "-n", AGENTS)["metadata"]["uid"])

    pod: dict[str, Any] = cluster.get("pod", contained.pod, "-n", AGENTS)
    owner = pod["metadata"]["ownerReferences"][0]
    parts = {
        "pod": OrderObject(contained.pod, pod["metadata"]["uid"]),
        "replicaset": OrderObject(owner["name"], owner["uid"]),
        "deployment": named("deployment", contained.deployment),
        "hpa": named("hpa", contained.hpa),
    }
    actuator = _EveryObject(cluster.client("bladerunner-actuator", SYSTEM), K_ACT)

    def perform(scope: OrderScope) -> Outcome:
        deadline = time.monotonic() + 30  # the authorizer may take a moment to see the binding
        while True:
            outcome = actuator.perform(_owned_order(contained.session_id, contained.pod, scope))
            if outcome.detail != "contain_not_bound" or time.monotonic() > deadline:
                return outcome
            time.sleep(0.5)

    other = OrderObject(contained.hpa, "00000000-0000-4000-8000-000000000000")
    assert perform(OrderScope(**{**parts, "hpa": other})) == Outcome(False, "scope_mismatch")
    before = cluster.get("deployment", contained.deployment, "-n", AGENTS)
    assert not before["spec"].get("paused")

    assert perform(OrderScope(**parts)) == Outcome(True, "every_object_written")
    deployment = cluster.get("deployment", contained.deployment, "-n", AGENTS)
    assert deployment["spec"]["paused"] is True
    hpa = cluster.get("hpa", contained.hpa, "-n", AGENTS)
    labels = cluster.get("pod", contained.pod, "-n", AGENTS)["metadata"]["labels"]
    for found in (deployment, hpa):
        assert found["metadata"]["annotations"][MARK] == contained.session_id
    assert labels[QUARANTINE_LABEL] == contained.session_id
