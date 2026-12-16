# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The actuator's scoped path to the cluster, on kind, with its own ServiceAccount (ADR-015 item 5).

With no contain binding the API answers "no" to the actuator's review of its own rights and the
action ends ``contain_not_bound``. With the contain Role and binding of a session on a pod with no
owner, the reads the scope check needs are allowed and the one write lands. A scope that names an
owner the pod does not have is refused with nothing written."""

from __future__ import annotations

import secrets
import time

import pytest

from bladerunner.k8s.actuator import (
    QUARANTINE_ACTION,
    QUARANTINE_LABEL,
    Outcome,
    QuarantineLabelActuator,
)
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
