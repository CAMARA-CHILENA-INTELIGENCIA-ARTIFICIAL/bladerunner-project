# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""ADR-015 item 6 on kind-bladerunner: the ``bladerunner-actuator-writes`` admission policy pins
the fields the actuator may change on what its contain Role names.

A Deployment with an HPA is made in ``agents``; the contain Role of a session is made from the
scope the granter's own reads resolve (``k8s.contain_scope``) and bound to the actuator, both
created as the granter. Every write is a server dry-run as the actuator, so admission runs and
nothing changes: the actuator may never move the HPA's bounds (that would scale out the suspect,
and the new pods carry no quarantine label) nor write the pod deletion cost (with a scale-down,
the ReplicaSet would remove the quarantined pod). The pin of the HPA is its behaviour only: both
directions ``Disabled``, every other field as it was."""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from bladerunner.k8s.contain_scope import resolve_scope
from bladerunner.k8s.session_rbac import CONTAIN, contain_role, session_binding
from tests.integration.cluster import AGENTS, SYSTEM, Cluster, agent_pod

pytestmark = pytest.mark.integration

GRANTER = f"system:serviceaccount:{SYSTEM}:bladerunner-granter"
ACTUATOR = f"system:serviceaccount:{SYSTEM}:bladerunner-actuator"
POLICY = "bladerunner-actuator-writes"


@dataclass
class Contained:
    session_id: str
    deployment: str
    hpa: str
    pod: str


def _deployment(name: str, image: str) -> dict[str, Any]:
    pod = agent_pod(name, image, labels={"app": name})
    template = {"metadata": {"labels": {"app": name}}, "spec": pod["spec"]}
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "namespace": AGENTS},
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"app": name}},
            "template": template,
        },
    }


def _hpa(name: str) -> dict[str, Any]:
    return {
        "apiVersion": "autoscaling/v2",
        "kind": "HorizontalPodAutoscaler",
        "metadata": {"name": name, "namespace": AGENTS},
        "spec": {
            "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": name},
            "minReplicas": 1,
            "maxReplicas": 2,
            "metrics": [
                {
                    "type": "Resource",
                    "resource": {
                        "name": "cpu",
                        "target": {"type": "Utilization", "averageUtilization": 80},
                    },
                }
            ],
        },
    }


def _pod_of(cluster: Cluster, app: str) -> str:
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        found = cluster.get("pods", "-n", AGENTS, "-l", f"app={app}")["items"]
        if found:
            return str(found[0]["metadata"]["name"])
        time.sleep(1)
    raise AssertionError(f"no pod of {app}")


@pytest.fixture(scope="module")
def contained(cluster: Cluster) -> Iterator[Contained]:
    name = f"it-aw-{secrets.token_hex(3)}"
    session_id = f"hs-{secrets.token_hex(8)}"
    made = cluster.create(_deployment(name, cluster.image()))
    assert made.returncode == 0, made.stderr
    try:
        assert cluster.create(_hpa(name)).returncode == 0
        pod = _pod_of(cluster, name)
        uid = cluster.get("pod", pod, "-n", AGENTS)["metadata"]["uid"]
        scope = resolve_scope(cluster.client("bladerunner-granter", SYSTEM), AGENTS, pod, uid)
        assert scope.hpa is not None and scope.hpa.name == name, scope
        expires = int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp())
        role = contain_role(
            session_id=session_id, namespace=AGENTS, scope=scope, expires_at=expires
        )
        binding = session_binding(
            session_id=session_id,
            mode=CONTAIN,
            namespace=AGENTS,
            target_pod=pod,
            expires_at=expires,
        )
        for obj in (role, binding):
            done = cluster.create(obj, as_user=GRANTER)
            assert done.returncode == 0, done.stderr
        yield Contained(session_id, name, name, pod)
    finally:
        for kind in ("rolebinding", "role"):
            cluster.kubectl(
                "delete", kind, f"br-{session_id}-contain", "-n", AGENTS, "--ignore-not-found"
            )
        cluster.kubectl("delete", "hpa", name, "-n", AGENTS, "--ignore-not-found")
        cluster.kubectl("delete", "deployment", name, "-n", AGENTS, "--ignore-not-found")


def _grant_again(cluster: Cluster, contained: Contained) -> None:
    """The contain Role made again from the granter's reads of now."""
    uid = cluster.get("pod", contained.pod, "-n", AGENTS)["metadata"]["uid"]
    granter = cluster.client("bladerunner-granter", SYSTEM)
    scope = resolve_scope(granter, AGENTS, contained.pod, uid)
    name = f"br-{contained.session_id}-contain"
    cluster.kubectl("delete", "role", name, "-n", AGENTS)
    expires = int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp())
    role = contain_role(
        session_id=contained.session_id, namespace=AGENTS, scope=scope, expires_at=expires
    )
    done = cluster.create(role, as_user=GRANTER)
    assert done.returncode == 0, done.stderr


def _as_actuator(cluster: Cluster, *args: str) -> tuple[bool, str]:
    """A server dry-run of ``args`` as the actuator: (admitted, stderr)."""
    done = cluster.kubectl(
        *args, "-n", AGENTS, f"--as={ACTUATOR}", "--dry-run=server", "-o", "json", check=False
    )
    return done.returncode == 0, done.stderr


def _patch_hpa(cluster: Cluster, contained: Contained, patch: dict[str, Any]) -> tuple[bool, str]:
    return _as_actuator(
        cluster, "patch", "hpa", contained.hpa, "--type=merge", "-p", json.dumps(patch)
    )


def _denied_by_the_policy(result: tuple[bool, str]) -> None:
    admitted, error = result
    assert not admitted
    assert POLICY in error, error  # the admission policy, not RBAC


def test_the_actuator_may_not_move_the_hpa_bounds(cluster: Cluster, contained: Contained) -> None:
    for spec in (
        {"minReplicas": 2, "maxReplicas": 10},
        {"maxReplicas": 10},
        {"minReplicas": 2},
        {"minReplicas": 1, "maxReplicas": 1},  # lowering them would scale down the target
    ):
        _denied_by_the_policy(_patch_hpa(cluster, contained, {"spec": spec}))


def test_the_actuator_may_not_set_the_pod_deletion_cost(
    cluster: Cluster, contained: Contained
) -> None:
    _denied_by_the_policy(
        _as_actuator(
            cluster,
            "annotate",
            "pod",
            contained.pod,
            "controller.kubernetes.io/pod-deletion-cost=-1000000",
        )
    )


def test_the_actuator_pins_the_hpa_by_its_behaviour_only(
    cluster: Cluster, contained: Contained
) -> None:
    disabled = {"selectPolicy": "Disabled"}
    pin = {"spec": {"behavior": {"scaleUp": disabled, "scaleDown": disabled}}}
    admitted, error = _patch_hpa(cluster, contained, pin)
    assert admitted, error
    # One direction only: bladerunner-hpa-pin refuses it too, and the API names the first of the two,
    # whose order changes each time it rebuilds its list of policies.
    admitted, error = _patch_hpa(
        cluster, contained, {"spec": {"behavior": {"scaleDown": disabled}}}
    )
    assert not admitted
    assert POLICY in error or "bladerunner-hpa-pin" in error, error
    for behavior in (
        {"scaleUp": {**disabled, "tolerance": "0"}, "scaleDown": disabled},
        {"scaleUp": disabled, "scaleDown": {**disabled, "stabilizationWindowSeconds": 0}},
        {"scaleUp": {**disabled, "policies": [{"type": "Pods", "value": 100, "periodSeconds": 1}]},
         "scaleDown": disabled},
    ):  # fmt: skip
        _denied_by_the_policy(_patch_hpa(cluster, contained, {"spec": {"behavior": behavior}}))


def test_the_actuator_still_sets_the_quarantine_label(
    cluster: Cluster, contained: Contained
) -> None:
    admitted, error = _as_actuator(
        cluster, "label", "pod", contained.pod, f"bladerunner.io/quarantine={contained.session_id}"
    )
    assert admitted, error


def test_the_pin_keeps_the_behaviour_an_hpa_already_had(
    cluster: Cluster, contained: Contained
) -> None:
    """On an HPA whose owner set a behaviour, the pin changes only the two selectPolicy fields. One
    set after the grant is not what the granter read (ADR-016 item 9): the Role is made again."""
    owner = {"spec": {"behavior": {"scaleDown": {"stabilizationWindowSeconds": 60}}}}
    cluster.kubectl(
        "patch", "hpa", contained.hpa, "-n", AGENTS, "--type=merge", "-p", json.dumps(owner)
    )
    disabled = {"selectPolicy": "Disabled"}
    pin = {"spec": {"behavior": {"scaleUp": disabled, "scaleDown": disabled}}}
    admitted, error = _patch_hpa(cluster, contained, pin)
    assert not admitted and "bladerunner-hpa-pin" in error, error
    _grant_again(cluster, contained)
    admitted, error = _patch_hpa(cluster, contained, pin)
    assert admitted, error
    moved = {"scaleUp": disabled, "scaleDown": {**disabled, "stabilizationWindowSeconds": 0}}
    _denied_by_the_policy(_patch_hpa(cluster, contained, {"spec": {"behavior": moved}}))


def test_the_actuator_cannot_change_the_pod_image(cluster: Cluster, contained: Contained) -> None:
    """A pod's image is one of the few fields of its spec the API lets anyone change in place:
    the contain Role names the pod, so only the admission policy stands between the actuator and
    swapping the suspect's code. Nor may it change the Deployment's template."""
    other = "registry.k8s.io/pause:3.10"
    _denied_by_the_policy(
        _as_actuator(cluster, "set", "image", f"pod/{contained.pod}", f"agent={other}")
    )
    swap = {"spec": {"containers": [{"name": "agent", "image": other}]}}
    _denied_by_the_policy(
        _as_actuator(cluster, "patch", "pod", contained.pod, "-p", json.dumps(swap))
    )
    _denied_by_the_policy(
        _as_actuator(
            cluster, "set", "image", f"deployment/{contained.deployment}", f"agent={other}"
        )
    )
    image = cluster.get("pod", contained.pod, "-n", AGENTS)["spec"]["containers"][0]["image"]
    assert image == cluster.image()
