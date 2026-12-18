# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What a namespace user cannot undo, on kind-bladerunner (ADR-016, third amendment).

A user with the stock ``edit`` role in the huntable namespace, and Calico write rights there,
tries what reopened an isolation before ``bladerunner-quarantine-label`` and
``bladerunner-calico-precedence``: removing or changing the quarantine label or
``pod-template-hash`` of a quarantined pod, and a Calico policy with ``Allow`` or ``Pass`` at an
order at or below the isolation's, or in another tier. Each is refused; a member of
``system:masters`` still releases the pod by hand. Refusals are server dry runs; what the test
makes it deletes."""

from __future__ import annotations

import json
import secrets
from collections.abc import Iterator
from typing import Any

import pytest

from tests.integration.cluster import AGENTS, Cluster
from tests.integration.contain import CALICO_POLICIES, MASTERS

pytestmark = pytest.mark.integration

EDITOR = "bladerunner-it-editor"
LABEL_VAP = "bladerunner-quarantine-label"
PRECEDENCE_VAP = "bladerunner-calico-precedence"
SESSION = f"hs-{'a1' * 8}"
QUARANTINE = "bladerunner.io/quarantine"


@pytest.fixture
def editor(cluster: Cluster) -> Iterator[str]:
    """A user with ``edit`` in the namespace and write on Calico network policies there."""
    name = f"it-editor-{secrets.token_hex(3)}"
    role = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": name, "namespace": AGENTS},
        "rules": [
            {
                "apiGroups": ["crd.projectcalico.org"],
                "resources": ["networkpolicies"],
                "verbs": ["get", "list", "create", "update", "patch", "delete"],
            }
        ],
    }
    bindings = [
        ("ClusterRole", "edit", f"{name}-edit"),
        ("Role", name, f"{name}-calico"),
    ]
    try:
        assert cluster.create(role).returncode == 0
        for kind, ref, binding in bindings:
            done = cluster.create(
                {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "RoleBinding",
                    "metadata": {"name": binding, "namespace": AGENTS},
                    "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": kind, "name": ref},
                    "subjects": [
                        {"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": EDITOR}
                    ],
                }
            )
            assert done.returncode == 0, done.stderr
        yield EDITOR
    finally:
        for _, _, binding in bindings:
            cluster.kubectl("delete", "rolebinding", binding, "-n", AGENTS, "--ignore-not-found")
        cluster.kubectl("delete", "role", name, "-n", AGENTS, "--ignore-not-found")


@pytest.fixture
def quarantined(cluster: Cluster) -> Iterator[str]:
    """A pod (never started: no node may run it) labelled as a wide isolation leaves it."""
    name = f"it-q-{secrets.token_hex(3)}"
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": AGENTS,
            "labels": {QUARANTINE: SESSION, "pod-template-hash": "abc123", "app": "it-q"},
        },
        "spec": {
            "nodeSelector": {"bladerunner.io/no-such-node": "true"},
            "automountServiceAccountToken": False,
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 10010,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": "c",
                    "image": cluster.image(),
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "capabilities": {"drop": ["ALL"]},
                    },
                }
            ],
        },
    }
    try:
        done = cluster.create(pod)
        assert done.returncode == 0, done.stderr
        yield name
    finally:
        cluster.kubectl(
            "delete", "pod", name, "-n", AGENTS, "--grace-period=0", "--force",
            "--ignore-not-found",
        )  # fmt: skip


def _as(
    cluster: Cluster, who: tuple[str, ...], *args: str, input: str | None = None
) -> tuple[bool, str]:
    done = cluster.kubectl(*args, *who, "--dry-run=server", "-n", AGENTS, input=input, check=False)
    return done.returncode == 0, done.stderr


def test_a_namespace_editor_cannot_undo_the_quarantine_labels(
    cluster: Cluster, editor: str, quarantined: str
) -> None:
    who = (f"--as={editor}",)
    for change in (
        f"{QUARANTINE}-",  # the narrow isolation's attack
        f"{QUARANTINE}=hs-{'b2' * 8}",
        "pod-template-hash-",  # with the label, the wide isolation's
        "pod-template-hash=other",
    ):
        admitted, error = _as(cluster, who, "label", "pod", quarantined, change, "--overwrite")
        assert not admitted, change
        assert LABEL_VAP in error, error
    admitted, error = _as(
        cluster, who, "label", "pod", quarantined, f"{QUARANTINE}-", "pod-template-hash-"
    )
    assert not admitted and LABEL_VAP in error, error
    admitted, error = _as(cluster, who, "label", "pod", quarantined, "app=other", "--overwrite")
    assert admitted, error  # other labels are the namespace's


def test_the_status_path_does_not_undo_them_either(cluster: Cluster, quarantined: str) -> None:
    """kind's administrator (kubeadm:cluster-admins, not system:masters) through pods/status."""
    patch = json.dumps({"metadata": {"labels": {QUARANTINE: None}}})
    admitted, error = _as(
        cluster,
        (),
        "patch",
        "pod",
        quarantined,
        "--subresource=status",
        "--type=merge",
        "-p",
        patch,
    )
    assert not admitted and LABEL_VAP in error, error


def test_system_masters_releases_the_pod_by_hand(cluster: Cluster, quarantined: str) -> None:
    done = cluster.kubectl(
        "label", "pod", quarantined, *MASTERS, "-n", AGENTS, f"{QUARANTINE}-", "pod-template-hash-"
    )
    assert done.returncode == 0, done.stderr
    labels = cluster.get("pod", quarantined, "-n", AGENTS)["metadata"]["labels"]
    assert QUARANTINE not in labels and "pod-template-hash" not in labels


def _policy(name: str, **spec: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "selector": "all()",
        "types": ["Ingress", "Egress"],
        "ingress": [{"action": "Allow"}],
        "egress": [{"action": "Allow"}],
    }
    body.update(spec)
    return {
        "apiVersion": "crd.projectcalico.org/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": AGENTS},
        "spec": body,
    }


def _create(
    cluster: Cluster, who: tuple[str, ...], obj: dict[str, Any], namespace: str = AGENTS
) -> tuple[bool, str]:
    done = cluster.kubectl(
        "create", *who, "--dry-run=server", "-n", namespace, "-f", "-",
        input=json.dumps({**obj, "metadata": {**obj["metadata"], "namespace": namespace}}),
        check=False,
    )  # fmt: skip
    return done.returncode == 0, done.stderr


def test_no_calico_policy_of_a_namespace_user_goes_before_the_isolation(
    cluster: Cluster, editor: str
) -> None:
    who = (f"--as={editor}",)
    name = f"it-prec-{secrets.token_hex(3)}"
    allow = [{"action": "Allow"}]
    passing = [{"action": "Pass"}]
    for shape in (
        _policy(name, order=1),
        _policy(name, order=5, ingress=passing, egress=passing),
        _policy(name, order=10),
        _policy(name, order=9.5),
        _policy(name, order=1000, tier="kube-admin"),
        _policy(name, tier="kube-admin"),
    ):
        admitted, error = _create(cluster, who, shape)
        assert not admitted, json.dumps(shape)
        assert PRECEDENCE_VAP in error, error
    for shape in (_policy(name, order=11), _policy(name), _policy(name, order=1000, ingress=allow)):
        admitted, error = _create(cluster, who, shape)
        assert admitted, error
    # Outside the huntable namespaces it does not apply; system:masters is exempt.
    assert _create(cluster, (), _policy(name, order=1), namespace="default")[0]
    assert _create(cluster, MASTERS, _policy(name, order=1))[0]


def test_an_update_cannot_move_a_policy_before_the_isolation(cluster: Cluster, editor: str) -> None:
    name = f"it-prec-{secrets.token_hex(3)}"
    done = cluster.kubectl(
        "create", f"--as={editor}", "-n", AGENTS, "-f", "-",
        input=json.dumps(_policy(name, order=1000)), check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    try:
        for patch in ({"spec": {"order": 1}}, {"spec": {"tier": "kube-admin"}}):
            admitted, error = _as(
                cluster, (f"--as={editor}",), "patch", CALICO_POLICIES, name, "--type=merge",
                "-p", json.dumps(patch),
            )  # fmt: skip
            assert not admitted and PRECEDENCE_VAP in error, error
    finally:
        cluster.kubectl("delete", CALICO_POLICIES, name, "-n", AGENTS, "--ignore-not-found")
