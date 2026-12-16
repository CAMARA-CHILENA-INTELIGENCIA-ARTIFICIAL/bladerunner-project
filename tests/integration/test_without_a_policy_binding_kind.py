# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The residual risk SECURITY.md declares, shown on kind-bladerunner: the granter holds
``escalate`` and ``bind`` on roles in the huntable namespaces, and the two session admission
policies are the only bound on them. Without the ``ValidatingAdmissionPolicyBinding`` of one of
them, the granter makes an arbitrary Role, or binds one to itself.

These tests change the cluster: each one deletes a policy binding and restores it in ``finally``,
then waits until the policy denies again. The module's name sorts after every other integration
module, so it runs last, and the integration tests run one at a time."""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from tests.integration.cluster import AGENTS, SYSTEM, Cluster

pytestmark = pytest.mark.integration

GRANTER = f"system:serviceaccount:{SYSTEM}:bladerunner-granter"
BINDING = "validatingadmissionpolicybinding"
# How long the API server's admission takes to see a binding deleted or created again.
SETTLE_S = 90.0


def _wildcard(name: str) -> dict[str, Any]:
    return {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": name, "namespace": AGENTS},
        "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
    }


def _self_binding(name: str) -> dict[str, Any]:
    return {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {"name": name, "namespace": AGENTS},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name},
        "subjects": [
            {"kind": "ServiceAccount", "name": "bladerunner-granter", "namespace": SYSTEM}
        ],
    }


def _admitted(cluster: Cluster, obj: dict[str, Any]) -> tuple[bool, str]:
    """A server-side dry run of ``obj`` as the granter: admitted, and the refusal if not."""
    done = cluster.kubectl(
        "create", f"--as={GRANTER}", "--dry-run=server", "-o", "json", "-f", "-",
        input=json.dumps(obj), check=False,
    )  # fmt: skip
    return done.returncode == 0, done.stderr


def _until(check: Callable[[], bool], what: str) -> None:
    deadline = time.monotonic() + SETTLE_S
    while not check():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {SETTLE_S:.0f} s waiting for {what}")
        time.sleep(1)


@contextmanager
def _without_binding(cluster: Cluster, policy: str, probe: dict[str, Any]) -> Iterator[None]:
    """Delete ``policy``'s binding for the block, then restore it and wait until
    the policy refuses ``probe`` again."""
    saved = cluster.get(BINDING, policy)
    for field in ("resourceVersion", "uid", "creationTimestamp", "generation", "managedFields"):
        saved["metadata"].pop(field, None)
    saved.pop("status", None)
    assert _admitted(cluster, probe)[0] is False, "the policy must deny before the test"
    cluster.kubectl("delete", BINDING, policy)
    try:
        _until(lambda: _admitted(cluster, probe)[0], f"admission to stop applying {policy}")
        yield
    finally:
        cluster.kubectl("apply", "-f", "-", input=json.dumps(saved))
        _until(
            lambda: (not _admitted(cluster, probe)[0]) and policy in _admitted(cluster, probe)[1],
            f"{policy} to deny again",
        )


@pytest.fixture
def name(cluster: Cluster) -> Iterator[str]:
    found = f"it-residual-{secrets.token_hex(4)}"
    yield found
    for kind in ("rolebinding", "role"):
        cluster.kubectl("delete", kind, found, "-n", AGENTS, "--ignore-not-found", check=False)


def test_without_the_role_policy_binding_the_granter_can_make_an_arbitrary_role(
    cluster: Cluster, name: str
) -> None:
    """With the ``bladerunner-session-role`` binding gone, an unlabelled ``*``/``*`` Role made by
    the granter is admitted: the policy is the only bound on ``escalate``."""
    role = _wildcard(name)
    with _without_binding(cluster, "bladerunner-session-role", role):
        done = cluster.create(role, as_user=GRANTER)
        assert done.returncode == 0, done.stderr
        cluster.kubectl("delete", "role", name, "-n", AGENTS)


def test_without_the_rolebinding_policy_binding_the_granter_can_bind_an_arbitrary_role(
    cluster: Cluster, name: str
) -> None:
    """With the ``bladerunner-session-rolebinding`` binding gone, the granter binds a ``*``/``*``
    Role (made by the administrator) to itself: the policy is the only bound on ``bind``."""
    assert cluster.create(_wildcard(name)).returncode == 0
    binding = _self_binding(name)
    with _without_binding(cluster, "bladerunner-session-rolebinding", binding):
        done = cluster.create(binding, as_user=GRANTER)
        assert done.returncode == 0, done.stderr
        cluster.kubectl("delete", "rolebinding", name, "-n", AGENTS)
