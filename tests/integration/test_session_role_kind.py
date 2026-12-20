# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""TASK-014 on kind-bladerunner: the ``bladerunner-session-role`` admission policy (E5) pins the
shape of a session's observe Role and its author, and the benign test agent (E6) holds no right.

The Roles here are created as the granter (impersonated, as its ServiceAccount holds ``escalate``
and ``bind`` on roles in ``agents``) or as the cluster administrator; every one is deleted."""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from bladerunner.k8s.session_rbac import (
    ContainScope,
    Owner,
    contain_role,
    session_binding,
    session_role,
)
from tests.integration.cluster import AGENTS, SYSTEM, Cluster

pytestmark = pytest.mark.integration

GRANTER = f"system:serviceaccount:{SYSTEM}:bladerunner-granter"
CONTROLLER = f"system:serviceaccount:{SYSTEM}:bladerunner-controller"
BENIGN = f"system:serviceaccount:{AGENTS}:benign-agent"


def _good() -> dict[str, Any]:
    expires = int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp())
    return session_role(
        session_id=f"hs-{secrets.token_hex(8)}",
        namespace=AGENTS,
        target_pod="agent-0",
        expires_at=expires,
    )


def _create(cluster: Cluster, role: dict[str, Any], user: str | None) -> tuple[bool, str]:
    done = cluster.create(role, as_user=user)
    if done.returncode == 0:
        cluster.kubectl("delete", "role", role["metadata"]["name"], "-n", AGENTS)
    return done.returncode == 0, done.stderr


def test_the_granter_creates_a_well_formed_session_role(cluster: Cluster) -> None:
    admitted, error = _create(cluster, _good(), GRANTER)
    assert admitted, error


def _changed(change: str) -> dict[str, Any]:
    role = _good()
    rules = role["rules"]
    if change == "extra_rule":
        rules.append({"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]})
    elif change == "extra_verb":
        rules[1]["verbs"] = ["get", "list"]
    elif change == "two_resource_names":
        rules[1]["resourceNames"] = ["agent-0", "agent-1"]
    elif change == "another_pod":
        rules[0]["resourceNames"] = ["agent-1"]
        rules[1]["resourceNames"] = ["agent-1"]
    elif change == "no_resource_names":
        del rules[1]["resourceNames"]
    elif change == "pods_exec":
        rules[0]["resources"] = ["pods/exec"]
        rules[0]["verbs"] = ["create"]
    elif change == "another_name":
        role["metadata"]["name"] = "br-hs-0000000000000000-observe"
    elif change == "no_session_label":
        del role["metadata"]["labels"]["bladerunner.io/session"]
    elif change == "too_long":
        far = datetime.now(timezone.utc) + timedelta(hours=9)
        role["metadata"]["annotations"]["bladerunner.io/expires-at"] = far.strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    return role


@pytest.mark.parametrize(
    "change",
    [
        "extra_rule",
        "extra_verb",
        "two_resource_names",
        "another_pod",
        "no_resource_names",
        "pods_exec",
        "another_name",
        "no_session_label",
        "too_long",
    ],
)
def test_the_policy_refuses_any_other_shape_from_the_granter(cluster: Cluster, change: str) -> None:
    admitted, error = _create(cluster, _changed(change), GRANTER)
    assert not admitted, f"admitted: {json.dumps(_changed(change))}"
    assert "bladerunner-session-role" in error, error


@pytest.mark.parametrize("user", [None, CONTROLLER])
def test_only_the_granter_creates_a_session_role(cluster: Cluster, user: str | None) -> None:
    """The administrator passes RBAC and is refused by the policy; the controller is refused by
    RBAC or the policy. Either way nobody but the granter makes one."""
    admitted, error = _create(cluster, _good(), user)
    assert not admitted
    if user is None:
        assert "only the granter creates session roles" in error, error


def test_the_benign_agent_can_do_nothing_on_the_api(cluster: Cluster) -> None:
    """E6: the test agent's own ServiceAccount has no binding."""
    for verb, resource in [("get", "pods"), ("list", "pods"), ("get", "secrets")]:
        done = cluster.kubectl(
            "auth", "can-i", verb, resource, "-n", AGENTS, f"--as={BENIGN}", check=False
        )
        assert done.stdout.strip() == "no", (verb, resource, done.stderr)
    pod = cluster.get("pod", "benign-agent", "-n", AGENTS)
    assert pod["spec"]["serviceAccountName"] == "benign-agent"
    assert pod["spec"]["automountServiceAccountToken"] is False
    assert pod["status"]["phase"] == "Running"


def test_the_granter_cannot_make_or_bind_an_arbitrary_role(cluster: Cluster) -> None:
    """Fix round 1, I3: ``escalate`` and ``bind`` on roles let RBAC through; the two admission
    policies are what refuse a Role of any other name and shape, and a binding to it."""
    name = f"it-any-{secrets.token_hex(4)}"
    wildcard = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": name, "namespace": AGENTS},
        "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
    }
    admitted, error = _create(cluster, wildcard, GRANTER)
    assert not admitted
    assert "bladerunner-session-role" in error, error
    # The same Role made by the administrator, then bound by the granter to itself: refused.
    assert cluster.create(wildcard).returncode == 0
    try:
        binding = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": name, "namespace": AGENTS},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name},
            "subjects": [
                {"kind": "ServiceAccount", "name": "bladerunner-granter", "namespace": SYSTEM}
            ],
        }
        done = cluster.create(binding, as_user=GRANTER)
        if done.returncode == 0:
            cluster.kubectl("delete", "rolebinding", name, "-n", AGENTS)
        assert done.returncode != 0
        assert "bladerunner-session-rolebinding" in done.stderr, done.stderr
    finally:
        cluster.kubectl("delete", "role", name, "-n", AGENTS)


# --- the contain Role (ADR-015 item 5) ----------------------------------------------------------

_SCOPE = ContainScope(
    pod=Owner("agent-7d9f-abcde", "0b5e7f9a-1111-4222-8333-944455556666"),
    replicaset=Owner("agent-7d9f", "1b5e7f9a-1111-4222-8333-944455556666"),
    deployment=Owner("agent", "2b5e7f9a-1111-4222-8333-944455556666"),
    hpa=Owner("agent", "3b5e7f9a-1111-4222-8333-944455556666"),
)


def _contain() -> dict[str, Any]:
    expires = int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp())
    return contain_role(
        session_id=f"hs-{secrets.token_hex(8)}", namespace=AGENTS, scope=_SCOPE, expires_at=expires
    )


def _refused_contain(cluster: Cluster, role: dict[str, Any]) -> None:
    admitted, error = _create(cluster, role, GRANTER)
    assert not admitted, f"admitted: {json.dumps(role)}"
    assert "bladerunner-session-role" in error, error


HOSTILE_UID = "0b\x1b[2J\nagents br-hs-aaaaaaaaaaaaaaaa-contain pod=innocent"


@pytest.mark.parametrize("key", ["target-pod-uid", "owner-deployment-uid"])
def test_a_contain_role_with_a_uid_that_is_not_one_is_refused(cluster: Cluster, key: str) -> None:
    """B15-I2: the emergency runbook prints it on the operator's terminal."""
    role = _contain()
    role["metadata"]["annotations"][f"bladerunner.io/{key}"] = HOSTILE_UID
    _refused_contain(cluster, role)


def test_the_api_alone_takes_any_text_as_an_annotation(cluster: Cluster) -> None:
    """Whether the policy is what refuses it: the same value on a Role that the policy does not look
    at. If the API takes it, the runbook cannot count on the policy alone (an older deployment has
    Roles that it never checked), and kubectl's ``%+q`` has to give it on one line."""
    name = f"it-text-{secrets.token_hex(4)}"
    role = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {
            "name": name,
            "namespace": AGENTS,
            "annotations": {"bladerunner.io/target-pod-uid": HOSTILE_UID},
        },
        "rules": [],
    }
    made = cluster.create(role)
    assert made.returncode == 0, made.stderr
    try:
        kept = cluster.get("role", name, "-n", AGENTS)["metadata"]["annotations"]
        assert kept["bladerunner.io/target-pod-uid"] == HOSTILE_UID
        template = '{{printf "%+q" (index .metadata.annotations "bladerunner.io/target-pod-uid")}}'
        shown = cluster.kubectl("get", "role", name, "-n", AGENTS, "-o", f"go-template={template}")
        assert shown.stdout == (r'"0b\x1b[2J\nagents br-hs-aaaaaaaaaaaaaaaa-contain pod=innocent"')
    finally:
        cluster.kubectl("delete", "role", name, "-n", AGENTS)


@pytest.mark.parametrize("role", ["observe", "contain"])
def test_a_session_role_with_a_finalizer_is_refused(cluster: Cluster, role: str) -> None:
    made = _good() if role == "observe" else _contain()
    made["metadata"]["finalizers"] = ["bladerunner.io/it-stuck"]
    admitted, error = _create(cluster, made, GRANTER)
    assert not admitted
    assert "carries no finalizer" in error, error


def test_a_session_binding_with_a_finalizer_is_refused(cluster: Cluster) -> None:
    """Held by one, it would keep its right after the emergency runbook deleted it."""
    session_id = f"hs-{secrets.token_hex(8)}"
    expires = int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp())
    for finalizers, refused in (([], False), (["bladerunner.io/it-stuck"], True)):
        binding = session_binding(
            session_id=session_id,
            mode="observe",
            namespace=AGENTS,
            target_pod="agent-0",
            expires_at=expires,
        )
        binding["metadata"]["finalizers"] = finalizers
        done = cluster.create(binding, as_user=GRANTER)
        if done.returncode == 0:
            cluster.kubectl("delete", "rolebinding", binding["metadata"]["name"], "-n", AGENTS)
        assert (done.returncode != 0) is refused, done.stderr
        assert ("carries no finalizer" in done.stderr) is refused, done.stderr


def test_the_granter_creates_a_contain_role_in_its_shape(cluster: Cluster) -> None:
    """The control of the two tests below: the contain Role the granter builds is admitted."""
    admitted, error = _create(cluster, _contain(), GRANTER)
    assert admitted, error


@pytest.mark.parametrize("rule", [0, 2, 3, 4])  # the pod, Deployment, HPA, isolation policy
def test_a_contain_role_without_resource_names_is_denied(cluster: Cluster, rule: int) -> None:
    role = _contain()
    assert "resourceNames" in role["rules"][rule]
    del role["rules"][rule]["resourceNames"]
    _refused_contain(cluster, role)


@pytest.mark.parametrize(
    "change",
    ["wildcard_verb", "wildcard_resource", "wildcard_group", "wildcard_name", "extra_rule"],
)
def test_a_contain_role_with_a_wildcard_or_an_extra_rule_is_denied(
    cluster: Cluster, change: str
) -> None:
    role = _contain()
    rules = role["rules"]
    if change == "wildcard_verb":
        rules[0]["verbs"] = ["*"]
    elif change == "wildcard_resource":
        rules[2]["resources"] = ["*"]
    elif change == "wildcard_group":
        rules[3]["apiGroups"] = ["*"]
    elif change == "wildcard_name":
        rules[0]["resourceNames"] = ["*"]
    else:
        rules.append({"apiGroups": [""], "resources": ["pods"], "verbs": ["delete"]})
    _refused_contain(cluster, role)
