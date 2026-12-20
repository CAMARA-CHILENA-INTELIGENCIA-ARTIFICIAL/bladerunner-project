# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The per-session contain Role (ADR-015 items 5 and 8).

The cluster role ``bladerunner-session-contain`` is gone: the granter creates, for a promoted
session, a Role ``br-<session>-contain`` whose rules each name one API group, one resource, fixed
verbs and, except for ``create``, one object: the target pod, its ReplicaSet, its Deployment, the
HPA that scales it and the session's isolation policy ``br-<session>-isolate``. An owner that does
not exist has no rule. Only ``crd.projectcalico.org`` network policies; never
``networking.k8s.io`` or ``projectcalico.org``. The contain binding refers to that Role."""

from __future__ import annotations

from typing import Any

import pytest

from bladerunner.k8s.reaper import Reaper
from bladerunner.k8s.session_rbac import (
    CONTAIN,
    EXPIRES_AT_ANNOTATION,
    HPA_ANNOTATION,
    ISOLATION_ANNOTATION,
    OBSERVE,
    OWNER_DEPLOYMENT_ANNOTATION,
    OWNER_REPLICASET_ANNOTATION,
    TARGET_POD_ANNOTATION,
    ContainScope,
    Owner,
    contain_role,
    is_session_role,
    isolation_name,
    mode_of,
    role_mode,
    role_name,
    session_binding,
    stamp,
)
from tests.k8s_fakes import SpyClient

SESSION = "hs-0123456789abcdef"
NOW = 1_800_000_000
UNTIL = NOW + 1800
ROLES = "/apis/rbac.authorization.k8s.io/v1/namespaces/agents/roles"
BINDINGS = "/apis/rbac.authorization.k8s.io/v1/namespaces/agents/rolebindings"
POD = Owner("agent-7d9f-abcde", "0b5e7f9a-1111-4222-8333-944455556666")
RS = Owner("agent-7d9f", "1b5e7f9a-1111-4222-8333-944455556666")
DEPLOY = Owner("agent", "2b5e7f9a-1111-4222-8333-944455556666")
HPA = Owner("agent-hpa", "3b5e7f9a-1111-4222-8333-944455556666")
FULL = ContainScope(pod=POD, replicaset=RS, deployment=DEPLOY, hpa=HPA)


def _role(scope: ContainScope = FULL) -> dict[str, Any]:
    return contain_role(session_id=SESSION, namespace="agents", scope=scope, expires_at=UNTIL)


def test_the_contain_role_names_each_object() -> None:
    role = _role()
    assert role["kind"] == "Role"
    assert role["metadata"]["name"] == f"br-{SESSION}-contain"
    assert role["metadata"]["namespace"] == "agents"
    assert role["metadata"]["labels"] == {
        "app.kubernetes.io/part-of": "bladerunner",
        "bladerunner.io/session": SESSION,
        "bladerunner.io/mode": "contain",
    }
    isolate = f"br-{SESSION}-isolate"
    assert role["metadata"]["annotations"] == {
        TARGET_POD_ANNOTATION: POD.name,
        "bladerunner.io/target-pod-uid": POD.uid,
        EXPIRES_AT_ANNOTATION: stamp(UNTIL),
        ISOLATION_ANNOTATION: isolate,
        OWNER_REPLICASET_ANNOTATION: RS.name,
        "bladerunner.io/owner-replicaset-uid": RS.uid,
        OWNER_DEPLOYMENT_ANNOTATION: DEPLOY.name,
        "bladerunner.io/owner-deployment-uid": DEPLOY.uid,
        HPA_ANNOTATION: HPA.name,
        "bladerunner.io/hpa-uid": HPA.uid,
    }
    calico = "crd.projectcalico.org"
    assert role["rules"] == [
        {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "patch"],
         "resourceNames": [POD.name]},
        {"apiGroups": [""], "resources": ["pods/ephemeralcontainers"], "verbs": ["patch"],
         "resourceNames": [POD.name]},
        {"apiGroups": ["apps"], "resources": ["replicasets"], "verbs": ["get"],
         "resourceNames": [RS.name]},
        {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["get", "patch"],
         "resourceNames": [DEPLOY.name]},
        {"apiGroups": ["autoscaling"], "resources": ["horizontalpodautoscalers"],
         "verbs": ["get", "patch"], "resourceNames": [HPA.name]},
        {"apiGroups": [calico], "resources": ["networkpolicies"], "verbs": ["get", "delete"],
         "resourceNames": [isolate]},
        {"apiGroups": [calico], "resources": ["networkpolicies"], "verbs": ["create"]},
    ]  # fmt: skip


def test_without_owners_the_contain_role_names_the_pod_and_the_isolation_policy_only() -> None:
    role = _role(ContainScope(pod=POD))
    assert [(r["apiGroups"][0], r["resources"][0]) for r in role["rules"]] == [
        ("", "pods"),
        ("", "pods/ephemeralcontainers"),
        ("crd.projectcalico.org", "networkpolicies"),
        ("crd.projectcalico.org", "networkpolicies"),
    ]
    annotations = role["metadata"]["annotations"]
    for key in (OWNER_REPLICASET_ANNOTATION, OWNER_DEPLOYMENT_ANNOTATION, HPA_ANNOTATION):
        assert key not in annotations
    # A ReplicaSet with no Deployment (no HPA either): only its own rule.
    bare = _role(ContainScope(pod=POD, replicaset=RS))
    assert [r["resources"][0] for r in bare["rules"]] == [
        "pods",
        "pods/ephemeralcontainers",
        "replicasets",
        "networkpolicies",
        "networkpolicies",
    ]


def test_every_contain_rule_is_one_group_one_resource_and_names_one_object_but_create() -> None:
    for rule in _role()["rules"]:
        assert len(rule["apiGroups"]) == 1 and len(rule["resources"]) == 1
        assert "*" not in rule["verbs"] + rule["apiGroups"] + rule["resources"]
        assert "nonResourceURLs" not in rule
        if rule["verbs"] == ["create"]:
            assert "resourceNames" not in rule
        else:
            assert len(rule["resourceNames"]) == 1


def test_no_contain_rule_names_networking_k8s_io_or_projectcalico_org() -> None:
    groups = {group for rule in _role()["rules"] for group in rule["apiGroups"]}
    assert groups == {"", "apps", "autoscaling", "crd.projectcalico.org"}
    assert "networking.k8s.io" not in groups and "projectcalico.org" not in groups


def test_the_contain_role_patches_the_target_pods_ephemeral_containers_and_reads_no_log() -> None:
    """ADR-016 item 6: the suspend container (pinned by bladerunner-stopper-attach) is a patch of
    the target pod's ephemeral containers; its result is the exit code in the pod's status, so the
    Role gets no pods/log and no pods/exec."""
    rules = _role()["rules"]
    (ephemeral,) = [r for r in rules if r["resources"] == ["pods/ephemeralcontainers"]]
    assert ephemeral == {
        "apiGroups": [""],
        "resources": ["pods/ephemeralcontainers"],
        "verbs": ["patch"],
        "resourceNames": [POD.name],
    }
    resources = {resource for rule in rules for resource in rule["resources"]}
    assert not resources & {"pods/log", "pods/exec", "pods/attach"}


def test_a_scope_with_an_owner_but_not_its_parent_is_refused() -> None:
    with pytest.raises(ValueError):
        ContainScope(pod=POD, deployment=DEPLOY)
    with pytest.raises(ValueError):
        ContainScope(pod=POD, replicaset=RS, hpa=HPA)
    with pytest.raises(ValueError):
        Owner("Bad Name", POD.uid)
    with pytest.raises(ValueError):
        Owner("agent", "not a uid")


def test_the_scope_answers_names_and_uids() -> None:
    assert FULL.answer(SESSION) == {
        "pod": {"name": POD.name, "uid": POD.uid},
        "replicaset": {"name": RS.name, "uid": RS.uid},
        "deployment": {"name": DEPLOY.name, "uid": DEPLOY.uid},
        "hpa": {"name": HPA.name, "uid": HPA.uid},
        "isolation_policy": f"br-{SESSION}-isolate",
        "gitops": {"deployment": "no_sign_of_flux", "hpa": "no_sign_of_flux"},
    }
    assert ContainScope(pod=POD).answer(SESSION)["deployment"] is None


def test_the_contain_binding_refers_to_the_session_contain_role() -> None:
    body = session_binding(
        session_id=SESSION, mode=CONTAIN, namespace="agents", target_pod=POD.name, expires_at=UNTIL
    )
    assert body["roleRef"] == {
        "apiGroup": "rbac.authorization.k8s.io",
        "kind": "Role",
        "name": f"br-{SESSION}-contain",
    }
    assert body["subjects"] == [
        {
            "kind": "ServiceAccount",
            "name": "bladerunner-actuator",
            "namespace": "bladerunner-system",
        }
    ]


def test_the_contain_role_is_a_session_role() -> None:
    assert role_name(SESSION, CONTAIN) == f"br-{SESSION}-contain"
    assert role_name(SESSION) == f"br-{SESSION}-observe"
    assert isolation_name(SESSION) == f"br-{SESSION}-isolate"
    assert is_session_role(f"br-{SESSION}-contain")
    assert not is_session_role(f"br-{SESSION}-isolate")
    assert mode_of(f"br-{SESSION}-contain") == CONTAIN
    assert role_mode(f"br-{SESSION}-contain") == CONTAIN
    assert role_mode(f"br-{SESSION}-observe") == OBSERVE
    assert role_mode("bladerunner-session-contain") is None


def _listed(name: str, uid: str, *, expires: int, created: int) -> dict[str, Any]:
    return {
        "metadata": {
            "name": name,
            "uid": uid,
            "creationTimestamp": stamp(created),
            "annotations": {EXPIRES_AT_ANNOTATION: stamp(expires)},
        },
        "rules": [],
    }


def test_an_expired_contain_role_is_reaped() -> None:
    due, live = f"br-{SESSION}-contain", "br-hs-00000000000000cc-contain"
    spy = SpyClient(
        {
            BINDINGS: {"items": []},
            ROLES: {
                "items": [
                    _listed(due, "4444-0001", expires=NOW - 1, created=NOW - 60),
                    _listed(live, "4444-0002", expires=UNTIL, created=NOW - 60),
                ]
            },
        }
    )
    assert Reaper(spy, frozenset({"agents"}), clock=lambda: NOW).sweep() == [f"agents/roles/{due}"]


def test_a_contain_binding_past_its_expiry_is_reaped() -> None:
    name = f"br-{SESSION}-contain"
    item = {
        "metadata": {
            "name": name,
            "uid": "4444-0003",
            "creationTimestamp": stamp(NOW - 60),
            "annotations": {EXPIRES_AT_ANNOTATION: stamp(NOW - 1)},
        },
        "roleRef": {"kind": "Role", "name": name},
    }
    spy = SpyClient({BINDINGS: {"items": [item]}})
    assert Reaper(spy, frozenset({"agents"}), clock=lambda: NOW).sweep() == [f"agents/{name}"]
