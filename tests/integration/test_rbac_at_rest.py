# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""C16 on kind-bladerunner: the controller at rest, the session RoleBinding policy, and the
control plane running (ADR-014, D5 and D11)."""

from __future__ import annotations

import json
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from tests.integration.cluster import AGENTS, SYSTEM, Cluster

pytestmark = pytest.mark.integration

PREFIX = f"system:serviceaccount:{SYSTEM}:"
CONTROLLER = PREFIX + "bladerunner-controller"
GRANTER = PREFIX + "bladerunner-granter"
READ = {"get", "list", "watch"}
# What the cluster's default roles (system:basic-user, system:discovery and
# system:service-account-issuer-discovery) give every authenticated identity.
SELF_REVIEWS = {
    "selfsubjectreviews.authentication.k8s.io",
    "selfsubjectaccessreviews.authorization.k8s.io",
    "selfsubjectrulesreviews.authorization.k8s.io",
}
_ROW = re.compile(r"^(\S*)\s+\[(.*?)\]\s+\[(.*?)\]\s+\[(.*?)\]\s*$")


def _rules(cluster: Cluster, user: str, namespace: str) -> list[tuple[str, str, set[str]]]:
    """``kubectl auth can-i --list`` as rows of (resource, non-resource URLs, verbs)."""
    out = cluster.kubectl("auth", "can-i", "--list", f"--as={user}", "-n", namespace).stdout
    lines = out.splitlines()
    assert lines and lines[0].split()[:2] == ["Resources", "Non-Resource"], out
    rows = []
    for line in lines[1:]:
        match = _ROW.match(line)
        assert match, line
        rows.append((match.group(1), match.group(2), set(match.group(4).split())))
    return rows


def test_the_controller_at_rest_in_the_huntable_namespace(cluster: Cluster) -> None:
    """C16: ``can-i --list`` for the controller in ``agents`` shows get, list and watch only."""
    rows = _rules(cluster, CONTROLLER, AGENTS)
    resources = {resource: verbs for resource, urls, verbs in rows if resource}
    for resource, verbs in resources.items():
        if resource in SELF_REVIEWS:
            assert verbs == {"create"}, resource  # the cluster default, the same for everyone
        else:
            assert verbs <= READ, f"{resource}: {sorted(verbs)}"
    for resource in ("pods", "deployments.apps", "replicasets.apps", "statefulsets.apps"):
        assert resources[resource] == READ, resource
    assert resources["rolebindings.rbac.authorization.k8s.io"] == READ
    for resource in ("secrets", "pods/exec", "pods/log", "pods/ephemeralcontainers"):
        assert resource not in resources, resource
    for _, urls, verbs in rows:
        if urls:
            assert verbs == {"get"}, urls
    for verb, resource in [("create", "pods"), ("patch", "pods"), ("get", "secrets")]:
        answer = cluster.kubectl(
            "auth", "can-i", verb, resource, f"--as={CONTROLLER}", "-n", AGENTS, check=False
        )
        assert answer.stdout.strip() == "no", (verb, resource)


ACTUATOR = PREFIX + "bladerunner-actuator"


def test_no_cluster_role_grants_contain_and_the_actuator_holds_no_write_at_rest(
    cluster: Cluster,
) -> None:
    """ADR-015 item 5: contain is a Role of one session, made at its promotion. No ClusterRole
    grants contain and no ClusterRoleBinding names the actuator; in the huntable namespace the
    only bindings that name it are session contain bindings to their session's Role. So outside
    a session (a namespace no session reaches) it holds only the cluster defaults every identity
    holds, and even with a session promoted it holds no unnamed write. Independent of whether a
    session holds contain while this runs."""
    cluster_roles = [r["metadata"]["name"] for r in cluster.get("clusterroles")["items"]]
    assert [n for n in cluster_roles if n.startswith("bladerunner") and "contain" in n] == []
    for binding in cluster.get("clusterrolebindings")["items"]:
        for subject in binding.get("subjects") or []:
            assert subject.get("name") != "bladerunner-actuator", binding["metadata"]["name"]
    for binding in cluster.get("rolebindings", "-n", AGENTS)["items"]:
        names = [s.get("name") for s in binding.get("subjects") or []]
        if "bladerunner-actuator" not in names:
            continue
        session = binding["metadata"].get("labels", {}).get("bladerunner.io/session", "")
        assert binding["roleRef"] == {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "Role",
            "name": f"br-{session}-contain",
        }, binding["metadata"]["name"]
    for resource, urls, verbs in _rules(cluster, ACTUATOR, "default"):
        if resource in SELF_REVIEWS:
            assert verbs == {"create"}, resource
        elif resource:
            assert verbs <= READ, f"{resource}: {sorted(verbs)}"
            assert resource.endswith(".certificates.k8s.io"), resource  # a cluster default
        else:
            assert verbs == {"get"}, urls
    for namespace, verb, target in [
        (AGENTS, "patch", "pods"),
        (AGENTS, "patch", "pods/benign-agent"),
        (AGENTS, "patch", "deployments.apps"),
        (AGENTS, "patch", "horizontalpodautoscalers.autoscaling"),
        (AGENTS, "delete", "networkpolicies.crd.projectcalico.org"),
        (AGENTS, "get", "pods"),
        ("default", "create", "networkpolicies.crd.projectcalico.org"),
        ("default", "patch", "pods"),
    ]:
        answer = cluster.kubectl(
            "auth", "can-i", verb, target, f"--as={ACTUATOR}", "-n", namespace, check=False
        )
        assert answer.stdout.strip() == "no", (namespace, verb, target)


def test_the_granter_reads_calico_policies_and_writes_none(cluster: Cluster) -> None:
    """ADR-016 item 7: it reads the containment again in the huntable namespace, and only there."""
    policies = "networkpolicies.crd.projectcalico.org"
    for namespace, verb, allowed in [
        (AGENTS, "get", "yes"),
        (AGENTS, "list", "yes"),
        (AGENTS, "create", "no"),
        (AGENTS, "patch", "no"),
        (AGENTS, "update", "no"),
        (AGENTS, "delete", "no"),
        ("default", "get", "no"),
        ("default", "list", "no"),
    ]:
        answer = cluster.kubectl(
            "auth", "can-i", verb, policies, f"--as={GRANTER}", "-n", namespace, check=False
        )
        assert answer.stdout.strip() == allowed, (namespace, verb)


def _binding(
    *,
    role: str | None = None,  # None: the session's own Role br-<session>-<mode> (E5, ADR-015)
    subject: str = "bladerunner-controller",
    mode: str = "observe",
    expires_in: timedelta = timedelta(hours=1),
) -> dict[str, Any]:
    expires = (datetime.now(timezone.utc) + expires_in).strftime("%Y-%m-%dT%H:%M:%SZ")
    session = f"hs-{secrets.token_hex(8)}"
    kind, name = ("Role", f"br-{session}-{mode}") if role is None else ("ClusterRole", role)
    return {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {
            "name": f"it-session-{secrets.token_hex(4)}",
            "namespace": AGENTS,
            "labels": {
                "bladerunner.io/session": session,
                "bladerunner.io/mode": mode,
            },
            "annotations": {
                "bladerunner.io/target-pod": "agent-0",
                "bladerunner.io/expires-at": expires,
            },
        },
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": kind, "name": name},
        "subjects": [{"kind": "ServiceAccount", "name": subject, "namespace": SYSTEM}],
    }


def _admitted(cluster: Cluster, binding: dict[str, Any], user: str = GRANTER) -> bool:
    done = cluster.create(binding, as_user=user)
    if done.returncode == 0:
        cluster.kubectl("delete", "rolebinding", binding["metadata"]["name"], "-n", AGENTS)
        return True
    return False


def _refusal(cluster: Cluster, binding: dict[str, Any], user: str = GRANTER) -> str:
    done = cluster.create(binding, as_user=user)
    if done.returncode == 0:
        cluster.kubectl("delete", "rolebinding", binding["metadata"]["name"], "-n", AGENTS)
        pytest.fail(f"admitted: {json.dumps(binding)}")
    return done.stderr


def test_the_granter_creates_a_well_formed_session_binding(cluster: Cluster) -> None:
    assert _admitted(cluster, _binding())
    contain = _binding(subject="bladerunner-actuator", mode="contain")
    assert contain["roleRef"]["name"].endswith("-contain")  # the session's contain Role
    assert _admitted(cluster, contain)


def test_the_retired_contain_cluster_role_is_gone_and_unbindable(cluster: Cluster) -> None:
    """ADR-015 item 5: no session cluster role; a contain binding to one is refused."""
    gone = cluster.kubectl("get", "clusterrole", "bladerunner-session-contain", check=False)
    assert gone.returncode != 0 and "NotFound" in gone.stderr, gone.stdout
    legacy = _binding(
        role="bladerunner-session-contain", subject="bladerunner-actuator", mode="contain"
    )
    assert _refusal(cluster, legacy)  # RBAC (no bind on it) or the policy


def test_the_policy_refuses_a_granter_binding_with_another_subject(cluster: Cluster) -> None:
    """C16: contain binds the actuator, observe the controller, and nobody else."""
    wrong = _binding(subject="bladerunner-controller", mode="contain")
    refusal = _refusal(cluster, wrong)
    assert "bladerunner-session-rolebinding" in refusal
    assert "observe binds the controller, contain binds the actuator" in refusal
    stranger = _binding()
    stranger["subjects"] = [{"kind": "ServiceAccount", "name": "default", "namespace": AGENTS}]
    assert "observe binds the controller" in _refusal(cluster, stranger)


def test_the_policy_refuses_a_granter_binding_with_another_role(cluster: Cluster) -> None:
    """C16: the granter may bind nothing but the two session roles. RBAC checks a binding first
    (the granter must hold what the role grants, or ``bind`` on it), so the role here grants
    nothing: RBAC lets it through and the admission policy alone refuses it."""
    name = f"it-empty-{secrets.token_hex(4)}"
    role = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": name, "namespace": AGENTS},
        "rules": [],
    }
    assert cluster.create(role).returncode == 0
    try:
        other = _binding()
        other["roleRef"] = {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name}
        refusal = _refusal(cluster, other)
        assert "bladerunner-session-rolebinding" in refusal
        assert "refers to its session's Role br-<session>-observe" in refusal
        # E5: neither another session's Role nor the former observe ClusterRole.
        other = _binding()
        other["roleRef"]["name"] = f"br-hs-{secrets.token_hex(8)}-observe"
        assert "refers to its session's Role" in _refusal(cluster, other)
        legacy = _binding()
        legacy["roleRef"] = {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "ClusterRole",
            "name": "bladerunner-session-observe",
        }
        assert _refusal(cluster, legacy)  # RBAC (no bind on it any more) or the policy
    finally:
        cluster.kubectl("delete", "role", name, "-n", AGENTS)
    # A role that grants something the granter lacks is refused by RBAC before admission.
    assert "forbidden" in _refusal(cluster, _binding(role="view")).lower()


def test_only_the_granter_creates_a_session_binding(cluster: Cluster) -> None:
    refusal = _refusal(cluster, _binding(), user=CONTROLLER)
    assert "forbidden" in refusal.lower()
    # The cluster admin (the kind kubeconfig) passes RBAC and meets the policy itself.
    assert "only the granter creates session bindings" in _refusal(cluster, _binding(), user="")


def test_only_the_granter_makes_a_binding_with_a_session_label(cluster: Cluster) -> None:
    """A RoleBinding labelled ``bladerunner.io/mode=observe`` to any
    role is a parameter of the sensor-attach policy, and a second one denies every attach in the
    namespace: the hunted agent, if it could create rolebindings, would deny its own sensor. Only
    the granter makes a binding with a session or mode label, at creation or by relabelling."""

    def decoy(labels: dict[str, str] | None) -> dict[str, Any]:
        found: dict[str, Any] = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": f"it-decoy-{secrets.token_hex(4)}", "namespace": AGENTS},
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "view",
            },
            "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": AGENTS}],
        }
        if labels is not None:
            found["metadata"]["labels"] = labels
        return found

    refused = "only the granter creates session bindings"
    assert refused in _refusal(cluster, decoy({"bladerunner.io/mode": "observe"}), user="")
    session = {"bladerunner.io/session": f"hs-{secrets.token_hex(8)}"}
    assert refused in _refusal(cluster, decoy(session), user="")
    plain = decoy(None)
    assert cluster.create(plain).returncode == 0
    name = plain["metadata"]["name"]
    try:
        done = cluster.kubectl(
            "label", "rolebinding", name, "-n", AGENTS, "bladerunner.io/mode=observe", check=False
        )
        assert done.returncode != 0 and refused in done.stderr, done.stdout + done.stderr
    finally:
        cluster.kubectl("delete", "rolebinding", name, "-n", AGENTS, "--ignore-not-found")


def test_creation_timestamp_is_set_when_the_policy_validates(cluster: Cluster) -> None:
    """The 8-hour bound reads ``object.metadata.creationTimestamp``. On this API server it is set
    before validating admission runs: a binding within the bound is admitted, one past it is
    refused with the bound's own message, not an evaluation error (which failurePolicy Fail
    would also turn into a refusal, of the valid binding too)."""
    assert _admitted(cluster, _binding(expires_in=timedelta(hours=7, minutes=59)))
    refusal = _refusal(cluster, _binding(expires_in=timedelta(hours=8, minutes=5)))
    assert "a session binding expires at most 8 hours after its creation" in refusal
    assert "no such key" not in refusal and "evaluation" not in refusal.lower()


def _pod_of(cluster: Cluster, deployment: str) -> dict[str, Any]:
    pods = cluster.get("pods", "-n", SYSTEM, "-l", f"app.kubernetes.io/name={deployment}")["items"]
    running = [p for p in pods if not p["metadata"].get("deletionTimestamp")]
    assert len(running) == 1, f"{deployment}: {len(running)} pods"
    return running[0]


@pytest.mark.parametrize(
    ("deployment", "containers"),
    [
        # ADR-014 as amended on 2026-12-10: redaction runs in worker processes of the
        # controller container, so the pod has two containers, not a third "redactor".
        ("bladerunner-controller", {"controller", "engine"}),
        ("bladerunner-actuator", {"actuator"}),
        ("bladerunner-granter", {"granter"}),
    ],
)
def test_the_control_plane_pods_run(
    cluster: Cluster, deployment: str, containers: set[str]
) -> None:
    pod = _pod_of(cluster, deployment)
    statuses = pod["status"].get("containerStatuses", [])
    assert {s["name"] for s in statuses} == containers
    for status in statuses:
        assert status["ready"] is True, (deployment, status["name"], status.get("state"))
        assert "running" in status["state"], (deployment, status["name"])
    assert all(c["image"] == cluster.image() for c in pod["spec"]["containers"])


def test_bladerunner_ctl_status_reaches_the_engine(cluster: Cluster) -> None:
    """D9: ``kubectl exec ... -c controller -- bladerunner-ctl status`` answers, and the
    controller reached the engine over the engine socket to answer it."""
    done = cluster.exec("controller", "bladerunner-ctl", "status")
    status = json.loads(done.stdout)
    assert status["process"] == "controller"
    assert status["cluster"] == "kind-bladerunner"
    assert isinstance(status["engine"], dict), status["engine"]  # not "unreachable"
    assert "sessions" in status["engine"]
