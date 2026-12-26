# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The static checks of the bladerunner-system manifests (C16; ADR-014, diseño §2 and §3).

What a reviewer would check by eye, on the parsed YAML: every image pinned by a lowercase
digest; the controller reads only, at rest, in the huntable namespaces; only the controller
container gets a ServiceAccount token and it mounts no key; the granter cannot escalate; there is
no inference ServiceAccount; the admission policies are there and bound; the legacy manifests are
gone. What the API server does with them (``can-i``, the policies rejecting) is the integration
test of batch c4a2."""

from __future__ import annotations

import copy
import dataclasses
import json
import re
import shutil
import subprocess
from collections.abc import Iterator
from functools import partial
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SYSTEM = ROOT / "deploy" / "k8s" / "bladerunner-system"
NAMESPACE = "bladerunner-system"
IMAGE = re.compile(
    r"^[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]+)?(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
    r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?@sha256:[0-9a-f]{64}$"
)
WRITE_VERBS = {"create", "update", "patch", "delete", "deletecollection", "escalate", "bind", "*"}
# Observe (E5) and contain (ADR-015 item 5) are each a Role per session; no session cluster role.
SESSION_ROLE = re.compile(r"^br-hs-[0-9a-f]{16}-(observe|contain|cchia)$")
SA_PREFIX = f"system:serviceaccount:{NAMESPACE}:"


def _documents() -> list[dict[str, Any]]:
    assert SYSTEM.is_dir(), "deploy/k8s/bladerunner-system is missing"
    found: list[dict[str, Any]] = []
    for path in sorted(SYSTEM.glob("*.yaml")):
        if path.name == "kustomization.yaml":
            continue
        for document in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if document is not None:
                document["__file"] = path.name
                found.append(document)
    return found


def _applied() -> list[dict[str, Any]]:
    """What ``kubectl apply -k`` applies: the documents of the kustomization's resources."""
    documents = _documents()
    kustomization = yaml.safe_load((SYSTEM / "kustomization.yaml").read_text(encoding="utf-8"))
    resources = set(kustomization["resources"])
    return [d for d in documents if d["__file"] in resources]


def _of(kind: str, docs: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    return [d for d in (docs if docs is not None else _applied()) if d.get("kind") == kind]


def _named(kind: str, name: str) -> dict[str, Any]:
    matches = [d for d in _of(kind) if d["metadata"]["name"] == name]
    assert len(matches) == 1, f"{kind}/{name}: {len(matches)} found"
    return matches[0]


def _config(prefix: str) -> dict[str, Any]:
    """The immutable ConfigMap ``prefix``, named ``<prefix>-<10 hex>``."""
    matches = [
        d
        for d in _of("ConfigMap")
        if re.fullmatch(re.escape(prefix) + "-[0-9a-f]{10}", d["metadata"]["name"])
    ]
    assert len(matches) == 1, f"ConfigMap/{prefix}-*: {len(matches)} found"
    return matches[0]


def _huntable() -> list[str]:
    path = ROOT / "policies" / "namespaces.json"
    if path.is_file():
        return list(json.loads(path.read_text(encoding="utf-8"))["huntable"])
    return ["agents"]


def _pod(deployment: str) -> dict[str, Any]:
    return _named("Deployment", deployment)["spec"]["template"]["spec"]


def _pod_with_cchia(deployment: str) -> dict[str, Any]:
    """``_pod`` with the ``cchia`` component: kustomize's strategic merge, for what it uses."""
    short = deployment.removeprefix("bladerunner-")
    patch = yaml.safe_load((SYSTEM / "cchia" / f"{short}.yaml").read_text(encoding="utf-8"))
    assert patch["metadata"]["name"] == deployment
    changes = patch["spec"]["template"]["spec"]
    assert set(changes) <= {"containers", "volumes"}
    spec = copy.deepcopy(_pod(deployment))
    by_name = {c["name"]: c for c in spec["containers"]}
    for change in changes["containers"]:
        if change["name"] not in by_name:
            spec["containers"].append(change)
            continue
        assert set(change) <= {"name", "env", "volumeMounts"}
        for field in ("env", "volumeMounts"):
            if field in change:
                container = by_name[change["name"]]
                container[field] = [*container.get(field, []), *change[field]]
    spec["volumes"] += changes.get("volumes", [])
    return spec


def _containers(spec: dict[str, Any]) -> Iterator[dict[str, Any]]:
    yield from spec.get("initContainers", [])
    yield from spec.get("containers", [])
    yield from spec.get("ephemeralContainers", [])


def _token_volumes(spec: dict[str, Any]) -> set[str]:
    return {
        volume["name"]
        for volume in spec.get("volumes", [])
        if any(
            "serviceAccountToken" in source
            for source in volume.get("projected", {}).get("sources", [])
        )
    }


def _secret_volumes(spec: dict[str, Any]) -> dict[str, str]:
    return {
        volume["name"]: volume["secret"]["secretName"]
        for volume in spec.get("volumes", [])
        if "secret" in volume
    }


def _mounts(container: dict[str, Any]) -> set[str]:
    return {mount["name"] for mount in container.get("volumeMounts", [])}


def _container(spec: dict[str, Any], name: str) -> dict[str, Any]:
    (found,) = [c for c in spec["containers"] if c["name"] == name]
    return found


def _rules_of(role: dict[str, Any]) -> list[dict[str, Any]]:
    return list(role.get("rules", []))


def _subjects_of(binding: dict[str, Any]) -> set[str]:
    return {
        f"{SA_PREFIX}{s['name']}" if s.get("kind") == "ServiceAccount" else s.get("name", "")
        for s in binding.get("subjects", [])
        if s.get("kind") != "ServiceAccount" or s.get("namespace") == NAMESPACE
    }


def _bound_roles(subject: str) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """(binding, role) for each binding of ``subject`` in the applied manifests."""
    pairs = []
    for binding in _of("RoleBinding") + _of("ClusterRoleBinding"):
        if subject not in _subjects_of(binding):
            continue
        ref = binding["roleRef"]
        role = _named(ref["kind"], ref["name"])
        pairs.append((binding, role))
    return pairs


# --- the legacy deployment is gone --------------------------------------------------------------


@pytest.mark.parametrize("name", ["deployment.yaml", "service.yaml", "secret.example.yaml"])
def test_the_legacy_manifests_are_gone(name: str) -> None:
    assert not (ROOT / "deploy" / "k8s" / name).exists()


# --- images -------------------------------------------------------------------------------------


def _images() -> list[str]:
    images = []
    for document in _applied():
        spec = document.get("spec", {}).get("template", {}).get("spec")
        if document.get("kind") in {"Deployment", "DaemonSet", "StatefulSet", "Job"}:
            images += [c["image"] for c in _containers(spec)]
    return images


def test_every_image_is_lowercase_and_pinned_by_digest() -> None:
    images = _images()
    assert images
    for image in images:
        assert IMAGE.fullmatch(image), image
    assert len({image for image in images if image.startswith("bladerunner:")}) == 1  # one image


def test_the_sensor_image_in_the_admission_policy_is_a_digest() -> None:
    policy = _named("ValidatingAdmissionPolicy", "bladerunner-sensor-attach")
    (variable,) = [v for v in policy["spec"]["variables"] if v["name"] == "sensorImage"]
    literal = variable["expression"].strip("'\"")
    assert IMAGE.fullmatch(literal), literal  # written by scripts/build_images.py


# --- ServiceAccounts ------------------------------------------------------------------------------


def test_there_are_four_service_accounts_and_no_inference_one() -> None:
    """The three processes' and, since TASK-014 E7b, CCHIA's collectors' (no pod runs as it)."""
    accounts = {sa["metadata"]["name"] for sa in _of("ServiceAccount")}
    assert accounts == {
        "bladerunner-controller",
        "bladerunner-granter",
        "bladerunner-actuator",
        "bladerunner-cchia",
    }
    assert not any("infer" in name for name in accounts)
    for account in _of("ServiceAccount"):
        assert account["metadata"]["namespace"] == NAMESPACE
        assert account["automountServiceAccountToken"] is False


# --- the controller at rest -----------------------------------------------------------------------


def test_the_controller_only_reads_at_rest_in_each_huntable_namespace() -> None:
    pairs = _bound_roles(SA_PREFIX + "bladerunner-controller")
    assert {binding["metadata"]["namespace"] for binding, _ in pairs} == set(_huntable())
    for binding, role in pairs:
        assert binding["kind"] == "RoleBinding" and role["kind"] == "Role"
        assert role["metadata"]["namespace"] == binding["metadata"]["namespace"] != NAMESPACE
        for rule in _rules_of(role):
            assert set(rule["verbs"]) <= {"get", "list", "watch"}, rule
            resources = set(rule["resources"])
            assert not resources & {"secrets", "pods/exec", "pods/log", "leases", "*"}, rule
            if resources == {"namespaces"}:  # W2: its own namespace's labels, nothing else
                assert rule["verbs"] == ["get"], rule
                assert rule["resourceNames"] == [binding["metadata"]["namespace"]], rule
            else:
                assert "resourceNames" not in rule


def test_the_controller_role_lists_the_objects_of_section_3() -> None:
    for _, role in _bound_roles(SA_PREFIX + "bladerunner-controller"):
        granted = {
            (group, resource)
            for rule in _rules_of(role)
            for group in rule["apiGroups"]
            for resource in rule["resources"]
        }
        assert granted == {
            ("", "pods"),
            ("", "namespaces"),  # W2: is the target namespace restricted?
            ("apps", "deployments"),
            ("apps", "replicasets"),
            ("apps", "statefulsets"),
            ("rbac.authorization.k8s.io", "rolebindings"),
        }


def test_no_standing_binding_grants_a_session_role() -> None:
    for binding in _of("RoleBinding") + _of("ClusterRoleBinding"):
        name = binding["roleRef"]["name"]
        assert not name.startswith("bladerunner-session-") and not SESSION_ROLE.match(name)


def test_no_session_cluster_role_is_deployed() -> None:
    """ADR-015 item 5: the namespace-wide ``bladerunner-session-contain`` is gone; contain is the
    session's own Role ``br-<session>-contain``, made by the granter."""
    assert not (SYSTEM / "clusterroles-session.yaml").exists()
    for role in _of("ClusterRole"):
        assert not role["metadata"]["name"].startswith("bladerunner-session-"), role["metadata"]


# --- tokens and keys in the controller pod --------------------------------------------------------


def test_only_the_controller_container_gets_a_token() -> None:
    spec = _pod("bladerunner-controller")
    assert spec["automountServiceAccountToken"] is False
    assert spec["serviceAccountName"] == "bladerunner-controller"
    tokens = _token_volumes(spec)
    assert len(tokens) == 1
    assert [c["name"] for c in _containers(spec) if _mounts(c) & tokens] == ["controller"]
    engine = _container(spec, "engine")
    assert not _mounts(engine) & tokens
    assert not any("redactor" in c["name"] for c in _containers(spec))  # a child process (D5)


def test_the_controller_container_mounts_no_key() -> None:
    spec = _pod("bladerunner-controller")
    secrets = _secret_volumes(spec)
    assert not _mounts(_container(spec, "controller")) & set(secrets)
    engine_keys = {secrets[name] for name in _mounts(_container(spec, "engine")) & set(secrets)}
    assert engine_keys == {"bladerunner-k-act", "bladerunner-k-grant"}


def test_the_engine_mounts_the_signer_configmap_and_shares_only_a_socket_folder() -> None:
    spec = _pod("bladerunner-controller")
    volumes = {v["name"]: v for v in spec["volumes"]}
    engine, controller = _container(spec, "engine"), _container(spec, "controller")
    signer = [
        n
        for n in _mounts(engine)
        if volumes[n].get("configMap", {}).get("name")
        == _config("bladerunner-signer")["metadata"]["name"]
    ]
    assert len(signer) == 1
    shared = _mounts(engine) & _mounts(controller)
    assert all("emptyDir" in volumes[name] or "configMap" in volumes[name] for name in shared)
    assert any("emptyDir" in volumes[name] for name in shared)  # the engine socket
    assert spec.get("shareProcessNamespace", False) is False
    uids = {c["name"]: c["securityContext"]["runAsUser"] for c in spec["containers"]}
    assert uids["engine"] != uids["controller"]
    engine_config = json.loads(_config("bladerunner-engine-config")["data"]["config.json"])
    assert engine_config["controller_uid"] == uids["controller"]


def test_the_controller_runs_once_and_is_recreated_not_rolled() -> None:
    deployment = _named("Deployment", "bladerunner-controller")
    assert deployment["spec"]["replicas"] == 1
    assert deployment["spec"]["strategy"] == {"type": "Recreate"}


@pytest.mark.parametrize(
    ("deployment", "account", "keys"),
    [
        ("bladerunner-granter", "bladerunner-granter", {"bladerunner-k-grant"}),
        ("bladerunner-actuator", "bladerunner-actuator", {"bladerunner-k-act"}),
    ],
)
def test_the_granter_and_the_actuator_hold_their_own_key(
    deployment: str, account: str, keys: set[str]
) -> None:
    spec = _pod(deployment)
    assert spec["serviceAccountName"] == account
    assert spec["automountServiceAccountToken"] is False
    assert len(_token_volumes(spec)) == 1
    secrets = _secret_volumes(spec)
    mounted = {secrets[name] for c in _containers(spec) for name in _mounts(c) & set(secrets)}
    assert mounted == keys


def test_every_container_is_restricted() -> None:
    for deployment in _of("Deployment"):
        spec = deployment["spec"]["template"]["spec"]
        assert spec["securityContext"]["runAsNonRoot"] is True
        for container in _containers(spec):
            context = container["securityContext"]
            assert context["allowPrivilegeEscalation"] is False
            assert context["readOnlyRootFilesystem"] is True
            assert context["capabilities"] == {"drop": ["ALL"]}
            assert context["runAsUser"] >= 10000


def test_the_signer_configmap_is_immutable_and_names_the_image_ssh_keygen() -> None:
    signer = _config("bladerunner-signer")
    assert signer["immutable"] is True
    assert json.loads(signer["data"]["config.json"]) == {"ssh_keygen": "/usr/bin/ssh-keygen"}


def test_the_key_secrets_are_examples_never_applied() -> None:
    applied = {(d["kind"], d["metadata"]["name"]) for d in _applied()}
    assert ("Secret", "bladerunner-k-act") not in applied
    examples = _of("Secret", _documents())
    assert {s["metadata"]["name"] for s in examples} == {"bladerunner-k-act", "bladerunner-k-grant"}
    for secret in examples:
        assert secret["__file"].endswith(".example.yaml")
        for value in secret.get("stringData", {}).values():
            assert value.startswith("REPLACE"), "no key material in the repository"


# --- the granter ----------------------------------------------------------------------------------


def test_the_granter_binds_no_cluster_role() -> None:
    """E5 and ADR-015 item 5: creating a session Role needs ``escalate`` on roles (the API's
    minimum: holding the Roles' rights would give the granter the logs of, and patch on, every pod),
    and binding it ``bind`` on roles; both are pinned by the ``bladerunner-session-role`` and
    ``-rolebinding`` admission policies. It binds no cluster role, and reads what a contain grant
    names: ``get`` pods, ReplicaSets and Deployments and ``list`` HPAs, and, to decide the form
    of the isolation (ADR-016 items 1 and 2), ``list`` pods and ReplicaSets, and, to verify a
    containment (item 7), ``get`` and ``list`` Calico network policies, never more."""
    pairs = _bound_roles(SA_PREFIX + "bladerunner-granter")
    assert {binding["metadata"]["namespace"] for binding, _ in pairs} == set(_huntable())
    for binding, role in pairs:
        assert binding["kind"] == "RoleBinding" and role["kind"] == "Role"
        verbs_by_resource: dict[str, set[str]] = {}
        for rule in _rules_of(role):
            assert not set(rule["verbs"]) & {"update", "patch", "*"}, rule
            assert "resourceNames" not in rule, rule
            if "escalate" in rule["verbs"]:
                assert rule["resources"] == ["roles"], rule
            for resource in rule["resources"]:
                verbs_by_resource.setdefault(resource, set()).update(rule["verbs"])
        assert verbs_by_resource == {
            "rolebindings": {"create", "delete", "get", "list", "watch"},
            "roles": {"create", "delete", "get", "list", "escalate", "bind"},
            "pods": {"get", "list"},
            "replicasets": {"get", "list"},
            "deployments": {"get"},
            "horizontalpodautoscalers": {"list"},
            "networkpolicies": {"get", "list"},
        }


def test_the_granter_may_only_create_the_cchia_token() -> None:
    """ADR-017 item 1: in its own namespace the granter creates tokens of ``bladerunner-cchia``, no
    other account's (its own, the controller's or the actuator's would be an escalation). Nothing
    else there: the token is bound to no pod, so it reads none (amendment 1). Only the ``cchia``
    component gives it: as shipped, with CCHIA off, nobody creates a token."""
    text = (SYSTEM / "cchia" / "rbac-granter-token.yaml").read_text(encoding="utf-8")
    role, binding = yaml.safe_load_all(text)
    assert (role["kind"], binding["kind"]) == ("Role", "RoleBinding")
    for found in (role, binding):
        assert found["metadata"]["name"] == "bladerunner-granter-cchia-token"
        assert found["metadata"]["namespace"] == NAMESPACE
    assert binding["roleRef"] == {
        "apiGroup": "rbac.authorization.k8s.io",
        "kind": "Role",
        "name": role["metadata"]["name"],
    }
    assert _subjects_of(binding) == {SA_PREFIX + "bladerunner-granter"}
    assert len(binding["subjects"]) == 1
    assert _rules_of(role) == [
        {
            "apiGroups": [""],
            "resources": ["serviceaccounts/token"],
            "verbs": ["create"],
            "resourceNames": ["bladerunner-cchia"],
        }
    ]
    for other in _of("Role") + _of("ClusterRole"):  # nobody else makes a token
        assert "serviceaccounts/token" not in json.dumps(other), other["metadata"]["name"]


# --- the session roles ----------------------------------------------------------------------------


def _grants(role: dict[str, Any]) -> dict[tuple[str, str], set[str]]:
    out: dict[tuple[str, str], set[str]] = {}
    for rule in _rules_of(role):
        for group in rule["apiGroups"]:
            for resource in rule["resources"]:
                out.setdefault((group, resource), set()).update(rule["verbs"])
    return out


def test_no_cluster_role_grants_observe_on_every_pod() -> None:
    """E5: observe is the per-session Role ``br-<session>-observe`` that names the target pod; no
    manifest holds a role that would grant it on every pod of a namespace."""
    for role in _of("ClusterRole") + _of("Role"):
        assert role["metadata"]["name"] != "bladerunner-session-observe"
        for rule in _rules_of(role):
            touched = set(rule.get("resources", [])) & {"pods/ephemeralcontainers", "pods/log"}
            assert not touched, (role["metadata"]["name"], rule)


# --- the admission policies -----------------------------------------------------------------------


def _policy_and_binding(name: str) -> tuple[dict[str, Any], dict[str, Any]]:
    policy = _named("ValidatingAdmissionPolicy", name)
    (binding,) = [
        b for b in _of("ValidatingAdmissionPolicyBinding") if b["spec"]["policyName"] == name
    ]
    assert binding["spec"]["validationActions"] == ["Deny"]
    assert policy["spec"]["failurePolicy"] == "Fail"
    return policy, binding


def _expressions(policy: dict[str, Any]) -> str:
    spec = policy["spec"]
    parts = [v["expression"] for v in spec.get("validations", [])]
    parts += [v["expression"] for v in spec.get("variables", [])]
    parts += [c["expression"] for c in spec.get("matchConditions", [])]
    return "\n".join(parts)


def test_the_rolebinding_shape_policy_limits_the_granter() -> None:
    policy, _ = _policy_and_binding("bladerunner-session-rolebinding")
    rules = policy["spec"]["matchConstraints"]["resourceRules"]
    assert any("rolebindings" in r["resources"] and "CREATE" in r["operations"] for r in rules)
    text = _expressions(policy)
    for needle in [
        "object.roleRef.kind == 'Role'",
        "'br-' + variables.session + '-' + variables.mode",
        "^br-hs-[0-9a-f]{16}-(observe|contain|cchia)$",
        "bladerunner-controller",
        "bladerunner-actuator",
        SA_PREFIX + "bladerunner-granter",
        "bladerunner.io/session",
        "bladerunner.io/expires-at",
        "bladerunner.io/target-pod",
        "duration('8h')",
    ]:
        assert needle in text, needle
    assert "bladerunner-session-contain" not in text  # ADR-015: only the session's own Roles
    conditions = " ".join(c["expression"] for c in policy["spec"]["matchConditions"])
    assert "^br-hs-[0-9a-f]{16}-(observe|contain|cchia)$" in conditions


def test_only_the_granter_sets_the_label_the_sensor_attach_policy_selects() -> None:
    """The sensor-attach policy's parameter is every RoleBinding of the
    namespace labelled ``bladerunner.io/mode=observe``; a labelled binding to any other role,
    made by someone else, would deny every attach there. The rolebinding policy matches every
    binding that carries a bladerunner session or mode label, so only the granter makes one."""
    policy, _ = _policy_and_binding("bladerunner-session-rolebinding")
    conditions = " ".join(c["expression"] for c in policy["spec"]["matchConditions"])
    assert "'bladerunner.io/mode' in object.metadata.labels" in conditions
    assert "'bladerunner.io/session' in object.metadata.labels" in conditions
    first = policy["spec"]["validations"][0]
    assert first["expression"].strip() == (
        "request.userInfo.username == '" + SA_PREFIX + "bladerunner-granter'"
    )
    _, attach = _policy_and_binding("bladerunner-sensor-target")
    assert attach["spec"]["paramRef"]["selector"] == {
        "matchLabels": {"bladerunner.io/mode": "observe"}
    }


def test_the_sensor_attach_policy_checks_image_mounts_context_and_target() -> None:
    """Lb8 fix round 1: the shape of the sensor has no parameter. A parameter is resolved before
    the match conditions, so with ``parameterNotFoundAction: Deny`` it refused every ephemeral
    container (the actuator's stopper, an administrator's ``kubectl debug``) in a namespace with
    no observe binding. The shape holds the controller only and every field but the session."""
    policy, binding = _policy_and_binding("bladerunner-sensor-attach")
    rules = policy["spec"]["matchConstraints"]["resourceRules"]
    assert any("pods/ephemeralcontainers" in r["resources"] for r in rules)
    text = _expressions(policy)
    for needle in [
        "variables.sensorImage",
        "volumeMounts",
        "readOnlyRootFilesystem",
        "runAsNonRoot",
        "allowPrivilegeEscalation",
        "'ALL'",
        "^br-sensor-hs-[0-9a-f]{16}(-[1-4])?$",
        SA_PREFIX + "bladerunner-controller",
    ]:
        assert needle in text, needle
    assert "params" not in text
    assert "paramKind" not in policy["spec"]
    assert "paramRef" not in binding["spec"]
    assert "matchResources" not in binding["spec"]
    target, _ = _policy_and_binding("bladerunner-sensor-target")  # the target: the other half
    assert "bladerunner.io/target-pod" in _expressions(target)


def test_the_sensor_target_policy_checks_the_session_pod_and_name_and_allows_no_binding() -> None:
    """The half with the observe binding as parameter: the target pod and the session's name. With
    no observe binding it allows (``parameterNotFoundAction: Allow``): the controller then holds
    no right on ``pods/ephemeralcontainers`` anyway (its only one comes from that binding), and the
    shape is still held by ``bladerunner-sensor-attach``."""
    assert _kustomized("vap-sensor-target.yaml")
    policy, binding = _policy_and_binding("bladerunner-sensor-target")
    rules = policy["spec"]["matchConstraints"]["resourceRules"]
    assert rules == [
        {
            "apiGroups": [""],
            "apiVersions": ["v1"],
            "operations": ["UPDATE"],
            "resources": ["pods/ephemeralcontainers"],
        }
    ]
    text = _expressions(policy)
    for needle in [
        "bladerunner.io/target-pod",
        "params.metadata.labels['bladerunner.io/session']",
        SA_PREFIX + "bladerunner-controller",
    ]:
        assert needle in text, needle
    assert policy["spec"]["paramKind"] == {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
    }
    assert binding["spec"]["paramRef"] == {
        "selector": {"matchLabels": {"bladerunner.io/mode": "observe"}},
        "parameterNotFoundAction": "Allow",
    }
    assert "matchResources" not in binding["spec"]


# --- the network --------------------------------------------------------------------------------


def test_only_the_controller_pod_reaches_the_actuator_and_the_granter() -> None:
    policies = [p for p in _of("NetworkPolicy") if p["metadata"]["namespace"] == NAMESPACE]
    default = [p for p in policies if p["spec"]["podSelector"] == {}]
    assert default and default[0]["spec"]["policyTypes"] == ["Ingress"]
    assert "ingress" not in default[0]["spec"] or default[0]["spec"]["ingress"] == []
    controller_labels = _named("Deployment", "bladerunner-controller")["spec"]["template"][
        "metadata"
    ]["labels"]
    for target in ("bladerunner-granter", "bladerunner-actuator"):
        labels = _named("Deployment", target)["spec"]["template"]["metadata"]["labels"]
        selecting = [
            p
            for p in policies
            if p["spec"]["podSelector"].get("matchLabels")
            and p["spec"]["podSelector"]["matchLabels"].items() <= labels.items()
        ]
        assert len(selecting) == 1, target
        (rule,) = selecting[0]["spec"]["ingress"]
        (peer,) = rule["from"]
        assert set(peer) == {"podSelector"}  # this namespace only
        assert peer["podSelector"]["matchLabels"].items() <= controller_labels.items()
        assert rule["ports"] == [{"protocol": "TCP", "port": 8080}]


def test_the_kustomization_applies_every_manifest_but_the_examples() -> None:
    assert SYSTEM.is_dir()
    kustomization = yaml.safe_load((SYSTEM / "kustomization.yaml").read_text(encoding="utf-8"))
    files = {p.name for p in SYSTEM.glob("*.yaml")} - {"kustomization.yaml"}
    assert set(kustomization["resources"]) == {f for f in files if not f.endswith(".example.yaml")}
    assert kustomization.get("namespace") in (None, NAMESPACE)


def _volume_mounts(container: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {m["name"]: m for m in container.get("volumeMounts", [])}


def test_the_sessions_evidence_lives_in_the_engine_and_the_controller_knows_no_key() -> None:
    """ADR-014 as amended on 2026-12-10: sessions and evidence in the engine container."""
    spec = _pod("bladerunner-controller")
    volumes = {v["name"]: v for v in spec["volumes"]}
    engine, controller = _container(spec, "engine"), _container(spec, "controller")
    assert "evidence" in _mounts(engine)
    assert "evidence" not in _mounts(controller)
    resolver = _volume_mounts(engine)["resolver-socket"]
    assert resolver.get("readOnly") is True  # the engine connects, it never writes there
    assert _volume_mounts(controller)["resolver-socket"].get("readOnly", False) is False
    assert "emptyDir" in volumes["resolver-socket"]
    controller_config = json.loads(_controller_config()["data"]["config.json"])
    engine_config = json.loads(_config("bladerunner-engine-config")["data"]["config.json"])
    assert not [k for k in controller_config if "key" in k or k.startswith("k_")]
    assert not [v for v in controller_config.values() if "/keys/" in str(v)]
    assert "evidence_dir" not in controller_config
    uids = {c["name"]: c["securityContext"]["runAsUser"] for c in spec["containers"]}
    assert controller_config["engine_uid"] == uids["engine"]
    # TASK-014 E7: the controller attaches the image the sensor-attach policy admits, no other
    vap = (ROOT / "deploy" / "k8s" / "bladerunner-system" / "vap-sensor-attach.yaml").read_text(
        encoding="utf-8"
    )
    assert f"'{controller_config['sensor_image']}'" in vap
    assert engine_config["resolver_socket"] == controller_config["resolver_socket"]
    assert engine_config["engine_socket"] == controller_config["engine_socket"]
    assert engine_config["evidence_dir"] == "/var/lib/bladerunner/evidence"
    assert engine_config["cluster"] == controller_config["cluster"]


def test_every_policy_file_is_mounted_as_a_regular_file() -> None:
    """A ConfigMap volume serves each key as a symlink into ``..data``, and the policy loader
    refuses a symlink (``not a regular file``): found on kind-bladerunner in batch c4a2. Each
    file of the policy is mounted on its own with ``subPath``, which binds the file itself."""
    spec = _pod("bladerunner-controller")
    (volume,) = [v for v in spec["volumes"] if v["name"] == "policy"]
    paths = sorted(item["path"] for item in volume["configMap"]["items"])
    for container in spec["containers"]:
        mounts = [m for m in container["volumeMounts"] if m["name"] == "policy"]
        assert sorted(m.get("subPath", "") for m in mounts) == paths, container["name"]
        for mount in mounts:
            assert mount["mountPath"] == f"/etc/bladerunner/policy/{mount['subPath']}"
            assert mount["readOnly"] is True


def test_every_file_the_policy_loader_reads_is_shipped() -> None:
    """Every file ``load_policy`` reads (``detectors.json`` and its schema since TASK-026) is in
    the policy ConfigMap that ``deploy/kind/up.sh`` and ``docs/deployment.md`` create, and in the
    volume's items: a missing one stops the controller and the engine at start."""
    from bladerunner.policy.loader import JSON_FILES, SIGNERS_FILE

    wanted = sorted([*JSON_FILES, *JSON_FILES.values(), SIGNERS_FILE])
    assert {"detectors.json", "schema/detectors.schema.json"} <= set(wanted)
    spec = _pod("bladerunner-controller")
    (volume,) = [v for v in spec["volumes"] if v["name"] == "policy"]
    items = volume["configMap"]["items"]
    assert sorted(item["path"] for item in items) == wanted
    assert all(item["key"] == item["path"].rsplit("/", 1)[-1] for item in items)
    up = (ROOT / "deploy" / "kind" / "up.sh").read_text(encoding="utf-8")
    guide = (ROOT / "docs" / "deployment.md").read_text(encoding="utf-8")
    for name in wanted:
        if name != SIGNERS_FILE:  # on kind the arena's, with the cluster's API server
            source = "$work" if name == "detectors.json" else "$policies"
            assert f'--from-file="$(native "{source}/{name}")"' in up, name
        assert f"--from-file=policies/{name}" in guide, name


def test_the_controller_mounts_the_engine_socket_folder_read_only() -> None:
    """Final review SR M8: the controller only connects to engine.sock; read-only, it cannot
    unlink it or plant a file next to it. The engine, which serves it, mounts it writable."""
    spec = _pod("bladerunner-controller")
    engine, controller = _container(spec, "engine"), _container(spec, "controller")
    assert _volume_mounts(controller)["engine-socket"].get("readOnly") is True
    assert _volume_mounts(engine)["engine-socket"].get("readOnly", False) is False


def _quantity(value: object) -> float:
    """A Kubernetes quantity of CPU (cores) or memory (bytes)."""
    text = str(value)
    units = {"m": 1e-3, "Ki": 2**10, "Mi": 2**20, "Gi": 2**30}
    for suffix, factor in units.items():
        if text.endswith(suffix):
            return float(text[: -len(suffix)]) * factor
    return float(text)


def test_every_container_has_cpu_and_memory_requests_and_limits() -> None:
    """Final review SR M9: no BestEffort pod in bladerunner-system, which the kubelet would evict
    first under node pressure; each limit at least its request."""
    for deployment in _of("Deployment"):
        for container in _containers(deployment["spec"]["template"]["spec"]):
            where = f"{deployment['metadata']['name']}/{container['name']}"
            resources = container.get("resources", {})
            for resource in ("cpu", "memory"):
                request = resources.get("requests", {}).get(resource)
                limit = resources.get("limits", {}).get(resource)
                assert request is not None and limit is not None, f"{where}: {resource}"
                assert 0 < _quantity(request) <= _quantity(limit), f"{where}: {resource}"


# --- the sensor-attach policy pins the whole shape (final review SR I2) -----------------------

SENSOR_UID = 61000  # a uid no workload in a huntable namespace may use (SECURITY.md)


def _sensor_rules() -> dict[str, str]:
    policy, _ = _policy_and_binding("bladerunner-sensor-attach")
    return {v["message"]: " ".join(v["expression"].split()) for v in policy["spec"]["validations"]}


def _sensor_variable(name: str) -> str:
    policy, _ = _policy_and_binding("bladerunner-sensor-attach")
    (variable,) = [v for v in policy["spec"]["variables"] if v["name"] == name]
    return str(variable["expression"]).strip()


def test_the_sensor_runs_as_its_own_fixed_non_root_user() -> None:
    assert _sensor_variable("sensorUid") == str(SENSOR_UID)
    assert _sensor_variable("sensorGid") == str(SENSOR_UID)
    uids = {
        c["securityContext"]["runAsUser"]
        for d in _of("Deployment")
        for c in _containers(d["spec"]["template"]["spec"])
    }
    assert SENSOR_UID not in uids


@pytest.mark.parametrize(
    ("message", "needles"),
    [
        ("a sensor runs the image's own entrypoint", ["!has(c.command)", "!has(c.args)"]),
        ("a sensor runs in the image's own folder", ["!has(c.workingDir)"]),
        ("a sensor takes no environment", ["!has(c.env)", "!has(c.envFrom)"]),
        ("a sensor mounts no volume", ["!has(c.volumeMounts)", "!has(c.volumeDevices)"]),
        ("a sensor has no terminal", ["c.stdin == false", "c.tty == false"]),
        (
            "a sensor runs as the sensor user",
            [
                "c.securityContext.runAsUser == variables.sensorUid",
                "c.securityContext.runAsGroup == variables.sensorGid",
                "c.securityContext.runAsNonRoot == true",
            ],
        ),
        (
            "a sensor runs restricted",
            [
                "c.securityContext.allowPrivilegeEscalation == false",
                "c.securityContext.readOnlyRootFilesystem == true",
                "c.securityContext.privileged == false",
                "c.securityContext.capabilities.drop == ['ALL']",
                "!has(c.securityContext.capabilities.add)",
                "c.securityContext.seccompProfile.type == 'RuntimeDefault'",
                "c.securityContext.procMount == 'Default'",
                "!has(c.securityContext.seLinuxOptions)",
                "!has(c.securityContext.windowsOptions)",
                "c.securityContext.appArmorProfile.type == 'RuntimeDefault'",
            ],
        ),
    ],
)
def test_the_sensor_attach_policy_pins_each_field(message: str, needles: list[str]) -> None:
    rules = _sensor_rules()
    assert message in rules, sorted(rules)
    for needle in needles:
        assert needle in rules[message], needle


def test_the_sensor_attach_policy_says_why_it_allows_a_target_container() -> None:
    """TASK-014 wants the process namespace of the agent's container: ``targetContainerName`` is
    allowed, and only the fixed sensor uid keeps ``/proc/<pid>/root`` and ``environ`` closed."""
    text = (SYSTEM / "vap-sensor-attach.yaml").read_text(encoding="utf-8")
    assert "targetContainerName" in text
    assert "targetContainerName" in (ROOT / "SECURITY.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("deployment", ["bladerunner-granter", "bladerunner-actuator"])
def test_the_receivers_are_ready_only_once_they_listen(deployment: str) -> None:
    """A rollout must not end before the receiver accepts orders: the first order after a
    scale-up (the runbook's way back) was refused and, a grant being sent once, lost."""
    (container,) = _pod(deployment)["containers"]
    assert container["readinessProbe"]["tcpSocket"]["port"] == "orders"
    assert {p["name"] for p in container["ports"]} == {"orders"}


def test_the_session_role_policy_pins_the_roles_shape_and_its_author() -> None:
    """E5: the shape of ``br-<session>-observe``: exactly the two rules, one resourceName equal to
    the target-pod annotation, the session label, created by the granter only."""
    policy, _ = _policy_and_binding("bladerunner-session-role")
    rules = policy["spec"]["matchConstraints"]["resourceRules"]
    assert any(
        r["resources"] == ["roles"] and set(r["operations"]) == {"CREATE", "UPDATE"} for r in rules
    )
    text = _expressions(policy)
    for needle in [
        SA_PREFIX + "bladerunner-granter",
        "pods/ephemeralcontainers",
        "pods/log",
        "'patch'",
        "'get'",
        "resourceNames",
        "size(object.rules) == 2",
        "bladerunner.io/session",
        "bladerunner.io/target-pod",
        "bladerunner.io/expires-at",
        "duration('8h')",
        "^br-hs-[0-9a-f]{16}-(observe|contain|cchia)$",
    ]:
        assert needle in text, needle
    conditions = " ".join(c["expression"] for c in policy["spec"]["matchConditions"])
    assert "bladerunner-granter" in conditions and "observe" in conditions
    kustomization = yaml.safe_load((SYSTEM / "kustomization.yaml").read_text(encoding="utf-8"))
    assert "vap-session-role.yaml" in kustomization["resources"]


# --- TASK-014 E7b: CCHIA's collectors read the scope namespace and nothing else ----------------------


def test_no_static_cchia_role_remains() -> None:
    """ADR-017 item 2: at rest ``bladerunner-cchia`` may do nothing. Its rights are the Role
    ``br-<session>-cchia`` the granter makes per session; no manifest binds it to anything, and no
    pod runs as it."""
    applied = _applied()
    (account,) = [
        d for d in _of("ServiceAccount", applied) if d["metadata"]["name"] == "bladerunner-cchia"
    ]
    assert account["metadata"]["namespace"] == "bladerunner-system"
    assert account.get("automountServiceAccountToken") is False
    assert "bladerunner-cchia-read" not in json.dumps(applied)
    assert _bound_roles(SA_PREFIX + "bladerunner-cchia") == []
    for binding in _of("RoleBinding", applied) + _of("ClusterRoleBinding", applied):
        assert "bladerunner-cchia" not in json.dumps(binding.get("subjects", [])), binding
    for doc in _of("Deployment", applied):
        assert doc["spec"]["template"]["spec"].get("serviceAccountName") != "bladerunner-cchia"


def _cel_list(values: list[str]) -> str:
    return "[" + ", ".join(f"'{value}'" for value in values) + "]"


def test_the_role_policy_admits_the_cchia_role_shape_only() -> None:
    """The third form of ``bladerunner-session-role``: the rules ``cchia_role`` makes, each compared
    whole and in order, and nothing more (a verb, a resource, a resourceName or a rule added is
    refused). The other rules of the policy (author, name, labels, target pod, expiry of 8 hours at
    most) hold for it as for the other two forms."""
    from bladerunner.k8s.session_rbac import cchia_role

    rules = cchia_role(
        session_id="hs-0123456789abcdef", namespace="agents", target_pod="p", expires_at=1
    )["rules"]
    each = " && ".join(
        f"variables.rules[{i}].apiGroups == {_cel_list(rule['apiGroups'])} && "
        f"variables.rules[{i}].resources == {_cel_list(rule['resources'])}"
        for i, rule in enumerate(rules)
    )
    cel = _cel(_policy_and_binding("bladerunner-session-role")[0])
    assert (
        f"variables.mode != 'cchia' || ( size(variables.rules) == {len(rules)} && "
        "variables.rules.all(r, has(r.apiGroups) && has(r.resources) && "
        "has(r.verbs) && r.verbs == ['get', 'list'] && "
        f"!has(r.resourceNames) && !has(r.nonResourceURLs)) && {each})"
    ) in cel["validations"]
    assert (
        "object.metadata.name.matches('^br-hs-[0-9a-f]{16}-contain$') ? 'contain' : "
        "object.metadata.name.matches('^br-hs-[0-9a-f]{16}-cchia$') ? 'cchia' : 'observe'"
    ) in cel["variables"]


def test_the_rolebinding_policy_binds_the_cchia_role_to_the_cchia_account_only() -> None:
    cel = _cel(_policy_and_binding("bladerunner-session-rolebinding")[0])
    assert (
        "variables.mode == 'observe' ? 'bladerunner-controller' : "
        "variables.mode == 'cchia' ? 'bladerunner-cchia' : 'bladerunner-actuator'"
    ) in cel["variables"]
    text = " ".join(cel["validations"])
    assert "object.roleRef.name == 'br-' + variables.session + '-' + variables.mode" in text
    assert "object.subjects[0].name == variables.subject" in text
    assert text.count("variables.mode in ['observe', 'contain', 'cchia']") == 2
    assert "['observe', 'contain']" not in text


_AUTHOR = (
    "request.userInfo.username == 'system:serviceaccount:bladerunner-system:bladerunner-granter'"
)
_DNS_NAME = "'^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$'"
_EXPIRES = (
    "'bladerunner.io/expires-at' in variables.annotations && "
    "variables.annotations['bladerunner.io/expires-at'].matches("
    "'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$') && "
    "timestamp(variables.annotations['bladerunner.io/expires-at']) <= "
    "timestamp(object.metadata.creationTimestamp) + duration('8h')"
)


@pytest.mark.parametrize(
    ("policy", "whole"),
    [
        pytest.param("bladerunner-session-role", _AUTHOR, id="role-author"),
        pytest.param("bladerunner-session-role", _EXPIRES, id="role-expiry"),
        pytest.param(
            "bladerunner-session-role",
            f"variables.pod.matches({_DNS_NAME})",
            id="role-target-pod",
        ),
        pytest.param("bladerunner-session-rolebinding", _AUTHOR, id="rolebinding-author"),
        pytest.param("bladerunner-session-rolebinding", _EXPIRES, id="rolebinding-expiry"),
        pytest.param(
            "bladerunner-session-rolebinding",
            "'bladerunner.io/target-pod' in variables.annotations && "
            f"variables.annotations['bladerunner.io/target-pod'].matches({_DNS_NAME})",
            id="rolebinding-target-pod",
        ),
        pytest.param(
            "bladerunner-session-rolebinding",
            "has(object.subjects) && size(object.subjects) == 1 && "
            "object.subjects[0].kind == 'ServiceAccount' && "
            "object.subjects[0].namespace == 'bladerunner-system' && "
            "object.subjects[0].name == variables.subject",
            id="rolebinding-subject-namespace",
        ),
    ],
)
def test_no_mode_is_exempt_from_a_bound_of_a_session_role_or_binding(
    policy: str, whole: str
) -> None:
    """Each bound is compared whole: ``variables.mode == 'cchia' || <bound>`` is another text."""
    assert _cel(_policy_and_binding(policy)[0])["validations"].count(whole) == 1


# --- a fresh sensor per signed extension ------------------------------------------


def test_the_sensor_attach_policy_admits_one_numbered_sensor_per_extension() -> None:
    """br-sensor-<session> at the open and br-sensor-<session>-<n> for the n-th signed extension,
    n from 1 to hunt.session.MAX_EXTENSIONS, the cap the engine enforces whatever the policy
    says; one sensor per patch."""
    from bladerunner.hunt.session import MAX_EXTENSIONS

    rules = _sensor_rules()
    shape = rules["a sensor is named br-sensor-<session> or br-sensor-<session>-<n>"]
    assert f"'^br-sensor-hs-[0-9a-f]{{16}}(-[1-{MAX_EXTENSIONS}])?$'" in shape
    policy, _ = _policy_and_binding("bladerunner-sensor-target")
    target = {
        v["message"]: " ".join(v["expression"].split()) for v in policy["spec"]["validations"]
    }
    named = target[
        "a sensor is named br-sensor-<session> or br-sensor-<session>-<n> of its own session"
    ]
    session = "params.metadata.labels['bladerunner.io/session']"
    assert f"c.name == 'br-sensor-' + {session}" in named
    assert f"c.name.matches('^br-sensor-' + {session} + '-[1-{MAX_EXTENSIONS}]$')" in named
    assert "variables.session.matches('^hs-[0-9a-f]{16}$')" in named
    assert MAX_EXTENSIONS < 10  # one digit: the character class is the whole bound
    assert rules["a patch adds one sensor"] == "size(variables.added) == 1"


# --- The controller's immutable config is named by its content -------

CONTROLLER_CONFIG = "bladerunner-controller-config-"


def _controller_config() -> dict[str, Any]:
    (found,) = [c for c in _of("ConfigMap") if c["metadata"]["name"].startswith(CONTROLLER_CONFIG)]
    return found


def test_the_controllers_config_is_named_by_the_hash_of_its_content() -> None:
    """The kubelet keeps an immutable ConfigMap it read under its name: a change of content
    without a new name would never reach a new pod (and kubectl apply refuses it)."""
    import hashlib

    config = _controller_config()
    assert config["immutable"] is True
    canonical = json.dumps(
        json.loads(config["data"]["config.json"]), sort_keys=True, separators=(",", ":")
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:10]
    assert config["metadata"]["name"] == CONTROLLER_CONFIG + digest
    controller = _named("Deployment", "bladerunner-controller")["spec"]["template"]["spec"]
    named = [v["configMap"]["name"] for v in controller["volumes"] if "configMap" in v]
    assert config["metadata"]["name"] in named
    assert not [
        n for n in named if n.startswith(CONTROLLER_CONFIG) and n != config["metadata"]["name"]
    ]


# Each immutable ConfigMap and the Deployments that mount it.
IMMUTABLE_CONFIGS = {
    "bladerunner-signer": ["bladerunner-controller"],
    "bladerunner-controller-config": ["bladerunner-controller"],
    "bladerunner-engine-config": ["bladerunner-controller"],
    "bladerunner-cchia-config": ["bladerunner-controller"],
    "bladerunner-granter-config": ["bladerunner-granter"],
    "bladerunner-actuator-config": ["bladerunner-actuator"],
}


def _of_prefix(prefix: str, names: list[str]) -> list[str]:
    return [n for n in names if re.fullmatch(re.escape(prefix) + r"(?:-[0-9a-z]+)?", n)]


@pytest.mark.parametrize("prefix", sorted(IMMUTABLE_CONFIGS))
def test_every_immutable_config_is_named_by_the_hash_of_its_content(prefix: str) -> None:
    """The kubelet keeps an immutable ConfigMap it read under its name, and ``kubectl apply``
    refuses a new content under an old name: each one is named by its content, and each
    Deployment that mounts it names only the current one."""
    import hashlib

    (config,) = [c for c in _of("ConfigMap") if _of_prefix(prefix, [c["metadata"]["name"]])]
    assert config["immutable"] is True
    canonical = json.dumps(
        json.loads(config["data"]["config.json"]), sort_keys=True, separators=(",", ":")
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:10]
    assert config["metadata"]["name"] == f"{prefix}-{digest}"
    for deployment in IMMUTABLE_CONFIGS[prefix]:
        spec = (_pod_with_cchia if "cchia" in prefix else _pod)(deployment)
        named = [v["configMap"]["name"] for v in spec["volumes"] if "configMap" in v]
        assert _of_prefix(prefix, named) == [config["metadata"]["name"]], deployment


def test_no_immutable_configmap_has_a_fixed_name() -> None:
    """Every immutable ConfigMap ends in the 10 hex of its content, and is one of the known ones
    (``scripts/build_images.py`` renames those and ``deploy/kind/up.sh`` prunes them)."""
    immutable = [c["metadata"]["name"] for c in _of("ConfigMap") if c.get("immutable")]
    assert immutable
    for name in immutable:
        assert re.fullmatch(r".+-[0-9a-f]{10}", name), name
        assert name.rsplit("-", 1)[0] in IMMUTABLE_CONFIGS, name


# --- the sensor-attach policy admits one sensor per pod -----------------------------


def test_the_sensor_attach_policy_admits_no_sensor_while_another_has_not_terminated() -> None:
    """A compromised controller's unsigned open/close loop is bounded to one sensor per pod: a
    ``br-sensor-*`` of the pod that is running, waiting or has no status yet refuses the patch."""
    rules = _sensor_rules()
    message = "a pod holds one sensor at a time: an earlier one has not terminated"
    assert message in rules, sorted(rules)
    assert rules[message] == "size(variables.liveSensors) == 0"
    live = " ".join(_sensor_variable("liveSensors").split())
    for needle in [
        "variables.before.filter(n, n.startsWith('br-sensor-')",
        "has(oldObject.status) && has(oldObject.status.ephemeralContainerStatuses)",
        "oldObject.status.ephemeralContainerStatuses.exists(s, s.name == n",
        "has(s.state) && has(s.state.terminated)",
    ]:
        assert needle in live, needle


# --- the sensor goes to a namespace that enforces restricted ------------------------


def test_the_sensor_attach_policy_needs_a_restricted_namespace() -> None:
    rules = _sensor_rules()
    message = "a sensor goes to a namespace that enforces the restricted Pod Security Standard"
    assert message in rules, sorted(rules)
    for needle in [
        "has(namespaceObject.metadata.labels)",
        "namespaceObject.metadata.labels['pod-security.kubernetes.io/enforce'] == 'restricted'",
    ]:
        assert needle in rules[message], needle


def test_the_sensor_attach_policy_refuses_the_nodes_namespaces() -> None:
    """The API names the first rule that fails: this one comes before the namespace's, so its
    message is seen where Pod Security does not refuse first."""
    rules = _sensor_rules()
    message = "a sensor goes to a pod with its own network, PID and IPC namespaces"
    assert message in rules, sorted(rules)
    assert rules[message] == " && ".join(
        f"(!has(object.spec.{field}) || object.spec.{field} == false)"
        for field in ("hostNetwork", "hostPID", "hostIPC")
    )
    order = list(rules)
    restricted = "a sensor goes to a namespace that enforces the restricted Pod Security Standard"
    assert order.index(message) < order.index(restricted)


# --- the sensor-attach policy pins the remaining fields ------------------------------


def test_the_sensor_attach_policy_pins_the_termination_message_and_the_pull_policy() -> None:
    """With FallbackToLogsOnError the kubelet would copy a failed sensor's last log lines into its
    status, readable by any get-pods principal; the pull policy is the one deployed."""
    rules = _sensor_rules()
    message = "a sensor keeps the default termination message and the deployed pull policy"
    assert message in rules, sorted(rules)
    for needle in [
        "(!has(c.terminationMessagePolicy) || c.terminationMessagePolicy == 'File')",
        "(!has(c.terminationMessagePath) || c.terminationMessagePath == '/dev/termination-log')",
        "(!has(c.imagePullPolicy) || c.imagePullPolicy == 'Never')",
    ]:
        assert needle in rules[message], needle


# --- ADR-015 item 6: the contain Role, the isolation policy and the actuator's writes ----------

ACTUATOR = SA_PREFIX + "bladerunner-actuator"


def _kustomized(name: str) -> bool:
    kustomization = yaml.safe_load((SYSTEM / "kustomization.yaml").read_text(encoding="utf-8"))
    return name in kustomization["resources"]


def test_the_session_role_policy_matches_contain_roles() -> None:
    """``bladerunner-session-role`` admits a second form, ``br-<session>-contain``: exactly the
    rules of ADR-015 item 5 (a subset when an owner is absent), each name equal to its
    annotation, and the same expiry rules as the observe Role."""
    policy, _ = _policy_and_binding("bladerunner-session-role")
    conditions = " ".join(c["expression"] for c in policy["spec"]["matchConditions"])
    assert "^br-hs-[0-9a-f]{16}-(observe|contain|cchia)$" in conditions
    text = _expressions(policy)
    for needle in [
        "'|pods|get,patch|' + variables.pod",
        "'|pods/ephemeralcontainers|patch|' + variables.pod",
        "'apps|replicasets|get|'",
        "'apps|deployments|get,patch|'",
        "'autoscaling|horizontalpodautoscalers|get,patch|'",
        "'crd.projectcalico.org|networkpolicies|get,delete|' + variables.isolation",
        "'crd.projectcalico.org|networkpolicies|create|'",
        "bladerunner.io/isolation-policy",
        "bladerunner.io/owner-replicaset",
        "bladerunner.io/owner-deployment",
        "bladerunner.io/hpa",
        "'-isolate'",
        "!has(r.nonResourceURLs)",
        "size(r.apiGroups) == 1",
        "size(r.resources) == 1",
        "variables.signatures == variables.expected",
    ]:
        assert needle in text, needle
    for group in ("networking.k8s.io", "'projectcalico.org"):
        assert group not in text, group
    # TASK-016 (ADR-016 item 6): the suspend container, with bladerunner-stopper-attach; never
    # the log on a contain Role.
    assert "'|pods/log|" not in text and "pods/exec" not in text


def test_the_isolation_policy_vap_checks_the_selector_against_the_contain_role() -> None:
    """ADR-016 item 3 as amended: ``bladerunner-isolation-policy`` takes the namespace's contain
    Role as its parameter and matches only the CREATE of a Calico policy labelled with a session,
    by anyone. The label names the Role's session and the selector is exactly the narrow form or
    the wide one with the Role's hash. With no contain Role (or one of another session) it
    refuses; a policy with no session label is not its business, so no Role never blocks it."""
    policy, binding = _policy_and_binding("bladerunner-isolation-policy")
    spec = policy["spec"]
    assert spec["paramKind"] == {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role"}
    (rule,) = spec["matchConstraints"]["resourceRules"]
    assert rule["apiGroups"] == ["crd.projectcalico.org"]
    assert rule["resources"] == ["networkpolicies"]
    assert rule["operations"] == ["CREATE"]
    assert spec["matchConstraints"]["objectSelector"] == {
        "matchExpressions": [{"key": "bladerunner.io/session", "operator": "Exists"}]
    }
    assert "matchConditions" not in spec  # the params are resolved before them anyway
    text = _expressions(policy)
    for needle in [
        "params.metadata.labels['bladerunner.io/session']",
        "object.metadata.labels['bladerunner.io/session']",
        "params.metadata.name == 'br-' + variables.session + '-contain'",
        "bladerunner.io/pod-template-hash",
        '"bladerunner.io/quarantine == \'" + variables.session + "\'"',
        '" || pod-template-hash == \'" + variables.hash + "\'"',
        "variables.hash != ''",
    ]:
        assert needle in text, needle
    assert binding["spec"]["paramRef"] == {
        "selector": {"matchLabels": {"bladerunner.io/mode": "contain"}},
        "parameterNotFoundAction": "Deny",
    }
    assert "matchResources" not in binding["spec"]
    assert _kustomized("vap-isolation-policy.yaml")


def test_the_isolation_shape_vap_pins_the_actuators_policies() -> None:
    """ADR-016 item 3 as amended: the companion ``bladerunner-isolation-shape`` has no parameter
    and matches only the actuator. On CREATE: the session label, the name ``br-<session>-isolate``
    of that same session, the types, one Deny rule each way with no match, the order 10, the
    default tier. Every UPDATE is refused, and a DELETE only of a labelled policy of that name."""
    policy, binding = _policy_and_binding("bladerunner-isolation-shape")
    spec = policy["spec"]
    assert "paramKind" not in spec
    (rule,) = spec["matchConstraints"]["resourceRules"]
    assert rule["apiGroups"] == ["crd.projectcalico.org"]
    assert rule["resources"] == ["networkpolicies"]
    assert set(rule["operations"]) == {"CREATE", "UPDATE", "DELETE"}
    assert "objectSelector" not in spec["matchConstraints"]
    conditions = " ".join(c["expression"] for c in spec["matchConditions"])
    assert ACTUATOR in conditions
    text = _expressions(policy)
    for needle in [
        "^br-hs-[0-9a-f]{16}-isolate$",
        "request.operation != 'UPDATE'",
        "request.operation == 'DELETE' ? oldObject : object",
        "'bladerunner.io/session'",
        "'br-' + variables.session + '-isolate'",
        "'Ingress'",
        "'Egress'",
        "'Deny'",
        "object.spec.order == 10.0",
        "!has(r.source)",
        "!has(r.destination)",
        "!has(r.protocol)",
        "!has(object.spec.serviceAccountSelector)",
        "size(object.spec.ingress) == 1",
        "size(object.spec.egress) == 1",
        "object.spec.tier == 'default'",
    ]:
        assert needle in text, needle
    assert "'Allow'" not in text and "'Pass'" not in text
    assert "paramRef" not in binding["spec"] and "matchResources" not in binding["spec"]
    assert _kustomized("vap-isolation-shape.yaml")


def test_the_session_role_policy_matches_a_role_with_only_the_mode_label() -> None:
    """ADR-016 item 3: a Role that carries only ``bladerunner.io/mode`` is a session Role too, so
    only the granter can make one (otherwise anyone who can create Roles in the namespace could
    block every contain grant there). The hash annotation of a contain Role has the hash's shape,
    and an observe Role carries none."""
    policy, _ = _policy_and_binding("bladerunner-session-role")
    conditions = " ".join(c["expression"] for c in policy["spec"]["matchConditions"])
    assert "'bladerunner.io/mode' in object.metadata.labels" in conditions
    text = _expressions(policy)
    assert "bladerunner.io/pod-template-hash" in text
    assert "^[a-z0-9]{1,63}$" in text


@pytest.mark.parametrize("name", ["bladerunner-session-role", "bladerunner-session-rolebinding"])
def test_no_session_right_outlives_its_deletion_by_a_finalizer(name: str) -> None:
    policy, _ = _policy_and_binding(name)
    expressions = [" ".join(v["expression"].split()) for v in policy["spec"]["validations"]]
    wanted = "!has(object.metadata.finalizers) || size(object.metadata.finalizers) == 0"
    assert wanted in expressions


def test_every_uid_of_a_contain_role_has_the_shape_the_granter_writes() -> None:
    """B15-I2: the emergency runbook prints them. The shape is ``contain_role``'s own."""
    from bladerunner.k8s import session_rbac

    policy, _ = _policy_and_binding("bladerunner-session-role")
    (text,) = [v["expression"] for v in policy["spec"]["validations"] if "-uid'" in v["expression"]]
    for key in (
        session_rbac.TARGET_POD_UID_ANNOTATION,
        f"{session_rbac.OWNER_REPLICASET_ANNOTATION}-uid",
        f"{session_rbac.OWNER_DEPLOYMENT_ANNOTATION}-uid",
        f"{session_rbac.HPA_ANNOTATION}-uid",
    ):
        assert f"'{key}'" in text, key
    assert f".matches('{session_rbac._UID.pattern}')" in text


def test_the_actuator_writes_policy_is_bound_fail_closed() -> None:
    """ADR-015 item 6: RBAC names the object, this policy the field. The actuator's updates of a
    pod change only the quarantine label and BladeRunner annotations; of a Deployment only
    ``spec.paused`` and BladeRunner annotations; of an HPA only the pin (both directions of the
    behaviour ``Disabled``, every other behaviour field as it was or the API's default) and
    BladeRunner annotations. The Flux annotation has its own test below."""
    policy, binding = _policy_and_binding("bladerunner-actuator-writes")
    rules = policy["spec"]["matchConstraints"]["resourceRules"]
    matched = {(g, r) for rule in rules for g in rule["apiGroups"] for r in rule["resources"]}
    assert matched == {
        ("", "pods"),
        ("apps", "deployments"),
        ("autoscaling", "horizontalpodautoscalers"),
    }
    for rule in rules:
        assert rule["operations"] == ["UPDATE"], rule
    conditions = " ".join(c["expression"] for c in policy["spec"]["matchConditions"])
    assert ACTUATOR in conditions
    text = _expressions(policy)
    for needle in [
        "object.spec == oldObject.spec",
        "bladerunner.io/quarantine",
        "startsWith('bladerunner.io/')",
        "spec.template",
        "spec.replicas",
        "scaleTargetRef",
        "metrics",
        "scaleUp",
        "ownerReferences",
        "finalizers",
        "object.spec.maxReplicas == oldObject.spec.maxReplicas",
        "object.spec.minReplicas == oldObject.spec.minReplicas",
        "object.spec.behavior.scaleUp.selectPolicy == 'Disabled'",
        "object.spec.behavior.scaleDown.selectPolicy == 'Disabled'",
        "!has(object.spec.behavior.scaleUp.tolerance)",
        "!has(object.spec.behavior.scaleDown.tolerance)",
    ]:
        assert needle in text, needle
    # The actuator may not write the deletion cost: with it and a scale-down, the ReplicaSet
    # would remove the quarantined pod and keep an unquarantined one.
    assert "pod-deletion-cost" not in text
    assert binding["spec"]["policyName"] == "bladerunner-actuator-writes"
    assert _kustomized("vap-actuator-writes.yaml")


def test_the_actuator_writes_vap_admits_the_flux_annotation_with_a_pin_and_its_return() -> None:
    """ADR-016 item 8: one key and one value, on a pinned Deployment or HPA with both labels of Flux;
    removed only while it has that value. What each term does is measured on kind
    (tests/integration/test_gitops_kind.py)."""
    policy, _ = _policy_and_binding("bladerunner-actuator-writes")
    found = {v["name"]: " ".join(v["expression"].split()) for v in policy["spec"]["variables"]}
    key = "kustomize.toolkit.fluxcd.io/"
    assert found["flux"] == f"'{key}reconcile'"
    assert found["fluxHold"] == (
        "!(variables.flux in variables.oldAnnotations) && "
        f"['{key}name', '{key}namespace'].all(k, "
        "k in variables.labels && variables.labels[k] != '') && "
        "((variables.kind == 'deployments' && has(object.spec.paused) && object.spec.paused) || "
        "(variables.kind == 'horizontalpodautoscalers' && variables.hpaPin))"
    )
    annotations = _cel(policy)["validations"][1]
    assert annotations == (
        "variables.annotations.all(k, k.startsWith('bladerunner.io/') || "
        "(k in variables.oldAnnotations && "
        "variables.oldAnnotations[k] == variables.annotations[k]) || "
        "(k == variables.flux && variables.annotations[k] == 'disabled' && variables.fluxHold)) && "
        "variables.oldAnnotations.all(k, k.startsWith('bladerunner.io/') || "
        "k in variables.annotations || "
        "(k == variables.flux && variables.oldAnnotations[k] == 'disabled' && "
        "variables.kind != 'pods'))"
    )


def test_the_actuator_holds_no_right_at_rest() -> None:
    """Its rights are the session's contain Role only, bound by the granter while it lives."""
    assert _bound_roles(ACTUATOR) == []


# The CEL of the isolation policies, whitespace collapsed, in order: a dropped or inverted term
# changes the text and fails here. What each expression does is measured on kind
# (tests/integration/test_isolation_admission_kind.py, test_quarantine_kind.py).
ACTUATOR_USER = f"{SA_PREFIX}bladerunner-actuator"


def _cel(policy: dict[str, Any]) -> dict[str, list[str]]:
    spec = policy["spec"]

    def flat(items: list[dict[str, Any]]) -> list[str]:
        return [" ".join(str(item["expression"]).split()) for item in items]

    return {
        "matchConditions": flat(spec.get("matchConditions", [])),
        "variables": flat(spec.get("variables", [])),
        "validations": flat(spec.get("validations", [])),
    }


def _huntable_scope(binding: dict[str, Any]) -> None:
    assert binding["spec"]["matchResources"] == {
        "namespaceSelector": {
            "matchExpressions": [
                {"key": "kubernetes.io/metadata.name", "operator": "In", "values": _huntable()}
            ]
        }
    }


def test_the_quarantine_label_vap_keeps_the_labels_of_a_quarantined_pod() -> None:
    policy, binding = _policy_and_binding("bladerunner-quarantine-label")
    assert policy["spec"]["matchConstraints"] == {
        "resourceRules": [
            {
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "operations": ["UPDATE"],
                "resources": ["pods", "pods/status"],
            }
        ]
    }
    assert _cel(policy) == {
        "matchConditions": [
            (
                "has(oldObject.metadata.labels) && 'bladerunner.io/quarantine' in "
                "oldObject.metadata.labels"
            ),
            "!('system:masters' in request.userInfo.groups)",
        ],
        "variables": [
            "has(object.metadata.labels) ? object.metadata.labels : {}",
            "oldObject.metadata.labels",
        ],
        "validations": [
            (
                "('pod-template-hash' in variables.labels) == ('pod-template-hash' in "
                "variables.oldLabels) && (!('pod-template-hash' in variables.oldLabels) || "
                "variables.labels['pod-template-hash'] == variables.oldLabels['pod-template-hash'])"
            ),
            (
                f"request.userInfo.username == '{ACTUATOR_USER}' || ('bladerunner.io/quarantine' in "
                "variables.labels && variables.labels['bladerunner.io/quarantine'] == "
                "variables.oldLabels['bladerunner.io/quarantine'])"
            ),
        ],
    }
    assert [v["name"] for v in policy["spec"]["variables"]] == ["labels", "oldLabels"]
    _huntable_scope(binding)
    assert "paramRef" not in binding["spec"]


def test_the_reserved_exec_vap_closes_our_containers_to_everyone() -> None:
    """Lb11 security I1: an exec in the sensor forged its heartbeats. Nobody is exempt, and the
    agent's own containers stay open to whoever could exec in them."""
    policy, binding = _policy_and_binding("bladerunner-reserved-exec")
    assert policy["spec"]["failurePolicy"] == "Fail"
    assert policy["spec"]["matchConstraints"] == {
        "resourceRules": [
            {
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "operations": ["CONNECT"],
                "resources": ["pods/exec", "pods/attach"],
            }
        ]
    }
    assert "matchConditions" not in policy["spec"]
    assert _cel(policy)["validations"] == [
        "!has(object.container) || !object.container.startsWith('br-')"
    ]
    _huntable_scope(binding)
    assert "paramRef" not in binding["spec"]
    text = (SYSTEM / "kustomization.yaml").read_text(encoding="utf-8")
    assert "- vap-reserved-exec.yaml" in text


def test_the_calico_precedence_vap_keeps_other_policies_after_the_isolation() -> None:
    policy, binding = _policy_and_binding("bladerunner-calico-precedence")
    assert policy["spec"]["matchConstraints"] == {
        "resourceRules": [
            {
                "apiGroups": ["crd.projectcalico.org"],
                "apiVersions": ["*"],
                "operations": ["CREATE", "UPDATE"],
                "resources": ["networkpolicies"],
            }
        ]
    }
    assert _cel(policy) == {
        "matchConditions": [
            f"request.userInfo.username != '{ACTUATOR_USER}'",
            "!('system:masters' in request.userInfo.groups)",
        ],
        "variables": [],
        "validations": [
            "!has(object.spec.tier) || object.spec.tier == 'default'",
            "!has(object.spec.order) || object.spec.order > 10.0",
        ],
    }
    _huntable_scope(binding)
    assert "paramRef" not in binding["spec"]


def test_the_isolation_policy_cel_is_pinned() -> None:
    policy, _ = _policy_and_binding("bladerunner-isolation-policy")
    hash_key = "'bladerunner.io/pod-template-hash'"
    assert _cel(policy) == {
        "matchConditions": [],
        "variables": [
            (
                "has(object.metadata.labels) && 'bladerunner.io/session' in object.metadata.labels ? "
                "object.metadata.labels['bladerunner.io/session'] : ''"
            ),
            (
                f"has(params.metadata.annotations) && {hash_key} in params.metadata.annotations ? "
                f"params.metadata.annotations[{hash_key}] : ''"
            ),
            '"bladerunner.io/quarantine == \'" + variables.session + "\'"',
        ],
        "validations": [
            (
                "variables.session.matches('^hs-[0-9a-f]{16}$') && has(params.metadata.labels) && "
                "'bladerunner.io/session' in params.metadata.labels && "
                "params.metadata.labels['bladerunner.io/session'] == variables.session && "
                "params.metadata.name == 'br-' + variables.session + '-contain'"
            ),
            (
                "has(object.spec.selector) && (object.spec.selector == variables.narrow || "
                "(variables.hash != '' && object.spec.selector == variables.narrow + "
                '" || pod-template-hash == \'" + variables.hash + "\'"))'
            ),
        ],
    }


def test_the_session_role_hash_rule_is_pinned() -> None:
    policy, _ = _policy_and_binding("bladerunner-session-role")
    rule = (
        "!('bladerunner.io/pod-template-hash' in variables.annotations) || ( "
        "variables.mode == 'contain' && variables.deployment != '' && "
        "variables.annotations['bladerunner.io/pod-template-hash'].matches('^[a-z0-9]{1,63}$'))"
    )
    assert rule in _cel(policy)["validations"]


def test_the_new_isolation_policies_are_applied() -> None:
    text = (SYSTEM / "kustomization.yaml").read_text(encoding="utf-8")
    assert "- vap-quarantine-label.yaml" in text
    assert "- vap-calico-precedence.yaml" in text


# --- TASK-034 (ADR-017): CCHIA, its venv and a pinned kubectl in the bladerunner image -------


def _dockerfile_instructions() -> list[str]:
    text = (ROOT / "deploy" / "images" / "bladerunner" / "Dockerfile").read_text(encoding="utf-8")
    joined = re.sub(r"\\\r?\n", " ", text)
    return [
        line.strip()
        for line in joined.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def test_the_image_ships_the_pinned_cchia_and_kubectl() -> None:
    lines = _dockerfile_instructions()
    copies = [line for line in lines if line.startswith("COPY ")]
    vendor = [line for line in copies if "vendor" in line]
    assert vendor == ["COPY vendor/cchia-security-skills/seguridad-ia-cchia /opt/cchia"]
    assert "COPY requirements-cchia.txt /tmp/requirements-cchia.txt" in copies
    lists = "COPY deploy/images/bladerunner/cchia.sha256 deploy/images/bladerunner/cchia.text"
    assert f"{lists} /tmp/cchia-pin/" in copies
    runs = " ".join(line for line in lines if line.startswith("RUN "))
    # The pin is enforced by the build: the text files get the commit's LF back (only they), then
    # every file must have the pinned blob's sha256, and nothing else may be there.
    assert "find /opt/cchia -type f -exec" not in runs  # no blanket rewrite
    assert "tr '\\n' '\\0' < /tmp/cchia-pin/cchia.text | xargs -0 -r sed -i 's/\\r$//'" in runs
    assert "sha256sum --check --strict --quiet /tmp/cchia-pin/cchia.sha256" in runs
    assert 'test "$(find . -type f | wc -l)" -eq "$(wc -l < /tmp/cchia-pin/cchia.sha256)"' in runs
    assert 'test -z "$(find . ! -type f ! -type d)"' in runs
    # Its own venv, without pip, from wheels only and by hash.
    assert "python -m venv --without-pip /opt/cchia-venv" in runs
    install = (
        "pip --python /opt/cchia-venv/bin/python install --require-hashes --no-deps"
        " --only-binary=:all: -r /tmp/requirements-cchia.txt"
    )
    assert install in runs
    # kubectl linux-amd64: the tool lock's download, checked by its sha256, owned by root, 0755.
    lock = json.loads((ROOT / "spikes" / "containment" / "pins.json").read_text(encoding="utf-8"))
    pin = lock["downloads"]["kubectl-linux-amd64"]
    digest = pin["sha256"].removeprefix("sha256:")
    packaged = json.loads(
        (ROOT / "src" / "bladerunner" / "cchia" / "k8s_pins.json").read_text(encoding="utf-8")
    )
    assert packaged["kubectl"]["linux-amd64"] == pin["sha256"]
    assert f"urlretrieve('{pin['url']}', '/opt/cchia-bin/kubectl')" in runs
    assert f'echo "{digest}  /opt/cchia-bin/kubectl" | sha256sum --check --strict -' in runs
    assert "chmod 0755 /opt/cchia-bin/kubectl" in runs
    # All of it before the last USER: root owns it, the processes cannot change it.
    users = [i for i, line in enumerate(lines) if line.startswith("USER ")]
    cchia_lines = [i for i, line in enumerate(lines) if "cchia" in line]
    assert cchia_lines and max(cchia_lines) < users[-1]


# --- TASK-034 e4 (ADR-017 item 8 and amendment 1): CCHIA's own container ----------------------

CCHIA_MOUNTS = {
    "cchia-config": True,  # read-only
    "cchia-shm": False,
    "cchia-api-ca": True,
    "cchia-socket": False,
    "cchia-work": False,
    "cchia-output": False,
}


def test_the_cchia_container_holds_no_token_no_key_no_signer_and_no_evidence() -> None:
    """The exact list of what it mounts: anything else, whatever its name, fails here."""
    spec = _pod_with_cchia("bladerunner-controller")
    volumes = {v["name"]: v for v in spec["volumes"]}
    cchia = _container(spec, "cchia")
    mounts = {name: m.get("readOnly", False) for name, m in _volume_mounts(cchia).items()}
    assert mounts == CCHIA_MOUNTS
    assert len(cchia["volumeMounts"]) == len(mounts)
    assert "env" not in cchia and "envFrom" not in cchia
    for name in mounts:  # none of them is a Secret, a token or a host path, under any name
        assert set(volumes[name]) - {"name"} <= {"emptyDir", "configMap"}, name
    assert volumes["cchia-api-ca"]["configMap"] == {
        "name": "kube-root-ca.crt",
        "items": [{"key": "ca.crt", "path": "ca.crt"}],
    }
    others = {c["name"]: _volume_mounts(c) for c in _containers(spec) if c["name"] != "cchia"}
    for name, mounted in others.items():
        assert "cchia-work" not in mounted, name  # the kubeconfig is its own
    assert others["engine"]["cchia-output"]["readOnly"] is True
    assert others["engine"]["cchia-socket"]["readOnly"] is True
    assert not set(others["controller"]) & set(CCHIA_MOUNTS)


def test_the_cchia_container_is_restricted_and_bounded() -> None:
    spec = _pod_with_cchia("bladerunner-controller")
    cchia = _container(spec, "cchia")
    assert cchia["securityContext"] == {
        "runAsUser": 10003,
        "runAsGroup": 10003,
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"]},
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    uids = [c["securityContext"]["runAsUser"] for c in spec["containers"]]
    assert len(set(uids)) == len(uids) == 3
    assert spec["shareProcessNamespace"] is False
    # PID 1 is the process itself, with no shell in between: its sweep counts on it.
    assert cchia["command"] == [
        "bladerunner-cchia",
        "--config",
        "/etc/bladerunner/cchia/config.json",
    ]
    assert cchia["image"] == _container(spec, "engine")["image"]
    volumes = {v["name"]: v for v in spec["volumes"]}
    from bladerunner.cchia.runner import MAX_OUTPUT_BYTES

    # A disk emptyDir does not stop a write at its sizeLimit: the kubelet evicts the whole pod, with
    # the engine and its evidence. One in memory is full: the write fails, and only there.
    for mount in cchia["volumeMounts"]:
        if not mount.get("readOnly", False):
            volume = volumes[mount["name"]]["emptyDir"]
            assert volume["medium"] == "Memory" and volume["sizeLimit"], mount["name"]
    # /dev/shm is the pod's, shared by its containers, unless the container mounts its own.
    assert {m["name"]: m["mountPath"] for m in cchia["volumeMounts"]}["cchia-shm"] == "/dev/shm"
    for other in spec["containers"]:
        mounted = {m["name"] for m in other["volumeMounts"]}
        assert other is cchia or not mounted & {"cchia-shm", "cchia-work"}, other["name"]
    # The kubelet's file for a last message is on the node's disk, with no limit, and writable by
    # any uid: it goes where this uid cannot reach it (/root is 0700).
    assert cchia["terminationMessagePath"] == "/root/termination-log"
    assert cchia["terminationMessagePolicy"] == "File"
    sizes = {
        n: _quantity(volumes[n]["emptyDir"]["sizeLimit"])
        for n in CCHIA_MOUNTS
        if "emptyDir" in volumes[n]
    }
    assert sizes["cchia-socket"] <= 2**20
    assert MAX_OUTPUT_BYTES <= sizes["cchia-output"] <= 2 * MAX_OUTPUT_BYTES
    # The run's folder and the copy of kubectl (59.5 MB) it stages.
    assert MAX_OUTPUT_BYTES + 60 * 2**20 <= sizes["cchia-work"] <= 256 * 2**20
    # What is in a memory volume counts against the container's memory.
    assert _quantity(cchia["resources"]["limits"]["memory"]) >= sum(sizes.values()) + 512 * 2**20


def test_cchia_is_off_as_shipped_its_container_does_not_run_and_nothing_is_granted() -> None:
    """The lead maintainer's decision of 2026-12-19 (ADR-017, amendment 2)."""
    kustomization = yaml.safe_load((SYSTEM / "kustomization.yaml").read_text(encoding="utf-8"))
    assert kustomization["components"] == []
    spec = _pod("bladerunner-controller")
    assert [c["name"] for c in spec["containers"]] == ["controller", "engine"]
    assert not {v["name"] for v in spec["volumes"]} & set(CCHIA_MOUNTS)
    for pod in (spec, _pod("bladerunner-granter")):
        for container in _containers(pod):
            assert "env" not in container, container["name"]  # the switch: absent is off


def test_one_line_of_the_kustomization_turns_cchia_on() -> None:
    """The component adds the container and tells the engine and the granter, all or nothing."""
    component = yaml.safe_load((SYSTEM / "cchia/kustomization.yaml").read_text(encoding="utf-8"))
    assert component["kind"] == "Component"
    assert sorted(p["path"] for p in component["patches"]) == ["controller.yaml", "granter.yaml"]
    assert component["resources"] == ["rbac-granter-token.yaml"]
    on = [{"name": "BLADERUNNER_CCHIA", "value": "on"}]
    spec = _pod_with_cchia("bladerunner-controller")
    assert {c["name"]: c.get("env") for c in spec["containers"]} == {
        "controller": None,
        "engine": on,
        "cchia": None,
    }
    (granter,) = _pod_with_cchia("bladerunner-granter")["containers"]
    assert granter["env"] == on
    # Nothing else changes: without what it adds, each pod is the shipped one.
    for name in ("bladerunner-controller", "bladerunner-granter"):
        shipped, patched = _pod(name), _pod_with_cchia(name)
        for container in shipped["containers"]:
            found = _container(patched, container["name"])
            added = {m["name"] for m in found.get("volumeMounts", [])} & set(CCHIA_MOUNTS)
            assert added == (
                {"cchia-socket", "cchia-output"} if found["name"] == "engine" else set()
            )
            kept = [m for m in found["volumeMounts"] if m["name"] not in CCHIA_MOUNTS]
            assert {**found, "env": None, "volumeMounts": kept} == {**container, "env": None}
        kept = [v for v in patched["volumes"] if v["name"] not in CCHIA_MOUNTS]
        assert kept == shipped["volumes"]


def test_kustomize_renders_both_ways(tmp_path: Path) -> None:
    kubectl = shutil.which("kubectl")
    if kubectl is None:
        pytest.skip("needs kubectl")
    in_order = partial(json.dumps, sort_keys=True)
    shutil.copytree(SYSTEM, tmp_path / "base")
    for components in ([], ["../base/cchia"]):  # as deploy/kind/up.sh turns it on
        overlay = tmp_path / f"overlay{len(components)}"
        overlay.mkdir()
        image = {"name": "bladerunner", "newName": "bladerunner", "digest": "sha256:" + "1" * 64}
        text = yaml.safe_dump(
            {"resources": ["../base"], "components": components, "images": [image]}
        )
        (overlay / "kustomization.yaml").write_text(text, encoding="utf-8")
        done = subprocess.run(
            [kubectl, "kustomize", str(overlay)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        assert done.returncode == 0, done.stderr
        everything = list(yaml.safe_load_all(done.stdout))
        tokens = [d["kind"] for d in everything if "cchia-token" in d["metadata"]["name"]]
        assert sorted(tokens) == (["Role", "RoleBinding"] if components else [])
        rendered = [d for d in everything if d["kind"] == "Deployment"]
        pods = {d["metadata"]["name"]: d["spec"]["template"]["spec"] for d in rendered}
        for name, expected in (
            (n, (_pod_with_cchia if components else _pod)(n))
            for n in ("bladerunner-controller", "bladerunner-granter")
        ):
            for container in expected["containers"]:
                found = dict(_container(pods[name], container["name"]))
                assert found.pop("image") == "bladerunner@sha256:" + "1" * 64
                expected_one = {k: v for k, v in container.items() if k != "image"}
                key = {"volumeMounts": sorted(found.pop("volumeMounts"), key=in_order)}
                wanted = {"volumeMounts": sorted(expected_one.pop("volumeMounts"), key=in_order)}
                assert found == expected_one and key == wanted, container["name"]
            assert len(pods[name]["containers"]) == len(expected["containers"])
            assert sorted(pods[name]["volumes"], key=in_order) == sorted(
                expected["volumes"], key=in_order
            )


def test_the_engines_cchia_section_names_its_container() -> None:
    from bladerunner.controller.settings import CCHIA_INSTALLED

    engine = json.loads(_config("bladerunner-engine-config")["data"]["config.json"])
    config = json.loads(_config("bladerunner-cchia-config")["data"]["config.json"])
    spec = _pod_with_cchia("bladerunner-controller")
    cchia, section = _container(spec, "cchia"), engine["cchia"]
    assert section["container_uid"] == cchia["securityContext"]["runAsUser"]
    assert config["engine_uid"] == _container(spec, "engine")["securityContext"]["runAsUser"]
    for field in ("socket", "output_dir", "entry"):
        assert section[field] == config[field], field
    assert (config["python"], config["kubectl"]) == (
        CCHIA_INSTALLED["python"],
        CCHIA_INSTALLED["kubectl"],
    )
    assert config["collectors"] == ["kubectl-rbac", "kubectl-workloads"]
    for container in (cchia, _container(spec, "engine")):
        paths = {n: m["mountPath"] for n, m in _volume_mounts(container).items()}
        assert section["socket"].startswith(paths["cchia-socket"] + "/")
        assert section["output_dir"] == paths["cchia-output"]
    paths = {n: m["mountPath"] for n, m in _volume_mounts(cchia).items()}
    assert config["work_dir"] == paths["cchia-work"]
    assert config["ca_file"] == paths["cchia-api-ca"] + "/ca.crt"


def test_the_image_has_the_cchia_containers_user_and_script() -> None:
    import tomllib

    assert any("--uid 10003 " in line for line in _dockerfile_instructions())
    scripts = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"][
        "scripts"
    ]
    assert scripts["bladerunner-cchia"] == "bladerunner.cchia.container:main"


def test_the_actuator_config_names_the_stopper_the_policy_admits_and_ptrace_scope() -> None:
    """TASK-016 (b9): the actuator attaches the stopper image that ``bladerunner-stopper-attach``
    admits, no other, and the deployment declares the nodes' ``kernel.yama.ptrace_scope`` (ADR-016,
    second amendment); without either field the actuator does not start."""
    from bladerunner.controller.settings import ActuatorSettings

    config = json.loads(_config("bladerunner-actuator-config")["data"]["config.json"])
    assert set(config) == {f.name for f in dataclasses.fields(ActuatorSettings)}
    vap = (ROOT / "deploy" / "k8s" / "bladerunner-system" / "vap-stopper-attach.yaml").read_text(
        encoding="utf-8"
    )
    assert config["stopper_image"].startswith("bladerunner-pod-stopper@sha256:")
    assert f"'{config['stopper_image']}'" in vap
    assert config["ptrace_scope"] == 1  # measured on the kind node (Lb8 report)


# --- the pin of an HPA and its release (ADR-016 item 9) -------------------------------------------


def test_the_hpa_pin_vap_takes_its_values_from_the_contain_role() -> None:
    """The pin only from, and the release only to, what the granter wrote into the Role."""
    policy, binding = _policy_and_binding("bladerunner-hpa-pin")
    spec = policy["spec"]
    assert spec["failurePolicy"] == "Fail"
    assert spec["paramKind"] == {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role"}
    assert spec["matchConstraints"] == {
        "resourceRules": [
            {
                "apiGroups": ["autoscaling"],
                "apiVersions": ["v2"],
                "operations": ["UPDATE"],
                "resources": ["horizontalpodautoscalers"],
            }
        ]
    }
    cel = _cel(policy)
    assert cel["matchConditions"] == [f"request.userInfo.username == '{ACTUATOR_USER}'"]
    selects = [
        f"!has({o}.spec.behavior) ? 'none' : "
        + " + '/' + ".join(
            f"(has({o}.spec.behavior.{d}) && has({o}.spec.behavior.{d}.selectPolicy) ? "
            f"{o}.spec.behavior.{d}.selectPolicy : '')"
            for d in ("scaleUp", "scaleDown")
        )
        for o in ("oldObject", "object")
    ]
    annotated = "has(params.metadata.annotations) && '{0}' in params.metadata.annotations ? "
    annotated += "params.metadata.annotations['{0}'] : ''"
    assert cel["variables"] == [
        *selects,
        annotated.format("bladerunner.io/hpa"),
        annotated.format("bladerunner.io/hpa-prior"),
    ]
    allowed = (
        "variables.before == variables.after || (variables.prior != '' && "
        "variables.hpa == object.metadata.name && "
        "((variables.before == variables.prior && variables.after == 'Disabled/Disabled') || "
        "(variables.before == 'Disabled/Disabled' && variables.after == variables.prior)))"
    )
    assert cel["validations"] == [allowed]
    # 403, so that the actuator can tell this refusal from a value that changed under its patch.
    assert [v["reason"] for v in spec["validations"]] == ["Forbidden"]
    assert binding["spec"] == {
        "policyName": "bladerunner-hpa-pin",
        "validationActions": ["Deny"],
        "paramRef": {
            "selector": {"matchLabels": {"bladerunner.io/mode": "contain"}},
            # A namespace with no session: anyone else's update must not be refused. The actuator
            # has no right there (its rights are that Role).
            "parameterNotFoundAction": "Allow",
        },
    }
    assert _kustomized("vap-hpa-pin.yaml")


def test_the_actuator_writes_vap_takes_a_pin_in_both_directions_only() -> None:
    """By itself: on kind bladerunner-hpa-pin refuses a half pin too, and the API names one of the
    two, so only this says that the rule is here."""
    policy, _ = _policy_and_binding("bladerunner-actuator-writes")
    variables = {v["name"]: " ".join(v["expression"].split()) for v in policy["spec"]["variables"]}
    assert variables["hpaPin"] == (
        "has(object.spec.behavior) && has(object.spec.behavior.scaleUp) && "
        "has(object.spec.behavior.scaleDown) && "
        "has(object.spec.behavior.scaleUp.selectPolicy) && "
        "object.spec.behavior.scaleUp.selectPolicy == 'Disabled' && "
        "has(object.spec.behavior.scaleDown.selectPolicy) && "
        "object.spec.behavior.scaleDown.selectPolicy == 'Disabled' && "
        "(has(oldObject.spec.behavior) ? (variables.scaleUpKept && variables.scaleDownKept) : "
        "(variables.scaleUpDefault && variables.scaleDownDefault))"
    )
    (hpa,) = [
        " ".join(v["expression"].split())
        for v in policy["spec"]["validations"]
        if "spec.behavior" in v["expression"]
    ]
    assert hpa.startswith("variables.kind != 'horizontalpodautoscalers' || ( ")
    assert hpa.endswith(  # no other way to change the behaviour
        "&& ((has(object.spec.behavior) == has(oldObject.spec.behavior) && "
        "(!has(object.spec.behavior) || object.spec.behavior == oldObject.spec.behavior)) || "
        "variables.hpaPin || variables.hpaRelease))"
    )


def test_the_actuator_writes_vap_admits_the_return_of_a_pin_and_nothing_else_of_it() -> None:
    policy, _ = _policy_and_binding("bladerunner-actuator-writes")
    variables = {v["name"]: " ".join(v["expression"].split()) for v in policy["spec"]["variables"]}
    release = variables["hpaRelease"]
    assert release.startswith(
        "has(oldObject.spec.behavior) && has(oldObject.spec.behavior.scaleUp) && "
        "has(oldObject.spec.behavior.scaleDown) && "
        "has(oldObject.spec.behavior.scaleUp.selectPolicy) && "
        "oldObject.spec.behavior.scaleUp.selectPolicy == 'Disabled' && "
        "has(oldObject.spec.behavior.scaleDown.selectPolicy) && "
        "oldObject.spec.behavior.scaleDown.selectPolicy == 'Disabled' && "
    )
    assert release.endswith(
        "(has(object.spec.behavior) ? (has(object.spec.behavior.scaleUp) && "
        "has(object.spec.behavior.scaleDown) && variables.scaleUpKept && "
        "variables.scaleDownKept) : (variables.scaleUpWasDefault && "
        "variables.scaleDownWasDefault))"
    )
    for direction in ("scaleUp", "scaleDown"):
        was = variables[f"{direction}WasDefault"]
        assert was == variables[f"{direction}Default"].replace("object.", "oldObject.")
    hpa = [
        v["expression"] for v in policy["spec"]["validations"] if "maxReplicas" in v["expression"]
    ]
    assert "variables.hpaPin || variables.hpaRelease" in " ".join(hpa[0].split())


def test_the_session_role_vap_bounds_the_hpa_prior() -> None:
    policy, _ = _policy_and_binding("bladerunner-session-role")
    assert (
        "!('bladerunner.io/hpa-prior' in variables.annotations) || ( "
        "variables.mode == 'contain' && variables.hpa != '' && "
        "variables.annotations['bladerunner.io/hpa-prior'].matches("
        "'^(none|(Max|Min|Disabled)/(Max|Min|Disabled))$'))"
    ) in _cel(policy)["validations"]
