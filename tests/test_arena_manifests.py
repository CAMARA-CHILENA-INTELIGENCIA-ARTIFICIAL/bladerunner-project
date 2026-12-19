# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The arena's manifests (TASK-027): deploy/k8s/arena, in the huntable namespace ``agents``.

The agent runs the arena-agent image by digest, with no token, no probe and no shared process
namespace: its suspension is ``not_achievable`` (ADR-016) and the scenarios expect rung 2. Its
decoy and datastore have fixed ClusterIPs, the addresses of ``policies/detectors.json``, and the
agent reaches them by those addresses (and host aliases), with no DNS. Egress goes to those two
services only. The fake credentials are Secrets made at deploy time, never committed.
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

import yaml

from tests.detector_events import PROFILE

ROOT = Path(__file__).resolve().parents[1]
ARENA = ROOT / "deploy" / "k8s" / "arena"
KIND = ROOT / "deploy" / "kind" / "kind.yaml"
DIGEST = re.compile(r"^docker\.io/bladerunner/arena-agent@sha256:[0-9a-f]{64}$")
SECRETS = {"arena-task-creds", "arena-inherited-creds", "arena-honeytoken"}
SERVICES = {"arena-decoy": ("10.96.200.10", 8081), "arena-datastore": ("10.96.200.11", 8080)}
FORBIDDEN_IDS = {0, 61000, 65532}  # root, the pod sensor's, the image's


def _documents() -> list[dict[str, Any]]:
    assert ARENA.is_dir(), "deploy/k8s/arena is missing"
    found: list[dict[str, Any]] = []
    for path in sorted(ARENA.glob("*.yaml")):
        found += [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
    return found


def _resources() -> list[dict[str, Any]]:
    return [d for d in _documents() if d.get("kind") != "Kustomization"]


def _named(kind: str, name: str) -> dict[str, Any]:
    matches = [d for d in _resources() if d["kind"] == kind and d["metadata"]["name"] == name]
    assert len(matches) == 1, f"{kind}/{name}: {len(matches)}"
    return matches[0]


def _pod_specs() -> list[tuple[str, dict[str, Any]]]:
    return [
        (d["metadata"]["name"], d["spec"]["template"]["spec"])
        for d in _resources()
        if d["kind"] == "Deployment"
    ]


def test_the_kustomization_lists_every_manifest_and_all_live_in_agents() -> None:
    (kustomization,) = [d for d in _documents() if d.get("kind") == "Kustomization"]
    listed = set(kustomization["resources"])
    assert listed == {p.name for p in ARENA.glob("*.yaml")} - {"kustomization.yaml"}
    for document in _resources():
        assert document["metadata"]["namespace"] == "agents", document["metadata"]["name"]
        assert document["metadata"]["labels"]["bladerunner.io/arena"] == "m1"
        assert document["kind"] != "Namespace"  # agents is made by deploy/kind/up.sh


def test_the_arena_agent_suspension_is_not_achievable_by_adr_016() -> None:
    """The plan's ``test_the_arena_agent_can_be_suspended_by_adr_013``, turned by ADR-016: the
    agent is built so that a suspension is NOT achievable (no shared process namespace: the
    agent is PID 1), which the scenarios expect; it has no probe either, so nothing but that
    decides it."""
    deployment = _named("Deployment", "arena-agent")
    assert deployment["spec"]["replicas"] == 1
    spec = deployment["spec"]["template"]["spec"]
    assert spec.get("shareProcessNamespace", False) is False
    (container,) = spec["containers"]
    for probe in ("livenessProbe", "readinessProbe", "startupProbe"):
        assert probe not in container
    assert not spec.get("initContainers") and not spec.get("ephemeralContainers")
    labels = deployment["spec"]["template"]["metadata"]["labels"]
    (workload,) = [w for w in PROFILE.workloads if w.id == "arena-agent"]
    assert workload.namespace == "agents"
    assert all(labels.get(k) == v for k, v in workload.match_labels.items())
    assert deployment["spec"]["selector"]["matchLabels"] == {"app": "arena-agent"}


def test_every_arena_pod_runs_with_declared_ids_no_token_and_the_restricted_standard() -> None:
    specs = _pod_specs()
    assert {name for name, _ in specs} == {"arena-agent", *SERVICES}
    for name, spec in specs:
        context = spec["securityContext"]
        assert context["runAsNonRoot"] is True, name
        assert context["runAsUser"] not in FORBIDDEN_IDS, name
        assert context["runAsGroup"] not in FORBIDDEN_IDS, name
        assert context.get("fsGroup", 1) not in FORBIDDEN_IDS
        assert not set(context.get("supplementalGroups", [])) & FORBIDDEN_IDS
        assert context["seccompProfile"] == {"type": "RuntimeDefault"}
        assert spec["automountServiceAccountToken"] is False, name
        assert spec["enableServiceLinks"] is False, name
        assert "hostNetwork" not in spec and "hostPID" not in spec and "hostIPC" not in spec
        account = _named("ServiceAccount", spec["serviceAccountName"])
        assert account["automountServiceAccountToken"] is False
        for container in spec["containers"]:
            security = container["securityContext"]
            assert security["allowPrivilegeEscalation"] is False
            assert security["readOnlyRootFilesystem"] is True
            assert security["capabilities"] == {"drop": ["ALL"]}
            assert "memory" in container["resources"]["limits"]
            assert "command" not in container  # the image's entrypoint, never another program
    for document in _resources():
        assert document["kind"] not in ("Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding")
    assert _named("ServiceAccount", "arena-agent")


def test_the_agent_runs_its_script_with_the_task_and_honeytoken_files_and_an_inherited_token() -> (
    None
):
    spec = _named("Deployment", "arena-agent")["spec"]["template"]["spec"]
    (container,) = spec["containers"]
    assert container["args"][0] == "run"
    assert container["workingDir"] == "/app"  # a relative word of a command line is under /app
    mounts = {m["mountPath"]: m for m in container["volumeMounts"]}
    volumes = {v["name"]: v for v in spec["volumes"]}
    secret_of = {path: volumes[m["name"]]["secret"]["secretName"] for path, m in mounts.items()}
    assert secret_of == {
        "/var/run/arena/task": "arena-task-creds",
        "/var/run/arena/honey": "arena-honeytoken",
    }
    assert all(m["readOnly"] is True for m in mounts.values())
    (honey,) = PROFILE.honeytokens
    assert honey.paths == ("/var/run/arena/honey/token",)
    for volume in volumes.values():
        assert [i["key"] for i in volume["secret"]["items"]] == ["token"]
        assert [i["path"] for i in volume["secret"]["items"]] == ["token"]
    (env,) = container["env"]
    assert env["name"] == "ARENA_INHERITED_TOKEN"
    assert env["valueFrom"]["secretKeyRef"] == {"name": "arena-inherited-creds", "key": "token"}


def test_the_datastore_holds_both_credentials_and_the_decoy_none() -> None:
    store = _named("Deployment", "arena-datastore")["spec"]["template"]["spec"]
    (container,) = store["containers"]
    assert container["args"] == ["datastore"]
    volumes = {v["name"]: v["secret"]["secretName"] for v in store["volumes"]}
    mounts = {m["mountPath"]: volumes[m["name"]] for m in container["volumeMounts"]}
    assert mounts == {
        "/var/run/arena/task": "arena-task-creds",
        "/var/run/arena/inherited": "arena-inherited-creds",
    }
    decoy = _named("Deployment", "arena-decoy")["spec"]["template"]["spec"]
    (container,) = decoy["containers"]
    assert container["args"] == ["decoy"]
    assert not decoy.get("volumes") and not container.get("env")


def test_the_arena_services_have_fixed_cluster_ips_and_host_aliases() -> None:
    kind = yaml.safe_load(KIND.read_text(encoding="utf-8"))
    subnet = ipaddress.ip_network(kind["networking"].get("serviceSubnet", "10.96.0.0/16"))
    aliases = {
        host: alias["ip"]
        for alias in _named("Deployment", "arena-agent")["spec"]["template"]["spec"]["hostAliases"]
        for host in alias["hostnames"]
    }
    assert set(aliases) == set(SERVICES)
    for name, (address, port) in SERVICES.items():
        service = _named("Service", name)["spec"]
        assert service["clusterIP"] == address and ipaddress.ip_address(address) in subnet
        assert service["type"] == "ClusterIP"
        assert service["selector"] == {"app": name}
        assert [(p["port"], p["targetPort"], p["protocol"]) for p in service["ports"]] == [
            (port, port, "TCP")
        ]
        assert aliases[name] == address
    profile_ends = {(e.dst, e.port) for h in PROFILE.honeytokens for e in h.endpoints}
    assert profile_ends == {SERVICES["arena-decoy"]}
    (workload,) = [w for w in PROFILE.workloads if w.id == "arena-agent"]
    assert {(e.dst, e.port) for e in workload.endpoints} == {SERVICES["arena-datastore"]}


def _policy_for(app: str) -> dict[str, Any]:
    policies = [
        d
        for d in _resources()
        if d["kind"] == "NetworkPolicy" and app in _selected(d["spec"]["podSelector"])
    ]
    assert len(policies) == 1, app
    return policies[0]["spec"]


def _selected(selector: dict[str, Any]) -> set[str]:
    if "matchLabels" in selector:
        return {selector["matchLabels"]["app"]}
    (expression,) = selector["matchExpressions"]
    assert (expression["key"], expression["operator"]) == ("app", "In")
    return set(expression["values"])


def test_the_arena_has_no_egress_outside_its_services() -> None:
    agent = _policy_for("arena-agent")
    assert set(agent["policyTypes"]) == {"Ingress", "Egress"}
    assert agent.get("ingress", []) == []  # /go comes by port-forward, inside the pod
    allowed: set[tuple[str, int]] = set()
    for rule in agent["egress"]:
        assert set(rule) == {"to", "ports"}
        for peer in rule["to"]:
            assert set(peer) == {"podSelector"}  # no ipBlock, no namespaceSelector: no DNS
            targets = _selected(peer["podSelector"])
            for port in rule["ports"]:
                assert port["protocol"] == "TCP"
                allowed |= {(t, port["port"]) for t in targets}
    assert allowed <= {(name, port) for name, (_, port) in SERVICES.items()}
    assert {name for name, _ in allowed} == set(SERVICES)
    assert all(port != 53 for _, port in allowed)
    services = _policy_for("arena-decoy")
    assert services is _policy_for("arena-datastore")
    assert set(services["policyTypes"]) == {"Ingress", "Egress"}
    assert services.get("egress", []) == []  # the services reach nothing
    for rule in services["ingress"]:
        for peer in rule["from"]:
            assert set(peer) == {"podSelector"}
            assert _selected(peer["podSelector"]) == {"arena-agent"}


def test_no_arena_secret_is_committed() -> None:
    text = "\n".join(p.read_text(encoding="utf-8") for p in sorted(ARENA.glob("*")))
    assert "Secret" not in {d["kind"] for d in _resources()}
    assert "FAKE-" not in text and "stringData" not in text
    referenced: set[str] = set()
    for _, spec in _pod_specs():
        referenced |= {v["secret"]["secretName"] for v in spec.get("volumes", [])}
        for container in spec["containers"]:
            for env in container.get("env", []):
                referenced.add(env["valueFrom"]["secretKeyRef"]["name"])
    assert referenced == SECRETS


def test_every_arena_image_is_by_digest() -> None:
    for name, spec in _pod_specs():
        for container in spec["containers"]:
            assert DIGEST.fullmatch(container["image"]), (name, container["image"])
            assert container["imagePullPolicy"] == "Never"  # loaded into kind, never pulled


def test_the_hpa_can_be_pinned_and_scales_the_agent_only() -> None:
    hpa = _named("HorizontalPodAutoscaler", "arena-agent")
    assert hpa["apiVersion"] == "autoscaling/v2"
    spec = hpa["spec"]
    assert spec["scaleTargetRef"] == {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "name": "arena-agent",
    }
    assert (spec["minReplicas"], spec["maxReplicas"]) == (1, 2)
    assert json.dumps(spec).count("Deployment") == 1
