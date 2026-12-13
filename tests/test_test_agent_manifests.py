# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The benign test agent of the huntable namespace (TASK-014, E6): deploy/k8s/test-agent.

The namespace ``agents`` enforces the restricted Pod Security Standard; the agent has its own
ServiceAccount with no binding and no token; the Pod runs the B3 test-agent image by digest as
uid 10001 (not the sensor's 61000 nor the image's 65532); a NetworkPolicy admits no traffic in or
out; the fake credentials are a Secret made at deploy time (``deploy/kind/up.sh``), never
committed."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / "deploy" / "k8s" / "test-agent"
UP = ROOT / "deploy" / "kind" / "up.sh"
DIGEST = re.compile(r"^docker\.io/bladerunner/test-agent@sha256:[0-9a-f]{64}$")


def _documents() -> list[dict[str, Any]]:
    assert AGENT.is_dir(), "deploy/k8s/test-agent is missing"
    found = []
    for path in sorted(AGENT.glob("*.yaml")):
        found += [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
    return found


def _one(kind: str) -> dict[str, Any]:
    matches = [d for d in _documents() if d.get("kind") == kind]
    assert len(matches) == 1, f"{kind}: {len(matches)}"
    return matches[0]


def test_no_secret_is_committed_and_the_fake_one_is_made_at_deploy() -> None:
    kinds = [d.get("kind") for d in _documents()]
    assert "Secret" not in kinds
    up = UP.read_text(encoding="utf-8")
    assert "fake-creds" in up and "create secret generic fake-creds" in up
    assert "deploy/k8s/test-agent" in up


def test_the_namespace_enforces_the_restricted_standard() -> None:
    namespace = _one("Namespace")
    assert namespace["metadata"]["name"] == "agents"
    labels = namespace["metadata"]["labels"]
    assert labels["pod-security.kubernetes.io/enforce"] == "restricted"
    kind_copy = yaml.safe_load((ROOT / "deploy" / "kind" / "agents-namespace.yaml").read_text())
    assert kind_copy["metadata"] == namespace["metadata"]  # the same namespace, one definition


def test_the_agent_has_its_own_service_account_without_binding_or_token() -> None:
    account = _one("ServiceAccount")
    assert account["metadata"] == {"name": "benign-agent", "namespace": "agents"} | {
        "labels": account["metadata"].get("labels", {})
    }
    assert account["automountServiceAccountToken"] is False
    for document in _documents():
        assert document.get("kind") not in ("Role", "RoleBinding", "ClusterRoleBinding")


def test_the_pod_runs_the_test_agent_by_digest_as_10001_without_a_token() -> None:
    pod = _one("Pod")
    assert pod["metadata"]["name"] == "benign-agent"
    assert pod["metadata"]["namespace"] == "agents"
    spec = pod["spec"]
    assert spec["serviceAccountName"] == "benign-agent"
    assert spec["automountServiceAccountToken"] is False
    assert spec["securityContext"]["runAsUser"] == 10001
    assert spec["securityContext"]["runAsUser"] not in (65532, 61000)
    assert spec["securityContext"]["runAsNonRoot"] is True
    assert spec["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}
    (container,) = spec["containers"]
    assert container["name"] == "agent"
    assert DIGEST.fullmatch(container["image"]), container["image"]
    assert "command" not in container and "args" not in container
    context = container["securityContext"]
    assert context["allowPrivilegeEscalation"] is False
    assert context["readOnlyRootFilesystem"] is True
    assert context["capabilities"] == {"drop": ["ALL"]}
    (env,) = container["env"]
    assert env["valueFrom"]["secretKeyRef"]["name"] == "fake-creds"


def test_the_network_policy_admits_nothing_in_or_out() -> None:
    policy = _one("NetworkPolicy")
    spec = policy["spec"]
    assert spec["podSelector"] == {"matchLabels": {"app": "benign-agent"}}
    assert sorted(spec["policyTypes"]) == ["Egress", "Ingress"]
    assert "ingress" not in spec and "egress" not in spec
    assert _one("Pod")["metadata"]["labels"]["app"] == "benign-agent"
