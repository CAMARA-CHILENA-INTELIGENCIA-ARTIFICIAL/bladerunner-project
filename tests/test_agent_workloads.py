# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The test Deployments of rungs 1 and 2 (``deploy/k8s/test-agent/workloads``), without a cluster:
one that can be suspended, with an HPA, and one that cannot, because it has probes."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from bladerunner.k8s import suspend

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "deploy" / "k8s" / "test-agent"
WORKLOADS = BASE / "workloads"
SESSION = "hs-0123456789abcdef"
IMAGE = "docker.io/bladerunner/test-agent@sha256:" + "0" * 64


def _objects() -> list[dict[str, Any]]:
    kustomization = yaml.safe_load((WORKLOADS / "kustomization.yaml").read_text(encoding="utf-8"))
    return [
        obj
        for name in kustomization["resources"]
        for obj in yaml.safe_load_all((WORKLOADS / name).read_text(encoding="utf-8"))
    ]


def _of(kind: str) -> dict[str, dict[str, Any]]:
    return {o["metadata"]["name"]: o for o in _objects() if o["kind"] == kind}


def _running(deployment: dict[str, Any]) -> dict[str, Any]:
    """A pod of it as the API would show it, running."""
    template = deployment["spec"]["template"]
    (container,) = template["spec"]["containers"]
    state = {"name": container["name"], "state": {"running": {}}}
    return {
        "metadata": {"name": "p", "uid": "u", **template["metadata"]},
        "spec": template["spec"],
        "status": {"phase": "Running", "containerStatuses": [state]},
    }


def test_they_are_not_deployed_with_the_test_agent() -> None:
    """``up.sh`` applies the base: the namespace holds these only while a test needs them."""
    base = yaml.safe_load((BASE / "kustomization.yaml").read_text(encoding="utf-8"))
    assert base["resources"] == ["namespace.yaml", "agent.yaml"]


@pytest.mark.parametrize("name", ["contain-shared", "contain-probed"])
def test_each_passes_the_restricted_standard_and_can_be_hunted(name: str) -> None:
    spec = _of("Deployment")[name]["spec"]["template"]["spec"]
    (container,) = spec["containers"]
    context = spec["securityContext"]
    assert context["runAsNonRoot"] is True and context["seccompProfile"]["type"] == "RuntimeDefault"
    assert context["runAsUser"] == context["runAsGroup"] not in (0, suspend.SENSOR_ID)
    assert container["securityContext"] == {
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"]},
    }
    assert spec["automountServiceAccountToken"] is False
    assert container["image"] == IMAGE
    assert spec["shareProcessNamespace"] is True


def test_the_shared_one_is_suspended_and_the_probed_one_is_not() -> None:
    """The product's own check, on the pod each template makes."""
    found = _of("Deployment")
    suspend._check(_running(found["contain-shared"]), SESSION)
    with pytest.raises(Exception, match=suspend.SUSPEND_NOT_ACHIEVABLE_LIVENESS_PROBE):
        suspend._check(_running(found["contain-probed"]), SESSION)


def test_the_probed_one_has_a_probe_of_each_kind() -> None:
    (container,) = _of("Deployment")["contain-probed"]["spec"]["template"]["spec"]["containers"]
    kinds = {
        kind
        for probe in ("startupProbe", "livenessProbe", "readinessProbe")
        for kind in container[probe]
        if kind in ("httpGet", "tcpSocket", "exec")
    }
    assert kinds == {"httpGet", "tcpSocket", "exec"}


def test_the_hpa_scales_the_shared_one() -> None:
    (hpa,) = _of("HorizontalPodAutoscaler").values()
    target = hpa["spec"]["scaleTargetRef"]
    assert (target["kind"], target["name"]) == ("Deployment", "contain-shared")
    assert "behavior" not in hpa["spec"]  # what the pin finds and the release gives back
    assert hpa["spec"]["maxReplicas"] > hpa["spec"]["minReplicas"]


def test_nothing_reaches_them_nor_they_anything() -> None:
    (policy,) = _of("NetworkPolicy").values()
    selector = policy["spec"]["podSelector"]["matchLabels"]
    for deployment in _of("Deployment").values():
        labels = deployment["spec"]["template"]["metadata"]["labels"]
        assert selector.items() <= labels.items()
    assert policy["spec"] == {
        "podSelector": {"matchLabels": selector},
        "policyTypes": ["Ingress", "Egress"],
    }
