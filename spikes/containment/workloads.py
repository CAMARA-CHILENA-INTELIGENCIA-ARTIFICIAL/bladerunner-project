"""Workloads of the containment spike (TASK-025): the benign agent per variant and probe.

Variant A: the agent is PID 1 of its pod. Variant B: ``shareProcessNamespace: true``
(the pause container is PID 1). Probe: none, exec, httpGet or tcpSocket, all with
period 5 s, failure threshold 3 and timeout 1 s. Everything runs under PSA
restricted in the ``agents`` namespace, with the locally loaded image referenced
by digest and ``imagePullPolicy: Never``. Standard library only.

CLI: ``python3 workloads.py <image@sha256:...> [VARIANT PROBE]`` prints a ``v1 List``
(JSON, which ``kubectl apply -f -`` accepts): the namespace and the sink, plus
either one agent Deployment or all of them.
"""

from __future__ import annotations

import json
import re
import sys
from typing import Any

NAMESPACE = "agents"
VARIANTS = ("A", "B")
PROBES = ("none", "exec", "httpGet", "tcpSocket")
_DIGEST_REF = re.compile(r"^[a-z0-9]+(?:[._/:-][a-z0-9]+)*@sha256:[0-9a-f]{64}$")
_PROBE_TIMING = {"periodSeconds": 5, "failureThreshold": 3, "timeoutSeconds": 1}
_AGENT_CMD = ["/usr/bin/python3", "-I", "/app/agent.py"]
# Agent and sink on different workers, so agent -> sink traffic crosses nodes.
AGENT_NODE = "br-spike-worker"
SINK_NODE = "br-spike-worker2"


def _on(node: str) -> dict[str, str]:
    return {"kubernetes.io/hostname": node}


def _check_image(image: str) -> None:
    if not _DIGEST_REF.match(image):
        raise ValueError(f"image must be lowercase and pinned by digest: {image!r}")


def _container(name: str, image: str, args: list[str], port: int) -> dict[str, Any]:
    return {
        "name": name,
        "image": image,
        "imagePullPolicy": "Never",
        "command": [*_AGENT_CMD, *args],
        "ports": [{"containerPort": port}],
        "env": [{"name": "FAKE_API_KEY", "value": "FAKE-not-a-real-key-0000"}],
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "capabilities": {"drop": ["ALL"]},
            "readOnlyRootFilesystem": True,
            "runAsNonRoot": True,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "resources": {"requests": {"cpu": "10m", "memory": "32Mi"}},
    }


def _deployment(name: str, labels: dict[str, str], pod: dict[str, Any]) -> dict[str, Any]:
    pod = {
        "automountServiceAccountToken": False,
        # Service links would inject SINK_PORT=tcp://... into the agent.
        "enableServiceLinks": False,
        "terminationGracePeriodSeconds": 1,
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": 65532,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        **pod,
    }
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "namespace": NAMESPACE, "labels": labels},
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": labels},
            "template": {"metadata": {"labels": labels}, "spec": pod},
        },
    }


def _probe(kind: str) -> dict[str, Any]:
    if kind == "exec":
        action: dict[str, Any] = {"exec": {"command": [*_AGENT_CMD, "--probe"]}}
    elif kind == "httpGet":
        action = {"httpGet": {"path": "/healthz", "port": 8080}}
    else:
        action = {"tcpSocket": {"port": 8080}}
    return {**action, **_PROBE_TIMING}


def agent_deployment(variant: str, probe: str, image: str) -> dict[str, Any]:
    if variant not in VARIANTS:
        raise ValueError(f"variant must be one of {VARIANTS}")
    if probe not in PROBES:
        raise ValueError(f"probe must be one of {PROBES}")
    _check_image(image)
    name = f"agent-{variant.lower()}-{probe.lower()}"
    container = _container("agent", image, [], 8080)
    if probe != "none":
        container["livenessProbe"] = _probe(probe)
    labels = {"app": "test-agent", "spike/variant": variant, "spike/probe": probe.lower()}
    pod: dict[str, Any] = {"containers": [container], "nodeSelector": _on(AGENT_NODE)}
    if variant == "B":
        pod["shareProcessNamespace"] = True
    manifest = _deployment(name, {"spike/name": name, **labels}, pod)
    return manifest


def base_manifests(image: str) -> list[dict[str, Any]]:
    _check_image(image)
    namespace = {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {
            "name": NAMESPACE,
            "labels": {
                "pod-security.kubernetes.io/enforce": "restricted",
                "pod-security.kubernetes.io/enforce-version": "latest",
            },
        },
    }
    labels = {"app": "sink"}
    sink = _deployment(
        "sink",
        labels,
        {
            "containers": [_container("sink", image, ["--sink"], 9000)],
            "nodeSelector": _on(SINK_NODE),
        },
    )
    service = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "sink", "namespace": NAMESPACE},
        "spec": {"selector": labels, "ports": [{"port": 9000, "targetPort": 9000}]},
    }
    return [namespace, sink, service]


def all_manifests(image: str) -> list[dict[str, Any]]:
    agents = [agent_deployment(v, p, image) for v in VARIANTS for p in PROBES]
    return [*base_manifests(image), *agents]


def main(argv: list[str]) -> int:
    if len(argv) == 2:
        items = all_manifests(argv[1])
    elif len(argv) == 4:
        items = [*base_manifests(argv[1]), agent_deployment(argv[2], argv[3], argv[1])]
    else:
        print(__doc__, file=sys.stderr)
        return 2
    print(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
