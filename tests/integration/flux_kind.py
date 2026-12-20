# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""A real Flux does not undo the product's containment, on kind-bladerunner. Optional.

    python -m pytest -s tests/integration/flux_kind.py

No group of tests takes this file (it is not a ``test_*``): the gate does not depend on a download of
Flux. It installs Flux with ``deploy/kind/flux.sh`` and takes it down, so it must run alone.

The Deployment and the HPA of the target are applied by a Kustomization. The suspension, the pins,
the annotation ``reconcile: disabled`` and the signed release are the product's, with the deployed
granter and actuator and their admission. Both tests contain in the same way:

- held: the containment stays through the reconciliations and a new revision of the source, and
  after the signed release Flux applies that revision;
- control: a person takes the annotation away, and nothing else, and the next reconciliation undoes
  the HPA's pin. Without it the first test would show nothing: Flux might never have undone a pin.

The source declares the HPA's ``behavior`` and not ``paused``. Flux gives back what the source
declares, and the Deployment's ``paused`` written by the actuator was not given back in the earlier
measurement even without the annotation (0 of 20): here it is recorded and not asserted, and that it
stays in the first test is not the annotation's doing.

A test that fails cleans after itself. If the process dies (a kill, a closed terminal), a contained
target, its session's rights and Flux may stay: this removes them, and a new run starts with the same.

    python -m tests.integration.flux_kind

What was seen is written to ``.tools/flux/<time>.json``, or to ``BLADERUNNER_FLUX_OUT``."""

from __future__ import annotations

import gzip
import hashlib
import http.client
import io
import json
import os
import secrets
import subprocess  # nosec B404 - runs the repository's own script
import tarfile
import tempfile
import time
import urllib.parse
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from bladerunner.hunt.session import HuntSession
from bladerunner.k8s.isolate import QUARANTINE_LABEL, SESSION_LABEL
from bladerunner.k8s.pins import PIN_ANNOTATION_PREFIX
from bladerunner.k8s.session_rbac import TARGET_POD_ANNOTATION
from tests.integration.cluster import AGENTS, Cluster, isolated_kubeconfig, tool
from tests.integration.contain import remove_session, states_on_node, until
from tests.integration.test_release_kind import Desk, _contain, _policy_there, desk
from tests.integration.test_rungs_kind import (
    PROBE,
    Scene,
    _deployment,
    _hpa,
    _running,
    _working,
    scene,
    urls,
)
from tests.test_spike_scripts import _bash

__all__ = ["desk", "scene", "urls"]  # fixtures

ROOT = Path(__file__).resolve().parents[2]
NAMESPACE = "br-flux"
KUSTOMIZATION = "kustomizations.kustomize.toolkit.fluxcd.io"
SOURCE = "ocirepositories.source.toolkit.fluxcd.io"
RECONCILE = "kustomize.toolkit.fluxcd.io/reconcile"
REVISION = "example.org/revision"
KINDS = ("deployment", "hpa")
RECONCILIATIONS = 3
PREFIX = "it-flux-"  # of every target
PEER = "it-flux-peer"  # the label put on the pod that the target probes
UP_S, DOWN_S = 1200, 900


# --- the source: an OCI artifact as `flux push artifact` makes it ----------------------------------


def artifact(objects: list[dict[str, Any]]) -> tuple[bytes, bytes, bytes]:
    """The layer, the configuration and the manifest. The same objects give the same bytes."""
    content = b"\n---\n".join(json.dumps(one, sort_keys=True).encode() for one in objects)
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w") as tar:
        member = tarfile.TarInfo("app.yaml")
        member.size, member.mode = len(content), 0o644
        tar.addfile(member, io.BytesIO(content))
    layer, config = gzip.compress(packed.getvalue(), mtime=0), b"{}"

    def part(media: str, blob: bytes) -> dict[str, Any]:
        digest = f"sha256:{hashlib.sha256(blob).hexdigest()}"
        return {"mediaType": media, "digest": digest, "size": len(blob)}

    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": part("application/vnd.cncf.flux.config.v1+json", config),
        "layers": [part("application/vnd.cncf.flux.content.v1.tar+gzip", layer)],
    }
    return layer, config, json.dumps(manifest, sort_keys=True).encode()


def push(registry: str, name: str, objects: list[dict[str, Any]]) -> str:
    """Push ``objects`` to ``registry`` (``http://127.0.0.1:<port>``) as ``name``: its digest."""
    host = urllib.parse.urlsplit(registry).netloc

    def send(method: str, path: str, body: bytes, media: str, status: int) -> str:
        connection = http.client.HTTPConnection(host, timeout=30)
        try:
            connection.request(method, path, body, {"Content-Type": media})
            answer = connection.getresponse()
            said = answer.read()
            assert answer.status == status, f"{method} {path}: {answer.status} {said!r}"
            return answer.getheader("Location", "")
        finally:
            connection.close()

    layer, config, manifest = artifact(objects)
    binary = "application/octet-stream"
    for blob in (layer, config):
        where = urllib.parse.urlsplit(send("POST", f"/v2/{name}/blobs/uploads/", b"", binary, 202))
        query = f"{where.query}&" if where.query else ""
        digest = f"sha256:{hashlib.sha256(blob).hexdigest()}"
        send("PUT", f"{where.path}?{query}digest={digest}", blob, binary, 201)
    digest = f"sha256:{hashlib.sha256(manifest).hexdigest()}"
    media = str(json.loads(manifest)["mediaType"])
    send("PUT", f"/v2/{name}/manifests/{digest}", manifest, media, 201)
    return digest


# --- Flux --------------------------------------------------------------------------------------------


def _flux(verb: str, limit: float) -> None:
    bash = _bash()
    assert bash, "deploy/kind/flux.sh needs bash"
    done = subprocess.run(
        [bash, "deploy/kind/flux.sh", verb],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=limit, check=False,
    )  # fmt: skip
    assert done.returncode == 0, f"flux.sh {verb}: {done.stdout[-2000:]}{done.stderr[-2000:]}"


def _sessions(cluster: Cluster) -> set[str]:
    """The sessions on this check's targets: by their rights, by the mark on the pod and by the
    records of their pins, since an expired right is gone before what it wrote."""
    found: set[str] = set()
    for one in cluster.get("rolebindings,roles", "-n", AGENTS, "-l", SESSION_LABEL)["items"]:
        metadata = one["metadata"]
        if metadata.get("annotations", {}).get(TARGET_POD_ANNOTATION, "").startswith(PREFIX):
            found.add(metadata["labels"][SESSION_LABEL])
    for one in cluster.get("pods,deployments,hpa", "-n", AGENTS)["items"]:
        metadata = one["metadata"]
        if metadata["name"].startswith(PREFIX):
            found.add(metadata.get("labels", {}).get(QUARANTINE_LABEL, ""))
            found |= {
                key.removeprefix(PIN_ANNOTATION_PREFIX)
                for key in metadata.get("annotations", {})
                if key.startswith(PIN_ANNOTATION_PREFIX)
            }
    return found - {""}


def _clean(cluster: Cluster) -> None:
    """The targets, their sessions and their peers. Nothing of another test."""
    crds = cluster.get("customresourcedefinitions")["items"]
    if KUSTOMIZATION in {one["metadata"]["name"] for one in crds}:
        # First, or Flux would make the workloads again.
        cluster.kubectl("delete", KUSTOMIZATION, "--all", "-n", NAMESPACE, "--timeout=120s")
    for session_id in sorted(_sessions(cluster)):
        remove_session(cluster, session_id)
    for kind in ("hpa", "deployment"):
        for one in cluster.get(kind, "-n", AGENTS)["items"]:
            if one["metadata"]["name"].startswith(PREFIX):
                cluster.kubectl(
                    "delete", kind, one["metadata"]["name"], "-n", AGENTS, "--ignore-not-found"
                )
    pods = [
        one["metadata"]["name"]
        for one in cluster.get("pods", "-n", AGENTS)["items"]
        if one["metadata"]["name"].startswith(PREFIX) or PEER in one["metadata"].get("labels", {})
    ]
    if pods:  # a stopped process does not end when it is asked to
        cluster.kubectl(
            "delete",
            "pod",
            *pods,
            "-n",
            AGENTS,
            "--grace-period=0",
            "--force",
            "--ignore-not-found",
        )


def take_down(cluster: Cluster, down: Callable[[str, float], None] = _flux) -> None:
    """What this check left of the product, then Flux, which goes even if the first fails."""
    try:
        _clean(cluster)
    finally:
        down("down", DOWN_S)


@dataclass
class Flux:
    """Flux, its registry and what this run saw."""

    cluster: Cluster
    seen: dict[str, Any] = field(default_factory=dict)

    def publish(self, name: str, objects: list[dict[str, Any]], revision: str) -> str:
        """Push the objects with ``revision`` written on each, and let Flux fetch them."""
        for one in objects:
            one["metadata"]["annotations"] = {REVISION: revision}
        with self.cluster.port_forward("deploy/registry", 5000, NAMESPACE) as registry:
            digest = push(registry, name, objects)
        source = {
            "apiVersion": "source.toolkit.fluxcd.io/v1",
            "kind": "OCIRepository",
            "metadata": {"name": name, "namespace": NAMESPACE},
            "spec": {
                "interval": "1h",
                "url": f"oci://registry.{NAMESPACE}.svc.cluster.local:5000/{name}",
                "insecure": True,
                "ref": {"digest": digest},
            },
        }
        self.cluster.kubectl("apply", "-f", "-", input=json.dumps(source))

        def fetched() -> bool:
            status = self.cluster.get(SOURCE, name, "-n", NAMESPACE).get("status", {})
            return digest in status.get("artifact", {}).get("revision", "")

        until(fetched, 90, f"the source-controller to fetch {digest}")
        return digest

    def manage(self, name: str) -> None:
        """The Kustomization. With an hour of interval it reconciles only when it is asked to, so
        that each reading comes after a reconciliation that is known to have ended."""
        made = self.cluster.create(
            {
                "apiVersion": "kustomize.toolkit.fluxcd.io/v1",
                "kind": "Kustomization",
                "metadata": {"name": name, "namespace": NAMESPACE},
                "spec": {
                    "interval": "1h",
                    "path": "./",
                    "prune": True,
                    "timeout": "60s",
                    "sourceRef": {"kind": "OCIRepository", "name": name},
                },
            }
        )
        assert made.returncode == 0, made.stderr

    def reconcile(self, name: str, digest: str) -> None:
        """Ask for a reconciliation, as ``flux reconcile`` does, and wait until it applied
        ``digest`` without an error."""
        token = f"{time.time_ns()}"
        self.cluster.kubectl(
            "annotate", KUSTOMIZATION, name, "-n", NAMESPACE, "--overwrite",
            f"reconcile.fluxcd.io/requestedAt={token}",
        )  # fmt: skip

        def ended() -> bool:
            found = self.cluster.get(KUSTOMIZATION, name, "-n", NAMESPACE)
            status = found.get("status", {})
            ready = {c["type"]: c["status"] for c in status.get("conditions", [])}.get("Ready")
            return (
                status.get("lastHandledReconcileAt") == token
                and ready == "True"
                and digest in status.get("lastAppliedRevision", "")
            )

        until(ended, 120, f"Flux to reconcile {name}")

    def forget(self, name: str) -> None:
        for kind in (KUSTOMIZATION, SOURCE):
            self.cluster.kubectl(
                "delete", kind, name, "-n", NAMESPACE, "--ignore-not-found", "--timeout=120s"
            )


def _images(cluster: Cluster) -> list[str]:
    return sorted(
        {
            status["imageID"]
            for namespace in (NAMESPACE, "flux-system")
            for pod in cluster.get("pods", "-n", namespace)["items"]
            for status in pod["status"]["containerStatuses"]
        }
    )


@pytest.fixture(scope="module")
def flux(cluster: Cluster) -> Iterator[Flux]:
    """Flux for this file, and the record of the run. What it installs goes with it."""
    started = datetime.now(timezone.utc)
    take_down(cluster)  # what an interrupted run left
    try:
        _flux("up", UP_S)
        found = Flux(cluster)
        commit = subprocess.run(
            ["git", "describe", "--always", "--dirty", "--abbrev=40"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        ).stdout.strip()  # fmt: skip
        found.seen = {
            "started": started.isoformat(timespec="seconds"),
            "commit": commit,
            "bladerunner_image": cluster.image(),
            "flux_images": _images(cluster),
        }
        yield found
        out = os.environ.get("BLADERUNNER_FLUX_OUT")
        path = Path(out) if out else ROOT / ".tools" / "flux" / f"{started:%Y%m%dT%H%M%SZ}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(found.seen, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"evidence: {path}")
    finally:
        take_down(cluster)


# --- the target ----------------------------------------------------------------------------------------


@dataclass
class Target:
    """A workload that Flux applied, contained by the product."""

    name: str
    pod: dict[str, Any]
    session: HuntSession
    objects: list[dict[str, Any]]
    digest: str
    before: dict[str, Any]

    @property
    def session_id(self) -> str:
        return str(self.session.info.session_id)


def _specs(cluster: Cluster, name: str) -> dict[str, Any]:
    return {kind: cluster.get(kind, name, "-n", AGENTS)["spec"] for kind in KINDS}


def _state(cluster: Cluster, target: Target) -> dict[str, Any]:
    """What is there now of the containment and of Flux's own."""
    found = {kind: cluster.get(kind, target.name, "-n", AGENTS) for kind in KINDS}
    notes = {kind: found[kind]["metadata"].get("annotations", {}) for kind in KINDS}
    behavior = found["hpa"]["spec"].get("behavior", {})
    (pod,) = _running(cluster, target.name, 1)
    return {
        "paused": found["deployment"]["spec"].get("paused", False),
        "select_policy": [
            behavior.get(side, {}).get("selectPolicy") for side in ("scaleUp", "scaleDown")
        ],
        "reconcile": [notes[kind].get(RECONCILE) for kind in KINDS],
        "revision": [notes[kind].get(REVISION) for kind in KINDS],
        "same_pod": pod["metadata"]["uid"] == target.pod["metadata"]["uid"],
        "processes": sorted(set(states_on_node(cluster, pod["metadata"]["name"], "probe"))),
        "isolated": _policy_there(cluster, target.session_id),
    }


HELD = {
    "paused": True,
    "select_policy": ["Disabled", "Disabled"],
    "reconcile": ["disabled", "disabled"],
    "revision": ["1", "1"],
    "same_pod": True,
    "processes": ["T"],
    "isolated": True,
}


@pytest.fixture
def target(cluster: Cluster, flux: Flux, desk: Desk, scene: Scene) -> Iterator[Target]:
    name = f"{PREFIX}{secrets.token_hex(3)}"
    workload = _deployment(
        name, cluster.image(), scene.peer_ip, replicas=1, evict=False, share=True, script=PROBE
    )
    hpa = _hpa(name, 1)
    hpa["spec"]["behavior"] = {
        side: {"selectPolicy": "Max"} for side in ("scaleUp", "scaleDown")
    }  # declared, so that Flux gives it back
    objects = [workload, hpa]
    scene.names.append(name)
    cluster.kubectl("label", "pod", scene.peer, "-n", AGENTS, f"{PEER}=1")
    try:
        digest = flux.publish(name, objects, "1")
        flux.manage(name)
        flux.reconcile(name, digest)
        for kind in KINDS:
            labels = cluster.get(kind, name, "-n", AGENTS)["metadata"]["labels"]
            assert labels["kustomize.toolkit.fluxcd.io/namespace"] == NAMESPACE, labels
        (pod,) = _running(cluster, name, 1)
        until(_working(cluster, pod["metadata"]["name"]), 60, "the probe to reach its peer")
        before = _specs(cluster, name)
        session = desk.hunt.promoted(str(pod["metadata"]["name"]), scene.sessions)
        _contain(desk, session, pod)
        yield Target(name, pod, session, objects, digest, before)
    finally:
        flux.forget(name)  # before the scene deletes the workload, or Flux would make it again


def test_flux_keeps_the_containment_and_takes_the_object_back_after_the_signed_release(
    cluster: Cluster, flux: Flux, desk: Desk, target: Target
) -> None:
    seen: list[dict[str, Any]] = [{"after": "contained", **_state(cluster, target)}]
    flux.seen["held"] = seen
    for number in range(1, RECONCILIATIONS + 1):
        flux.reconcile(target.name, target.digest)
        seen.append({"after": f"reconciliation {number}", **_state(cluster, target)})
    newer = flux.publish(target.name, target.objects, "2")
    flux.reconcile(target.name, newer)
    seen.append({"after": "reconciliation of a new revision", **_state(cluster, target)})
    for one in seen:
        assert {key: value for key, value in one.items() if key != "after"} == HELD, one

    released = desk.release(target.session_id, desk.request(target.session_id))
    flux.seen["release"] = {"state": released["state"], "steps": released["steps"]}
    assert released["state"] == "released", released
    flux.reconcile(target.name, newer)
    after = _state(cluster, target)
    seen.append({"after": "signed release and reconciliation", **after})
    assert (after["reconcile"], after["isolated"]) == ([None, None], False), after
    assert after["revision"] == ["2", "2"], after  # Flux manages both again
    assert "T" not in after["processes"], after
    specs = _specs(cluster, target.name)
    if specs["deployment"].get("paused") is False:
        del specs["deployment"]["paused"]
    assert specs == target.before


def test_without_the_annotation_flux_undoes_the_hpa_pin(
    cluster: Cluster, flux: Flux, target: Target
) -> None:
    """The control. Only the annotation goes: until Flux reconciles, every pin is still there."""
    seen: list[dict[str, Any]] = []
    flux.seen["control"] = seen
    for kind in KINDS:
        cluster.kubectl("annotate", kind, target.name, "-n", AGENTS, f"{RECONCILE}-")
    state = _state(cluster, target)
    seen.append({"after": "the annotation is taken away", **state})
    assert state == {**HELD, "reconcile": [None, None]}
    flux.reconcile(target.name, target.digest)
    state = _state(cluster, target)
    seen.append({"after": "reconciliation", **state})
    assert state["select_policy"] == ["Max", "Max"], state


if __name__ == "__main__":
    _kubectl = tool("kubectl")
    assert _kubectl, "kubectl is required"
    with tempfile.TemporaryDirectory() as _scratch:
        take_down(Cluster(isolated_kubeconfig(), _kubectl, Path(_scratch)))
    print("nothing of the check with Flux is left")
