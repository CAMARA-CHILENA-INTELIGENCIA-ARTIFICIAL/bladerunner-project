# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The optional check with a real Flux, without a cluster: what ``deploy/kind/flux_manifests.py``
renders, the artifact the check pushes, and that nobody runs it without asking for it."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import shutil
import subprocess  # nosec B404 - runs the repository's own script
import sys
import tarfile
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar, cast

import pytest

from tests.integration import flux_kind
from tests.integration.cluster import Cluster

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy" / "kind" / "flux_manifests.py"
SPIKE = ROOT / "spikes" / "containment"


def _render(spike: Path = SPIKE) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), str(spike)],
        capture_output=True, text=True, encoding="utf-8", check=False,
    )  # fmt: skip


def test_every_image_is_rendered_by_the_digest_of_the_pins() -> None:
    done = _render()
    assert done.returncode == 0, done.stderr
    pins = json.loads((SPIKE / "pins.json").read_text(encoding="utf-8"))["images"]
    wanted = {
        re.sub(r":[^:@]+@", "@", pin)
        for pin in pins
        if pin.startswith(("ghcr.io/fluxcd/", "registry:"))
    }
    assert len(wanted) == 3
    assert set(re.findall(r"^\s*(?:- )?image: (\S+)", done.stdout, re.MULTILINE)) == wanted
    assert f"name: {flux_kind.NAMESPACE}\n" in done.stdout and "spike-registry" not in done.stdout


def test_a_manifest_that_is_not_the_pinned_one_is_refused(tmp_path: Path) -> None:
    copy = tmp_path / "containment"
    shutil.copytree(SPIKE / "cluster", copy / "cluster")
    shutil.copy(SPIKE / "pins.json", copy)
    assert _render(copy).returncode == 0
    with (copy / "cluster" / "vendor" / "flux-install.yaml").open("ab") as file:
        file.write(b"\n# changed\n")
    done = _render(copy)
    assert done.returncode != 0 and done.stdout == "" and "pin" in done.stderr


def test_the_artifact_holds_the_objects_and_is_the_same_each_time() -> None:
    objects = [{"kind": "Deployment", "metadata": {"name": "a"}}, {"kind": "HPA"}]
    layer, config, manifest = flux_kind.artifact(objects)
    assert flux_kind.artifact(objects) == (layer, config, manifest)
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(layer))) as tar:
        (member,) = tar.getmembers()
        file = tar.extractfile(member)
        assert member.name == "app.yaml" and file is not None
        assert [json.loads(one) for one in file.read().split(b"\n---\n")] == objects
    found = json.loads(manifest)
    for part, blob in ((found["layers"][0], layer), (found["config"], config)):
        digest = "sha256:" + hashlib.sha256(blob).hexdigest()
        assert (part["digest"], part["size"]) == (digest, len(blob))


class _Registry(BaseHTTPRequestHandler):
    stored: ClassVar[dict[str, bytes]] = {}
    status = 201

    def log_message(self, *args: object) -> None:
        pass

    def do_POST(self) -> None:
        self.send_response(202)
        self.send_header("Location", "/upload/1?_state=x")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_PUT(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).stored[self.path] = body
        self.send_response(self.status)
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture
def registry(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    monkeypatch.setattr(_Registry, "stored", {})
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Registry)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def test_the_push_names_each_part_by_its_digest(registry: str) -> None:
    objects = [{"kind": "Deployment"}]
    layer, config, manifest = flux_kind.artifact(objects)
    digest = flux_kind.push(registry, "it-app", objects)
    assert digest == "sha256:" + hashlib.sha256(manifest).hexdigest()
    blobs = {
        f"/upload/1?_state=x&digest=sha256:{hashlib.sha256(blob).hexdigest()}": blob
        for blob in (layer, config)
    }
    assert _Registry.stored == {**blobs, f"/v2/it-app/manifests/{digest}": manifest}


def test_a_push_that_the_registry_does_not_take_fails(
    registry: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_Registry, "status", 200)
    with pytest.raises(AssertionError, match="200"):
        flux_kind.push(registry, "it-app", [])


@pytest.mark.parametrize("marker", ["integration", "not docker", "engine_death"])
def test_no_group_takes_the_check_with_flux(marker: str) -> None:
    """It installs Flux in the cluster: it runs only when its file is named."""
    command = [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"]
    everyone = subprocess.run(
        [*command, "-m", marker, "tests/integration"],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", check=False,
    )  # fmt: skip
    assert "test_release_kind" in everyone.stdout or marker == "engine_death"
    assert "flux_kind" not in everyone.stdout
    if marker == "integration":
        named = subprocess.run(
            [*command, "tests/integration/flux_kind.py"],
            cwd=ROOT, capture_output=True, text=True, encoding="utf-8", check=False,
        )  # fmt: skip
        assert named.returncode == 0, named.stdout
        assert "flux_kind.py" in named.stdout


class _Left:
    """The cluster as a run that died left it, with a session and a pod of another test."""

    def __init__(self, fails: str = "") -> None:
        self.calls: list[tuple[str, ...]] = []
        self._fails = fails

    def get(self, *args: str) -> dict[str, Any]:
        def one(name: str, labels: dict[str, str], notes: dict[str, str]) -> dict[str, Any]:
            return {"metadata": {"name": name, "labels": labels, "annotations": notes}}

        target, session = "bladerunner.io/target-pod", "bladerunner.io/session"
        workload = one("it-flux-1", {}, {"bladerunner.io/pin-hs-pinned": "{}"})
        pods = [
            one("it-flux-1-x", {"bladerunner.io/quarantine": "hs-marked"}, {}),
            one("it-rk-peer-1", {"it-flux-peer": "1"}, {}),
            one("it-rk-peer-2", {}, {}),
            one("other-1", {"bladerunner.io/quarantine": "hs-other"}, {}),
        ]
        rights = [
            one("br-1", {session: "hs-bound"}, {target: "it-flux-1-x"}),
            one("br-2", {session: "hs-other"}, {target: "other-1"}),
        ]
        found = {
            "customresourcedefinitions": [one(flux_kind.KUSTOMIZATION, {}, {})],
            "rolebindings,roles": rights,
            "pods": pods,
            "pods,deployments,hpa": [*pods, workload, one("other", {}, {})],
        }
        return {"items": found.get(args[0], [workload, one("other", {}, {})])}

    def kubectl(self, *args: str, **_: object) -> None:
        self.calls.append(args)
        assert not self._fails or self._fails not in args, "refused"


def _down(left: _Left) -> None:
    def down(verb: str, _limit: float) -> None:
        left.calls.append(("flux.sh", verb))

    flux_kind.take_down(cast("Cluster", left), down)


def test_what_a_dead_run_left_of_the_product_goes_before_flux_and_nothing_of_another() -> None:
    left = _Left()
    _down(left)
    assert left.calls[0][:3] == ("delete", flux_kind.KUSTOMIZATION, "--all")
    assert left.calls[-1] == ("flux.sh", "down")
    said = [" ".join(call) for call in left.calls]
    for session in ("hs-bound", "hs-marked", "hs-pinned"):
        for kind in ("rolebinding", "role", "networkpolicies.crd.projectcalico.org"):
            assert any(line.startswith(f"delete {kind} ") and session in line for line in said), (
                kind
            )
    for kind in ("hpa", "deployment"):
        assert any(line.startswith(f"delete {kind} it-flux-1 ") for line in said)
    assert any(line.startswith("delete pod it-flux-1-x it-rk-peer-1 -n") for line in said)
    assert not any("other" in line or "it-rk-peer-2" in line for line in said)


def test_flux_goes_even_if_the_rest_cannot_be_removed() -> None:
    left = _Left(fails="rolebinding")
    with pytest.raises(AssertionError, match="refused"):
        _down(left)
    assert left.calls[-1] == ("flux.sh", "down")
