# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The pod sensor image (TASK-014, E2): distroless Python by digest, the sensor file alone, a
fixed entrypoint, the sensor user 61000 that the admission policy requires. ``scripts/
build_images.py`` builds it reproducibly and writes its digest into the policy; a ``docker`` test
builds it twice and looks inside the saved archive."""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess  # nosec B404 - runs the docker CLI with fixed arguments
import sys
import tarfile
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "deploy" / "images" / "pod-sensor" / "Dockerfile"
PINS = ROOT / "deploy" / "pins.json"
VAP = ROOT / "deploy" / "k8s" / "bladerunner-system" / "vap-sensor-attach.yaml"
BASE = re.compile(r"^gcr\.io/distroless/python3-debian1[23]:nonroot@sha256:[0-9a-f]{64}$")
WEIGHTS = (".safetensors", ".gguf", ".pt", ".pth", ".onnx", ".ckpt", ".h5", ".tflite")


def _build_images() -> Any:
    spec = importlib.util.spec_from_file_location(
        "build_images", ROOT / "scripts" / "build_images.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["build_images"] = module
    spec.loader.exec_module(module)
    return module


def _instructions() -> list[str]:
    lines = DOCKERFILE.read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]


def test_the_base_is_distroless_python_by_digest_and_pinned() -> None:
    froms = [line.split()[1] for line in _instructions() if line.startswith("FROM ")]
    assert len(froms) == 1 and BASE.match(froms[0])
    assert froms[0] in json.loads(PINS.read_text(encoding="utf-8"))["images"]


def test_it_copies_the_sensor_alone_runs_as_61000_with_a_fixed_entrypoint() -> None:
    lines = _instructions()
    assert [line.split()[0] for line in lines] == ["FROM", "COPY", "USER", "ENTRYPOINT"]
    assert (
        lines[1]
        == "COPY --chmod=0555 src/bladerunner/podsensor/sensor.py /opt/bladerunner/podsensor.py"
    )
    assert lines[2] == "USER 61000:61000"
    assert json.loads(lines[3].removeprefix("ENTRYPOINT ")) == [
        "/usr/bin/python3.13",
        "-I",
        "-B",
        "/opt/bladerunner/podsensor.py",
    ]
    assert not any(line.startswith("CMD") for line in lines)


def test_the_policy_holds_a_real_sensor_digest() -> None:
    image = _build_images().policy_image(VAP.read_text(encoding="utf-8"))
    assert re.fullmatch(r"bladerunner-pod-sensor@sha256:[0-9a-f]{64}", image)
    assert not image.endswith("0" * 64)


def test_writing_the_digest_replaces_only_the_policy_image(tmp_path: Path) -> None:
    module = _build_images()
    text = VAP.read_text(encoding="utf-8")
    new = module.with_policy_image(text, "sha256:" + "a" * 64)
    assert module.policy_image(new) == "bladerunner-pod-sensor@sha256:" + "a" * 64
    assert len(new.splitlines()) == len(text.splitlines())
    with pytest.raises(ValueError):
        module.with_policy_image(text, "sha256:ABC")
    with pytest.raises(ValueError):
        module.policy_image("no image here")


def test_dependabot_watches_the_sensor_base() -> None:
    text = (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    assert "package-ecosystem: docker" in text
    assert "directory: /deploy/images/pod-sensor" in text


def _docker() -> str:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not available")
    probe = subprocess.run([docker, "info"], capture_output=True, check=False)  # nosec B603 - fixed docker or kind arguments, no shell
    if probe.returncode != 0:
        pytest.skip("the docker daemon is not running")
    return docker


@pytest.mark.docker
def test_two_builds_give_the_policy_digest_and_the_image_holds_no_shell(tmp_path: Path) -> None:
    _docker()
    module = _build_images()
    first = module.build(tmp_path / "one.tar")
    second = module.build(tmp_path / "two.tar")
    assert first == second
    assert module.policy_image(VAP.read_text(encoding="utf-8")) == f"{module.IMAGE}@{first}"
    names: set[str] = set()
    config: dict[str, Any] = {}
    with tarfile.open(tmp_path / "one.tar") as archive:
        index = json.load(archive.extractfile("index.json"))  # type: ignore[arg-type]
        manifest = _blob(archive, index["manifests"][0]["digest"])
        config = _blob(archive, manifest["config"]["digest"])
        for layer in manifest["layers"]:
            blob = archive.extractfile("blobs/sha256/" + layer["digest"].split(":")[1])
            assert blob is not None
            with tarfile.open(fileobj=blob) as inner:
                names.update(name.lstrip("./") for name in inner.getnames())
    assert "opt/bladerunner/podsensor.py" in names
    assert "usr/bin/python3.13" in names
    assert not {"bin/sh", "usr/bin/sh", "bin/bash", "bin/busybox"} & names
    assert not [name for name in names if name.endswith(WEIGHTS)]
    assert config["config"]["User"] == "61000:61000"
    assert config["config"]["Entrypoint"][0] == "/usr/bin/python3.13"


def _blob(archive: tarfile.TarFile, digest: str) -> dict[str, Any]:
    handle = archive.extractfile("blobs/sha256/" + digest.split(":")[1])
    assert handle is not None
    data: dict[str, Any] = json.load(handle)
    return data
