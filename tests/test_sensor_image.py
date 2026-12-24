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
    shells = {"sh", "bash", "dash", "ash", "zsh", "busybox"}
    assert not [n for n in names if "bin/" in n and n.rsplit("/", 1)[-1] in shells]
    assert not [name for name in names if name.endswith(WEIGHTS)]
    assert config["config"]["User"] == "61000:61000"
    assert config["config"]["Entrypoint"][0] == "/usr/bin/python3.13"


def _blob(archive: tarfile.TarFile, digest: str) -> dict[str, Any]:
    handle = archive.extractfile("blobs/sha256/" + digest.split(":")[1])
    assert handle is not None
    data: dict[str, Any] = json.load(handle)
    return data


# ------------------------------------------------------------------------------------


def test_kind_load_refuses_a_digest_the_policy_does_not_pin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _build_images()
    loaded: list[str] = []
    monkeypatch.setattr(module, "build", lambda archive: "sha256:" + "b" * 64)
    monkeypatch.setattr(module, "kind_load", lambda *a: loaded.append("loaded"))
    assert module.main(["--kind-load", "bladerunner"]) == 1
    assert loaded == []
    with pytest.raises(ValueError, match="not the pinned"):
        module.require_pinned("sha256:" + "b" * 64, VAP.read_text(encoding="utf-8"))
    pinned = module.policy_image(VAP.read_text(encoding="utf-8")).split("@")[1]
    module.require_pinned(pinned, VAP.read_text(encoding="utf-8"))


def test_kind_load_checks_the_digest_name_is_the_same_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _build_images()
    digest = "sha256:" + "c" * 64
    calls: list[list[str]] = []

    def fake_run(command: list[str], **kwargs: Any) -> Any:
        calls.append(command)
        out = ""
        if command[1:3] == ["get", "nodes"]:
            out = "node-a\n"
        elif "inspecti" in command:
            out = json.dumps(
                {"status": {"id": "sha256:one" if command[-1].endswith(":build") else "sha256:two"}}
            )
        return subprocess.CompletedProcess(command, 0, stdout=out, stderr="")

    monkeypatch.setenv("KIND", "kind")
    monkeypatch.setattr(module, "_tool", lambda name: name)
    monkeypatch.setattr(module.subprocess, "run", fake_run)
    with pytest.raises(RuntimeError, match="not the same image"):
        module.kind_load(tmp_path / "a.tar", "bladerunner", digest)
    assert any("tag" in c for c in calls)


def test_writing_the_digest_also_writes_the_controllers_config(tmp_path: Path) -> None:
    """TASK-014 E7: the controller attaches the image the policy admits; one build writes both."""
    module = _build_images()
    text = module.CONFIG.read_text(encoding="utf-8")
    new = module.with_config_image(text, "sha256:" + "a" * 64)
    assert f'"sensor_image": "bladerunner-pod-sensor@sha256:{"a" * 64}"' in new
    assert len(new.splitlines()) == len(text.splitlines())
    assert new.replace("a" * 64, "") != text  # only the digest changed
    with pytest.raises(ValueError):
        module.with_config_image(text, "sha256:ABC")
    with pytest.raises(ValueError):
        module.with_config_image("no image here", "sha256:" + "a" * 64)
    assert module.policy_image(module.VAP.read_text(encoding="utf-8")) in text


def test_write_policy_writes_nothing_when_a_rename_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``--write-policy`` computes the policy, the config and every rename before it writes any
    file: a rename that fails leaves the manifests as they were, never half-written."""
    module = _build_images()
    system = tmp_path / "bladerunner-system"
    shutil.copytree(module.SYSTEM, system)
    before = {p.name: p.read_bytes() for p in system.iterdir() if p.is_file()}
    monkeypatch.setattr(module, "SYSTEM", system)
    monkeypatch.setattr(module, "VAP", system / module.VAP.name)
    monkeypatch.setattr(module, "CONFIG", system / module.CONFIG.name)
    monkeypatch.setattr(module, "build", lambda archive: "sha256:" + "ab" * 32)

    def failing(*args: object, **kwargs: object) -> object:
        raise ValueError("no name to rename")

    monkeypatch.setattr(module, "with_config_names", failing)
    assert module.main(["--write-policy"]) == 1
    assert {p.name: p.read_bytes() for p in system.iterdir() if p.is_file()} == before


def test_write_config_names_renames_every_config_without_building(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``--write-config-names`` names each immutable ConfigMap by its content, in
    ``configmaps.yaml`` and in the Deployments that mount it, and never builds an image."""
    module = _build_images()
    system = tmp_path / "bladerunner-system"
    shutil.copytree(module.SYSTEM, system)
    # an old fixed name and a stale hash: both are rewritten to the content's name
    configmaps = (system / "configmaps.yaml").read_text(encoding="utf-8")
    for prefix in module.CONFIGS:
        configmaps = module.config_name_pattern(prefix).sub(prefix, configmaps)
    for name in ("controller.yaml", "cchia/controller.yaml", "granter.yaml", "actuator.yaml"):
        path = system / name
        text = path.read_text(encoding="utf-8")
        for prefix in module.CONFIGS:
            text = module.config_name_pattern(prefix).sub(prefix + "-0000000000", text)
        path.write_text(text, encoding="utf-8", newline="")
    (system / "configmaps.yaml").write_text(configmaps, encoding="utf-8", newline="")

    def no_build(archive: Path) -> str:
        raise AssertionError("built an image")

    monkeypatch.setattr(module, "build", no_build)
    monkeypatch.setattr(module, "SYSTEM", system)
    assert module.main(["--write-config-names"]) == 0
    written = (system / "configmaps.yaml").read_text(encoding="utf-8")
    assert len(module.CONFIGS) == 6
    for prefix, mounts in module.CONFIGS.items():
        name = module.config_name(written, prefix)
        assert re.fullmatch(re.escape(prefix) + "-[0-9a-f]{10}", name)
        assert f"name: {name}\n" in written.replace("\r\n", "\n")
        for mount in mounts:
            text = (system / mount).read_text(encoding="utf-8")
            assert name in text and prefix + "-0000000000" not in text
    # a second run changes nothing
    before = {p: p.read_bytes() for p in system.rglob("*.yaml")}
    assert module.main(["--write-config-names"]) == 0
    assert {p: p.read_bytes() for p in system.rglob("*.yaml")} == before


def test_a_new_config_content_gets_a_new_name_in_both_manifests() -> None:
    """--write-policy renames the controller's immutable config with its content."""
    module = _build_images()
    configmaps = module.CONFIG.read_text(encoding="utf-8")
    controller = module.CONTROLLER.read_text(encoding="utf-8")
    # the repository's manifests are already named by their content: nothing changes
    assert module.with_config_name(configmaps, controller) == (configmaps, controller)
    changed = module.with_config_image(configmaps, "sha256:" + "a" * 64)
    new_maps, new_controller = module.with_config_name(changed, controller)
    old_name = module.config_name(configmaps)
    new_name = module.config_name(changed)
    assert old_name != new_name and new_name.startswith("bladerunner-controller-config-")
    assert old_name not in new_maps and new_name in new_maps
    assert old_name not in new_controller and new_name in new_controller
    assert module.with_config_name(new_maps, new_controller) == (new_maps, new_controller)
    with pytest.raises(ValueError):
        module.config_name("no controller config here")
