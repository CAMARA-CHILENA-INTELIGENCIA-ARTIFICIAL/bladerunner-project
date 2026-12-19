# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The pod stopper image (TASK-016, ADR-016 6): distroless Python by digest, the same base as the
pod sensor, the stopper file alone, a fixed entrypoint and no default argument. ``scripts/
build_images.py --stopper`` builds it reproducibly and prints its digest; it writes nothing into
the deployment and loads nothing into a cluster. A ``docker`` test builds it twice, looks inside
the archive, and runs the built image against a forking workload in disposable containers."""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess  # nosec B404 - runs the docker CLI with fixed arguments
import sys
import tarfile
import uuid
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "deploy" / "images" / "pod-stopper" / "Dockerfile"
SENSOR = ROOT / "deploy" / "images" / "pod-sensor" / "Dockerfile"
PINS = ROOT / "deploy" / "pins.json"
BASE = re.compile(r"^gcr\.io/distroless/python3-debian1[23]:nonroot@sha256:[0-9a-f]{64}$")
SHELLS = {"sh", "bash", "dash", "ash", "zsh", "busybox"}


def _build_images() -> Any:
    spec = importlib.util.spec_from_file_location(
        "build_images", ROOT / "scripts" / "build_images.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["build_images"] = module
    spec.loader.exec_module(module)
    return module


def _instructions(path: Path = DOCKERFILE) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]


def test_the_base_is_the_sensors_distroless_python_by_digest_and_pinned() -> None:
    froms = [line.split()[1] for line in _instructions() if line.startswith("FROM ")]
    assert len(froms) == 1 and BASE.match(froms[0])
    assert froms[0] in json.loads(PINS.read_text(encoding="utf-8"))["images"]
    assert froms == [line.split()[1] for line in _instructions(SENSOR) if line.startswith("FROM ")]


def test_it_copies_the_stopper_alone_with_a_fixed_entrypoint_and_no_argument() -> None:
    lines = _instructions()
    assert [line.split()[0] for line in lines] == ["FROM", "COPY", "USER", "ENTRYPOINT"]
    assert (
        lines[1]
        == "COPY --chmod=0555 src/bladerunner/podstopper/stopper.py /opt/bladerunner/podstopper.py"
    )
    assert lines[2] == "USER 65532:65532"  # the base's nonroot user; the pod sets the target's
    assert json.loads(lines[3].removeprefix("ENTRYPOINT ")) == [
        "/usr/bin/python3.13",
        "-I",
        "-B",
        "/opt/bladerunner/podstopper.py",
    ]
    assert not any(line.startswith("CMD") for line in lines)


def _git(*args: str) -> str:
    done = subprocess.run(
        ["git", *args], cwd=ROOT, capture_output=True, text=True, check=False, timeout=60
    )  # nosec B603, B607 - fixed git arguments, no shell
    assert done.returncode == 0, done.stderr
    return done.stdout


def test_the_stopper_file_is_lf_in_the_index_and_in_the_build_context() -> None:
    """The image copies the file byte for byte: a CRLF checkout would build another digest. Without
    git, or outside a repository, this fails: it never skips."""
    path = "src/bladerunner/podstopper/stopper.py"
    attributes = _git("check-attr", "text", "eol", "--", path, "src/bladerunner/podstopper/new.py")
    assert attributes.count(": text: set") == 2 and attributes.count(": eol: lf") == 2, attributes
    eol = _git("ls-files", "--eol", "--", path).split()
    assert eol[:2] == ["i/lf", "w/lf"], eol


def test_the_stopper_file_in_the_build_context_has_no_cr() -> None:
    """Needs no git: it runs in an export too. The image copies these bytes as they are."""
    assert b"\r" not in (ROOT / "src" / "bladerunner" / "podstopper" / "stopper.py").read_bytes()


def test_dependabot_watches_the_stopper_base() -> None:
    text = (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    assert "directory: /deploy/images/pod-stopper" in text


def test_the_stopper_package_is_gated() -> None:
    spec = importlib.util.spec_from_file_location("verify", ROOT / "scripts" / "verify.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["verify"] = module
    spec.loader.exec_module(module)
    assert "src/bladerunner/podstopper" in module.GATED_PACKAGES


def test_stopper_builds_its_own_image_and_writes_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _build_images()
    assert module.STOPPER_IMAGE == "bladerunner-pod-stopper"
    assert module.STOPPER_TAG == "bladerunner-pod-stopper:build"
    assert module.STOPPER_IMAGE != module.IMAGE
    built: list[tuple[Path, Path, str]] = []

    def fake_build(archive: Path, dockerfile: Path = module.DOCKERFILE, tag: str = "") -> str:
        built.append((archive, dockerfile, tag))
        return "sha256:" + "d" * 64

    monkeypatch.setattr(module, "build", fake_build)
    monkeypatch.setattr(module, "write_config_names", lambda *a: pytest.fail("wrote config"))
    monkeypatch.setattr(module, "kind_load", lambda *a, **k: pytest.fail("loaded into kind"))
    assert module.main(["--stopper"]) == 0
    assert capsys.readouterr().out.strip() == "bladerunner-pod-stopper@sha256:" + "d" * 64
    assert [(d, t) for _, d, t in built] == [(module.STOPPER_DOCKERFILE, module.STOPPER_TAG)]
    assert module.main(["--stopper", "--write-config-names"]) == 2
    assert len(built) == 1


STOPPER_VAP = ROOT / "deploy" / "k8s" / "bladerunner-system" / "vap-stopper-attach.yaml"


def test_stopper_write_policy_writes_its_digest_into_the_policy_and_the_actuator_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``--stopper --write-policy``: the ``stopperImage`` of ``bladerunner-stopper-attach``, the
    only image the policy lets a suspend container run (ADR-016 item 6), and the actuator's
    ``stopper_image``, the one it attaches (b9), with the actuator's ConfigMap renamed for its new
    content; the sensor's policy and the other ConfigMaps are left as they are."""
    module = _build_images()
    assert module.STOPPER_VAP == STOPPER_VAP
    system = tmp_path / "bladerunner-system"
    shutil.copytree(module.SYSTEM, system)
    before = {p.name: p.read_text(encoding="utf-8") for p in system.iterdir() if p.is_file()}
    monkeypatch.setattr(module, "SYSTEM", system)
    monkeypatch.setattr(module, "STOPPER_VAP", system / STOPPER_VAP.name)
    monkeypatch.setattr(module, "CONFIG", system / module.CONFIG.name)
    monkeypatch.setattr(module, "build", lambda *a, **k: "sha256:" + "e" * 64)
    monkeypatch.setattr(module, "kind_load", lambda *a, **k: pytest.fail("loaded into kind"))
    assert module.main(["--stopper", "--write-policy"]) == 0
    text = (system / STOPPER_VAP.name).read_text(encoding="utf-8")
    image = "bladerunner-pod-stopper@sha256:" + "e" * 64
    assert module.policy_image(text, module.STOPPER_IMAGE) == image
    old_vap, new_vap = before[STOPPER_VAP.name].splitlines(), text.splitlines()
    assert len(old_vap) == len(new_vap)
    assert [i for i, (a, b) in enumerate(zip(old_vap, new_vap, strict=True)) if a != b] == [
        i for i, line in enumerate(old_vap) if "bladerunner-pod-stopper@sha256:" in line
    ]
    configmaps = (system / "configmaps.yaml").read_text(encoding="utf-8")
    assert f'"stopper_image": "{image}"' in configmaps
    name = module.config_name(configmaps, "bladerunner-actuator-config")
    assert name not in before["configmaps.yaml"]
    assert name in (system / "actuator.yaml").read_text(encoding="utf-8")
    after = {p.name: p.read_text(encoding="utf-8") for p in system.iterdir() if p.is_file()}
    changed = sorted(n for n in before if before[n] != after[n])
    assert changed == ["actuator.yaml", "configmaps.yaml", STOPPER_VAP.name]
    for prefix in module.CONFIGS:
        if prefix != "bladerunner-actuator-config":
            assert module.config_name(configmaps, prefix) in before["configmaps.yaml"]


def test_the_actuator_config_takes_only_a_stopper_digest() -> None:
    module = _build_images()
    text = module.CONFIG.read_text(encoding="utf-8")
    new = module.with_actuator_stopper_image(text, "sha256:" + "f" * 64)
    assert f'"stopper_image": "bladerunner-pod-stopper@sha256:{"f" * 64}"' in new
    assert len(new.splitlines()) == len(text.splitlines())
    with pytest.raises(ValueError):
        module.with_actuator_stopper_image(text, "sha256:ABC")
    with pytest.raises(ValueError):
        module.with_actuator_stopper_image("no image here", "sha256:" + "f" * 64)


def test_stopper_kind_load_loads_only_the_pinned_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _build_images()
    loaded: list[tuple[Any, ...]] = []
    pinned = module.policy_image(STOPPER_VAP.read_text(encoding="utf-8"), module.STOPPER_IMAGE)
    digest = pinned.split("@")[1]

    def load(*args: Any, **kwargs: Any) -> None:
        loaded.append((*args[1:], kwargs))

    monkeypatch.setattr(module, "kind_load", load)
    monkeypatch.setattr(module, "build", lambda *a, **k: "sha256:" + "f" * 64)
    assert module.main(["--stopper", "--kind-load", "bladerunner"]) == 1
    assert loaded == []
    monkeypatch.setattr(module, "build", lambda *a, **k: digest)
    assert module.main(["--stopper", "--kind-load", "bladerunner"]) == 0
    assert loaded == [
        ("bladerunner", digest, {"image": module.STOPPER_IMAGE, "tag": module.STOPPER_TAG})
    ]


@pytest.mark.docker
def test_two_stopper_builds_give_the_policy_digest(tmp_path: Path) -> None:
    _docker()
    module = _build_images()
    first = module.build(tmp_path / "one.tar", module.STOPPER_DOCKERFILE, module.STOPPER_TAG)
    second = module.build(tmp_path / "two.tar", module.STOPPER_DOCKERFILE, module.STOPPER_TAG)
    assert first == second
    text = STOPPER_VAP.read_text(encoding="utf-8")
    assert module.policy_image(text, module.STOPPER_IMAGE) == f"{module.STOPPER_IMAGE}@{first}"


def test_a_failed_stopper_build_fails_closed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _build_images()

    def broken(*args: Any, **kwargs: Any) -> str:
        raise subprocess.CalledProcessError(1, ["docker"])

    monkeypatch.setattr(module, "build", broken)
    assert module.main(["--stopper"]) == 1
    assert "bladerunner-pod-stopper@" not in capsys.readouterr().out


def test_the_sensor_build_is_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    module = _build_images()
    commands: list[list[str]] = []

    def fake_run(command: list[str], **kwargs: Any) -> Any:
        commands.append(command)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(module, "_tool", lambda name: name)
    monkeypatch.setattr(module.subprocess, "run", fake_run)
    monkeypatch.setattr(module, "digest_of", lambda archive: "sha256:" + "e" * 64)
    module.build(Path("a.tar"))
    module.build(Path("b.tar"), module.STOPPER_DOCKERFILE, module.STOPPER_TAG)
    sensor, stopper = commands
    assert sensor[sensor.index("-f") + 1] == str(module.DOCKERFILE)
    assert sensor[sensor.index("-t") + 1] == module.TAG
    assert stopper[stopper.index("-f") + 1] == str(module.STOPPER_DOCKERFILE)
    assert stopper[stopper.index("-t") + 1] == module.STOPPER_TAG


def _docker() -> str:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not available")
    probe = subprocess.run([docker, "info"], capture_output=True, check=False)  # nosec B603 - fixed docker arguments, no shell
    if probe.returncode != 0:
        pytest.skip("the docker daemon is not running")
    return docker


def _blob(archive: tarfile.TarFile, digest: str) -> dict[str, Any]:
    handle = archive.extractfile("blobs/sha256/" + digest.split(":")[1])
    assert handle is not None
    data: dict[str, Any] = json.load(handle)
    return data


@pytest.mark.docker
def test_two_builds_give_one_digest_and_the_image_stops_a_real_workload(tmp_path: Path) -> None:
    docker = _docker()
    module = _build_images()
    first = module.build(tmp_path / "one.tar", module.STOPPER_DOCKERFILE, module.STOPPER_TAG)
    second = module.build(tmp_path / "two.tar", module.STOPPER_DOCKERFILE, module.STOPPER_TAG)
    assert first == second
    names: set[str] = set()
    with tarfile.open(tmp_path / "one.tar") as archive:
        index = json.load(archive.extractfile("index.json"))  # type: ignore[arg-type]
        manifest = _blob(archive, index["manifests"][0]["digest"])
        config = _blob(archive, manifest["config"]["digest"])
        for layer in manifest["layers"]:
            blob = archive.extractfile("blobs/sha256/" + layer["digest"].split(":")[1])
            assert blob is not None
            with tarfile.open(fileobj=blob) as inner:
                names.update(name.lstrip("./") for name in inner.getnames())
    assert "opt/bladerunner/podstopper.py" in names
    assert "opt/bladerunner/podsensor.py" not in names
    assert not [n for n in names if "bin/" in n and n.rsplit("/", 1)[-1] in SHELLS]
    assert config["config"]["User"] == "65532:65532"
    assert config["config"]["Entrypoint"][-1] == "/opt/bladerunner/podstopper.py"
    assert not config["config"].get("Cmd")
    _run_built_image(docker, tmp_path / "one.tar", first)


def _run_built_image(docker: str, archive: Path, digest: str) -> None:
    """Load the archive under its own build tag, run it as ``stop`` and ``cont`` against a forking
    workload in a pod-like namespace, then remove the containers and that tag."""
    from tests.test_podstopper import BASE, WORKLOAD, Pod

    loaded = subprocess.run([docker, "load", "-i", str(archive)], capture_output=True, check=False)  # nosec B603 - fixed docker arguments, no shell
    if loaded.returncode != 0:
        pytest.skip(f"this docker cannot load an OCI archive: {loaded.stderr[-200:]!r}")
    pod = Pod(docker)
    try:
        if subprocess.run(
            [docker, "image", "inspect", BASE], capture_output=True, check=False
        ).returncode:  # nosec B603 - fixed docker arguments, no shell
            pytest.skip(f"{BASE} is not present locally")
        pod.start("65535:65535", "import time; time.sleep(300)")
        pod.start("10001:10001", WORKLOAD)
        for _ in range(50):
            if pod.count(10001)[0] >= 3:
                break
        assert pod.count(10001)[0] >= 3
        for action in ("stop", "cont"):
            name = f"brstoptest-{uuid.uuid4().hex[:12]}"
            command = [docker, "run", "--rm", "--name", name, "--network", "none",
                       "--user", "10001:10001", "--cap-drop", "ALL", "--read-only",
                       "--security-opt", "no-new-privileges",
                       "--pid", f"container:{pod.names[0]}",
                       "bladerunner-pod-stopper:build", action]  # fmt: skip
            out = subprocess.run(command, capture_output=True, check=False, timeout=120)  # nosec B603 - fixed docker arguments, no shell
            assert (out.returncode, out.stdout, out.stderr) == (0, b"", b""), action
            running, stopped = pod.count(10001)
            if action == "stop":
                assert running == 0 and stopped >= 3, (running, stopped)
            else:
                assert stopped == 0 and running >= 3, (running, stopped)
        # The base has what the stopper needs to make itself not dumpable: ctypes and prctl.
        probe = [docker, "run", "--rm", "--network", "none", "--entrypoint",
                 "/usr/bin/python3.13", "bladerunner-pod-stopper:build", "-I", "-c",
                 "import ctypes; print(ctypes.CDLL(None).prctl(3, 0, 0, 0, 0))"]  # fmt: skip
        dumpable = subprocess.run(probe, capture_output=True, text=True, check=False, timeout=120)  # nosec B603 - fixed docker arguments, no shell
        assert dumpable.stdout.strip() == "1", dumpable.stderr
        inspect = [docker, "image", "inspect", "-f", "{{.Id}}", "bladerunner-pod-stopper:build"]
        assert subprocess.run(inspect, capture_output=True, text=True, check=False).stdout.strip()  # nosec B603 - fixed docker arguments, no shell
    finally:
        pod.remove()
        subprocess.run(
            [docker, "rmi", "bladerunner-pod-stopper:build"], capture_output=True, check=False
        )  # nosec B603 - fixed docker arguments, no shell
    assert digest.startswith("sha256:")
