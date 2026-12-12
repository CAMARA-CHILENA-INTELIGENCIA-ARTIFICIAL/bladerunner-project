# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The ``bladerunner`` image (ADR-014, D8; C16): one image for controller, engine, granter and
actuator. The base is pinned by digest and ``openssh-client`` by its exact apt version, both in
``deploy/pins.json``, which ``scripts/k8s_pins.py`` checks; Python packages are installed from a
hashed requirements file that matches the gate's lock; the user is not root; ``vendor/`` is not
copied. A ``docker`` test builds it and looks inside."""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess  # nosec B404 - runs the docker CLI with fixed arguments
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
PINS = ROOT / "deploy" / "pins.json"
IMAGE_DIR = ROOT / "deploy" / "images" / "bladerunner"
DOCKERFILE = IMAGE_DIR / "Dockerfile"
REQUIREMENTS = IMAGE_DIR / "requirements.txt"
GATE_LOCK = ROOT / "requirements-gate.txt"
RUNTIME_PACKAGES = {
    "annotated-types",
    "pydantic",
    "pydantic-core",
    "typing-extensions",
    "typing-inspection",
    "setuptools",  # to build the package; removed afterwards
}


def _pins_module() -> Any:
    spec = importlib.util.spec_from_file_location(
        "k8s_pins_deploy", ROOT / "scripts" / "k8s_pins.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["k8s_pins_deploy"] = module
    spec.loader.exec_module(module)
    return module


def _pins() -> dict[str, Any]:
    assert PINS.is_file()
    return json.loads(PINS.read_text(encoding="utf-8"))


def _instructions() -> list[str]:
    """The Dockerfile's instructions, continuation lines joined, comments dropped."""
    assert DOCKERFILE.is_file()
    text = DOCKERFILE.read_text(encoding="utf-8")
    joined = re.sub(r"\\\r?\n", " ", text)
    return [
        line.strip()
        for line in joined.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def _locked(path: Path) -> dict[str, str]:
    """``name -> version`` of each ``name==version`` requirement of a pip lock."""
    assert path.is_file()
    found = re.findall(
        r"^([a-z0-9][a-z0-9._-]*)==([^\s\\;]+)", path.read_text(encoding="utf-8"), re.MULTILINE
    )
    return dict(found)


def test_the_deploy_pins_verify() -> None:
    assert _pins_module().verify(PINS) == []


def test_the_base_image_is_the_pinned_digest() -> None:
    froms = [line.split()[1] for line in _instructions() if line.upper().startswith("FROM ")]
    assert froms == [ref for ref in _pins()["images"] if ref.startswith("python:3.12-slim-trixie@")]
    assert re.fullmatch(r"python:3\.12-slim-trixie@sha256:[0-9a-f]{64}", froms[0])


def test_openssh_client_is_installed_at_its_pinned_version() -> None:
    version = _pins()["apt"]["openssh-client"]
    assert re.fullmatch(r"1:[0-9.]+p[0-9]+-[0-9]+\S*", version)
    runs = " ".join(line for line in _instructions() if line.upper().startswith("RUN "))
    assert f"openssh-client={version}" in runs
    assert "--no-install-recommends" in runs


def test_python_packages_come_from_a_hashed_lock_that_matches_the_gate() -> None:
    runs = " ".join(line for line in _instructions() if line.upper().startswith("RUN "))
    assert "--require-hashes" in runs
    assert "--no-deps" in runs and "--no-index" in runs
    image = _locked(REQUIREMENTS)
    assert set(image) == RUNTIME_PACKAGES
    gate = _locked(GATE_LOCK)
    assert {name: gate[name] for name in image} == image
    text = REQUIREMENTS.read_text(encoding="utf-8")
    blocks = re.split(r"\n(?=[a-z])", text.strip())
    assert all("--hash=sha256:" in block for block in blocks if "==" in block)


def test_the_image_runs_as_a_user_that_is_not_root_and_copies_no_vendor() -> None:
    lines = _instructions()
    users = [line.split()[1] for line in lines if line.upper().startswith("USER ")]
    assert users and re.fullmatch(r"[1-9][0-9]{3,}:[1-9][0-9]{3,}", users[-1])
    copies = [line for line in lines if line.upper().startswith(("COPY ", "ADD "))]
    assert copies
    assert not any(line.upper().startswith("ADD ") for line in copies)
    assert not any(re.search(r"\s\.\s", f" {line} ") or "vendor" in line for line in copies)


@pytest.mark.docker
def test_the_image_builds_and_holds_what_the_processes_need() -> None:
    """Builds the image (with the build cache) and runs checks inside it."""
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not installed")
    probe = subprocess.run(  # nosec B603 - fixed arguments
        [docker, "info"], capture_output=True, text=True, timeout=60, check=False
    )
    if probe.returncode != 0:
        pytest.skip("docker daemon is not reachable")
    tag = "bladerunner:test-c16"
    build = subprocess.run(  # nosec B603 - fixed arguments
        [docker, "build", "-f", str(DOCKERFILE), "-t", tag, str(ROOT)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=900,
        check=False,
    )
    assert build.returncode == 0, build.stderr[-4000:]
    script = textwrap.dedent(
        """
        import importlib.metadata, importlib.util, os, stat
        info = os.stat("/usr/bin/ssh-keygen")
        print(os.getuid())
        print(info.st_uid, oct(stat.S_IMODE(info.st_mode)))
        names = importlib.metadata.entry_points(group="console_scripts").names
        print(sorted(n for n in names if n.startswith("bladerunner-")))
        print(importlib.util.find_spec("setuptools") is None)
        import bladerunner.controller.processes, bladerunner.hunt.redaction_worker
        print(any("vendor" in name for name in os.listdir("/")))
        """
    )
    inside = subprocess.run(  # nosec B603 - fixed arguments
        [docker, "run", "--rm", "--entrypoint", "python", tag, "-I", "-c", script],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert inside.returncode == 0, inside.stderr
    uid, ssh_keygen, scripts, no_setuptools, vendor = inside.stdout.splitlines()
    assert uid != "0"
    assert ssh_keygen == "0 0o755"
    assert scripts == str(
        [
            "bladerunner-actuator",
            "bladerunner-controller",
            "bladerunner-ctl",
            "bladerunner-engine",
            "bladerunner-granter",
        ]
    )
    assert no_setuptools == "True"
    assert vendor == "False"
