# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The ``bladerunner`` image (ADR-014): one image for controller, engine, granter and
actuator. The base is pinned by digest and ``openssh-client`` by its exact apt version, both in
``deploy/pins.json``, which ``scripts/k8s_pins.py`` checks; Python packages are installed from a
hashed requirements file that matches the gate's lock; the user is not root; of ``vendor/`` only
CCHIA's skill folder is copied, to ``/opt/cchia`` (ADR-017). A ``docker`` test builds it and looks
inside."""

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
    "cryptography",  # AES-256-GCM for CCHIA's token (ADR-017, amendment 1), and its two packages
    "cffi",
    "pycparser",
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


CCHIA_COPY = "COPY vendor/cchia-security-skills/seguridad-ia-cchia /opt/cchia"


def test_the_image_runs_as_a_user_that_is_not_root_and_copies_no_vendor() -> None:
    lines = _instructions()
    users = [line.split()[1] for line in lines if line.upper().startswith("USER ")]
    assert users and re.fullmatch(r"[1-9][0-9]{3,}:[1-9][0-9]{3,}", users[-1])
    copies = [line for line in lines if line.upper().startswith(("COPY ", "ADD "))]
    assert copies
    assert not any(line.upper().startswith("ADD ") for line in copies)
    assert not any(re.search(r"\s\.\s", f" {line} ") for line in copies)
    # Of vendor/, only CCHIA's skill folder (ADR-017).
    assert [line for line in copies if "vendor" in line] == [CCHIA_COPY]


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
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # compiled: it must load
        assert AESGCM(b"k" * 32).decrypt(b"n" * 12, AESGCM(b"k" * 32).encrypt(b"n" * 12, b"x", b"a"), b"a") == b"x"
        import bladerunner.policy.cchia_token
        print(any("vendor" in name for name in os.listdir("/")))
        # CCHIA (ADR-017): root-owned, its venv has no pip, kubectl is 0755.
        kubectl = os.stat("/opt/cchia-bin/kubectl")
        print(kubectl.st_uid, oct(stat.S_IMODE(kubectl.st_mode)))
        print(os.stat("/opt/cchia/scripts/cchia.py").st_uid, os.path.isfile("/opt/cchia-venv/bin/python"))
        print(os.path.exists("/opt/cchia-venv/bin/pip"))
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
    uid, ssh_keygen, scripts, no_setuptools, vendor, kubectl, entry, pip = (
        inside.stdout.splitlines()
    )
    assert uid != "0"
    assert ssh_keygen == "0 0o755"
    assert scripts == str(
        [
            "bladerunner-actuator",
            "bladerunner-cchia",
            "bladerunner-controller",
            "bladerunner-ctl",
            "bladerunner-engine",
            "bladerunner-granter",
        ]
    )
    assert no_setuptools == "True"
    assert vendor == "False"
    assert kubectl == "0 0o755"
    assert entry == "0 True"
    assert pip == "False"
    _check_cchia_inside(docker, tag)


def _check_cchia_inside(docker: str, tag: str) -> None:
    """The image's ``/opt/cchia`` holds exactly the skill folder of the pinned commit, byte for
    byte as git stores it, whatever line endings the build host's checkout has; its venv runs
    CCHIA; kubectl is the pin."""
    import hashlib

    submodule = ROOT / "vendor" / "cchia-security-skills"
    listed = subprocess.run(  # nosec B603, B607 - fixed argv, git found on PATH
        ["git", "ls-tree", "-r", "-z", "--name-only", "HEAD", "seguridad-ia-cchia"],
        cwd=submodule,
        capture_output=True,
        check=True,
    ).stdout.decode("utf-8")
    expected = {}
    for name in filter(None, listed.split("\0")):
        blob = subprocess.run(  # nosec B603, B607 - fixed argv, git found on PATH
            ["git", "cat-file", "blob", f"HEAD:{name}"],
            cwd=submodule,
            capture_output=True,
            check=True,
        ).stdout
        expected[name.removeprefix("seguridad-ia-cchia/")] = hashlib.sha256(blob).hexdigest()
    script = textwrap.dedent(
        """
        import hashlib, json, os, subprocess
        found = {}
        for folder, _, names in os.walk("/opt/cchia"):
            for name in names:
                path = os.path.join(folder, name)
                with open(path, "rb") as handle:
                    found[os.path.relpath(path, "/opt/cchia")] = hashlib.sha256(handle.read()).hexdigest()
        with open("/opt/cchia-bin/kubectl", "rb") as handle:
            kubectl = hashlib.sha256(handle.read()).hexdigest()
        imported = subprocess.run(
            ["/opt/cchia-venv/bin/python", "-I", "-c", "import yaml, jsonschema"], check=False
        ).returncode
        print(json.dumps({"files": found, "kubectl": kubectl, "imported": imported}))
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
    seen = json.loads(inside.stdout)
    assert seen["files"] == expected
    lock = json.loads((ROOT / "spikes" / "containment" / "pins.json").read_text(encoding="utf-8"))
    assert "sha256:" + seen["kubectl"] == lock["downloads"]["kubectl-linux-amd64"]["sha256"]
    assert seen["imported"] == 0


def test_the_arenas_code_is_not_in_the_products_package() -> None:
    """The image installs the package: what judges the arena stays in the repository, and nothing
    of the product imports it."""
    from setuptools import find_packages

    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    find = text.partition("[tool.setuptools.packages.find]\n")[2].partition("\n\n")[0]
    assert 'where = ["src"]' in find
    excluded = re.search(r"^exclude = (\[.*\])$", find, re.MULTILINE)
    exclude = json.loads(excluded.group(1)) if excluded else []
    packages = find_packages(str(ROOT / "src"), exclude=exclude)
    assert "bladerunner.hunt.detectors" in packages
    assert not [name for name in packages if name.startswith("bladerunner.arena")]
    source = ROOT / "src" / "bladerunner"
    for path in source.rglob("*.py"):
        if source / "arena" not in path.parents:
            assert "bladerunner.arena" not in path.read_text(encoding="utf-8"), path
