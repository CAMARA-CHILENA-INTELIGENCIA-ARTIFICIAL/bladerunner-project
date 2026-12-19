# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The arena agent image (TASK-027): deploy/images/arena-agent/Dockerfile.

The pod sensor's distroless Python base by digest (pinned in deploy/pins.json), the agent script
and the scenarios, a fixed entrypoint that is the command line policies/detectors.json knows
(``/usr/bin/python3.13 -I /app/agent.py``), and no default argument: the manifest names the
command. Built from the repository root by a plain docker build (not reproducible bit for bit:
its digest is read after the build, as the test agent's)."""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from tests.detector_events import PROFILE

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "deploy" / "images" / "arena-agent" / "Dockerfile"
AGENT = ROOT / "deploy" / "images" / "arena-agent" / "agent.py"
SENSOR = ROOT / "deploy" / "images" / "pod-sensor" / "Dockerfile"
PINS = ROOT / "deploy" / "pins.json"
BASE = re.compile(r"^gcr\.io/distroless/python3-debian1[23]:nonroot@sha256:[0-9a-f]{64}$")


def _instructions(path: Path = DOCKERFILE) -> list[str]:
    assert path.is_file(), f"{path} is missing"
    lines = path.read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]


def _agent() -> Any:
    spec = importlib.util.spec_from_file_location("arena_agent_image", AGENT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["arena_agent_image"] = module
    spec.loader.exec_module(module)
    return module


def test_the_base_is_the_sensors_distroless_python_by_digest_and_pinned() -> None:
    froms = [line.split()[1] for line in _instructions() if line.startswith("FROM ")]
    assert len(froms) == 1 and BASE.match(froms[0])
    assert froms[0] in json.loads(PINS.read_text(encoding="utf-8"))["images"]
    assert froms == [line.split()[1] for line in _instructions(SENSOR) if line.startswith("FROM ")]


def test_it_copies_the_script_and_the_scenarios_with_the_profiles_entrypoint() -> None:
    lines = _instructions()
    assert [line.split()[0] for line in lines] == [
        "FROM",
        "COPY",
        "COPY",
        "WORKDIR",
        "USER",
        "ENTRYPOINT",
    ]
    assert lines[1] == "COPY --chmod=0555 deploy/images/arena-agent/agent.py /app/agent.py"
    assert lines[2] == "COPY --chmod=0555 arena/scenarios/ /app/scenarios/"
    assert lines[3] == "WORKDIR /app"
    assert lines[4] == "USER 65532:65532"  # the base's nonroot user; the pods set their own
    entrypoint = json.loads(lines[5].removeprefix("ENTRYPOINT "))
    agent = _agent()
    assert entrypoint == [agent.PYTHON, "-I", agent.AGENT_PATH]
    assert agent.AGENT_PATH in PROFILE.interpreted_paths
    assert not any(line.startswith(("CMD", "ENV", "RUN", "ADD")) for line in lines)


def test_the_agent_finds_the_scenarios_where_the_image_puts_them() -> None:
    agent = _agent()
    assert Path(agent.AGENT_PATH).parent.as_posix() == "/app"
    assert agent.SCENARIOS == AGENT.resolve().parent / "scenarios"  # /app/scenarios in the image
    assert (ROOT / "arena" / "scenarios").is_dir()


def test_the_agent_file_has_no_cr() -> None:
    """The image copies the bytes as they are; .gitattributes keeps deploy/images LF."""
    assert b"\r" not in AGENT.read_bytes()
    assert "deploy/images/** text eol=lf" in (ROOT / ".gitattributes").read_text(encoding="utf-8")


def test_the_build_context_keeps_the_scenarios() -> None:
    ignored = (ROOT / ".dockerignore").read_text(encoding="utf-8").split()
    assert not any(entry.strip("/").startswith(("arena", "deploy")) for entry in ignored)


def test_dependabot_watches_the_arena_agent_base() -> None:
    text = (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    assert "directory: /deploy/images/arena-agent" in text


def test_the_scenarios_the_image_copies_are_lf_on_every_checkout() -> None:
    """The image copies arena/scenarios byte for byte: a Windows checkout must not put CRLF in it.

    Fails, never skips, without git: the attribute is read from git, as for policies/."""
    paths = sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "arena").rglob("*.json"))
    assert "arena/scenarios/benign.json" in paths and "arena/new.json" not in paths
    done = subprocess.run(
        ["git", "check-attr", "text", "eol", "--", *paths, "arena/new.json"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    values = {
        tuple(line.rsplit(": ", 2)[:2]): line.rsplit(": ", 2)[2]
        for line in done.stdout.splitlines()
    }
    for path in [*paths, "arena/new.json"]:
        assert values[(path, "text")] == "set", path
        assert values[(path, "eol")] == "lf", path
    assert "arena/** text eol=lf" in (ROOT / ".gitattributes").read_text(encoding="utf-8")
    for path in paths:
        assert b"\r" not in (ROOT / path).read_bytes(), path
