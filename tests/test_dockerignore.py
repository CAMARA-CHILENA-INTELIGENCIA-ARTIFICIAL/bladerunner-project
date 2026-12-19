# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors

"""The Docker build context must never carry private or generated files."""

from __future__ import annotations

import re
import shutil
import subprocess  # nosec B404 - runs the docker CLI with fixed arguments
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DOCKERIGNORE = ROOT / ".dockerignore"

FORBIDDEN = [
    ".git/config",
    ".ai/private/x.md",
    ".env",
    ".env.local",
    ".venv/x",
    ".venv-win/x",
    "evidence/hs-1/session.json",
    "examples/evidence/x",
    "htmlcov/index.html",
    "CLAUDE.local.md",
    "AGENTS.local.md",
    ".superpowers/sdd/x",
    "Claude outputs/x",
    "src/bladerunner/__pycache__/x.pyc",
    ".mypy_cache/x",
    ".pytest_cache/x",
    ".ruff_cache/x",
    ".hypothesis/x",
    ".coverage",
    "coverage.xml",
    ".vscode/x",
    "logs/x",
    "data/x",
    "models/x",
    ".claude/settings.local.json",
    ".coverage.host.123",
    "dist/x.whl",
    "build/lib/x",
    "src/bladerunner.egg-info/PKG-INFO",
    # The kind cluster's kubeconfig and signer (Le-A security m-4).
    ".tools/kind-bladerunner/kubeconfig",
    ".tools/kind-bladerunner/signer/id_ed25519",
]
KEPT = [
    "pyproject.toml",
    "src/bladerunner/cli.py",
    "README.md",
    "LICENSE",
    "requirements-cchia.txt",
    # CCHIA ships in the image (ADR-017): its skill folder only.
    "vendor/cchia-security-skills/seguridad-ia-cchia/scripts/cchia.py",
]
# Still out: the rest of the submodule and anything generated inside the skill folder.
VENDOR_OUT = [
    "vendor/cchia-security-skills/README.md",
    "vendor/cchia-security-skills/.git",
    "vendor/other/x",
    "vendor/cchia-security-skills/seguridad-ia-cchia/scripts/__pycache__/cchia.cpython-312.pyc",
    "vendor/cchia-security-skills/seguridad-ia-cchia/x.pyc",
    "vendor/cchia-security-skills/seguridad-ia-cchia/sub/.env",
    "vendor/cchia-security-skills/seguridad-ia-cchia/.env.local",
]


def _patterns() -> list[str]:
    lines = [ln.strip() for ln in DOCKERIGNORE.read_text(encoding="utf-8").splitlines()]
    return [ln for ln in lines if ln and not ln.startswith("#")]


def _to_regex(pattern: str) -> re.Pattern[str]:
    """Translate a .dockerignore pattern (Go filepath.Match plus `**`) to a regex.

    A minimal model of Docker's rules: no character classes, no escapes and no
    filepath.Clean. The `docker`-marked build test below is the real safeguard.
    """
    pattern = pattern.rstrip("/")
    out = ""
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif pattern.startswith("**", i):
            out += ".*"
            i += 2
        elif pattern[i] == "*":
            out += "[^/]*"
            i += 1
        elif pattern[i] == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(pattern[i])
            i += 1
    return re.compile(out + r"\Z")


def is_excluded(path: str) -> bool:
    """Docker semantics: patterns are rooted, a match on a parent directory excludes the
    path, `!` re-includes, and the last matching pattern wins."""
    parts = path.split("/")
    prefixes = ["/".join(parts[: n + 1]) for n in range(len(parts))]
    excluded = False
    for pattern in _patterns():
        negate = pattern.startswith("!")
        regex = _to_regex(pattern[1:] if negate else pattern)
        if any(regex.match(p) for p in prefixes):
            excluded = not negate
    return excluded


@pytest.mark.parametrize("path", FORBIDDEN)
def test_forbidden_paths_are_excluded(path: str) -> None:
    assert is_excluded(path), f"{path} would enter the build context"


@pytest.mark.parametrize("path", VENDOR_OUT)
def test_only_the_cchia_skill_folder_of_vendor_is_kept(path: str) -> None:
    assert is_excluded(path), f"{path} would enter the build context"


@pytest.mark.parametrize("path", KEPT)
def test_build_inputs_are_kept(path: str) -> None:
    assert not is_excluded(path), f"{path} is needed by the build"


def test_no_negation_reincludes_a_forbidden_path() -> None:
    negations = [p for p in _patterns() if p.startswith("!")]
    for pattern in negations:
        regex = _to_regex(pattern[1:])
        for path in FORBIDDEN:
            parts = path.split("/")
            prefixes = ["/".join(parts[: n + 1]) for n in range(len(parts))]
            assert not any(regex.match(p) for p in prefixes), f"{pattern} re-includes {path}"
    for path in FORBIDDEN:
        assert is_excluded(path)


@pytest.mark.docker
def test_docker_build_context_has_no_private_files(tmp_path: Path) -> None:
    """Integration check with a real build. Not a security control: it skips without Docker."""
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not installed")
    probe = subprocess.run(  # nosec B603 - fixed arguments
        [docker, "info"], capture_output=True, text=True, timeout=60, check=False
    )
    if probe.returncode != 0:
        pytest.skip("docker daemon is not reachable")

    ctx = tmp_path / "ctx"
    ctx.mkdir()
    shutil.copy(DOCKERIGNORE, ctx / ".dockerignore")
    (ctx / "Dockerfile").write_text("FROM scratch\nCOPY . /ctx\n", encoding="utf-8")
    for path in [*FORBIDDEN, *KEPT]:
        target = ctx / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("canary", encoding="utf-8")

    out = tmp_path / "out"
    result = subprocess.run(  # nosec B603 - fixed arguments
        [docker, "build", "--no-cache", "--output", f"type=local,dest={out}", str(ctx)],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    for path in FORBIDDEN:
        assert not (out / "ctx" / path).exists(), f"{path} reached the build context"
    for path in KEPT:
        assert (out / "ctx" / path).exists(), f"{path} is missing from the build context"
