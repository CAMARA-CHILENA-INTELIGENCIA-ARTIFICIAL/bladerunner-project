# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The CCHIA Security Compiler is vendored as a git submodule pinned to one commit."""

from __future__ import annotations

import importlib.util
import subprocess  # nosec B404 - fixed argv lists, never a shell
import sys
from pathlib import Path
from types import ModuleType

import pytest

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - the gate runs on 3.12
    import tomli as tomllib

ROOT = Path(__file__).resolve().parent.parent
SUBMODULE = "vendor/cchia-security-skills"
PIN_FILE = ROOT / "vendor" / "cchia-security-skills.pin"
PINNED = "e44981d13161b9535f942d22a1fc105a84b787e7"  # pragma: allowlist secret - public git commit id of the pin
UPSTREAM = "https://github.com/argorixlabs/cchia-security-skills.git"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def _gitlink() -> str:
    """The commit that HEAD records for the submodule, or "" if it records none."""
    done = subprocess.run(  # nosec B603, B607 - fixed argv, git found on PATH
        ["git", "ls-tree", "HEAD", SUBMODULE],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    fields = done.stdout.split()
    return fields[2] if len(fields) >= 3 and fields[1] == "commit" else ""


def test_gitmodules_declares_the_submodule_path_and_upstream() -> None:
    text = _read(ROOT / ".gitmodules")
    assert f"path = {SUBMODULE}" in text
    assert f"url = {UPSTREAM}" in text


def test_pin_file_holds_the_pinned_commit() -> None:
    assert _read(PIN_FILE).strip() == PINNED


def test_gitlink_in_head_equals_the_pin_file() -> None:
    assert _gitlink() == PINNED
    assert _gitlink() == _read(PIN_FILE).strip()


def test_submodule_ships_its_license_and_notice() -> None:
    assert (ROOT / SUBMODULE / "LICENSE").is_file()
    assert (ROOT / SUBMODULE / "NOTICE.md").is_file()


def test_repo_notice_attributes_cchia_under_apache_2() -> None:
    text = _read(ROOT / "NOTICE")
    assert "CCHIA Security Compiler" in text
    assert "Apache-2.0" in text
    assert f"{SUBMODULE}/NOTICE.md" in text


def _load_gate() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "verify_gate_vendor", ROOT / "scripts" / "verify.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up while it loads
    spec.loader.exec_module(module)
    return module


def test_ruff_excludes_vendor() -> None:
    config = tomllib.loads(_read(ROOT / "pyproject.toml"))
    assert "vendor" in config["tool"]["ruff"]["extend-exclude"]


def test_gate_runs_mypy_on_src_only(monkeypatch: pytest.MonkeyPatch) -> None:
    gate = _load_gate()
    calls: list[tuple[str, ...]] = []

    def fake_module(module: str, *args: str, **kwargs: object) -> object:
        calls.append((module, *args))
        return gate.Proc(0, "", "")

    passed = gate.Result("stub", gate.Status.PASS, "stub")
    monkeypatch.setattr(gate, "run_module", fake_module)
    monkeypatch.setattr(gate, "gate_tools_check", lambda: passed)
    monkeypatch.setattr(gate, "suppressions_check", lambda: passed)
    monkeypatch.setattr(gate, "_secrets_checks", lambda *a, **k: [passed])
    monkeypatch.setattr(gate, "_demo_check", lambda: passed)
    gate.main([])
    mypy = [call[1:] for call in calls if call[0] == "mypy"]
    assert mypy == [("src",)]
    assert not any("vendor" in arg for call in calls for arg in call)


def test_the_image_copies_the_pinned_commit_of_the_submodule() -> None:
    """The image copies the submodule's worktree (ADR-017): it is the pinned commit when the
    submodule's HEAD is the pin and its folder has nothing changed or untracked."""
    head = subprocess.run(  # nosec B603, B607 - fixed argv, git found on PATH
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT / SUBMODULE,
        capture_output=True,
        text=True,
        check=False,
    )
    if head.returncode != 0:
        pytest.skip("the submodule is not checked out")
    assert head.stdout.strip() == PINNED
    status = subprocess.run(  # nosec B603, B607 - fixed argv, git found on PATH
        # Contents up to line endings, which the image's build normalizes to the commit's LF; the
        # image's COPY sets its own modes.
        ["git", "-c", "core.fileMode=false", "-c", "core.autocrlf=true", "status", "--porcelain"]
        + ["--untracked-files=all", "--", "seguridad-ia-cchia"],
        cwd=ROOT / SUBMODULE,
        capture_output=True,
        text=True,
        check=True,
    )
    assert status.stdout == ""


# --- Fix round (Le-A reviews M4, m-4): the pin is enforced when the image is built ---

PIN_LISTS = ROOT / "deploy" / "images" / "bladerunner"


def _pin_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "cchia_image_pin", ROOT / "scripts" / "cchia_image_pin.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_image_lists_are_the_blobs_of_the_pinned_commit() -> None:
    """``cchia.sha256`` (every file of the skill folder at the pin, as git stores it) and
    ``cchia.text`` (those whose line endings a checkout may change) are what the script makes from
    the pinned commit: the build checks the copied folder against them."""
    if not (ROOT / SUBMODULE / ".git").exists():
        pytest.skip("the submodule is not checked out")
    sums, text = _pin_script().lists(ROOT)
    assert (PIN_LISTS / "cchia.sha256").read_bytes() == sums.encode("utf-8")
    assert (PIN_LISTS / "cchia.text").read_bytes() == text.encode("utf-8")
    names = [line.split("  ", 1)[1] for line in sums.splitlines()]
    assert len(names) == 168 and "./scripts/cchia.py" in names
    assert set(text.splitlines()) <= set(names)


def test_the_text_files_are_those_without_nul_or_carriage_return() -> None:
    module = _pin_script()
    assert module.is_text(b"a\nb\n")
    assert not module.is_text(b"a\r\nb\r\n")  # stored with CRLF: copied as it is
    assert not module.is_text(b"\x00\x01")  # binary


def test_the_skill_folder_has_nothing_ignored_either() -> None:
    """An ignored file inside the skill folder would enter the build context too (the build's
    check refuses it; this says so before any build)."""
    if not (ROOT / SUBMODULE / ".git").exists():
        pytest.skip("the submodule is not checked out")
    status = subprocess.run(  # nosec B603, B607 - fixed argv, git found on PATH
        ["git", "status", "--porcelain", "--ignored", "--untracked-files=all", "--"]
        + ["seguridad-ia-cchia"],
        cwd=ROOT / SUBMODULE,
        capture_output=True,
        text=True,
        check=True,
    )
    assert [line for line in status.stdout.splitlines() if line.startswith(("!!", "??"))] == []
