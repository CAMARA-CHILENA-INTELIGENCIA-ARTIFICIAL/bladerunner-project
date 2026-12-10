# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The CCHIA Security Compiler is vendored as a git submodule pinned to one commit."""

from __future__ import annotations

import subprocess  # nosec B404 - fixed argv lists, never a shell
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUBMODULE = "vendor/cchia-security-skills"
PIN_FILE = ROOT / "vendor" / "cchia-security-skills.pin"
PINNED = "e44981d13161b9535f942d22a1fc105a84b787e7"
UPSTREAM = "https://github.com/argorixlabs/cchia-security-skills.git"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def _gitlink() -> str:
    """The commit that HEAD records for the submodule, or "" if it records none."""
    done = subprocess.run(  # nosec B603 B607 - fixed argv, git from PATH as the repo's tooling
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
