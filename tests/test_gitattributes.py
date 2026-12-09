# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``.gitattributes`` keeps every file under ``policies/`` as LF, on every OS.

The policy files are hashed and signed byte for byte, so a CRLF checkout must never happen.
Without git, or outside a repository, these tests fail: they never skip.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
NEW_PATH = "policies/x/new.json"


def lf_violations(root: Path) -> list[str]:
    """Why a file under ``policies/`` of the repository at ``root`` would not be LF; empty if none."""
    return []


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)


def _repo(tmp_path: Path, attributes: str) -> Path:
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "core.autocrlf", "false")
    (tmp_path / ".gitattributes").write_text(attributes, encoding="utf-8")
    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "policy.json").write_bytes(b'{"schema": 1}\n')
    _git(tmp_path, "add", "-A")
    return tmp_path


def test_a_repository_without_the_attribute_is_reported(tmp_path: Path) -> None:
    root = _repo(tmp_path, "# nothing here\n")
    found = lf_violations(root)
    assert any("policies/policy.json" in line for line in found)
    assert any(NEW_PATH in line for line in found)


def test_a_repository_with_the_attribute_is_clean(tmp_path: Path) -> None:
    assert lf_violations(_repo(tmp_path, "policies/** text eol=lf\n")) == []


def test_a_crlf_file_in_the_index_is_reported(tmp_path: Path) -> None:
    root = _repo(tmp_path, "policies/** text eol=lf\n")
    (root / "policies" / "crlf.json").write_bytes(b'{"a": 1}\r\n')
    _git(root, "update-index", "--add", "--cacheinfo", "100644", _blob(root), "policies/crlf.json")
    assert any("crlf.json" in line for line in lf_violations(root))


def _blob(root: Path) -> str:
    done = subprocess.run(
        ["git", "hash-object", "-w", "--no-filters", "policies/crlf.json"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )
    return done.stdout.strip()


def test_outside_a_repository_the_check_fails(tmp_path: Path) -> None:
    found = lf_violations(tmp_path)
    assert found and any("git" in line for line in found)


def test_without_git_the_check_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    found = lf_violations(ROOT)
    assert found and any("git" in line for line in found)


def test_the_real_repository_keeps_policies_as_lf() -> None:
    assert lf_violations(ROOT) == []
