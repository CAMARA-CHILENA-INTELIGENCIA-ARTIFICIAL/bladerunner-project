# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""scripts/cchia_env.py builds the isolated CCHIA venv from a lock pinned by hashes."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("cchia_env", ROOT / "scripts" / "cchia_env.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _pins(text: str) -> list[str]:
    return [line.split(" ")[0] for line in text.splitlines() if "==" in line]


def test_the_lock_pins_every_package_with_hashes_and_a_license() -> None:
    lines = (ROOT / "requirements-cchia.txt").read_text(encoding="utf-8").splitlines()
    pins = [i for i, line in enumerate(lines) if "==" in line and not line.startswith("#")]
    assert {lines[i].split("==")[0] for i in pins} >= {"pyyaml", "jsonschema"}
    for i in pins:
        assert lines[i].endswith("\\"), lines[i]
        assert lines[i + 1].strip().startswith("--hash=sha256:"), lines[i]
        assert lines[i - 1].startswith("# ") and lines[i - 1][2:].strip(), lines[i]


def test_the_install_requires_hashes_and_resolves_nothing() -> None:
    env = _load()
    argv = env.install_argv(Path("py"))
    assert argv[:4] == ["py", "-m", "pip", "install"]
    assert "--require-hashes" in argv and "--no-deps" in argv
    assert argv[-2:] == ["-r", str(ROOT / "requirements-cchia.txt")]


def test_the_venv_python_is_where_venv_puts_it(tmp_path: Path) -> None:
    env = _load()
    expected = ("Scripts", "python.exe") if sys.platform == "win32" else ("bin", "python")
    assert env.venv_python(tmp_path) == tmp_path.joinpath(*expected)


def test_install_uses_only_binary() -> None:
    """Wheels only: no source distribution is built, so no build backend runs (ADR-017)."""
    argv = _load().install_argv(Path("py"))
    assert "--only-binary=:all:" in argv
