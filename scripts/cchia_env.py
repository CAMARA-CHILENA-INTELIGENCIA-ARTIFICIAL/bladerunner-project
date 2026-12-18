# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors

"""Create the isolated venv that runs the CCHIA Security Compiler.

CCHIA's dependencies (PyYAML, jsonschema and their transitive ones) never enter
BladeRunner's runtime or the gate's lock: they live in ``.cchia-venv`` and are
installed from ``requirements-cchia.txt`` with ``--require-hashes``.
"""

from __future__ import annotations

import argparse
import subprocess  # nosec B404 - fixed argv lists, never a shell
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCK = ROOT / "requirements-cchia.txt"
DEFAULT_VENV = ROOT / ".cchia-venv"


def venv_python(where: Path) -> Path:
    """The interpreter inside a venv, on Windows or POSIX."""
    windows = where / "Scripts" / "python.exe"
    return windows if sys.platform == "win32" else where / "bin" / "python"


def install_argv(python: Path, lock: Path = LOCK) -> list[str]:
    """Hash-checked install of exactly the lock, nothing resolved on the fly."""
    return [str(python), "-m", "pip", "install", "--require-hashes", "--no-deps"] + [
        "--only-binary=:all:",  # wheels only: no source distribution is built (ADR-017)
        "--disable-pip-version-check",
        "-r",
        str(lock),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--venv", type=Path, default=DEFAULT_VENV)
    args = parser.parse_args(argv)
    venv.EnvBuilder(with_pip=True, clear=False).create(args.venv)
    done = subprocess.run(install_argv(venv_python(args.venv)), check=False)  # nosec B603 - argv built here
    return done.returncode


if __name__ == "__main__":
    sys.exit(main())
