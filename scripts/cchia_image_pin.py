# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors

"""Write the lists the bladerunner image's build checks CCHIA's skill folder against (ADR-017).

``deploy/images/bladerunner/cchia.sha256`` holds the sha256 of every file of
``seguridad-ia-cchia`` at the commit the repository pins for the submodule, as git stores it;
``cchia.text`` the files whose line endings a checkout may change (no NUL and no carriage return
in the blob). The build strips the carriage returns of those files only, then requires every file
to match and nothing else to be there: an image built from another commit, or with a file
added inside the folder, fails to build. Run it after moving the pin::

    python scripts/cchia_image_pin.py
"""

from __future__ import annotations

import subprocess  # nosec B404 - fixed argv lists, never a shell
import sys
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUBMODULE = "vendor/cchia-security-skills"
FOLDER = "seguridad-ia-cchia"
LISTS = Path("deploy") / "images" / "bladerunner"


def _git(cwd: Path, *args: str) -> bytes:
    return subprocess.run(  # nosec B603, B607 - fixed argv, git found on PATH
        ["git", *args], cwd=cwd, capture_output=True, check=True
    ).stdout


def is_text(blob: bytes) -> bool:
    """Whether a checkout may give ``blob`` other line endings: a text file stored with LF."""
    return b"\0" not in blob and b"\r" not in blob


def pinned_commit(root: Path) -> str:
    """The commit the repository's HEAD records for the submodule."""
    fields = _git(root, "ls-tree", "HEAD", SUBMODULE).decode("utf-8").split()
    if len(fields) < 3 or fields[1] != "commit":
        raise SystemExit(f"{SUBMODULE} is not a submodule of HEAD")
    return fields[2]


def lists(root: Path) -> tuple[str, str]:
    """The contents of ``cchia.sha256`` and ``cchia.text`` for the pinned commit."""
    submodule = root / SUBMODULE
    commit = pinned_commit(root)
    listed = _git(submodule, "ls-tree", "-r", "-z", "--name-only", commit, FOLDER)
    sums, text = [], []
    for name in sorted(filter(None, listed.decode("utf-8").split("\0"))):
        blob = _git(submodule, "cat-file", "blob", f"{commit}:{name}")
        relative = "./" + name.removeprefix(f"{FOLDER}/")
        if "\n" in relative or "\\" in relative:
            raise SystemExit(f"{name!r}: a name the build's lists cannot hold")
        sums.append(f"{sha256(blob).hexdigest()}  {relative}\n")
        if is_text(blob):
            text.append(relative + "\n")
    return "".join(sums), "".join(text)


def main() -> int:
    sums, text = lists(ROOT)
    (ROOT / LISTS / "cchia.sha256").write_bytes(sums.encode("utf-8"))
    (ROOT / LISTS / "cchia.text").write_bytes(text.encode("utf-8"))
    print(f"{len(sums.splitlines())} files, {len(text.splitlines())} of them text")
    return 0


if __name__ == "__main__":
    sys.exit(main())
