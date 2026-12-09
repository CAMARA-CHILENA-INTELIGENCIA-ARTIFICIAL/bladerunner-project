# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""A planted ``ssh-keygen`` for the tests that check it is never trusted."""

from __future__ import annotations

import os
from pathlib import Path

# Printed by the planted ssh-keygen. It must never reach an operator or the evidence.
HOSTILE_MARKER = "planted-ssh-keygen-output"


def plant_fake_ssh_keygen(folder: Path, principal: str = "alice@operator") -> Path:
    """A fake ``ssh-keygen`` that accepts everything: exit 0, ``principal`` on stdout.

    On POSIX it is a shell script that runs. On Windows only ``ssh-keygen.exe`` was ever looked
    up, and a script cannot have that name, so it is a file that cannot start: a test then checks
    that it was never started at all.
    """
    folder.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        fake = folder / "ssh-keygen.exe"
        fake.write_bytes(b"MZ " + HOSTILE_MARKER.encode("ascii"))
    else:
        fake = folder / "ssh-keygen"
        fake.write_text(
            f"#!/bin/sh\necho {principal}\necho {HOSTILE_MARKER} >&2\nexit 0\n", encoding="ascii"
        )
        fake.chmod(0o755)
    return fake
