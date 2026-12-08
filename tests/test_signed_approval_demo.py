# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The signed-approval demo runs end to end, with a real ssh-keygen and the real ``approve`` CLI."""

from __future__ import annotations

import subprocess  # nosec B404 - runs the repository's own demo with this interpreter
import sys
from pathlib import Path

DEMO = Path(__file__).resolve().parent.parent / "examples" / "signed_approval_demo.py"
LINES = (
    "rung 1 executed",
    "rung 2 executed",
    "rung 3 needs a signature",
    "rejected without signature",
    "approved by demo@security",
    "replay rejected: transitions_since",
    "nonce already spent: yes",
    "evidence INTACT",
    "tampered copy TAMPERED",
)


def test_the_demo_shows_its_steps_in_order(tmp_path: Path) -> None:
    done = subprocess.run(  # nosec B603 - fixed argv, no shell
        [sys.executable, str(DEMO)], cwd=tmp_path, capture_output=True, timeout=300, check=False
    )
    out = done.stdout.decode("ascii")  # raises if anything is not ASCII
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    position = 0
    for line in LINES:
        found = out.find(line, position)
        assert found >= 0, f"{line!r} missing or out of order in:\n{out}"
        position = found + len(line)
    assert done.stderr.decode("ascii") == ""
    # The refusal is `not_executable`, and the recorded decision names why: no signature.
    assert "rejected without signature (not_executable)" in out
    assert "propose_only, signature_missing" in out
