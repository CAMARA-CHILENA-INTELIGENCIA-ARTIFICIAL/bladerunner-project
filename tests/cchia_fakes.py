# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Fake CCHIA entry points: small scripts the runner starts in place of scripts/cchia.py.

Each one reads ``--output`` from its argv, as CCHIA does, and nothing else of the real tool.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from bladerunner.cchia.runner import CchiaConfig

_PROLOGUE = """
import json, os, subprocess, sys, time
from pathlib import Path
args = sys.argv[1:]
output = Path(args[args.index("--output") + 1])
"""

SCRIPTS = {
    # Writes its environment, its argv and its working directory, then exits 0.
    "env": _PROLOGUE
    + """
(output / "seen.json").write_text(json.dumps(
    {"env": dict(os.environ), "argv": sys.argv, "cwd": os.getcwd()}))
""",
    # Starts a grandchild that sleeps, records both pids, then sleeps itself.
    "sleeper": _PROLOGUE
    + """
grandchild = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
(output / "pids.json").write_text(json.dumps([os.getpid(), grandchild.pid]))
time.sleep(120)
""",
    # Leaves a grandchild that sleeps, then exits 0 at once.
    "straggler": _PROLOGUE
    + """
grandchild = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
(output / "pids.json").write_text(json.dumps([os.getpid(), grandchild.pid]))
""",
    # Starts a grandchild that leaves the group with setsid, as CCHIA's check workers do.
    "setsid_sleeper": _PROLOGUE
    + """
code = "import os, time; os.setsid(); time.sleep(120)"
grandchild = subprocess.Popen([sys.executable, "-c", code])
(output / "pids.json").write_text(json.dumps([os.getpid(), grandchild.pid]))
time.sleep(120)
""",
    # Keeps writing 64 KiB files until it is killed (or 120 s pass).
    "flood": _PROLOGUE
    + """
end = time.monotonic() + 120
n = 0
while time.monotonic() < end:
    (output / f"f{n}.bin").write_bytes(b"x" * 65536)
    n += 1
    time.sleep(0.005)
""",
    # Keeps creating empty files until it is killed (or 120 s pass): no bytes, many files.
    "many_files": _PROLOGUE
    + """
end = time.monotonic() + 120
n = 0
while time.monotonic() < end:
    (output / f"e{n}").touch()
    n += 1
    if n % 50 == 0:
        time.sleep(0.005)
""",
    # Keeps writing 64 KiB files in its temp folder (TMPDIR) until it is killed.
    "tmp_flood": _PROLOGUE
    + """
import tempfile
folder = Path(tempfile.gettempdir())
end = time.monotonic() + 120
n = 0
while time.monotonic() < end:
    (folder / f"t{n}.bin").write_bytes(b"x" * 65536)
    n += 1
    time.sleep(0.005)
""",
    # Keeps writing 64 KiB files in its working directory, by relative paths, until it is killed.
    "cwd_flood": _PROLOGUE
    + """
end = time.monotonic() + 120
n = 0
while time.monotonic() < end:
    Path(f"c{n}.bin").write_bytes(b"x" * 65536)
    n += 1
    time.sleep(0.005)
""",
    # Keeps writing 64 KiB files in its --target until it is killed.
    "target_flood": _PROLOGUE
    + """
target = Path(args[args.index("--target") + 1])
end = time.monotonic() + 120
n = 0
while time.monotonic() < end:
    (target / f"g{n}.bin").write_bytes(b"x" * 65536)
    n += 1
    time.sleep(0.005)
""",
    # Writes a 256 KiB file and the assessment of the FAKE_ASSESSMENT file, then exits 0.
    "big_assessment": _PROLOGUE
    + """
source = Path(__file__).with_suffix(".json")
(output / "assessment.json").write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
(output / "manifest.json").write_text(json.dumps({"artifacts": []}), encoding="utf-8")
(output / "big.bin").write_bytes(b"x" * 262144)
""",
    # Fails without writing anything.
    "fail": _PROLOGUE + "sys.exit(3)\n",
    # Writes the assessment and manifest given in the FAKE_ASSESSMENT file next to it.
    "assessment": _PROLOGUE
    + """
source = Path(__file__).with_suffix(".json")
data = json.loads(source.read_text(encoding="utf-8"))
(output / "assessment.json").write_text(json.dumps(data), encoding="utf-8")
(output / "manifest.json").write_text(json.dumps({"artifacts": []}), encoding="utf-8")
(output / "evidence").mkdir()
(output / "evidence" / "x.json").write_text("{}", encoding="utf-8")
""",
}


def fake_entry(folder: Path, kind: str, assessment: dict[str, Any] | None = None) -> Path:
    """Write the fake ``kind`` in ``folder`` and return its path."""
    folder.mkdir(parents=True, exist_ok=True)
    entry = folder / f"fake_cchia_{kind}.py"
    entry.write_text(SCRIPTS[kind], encoding="utf-8")
    if assessment is not None:
        entry.with_suffix(".json").write_text(json.dumps(assessment), encoding="utf-8")
    return entry


def fake_config(folder: Path, kind: str, **overrides: Any) -> CchiaConfig:
    """A config that runs the fake ``kind`` with this interpreter."""
    values: dict[str, Any] = {
        "python": Path(sys.executable),
        "entry": fake_entry(folder, kind, overrides.pop("assessment", None)),
        "deadline_s": 30.0,
    }
    values.update(overrides)
    return CchiaConfig(**values)
