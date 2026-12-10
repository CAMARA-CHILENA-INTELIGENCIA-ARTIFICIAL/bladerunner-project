# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The CCHIA Security Compiler, run before and after a hunt session, as hostile data.

``CchiaAssessor`` is the session's ``Assessor``: for each phase it runs CCHIA into the session's
``cchia/<phase>`` (``runner``), hashes what CCHIA left into the evidence manifest, and reads the
assessment (``ingest``). Every failure (no run, a deadline, an exit code, an output the evidence
refuses, an invalid assessment) is "no evidence", never "clean", and the session goes on.
CCHIA only observes: nothing it writes reaches the policy engine or any actuator.
"""

from __future__ import annotations

import shutil  # noqa: F401 - used by the fix that follows
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from bladerunner.cchia import ingest as _ingest
from bladerunner.cchia.runner import CchiaConfig, RunResult, run
from bladerunner.hunt.evidence import EvidenceStore
from bladerunner.hunt.session import EvidenceError, Recorder, SessionInfo

__all__ = ["CchiaAssessor", "CchiaConfig", "RunResult", "default_config"]

ASSESSMENT = "cchia_assessment"
UNAVAILABLE = "cchia_unavailable"
SUBMODULE = Path("vendor") / "cchia-security-skills" / "seguridad-ia-cchia"


def default_config(root: Path, **overrides: Any) -> CchiaConfig:
    """The venv of ``scripts/cchia_env.py`` and the pinned submodule, under ``root``."""
    venv = root / ".cchia-venv"
    python = venv / "Scripts" / "python.exe" if sys.platform == "win32" else venv / "bin" / "python"
    entry = root / SUBMODULE / "scripts" / "cchia.py"
    return CchiaConfig(python=python, entry=entry, **overrides)


class CchiaAssessor:
    """Run CCHIA for a session phase and return the event the session records."""

    def __init__(
        self,
        config: CchiaConfig,
        *,
        schema: dict[str, Any] | None = None,
        runner: Callable[[CchiaConfig, Path, str], RunResult] = run,
    ) -> None:
        self._config = config
        self._schema = schema
        self._run = runner

    def __call__(
        self, phase: str, info: SessionInfo, recorder: Recorder
    ) -> tuple[str, Mapping[str, object]]:
        if not isinstance(recorder, EvidenceStore):
            return _unavailable("no_evidence_store")
        try:
            output = recorder.cchia_output(phase)
        except (EvidenceError, ValueError):
            return _unavailable("output_unavailable")
        done = self._run(self._config, output, info.scope.namespace)
        if output.is_dir() and done.outcome != "output_exists":
            try:
                recorder.add_cchia(phase)
            except EvidenceError:
                return _unavailable("output_rejected")
        if done.outcome != "completed":
            return _unavailable(done.outcome)
        try:
            schema = self._schema or _ingest.assessment_schema(self._config.entry.parent.parent)
        except ValueError:
            return _unavailable("schema_unavailable")
        return ASSESSMENT, _ingest.ingest(output, schema).payload(phase)


def _unavailable(reason: str) -> tuple[str, Mapping[str, object]]:
    return UNAVAILABLE, {"status": _ingest.NO_EVIDENCE, "reason": reason}
