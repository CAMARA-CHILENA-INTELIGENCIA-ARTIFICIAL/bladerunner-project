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

import os
import shutil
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
        # Loaded and checked once, before any run: CCHIA (or a changed worktree) cannot change
        # the schema that its own output is validated against. ValueError if it is unusable.
        self._schema = schema or _ingest.assessment_schema(config.entry.parent.parent)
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
        done: RunResult | None = None
        try:
            done = self._run(self._config, output, info.scope.namespace)
        except Exception:  # noqa: BLE001 - a runner failure is no evidence, never a broken seal
            done = RunResult("error", None, output)
        finally:
            # Whatever CCHIA left is either sealed into the manifest or removed: never left over.
            refusal = (
                None
                if done and done.outcome == "output_exists"
                else _account(recorder, phase, output)
            )
        if refusal is not None:
            return refusal
        if done.outcome != "completed":
            return _unavailable(done.outcome)
        return ASSESSMENT, _ingest.ingest(output, self._schema).payload(phase)


def _account(
    recorder: EvidenceStore, phase: str, output: Path
) -> tuple[str, Mapping[str, object]] | None:
    """Hash the output into the manifest; if the evidence refuses it, remove it and say so."""
    if not os.path.lexists(output):
        return None
    try:
        if _is_link(output) or not output.is_dir():
            raise EvidenceError("the output is not a plain directory")
        recorder.add_cchia(phase)
    except EvidenceError:
        kind, payload = _unavailable("output_refused")
        return kind, {**payload, "output_removed": _discard(output)}
    return None


def _discard(output: Path) -> bool:
    """Remove a refused output without following any link in it; False if anything is left."""
    try:
        if _is_link(output) or not output.is_dir():
            try:
                os.unlink(output)
            except OSError:
                os.rmdir(output)  # a Windows junction
        else:
            shutil.rmtree(output)  # never follows links (or junctions) inside the tree
    except OSError:
        return False
    return not os.path.lexists(output)


def _is_link(path: Path) -> bool:
    try:
        os.readlink(path)
    except (OSError, ValueError):
        return False
    return True


def _unavailable(reason: str) -> tuple[str, Mapping[str, object]]:
    return UNAVAILABLE, {"status": _ingest.NO_EVIDENCE, "reason": reason}
