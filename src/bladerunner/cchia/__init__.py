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

import dataclasses
import os
import sys
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from bladerunner.cchia import ingest as _ingest
from bladerunner.cchia.runner import CchiaConfig, RunResult, run
from bladerunner.hunt.evidence import CchiaOutputTooLarge, EvidenceStore
from bladerunner.hunt.session import EvidenceError, Recorder, SessionInfo

__all__ = [
    "IMAGE_ENTRY",
    "IMAGE_KUBECTL",
    "IMAGE_PYTHON",
    "CchiaAssessor",
    "CchiaConfig",
    "RunResult",
    "default_config",
]

ASSESSMENT = "cchia_assessment"
UNAVAILABLE = "cchia_unavailable"
SUBMODULE = Path("vendor") / "cchia-security-skills" / "seguridad-ia-cchia"
# Where the bladerunner image installs CCHIA (deploy/images/bladerunner/Dockerfile, ADR-017).
IMAGE_PYTHON = Path("/opt/cchia-venv/bin/python")
IMAGE_ENTRY = Path("/opt/cchia/scripts/cchia.py")
IMAGE_KUBECTL = Path("/opt/cchia-bin/kubectl")


def default_config(root: Path, *, installed: bool = False, **overrides: Any) -> CchiaConfig:
    """The venv of ``scripts/cchia_env.py`` and the pinned submodule, under ``root``; with
    ``installed``, the image's copies instead (``IMAGE_PYTHON``, ``IMAGE_ENTRY`` and the pinned
    ``IMAGE_KUBECTL``)."""
    if installed:
        values: dict[str, Any] = {"kubectl": IMAGE_KUBECTL, **overrides}
        return CchiaConfig(python=IMAGE_PYTHON, entry=IMAGE_ENTRY, **values)
    venv = root / ".cchia-venv"
    python = venv / "Scripts" / "python.exe" if sys.platform == "win32" else venv / "bin" / "python"
    entry = root / SUBMODULE / "scripts" / "cchia.py"
    return CchiaConfig(python=python, entry=entry, **overrides)


PHASES = ("before", "after")


class CchiaAssessor:
    """Run CCHIA for a session phase and return the event the session records.

    Each run gets the shortest of ``config.deadline_s``, the phase's entry in ``deadlines`` and the
    session's ``deadline_s`` (its TTL, ADR-017), and the session's ``cancel``: an abort kills it.
    """

    def __init__(
        self,
        config: CchiaConfig,
        *,
        schema: dict[str, Any] | None = None,
        runner: Callable[..., RunResult] = run,
        deadlines: Mapping[str, float] | None = None,
    ) -> None:
        found = dict(deadlines or {})
        if set(found) - set(PHASES) or not all(
            type(value) in (int, float) and 0 < value < float("inf") for value in found.values()
        ):
            raise ValueError("deadlines must map before or after to a positive number of seconds")
        self._deadlines = found
        self._config = config
        # Loaded and checked once, before any run: CCHIA (or a changed worktree) cannot change
        # the schema that its own output is validated against. ValueError if it is unusable.
        self._schema = schema or _ingest.assessment_schema(config.entry.parent.parent)
        self._run = runner

    def __call__(
        self,
        phase: str,
        info: SessionInfo,
        recorder: Recorder,
        *,
        deadline_s: float | None = None,
        cancel: threading.Event | None = None,
    ) -> tuple[str, Mapping[str, object]]:
        if not isinstance(recorder, EvidenceStore):
            return _unavailable("no_evidence_store")
        try:
            output = recorder.cchia_output(phase)
        except (EvidenceError, ValueError):
            return _unavailable("output_unavailable")
        done: RunResult | None = None
        try:
            done = self._run(
                self._phase_config(phase, deadline_s), output, info.scope.namespace, cancel=cancel
            )
        except Exception:  # noqa: BLE001 - a runner failure is no evidence, never a broken seal
            done = RunResult("error", None, output)
        finally:
            # Whatever CCHIA left is either sealed into the manifest or removed: never left over.
            refusal = (
                None
                if done and done.outcome == "output_exists"
                else _account(
                    recorder,
                    phase,
                    output,
                    self._config.max_output_bytes,
                    too_large=done is not None and done.outcome == "output_too_large",
                )
            )
        if refusal is not None:
            return refusal
        if done.outcome != "completed":
            return _unavailable(done.outcome)
        return ASSESSMENT, _ingest.ingest(output, self._schema).payload(phase)

    def _phase_config(self, phase: str, deadline_s: float | None) -> CchiaConfig:
        limits = [self._config.deadline_s, self._deadlines.get(phase, float("inf"))]
        if deadline_s is not None:
            limits.append(deadline_s)
        return dataclasses.replace(self._config, deadline_s=min(limits))


def _account(
    recorder: EvidenceStore, phase: str, output: Path, max_bytes: int, *, too_large: bool
) -> tuple[str, Mapping[str, object]] | None:
    """Hash the output into the manifest; if the evidence refuses it, remove it and say so. An
    output over ``max_bytes`` (or the evidence quota) is removed, never sealed in part."""
    if not os.path.lexists(output):
        return None
    reason = "output_too_large"
    try:
        if too_large:
            raise CchiaOutputTooLarge("the run went over its byte limit")
        reason = "output_refused"
        if _is_link(output) or not output.is_dir():
            raise EvidenceError("the output is not a plain directory")
        recorder.add_cchia(phase, max_bytes=max_bytes)
    except CchiaOutputTooLarge:
        kind, payload = _unavailable("output_too_large")
        return kind, {**payload, "output_removed": _discard(output)}
    except EvidenceError:
        kind, payload = _unavailable(reason)
        return kind, {**payload, "output_removed": _discard(output)}
    return None


# How long the removal of a refused output may take: it runs inside the pass, within its share of
# the TTL. What is left past it stays, declared (``output_removed: false``), and the evidence's
# check reports it.
DISCARD_S = 5.0


def _discard(output: Path) -> bool:
    """Remove a refused output without following any link in it, within ``DISCARD_S``; False if
    anything is left."""
    end = time.monotonic() + DISCARD_S
    try:
        if _is_link(output) or not output.is_dir():
            try:
                os.unlink(output)
            except OSError:
                os.rmdir(output)  # a Windows junction
        else:
            _remove_tree(output, end)
    except (OSError, TimeoutError):
        return False
    return not os.path.lexists(output)


def _remove_tree(root: Path, end: float) -> None:
    """Remove ``root`` from the bottom up before ``end`` (``TimeoutError`` past it). A link, or a
    Windows junction, is removed itself and never followed."""
    folders = [root]
    pending = [root]
    while pending:
        with os.scandir(pending.pop()) as found:
            for entry in found:
                if time.monotonic() >= end:
                    raise TimeoutError
                if entry.is_dir(follow_symlinks=False) and not _is_link(Path(entry.path)):
                    folders.append(Path(entry.path))
                    pending.append(Path(entry.path))
                else:
                    try:
                        os.unlink(entry.path)
                    except OSError:
                        os.rmdir(entry.path)  # a Windows junction
    for folder in reversed(folders):
        if time.monotonic() >= end:
            raise TimeoutError
        os.rmdir(folder)


def _is_link(path: Path) -> bool:
    try:
        os.readlink(path)
    except (OSError, ValueError):
        return False
    return True


def _unavailable(reason: str) -> tuple[str, Mapping[str, object]]:
    return UNAVAILABLE, {"status": _ingest.NO_EVIDENCE, "reason": reason}
