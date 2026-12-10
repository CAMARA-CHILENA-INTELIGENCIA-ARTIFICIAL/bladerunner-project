# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Run the CCHIA Security Compiler in a subprocess (skeleton)."""

from __future__ import annotations

import dataclasses
from pathlib import Path


@dataclasses.dataclass(frozen=True)
class CchiaConfig:
    python: Path
    entry: Path
    deadline_s: float = 120.0
    collector_timeout_s: int = 30
    collectors: tuple[str, ...] = ()
    kubeconfig: Path | None = None
    path: str = ""


@dataclasses.dataclass(frozen=True)
class RunResult:
    outcome: str
    returncode: int | None
    output: Path


def run(config: CchiaConfig, output: Path, namespace: str) -> RunResult:
    return RunResult("not_started", None, output)


def build_argv(config: CchiaConfig, output: Path, target: Path, namespace: str) -> list[str]:
    return []
