# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The CCHIA Security Compiler, run before and after a hunt session, as hostile data."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from bladerunner.cchia.runner import CchiaConfig


class CchiaAssessor:
    """Skeleton."""

    def __init__(self, config: CchiaConfig, *, schema: dict[str, Any] | None = None) -> None:
        self._config = config

    def __call__(self, phase: str, info: Any, recorder: Any) -> tuple[str, dict[str, object]]:
        return "skeleton", {"reason": ""}


def default_config(root: Path, **overrides: Any) -> CchiaConfig:
    return CchiaConfig(python=root / "missing", entry=root / "missing", **overrides)
