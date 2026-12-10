# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Read what CCHIA wrote (skeleton)."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

EVIDENCE = "evidence"
NO_EVIDENCE = "no_evidence"
MAX_CHECKS = 256
MAX_ASSESSMENT_BYTES = 16 * 1024 * 1024


@dataclasses.dataclass(frozen=True)
class Ingested:
    status: str
    reason: str
    assessment_sha256: str | None
    manifest_sha256: str | None
    checks: tuple[dict[str, object], ...]

    def payload(self, phase: str) -> dict[str, object]:
        return {}


def ingest(output: Path, schema: dict[str, Any]) -> Ingested:
    return Ingested(EVIDENCE, "", None, None, ())


def assessment_schema(skill: Path) -> dict[str, Any]:
    return {}
