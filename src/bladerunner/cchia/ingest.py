# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Read what CCHIA wrote, as hostile data, and say what of it is evidence.

Only an evaluated check is evidence: ``PASS``, ``FAIL`` or ``PARTIAL`` (in ``PARTIAL``, what was
evaluated). ``NOT_ASSESSED``, ``NOT_APPLICABLE``, ``ERROR``, any other status, and any check that
depends on a collector that is not ``AVAILABLE`` are "no evidence". A check depends on a collector
when CCHIA selected its control because that collector was requested (the reasons of its
applicability name ``collector-<id>``). An assessment that does not match CCHIA's own schema,
checked here with ``bladerunner.hunt.events.schema`` (CCHIA is not trusted to validate itself), is
no evidence as a whole. Nothing is ever "clean".

No text of the assessment is copied out: a control id is kept only if it has the shape of one,
a status only if it is one of CCHIA's, and the rest becomes counts and hashes.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from bladerunner.hunt.events.schema import SchemaError, check_schema, validate

EVIDENCE = "evidence"
NO_EVIDENCE = "no_evidence"
EVALUATED = frozenset({"PASS", "FAIL", "PARTIAL"})
STATUSES = EVALUATED | {"NOT_ASSESSED", "NOT_APPLICABLE", "ERROR"}
AVAILABLE = "AVAILABLE"
MAX_CHECKS = 256
MAX_ASSESSMENT_BYTES = 16 * 1024 * 1024
_ASSESSMENT = "assessment.json"
_MANIFEST = "manifest.json"
_CONTROL_ID = re.compile(r"CCHIA-[A-Z0-9]{1,16}(?:-[A-Z0-9]{1,16}){0,4}", re.ASCII)
_COLLECTOR_ID = re.compile(r"[a-z][a-z0-9-]{0,62}", re.ASCII)
_REASON_COLLECTOR = re.compile(r"collector-([a-z][a-z0-9-]{0,62}?)-requested", re.ASCII)


@dataclasses.dataclass(frozen=True)
class Ingested:
    """``status`` is ``evidence`` if at least one check was evaluated, else ``no_evidence``."""

    status: str
    reason: str
    assessment_sha256: str | None
    manifest_sha256: str | None
    checks: tuple[dict[str, object], ...]
    omitted: int = 0

    def payload(self, phase: str) -> dict[str, object]:
        """What the session records in its ``cchia_assessment`` event."""
        counts: dict[str, int] = {}
        for check in self.checks:
            key = str(check["status"]) if check["evidence"] else NO_EVIDENCE
            counts[key] = counts.get(key, 0) + 1
        return {
            "phase": phase,
            "status": self.status,
            "reason": self.reason,
            "assessment_sha256": self.assessment_sha256,
            "manifest_sha256": self.manifest_sha256,
            "counts": counts,
            "checks": [dict(check) for check in self.checks],
            "checks_omitted": self.omitted,
        }


def assessment_schema(skill: Path) -> dict[str, Any]:
    """CCHIA's assessment schema, from ``<skill>/schemas``, checked; ValueError if unusable."""
    try:
        schema = json.loads((skill / "schemas" / "assessment.schema.json").read_text("utf-8"))
        check_schema(schema)
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ValueError("the CCHIA assessment schema cannot be used") from exc
    checked: dict[str, Any] = schema  # check_schema accepts only a dict
    return checked


def ingest(output: Path, schema: dict[str, Any]) -> Ingested:
    """Read ``output/assessment.json``; never raises for anything CCHIA wrote."""
    manifest = _sha256(output / _MANIFEST)
    path = output / _ASSESSMENT
    try:
        size = path.stat().st_size
    except OSError:
        return Ingested(NO_EVIDENCE, "missing", None, manifest, ())
    if size > MAX_ASSESSMENT_BYTES:
        return Ingested(NO_EVIDENCE, "too_large", None, manifest, ())
    try:
        data = _read_limited(path)
        digest = hashlib.sha256(data).hexdigest()
        content = json.loads(data)
    except (OSError, ValueError, RecursionError):
        return Ingested(NO_EVIDENCE, "unreadable", None, manifest, ())
    try:
        errors = validate(content, schema)
    except (SchemaError, RecursionError):
        errors = ["unusable"]
    if errors:
        return Ingested(NO_EVIDENCE, "schema_invalid", digest, manifest, ())
    checks = _checks(content)
    kept = tuple(checks[:MAX_CHECKS])
    evaluated = any(check["evidence"] for check in checks)
    status, reason = (EVIDENCE, "") if evaluated else (NO_EVIDENCE, "no_evaluated_check")
    return Ingested(status, reason, digest, manifest, kept, len(checks) - len(kept))


def _checks(content: dict[str, Any]) -> list[dict[str, object]]:
    available = _available_collectors(content)
    needs = _collectors_needed(content)
    checks = []
    for item in content["results"]:
        control = item.get("control_id")
        known = type(control) is str and _CONTROL_ID.fullmatch(control) is not None
        evaluation = item.get("evaluation")
        status = evaluation.get("status") if type(evaluation) is dict else None
        status = status if type(status) is str and status in STATUSES else "UNKNOWN"
        collectors_ok = known and needs.get(control, set()) <= available
        checks.append(
            {
                "control_id": control if known else "invalid",
                "status": status,
                "evidence": bool(status in EVALUATED and collectors_ok),
            }
        )
    return checks


def _available_collectors(content: dict[str, Any]) -> set[str]:
    """Collectors that CCHIA says are AVAILABLE; one also reported otherwise is not."""
    scope = content.get("scope")
    listed = scope.get("collectors") if type(scope) is dict else None
    entries = [*(listed if type(listed) is list else []), *content["collector_evidence"]]
    good: set[str] = set()
    bad: set[str] = set()
    for entry in entries:
        name = entry.get("collector_id") if type(entry) is dict else None
        if type(name) is not str or not _COLLECTOR_ID.fullmatch(name):
            continue
        (good if entry.get("status") == AVAILABLE else bad).add(name)
    return good - bad


def _collectors_needed(content: dict[str, Any]) -> dict[str, set[str]]:
    """For each control id, the collectors whose request selected it."""
    needs: dict[str, set[str]] = {}
    for entry in content["applicability"]:
        control = entry.get("control_id") if type(entry) is dict else None
        reasons = entry.get("reasons") if type(entry) is dict else None
        if type(control) is not str or type(reasons) is not list:
            continue
        for reason in reasons:
            if type(reason) is str and len(reason) <= 4096:
                needs.setdefault(control, set()).update(_REASON_COLLECTOR.findall(reason))
    return needs


def _sha256(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_ASSESSMENT_BYTES:
            return None
        return hashlib.sha256(_read_limited(path)).hexdigest()
    except OSError:
        return None


def _read_limited(path: Path) -> bytes:
    with open(path, "rb") as file:
        data = file.read(MAX_ASSESSMENT_BYTES + 1)
    if len(data) > MAX_ASSESSMENT_BYTES:
        raise ValueError("grew past the limit while being read")
    return data
