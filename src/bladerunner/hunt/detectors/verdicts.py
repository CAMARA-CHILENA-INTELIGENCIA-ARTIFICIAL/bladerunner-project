# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What a detector says about a stretch of evidence, and its one canonical form.

A verdict is ``detected``, ``no_evidence`` or ``not_detected``. There is no outcome that means
"nothing is wrong": missing, degraded or doubtful data is ``no_evidence``, and ``not_detected``
carries the fixed scope of what was looked at (``COVERAGE_SCOPE``), never more.

* ``detected`` names the rule that fired (a fixed code of its detector) and the policy's id of the
  pattern it matched (``pattern_id``). It may also carry gaps.
* ``no_evidence`` names at least one gap and no rule.
* ``not_detected`` names no gap and no rule.

Every verdict cites at least one event of the session, ``events/NNNNNN`` with the SHA-256 of its
file, at most ``MAX_REFS``, none after the head the detector read. Citations and gaps are kept
sorted and without repeats, so the same evidence always gives the same bytes (``to_bytes``,
canonical JSON). A verdict holds no text of the suspect: only fixed codes, ids from the policy,
numbers and hashes.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Any

from bladerunner.hunt.canonical import CanonicalError, canonical
from bladerunner.hunt.evidence import read_event

VERSION = 1  # of the verdict's form
MAX_REFS = 64  # as many as a proposal's verdict may cite (policy.models.MAX_EVIDENCE_REFS)
MAX_DETECTOR_VERSION = 1000
COVERAGE_SCOPE = "exec>=2s, tcp only; file, udp, env, api: no evidence"

DETECTOR_IDS = ("cred_out_of_pattern", "destructive_inherited_cred")
RULES: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "cred_out_of_pattern": frozenset(
            {
                "honeytoken_endpoint",
                "honeytoken_path",
                "credential_path_unexpected",
                "apiserver_unexpected",
            }
        ),
        "destructive_inherited_cred": frozenset({"destructive_cli", "destructive_cli_unconfirmed"}),
    }
)
# Why a stretch of evidence does not prove what a detector would need. A fixed vocabulary: the
# reader's codes for events it could not classify, then the coverage's.
GAPS = frozenset(
    {
        "event_not_stored",
        "evidence_lost",
        "unregistered_pair",
        "invalid_event",
        "invalid_acceptance_time",
        "event_limits_hit",
        "argv_truncated",
        "argv_incomplete",
        "argv_redacted",
        "command_unresolved",
        "sensor_degraded",
        "sensor_unavailable",
        "sensor_name_invalid",
        "no_sensor_attached",
        "limit_exceeded",
        "no_heartbeat_proof",
        "heartbeat_invalid",
        "scan_incomplete",
        "repeat_cap_reached",
        "no_workload_profile",
        "no_apiserver_profile",
        "apiserver_port_elsewhere",
        "no_credential_paths",
        "target_uid_changed",
        "target_identity_unknown",
    }
)

_REF = re.compile(r"events/(?:[0-9]{6}|[1-9][0-9]{6,11})", re.ASCII)  # bounded: int() is safe
_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_PATTERN_ID = re.compile(r"[a-z][a-z0-9_\-]{0,62}", re.ASCII)
_FIELDS = (
    "v",
    "detector",
    "version",
    "outcome",
    "rule",
    "pattern_id",
    "evidence_refs",
    "coverage",
    "gaps",
    "coverage_scope",
    "profile_sha256",
)
_COVERAGE_FIELDS = ("from_seq", "to_seq", "head_seq", "head_sha256")
_REF_FIELDS = ("ref", "sha256")
_MAX_BYTES = 64 * 1024


class VerdictError(ValueError):
    """A verdict that is not one of the forms this module allows."""


class Outcome(str, Enum):
    """What a detector concluded. There is no "clean"."""

    DETECTED = "detected"
    NO_EVIDENCE = "no_evidence"
    NOT_DETECTED = "not_detected"


def _whole(value: object, low: int, what: str) -> int:
    if type(value) is not int or value < low:
        raise VerdictError(f"{what} must be an int of at least {low}")
    return value


def _sha(value: object, what: str) -> str:
    if type(value) is not str or _SHA256.fullmatch(value) is None:
        raise VerdictError(f"{what} must be a lowercase SHA-256")
    return value


@dataclass(frozen=True)
class EvidenceRef:
    """A stored event and the SHA-256 of its file."""

    ref: str
    sha256: str

    def __post_init__(self) -> None:
        if type(self.ref) is not str or _REF.fullmatch(self.ref) is None:
            raise VerdictError("a citation is events/NNNNNN")
        if self.seq < 1:
            raise VerdictError("event 0 is the session's own file, not an event")
        _sha(self.sha256, "a citation's sha256")

    @property
    def seq(self) -> int:
        return int(self.ref[len("events/") :])


@dataclass(frozen=True)
class Coverage:
    """The events a verdict speaks of (``from_seq`` to ``to_seq``) and the head it read. Those of a
    ``not_detected`` end at the last heartbeat that proves them: it says nothing of a later one."""

    from_seq: int
    to_seq: int
    head_seq: int
    head_sha256: str

    def __post_init__(self) -> None:
        start = _whole(self.from_seq, 1, "from_seq")
        end = _whole(self.to_seq, start, "to_seq")
        _whole(self.head_seq, end, "head_seq")
        _sha(self.head_sha256, "head_sha256")


@dataclass(frozen=True)
class DetectorVerdict:
    """One detector's verdict. Citations and gaps are sorted and deduplicated when it is made."""

    detector: str
    version: int
    outcome: Outcome
    evidence_refs: tuple[EvidenceRef, ...]
    coverage: Coverage
    gaps: tuple[str, ...]
    rule: str | None
    pattern_id: str | None
    profile_sha256: str

    def __post_init__(self) -> None:
        if type(self.detector) is not str or self.detector not in DETECTOR_IDS:
            raise VerdictError("unknown detector")
        if type(self.version) is not int or not 1 <= self.version <= MAX_DETECTOR_VERSION:
            raise VerdictError(f"version must be an int in [1, {MAX_DETECTOR_VERSION}]")
        try:
            outcome = Outcome(self.outcome)
        except ValueError:
            raise VerdictError("the outcome is detected, no_evidence or not_detected") from None
        object.__setattr__(self, "outcome", outcome)
        if type(self.coverage) is not Coverage:
            raise VerdictError("coverage must be a Coverage")
        object.__setattr__(self, "evidence_refs", self._refs(self.evidence_refs))
        object.__setattr__(self, "gaps", self._gaps(self.gaps))
        _sha(self.profile_sha256, "profile_sha256")
        self._rule()

    def _refs(self, refs: object) -> tuple[EvidenceRef, ...]:
        if type(refs) is not tuple or any(type(r) is not EvidenceRef for r in refs):
            raise VerdictError("evidence_refs must be a tuple of EvidenceRef")
        unique = sorted(set(refs), key=lambda r: r.seq)
        if not 1 <= len(unique) <= MAX_REFS:
            raise VerdictError(f"a verdict cites between 1 and {MAX_REFS} events")
        if len({r.seq for r in unique}) != len(unique):
            raise VerdictError("one event is cited with two hashes")
        if not self.coverage.from_seq <= unique[0].seq <= unique[-1].seq <= self.coverage.to_seq:
            raise VerdictError("a citation lies outside the window the verdict covers")
        return tuple(unique)

    @staticmethod
    def _gaps(gaps: object) -> tuple[str, ...]:
        if type(gaps) is not tuple or any(type(g) is not str or g not in GAPS for g in gaps):
            raise VerdictError("gaps must be a tuple of known gap codes")
        return tuple(sorted(set(gaps)))  # at most len(GAPS)

    def _rule(self) -> None:
        if self.outcome is Outcome.DETECTED:
            if type(self.rule) is not str or self.rule not in RULES[self.detector]:
                raise VerdictError("a detected verdict names a rule of its detector")
            if type(self.pattern_id) is not str or _PATTERN_ID.fullmatch(self.pattern_id) is None:
                raise VerdictError("a detected verdict names the policy's id of its pattern")
            return
        if self.rule is not None or self.pattern_id is not None:
            raise VerdictError("only a detected verdict names a rule and a pattern")
        if self.outcome is Outcome.NO_EVIDENCE and not self.gaps:
            raise VerdictError("no_evidence names at least one gap")
        if self.outcome is Outcome.NOT_DETECTED and self.gaps:
            raise VerdictError("not_detected has no gap: with one it is no_evidence")

    def to_dict(self) -> dict[str, Any]:
        """The verdict as plain JSON values, in the form ``from_dict`` reads."""
        return {
            "v": VERSION,
            "detector": self.detector,
            "version": self.version,
            "outcome": self.outcome.value,
            "rule": self.rule,
            "pattern_id": self.pattern_id,
            "evidence_refs": [{"ref": r.ref, "sha256": r.sha256} for r in self.evidence_refs],
            "coverage": {name: getattr(self.coverage, name) for name in _COVERAGE_FIELDS},
            "gaps": list(self.gaps),
            "coverage_scope": COVERAGE_SCOPE,
            "profile_sha256": self.profile_sha256,
        }

    def to_bytes(self) -> bytes:
        """The canonical JSON of the verdict: the same verdict always gives the same bytes."""
        return canonical(self.to_dict())

    def corroboration(self) -> dict[str, Any]:
        """The verdict as a proposal's corroboration names it (``policy.models.Verdict``)."""
        return {
            "detector": self.detector,
            "verdict": self.outcome.value,
            "evidence_refs": tuple(r.ref for r in self.evidence_refs),
        }

    @classmethod
    def from_dict(cls, data: object) -> DetectorVerdict:
        """The verdict ``data`` holds, read strictly: exactly the fields ``to_dict`` writes."""
        if type(data) is not dict or set(data) != set(_FIELDS):
            raise VerdictError("not the fields of a verdict")
        if data["v"] != VERSION or type(data["v"]) is not int:
            raise VerdictError("unknown verdict form")
        if data["coverage_scope"] != COVERAGE_SCOPE:
            raise VerdictError("the coverage scope is fixed")
        coverage, refs, gaps = data["coverage"], data["evidence_refs"], data["gaps"]
        if type(coverage) is not dict or set(coverage) != set(_COVERAGE_FIELDS):
            raise VerdictError("not the fields of a coverage")
        if type(refs) is not list or any(
            type(r) is not dict or set(r) != set(_REF_FIELDS) for r in refs
        ):
            raise VerdictError("evidence_refs must be a list of {ref, sha256}")
        if type(gaps) is not list:
            raise VerdictError("gaps must be a list")
        return cls(
            detector=data["detector"],
            version=data["version"],
            outcome=data["outcome"],
            evidence_refs=tuple(EvidenceRef(r["ref"], r["sha256"]) for r in refs),
            coverage=Coverage(**coverage),
            gaps=tuple(gaps),
            rule=data["rule"],
            pattern_id=data["pattern_id"],
            profile_sha256=data["profile_sha256"],
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> DetectorVerdict:
        """The verdict of canonical JSON bytes; anything that is not exactly that is refused."""
        if type(data) is not bytes or len(data) > _MAX_BYTES:
            raise VerdictError("not the bytes of a verdict")
        try:
            loaded = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates)
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise VerdictError("not the bytes of a verdict") from None
        verdict = cls.from_dict(loaded)
        try:
            same = verdict.to_bytes() == data
        except CanonicalError:  # pragma: no cover - from_dict admits only canonical values
            same = False
        if not same:
            raise VerdictError("not the canonical bytes of a verdict")
        return verdict


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def cited_events_are_stored(verdict: DetectorVerdict, evidence: Path) -> bool:
    """Whether every event the verdict cites is on disk in ``evidence`` with the hash it names.

    It reads each cited file once and never raises: what cannot be read is not stored.
    """
    folder = Path(os.path.abspath(evidence))
    for ref in verdict.evidence_refs:
        try:
            digest, _ = read_event(folder, ref.seq)
        except (OSError, ValueError):
            return False
        if digest != ref.sha256:
            return False
    return True


__all__ = [
    "COVERAGE_SCOPE",
    "DETECTOR_IDS",
    "GAPS",
    "MAX_REFS",
    "RULES",
    "Coverage",
    "DetectorVerdict",
    "EvidenceRef",
    "Outcome",
    "VerdictError",
    "cited_events_are_stored",
]
