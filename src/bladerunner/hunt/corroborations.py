# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The hash of a proposal's verdicts that a signed approval carries (ADR-012).

A verdict in a proposal is a claim of the proposer, recorded with ``declared_by: "proposer"``,
unless it cites only the event that the detector it names wrote (source ``detectors``, TASK-026) and
that event says ``detected``: it is then ``declared_by: "detectors"`` (``declared_by``). One that
cites such an event and says otherwise is refused. What was not detected supports nothing,
whoever says it (``corroborates``). On rungs 3 and 4 the operator sees each
verdict before signing, and the payload carries ``corroborations_sha256``: the SHA-256 of the
canonical JSON of the verdicts, in proposal order, each reduced to its three fields
(``detector``, ``verdict``, ``evidence_refs``). The session, the verifier, the policy engine and
``bladerunner approve`` all compute it here, so they cannot disagree on a byte.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from typing import cast

from bladerunner.hunt.canonical import canonical

VERDICT_FIELDS = ("detector", "verdict", "evidence_refs")
DECLARED_BY = "declared_by"
PROPOSER = "proposer"
DETECTORS = "detectors"
DETECTED = "detected"
NOT_DETECTED = frozenset({"no_evidence", "not_detected"})


def declared_by(
    detector: str, verdict: str, refs: Iterable[str], written: Mapping[str, tuple[str, str]]
) -> str | None:
    """Who declared a verdict, or None if it contradicts an event of a detector that it cites.
    ``written``: by citation, the detector and the outcome of each verdict event."""
    refs = list(refs)
    cited = [written[ref] for ref in refs if ref in written]
    if any(said != (detector, verdict) for said in cited):
        return None
    # With anything else cited, the verdict is more than what the detector wrote.
    return DETECTORS if cited and len(cited) == len(refs) and verdict == DETECTED else PROPOSER


def corroborates(verdict: str) -> bool:
    """Whether a verdict can support an action at all."""
    return verdict not in NOT_DETECTED


def signed_verdicts(verdicts: object) -> list[dict[str, object]]:
    """The verdicts as they are hashed: a list of exactly the three fields of each one.

    ``verdicts`` is plain JSON: a list of objects with ``detector`` and ``verdict`` (text),
    ``evidence_refs`` (a list of text) and, optionally, ``declared_by``, which is left out.
    Anything else raises ``ValueError``: what cannot be pinned down is never hashed.
    """
    if type(verdicts) is not list:
        raise ValueError("the verdicts must be a list")
    signed: list[dict[str, object]] = []
    for item in cast(list[object], verdicts):
        if type(item) is not dict:
            raise ValueError("a verdict must be an object")
        verdict = cast(dict[str, object], item)
        if set(verdict) - {DECLARED_BY} != set(VERDICT_FIELDS):
            raise ValueError(f"a verdict has exactly the fields {', '.join(VERDICT_FIELDS)}")
        refs = verdict["evidence_refs"]
        if (
            type(verdict["detector"]) is not str
            or type(verdict["verdict"]) is not str
            or type(refs) is not list
            or any(type(ref) is not str for ref in cast(list[object], refs))
        ):
            raise ValueError("a verdict names its detector, verdict and evidence refs as text")
        signed.append({name: verdict[name] for name in VERDICT_FIELDS})
    return signed


def corroborations_sha256(verdicts: object) -> str:
    """SHA-256 hex of the canonical JSON of ``signed_verdicts(verdicts)``. ``[]`` has one too."""
    return hashlib.sha256(canonical(signed_verdicts(verdicts))).hexdigest()
