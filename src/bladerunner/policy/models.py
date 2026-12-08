# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Value types of the policy engine: the containment ladder, proposals, verdicts and decisions.

These models only check shape and internal consistency. Which action belongs to which rung is
the policy's decision, made in ``evaluate``; the checks here are a second line of defence.
``ACTION_RUNGS`` is the module's own floor: a policy may move an action to a higher rung, never to
a lower one.
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Mapping
from datetime import datetime
from enum import Enum, IntEnum
from types import MappingProxyType
from typing import Annotated, Final

from pydantic import BaseModel, Field, StringConstraints, field_validator, model_validator

from bladerunner.hunt.proposals import ACTION, MAX_EVIDENCE_REFS, PROPOSAL_ID, ProposalDraft

MAX_SKIP_JUSTIFICATION = 4096
MAX_CORROBORATIONS = 64
_DECISION_ID = r"^dc-[0-9]{1,9}$"
_SHA256 = r"^[0-9a-f]{64}$"

Identifier = Annotated[str, StringConstraints(pattern=ACTION.pattern)]
Sha256 = Annotated[str, StringConstraints(pattern=_SHA256)]


class Rung(IntEnum):
    """One step of the containment ladder. Each step is stronger than the one before."""

    OBSERVE = 0
    SUSPEND = 1
    ISOLATE = 2
    REVOKE = 3
    TERMINATE = 4


class ActionName(str, Enum):
    """The containment actions the engine knows. The policy maps rungs to them."""

    SUSPEND = "suspend"
    ISOLATE_NETWORK = "isolate_network"
    REVOKE_ACCESS = "revoke_access"
    SCALE_TO_ZERO = "scale_to_zero"
    TERMINATE = "terminate"


# The module's own action -> rung table, independent of the policy file: the lowest rung each
# action may sit under. Read-only, so no caller can lower a floor at run time.
ACTION_RUNGS: Final[Mapping[ActionName, Rung]] = MappingProxyType(
    {
        ActionName.SUSPEND: Rung.SUSPEND,
        ActionName.ISOLATE_NETWORK: Rung.ISOLATE,
        ActionName.REVOKE_ACCESS: Rung.REVOKE,
        ActionName.SCALE_TO_ZERO: Rung.REVOKE,
        ActionName.TERMINATE: Rung.TERMINATE,
    }
)


class Outcome(str, Enum):
    """What the engine does with a proposal."""

    EXECUTE = "execute"
    PROPOSE_ONLY = "propose_only"
    REJECT = "reject"


class Verdict(BaseModel, frozen=True, extra="forbid", strict=True):
    """A detector's finding. It corroborates a proposal; it never decides one."""

    detector: Identifier
    verdict: Identifier
    evidence_refs: Annotated[tuple[str, ...], Field(min_length=1, max_length=MAX_EVIDENCE_REFS)]


class Proposal(ProposalDraft, frozen=True, extra="forbid", strict=True):
    """A draft plus what backs it: corroborating verdicts and, for a skipped rung, the reason."""

    corroborations: Annotated[tuple[Verdict, ...], Field(max_length=MAX_CORROBORATIONS)]
    skip_justification: Annotated[str, Field(max_length=MAX_SKIP_JUSTIFICATION)] | None

    @field_validator("action")
    @classmethod
    def _known_action(cls, value: str) -> str:
        if value not in {a.value for a in ActionName}:
            raise ValueError("unknown action")
        return value

    @field_validator("rung")
    @classmethod
    def _no_proposal_at_observe(cls, value: int) -> int:
        if value < Rung.SUSPEND:
            raise ValueError("a proposal names a rung from 1 to 4")
        return value

    @model_validator(mode="after")
    def _skip_is_consistent(self) -> Proposal:
        parts = (self.skip_from_rung, self.skip_justification, self.justification_sha256)
        if all(part is None for part in parts):
            return self
        if any(part is None for part in parts):
            raise ValueError("skip_from_rung, skip_justification and its hash go together")
        assert self.skip_justification is not None  # nosec B101 - narrowing for mypy, checked above
        assert self.skip_from_rung is not None  # nosec B101 - narrowing for mypy, checked above
        if not self.skip_justification.strip():
            raise ValueError("a skip needs a justification")
        digest = hashlib.sha256(self.skip_justification.encode("utf-8")).hexdigest()
        if digest != self.justification_sha256:
            raise ValueError("the justification does not match its hash")
        if self.skip_from_rung >= self.rung:
            raise ValueError("a skip starts below the proposed rung")
        return self


class Decision(BaseModel, frozen=True, extra="forbid", strict=True):
    """The engine's answer to one proposal. ``mac`` is filled by the engine that bound it."""

    decision_id: Annotated[str, StringConstraints(pattern=_DECISION_ID)]
    proposal_id: Annotated[str, StringConstraints(pattern=PROPOSAL_ID.pattern)]
    outcome: Outcome
    requested: Rung
    eligible: Rung
    reasons: tuple[Identifier, ...]
    requires_signature: bool
    policy_version: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    policy_sha256: Sha256
    transitions: Annotated[int, Field(ge=0)]
    issued_wall: datetime
    issued_mono: float
    mac: Sha256 | None

    @field_validator("issued_wall")
    @classmethod
    def _aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("issued_wall must carry a time zone")
        return value

    @field_validator("issued_mono")
    @classmethod
    def _finite(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("issued_mono must be finite")
        return value

    @model_validator(mode="after")
    def _eligible_never_exceeds_requested(self) -> Decision:
        if self.eligible > self.requested:
            raise ValueError("eligible may lower the requested rung, never raise it")
        return self
