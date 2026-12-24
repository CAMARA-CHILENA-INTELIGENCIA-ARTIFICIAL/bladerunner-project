# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The signed approval payload v2: the exact bytes an operator signs.

v2 adds ``corroborations_sha256``, the hash of the proposal's verdicts that the operator saw
(``hunt.corroborations``, ADR-012): set for an approval, null only for ``extend_ttl``. A v1
payload is refused. A release (``release_containment``, ADR-016 item 9) has one field more,
``applied``: the decisions whose actions it undoes. Every other payload leaves it out.

``parse_payload`` accepts only canonical bytes, so the bytes that were signed and the bytes
that were read are the same; any other spelling of the same JSON is refused.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Annotated, Any

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    Field,
    StringConstraints,
    ValidationError,
)

from bladerunner.approval.canonical import CanonicalError, canonical
from bladerunner.hunt.proposals import ACTION, PROPOSAL_ID, TargetRef
from bladerunner.hunt.session import SESSION_ID

RELEASE_CONTAINMENT = "release_containment"
MAX_APPLIED = 64  # the decisions one release names

_DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_NONCE = re.compile(r"^[0-9a-f]{32}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_SESSION_ID = f"^{SESSION_ID.pattern}$"  # pydantic searches: anchor it


class PayloadError(ValueError):
    """The bytes are not a valid, canonical approval payload."""


def _real_date(text: str) -> str:
    try:
        datetime(
            int(text[0:4]), int(text[5:7]), int(text[8:10]),
            int(text[11:13]), int(text[14:16]), int(text[17:19]),
        )  # fmt: skip
    except ValueError:
        raise ValueError("not a real date") from None
    return text


Stamp = Annotated[
    str, StringConstraints(pattern=_DATE.pattern, max_length=20), AfterValidator(_real_date)
]
Hex256 = Annotated[str, StringConstraints(pattern=_SHA256.pattern)]
Rung = Annotated[int, Field(ge=0, le=4)]


def _as_tuple(value: object) -> object:
    """A JSON list as the tuple a strict model keeps; anything else stays as it is."""
    return tuple(value) if type(value) is list else value


Applied = Annotated[
    tuple[Annotated[str, StringConstraints(pattern=r"^dc-[0-9]{1,9}$")], ...],
    BeforeValidator(_as_tuple),
    Field(min_length=1, max_length=MAX_APPLIED),
]


class EvidenceRef(BaseModel, frozen=True, extra="forbid", strict=True):
    """The event the approval rests on and the hash of its file."""

    seq: Annotated[int, Field(ge=0, le=2**31)]
    sha256: Hex256


class ApprovalPayload(BaseModel, frozen=True, extra="forbid", strict=True):
    v: Annotated[int, Field(ge=2, le=2)]
    session_id: Annotated[str, StringConstraints(pattern=_SESSION_ID)]
    proposal_id: Annotated[str, StringConstraints(pattern=PROPOSAL_ID.pattern)] | None
    action: Annotated[str, StringConstraints(pattern=ACTION.pattern)]
    rung: Rung
    target: TargetRef
    evidence: EvidenceRef
    skip_from_rung: Rung | None
    justification_sha256: Hex256 | None
    corroborations_sha256: Hex256 | None
    nonce: Annotated[str, StringConstraints(pattern=_NONCE.pattern)]
    issued_at: Stamp
    expires_at: Stamp
    session_expires_at: Stamp | None
    applied: Applied | None = None  # of a release, always and only

    def model_post_init(self, _context: Any, /) -> None:
        if (self.skip_from_rung is None) != (self.justification_sha256 is None):
            raise ValueError("skip_from_rung and justification_sha256 go together")
        # Rung 0 is a session's own action: an extension, a promotion to enforce (ADR-015) or the
        # release of its containment (ADR-016 item 9).
        session_action = self.action in ("extend_ttl", "promote_enforce", RELEASE_CONTAINMENT)
        if session_action != (self.rung == 0):
            raise ValueError("rung 0 is for the session's own actions, and only for them")
        if (self.action == RELEASE_CONTAINMENT) != (self.applied is not None):
            raise ValueError("a release, and nothing else, names what was applied")
        if self.applied is not None and len(set(self.applied)) != len(self.applied):
            raise ValueError("a release names each decision once")
        if session_action:
            if (
                self.proposal_id is not None
                or self.corroborations_sha256 is not None
                or self.skip_from_rung is not None
                or self.session_expires_at is None
            ):
                raise ValueError(
                    f"{self.action} has no proposal, verdicts or skip, and names the session expiry"
                )
        elif (
            self.proposal_id is None
            or self.corroborations_sha256 is None
            or self.session_expires_at is not None
        ):
            raise ValueError(
                "an approval names a proposal and the hash of its verdicts, and no session expiry"
            )


def payload_bytes(payload: ApprovalPayload) -> bytes:
    """The canonical bytes that are signed."""
    fields = payload.model_dump(mode="python")
    applied = fields.pop("applied")
    if applied is not None:
        fields["applied"] = list(applied)
    return canonical(fields)


def parse_payload(data: bytes) -> ApprovalPayload:
    """Read signed bytes. Raises ``PayloadError`` for anything that is not exactly canonical."""
    try:
        decoded = json.loads(data.decode("utf-8"))
        if canonical(decoded) != data:
            raise PayloadError("payload is not canonical")
        if type(decoded) is dict and decoded.get("applied", ()) is None:
            raise PayloadError("a payload that is no release leaves applied out")
        return ApprovalPayload.model_validate(decoded)
    except PayloadError:
        raise
    except (ValueError, TypeError, RecursionError, CanonicalError, ValidationError) as error:
        raise PayloadError(f"payload refused: {type(error).__name__}") from None
