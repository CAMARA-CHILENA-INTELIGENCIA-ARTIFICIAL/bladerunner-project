# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The signed approval payload v1: the exact bytes an operator signs.

``parse_payload`` accepts only canonical bytes, so the bytes that were signed and the bytes
that were read are the same; any other spelling of the same JSON is refused.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Annotated, Any

from pydantic import AfterValidator, BaseModel, Field, StringConstraints, ValidationError

from bladerunner.approval.canonical import CanonicalError, canonical
from bladerunner.hunt.proposals import TargetRef

_DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_NONCE = re.compile(r"^[0-9a-f]{32}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_SESSION_ID = re.compile(r"^hs-[0-9a-f]{16}$")
_PROPOSAL_ID = re.compile(r"^pr-[0-9]{1,9}$")
_ACTION = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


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


class EvidenceRef(BaseModel, frozen=True, extra="forbid", strict=True):
    """The event the approval rests on and the hash of its file."""

    seq: Annotated[int, Field(ge=0, le=2**31)]
    sha256: Hex256


class ApprovalPayload(BaseModel, frozen=True, extra="forbid", strict=True):
    v: Annotated[int, Field(ge=1, le=1)]
    session_id: Annotated[str, StringConstraints(pattern=_SESSION_ID.pattern)]
    proposal_id: Annotated[str, StringConstraints(pattern=_PROPOSAL_ID.pattern)] | None
    action: Annotated[str, StringConstraints(pattern=_ACTION.pattern)]
    rung: Rung
    target: TargetRef
    evidence: EvidenceRef
    skip_from_rung: Rung | None
    justification_sha256: Hex256 | None
    nonce: Annotated[str, StringConstraints(pattern=_NONCE.pattern)]
    issued_at: Stamp
    expires_at: Stamp
    session_expires_at: Stamp | None

    def model_post_init(self, _context: Any, /) -> None:
        if (self.skip_from_rung is None) != (self.justification_sha256 is None):
            raise ValueError("skip_from_rung and justification_sha256 go together")
        extends = self.action == "extend_ttl"
        if extends != (self.rung == 0):
            raise ValueError("rung 0 is for extend_ttl, and only for it")
        if extends:
            if self.proposal_id is not None or self.session_expires_at is None:
                raise ValueError("extend_ttl has no proposal and names the new session expiry")
        elif self.proposal_id is None or self.session_expires_at is not None:
            raise ValueError("an approval names a proposal and no session expiry")


def payload_bytes(payload: ApprovalPayload) -> bytes:
    """The canonical bytes that are signed."""
    return canonical(payload.model_dump(mode="python"))


def parse_payload(data: bytes) -> ApprovalPayload:
    """Read signed bytes. Raises ``PayloadError`` for anything that is not exactly canonical."""
    try:
        decoded = json.loads(data.decode("utf-8"))
        if canonical(decoded) != data:
            raise PayloadError("payload is not canonical")
        return ApprovalPayload.model_validate(decoded)
    except PayloadError:
        raise
    except (ValueError, TypeError, RecursionError, CanonicalError, ValidationError) as error:
        raise PayloadError(f"payload refused: {type(error).__name__}") from None
