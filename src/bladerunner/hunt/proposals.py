# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What a containment proposal names: the target object and the record kept of the proposal."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Annotated, Protocol

from pydantic import BaseModel, Field, StringConstraints

from bladerunner.hunt.session import _LABEL

_NAME = re.compile(rf"^{_LABEL}$")
_KIND = re.compile(r"^[A-Za-z][A-Za-z0-9]*$")
_OBJECT_NAME = re.compile(rf"^{_LABEL}(\.{_LABEL})*$")
_UID = re.compile(r"^[0-9a-f-]{1,64}$")
_PROPOSAL_ID = re.compile(r"^pr-[0-9]{1,9}$")
_ACTION = re.compile(r"^[a-z][a-z0-9_]{0,63}$")  # an identifier: it is shown to the operator

Label = Annotated[str, StringConstraints(pattern=_NAME.pattern, max_length=63)]


class TargetRef(BaseModel, frozen=True, extra="forbid", strict=True):
    """One Kubernetes object, pinned by its uid so a recreated object is not the same target."""

    cluster: Label
    namespace: Label
    kind: Annotated[str, StringConstraints(pattern=_KIND.pattern, max_length=63)]
    name: Annotated[str, StringConstraints(pattern=_OBJECT_NAME.pattern, max_length=253)]
    uid: Annotated[str, StringConstraints(pattern=_UID.pattern)]


class _Proposal(BaseModel, frozen=True, extra="forbid", strict=True):
    action: Annotated[str, StringConstraints(pattern=_ACTION.pattern)]
    rung: Annotated[int, Field(ge=0, le=4)]
    target: TargetRef
    evidence_refs: tuple[str, ...]
    skip_from_rung: Annotated[int, Field(ge=0, le=4)] | None
    justification_sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")] | None


class ProposalDraft(_Proposal, frozen=True, extra="forbid", strict=True):
    """A proposal before the session opens it. The session gives it its id."""


class ProposalRecord(_Proposal, frozen=True, extra="forbid", strict=True):
    """A proposal as it was recorded: the policy engine decides, a human signs what is irreversible."""

    proposal_id: Annotated[str, StringConstraints(pattern=_PROPOSAL_ID.pattern)]


@dataclass(frozen=True)
class ApprovalRequest:
    """The exact bytes that were signed, and one signature per signer."""

    payload: bytes
    signatures: tuple[bytes, ...]


class NonceConsumer(Protocol):
    """Spends a one-time nonce. ``True`` only the first time for a (session, nonce)."""

    def consume(self, session_id: str, nonce: str) -> bool: ...


class TargetResolver(Protocol):
    """Reports the uid an object has now, so a recreated object does not inherit a signature.

    The lookup ignores ``target.uid``. ``None`` means the object does not exist.
    """

    def current_uid(self, target: TargetRef) -> str | None: ...
