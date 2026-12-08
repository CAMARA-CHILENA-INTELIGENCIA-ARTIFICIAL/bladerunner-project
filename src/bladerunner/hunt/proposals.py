# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What a containment proposal names: the target object and the record kept of the proposal."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Annotated, Protocol

from pydantic import BaseModel, Field, StringConstraints

from bladerunner.hunt.session import LABEL, MAX_EXTENSIONS

_NAME = re.compile(rf"^{LABEL}$")
_KIND = re.compile(r"^[A-Za-z][A-Za-z0-9]*$")
_OBJECT_NAME = re.compile(rf"^{LABEL}(\.{LABEL})*$")
_UID = re.compile(r"^[0-9a-f-]{1,64}$")
PROPOSAL_ID = re.compile(r"^pr-[0-9]{1,9}$")
ACTION = re.compile(r"^[a-z][a-z0-9_]{0,63}$")  # an identifier: it is shown to the operator

POLICY_VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
MAX_EVIDENCE_REFS = 64  # of a proposal, and of each verdict that corroborates it
MAX_DEADLINE_S = 3600  # the module's cap on how long a session may stay in containing or verifying
DEADLINE_KEYS = frozenset({"containing_s", "verifying_s"})

Label = Annotated[str, StringConstraints(pattern=_NAME.pattern, max_length=63)]


class TargetRef(BaseModel, frozen=True, extra="forbid", strict=True):
    """One Kubernetes object, pinned by its uid so a recreated object is not the same target."""

    cluster: Label
    namespace: Label
    kind: Annotated[str, StringConstraints(pattern=_KIND.pattern, max_length=63)]
    name: Annotated[str, StringConstraints(pattern=_OBJECT_NAME.pattern, max_length=253)]
    uid: Annotated[str, StringConstraints(pattern=_UID.pattern)]


class _Proposal(BaseModel, frozen=True, extra="forbid", strict=True):
    action: Annotated[str, StringConstraints(pattern=ACTION.pattern)]
    rung: Annotated[int, Field(ge=0, le=4)]
    target: TargetRef
    evidence_refs: Annotated[tuple[str, ...], Field(max_length=MAX_EVIDENCE_REFS)]
    skip_from_rung: Annotated[int, Field(ge=0, le=4)] | None
    justification_sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")] | None


class ProposalDraft(_Proposal, frozen=True, extra="forbid", strict=True):
    """A proposal before the session opens it. The session gives it its id."""


class ProposalRecord(_Proposal, frozen=True, extra="forbid", strict=True):
    """A proposal as it was recorded: the policy engine decides, a human signs what is irreversible."""

    proposal_id: Annotated[str, StringConstraints(pattern=PROPOSAL_ID.pattern)]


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


@dataclass(frozen=True)
class PolicyRef:
    """What a session records about the policy it was opened under.

    The policy engine builds it from a loaded policy; ``hunt`` never imports the policy package.
    ``huntable`` is the allow-list of namespaces and ``deadlines`` the seconds a session may stay
    in ``containing`` and ``verifying``.
    """

    version: str
    sha256: str
    huntable: frozenset[str]
    deadlines: Mapping[str, int]
    max_extensions: int

    def __post_init__(self) -> None:
        if type(self.version) is not str or POLICY_VERSION.fullmatch(self.version) is None:
            raise ValueError("version is not a valid policy version")
        if type(self.sha256) is not str or _SHA256.fullmatch(self.sha256) is None:
            raise ValueError("sha256 must be 64 lowercase hex digits")
        if type(self.huntable) is not frozenset or not self.huntable:
            raise ValueError("huntable must be a non-empty frozenset of namespaces")
        if any(type(n) is not str or _NAME.fullmatch(n) is None for n in self.huntable):
            raise ValueError("huntable holds something that is not a namespace label")
        if not isinstance(self.deadlines, Mapping) or set(self.deadlines) != DEADLINE_KEYS:
            raise ValueError("deadlines must name exactly containing_s and verifying_s")
        for seconds in self.deadlines.values():
            if type(seconds) is not int or not 0 < seconds <= MAX_DEADLINE_S:
                raise ValueError(f"a deadline must be in (0, {MAX_DEADLINE_S}] seconds")
        if type(self.max_extensions) is not int or not 0 <= self.max_extensions <= MAX_EXTENSIONS:
            raise ValueError(f"max_extensions must be in [0, {MAX_EXTENSIONS}]")
        object.__setattr__(self, "deadlines", MappingProxyType(dict(self.deadlines)))
