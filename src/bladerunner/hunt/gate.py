# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What the session needs to accept a step from the policy engine, without importing it.

A session binds one engine (``HuntSession.bind_engine``): it makes a random HMAC key and hands
the engine an ``EngineBinding`` that holds it. The engine MACs each decision with it
(``EngineBinding.mac`` over ``decision_bytes``), and the session recomputes the MAC from the
decision's own fields before it takes a gated step. The key never leaves the binding: it is not
logged, recorded, copied or pickled. Python is not a sandbox: this stops a caller that was not
wired to the engine, not hostile code in the same process.
"""

from __future__ import annotations

import hashlib
import hmac
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import TYPE_CHECKING, Final, NoReturn, Protocol

from bladerunner.hunt.canonical import canonical

if TYPE_CHECKING:  # proposals and session import this module
    from bladerunner.hunt.lifecycle import State
    from bladerunner.hunt.proposals import NonceConsumer, ProposalRecord
    from bladerunner.hunt.session import ApprovalCheck, Mode, Scope

_TOKEN: Final = object()
# The result of an action whose actuator said ``canceled`` although its token was not canceled
# before the actuator started: the action may have been applied, and its entry stays
# ``authorized``.
CANCELED_AFTER_START: Final = "canceled_after_start"

PARTIAL_PREFIX: Final = "partial_"
CANCELED_PARTIAL: Final = "canceled_partial"


def possibly_applied(detail: str) -> bool:
    """Whether a failed action's ``detail`` says a call was made: the action may have applied."""
    return detail in (CANCELED_AFTER_START, CANCELED_PARTIAL) or detail.startswith(PARTIAL_PREFIX)


class EngineBinding:
    """The tie between one session and the one engine bound to it. Only the session makes one."""

    __slots__ = ("_key", "_session_id")

    def __init__(self, token: object, key: bytes, session_id: str) -> None:
        if token is not _TOKEN:
            raise TypeError("only a HuntSession makes an EngineBinding")
        self._key = key
        self._session_id = session_id

    @property
    def session_id(self) -> str:
        return self._session_id

    def mac(self, data: bytes) -> str:
        """HMAC-SHA256 of ``data`` under the session's key, in hex."""
        if type(data) is not bytes:
            raise TypeError("data must be bytes")
        return hmac.new(self._key, data, hashlib.sha256).hexdigest()

    def __repr__(self) -> str:
        return "EngineBinding(<opaque>)"

    def __copy__(self) -> NoReturn:
        raise TypeError("an EngineBinding cannot be copied")

    def __deepcopy__(self, memo: object) -> NoReturn:
        raise TypeError("an EngineBinding cannot be copied")

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError("an EngineBinding cannot be pickled")


def new_binding(key: bytes, session_id: str) -> EngineBinding:
    """For ``HuntSession.bind_engine`` only."""
    return EngineBinding(_TOKEN, key, session_id)


class GatedDecision(Protocol):
    """The fields of a decision that the session checks. ``policy.models.Decision`` has them."""

    @property
    def decision_id(self) -> str: ...
    @property
    def proposal_id(self) -> str: ...
    @property
    def outcome(self) -> object: ...
    @property
    def requested(self) -> int: ...
    @property
    def eligible(self) -> int: ...
    @property
    def reasons(self) -> Sequence[str]: ...
    @property
    def requires_signature(self) -> bool: ...
    @property
    def policy_version(self) -> str: ...
    @property
    def policy_sha256(self) -> str: ...
    @property
    def transitions(self) -> int: ...
    @property
    def issued_wall(self) -> datetime: ...
    @property
    def issued_mono(self) -> float: ...
    @property
    def mac(self) -> str | None: ...


def _text(value: object) -> str:
    if isinstance(value, Enum):
        value = value.value
    if type(value) is not str:
        raise TypeError("a decision field is not text")
    return value


def _whole(value: object) -> int:
    if type(value) is bool or not isinstance(value, int):
        raise TypeError("a decision field is not an integer")
    return int(value)


def decision_fields(decision: GatedDecision) -> dict[str, object]:
    """The decision without its MAC, as plain JSON values. ``TypeError`` for a malformed one."""
    wall, mono = decision.issued_wall, decision.issued_mono
    if not isinstance(wall, datetime) or wall.utcoffset() is None:
        raise TypeError("issued_wall must be an aware datetime")
    if type(mono) is not float or not math.isfinite(mono):
        raise TypeError("issued_mono must be a finite float")
    if type(decision.requires_signature) is not bool:
        raise TypeError("requires_signature must be a bool")
    reasons = decision.reasons
    if isinstance(reasons, (str, bytes)) or not isinstance(reasons, Sequence):
        raise TypeError("reasons must be a sequence of text")
    return {
        "decision_id": _text(decision.decision_id),
        "proposal_id": _text(decision.proposal_id),
        "outcome": _text(decision.outcome),
        "requested": _whole(decision.requested),
        "eligible": _whole(decision.eligible),
        "reasons": [_text(reason) for reason in reasons],
        "requires_signature": decision.requires_signature,
        "policy_version": _text(decision.policy_version),
        "policy_sha256": _text(decision.policy_sha256),
        "transitions": _whole(decision.transitions),
        "issued_wall": wall.astimezone(timezone.utc).isoformat(),
        "issued_mono": repr(mono),
    }


def decision_bytes(decision: GatedDecision) -> bytes:
    """The canonical bytes that the engine MACs and the session checks."""
    return canonical(decision_fields(decision))


class CancelToken:
    """Whether an authorized action may still start: one per order, cancelable by the session.

    The policy engine makes one for each ``execute`` and hands it to the session with the
    authorization (``engine_authorize``) and to the actuator in the ``ActionOrder``. The session
    cancels it when a close is requested (an abort, at once and without a lock), when its TTL is
    due, when the action's deadline passes, and when it closes. The actuator calls ``proceed``
    just before each call that changes the cluster, and makes none once it returns False. The
    token also refuses by itself past the deadline that the session gives it, on the session's
    monotonic clock, so a late actuator stops even if nobody polls the session.

    It takes no lock, so an abort from a signal handler never waits on it. ``proceed`` marks the
    start and then reads the cancel; ``cancel`` marks the cancel and then reads the start. Each
    store is atomic, so either the cancel sees the start (``cancel`` returns False: the action may
    have been applied) or ``proceed`` sees the cancel and refuses; both can refuse, never both
    proceed and report a clean cancel. ``cancel`` returns True only if no attempt had started:
    then nothing was applied and nothing will be. The window that remains is that of a call the
    actuator already made when the cancel arrives (``SECURITY.md``).

    The two flags are one-way: ``_started`` and ``_canceled`` are only ever set, never cleared.
    ``GuardedActuator.apply``, the base's sealed path, calls ``proceed`` after the capability check
    and immediately before the hook: that call sets ``_started`` and then makes the last cancel
    check, in that order, so a cancel that lands between the check and the hook still sees the
    start. ``canceled_before_start`` (the clean cancel) is therefore true only if ``cancel`` ran
    while ``_started`` was still false; a cancel by the hook itself, or by an abort while the hook
    runs, is never clean. The engine takes an actuator's ``canceled`` only when it is
    (``CANCELED_AFTER_START`` otherwise).
    """

    __slots__ = ("_canceled", "_clean", "_deadline", "_monotonic", "_started")

    def __init__(self) -> None:
        self._canceled = False
        self._clean = False
        self._started = False
        self._monotonic: Callable[[], float] | None = None
        self._deadline = math.inf

    def __repr__(self) -> str:
        return f"CancelToken(canceled={self._canceled})"

    @property
    def canceled(self) -> bool:
        return self._canceled

    @property
    def canceled_before_start(self) -> bool:
        """Canceled while no attempt had started: nothing was applied and nothing will be."""
        return self._clean

    def set_deadline(self, monotonic: Callable[[], float], deadline: float) -> None:
        """For the session, once: past ``deadline`` on ``monotonic`` the token refuses."""
        if self._monotonic is not None:
            raise RuntimeError("the deadline of a CancelToken is set once")
        self._monotonic, self._deadline = monotonic, float(deadline)

    def proceed(self) -> bool:
        """Before each call that changes the cluster: True if it may be made, never after a
        cancel or past the deadline."""
        monotonic = self._monotonic
        if monotonic is not None and not monotonic() < self._deadline:
            self.cancel()
        self._started = True
        return not self._canceled

    def cancel(self) -> bool:
        """Cancel. True if no attempt had started, so nothing was or will be applied."""
        self._canceled = True
        if not self._started:
            self._clean = True
        return self._clean


@dataclass(frozen=True)
class Settlement:
    """One approval to settle inside ``HuntSession.engine_authorize``: the verifier's check, run
    under the session's lock, and what ``settle_approval`` would take."""

    check: ApprovalCheck
    nonce: str
    nonces: NonceConsumer
    summary: Mapping[str, object]


@dataclass(frozen=True)
class EngineView:
    """The session as the engine sees it, taken under its lock after the TTL and deadlines.

    ``evidence_ids`` are the citations of the observations stored; ``justifications`` the hashes
    of the skip justifications written in ``proposal_opened``; ``highest_verified`` and
    ``failed_rung`` come from the session's ``containment_verified`` records. ``failed_rung`` is
    the rung that failed on the open proposal, and is None once that proposal ends.
    """

    session_id: str
    state: State
    mode: Mode
    scope: Scope
    expires_wall: datetime
    expires_mono: float
    proposal: ProposalRecord | None
    next_decision_id: str
    transitions: int
    evidence_ids: frozenset[str]
    justifications: frozenset[str]
    highest_verified: int
    failed_rung: int | None
    now_wall: datetime
    now_mono: float
    detector_verdicts: Mapping[str, tuple[str, str]]  # by citation: the detector and its outcome
    automatic_stopped: bool  # a signed release was accepted: rungs 1 and 2 need a signature
    automatic_over: bool  # the policy is done with the open proposal: it needs a signature
