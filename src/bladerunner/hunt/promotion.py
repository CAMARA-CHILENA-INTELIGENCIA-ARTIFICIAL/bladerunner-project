# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The signed promotion of a hunt session from ``observe`` to ``enforce`` (ADR-015).

``HuntSession`` inherits it. Every deployed session opens in ``observe``; only a human signature
over a ``promote_enforce`` payload makes it ``enforce``. ``promote`` mirrors ``extend_ttl``: the
state is checked under the lock, the verifier runs outside it (a slow ``ssh-keygen`` never blocks
an abort), and the result is written under the lock again.

* ``PROMOTE`` is a self-loop on ``observing`` and on ``proposal`` and a gated event: ``apply``
  refuses it. Because it is a transition, every approval signed before it is stale
  (``transitions_since``): nothing signed in ``observe`` is reused in ``enforce``.
* ``SessionInfo.mode`` stays the opening mode; ``mode`` is the effective one, which every enforce
  check reads. There is no demotion: an ``enforce`` session ends by close, abort or TTL.
* The promotion writes ``mode_promoted`` (actor, principals, payload hash, signed head) after the
  transition. A refusal writes ``promotion_rejected`` within the caps of the no-proposal key and
  of the session, like an extension's; the verifier writes ``approval_rejected`` with its code.
* ``record_contain_grant`` writes the granter's answer to the contain grant the engine asks for
  once, at the promotion (``contain_grant``), with the expiry it asked for and the scope the granter resolved (the target
  pod, its owners and the isolation policy, ADR-015 item 5) and the form of the isolation it
  decided (ADR-016 item 2): never for an ``observe`` session.
* ``refuse_promotion`` records a promotion the engine refuses before the signature is checked,
  as ``promotion_rejected`` with the engine's code (``contain_grant_in_namespace``: another
  session holds a contain grant in the namespace, ADR-016 item 3).
* The engine writes ``isolation_form`` and ``replacement_not_covered`` before an action that
  isolates (``hunt.engine_gate``); their types are reserved here with the contain grant's.
* ``record_contain_regrant`` writes the granter's answer to each regrant of that contain grant
  (a signed extension, ``contain_regrant``), with the new expiry and, for a grant, the scope. A
  regrant never moves the scope; a refused one leaves contain to end at its old expiry.

The verifier is bound once (``bind_promotion_verifier``); a session without one never promotes.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Final, NoReturn, TypeVar

from bladerunner.hunt.lifecycle import Event, State

if TYPE_CHECKING:
    import threading
    from datetime import datetime

    from bladerunner.hunt.proposals import ApprovalRequest
    from bladerunner.hunt.session import Mode, SessionInfo

    T = TypeVar("T")

# What a promotion verifier returns: the principals that signed, or None if it was not accepted.
PromotionVerifier = Callable[["SessionInfo", str, "ApprovalRequest"], "tuple[str, ...] | None"]
# What the engine writes of the isolation form before an action that isolates (ADR-016 items 2
# and 4): the form, and for the narrow one what the isolation does not cover.
ISOLATION_TYPES: Final = ("isolation_form", "replacement_not_covered")
PROMOTION_TYPES: Final = (
    "mode_promoted",
    "promotion_rejected",
    "contain_grant",
    "contain_regrant",
    *ISOLATION_TYPES,
)
# The granter's answer to the contain grant asked for at the promotion.
CONTAIN_ANSWERS: Final = frozenset({"granted", "refused", "unknown"})
_OUTCOME_MAX: Final = 64
# Why a promotion was refused (``promotion_rejected``'s ``reason``), besides the verifier's own
# ``wrong_session_expiry`` and ``transitions_since``: fixed codes; any more is in ``detail``.
SESSION_CLOSED: Final = "session_closed"
NOT_PROMOTABLE: Final = "not_promotable"  # detail: the state
NO_PROMOTION_VERIFIER: Final = "no_promotion_verifier"
ALREADY_PROMOTED: Final = "already_promoted"
SIGNATURE_REJECTED: Final = "signature_rejected"


class PromotionRejected(Exception):
    """The session was not promoted."""


class _Promotion:
    """How a session is promoted to ``enforce``. Mixed into ``HuntSession``."""

    _promoted: bool = False
    _verify_promotion: PromotionVerifier | None = None
    _contain_recorded: bool = False

    if TYPE_CHECKING:  # what the session defines
        _lock: threading.RLock
        _info: SessionInfo
        _expires_at: datetime
        _transitions: int
        _position: State

        def _run(
            self, operation: Callable[[], T], rejection: type[Exception], *, wait: bool = False
        ) -> T: ...
        def _current(self) -> State: ...
        def _apply_ttl(self) -> None: ...
        def _advance(
            self,
            event: Event,
            actor: str,
            detail: str = "",
            request: tuple[Event, str, str] | None = None,
            extra: Mapping[str, object] | None = None,
        ) -> None: ...
        def _write(
            self,
            source: str,
            type: str,
            payload: object,
            target: State | None = None,
            observed: Mapping[str, object] | None = None,
        ) -> str: ...
        def _within_caps(self, key: str | None) -> bool: ...
        def _suppress_rejection(self) -> None: ...
        def _charge_rejection(self, key: str | None) -> None: ...
        def _record_rejection(
            self, type: str, reason: str, actor: str, detail: str = ""
        ) -> None: ...

    @property
    def mode(self) -> Mode:
        """The effective mode: the opening one until a signed promotion makes it ``enforce``."""
        return _session.Mode.ENFORCE if self._promoted else self._info.mode

    def bind_promotion_verifier(self, verifier: PromotionVerifier) -> None:
        """Set what checks a promotion's signature. Once: a second call raises ``RuntimeError``."""
        if not callable(verifier):
            raise TypeError("the promotion verifier must be callable")
        with self._lock:
            if self._verify_promotion is not None:
                raise RuntimeError("the session already has a promotion verifier")
            self._verify_promotion = verifier

    def promote(self, *, actor: str, approval: ApprovalRequest) -> None:
        """Promote the session to ``enforce`` if ``approval`` is a valid signed promotion.

        Only in ``observing`` or ``proposal``, open and not due. Raises ``PromotionRejected``.
        """
        _session._require_text("actor", actor)
        recorded = _session._recordable(actor)  # the verifier needs the real one
        verifier, before = self._run(lambda: self._start_promotion(recorded), PromotionRejected)
        # Outside the lock: a slow or hung verifier must never block an abort. The verifier checks
        # the signed expiry and transitions against the session as it is when it settles; the
        # promotion is then taken only if neither changed since ``before`` (as ``extend_ttl``).
        try:
            principals = verifier(self._info, actor, approval)
        except Exception as exc:  # noqa: BLE001 - whatever it is, the promotion is rejected
            # Only its type: the message or the traceback could hold the signature.
            name = type(exc).__name__
            _session.logger.error("%s: the promotion verifier failed: %s", self._id(), name)
            principals = None
        with self._lock:
            self._run(
                lambda: self._promote(recorded, approval, principals, before), PromotionRejected
            )
            if self._current() is State.CLOSED:
                raise PromotionRejected(SESSION_CLOSED)

    def refuse_promotion(self, reason: str, actor: str) -> NoReturn:
        """Record that the engine refused the promotion for ``reason`` (a fixed code), within the
        caps of rejections, and raise ``PromotionRejected``. Nothing changes."""
        _session._require_text("actor", actor)
        if type(reason) is not str or not _session._is_name(reason):
            raise ValueError("reason must be an identifier code")
        recorded = _session._recordable(actor)
        self._run(lambda: self._reject_promotion(reason, recorded), PromotionRejected)
        raise PromotionRejected(reason)  # pragma: no cover - _reject_promotion raised it

    def record_contain_grant(
        self,
        answer: str,
        outcome: str,
        expires_at: int,
        scope: Mapping[str, object] | None = None,
        isolation: Mapping[str, object] | None = None,
    ) -> str:
        """Write the granter's answer to the contain grant asked for at the promotion, once.

        ``answer`` is ``granted``, ``refused`` or ``unknown`` (the wait ran out); ``outcome`` is
        the sender's code; ``expires_at`` the expiry the grant asked for, when contain ends unless
        a regrant moves it; ``scope`` what a grant names, as the granter answered it (read by
        ``policy.remote.read_grant_answer``), only with ``granted``, and so is ``isolation``, the
        form of the isolation the granter decided. Only for a promoted session:
        ``PromotionRejected`` otherwise.
        """
        payload = self._contain_payload(answer, outcome, expires_at, scope)
        if isolation is not None:
            if answer != "granted" or not isinstance(isolation, Mapping):
                raise ValueError("an isolation form comes with a grant only")
            payload["isolation"] = json.loads(json.dumps(dict(isolation)))
        # The answer to a promotion already accepted: it waits for a CCHIA pass (fix round 2).
        return self._run(lambda: self._contain_grant(payload), PromotionRejected, wait=True)

    def record_contain_regrant(
        self,
        answer: str,
        outcome: str,
        expires_at: int,
        scope: Mapping[str, object] | None = None,
    ) -> str:
        """Write the granter's answer to a regrant of the contain grant until ``expires_at``,
        as ``record_contain_grant`` does, for each signed extension of a promoted session."""
        payload = self._contain_payload(answer, outcome, expires_at, scope)
        return self._run(lambda: self._contain_regrant(payload), PromotionRejected, wait=True)

    def record_contain_regrants(
        self, take: Callable[[], Sequence[tuple[str, str, int, Mapping[str, object] | None]]]
    ) -> int:
        """Write the regrant answers ``take`` gives (answer, outcome, expiry, scope), each as
        ``record_contain_regrant`` does, in its order and from one step. ``take`` is called
        inside the step, so the answers several threads queued are written in the order they were
        queued, whichever thread's step runs first (N-8); a step that finds none writes nothing.
        Returns how many it wrote. ``PromotionRejected`` if the session no longer takes them, and
        ``ValueError`` for a malformed one: what ``take`` gave is then not written. An
        ``EvidenceError`` while writing one leaves the answers written before it written, and
        the rest not."""

        def step() -> int:
            payloads = [self._contain_payload(*answer) for answer in take()]
            for payload in payloads:
                self._contain_regrant(payload)
            return len(payloads)

        return self._run(step, PromotionRejected, wait=True)

    def _contain_payload(
        self, answer: str, outcome: str, expires_at: int, scope: Mapping[str, object] | None
    ) -> dict[str, object]:
        if type(expires_at) is not int or expires_at <= 0:
            raise ValueError("expires_at must be a positive integer")
        if answer not in CONTAIN_ANSWERS:
            raise ValueError(f"answer must be one of {sorted(CONTAIN_ANSWERS)}")
        if scope is not None and (answer != "granted" or not isinstance(scope, Mapping)):
            raise ValueError("a scope comes with a grant only")
        if type(outcome) is not str or not _session._is_name(outcome[:_OUTCOME_MAX]):
            outcome = "unknown"
        payload: dict[str, object] = {
            "answer": answer,
            "outcome": outcome[:_OUTCOME_MAX],
            "expires_at": expires_at,
        }
        if scope is not None:
            payload["scope"] = json.loads(json.dumps(dict(scope)))  # plain JSON values only
        return payload

    # --- Everything below runs inside _run ---

    def _id(self) -> str:
        return self._info.session_id

    def _start_promotion(self, actor: str) -> tuple[PromotionVerifier, tuple[datetime, int]]:
        """The verifier, and the expiry and transition count the promotion must still find."""
        verifier = self._check_promotable(actor)
        return verifier, (self._expires_at, self._transitions)

    def _check_promotable(self, actor: str) -> PromotionVerifier:
        self._apply_ttl()
        state = self._current()
        if state is State.CLOSED:
            self._reject_promotion(SESSION_CLOSED, actor)
        if (state, Event.PROMOTE) not in _session.TRANSITIONS:
            self._reject_promotion(NOT_PROMOTABLE, actor, state.value)
        verifier = self._verify_promotion
        if verifier is None:
            self._reject_promotion(NO_PROMOTION_VERIFIER, actor)
        return verifier

    def _promote(
        self,
        actor: str,
        approval: ApprovalRequest,
        principals: tuple[str, ...] | None,
        before: tuple[datetime, int],
    ) -> None:
        self._check_promotable(actor)
        # What was signed was checked against the session at the settlement; anything that
        # changed it since (a signed extension, a transition such as a proposal opened) means
        # the person signed another session state: refused with the verifier's codes.
        if self._expires_at != before[0]:
            self._reject_promotion("wrong_session_expiry", actor)
        if self._transitions != before[1]:
            self._reject_promotion("transitions_since", actor)
        if self.mode is _session.Mode.ENFORCE:
            self._reject_promotion(ALREADY_PROMOTED, actor)
        if principals is None:
            self._reject_promotion(SIGNATURE_REJECTED, actor)
        data = approval.payload
        head = json.loads(data)["evidence"]  # canonical and checked: the verifier accepted it
        promoted = {
            "actor": actor,
            "principals": list(principals),
            "payload_sha256": hashlib.sha256(data).hexdigest(),
            "signed_head": {"seq": head["seq"], "sha256": head["sha256"]},
        }
        self._advance(Event.PROMOTE, actor, "signed_promotion")
        self._promoted = True
        self._write(_session._SESSION, "mode_promoted", promoted)

    def _contain_grant(self, payload: Mapping[str, object]) -> str:
        if not self._promoted:
            raise PromotionRejected("contain is only granted to a promoted session")
        if self._contain_recorded:
            raise PromotionRejected("the contain grant was recorded already")
        # Where the session really is, not ``_current()``: a close waiting for its observations or
        # running its after-pass has not sealed, and the binding exists until the revoke (R3-I1).
        if self._position is State.CLOSED:
            raise PromotionRejected("the session is closed")
        citation = self._write(_session._SESSION, "contain_grant", dict(payload))
        self._contain_recorded = True
        return citation

    def _contain_regrant(self, payload: Mapping[str, object]) -> str:
        if not self._promoted:
            raise PromotionRejected("contain is only regranted to a promoted session")
        if self._position is State.CLOSED:  # as ``_contain_grant``
            raise PromotionRejected("the session is closed")
        return self._write(_session._SESSION, "contain_regrant", dict(payload))

    def _reject_promotion(self, reason: str, actor: str, detail: str = "") -> NoReturn:
        """Record why (``reason``, a fixed code; ``detail``, anything more), within the caps of
        the no-proposal key and the session, and raise."""
        if self._current() is not State.CLOSED and not self._within_caps(None):
            self._suppress_rejection()
        else:
            self._record_rejection("promotion_rejected", reason, actor, detail)
            self._charge_rejection(None)
        raise PromotionRejected(reason)


# Last: the session module imports this one.
from bladerunner.hunt import session as _session
