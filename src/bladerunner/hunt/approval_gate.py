# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The approval gate of a hunt session: ``inspect_approval``, ``settle_approval`` and the caps on
``approval_rejected``.

``HuntSession`` inherits it; the module docstring of ``hunt.session`` describes what it does. It
reads the names of the session module (its caps, reasons, helpers and logger) from that module when
it runs, so they are the ones the rest of the session sees.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, TypeVar, cast

from bladerunner.hunt.lifecycle import State

if TYPE_CHECKING:
    import threading
    from datetime import datetime

    from bladerunner.hunt.clock import Clock
    from bladerunner.hunt.proposals import NonceConsumer, ProposalRecord, TargetRef
    from bladerunner.hunt.session import (
        ApprovalCheck,
        ApprovalContext,
        Mode,
        Recorder,
        SessionInfo,
    )

    T = TypeVar("T")


class _ApprovalGate:
    """How the session settles an approval. Mixed into ``HuntSession``, which holds the state."""

    if TYPE_CHECKING:  # what the session defines
        _lock: threading.RLock
        _info: SessionInfo
        _clock: Clock
        _recorder: Recorder
        _proposal: ProposalRecord | None
        _proposal_seq: int
        _transitions: int
        _checkpoints: list[tuple[int, str | None]]
        _observing: dict[object, tuple[dict[str, object], int]]
        _stored: int
        _expires_at: datetime
        _deadline: float
        _overdue: bool
        _rejected: dict[str | None, int]
        _rejected_total: int
        _suppressed: int

        @property
        def mode(self) -> Mode: ...
        @property
        def applied(self) -> tuple[str, ...]: ...
        @property
        def contained(self) -> TargetRef | None: ...
        def _run(self, operation: Callable[[], T], rejection: type[Exception]) -> T: ...
        def _current(self) -> State: ...
        def _head(self, expected: int) -> tuple[int, str]: ...
        def _write(
            self,
            source: str,
            type: str,
            payload: object,
            target: State | None = None,
            observed: Mapping[str, object] | None = None,
        ) -> str: ...

    def inspect_approval(self, check: ApprovalCheck) -> str | None:
        """Run ``check`` under the lock and return its reason. It writes and spends nothing.

        Advisory: it does not go through ``_run``, so it can see the state between two steps of an
        operation that a signal handler interrupted. Only ``settle_approval`` decides.
        """
        with self._lock:
            return check(self._approval_context())

    def settle_approval(
        self,
        check: ApprovalCheck,
        *,
        nonce: str,
        nonces: NonceConsumer,
        summary: Mapping[str, object],
    ) -> bool:
        """Accept an approval, or record why not. True only if it was accepted and written.

        Under the lock: run ``check``; if it passes, spend the nonce and write ``approval_accepted``
        with the current head; otherwise write ``approval_rejected`` with the reason. A nonce
        that was spent already, or a nonce store that fails, is ``nonce_reused``. If the write fails
        after the nonce was spent, the nonce stays spent and ``EvidenceError`` is raised. A closed
        session writes nothing and returns False: the reason is only logged. Inside another
        operation it raises ``TransitionRejected``. ``summary`` must hold no signature, only hashes.
        """
        with self._lock:
            return self._run(
                lambda: self._settle(check, nonce, nonces, dict(summary)),
                _session.TransitionRejected,
            )

    def _approval_context(self) -> ApprovalContext:
        return _session.ApprovalContext(
            info=self._info,
            state=self._current(),
            transitions=self._transitions,
            proposal=self._proposal,
            proposal_seq=self._proposal_seq,
            checkpoints=tuple(self._checkpoints),
            pending_accepted=tuple(
                cast(int, accepted["accepted_seq"]) for accepted, _ in self._observing.values()
            ),
            stored=self._stored,
            expires_at=self._expires_at,
            deadline=self._deadline,
            overdue=self._overdue,
            now_wall=self._clock.now(),
            now_mono=self._clock.monotonic(),
            recorder=self._recorder,
            mode=self.mode,
            applied=self.applied,
            contained=self.contained,
        )

    def _settle(
        self,
        check: ApprovalCheck,
        nonce: str,
        nonces: NonceConsumer,
        summary: dict[str, object],
    ) -> bool:
        context = self._approval_context()
        reason = check(context)
        if context.state is State.CLOSED:
            # The evidence takes no more. The line is fixed: nothing the check returned is logged.
            _session.logger.warning("%s: approval rejected once closed", self._info.session_id)
            return False
        if reason is None:
            try:
                spent = nonces.consume(self._info.session_id, nonce) is True
            except Exception as exc:  # noqa: BLE001 - a store that fails never accepts
                name = type(exc).__name__
                _session.logger.error("%s: the nonce store failed: %s", self._info.session_id, name)
                spent = False
            if spent:
                seq, digest = self._head(self._stored)
                head = {"seq": seq, "sha256": digest}
                self._write(
                    _session._SESSION, "approval_accepted", {**summary, "current_head": head}
                )
                return True
            reason = _session.NONCE_REUSED
        self._reject_approval(summary, reason)
        return False

    def _reject_approval(self, summary: dict[str, object], reason: str) -> None:
        """Write ``approval_rejected``, or count it if a cap is reached."""
        key = None if self._proposal is None else self._proposal.proposal_id
        if not self._within_caps(key):
            self._suppress_rejection()
            return
        self._write(
            _session._SESSION,
            "approval_rejected",
            {**summary, "reason": _session._recordable(reason)},
        )
        self._charge_rejection(key)

    def _within_caps(self, key: str | None) -> bool:
        return (
            self._rejected.get(key, 0) < _session.MAX_REJECTIONS_PER_PROPOSAL
            and self._rejected_total < _session.MAX_REJECTIONS_PER_SESSION
        )

    def _charge_rejection(self, key: str | None) -> None:
        self._rejected[key] = self._rejected.get(key, 0) + 1
        self._rejected_total += 1

    def _suppress_rejection(self) -> None:
        """Count a rejection that a cap keeps out of the evidence; the first one is announced."""
        self._suppressed += 1
        if self._suppressed == 1:
            self._write_suppressed(final=False)

    def _write_suppressed(self, *, final: bool) -> None:
        self._write(
            _session._SESSION,
            "approval_rejections_suppressed",
            {
                "suppressed": self._suppressed,
                "recorded": self._rejected_total,
                "max_per_proposal": _session.MAX_REJECTIONS_PER_PROPOSAL,
                "max_per_session": _session.MAX_REJECTIONS_PER_SESSION,
                "final": final,
            },
        )


# Last: the session module imports this one, and the methods above read its names when they run.
from bladerunner.hunt import session as _session
