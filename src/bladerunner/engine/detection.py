# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The detectors' runners of the engine's open sessions (TASK-026).

A session gets its runner (``hunt.detectors.runner``) when the controller says which sensor
watches it (``session.sensors_ready``). The runner is handed ``proposer``: a function that opens a
proposal of rung 1 with the session's engine, the one thing of the engine it can reach. Deciding,
promoting and executing stay with the engine and with who signs (ADR-012, ADR-015): after the
turn, outside the runner, the engine settles what is open (``then``).

Each session's turn runs on a thread of its own, one at a time, as the looks at a containment do:
one that is slow delays no other session, no abort and no sweep. One that takes over ``LATE_S`` is
not ``running`` any more: the session's state says ``failed`` and its evidence ``turn_late``.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Final

from bladerunner.hunt.detectors.profile import DetectorProfile
from bladerunner.hunt.detectors.runner import Answer, DetectorRunner, Propose
from bladerunner.hunt.detectors.verdicts import Outcome
from bladerunner.hunt.proposals import TargetRef
from bladerunner.hunt.session import HuntSession, SessionBusy, TransitionRejected
from bladerunner.policy.engine import DecisionRefused, PolicyEngine, ProposalRejected
from bladerunner.policy.models import ActionName, Proposal, Rung, Verdict

logger = logging.getLogger(__name__)

DETECT_PERIOD_S: Final = 2.0  # the pod sensor's own period
LATE_S: Final = 60.0  # of one turn: a batch takes well under a second
VERDICT_RESERVE_BYTES: Final = 16 * 1024
NOT_MADE: Final = "not_made"  # of a session's detectors


def proposer(engine: PolicyEngine) -> Propose:
    """What a runner may ask of ``engine``: rung 1 on its pod, for what was detected."""

    def propose(
        target: TargetRef, refs: tuple[str, ...], said: tuple[tuple[str, str], ...]
    ) -> Answer:
        proposal = Proposal(
            action=ActionName.SUSPEND.value,
            rung=int(Rung.SUSPEND),
            target=target,
            evidence_refs=refs,
            skip_from_rung=None,
            justification_sha256=None,
            skip_justification=None,
            corroborations=tuple(
                Verdict(
                    detector=detector, verdict=Outcome.DETECTED.value, evidence_refs=(citation,)
                )
                for detector, citation in said
            ),
        )
        try:
            engine.propose(proposal)
        except ProposalRejected:  # why is on the record
            return "refused"
        except (DecisionRefused, TransitionRejected, SessionBusy):
            return "ask_again"  # the resolver did not answer, or the session moved meanwhile
        return "opened"

    return propose


class Detection:
    """The runners, by session. Thread safe."""

    def __init__(
        self,
        profile: DetectorProfile,
        evidence_root: Path,
        fits: Callable[[int], bool],
        then: Callable[[str], None] = lambda session_id: None,
        after_release: Callable[[str, str], None] = lambda session_id, code: None,
    ) -> None:
        """``fits``: whether the evidence quota has room for that many bytes. ``then``: what the
        engine does with a session after each turn, on the turn's thread; no runner sees it.
        ``after_release``: the session and a fixed code, on the turn's thread and once per signed
        release, when an attack that goes on may have no event (``repeat_cap_reached``). Nobody is
        told yet: the operator's notice is to be connected here."""
        self._after_release = after_release
        self._then = then
        self._profile, self._root, self._fits = profile, evidence_root, fits
        self._lock = threading.Lock()
        self._runners: dict[str, DetectorRunner | None] = {}  # None: it could not be made
        self._turns: dict[str, threading.Thread] = {}
        self._since: dict[str, float] = {}  # when each turn that runs began
        self._late: dict[str, threading.Thread] = {}  # what says that one is late
        self._now: Callable[[], float] = time.monotonic

    def watch(
        self,
        session: HuntSession,
        engine: PolicyEngine,
        pod_uid: str,
        labels: Mapping[str, str] | None,
    ) -> None:
        """Give ``session`` its runner. A failure is logged and shown, never raised: the hunt goes
        on without detectors, and nobody reads that as "nothing found"."""
        session_id = session.info.session_id
        runner = None
        try:
            runner = DetectorRunner(
                session,
                self._profile,
                self._root / session_id,
                proposer(engine),
                pod_uid=pod_uid,
                labels=labels,
                room=lambda: self._fits(VERDICT_RESERVE_BYTES),
                failed=engine.notify_detectors,  # never raises
                after_release=lambda code: self._after_release(session_id, code),
            )
        except Exception as exc:  # noqa: BLE001 - see above
            logger.error("%s: no detectors: %s", session_id, type(exc).__name__)
            engine.notify_detectors(NOT_MADE)
        with self._lock:
            self._runners[session_id] = runner

    def runner(self, session_id: str) -> DetectorRunner | None:
        with self._lock:
            return self._runners.get(session_id)

    def state(self, session_id: str) -> str:
        """``running``, ``capped``, ``failed``, or ``off`` for a session whose sensor was never named."""
        with self._lock:
            if session_id not in self._runners:
                return "off"
            runner, late = self._runners[session_id], self._is_late(session_id)
        return "failed" if runner is None or late else runner.state

    def also_seen(self, session_id: str) -> list[dict[str, object]]:
        """What its detectors saw and no verdict says (``DetectorRunner.also_seen``)."""
        with self._lock:
            runner = self._runners.get(session_id)
        return [] if runner is None else runner.also_seen

    def limits_reached(self, session_id: str) -> list[str]:
        """The caps its sensor says it reached (``DetectorRunner.limits_reached``)."""
        with self._lock:
            runner = self._runners.get(session_id)
        return [] if runner is None else runner.limits_reached

    def _is_late(self, session_id: str) -> bool:
        since = self._since.get(session_id)
        return since is not None and self._now() - since > LATE_S

    def forget(self, session_id: str) -> None:
        with self._lock:
            self._runners.pop(session_id, None)
            self._turns.pop(session_id, None)
            self._since.pop(session_id, None)
            self._late.pop(session_id, None)

    def turn(self, open_ids: Iterable[str]) -> None:
        """Start the turn of each open session whose last one ended. Waits for none."""
        with self._lock:
            for session_id in open_ids:
                runner, last = self._runners.get(session_id), self._turns.get(session_id)
                if runner is None:
                    continue
                if last is not None and last.is_alive():
                    telling = self._late.get(session_id)
                    if self._is_late(session_id) and not (telling and telling.is_alive()):
                        # On a thread of its own: the turn may hold the session's lock.
                        told = threading.Thread(
                            target=self._tell_late,
                            args=(session_id, runner),
                            name=f"late-{session_id}",
                            daemon=True,
                        )
                        self._late[session_id] = told
                        told.start()
                    continue
                self._late.pop(session_id, None)
                turn = threading.Thread(
                    target=self._one,
                    args=(session_id, runner),
                    name=f"detect-{session_id}",
                    daemon=True,
                )
                self._turns[session_id] = turn
                self._since[session_id] = self._now()
                turn.start()

    def _one(self, session_id: str, runner: DetectorRunner) -> None:
        runner.turn()  # never raises
        with self._lock:  # what the engine does next has its own deadlines
            self._since.pop(session_id, None)
        self._then(session_id)

    def _tell_late(self, session_id: str, runner: DetectorRunner) -> None:
        runner.late()  # on the record once
        self._then(session_id)  # what is open does not wait for a turn that may never end

    def join_late(self, timeout_s: float) -> None:
        """Wait until what is late was said."""
        with self._lock:
            told = list(self._late.values())
        for thread in told:
            thread.join(timeout_s)

    def join(self, timeout_s: float) -> None:
        """Wait for the turns that run, at most ``timeout_s`` in all."""
        with self._lock:
            turns = list(self._turns.values())
        end = time.monotonic() + timeout_s
        for turn in turns:
            turn.join(max(0.0, end - time.monotonic()))
