# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The engine process looks again at each containment while its session lives (ADR-016 item 7): on
its own period, on a thread per session, so that a slow granter delays neither an abort, the TTL,
the sweep nor another session; and it stops with the session."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from bladerunner.engine import sessions as sessions_module
from bladerunner.hunt import heartbeats
from bladerunner.policy import checker
from bladerunner.policy.checker import NOT_HELD, Answer, ContainmentCheck
from bladerunner.policy.doubles import FakeContainmentChecker
from tests.operator_rig import OperatorRig

LOST = ContainmentCheck(Answer(NOT_HELD, "isolation_policy_missing"))


class Watched(OperatorRig):
    """Sessions whose containment held, with the engine's own records of them."""

    def __init__(self, tmp_path: Path) -> None:
        super().__init__(tmp_path, checker=FakeContainmentChecker(), max_sessions=4)

    def contained(self) -> str:
        session_id = self.start()
        session, engine = self.sessions.session(session_id), self.sessions.engine(session_id)
        assert session is not None and engine is not None
        seen = session.record("netflow", "observation", {"bytes_out": 1})
        record = engine.propose(_proposal(seen))
        decision = engine.decide(record.proposal_id)
        assert engine.execute(decision).ok and engine.verify(decision).held
        return session_id

    def lost(self, session_id: str) -> int:
        folder = self.root / session_id
        return sum(b"containment_lost" in path.read_bytes() for path in folder.rglob("*.json*"))


def _proposal(seen: str) -> Any:
    from bladerunner.policy.models import Proposal
    from tests.test_policy_engine import TARGET

    return Proposal(
        action="suspend",
        rung=1,
        target=TARGET,
        evidence_refs=(seen,),
        skip_from_rung=None,
        justification_sha256=None,
        corroborations=(),
        skip_justification=None,
    )


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Watched]:
    rig = Watched(tmp_path)
    yield rig
    rig.sessions.close()
    rig.close()


def _until(happened: Callable[[], object]) -> None:
    deadline = time.monotonic() + 10
    while not happened():
        assert time.monotonic() < deadline, "it did not happen"
        time.sleep(0.01)


def test_a_policy_deleted_by_hand_is_seen_at_the_next_look(rig: Watched) -> None:
    session_id = rig.contained()
    rig.checker.now = LOST
    rig.sessions.recheck()
    _until(lambda: rig.lost(session_id))


def test_a_session_with_nothing_contained_is_not_looked_at(rig: Watched) -> None:
    rig.start()
    rig.sessions.recheck()
    assert rig.checker.looks == []


def test_the_process_looks_on_its_own_until_it_stops(rig: Watched) -> None:
    rig.contained()
    rig.sessions.start(0.02, recheck_s=0.02)
    _until(lambda: len(rig.checker.looks) >= 3)
    rig.sessions.close()
    _until(lambda: not rig.sessions._looking())
    looked = len(rig.checker.looks)
    time.sleep(0.1)
    assert len(rig.checker.looks) == looked


def test_a_closed_session_is_not_looked_at_again(rig: Watched) -> None:
    session_id = rig.contained()
    rig.sessions.abort(session_id, "alice")
    rig.sessions.recheck()
    assert rig.checker.looks == []


def test_a_slow_granter_delays_no_abort_no_sweep_and_no_other_session(rig: Watched) -> None:
    slow, other = rig.contained(), rig.start("observe")
    answered, looked = threading.Event(), threading.Event()
    engine: Any = rig.sessions.engine(other)  # one namespace holds one contained session
    engine._watch, engine.recheck = object(), looked.set
    asked: list[str] = []

    def look(question: Any, baseline: Any = None) -> Any:
        asked.append(question.session_id)
        assert answered.wait(10)
        return LOST

    rig.checker.look = look
    try:
        rig.sessions.recheck()
        assert looked.wait(5)
        _until(lambda: asked)
        rig.sessions.recheck()  # the slow one is not asked twice at once
        assert asked.count(slow) == 1
        began = time.monotonic()
        rig.sessions.abort(slow, "alice")
        rig.sessions.sweep()
        assert time.monotonic() - began < 5
        assert rig.sessions.session(slow) is None
    finally:
        answered.set()
    _until(lambda: not rig.sessions._looking())
    assert rig.lost(slow) == 0  # it answered after the close


def test_the_period_is_positive(rig: Watched) -> None:
    with pytest.raises(ValueError):
        rig.sessions.start(1.0, recheck_s=0)


def test_the_periods_fit_each_other() -> None:
    """A look every 15 s: at most half of the sensor's 30 s between heartbeats, so what it says at
    once (a process that woke) is read within a period, and a change of the API's objects too. The
    verification waits for two heartbeats after the stop; what is kept outlasts what is fresh."""
    assert sessions_module.RECHECK_PERIOD_S <= 30 / 2
    assert checker.READ_TIMEOUT_S < sessions_module.RECHECK_PERIOD_S
    assert 2 * 30 < checker.SUSPENSION_WAIT_S < checker.BEAT_FRESH_S
    assert heartbeats.MAX_BEATS * 30 > 10 * checker.BEAT_FRESH_S
