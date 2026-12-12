# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""c4a3 review M2: until TASK-016 brings the containment checker, a containment step that has no
checker is recorded as unverified, never as failed (rule 5: no data is "no evidence"). The
session stays in ``verifying``, the ladder does not move, and the verifying deadline closes it
with ``unverified_action``."""

from __future__ import annotations

from datetime import timedelta

import pytest

from bladerunner.hunt.lifecycle import State
from bladerunner.policy.engine import ENGINE_ACTOR, DecisionRefused, NoContainmentChecker
from bladerunner.policy.models import Outcome
from tests.test_policy_engine import UID, Rig


def _executed(rig: Rig) -> object:
    record = rig.engine.propose(rig.proposal(1))
    decision = rig.engine.decide(record.proposal_id)
    assert decision.outcome is Outcome.EXECUTE, decision.reasons
    assert rig.engine.execute(decision).ok
    return decision


def test_without_a_checker_the_containment_is_recorded_unverified_not_failed() -> None:
    rig = Rig(checker=NoContainmentChecker())
    decision = _executed(rig)
    result = rig.engine.verify(decision)  # type: ignore[arg-type]
    assert (result.held, result.checked, result.state) == (False, False, State.VERIFYING)
    assert rig.recorder.of_type("containment_verified") == []
    assert rig.recorder.of_type("containment_unverified") == [
        {
            "actor": ENGINE_ACTOR,
            "decision_id": decision.decision_id,  # type: ignore[attr-defined]
            "rung": 1,
            "action": "suspend",
            "target_uid": UID,
            "reason": "no_containment_checker",
        }
    ]
    assert not [t for t in rig.recorder.of_type("transition") if t["event"] == "containment_failed"]
    assert rig.session.state is State.VERIFYING


def test_an_unverified_containment_moves_no_rung_and_cannot_be_concluded() -> None:
    rig = Rig(checker=NoContainmentChecker())
    decision = _executed(rig)
    rig.engine.verify(decision)  # type: ignore[arg-type]
    with pytest.raises(DecisionRefused, match="not_verifiable"):
        rig.engine.verify(decision)  # type: ignore[arg-type]
    with pytest.raises(DecisionRefused, match="not_held"):
        rig.engine.conclude(decision)  # type: ignore[arg-type]
    view = rig.session.engine_view(rig.engine._binding)  # type: ignore[arg-type]
    assert (view.highest_verified, view.failed_rung) == (0, None)


def test_the_verifying_deadline_closes_an_unverified_session_as_unverified_action() -> None:
    rig = Rig(checker=NoContainmentChecker())
    decision = _executed(rig)
    rig.engine.verify(decision)  # type: ignore[arg-type]
    rig.clock.advance(timedelta(seconds=601))
    assert rig.session.state is State.CLOSED
    closed = rig.recorder.of_type("transition")[-1]
    assert closed.get("unverified_action") is True


def test_the_absence_of_a_checker_is_never_called() -> None:
    with pytest.raises(NotImplementedError):
        NoContainmentChecker().check(object())  # type: ignore[arg-type]


def test_verify_without_a_checker_of_a_closed_session_is_refused() -> None:
    from bladerunner.hunt.lifecycle import Event

    rig = Rig(checker=NoContainmentChecker())
    decision = _executed(rig)
    rig.session.apply(Event.ABORT, actor="alice")
    with pytest.raises(DecisionRefused, match="not_verifiable"):
        rig.engine.verify(decision)  # type: ignore[arg-type]
    assert rig.recorder.of_type("containment_unverified") == []


def test_an_evidence_failure_without_a_checker_is_session_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from bladerunner.hunt.session import EvidenceError

    rig = Rig(checker=NoContainmentChecker())
    decision = _executed(rig)

    def fail(*args: object, **kwargs: object) -> object:
        raise EvidenceError("disk full")

    monkeypatch.setattr(rig.session, "engine_unverified", fail)
    with pytest.raises(DecisionRefused, match="session_closed"):
        rig.engine.verify(decision)  # type: ignore[arg-type]
