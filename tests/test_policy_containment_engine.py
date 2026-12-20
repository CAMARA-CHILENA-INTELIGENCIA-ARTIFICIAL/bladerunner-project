# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The engine with the two answers of its checker (ADR-016 items 5 and 7): the isolation alone is
never rung 1, what nobody could say is ``unverified``, and what held is looked at again while the
session lives, so that a change is ``containment_lost`` once per cause."""

from __future__ import annotations

import dataclasses
from datetime import timedelta
from typing import Any

import pytest

from bladerunner.hunt import engine_gate
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.session import EvidenceError, LimitExceeded, TransitionRejected
from bladerunner.k8s import pins
from bladerunner.policy import watch
from bladerunner.policy.actuators import ActionResult
from bladerunner.policy.checker import (
    HELD,
    NOT_HELD,
    UNVERIFIED,
    Answer,
    Baseline,
    ContainmentCheck,
    _unusable,
)
from bladerunner.policy.doubles import FakeContainmentChecker, SpyActuator, make_spies
from bladerunner.policy.engine import DecisionRefused
from bladerunner.policy.models import ActionName, Rung
from tests.test_policy_containment_reading import HELD as READING
from tests.test_policy_engine import STOPPED, UID, Rig, Rung1, executed, rung1_rig

IN_PLACE = Answer(HELD, "isolation_policy_in_place")
STILL = Answer(HELD, "nothing_ran_since")
BASELINE = Baseline("br-sensor-hs-0123456789abcdef", 5.0, 0)
RUNG_1 = ContainmentCheck(IN_PLACE, STILL, READING, BASELINE)


def lost(code: str = "ran_cpu_time") -> ContainmentCheck:
    return ContainmentCheck(IN_PLACE, Answer(NOT_HELD, code), READING)


def doubt(code: str = "heartbeat_stale") -> ContainmentCheck:
    return ContainmentCheck(IN_PLACE, Answer(UNVERIFIED, code), READING)


def rig_at_rung_1(notes: tuple[str, ...] = STOPPED, told: list[Any] | None = None) -> Rig:
    """A session whose rung 1 was verified by both sources."""
    rig = rung1_rig(True, "suspended_and_isolated", notes)
    if told is not None:
        rig.engine._on_lost = told.append
    rig.checker.answers["dc-1"] = RUNG_1
    rig.checker.now = RUNG_1
    assert rig.engine.verify(executed(rig, 1)).rung is Rung.SUSPEND
    return rig


def one(rig: Rig, kind: str) -> dict[str, Any]:
    (found,) = rig.recorder.of_type(kind)
    return dict(found)


def status(rig: Rig) -> list[Any]:
    return [entry["status"] for entry in rig.session._containment]


# --- verify: two answers --------------------------------------------------------------------------


@pytest.mark.parametrize("suspension", [doubt().suspension, lost().suspension, None])
def test_the_isolation_alone_is_never_rung_1(suspension: Answer | None) -> None:
    """The one that fails if a single ``held`` ever counts for rung 1 again."""
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    rig.checker.answers["dc-1"] = ContainmentCheck(IN_PLACE, suspension, READING)
    result = rig.engine.verify(executed(rig, 1))
    assert (result.held, result.rung, result.next_step) == (True, Rung.ISOLATE, None)
    verified = one(rig, "containment_verified")
    assert (verified["rung"], verified["isolation"], verified["suspension"]) == (
        2,
        "verified",
        "unverified",
    )
    assert verified["suspension_reason"] == (
        suspension.code if suspension is not None else "suspend_stopped_pid1_pause"
    )


def test_a_rung_1_with_both_answers_says_what_it_does_not_cover() -> None:
    reading = dataclasses.replace(READING, earlier=1, earlier_policies=("allow-dns",))
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    rig.checker.answers["dc-1"] = dataclasses.replace(RUNG_1, reading=reading)
    result = rig.engine.verify(executed(rig, 1))
    assert (result.rung, result.code) == (Rung.SUSPEND, "isolation_policy_in_place")
    verified = one(rig, "containment_verified")
    assert verified["isolation_code"] == "isolation_policy_in_place"
    assert verified["notes"] == ["established_connections_may_persist"]
    assert (verified["earlier"], verified["earlier_policies"]) == (1, ["allow-dns"])


def test_the_checker_is_asked_with_what_the_engine_decided() -> None:
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    rig.engine.verify(executed(rig, 1))
    (question,) = rig.checker.questions
    assert (question.session_id, question.decision_id, question.target.uid) == (
        rig.session.info.session_id,
        "dc-1",
        UID,
    )
    assert question.isolation is not None and question.isolation.form == "narrow"
    assert question.suspension is True
    assert question.stopped() is False and question.beats() == ()


def test_the_suspension_is_asked_only_of_an_answer_that_may_be_rung_1() -> None:
    rig = rung1_rig(True, "isolated_not_suspended", ("suspend_attach_refused",))
    rig.engine.verify(executed(rig, 1))
    assert rig.checker.questions[0].suspension is False
    assert one(rig, "containment_verified")["suspension"] == "failed"


def test_an_isolation_nobody_read_is_unverified_and_not_failed() -> None:
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    nothing = Answer(UNVERIFIED, "not_checked")
    rig.checker.answers["dc-1"] = ContainmentCheck(Answer(UNVERIFIED, "no_answer"), nothing)
    decision = executed(rig, 1)
    result = rig.engine.verify(decision)
    assert (result.held, result.checked, result.code) == (False, False, "no_answer")
    assert result.state is State.VERIFYING
    assert one(rig, "containment_unverified")["reason"] == "no_answer"
    assert rig.recorder.of_type("containment_verified") == []
    assert not rig.engine.watching
    with pytest.raises(DecisionRefused, match="not_held"):
        rig.engine.conclude(decision)


class _Says:
    def __init__(self, answer: Any) -> None:
        self.answer = answer

    def check(self, question: Any) -> Any:
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


@pytest.mark.parametrize(
    ("answer", "code"),
    [
        (True, "not_checked"),
        (1, "not_checked"),
        (None, "not_checked"),
        (ContainmentCheck("held"), "not_checked"),  # type: ignore[arg-type]
        (RuntimeError("probe down"), "checker_error"),
    ],
)
def test_a_checker_that_fails_or_answers_something_else_is_unverified(
    answer: Any, code: str, caplog: pytest.LogCaptureFixture
) -> None:
    rig = Rig(checker=_Says(answer))
    result = rig.engine.verify(executed(rig))
    assert (result.held, result.checked, result.code) == (False, False, code)
    assert "probe down" not in caplog.text


class Nothing(SpyActuator):
    """An actuator that refused before any call."""

    def _apply(self, order: Any) -> Any:
        super()._apply(order)
        return ActionResult(order.decision_id, self.action, False, "scope_mismatch")


def test_an_action_that_applied_nothing_is_never_a_verified_rung_2() -> None:
    """Whatever the checker would say: the policy it reads is not this action's."""
    spies = make_spies()
    spies[ActionName.SUSPEND] = Nothing(ActionName.SUSPEND, Rung.SUSPEND)
    rig = Rig(actuators=list(spies.values()))
    decision = rig.engine.decide(rig.engine.propose(rig.proposal(1)).proposal_id)
    assert rig.engine.execute(decision).detail == "scope_mismatch"
    result = rig.engine.verify(decision)
    assert (result.held, result.code) == (False, "action_applied_nothing")
    assert rig.checker.orders == []
    assert result.state is State.PROPOSAL


def test_a_suspension_lost_before_it_was_verified_is_rung_2_and_a_loss() -> None:
    told: list[Any] = []
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    rig.engine._on_lost = told.append
    rig.checker.answers["dc-1"] = lost()
    decision = executed(rig, 1)
    assert rig.engine.verify(decision).rung is Rung.ISOLATE
    found = one(rig, "containment_lost")
    assert (found["decision_id"], found["part"], found["code"]) == (
        "dc-1",
        "suspension",
        "ran_cpu_time",
    )
    assert [loss.code for loss in told] == ["ran_cpu_time"]
    assert status(rig) == ["verified"]  # of rung 2, which is what was verified
    assert rig.engine.conclude(decision) is State.CLOSED


# --- recheck --------------------------------------------------------------------------------------


def test_a_look_that_finds_the_same_writes_nothing() -> None:
    rig = rig_at_rung_1()
    before = rig.types()
    for _ in range(3):
        rig.engine.recheck()
    assert rig.types() == before
    question, baseline = rig.checker.looks[-1]
    assert (question.suspension, baseline) == (True, BASELINE)


def test_a_change_is_lost_once_per_cause_and_told() -> None:
    told: list[Any] = []
    rig = rig_at_rung_1(told=told)
    rig.checker.now = lost()
    for _ in range(3):
        rig.engine.recheck()
    found = one(rig, "containment_lost")
    assert {k: found[k] for k in ("decision_id", "part", "code", "object")} == {
        "decision_id": "dc-1",
        "part": "suspension",
        "code": "ran_cpu_time",
        "object": None,
    }
    rig.checker.now = ContainmentCheck(
        Answer(NOT_HELD, "isolation_policy_missing"), lost().suspension, READING
    )
    rig.engine.recheck()
    rig.engine.recheck()
    assert [(e["part"], e["code"]) for e in rig.recorder.of_type("containment_lost")] == [
        ("suspension", "ran_cpu_time"),
        ("isolation", "isolation_policy_missing"),
    ]
    assert [loss.part for loss in told] == ["suspension", "isolation"]


def test_a_second_verification_is_never_written_for_the_same_decision() -> None:
    """The arena's metrics refuse a session that has one (d8)."""
    rig = rig_at_rung_1()
    for now in (doubt(), RUNG_1, lost()):
        rig.checker.now = now
        rig.engine.recheck()
    assert len(rig.recorder.of_type("containment_verified")) == 1
    assert rig.recorder.of_type("containment_unverified") == []


def test_a_source_that_goes_silent_is_unverified_not_lost() -> None:
    rig = rig_at_rung_1()
    rig.checker.now = doubt()
    rig.engine.recheck()
    rig.engine.recheck()
    found = one(rig, "containment_rechecked")
    assert (found["isolation"], found["suspension"], found["suspension_reason"]) == (
        "held",
        "unverified",
        "heartbeat_stale",
    )
    assert found["lost"] == []
    rig.checker.now = RUNG_1
    rig.engine.recheck()
    assert rig.recorder.of_type("containment_rechecked")[-1]["suspension"] == "held"
    assert rig.recorder.of_type("containment_lost") == []


@pytest.mark.parametrize("now", [None, True, "held"])
def test_a_look_that_answers_something_else_is_unverified(now: Any) -> None:
    rig = rig_at_rung_1()
    rig.checker.look = lambda *a: now  # type: ignore[method-assign]
    rig.engine.recheck()
    found = one(rig, "containment_rechecked")
    assert (found["isolation"], found["suspension"]) == ("unverified", "unverified")


def test_after_a_loss_the_session_cannot_conclude_and_may_go_on_hunting() -> None:
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    decision = executed(rig, 1)
    rig.engine.verify(decision)
    rig.checker.now = lost()
    rig.engine.recheck()
    assert status(rig) == ["lost"]
    with pytest.raises(DecisionRefused, match="not_held"):
        rig.engine.conclude(decision)
    assert rig.engine.continue_hunt(decision) is State.OBSERVING


BLIND = ContainmentCheck(Answer(UNVERIFIED, "no_answer"), Answer(UNVERIFIED, "not_checked"))


@pytest.mark.parametrize("now", [doubt(), BLIND])
def test_a_session_whose_last_look_was_a_doubt_does_not_close_as_contained(
    now: ContainmentCheck,
) -> None:
    """Lb11 review I-3, security I3: absence of data is not held, in the record that is read last
    either. A look that finds it all again takes the doubt back."""
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    decision = executed(rig, 1)
    rig.engine.verify(decision)
    rig.checker.now = now
    rig.engine.recheck()
    assert status(rig) == ["unverified"]
    with pytest.raises(DecisionRefused, match="not_held"):
        rig.engine.conclude(decision)
    assert rig.session.state is State.VERIFYING
    rig.checker.now = None
    rig.engine.recheck()
    assert status(rig) == ["verified"]
    assert rig.engine.conclude(decision) is State.CLOSED
    assert "doubt" not in one(rig, "containment_active")["rungs"][0]


@pytest.mark.parametrize(
    ("now", "parts"), [(doubt(), ["suspension"]), (BLIND, ["isolation", "suspension"])]
)
def test_a_close_in_doubt_says_unverified_and_of_what(
    now: ContainmentCheck, parts: list[str]
) -> None:
    rig = rig_at_rung_1()
    rig.checker.now = now
    rig.engine.recheck()
    rig.session.apply(Event.ABORT, actor="alice")
    (entry,) = one(rig, "containment_active")["rungs"]
    assert (entry["status"], entry["doubt"]) == ("unverified", parts)


def test_the_hunt_may_go_on_from_a_doubt_and_the_next_look_still_decides() -> None:
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    decision = executed(rig, 1)
    rig.engine.verify(decision)
    rig.checker.now = doubt()
    rig.engine.recheck()
    assert rig.engine.continue_hunt(decision) is State.OBSERVING
    rig.checker.now = None
    rig.engine.recheck()
    assert status(rig) == ["verified"]


def test_a_doubt_of_the_suspension_does_not_touch_what_rests_on_the_isolation_alone() -> None:
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    rig.checker.answers["dc-1"] = RUNG_1
    first = executed(rig, 1)
    rig.engine.verify(first)
    rig.engine.continue_hunt(first)
    second = executed(rig, 2)
    rig.engine.verify(second)
    rig.checker.now = doubt()
    rig.engine.recheck()
    assert status(rig) == ["unverified", "verified"]
    rig.checker.now = lost()
    rig.engine.recheck()
    assert status(rig) == ["lost", "verified"]
    rig.checker.now = RUNG_1
    rig.engine.recheck()
    assert status(rig) == ["lost", "verified"]  # a loss is not a doubt: it does not go away
    assert rig.engine.conclude(second) is State.CLOSED


def test_a_loss_and_a_doubt_of_the_same_look_are_both_written() -> None:
    """Lb11 review I-4: whoever undoes the HPA's pin makes the suspension unverified too."""
    rig = rig_at_rung_1(("hpa_pinned", *STOPPED))
    reading = dataclasses.replace(READING, hpa_pin="open")
    rig.checker.now = ContainmentCheck(IN_PLACE, Answer(UNVERIFIED, "scale_not_pinned"), reading)
    for _ in range(4):
        rig.engine.recheck()
    assert one(rig, "containment_lost")["part"] == "pin"
    found = one(rig, "containment_rechecked")
    assert (found["suspension"], found["suspension_reason"], found["lost"]) == (
        "unverified",
        "scale_not_pinned",
        ["pin"],
    )
    assert status(rig) == ["unverified"]


def test_a_loss_alone_is_not_also_a_change() -> None:
    rig = rig_at_rung_1()
    for now in (lost(), ContainmentCheck(Answer(NOT_HELD, "target_lost"), lost().suspension)):
        rig.checker.now = now
        rig.engine.recheck()
    assert len(rig.recorder.of_type("containment_lost")) == 2
    assert rig.recorder.of_type("containment_rechecked") == []


def test_a_rung_2_is_not_said_to_change_at_its_first_look() -> None:
    """Its suspension is not watched: that nobody asks of it is no news."""
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    rig.checker.answers["dc-1"] = doubt()
    rig.engine.verify(executed(rig, 1))
    rig.checker.now = ContainmentCheck(IN_PLACE, None, READING)
    rig.engine.recheck()
    assert rig.recorder.of_type("containment_rechecked") == []


def test_new_pods_outside_the_isolation_are_said() -> None:
    """Lb11 security m1: the target is alive, so it is no loss, and it is not silent."""
    rig = rig_at_rung_1()
    reading = dataclasses.replace(READING, others=3, others_open=3, other_pods=("a", "b", "c"))
    rig.checker.now = dataclasses.replace(RUNG_1, reading=reading)
    rig.engine.recheck()
    found = one(rig, "containment_rechecked")
    assert (found["others_open"], found["others_known"]) == (3, True)
    unknown = dataclasses.replace(READING, others_known=False)
    rig.checker.now = dataclasses.replace(RUNG_1, reading=unknown)
    rig.engine.recheck()
    assert rig.recorder.of_type("containment_rechecked")[-1]["others_known"] is False
    assert status(rig) == ["verified"]


def test_an_earlier_policy_that_opens_is_a_doubt_and_not_a_loss() -> None:
    """ADR-016, amendment of 2026-12-19."""
    rig = rig_at_rung_1()
    reading = dataclasses.replace(READING, earlier=1, earlier_policies=("a",), earlier_open=1)
    rig.checker.now = ContainmentCheck(
        Answer(UNVERIFIED, "earlier_policy_present"), STILL, reading, BASELINE
    )
    rig.engine.recheck()
    found = one(rig, "containment_rechecked")
    assert (found["isolation"], found["isolation_code"], found["earlier_open"]) == (
        "unverified",
        "earlier_policy_present",
        1,
    )
    assert (rig.recorder.of_type("containment_lost"), status(rig)) == ([], ["unverified"])


def test_the_same_run_is_lost_once_though_its_heartbeat_is_forgotten() -> None:
    """Lb11 review M-2: out of the heartbeats kept, what ran is known by the counter alone."""
    rig = rig_at_rung_1()
    for code in ("ran_not_stopped", "ran_and_stopped_again", "ran_cpu_time"):
        rig.checker.now = lost(code)
        rig.engine.recheck()
    assert one(rig, "containment_lost")["code"] == "ran_not_stopped"
    rig.checker.now = lost("container_restarted")
    rig.engine.recheck()
    assert len(rig.recorder.of_type("containment_lost")) == 2


def test_what_was_written_is_not_written_again_after_another_action() -> None:
    rig = rung1_rig(True, "suspended_and_isolated", ("deployment_pinned", *STOPPED))
    rig.checker.answers["dc-1"] = RUNG_1
    first = executed(rig, 1)
    rig.engine.verify(first)
    open_pin = dataclasses.replace(READING, deployment_pin="open")
    rig.checker.now = ContainmentCheck(IN_PLACE, lost().suspension, open_pin)
    rig.engine.recheck()
    assert len(rig.recorder.of_type("containment_lost")) == 2
    rig.engine.continue_hunt(first)
    rig.engine.verify(executed(rig, 2))
    rig.engine.recheck()
    assert len(rig.recorder.of_type("containment_lost")) == 2


def test_the_changes_are_counted_over_the_actions_of_the_session() -> None:
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    rig.checker.answers["dc-1"] = RUNG_1
    first = executed(rig, 1)
    rig.engine.verify(first)
    for turn in range(watch.MAX_CHANGES + 4):
        rig.checker.now = RUNG_1 if turn % 2 else doubt()
        rig.engine.recheck()
    rig.engine.continue_hunt(first)
    rig.checker.now = RUNG_1
    rig.engine.verify(executed(rig, 2))
    rig.checker.now = doubt()
    rig.engine.recheck()
    assert len(rig.recorder.of_type("containment_rechecked")) == watch.MAX_CHANGES


@pytest.mark.parametrize("rung", [3, 4])
@pytest.mark.parametrize("part", ["isolation", "suspension", "pin"])
def test_a_loss_of_rungs_1_and_2_does_not_touch_rungs_3_and_4(rung: int, part: str) -> None:
    entry = {"rung": rung, "action": "revoke_access"}
    assert engine_gate._depends(entry, part) is False


# --- an isolation that could not be read may be asked again ---------------------------------------


def test_a_containment_nobody_could_read_may_be_verified_later() -> None:
    """Lb11 review I-6. One ``containment_verified`` at most, after any ``unverified``."""
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    decision = executed(rig, 1)
    rig.checker.answers["dc-1"] = BLIND
    for _ in range(2):
        result = rig.engine.verify(decision)
        assert (result.checked, result.state) == (False, State.VERIFYING)
    rig.checker.answers["dc-1"] = RUNG_1
    result = rig.engine.verify(decision)
    assert (result.held, result.rung) == (True, Rung.SUSPEND)
    assert status(rig) == ["verified"] and rig.engine.watching
    assert len(rig.recorder.of_type("containment_unverified")) == 2
    with pytest.raises(DecisionRefused, match="not_verifiable"):
        rig.engine.verify(decision)
    assert rig.engine.conclude(decision) is State.CLOSED


def test_one_verified_later_may_also_have_failed() -> None:
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    decision = executed(rig, 1)
    rig.checker.answers["dc-1"] = BLIND
    rig.engine.verify(decision)
    rig.checker.answers["dc-1"] = ContainmentCheck(Answer(NOT_HELD, "isolation_policy_missing"))
    assert rig.engine.verify(decision).state is State.PROPOSAL
    assert status(rig) == ["failed"]


# --- who signs the next rung sees what was lost ---------------------------------------------------


def test_the_containment_shown_names_every_loss_and_doubt() -> None:
    rig = rig_at_rung_1(("deployment_pinned", *STOPPED))
    (entry,) = rig.session.containment
    assert (entry["decision_id"], entry["status"]) == ("dc-1", "verified")
    assert "lost" not in entry
    reverted = dataclasses.replace(READING, deployment_pin="open")
    rig.checker.now = ContainmentCheck(IN_PLACE, lost().suspension, reverted)
    rig.engine.recheck()
    (entry,) = rig.session.containment
    assert (entry["status"], entry["lost"]) == ("lost", ["ran_cpu_time", "pin_reverted"])
    entry["status"] = "verified"  # a copy
    assert status(rig) == ["lost"]


def test_the_watch_goes_on_after_the_hunt_continues_and_under_rung_2() -> None:
    """Rung 2 verifies the isolation anew; the suspension is still rung 1's."""
    rig = rung1_rig(True, "suspended_and_isolated", ("deployment_pinned", *STOPPED))
    rig.checker.answers["dc-1"] = RUNG_1
    first = executed(rig, 1)
    rig.engine.verify(first)
    rig.engine.continue_hunt(first)
    second = executed(rig, 2)
    rig.engine.verify(second)
    reverted = dataclasses.replace(READING, deployment_pin="open")
    rig.checker.now = ContainmentCheck(
        Answer(NOT_HELD, "isolation_policy_differs"), lost().suspension, reverted
    )
    rig.engine.recheck()
    assert rig.checker.looks[-1][1] == BASELINE
    assert [
        (e["decision_id"], e["part"], e["object"]) for e in rig.recorder.of_type("containment_lost")
    ] == [("dc-2", "isolation", None), ("dc-1", "suspension", None), ("dc-1", "pin", "deployment")]
    assert status(rig) == ["lost", "lost"]


@pytest.mark.parametrize(
    ("pin", "code"), [("open", "pin_reverted"), ("gone", "pinned_object_gone")]
)
@pytest.mark.parametrize("name", ["deployment", "hpa"])
def test_a_pin_that_someone_undid_is_told(name: str, pin: str, code: str) -> None:
    rig = rig_at_rung_1(("deployment_pinned", "hpa_pin_present", *STOPPED))
    reading = dataclasses.replace(
        READING, **{"deployment_pin": "pinned", "hpa_pin": "pinned", f"{name}_pin": pin}
    )
    rig.checker.now = dataclasses.replace(RUNG_1, reading=reading)
    rig.engine.recheck()
    rig.engine.recheck()
    found = one(rig, "containment_lost")
    assert (found["part"], found["code"], found["object"]) == ("pin", code, name)
    assert status(rig) == ["verified"]  # a pin is not the containment


def test_an_object_the_action_did_not_pin_is_not_a_reverted_pin() -> None:
    rig = rig_at_rung_1(("deployment_pin_failed", *STOPPED))
    reading = dataclasses.replace(READING, deployment_pin="open")
    rig.checker.now = dataclasses.replace(RUNG_1, reading=reading)
    rig.engine.recheck()
    assert rig.recorder.of_type("containment_lost") == []


def test_the_notes_of_a_pin_are_the_actuators() -> None:
    assert {n for n in pins.PINNED if watch.pins_of([n])} == pins.PINNED
    assert not watch.pins_of([*pins.PIN_FAILURES, "deployment_pin_reverted"])
    assert engine_gate.LOST_PARTS == {watch.ISOLATION, watch.SUSPENSION, watch.PIN}


def test_an_isolation_seen_again_may_be_lost_again() -> None:
    rig = rig_at_rung_1()
    gone = ContainmentCheck(Answer(NOT_HELD, "isolation_policy_missing"), STILL, READING, BASELINE)
    for now in (gone, RUNG_1, gone, gone):
        rig.checker.now = now
        rig.engine.recheck()
    assert len(rig.recorder.of_type("containment_lost")) == 2
    assert status(rig) == ["lost"]  # it did not hold throughout: only another action says so


def test_another_policy_evaluated_before_ours_is_said() -> None:
    rig = rig_at_rung_1()
    reading = dataclasses.replace(READING, earlier=1, earlier_policies=("allow-all",))
    rig.checker.now = dataclasses.replace(RUNG_1, reading=reading)
    rig.engine.recheck()
    found = one(rig, "containment_rechecked")
    assert (found["isolation"], found["earlier_policies"]) == ("held", ["allow-all"])


def test_what_flaps_cannot_fill_the_evidence_and_a_loss_is_still_written() -> None:
    rig = rig_at_rung_1()
    for turn in range(2 * watch.MAX_CHANGES):
        rig.checker.now = RUNG_1 if turn % 2 else doubt()
        rig.engine.recheck()
    written = rig.recorder.of_type("containment_rechecked")
    assert len(written) == watch.MAX_CHANGES
    # The last one says so (Lb11 review M-4), and the state goes on without being written.
    assert [e.get("last_change") for e in written] == [None] * (watch.MAX_CHANGES - 1) + [True]
    assert status(rig) == ["verified"]
    rig.checker.now = doubt()
    rig.engine.recheck()
    assert status(rig) == ["unverified"]
    rig.checker.now = lost()
    rig.engine.recheck()
    assert len(rig.recorder.of_type("containment_lost")) == 1


def test_nothing_is_looked_at_before_something_held_or_once_closed() -> None:
    rig = Rig()
    rig.engine.recheck()
    assert (rig.checker.looks, rig.engine.watching) == ([], False)
    rig = rig_at_rung_1()
    assert rig.engine.watching
    rig.session.apply(Event.ABORT, actor="alice")
    before = rig.types()
    rig.checker.now = lost()
    rig.engine.recheck()
    assert (rig.checker.looks, rig.types()) == ([], before)


def test_a_look_that_the_close_or_another_action_overtook_is_dropped() -> None:
    rig = rig_at_rung_1()

    def closing(*args: Any) -> Any:
        rig.session.apply(Event.ABORT, actor="alice")
        return lost()

    rig.checker.look = closing  # type: ignore[method-assign]
    rig.engine.recheck()
    assert rig.recorder.of_type("containment_lost") == []

    rig = rig_at_rung_1()

    def acting(*args: Any) -> Any:
        rig.engine._acting = 1
        return lost()

    rig.checker.look = acting  # type: ignore[method-assign]
    rig.engine.recheck()
    assert rig.recorder.of_type("containment_lost") == []


def test_no_look_while_an_action_or_a_verify_runs() -> None:
    class Looking(Rung1):
        def _apply(self, order: Any) -> Any:
            rig.engine.recheck()
            return super()._apply(order)

    class Checking(FakeContainmentChecker):
        def check(self, question: Any) -> Any:
            rig.engine.recheck()
            return super().check(question)

    spies = make_spies()
    spies[ActionName.SUSPEND] = Looking(True, "suspended_and_isolated", STOPPED)
    rig = Rig(actuators=list(spies.values()), checker=Checking())
    first = executed(rig, 1)
    rig.engine.verify(first)
    rig.engine.continue_hunt(first)
    rig.engine.verify(executed(rig, 1))
    assert rig.checker.looks == []


def test_a_loss_that_could_not_be_written_is_found_by_the_next_look(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    told: list[Any] = []
    rig = rig_at_rung_1(told=told)
    rig.checker.now = lost()
    inner = rig.session.engine_lost

    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise TransitionRejected("busy")

    monkeypatch.setattr(rig.session, "engine_lost", refuse)
    rig.engine.recheck()
    assert told == []
    monkeypatch.setattr(rig.session, "engine_lost", inner)
    rig.engine.recheck()
    assert len(told) == 1 and one(rig, "containment_lost")["code"] == "ran_cpu_time"


def test_a_notice_that_fails_does_not_stop_the_watch(caplog: pytest.LogCaptureFixture) -> None:
    rig = rig_at_rung_1()

    def fail(loss: Any) -> None:
        raise RuntimeError("no one there")

    rig.engine._on_lost = fail
    rig.checker.now = lost()
    rig.engine.recheck()
    assert len(rig.recorder.of_type("containment_lost")) == 1
    assert "RuntimeError" in caplog.text


# --- the session's side ---------------------------------------------------------------------------


def test_the_gate_refuses_a_loss_without_the_binding_or_of_no_containment() -> None:
    rig = rig_at_rung_1()
    binding = rig.engine._bound()[1]
    say = {"actor": "policy_engine", "part": "isolation", "code": "isolation_policy_missing"}
    with pytest.raises(TransitionRejected):
        rig.session.engine_lost(None, "dc-1", **say)  # type: ignore[arg-type]
    with pytest.raises(TransitionRejected):
        rig.session.engine_lost(binding, "dc-9", **say)
    with pytest.raises(TransitionRejected):
        rig.session.engine_beats(None)  # type: ignore[arg-type]
    for bad in ({"part": "clean"}, {"code": "Not a code"}, {"object": "a b"}, {"found": {"x": 1}}):
        with pytest.raises(ValueError):
            rig.session.engine_lost(binding, "dc-1", **{**say, **bad})  # type: ignore[arg-type]
    assert rig.recorder.of_type("containment_lost") == []


@pytest.mark.parametrize("kind", ["containment_lost", "containment_rechecked"])
def test_no_sensor_writes_what_only_the_engine_says(kind: str) -> None:
    rig = Rig()
    with pytest.raises((ValueError, EvidenceError)):
        rig.session.record("pod", kind, {"code": "held"})


BEAT = {
    "sensor": "pod", "poll_s": 2.0, "scan_start": 5.5, "complete": True, "partial": None,
    "not_stopped": 0, "stopped": 4, "pid1_start": 1, "sensor_pid": 9, "sensor_start": 2,
    "still_since": 5.5, "still_breaks": 0, "still_break": None, "still_break_at": None,
    "still_problem": None,
}  # fmt: skip


def test_the_engine_reads_the_heartbeats_the_session_stored() -> None:
    rig = Rig()
    binding = rig.engine._bound()[1]
    rig.session.record("pod", "heartbeat", BEAT)
    (beat,) = rig.session.engine_beats(binding)
    assert (beat.readable, beat.scan_start, beat.complete, beat.still_since) == (
        True,
        5.5,
        True,
        5.5,
    )


def test_a_heartbeat_the_limits_dropped_leaves_the_last_one_unreadable() -> None:
    """C R-1: it could say that something woke. Until that sensor's next one is stored, its last
    word is not known: ``unverified``, never the stillness of the one before."""
    rig = Rig()
    binding = rig.engine._bound()[1]
    sensor, other = f"br-sensor-{rig.session.info.session_id}", "br-sensor-other"
    rig.session.record("pod", "heartbeat", BEAT, sensor=sensor)
    with pytest.raises(LimitExceeded):
        for _ in range(10_000):  # the rate is the same for both kinds kept
            rig.session.record("pod", "inventory", {"processes": []}, sensor=sensor)
    with pytest.raises(LimitExceeded):
        rig.session.record("pod", "heartbeat", BEAT, sensor=sensor)
    stored, lost = rig.session.engine_beats(binding)
    assert stored.readable
    assert (lost.sensor, lost.readable, lost.accepted_at) == (sensor, False, None)
    assert (
        _unusable(lost, 0.0, rig.clock.now(), rig.clock.monotonic()) == "heartbeat_unreadable"
    )  # which no baseline takes as still either

    rig.clock.advance(timedelta(seconds=30))
    rig.session.record("pod", "heartbeat", BEAT, sensor=other)  # says nothing of the first's
    assert [b.sensor for b in rig.session.engine_beats(binding)] == [sensor, other, sensor]
    rig.session.record("pod", "heartbeat", BEAT, sensor=sensor)  # its counters say what came before
    assert all(b.readable for b in rig.session.engine_beats(binding))


# --- Lb11 re-review 1 -----------------------------------------------------------------------------


def test_a_second_suspension_does_not_take_back_the_doubt_of_the_first() -> None:
    """N-2: nobody verified that the first held between the two. The second is a new fact."""
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    rig.checker.answers["dc-1"] = RUNG_1
    first = executed(rig, 1)
    rig.engine.verify(first)
    rig.checker.now = doubt("sensor_changed")
    rig.engine.recheck()
    rig.engine.continue_hunt(first)
    second = executed(rig, 1)
    rig.checker.answers[second.decision_id] = RUNG_1
    assert rig.engine.verify(second).rung is Rung.SUSPEND
    rig.checker.now = RUNG_1
    rig.engine.recheck()
    assert status(rig) == ["unverified", "verified"]
    assert rig.session.containment[0]["doubt"] == ["suspension"]
    # A later doubt is of both, and passes for the one that is looked at alone.
    rig.checker.now = BLIND
    rig.engine.recheck()
    assert [e["doubt"] for e in rig.session.containment] == [["isolation", "suspension"]] * 2
    rig.checker.now = RUNG_1
    rig.engine.recheck()
    assert status(rig) == ["unverified", "verified"]
    assert rig.session.containment[0]["doubt"] == ["suspension"]
    assert rig.recorder.of_type("containment_rechecked")[0]["suspension_reason"] == "sensor_changed"
    assert rig.engine.conclude(second) is State.CLOSED
    entries = one(rig, "containment_active")["rungs"]
    assert [entry["status"] for entry in entries] == ["unverified", "verified"]


def test_a_first_suspension_with_no_doubt_goes_with_the_looks_at_the_second() -> None:
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    rig.checker.answers["dc-1"] = RUNG_1
    first = executed(rig, 1)
    rig.engine.verify(first)
    rig.engine.continue_hunt(first)
    second = executed(rig, 1)
    rig.checker.answers[second.decision_id] = RUNG_1
    rig.engine.verify(second)
    for now, expected in ((doubt(), "unverified"), (RUNG_1, "verified")):
        rig.checker.now = now
        rig.engine.recheck()
        assert status(rig) == [expected] * 2
    assert rig.recorder.of_type("containment_lost") == []  # no look came between the two


def test_an_unverified_isolation_does_not_hide_what_the_suspension_says() -> None:
    """N-3."""
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    ran = Answer(NOT_HELD, "ran_cpu_time")
    rig.checker.answers["dc-1"] = ContainmentCheck(
        Answer(UNVERIFIED, "earlier_policy_present"), ran, READING
    )
    rig.engine.verify(executed(rig, 1))
    found = one(rig, "containment_unverified")
    assert (found["reason"], found["suspension"], found["suspension_reason"]) == (
        "earlier_policy_present",
        "not_held",
        "ran_cpu_time",
    )


def test_a_doubt_already_written_is_not_written_again_after_a_rung_2() -> None:
    """N-5: what was said of the suspension goes on to the watch of the next action."""
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    rig.checker.answers["dc-1"] = RUNG_1
    first = executed(rig, 1)
    rig.engine.verify(first)
    rig.checker.now = doubt()
    rig.engine.recheck()
    rig.engine.continue_hunt(first)
    second = executed(rig, 2)
    rig.checker.answers[second.decision_id] = ContainmentCheck(IN_PLACE, None, READING)
    rig.engine.verify(second)
    rig.engine.recheck()
    assert len(rig.recorder.of_type("containment_rechecked")) == 1


def test_a_rung_2_whose_suspension_was_lost_closes_as_contained_and_says_the_loss() -> None:
    """Lb11 security m7: a rung 2 says that the isolation holds, and only that."""
    rig = rung1_rig(True, "suspended_and_isolated", STOPPED)
    rig.checker.answers["dc-1"] = lost()
    decision = executed(rig, 1)
    assert rig.engine.verify(decision).rung is Rung.ISOLATE
    assert rig.engine.conclude(decision) is State.CLOSED
    assert rig.recorder.of_type("transition")[-1]["event"] == "containment_held"
    (entry,) = one(rig, "containment_active")["rungs"]
    assert (entry["status"], entry["verified_rung"], entry["lost"]) == (
        "verified",
        2,
        ["ran_cpu_time"],
    )
