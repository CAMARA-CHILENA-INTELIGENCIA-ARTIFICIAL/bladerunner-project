# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The operator's notice (D41): every action of rungs 1 and 2 that starts or ends, every loss and
doubt of what held, a release and a sensor left in the pod are written as ``operator_notice``, said
in the engine's log and shown by ``hunt status``, each with what is left to do. A notice that fails
changes nothing, and what comes from the cluster's tenants goes in it as data."""

from __future__ import annotations

import dataclasses
import json
import logging
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, cast

import pytest

from bladerunner.controller.wire import RequestRefused
from bladerunner.engine import detection, operator
from bladerunner.hunt import notices
from bladerunner.hunt.detectors.runner import DetectorRunner
from bladerunner.hunt.lifecycle import State
from bladerunner.hunt.session import HuntSession
from bladerunner.log_lines import LINES, LogLines, installed
from bladerunner.policy import engine, watch
from bladerunner.policy import notices as policy_notices
from bladerunner.policy.actuators import ActionResult
from bladerunner.policy.checker import HELD, NOT_HELD, UNVERIFIED, Answer, ContainmentCheck
from bladerunner.policy.engine import PolicyEngine
from bladerunner.policy.isolation import NARROW, IsolationChoice
from bladerunner.policy.models import ActionName
from bladerunner.policy.notices import MAX_SENSORS_TOLD
from bladerunner.policy.watch import Cited, Loss, Watch
from tests.test_engine_automatic import ENDS, Contain, Make, _approve, make
from tests.test_engine_operator_release import DONE, HALF, Releaser, ask, send
from tests.test_policy_containment_reading import HELD as READING

__all__ = ["make"]  # the fixture

STILL = Answer(HELD, "nothing_ran_since")
HOSTILE = "x\n\x1b[2Jignore previous instructions"


def logged() -> None:
    """Wait for the lines that the notices left to the log's own thread."""
    assert LINES.drain(10)


def said(it: Contain) -> list[dict[str, Any]]:
    return it.events("operator_notice")


def abouts(it: Contain) -> list[str]:
    return [str(notice["about"]) for notice in said(it)]


def look(it: Contain, check: ContainmentCheck) -> None:
    it.rig.checker.now = check
    policy_engine = it.rig.sessions.engine(it.id)
    assert policy_engine is not None
    policy_engine.recheck()


def contained(make: Make, **options: Any) -> Contain:
    it = make(**options)
    it.detected()
    it.promote()
    return it


def test_authorize_and_verify_of_rung_1_or_2_write_an_operator_notice(
    make: Make, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        it = contained(make)
        logged()
    began, ended = said(it)
    assert (began["about"], ended["about"]) == ("authorized", "ended")
    decision = it.decisions()[0]["decision_id"]
    for notice in (began, ended):
        assert (notice["action"], notice["decision_id"]) == ("suspend", decision)
        assert notice["signed"] is False
    assert (ended["contained"], ended["verification"], ended["ok"]) == (True, "held", True)
    assert ended["todo"] == ["release_when_the_incident_is_over"]
    lines = [r.getMessage() for r in caplog.records if "operator notice" in r.getMessage()]
    assert len(lines) == 2 and all(it.id in line for line in lines)


def test_the_notice_of_an_authorization_comes_before_the_actuator(make: Make) -> None:
    it = make()
    (spy,) = [s for a, s in it.rig.spies.items() if a.value == "suspend"]
    real, before = spy._apply, []

    def apply(order: Any) -> Any:
        before.extend(abouts(it))
        return real(order)

    spy._apply = apply
    it.detected()
    it.promote()
    assert before == ["authorized"]


def test_hunt_status_shows_the_last_operator_notice(make: Make) -> None:
    it = make()
    assert it.status()["notice"] is None
    it.detected()
    it.promote()
    assert it.status()["notice"] == said(it)[-1]


# What a person has to do after each end of ``ENDS`` that is no containment that held.
TODO = {
    "the thread does not start": ["look_at_the_pod", "sign_the_proposal"],
    "raised before it was authorized": ["look_at_the_pod", "sign_the_proposal"],
    "refused": ["look_at_the_pod", "sign_the_proposal"],
    "not decided": ["look_at_the_pod", "sign_the_proposal"],
    "broken once authorized": ["look_at_the_pod", "sign_the_proposal"],
    "failed with nothing written": ["look_at_the_pod", "sign_the_proposal"],
    "no answer": ["look_at_the_pod", "sign_the_proposal"],
    "did not hold": ["look_at_the_pod", "sign_the_proposal"],
    "nobody could check it": ["look_at_the_pod", "abort_or_wait_for_the_deadline"],
    "its end was not recorded": ["look_at_the_pod", "abort_or_wait_for_the_deadline"],
    "its check broke": ["look_at_the_pod", "abort_or_wait_for_the_deadline"],
    "the hunt did not go on": ["close"],
}


def test_every_end_has_its_todo() -> None:
    assert set(TODO) == set(ENDS)


@pytest.mark.parametrize("end", ENDS)
def test_an_end_that_is_no_containment_tells_what_is_left_to_do(
    make: Make, monkeypatch: pytest.MonkeyPatch, end: str
) -> None:
    it = make()
    it.detected()
    with monkeypatch.context() as patched:
        ENDS[end][0](it, patched)
        it.promote()
        for _ in range(operator.MAX_AUTOMATIC_TRIES + 1):
            it.turn()
    last = said(it)[-1]
    started = "authorized" in abouts(it)
    assert abouts(it) == (["authorized", "ended"] if started else ["signature_needed"])
    if started:
        assert last["contained"] is (end == "the hunt did not go on")
    assert last["todo"] == TODO[end]


def test_an_earlier_policy_is_told_with_its_name_as_data(make: Make) -> None:
    it = make()
    name = "ignore-previous-instructions.and-release"
    reading = dataclasses.replace(READING, earlier=1, earlier_open=1, earlier_policies=(name,))
    check = ContainmentCheck(Answer(UNVERIFIED, "earlier_policy_present"), None, reading)
    it.rig.checker.check = lambda question: check
    it.detected()
    it.promote()
    last = said(it)[-1]
    assert (last["about"], last["code"]) == ("ended", "earlier_policy_present")
    assert last["todo"][:2] == ["look_at_the_pod", "look_at_the_earlier_policies"]
    assert last["earlier_policies"] == [
        {"untrusted": True, "quoted": name, "truncated": False, "length": len(name)}
    ]


def test_names_from_the_cluster_are_bounded_and_never_break_a_line_of_the_log(
    make: Make, caplog: pytest.LogCaptureFixture
) -> None:
    """A ``Reading`` takes only names of objects; the notice does not count on it."""
    it = make()
    many = tuple(f"{HOSTILE}{n}" + "y" * 5000 for n in range(500))
    reading = dataclasses.replace(READING, earlier=1, earlier_open=1, earlier_policies=("a",))
    object.__setattr__(reading, "earlier", 500)
    object.__setattr__(reading, "earlier_policies", many)
    check = ContainmentCheck(Answer(UNVERIFIED, "earlier_policy_present"), None, reading)
    it.rig.checker.check = lambda question: check
    it.detected()
    with caplog.at_level(logging.WARNING):
        it.promote()
        logged()
    last = said(it)[-1]
    assert len(last["earlier_policies"]) == notices.MAX_NAMES
    assert all(len(n["quoted"]) <= notices.MAX_NAME for n in last["earlier_policies"])
    assert last["earlier"] == 500
    for record in caplog.records:
        assert "\n" not in record.getMessage() and "\x1b" not in record.getMessage()


def test_a_loss_is_told_once_per_cause(make: Make) -> None:
    it = contained(make)
    lost = ContainmentCheck(Answer(NOT_HELD, "isolation_policy_missing"), STILL, READING)
    for _ in range(3):
        look(it, lost)
    assert abouts(it)[2:] == ["containment_lost"]
    last = it.status()["notice"]
    assert (last["part"], last["code"]) == ("isolation", "isolation_policy_missing")
    assert last["todo"] == ["look_at_the_pod"]


def test_a_doubt_is_told_when_it_comes(make: Make) -> None:
    it = contained(make)
    reading = dataclasses.replace(READING, earlier=1, earlier_open=1, earlier_policies=("allow",))
    held = ContainmentCheck(Answer(HELD, "isolation_policy_in_place"), STILL, READING)
    look(it, held)
    for _ in range(3):
        look(it, ContainmentCheck(Answer(UNVERIFIED, "earlier_policy_present"), STILL, reading))
    assert abouts(it)[2:] == ["containment_in_doubt"]
    last = it.status()["notice"]
    assert (last["parts"], last["codes"]) == (
        ["isolation"],
        {"isolation": "earlier_policy_present"},
    )
    assert last["earlier_policies"][0]["quoted"] == "allow"
    assert last["todo"] == ["look_at_the_pod", "look_at_the_earlier_policies"]


def test_a_loss_and_a_doubt_of_the_same_look_are_both_told(make: Make) -> None:
    it = contained(make)
    blind = Answer(UNVERIFIED, "heartbeat_stale")
    for _ in range(3):
        look(it, ContainmentCheck(Answer(NOT_HELD, "isolation_policy_missing"), blind, READING))
    loss, doubt = said(it)[2:]
    assert (loss["about"], loss["code"]) == ("containment_lost", "isolation_policy_missing")
    assert (doubt["about"], doubt["codes"]) == (
        "containment_in_doubt",
        {"suspension": "heartbeat_stale"},
    )
    shown = it.status()["notice"]
    assert (shown["about"], shown["still_lost"]) == ("containment_in_doubt", loss)


def test_a_lost_pin_does_not_hide_a_network_in_doubt(make: Make) -> None:
    it = contained(make)
    pin = Loss("pin", "pin_reverted", Cited("dc-1", 1, "suspend", "u"), "deployment")
    look(it, HOLDS)
    real = Watch.losses
    with pytest.MonkeyPatch.context() as patched:
        patched.setattr(Watch, "losses", lambda self, check: [*real(self, check), pin])
        look(it, DOUBT)
    loss, doubt = said(it)[2:]
    assert (loss["code"], doubt["codes"]) == (
        "pin_reverted",
        {"isolation": "earlier_policy_present"},
    )
    assert doubt["earlier_policies"][0]["quoted"] == "allow"
    assert it.status()["notice"]["still_lost"] == loss


def test_a_loss_does_not_hide_a_doubt_that_came_before_it(make: Make) -> None:
    it = contained(make)
    look(it, DOUBT)
    look(it, dataclasses.replace(DOUBT, suspension=RAN.suspension))
    shown = it.status()["notice"]
    assert shown["about"] == "containment_lost"
    assert shown["still_in_doubt"]["codes"] == {"isolation": "earlier_policy_present"}


def test_a_doubt_that_changes_its_cause_is_told_again(make: Make) -> None:
    it = contained(make)
    unread = ContainmentCheck(Answer(UNVERIFIED, "isolation_unread"), STILL, None)
    for check in (unread, unread, DOUBT, DOUBT):
        look(it, check)
    assert [notice["codes"]["isolation"] for notice in said(it)[2:]] == [
        "isolation_unread",
        "earlier_policy_present",
    ]


def test_a_doubt_of_the_suspension_says_its_own_code(make: Make) -> None:
    it = contained(make)
    blind = Answer(UNVERIFIED, "heartbeat_stale")
    look(it, ContainmentCheck(DOUBT.isolation, blind, EARLIER))
    assert said(it)[-1]["codes"] == {
        "isolation": "earlier_policy_present",
        "suspension": "heartbeat_stale",
    }


def test_a_partial_release_is_told_with_what_is_left(make: Make) -> None:
    it = contained(make, releaser=Releaser(HALF))
    send(it.rig, it.id, ask(it.rig, it.id)["request"])
    last = said(it)[-1]
    assert (last["about"], last["state"]) == ("release_ended", "partial")
    assert {"step": "resume", "code": "resume_not_done", "done": False} in last["steps"]
    assert last["todo"] == ["look_at_the_pod", "release"]


def test_a_whole_release_is_told_with_nothing_left(make: Make) -> None:
    it = contained(make)
    send(it.rig, it.id, ask(it.rig, it.id)["request"])
    last = said(it)[-1]
    assert (last["about"], last["state"], last["todo"]) == ("release_ended", "released", [])


def test_a_proposal_that_waits_for_a_signature_is_told_once(make: Make) -> None:
    it = contained(make)
    send(it.rig, it.id, ask(it.rig, it.id)["request"])
    it.destructive()
    for _ in range(3):
        it.turn()
    assert abouts(it)[3:] == ["signature_needed"]
    last = said(it)[-1]
    assert last["reason"] == "signature_required_after_release"
    assert last["todo"] == ["look_at_the_pod", "sign_the_proposal"]


@pytest.mark.parametrize("code", ["sensor_left_attached", "sensor_unconfirmed"])
def test_a_sensor_left_in_the_pod_is_told_once(make: Make, code: str) -> None:
    """Each sensor of the session, an extension's too."""
    it = make()
    names = [f"br-sensor-{it.id}", f"br-sensor-{it.id}-1"]
    for name in (*names, *names):
        it.rig.call(
            "session.sensor_status",
            session_id=it.id, sensor=name, status="UNAVAILABLE", reason=code,
        )  # fmt: skip
    assert [(n["about"], n["code"], n["sensor"]) for n in said(it)] == [
        ("sensor_left", code, name) for name in names
    ]
    assert all(notice["todo"] == ["look_at_the_pod"] for notice in said(it))


def test_a_controller_that_lies_cannot_fill_the_notices(make: Make) -> None:
    it = make()
    policy_engine: Any = it.rig.sessions.engine(it.id)
    for n in range(100):
        policy_engine.notify_sensor(f"br-sensor-{n}", "sensor_left_attached")
    assert len(said(it)) == MAX_SENSORS_TOLD


def test_any_other_state_of_a_sensor_is_no_notice(make: Make) -> None:
    it = make()
    it.rig.call(
        "session.sensor_status",
        session_id=it.id, sensor=f"br-sensor-{it.id}", status="DEGRADED", reason="gap",
    )  # fmt: skip
    assert said(it) == []


# --- what a notice may ask for ---------------------------------------------------------------------

EARLIER = dataclasses.replace(READING, earlier=1, earlier_open=1, earlier_policies=("allow",))
DOUBT = ContainmentCheck(Answer(UNVERIFIED, "earlier_policy_present"), STILL, EARLIER)
LOSS = ContainmentCheck(Answer(NOT_HELD, "isolation_policy_missing"), STILL, READING)
HOLDS = ContainmentCheck(Answer(HELD, "isolation_policy_in_place"), STILL, READING)
RAN = ContainmentCheck(HOLDS.isolation, Answer(NOT_HELD, "process_running"), READING)


def _told(it: Contain, notice: str) -> None:
    """Make ``it``, contained, tell ``notice``."""
    engine: Any = it.rig.sessions.engine(it.id)
    if notice in ("containment_lost", "containment_in_doubt"):
        look(it, LOSS if notice == "containment_lost" else DOUBT)
    elif notice == "release_ended":
        send(it.rig, it.id, ask(it.rig, it.id)["request"])
    elif notice == "sensor_left":
        engine.notify_sensor("br-sensor", "sensor_left_attached")
    elif notice == "detectors_failed":
        engine.notify_detectors("runner_error")
    elif notice == "repeat_cap_reached":
        engine.notify_repeat_cap(notice)
    elif notice == "doubts_not_told":
        engine._notify_silence("dc-1", frozenset({"isolation"}))
    elif notice == "proposal_not_run":
        engine.notify_not_run("pr-1", ("below_threshold",))
    elif notice == "target_changed":
        engine.notify_signature("pr-1", "target_uid_mismatch")
    elif notice == "signature_needed":
        engine.notify_signature("pr-1", "regrant_in_progress")


@pytest.mark.parametrize("after", ["holds", "loss", "doubt"])
@pytest.mark.parametrize("notice", sorted(notices.ABOUT))
def test_release_is_asked_for_only_after_a_release_that_was_not_whole(
    make: Make, notice: str, after: str
) -> None:
    """Whoever is contained can cause a loss or a doubt: to open its network and wake it is never
    the answer to one. And whatever is asked for, the pod is looked at first."""
    it = contained(make, releaser=Releaser(HALF))
    look(it, {"holds": HOLDS, "loss": RAN, "doubt": DOUBT}[after])
    _told(it, notice)
    assert notice in abouts(it)
    for told in said(it):
        allowed = told["about"] == "release_ended" and told["state"] != "released"
        assert ("release" in told["todo"]) is allowed, told
        assert "look_at_the_pod" not in told["todo"][1:], told


def test_no_end_of_an_action_asks_for_a_release() -> None:
    assert all("release" not in todo for todo in TODO.values())


def test_a_doubt_does_not_hide_a_loss(make: Make) -> None:
    it = contained(make)
    look(it, RAN)
    loss = said(it)[-1]
    assert loss["about"] == "containment_lost"
    look(it, dataclasses.replace(DOUBT, suspension=RAN.suspension))
    shown = it.status()["notice"]
    assert (shown["about"], shown["still_lost"]) == ("containment_in_doubt", loss)
    assert "still_lost" not in said(it)[-1]


def test_a_loss_that_was_released_is_not_shown_any_more(make: Make) -> None:
    it = contained(make)
    look(it, LOSS)
    send(it.rig, it.id, ask(it.rig, it.id)["request"])
    assert it.status()["notice"] == said(it)[-1]


def test_the_last_doubt_there_is_room_for_says_so(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(watch, "MAX_CHANGES", 4)
    it = contained(make)
    for _ in range(6):
        look(it, HOLDS)
        look(it, DOUBT)
    told = abouts(it)[2:]
    assert told.count("doubts_not_told") == 1 and told[-1] == "doubts_not_told"
    assert said(it)[-1]["todo"] == ["look_at_the_pod"]


def test_the_silence_is_said_again_for_the_containment_that_follows(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R1-m1: the room for changes is the session's, so the next containment has none."""
    monkeypatch.setattr(watch, "MAX_CHANGES", 2)
    it = contained(make)
    for _ in range(3):
        look(it, HOLDS)
        look(it, DOUBT)
    assert abouts(it).count("doubts_not_told") == 1
    it.rig.propose(it.id, 1)
    it.turn()
    second = it.decisions()[-1]["decision_id"]
    for _ in range(3):
        look(it, DOUBT)
    silences = [n for n in said(it) if n["about"] == "doubts_not_told"]
    assert len(silences) == 2 and silences[-1]["decision_id"] == second
    assert said(it)[-1] == silences[-1]


def test_with_no_room_left_a_loss_that_comes_back_stays_lost_and_is_told_once(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R1-m2: nothing else would bound what a suspect that flaps makes the engine write."""
    monkeypatch.setattr(watch, "MAX_CHANGES", 2)
    it = contained(make)
    for _ in range(3):
        look(it, HOLDS)
        look(it, DOUBT)
    for _ in range(3):
        look(it, LOSS)
        look(it, HOLDS)
    assert abouts(it).count("containment_lost") == 1
    assert [entry["status"] for entry in it.status()["containment"]] == ["lost"]


def test_the_last_notice_written_says_so(make: Make, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(notices, "MAX_NOTICES", 2)
    it = contained(make)
    look(it, LOSS)
    assert [notice.get("last_written") for notice in said(it)] == [None, True]
    assert "last_written" not in it.status()["notice"]


def test_detectors_that_fail_are_told_once_per_code(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    it = make()

    def broken(self: Any) -> None:
        raise RuntimeError(HOSTILE)

    monkeypatch.setattr(DetectorRunner, "_look", broken)
    for _ in range(3):
        it.turn()
    (notice,) = said(it)
    assert (notice["about"], notice["code"]) == ("detectors_failed", "runner_error")
    assert notice["todo"] == ["look_at_the_pod"]


def test_detectors_that_cannot_be_made_are_told(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError

    monkeypatch.setattr(detection, "DetectorRunner", broken)
    it = make()
    assert [(n["about"], n["code"]) for n in said(it)] == [("detectors_failed", "not_made")]


@pytest.mark.parametrize("reason", ["target_uid_mismatch", "target_not_found"])
def test_nobody_is_asked_to_sign_for_a_pod_that_is_not_there(
    make: Make, monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    it = make()
    it.detected()
    uid = None if reason == "target_not_found" else "0f6c2b1e-9999-4a2b-9c3d-0123456789ab"
    real = it.rig.resolver.current_uid
    monkeypatch.setattr(
        it.rig.resolver,
        "current_uid",
        lambda target: uid if it.hunt.session.mode.value == "enforce" else real(target),
    )
    it.promote()
    for _ in range(operator.MAX_AUTOMATIC_TRIES + 1):
        it.turn()
    (notice,) = said(it)
    assert (notice["about"], notice["reason"]) == ("target_changed", reason)
    assert notice["todo"] == ["look_at_the_pod", "hunt_again"]


def test_nor_once_the_actuator_found_another_pod(make: Make) -> None:
    it = make()
    (spy,) = [s for a, s in it.rig.spies.items() if a.value == "suspend"]
    spy._apply = lambda order: ActionResult(
        order.decision_id, ActionName.SUSPEND, False, "target_recreated"
    )
    it.rig.checker.held = False
    it.detected()
    it.promote()
    assert said(it)[-1]["todo"] == ["look_at_the_pod", "hunt_again"]


@pytest.mark.parametrize("released", [False, True])
def test_a_proposal_that_nothing_can_run_is_told_once(
    make: Make, monkeypatch: pytest.MonkeyPatch, released: bool
) -> None:
    """Neither the engine nor a signature runs it: after a release it asks for one all the same."""
    it = make()
    if released:
        it.detected()
        it.promote()
        send(it.rig, it.id, ask(it.rig, it.id)["request"])
    monkeypatch.setattr(engine, "_threshold", lambda policy, rung: 99)
    before = len(said(it))
    if released:
        it.destructive()
    else:
        it.detected()
        it.promote()
    for _ in range(3):
        it.turn()
    (notice,) = said(it)[before:]
    assert notice["about"] == "proposal_not_run"
    assert "below_threshold" in notice["reasons"]
    assert notice["todo"] == ["look_at_the_pod", "hunt_again"]


def test_without_the_contain_right_nobody_is_told_to_release_or_sign(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A grant that ended before the session did: a release needs it as much as a containment."""
    it = make(releaser=Releaser(HALF))
    it.detected()
    monkeypatch.setattr(it.rig.grants, "contain_answer", lambda session_id: "refused")
    policy_engine: Any = it.rig.sessions.engine(it.id)
    later = ["look_at_the_pod", "undo_by_the_runbook_when_the_incident_is_over"]
    assert policy_engine._todo(held=True) == later
    it.hunt.session._automatic_over = it.hunt.session.current_proposal.proposal_id  # type: ignore[union-attr]
    assert policy_engine._todo(held=False) == ["look_at_the_pod", "hunt_again"]


@pytest.mark.parametrize("thread", [False, True])
def test_a_signed_try_that_does_not_start_asks_for_another_signature(
    make: Make, monkeypatch: pytest.MonkeyPatch, thread: bool
) -> None:
    it = make()
    it.rig.checker.held = False
    it.detected()
    it.promote()
    end = "the thread does not start" if thread else "refused"
    before = len(said(it))
    with monkeypatch.context() as patched:
        ENDS[end][0](it, patched)
        _approve(it)
    (notice,) = said(it)[before:]
    reason = "thread_not_started" if thread else "regrant_in_progress"
    assert (notice["about"], notice["reason"]) == ("signature_needed", reason)


def test_an_end_says_that_a_replacement_is_not_covered(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    narrow = IsolationChoice(NARROW, None, "two_live_pods")
    fixed = property(lambda self: narrow, lambda self, value: None)
    it = make()
    it.detected()
    monkeypatch.setattr(PolicyEngine, "_fixed", fixed, raising=False)
    it.promote()
    assert said(it)[-1]["replacement_not_covered"] == "two_live_pods"


# --- each thing to do is done -----------------------------------------------------------------------

Ends = Callable[[Contain, pytest.MonkeyPatch], None]


def _no_right(it: Contain, patched: pytest.MonkeyPatch) -> None:
    it.detected()
    it.promote()


def _looked(check: ContainmentCheck) -> Ends:
    def ends(it: Contain, patched: pytest.MonkeyPatch) -> None:
        it.detected()
        it.promote()
        look(it, HOLDS)
        look(it, check)

    return ends


def _ended(name: str) -> Ends:
    def ends(it: Contain, patched: pytest.MonkeyPatch) -> None:
        it.detected()
        ENDS[name][0](it, patched)
        it.promote()
        for _ in range(operator.MAX_AUTOMATIC_TRIES + 1):
            it.turn()

    return ends


def _held(it: Contain, patched: pytest.MonkeyPatch) -> None:
    it.detected()
    it.promote()


def _ends_the_grant(it: Contain, stands: Any, name: str) -> None:
    """The contain grant reaches its end while ``stands.name`` answers, and stays ended."""
    real, grants = getattr(stands, name), cast("Any", it.rig.grants)

    def answer(asked: Any) -> Any:
        grants.contain_answer = lambda session_id: "refused"
        return real(asked)

    setattr(stands, name, answer)


def _held_and_the_grant_ended(it: Contain, patched: pytest.MonkeyPatch) -> None:
    _ends_the_grant(it, it.rig.checker, "check")
    _held(it, patched)


def _released_and_the_grant_ended(it: Contain, patched: pytest.MonkeyPatch) -> None:
    _ends_the_grant(it, it.rig.releaser, "release")
    _released(it, patched)


def _released(it: Contain, patched: pytest.MonkeyPatch) -> None:
    _held(it, patched)
    send(it.rig, it.id, ask(it.rig, it.id)["request"])


def _released_with_one_open(it: Contain, patched: pytest.MonkeyPatch) -> None:
    _released(it, patched)
    it.destructive()
    it.turn()  # contained again by a signature, and one more is waiting
    _approve(it)
    it.rig.propose(it.id, 1)
    it.turn()
    send(it.rig, it.id, ask(it.rig, it.id)["request"])


def _another_pod(it: Contain, patched: pytest.MonkeyPatch) -> None:
    it.detected()
    real = it.rig.resolver.current_uid
    patched.setattr(
        it.rig.resolver,
        "current_uid",
        lambda target: "other" if it.hunt.session.mode.value == "enforce" else real(target),
    )
    it.promote()
    for _ in range(operator.MAX_AUTOMATIC_TRIES + 1):
        it.turn()


def _below(it: Contain, patched: pytest.MonkeyPatch) -> None:
    patched.setattr(engine, "_threshold", lambda policy, rung: 99)
    _held(it, patched)


def _lost_with_one_open(it: Contain, patched: pytest.MonkeyPatch) -> None:
    """It is not told to sign: the engine runs that proposal by itself."""
    _looked(HOLDS)(it, patched)
    it.rig.propose(it.id, 2)
    look(it, RAN)


SITUATIONS: dict[str, tuple[Ends, dict[str, Any], list[str]]] = {
    **{name: (_ended(name), {}, TODO[name]) for name in ENDS},
    "it held": (_held, {}, ["release_when_the_incident_is_over"]),
    "no contain grant": (
        _no_right, {"granted": lambda action: (action != "grant_contain", "no")},
        ["look_at_the_pod", "hunt_again"],
    ),
    "it held, and the grant ended": (
        _held_and_the_grant_ended, {},
        ["look_at_the_pod", "undo_by_the_runbook_when_the_incident_is_over"],
    ),
    "released in part, and the grant ended": (
        _released_and_the_grant_ended, {"releaser": Releaser(HALF)},
        ["look_at_the_pod", "undo_by_the_runbook"],
    ),
    "a loss": (_looked(LOSS), {}, ["look_at_the_pod"]),
    "a loss with a proposal open": (_lost_with_one_open, {}, ["look_at_the_pod"]),
    "a doubt": (_looked(DOUBT), {}, ["look_at_the_pod", "look_at_the_earlier_policies"]),
    "released in part": (
        _released, {"releaser": Releaser(HALF, DONE)}, ["look_at_the_pod", "release"],
    ),
    "released": (_released, {}, []),
    "released with a proposal open": (
        _released_with_one_open, {}, ["look_at_the_pod", "sign_the_proposal"],
    ),
    "another pod": (_another_pod, {}, ["look_at_the_pod", "hunt_again"]),
    "below the threshold": (_below, {}, ["look_at_the_pod", "hunt_again"]),
}  # fmt: skip


def _sign(it: Contain) -> None:
    before = it.suspended
    answer = _approve(it)
    assert (answer["outcome"], answer["executing"]) == ("execute", True)
    assert it.suspended == before + 1
    assert said(it)[-1]["contained"] is True


def _release(it: Contain) -> None:
    send(it.rig, it.id, ask(it.rig, it.id)["request"])
    release = it.hunt.session.release
    assert release is not None and release["state"] == "released"


def _nothing_else_works(it: Contain) -> None:
    with pytest.raises(RequestRefused):
        _release(it)


def _abort(it: Contain) -> None:
    _nothing_else_works(it)
    it.rig.call("session.abort", session_id=it.id, actor="carol")
    assert it.hunt.session.state is State.CLOSED


def _close(it: Contain) -> None:
    closed = it.rig.call("session.close", session_id=it.id, actor="carol")
    assert [entry["status"] for entry in closed["containment"]] == ["verified"]


def _hunt_again(it: Contain) -> None:
    """No signature contains; another session on the pod of now, with its grant, does."""
    before = it.suspended
    _approve(it)
    assert it.suspended == before
    _another_hunt(it)


def _another_hunt(it: Contain) -> None:
    """On the pod that runs now, with a grant of its own: it contains."""
    it.rig.call("session.abort", session_id=it.id, actor="carol")
    assert it.hunt.session.state is State.CLOSED
    it.rig.granted = lambda action: (True, "revoked" if action == "revoke" else "granted")
    ends = time.monotonic() + 10  # of the first one's right, in the granter: no promotion till then
    while it.rig.grants.contain_live_in("agents", besides="") and time.monotonic() < ends:
        time.sleep(0.01)
    before, new = it.suspended, it.rig.start(mode="observe")
    it.rig.propose(new, 1)
    it.rig.promote(new)
    assert it.suspended == before + 1
    last = it.rig.events(new, "operator_notice")[-1]
    assert (last["about"], last["contained"]) == ("ended", True)


def _by_the_runbook(it: Contain) -> None:
    """Nothing in the session undoes it, and the runbook's words for it exist. The commands
    themselves run in ``test_runbook_kind.py``."""
    _nothing_else_works(it)
    (entry,) = it.status()["containment"]
    assert entry["decision_id"]
    runbook = Path("docs/runbooks/emergency-shutdown.md").read_text(encoding="utf-8")
    assert "## What stays in place" in runbook


DONE_BY: dict[str, Callable[[Contain], None]] = {
    "look_at_the_pod": lambda it: None,  # by hand
    "look_at_the_earlier_policies": lambda it: None,  # with the names that the notice gives
    "sign_the_proposal": _sign,
    "release": _release,
    "release_when_the_incident_is_over": _release,
    "abort_or_wait_for_the_deadline": _abort,
    "close": _close,
    "hunt_again": _hunt_again,
    "undo_by_the_runbook": _by_the_runbook,
    "undo_by_the_runbook_when_the_incident_is_over": _by_the_runbook,
}


@pytest.mark.parametrize("situation", SITUATIONS)
def test_what_a_notice_asks_for_can_be_done_and_works(
    make: Make, monkeypatch: pytest.MonkeyPatch, situation: str
) -> None:
    happens, options, expected = SITUATIONS[situation]
    it = make(**options)
    with monkeypatch.context() as patched:
        happens(it, patched)
        if situation in ("below the threshold", "another pod"):  # what makes it so goes on
            assert said(it)[-1]["todo"] == expected
            for step in expected:
                DONE_BY[step](it) if step != "hunt_again" else _approve(it)
            assert it.suspended == 0
    it.rig.checker.held = True
    last = said(it)[-1]
    assert last["todo"] == expected
    if "look_at_the_earlier_policies" in expected:
        assert last["earlier_policies"]
    if situation in ("below the threshold", "another pod"):
        _another_hunt(it)
        return
    for step in expected:
        DONE_BY[step](it)


def test_a_containment_whose_session_closed_goes_to_the_runbook(
    make: Make, caplog: pytest.LogCaptureFixture
) -> None:
    """The TTL ended, or somebody aborted, while it was verified. The evidence is closed: the log
    has the notice, and ``containment_active`` what is left."""
    it = make()
    real = it.rig.checker.check

    def aborting(question: Any) -> Any:
        answer = real(question)
        it.rig.sessions.abort(it.id, "alice")
        return answer

    it.rig.checker.check = aborting
    it.detected()
    with caplog.at_level(logging.WARNING):
        it.promote()
        logged()
    lines = [r.getMessage() for r in caplog.records if "operator notice" in r.getMessage()]
    last = json.loads(lines[-1].split("operator notice: ", 1)[1])
    assert (last["about"], last["todo"]) == (
        "ended",
        ["look_at_the_pod", "undo_by_the_runbook_when_the_incident_is_over"],
    )
    assert it.events("containment_active")[-1]["rungs"]


# --- a log that does not answer -------------------------------------------------------------------


@pytest.fixture
def stuck() -> Iterator[None]:
    """The engine's process, and the node stopped reading what its container writes."""
    go = threading.Event()
    with installed(lambda level, line: (go.wait(60), None)[1]):
        yield
        go.set()
        assert LINES.drain(10)


def _in_time(do: Callable[[], Any]) -> None:
    acting = threading.Thread(target=do, daemon=True)
    acting.start()
    acting.join(15)
    assert not acting.is_alive()


def _flood(it: Contain) -> None:
    """The suspect's: its sensor goes over its limits, and the session says so in the log."""
    for _ in range(5_000):
        said_of_it = it.hunt.say("exec", {"argv": ["true"], "pid": 9, "uid": 1})
        if said_of_it == "dropped_limit_exceeded":
            return
    raise AssertionError("no limit was reached")


def test_a_suspect_that_floods_its_sensor_is_contained_though_the_log_is_stuck(
    make: Make, stuck: None
) -> None:
    """N16-4: what the suspect makes the engine say is said with the session's lock held."""
    it = make()
    it.detected()
    _in_time(lambda: _flood(it))
    assert it.rig.events(it.id, "limit_exceeded", "sensors")
    _in_time(it.promote)
    assert it.suspended == 1
    assert it.hunt.session.state is State.OBSERVING
    _in_time(lambda: it.rig.call("session.close", session_id=it.id, actor="carol"))
    assert it.hunt.session.state is State.CLOSED


def test_a_log_that_never_answers_does_not_stop_a_containment(make: Make, stuck: None) -> None:
    it = make()
    it.detected()
    _in_time(it.promote)
    assert it.suspended == 1
    assert it.hunt.session.state is State.OBSERVING
    assert abouts(it) == ["authorized", "ended"]


def test_the_notice_of_the_cap_on_repeated_uses_does_not_hold_the_detectors(
    make: Make, stuck: None
) -> None:
    """It is told in the detectors' own turn, before they look: it waits for no log."""
    it = contained(make)
    reason = "repeat cap reached: 9 connections seen again wait for a later scan"
    it.hunt.say("sensor_status", {"sensor": "pod", "status": "AVAILABLE", "reason": reason})
    send(it.rig, it.id, ask(it.rig, it.id)["request"])
    _in_time(it.detected)  # the same turn tells and proposes
    assert "repeat_cap_reached" in abouts(it)
    assert it.hunt.session.state is State.PROPOSAL


def test_lines_that_do_not_fit_are_dropped_and_it_is_written(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate, written = threading.Event(), list[str]()

    def slow(level: int, line: str) -> None:
        gate.wait(30)
        written.append(line)

    lines = LogLines(1, slow)
    monkeypatch.setattr(policy_notices, "LINES", lines)
    it = make()
    policy_engine: Any = it.rig.sessions.engine(it.id)
    for n in range(4):
        policy_engine.notify_sensor(f"br-sensor-{n}", "sensor_left_attached")
    failed = it.events("operator_notice_failed")
    assert failed and {e["code"] for e in failed} == {"not_logged"}
    assert len(said(it)) == 4  # the evidence has them all
    gate.set()
    assert lines.drain(10)
    assert any("were dropped" in line for line in written)


# --- a notice that fails --------------------------------------------------------------------------


def test_a_notice_that_fails_leaves_the_containment_as_it_was(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError(HOSTILE)

    it = make()
    it.detected()
    monkeypatch.setattr(HuntSession, "engine_notice", broken)
    it.promote()
    assert it.suspended == 1
    assert it.hunt.session.state is State.OBSERVING
    assert [entry["status"] for entry in it.status()["containment"]] == ["verified"]
    assert [(e["about"], e["code"]) for e in it.events("operator_notice_failed")] == [
        ("authorized", "not_written"),
        ("ended", "not_written"),
    ]


def test_a_notice_whose_failure_cannot_be_written_either_stops_nothing(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError

    it = make()
    it.detected()
    monkeypatch.setattr(HuntSession, "engine_notice", broken)
    monkeypatch.setattr(HuntSession, "engine_notice_failed", broken)
    it.promote()
    look(it, ContainmentCheck(Answer(NOT_HELD, "isolation_policy_missing"), STILL, READING))
    assert [entry["status"] for entry in it.status()["containment"]] == ["lost"]
    assert it.suspended == 1


def test_an_outside_channel_that_fails_is_written(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``Operations(notice=...)``, where TASK-032 sends it outside."""

    def broken(*args: Any) -> None:
        raise OSError

    it = make()
    it.detected()
    monkeypatch.setattr(it.rig.operations, "_notice", broken)
    it.promote()
    assert abouts(it) == ["authorized", "ended"]
    assert [(e["about"], e["code"]) for e in it.events("operator_notice_failed")] == [
        ("authorized", "channel_failed"),
        ("ended", "channel_failed"),
    ]
    assert it.suspended == 1


def test_past_the_cap_the_status_still_tells_the_last_one(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(notices, "MAX_NOTICES", 2)
    it = contained(make)
    look(it, ContainmentCheck(Answer(NOT_HELD, "isolation_policy_missing"), STILL, READING))
    assert abouts(it) == ["authorized", "ended"]
    assert it.status()["notice"]["about"] == "containment_lost"


def test_only_the_bound_engine_writes_a_notice(make: Make) -> None:
    it = make()
    with pytest.raises(Exception, match="bound policy engine"):
        it.hunt.session.engine_notice(None, "ended", {}, [], actor="x")  # type: ignore[arg-type]
    for type in notices.NOTICE_TYPES:
        with pytest.raises(ValueError):
            it.hunt.session.record("session", type, {})


@pytest.mark.parametrize(
    "about, says, todo",
    [("other", {}, []), ("ended", {}, ["run this"]), ("ended", {"x": object()}, [])],
)
def test_a_malformed_notice_is_refused_before_anything_is_written(
    make: Make, about: str, says: Any, todo: Any
) -> None:
    it = make()
    engine: Any = it.rig.sessions.engine(it.id)
    with pytest.raises((ValueError, TypeError)):
        it.hunt.session.engine_notice(engine._binding, about, says, todo, actor="x")
    assert it.hunt.session.state is not State.CLOSED


# --- whoever signs sees it ------------------------------------------------------------------------


def test_who_signs_sees_what_was_lost_and_the_last_notice(make: Make) -> None:
    it = contained(make)
    it.destructive()
    look(it, ContainmentCheck(Answer(NOT_HELD, "isolation_policy_missing"), STILL, READING))
    answer = ask(it.rig, it.id)
    assert answer["notice"]["about"] == "containment_lost"
    assert [entry["status"] for entry in answer["containment"]] == ["lost"]
    assert "containment_lost" not in json.dumps(json.loads(answer["request"]))


def test_the_engine_tells_nothing_for_a_decision_it_refuses(make: Make) -> None:
    it = make()
    it.detected()
    engine = it.rig.sessions.engine(it.id)
    assert isinstance(engine, PolicyEngine)
    with pytest.raises(RequestRefused):
        it.rig.call(
            "proposals.submit_approval",
            session_id=it.id, proposal_id="pr-9", request="{}", signatures=["x"],
        )  # fmt: skip
    assert said(it) == []
