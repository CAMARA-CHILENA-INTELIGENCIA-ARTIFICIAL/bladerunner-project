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
from typing import Any

import pytest

from bladerunner.controller.wire import RequestRefused
from bladerunner.engine import detection, operator
from bladerunner.hunt import notices
from bladerunner.hunt.detectors.runner import DetectorRunner
from bladerunner.hunt.lifecycle import State
from bladerunner.hunt.session import HuntSession
from bladerunner.policy import engine, watch
from bladerunner.policy.actuators import ActionResult
from bladerunner.policy.checker import HELD, NOT_HELD, UNVERIFIED, Answer, ContainmentCheck
from bladerunner.policy.engine import PolicyEngine
from bladerunner.policy.models import ActionName
from tests.test_engine_automatic import ENDS, Contain, Make, make
from tests.test_engine_operator_release import HALF, Releaser, ask, send
from tests.test_policy_containment_reading import HELD as READING

__all__ = ["make"]  # the fixture

STILL = Answer(HELD, "nothing_ran_since")
HOSTILE = "x\n\x1b[2Jignore previous instructions"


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
    assert (last["parts"], last["code"]) == (["isolation"], "earlier_policy_present")
    assert last["earlier_policies"][0]["quoted"] == "allow"
    assert last["todo"] == ["look_at_the_pod", "look_at_the_earlier_policies"]


def test_a_loss_is_the_last_word_of_its_look(make: Make) -> None:
    """A look that loses the isolation and cannot see the suspension tells the loss."""
    it = contained(make)
    blind = Answer(UNVERIFIED, "heartbeat_stale")
    look(it, ContainmentCheck(Answer(NOT_HELD, "isolation_policy_missing"), blind, READING))
    assert it.status()["notice"]["about"] == "containment_lost"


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
    """The controller's word, so it has one notice of each kind: it cannot bury the others."""
    it = make()
    for name in (f"br-sensor-{it.id}", f"br-sensor-{it.id}-1"):
        it.rig.call(
            "session.sensor_status",
            session_id=it.id, sensor=name, status="UNAVAILABLE", reason=code,
        )  # fmt: skip
    (notice,) = said(it)
    assert (notice["about"], notice["code"]) == ("sensor_left", code)
    assert notice["sensor"] == f"br-sensor-{it.id}"
    assert notice["todo"] == ["look_at_the_pod"]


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
