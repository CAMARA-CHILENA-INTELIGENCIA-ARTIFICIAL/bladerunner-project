# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The two answers of ADR-016 item 7: the isolation's, from the granter's reading, and the
suspension's, from that reading and the sensor's stored heartbeats. Whatever is missing, late or
partial is ``unverified``, never held and never "clean"; each rule has the case that breaks it."""

from __future__ import annotations

import dataclasses
import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Any

import pytest

from bladerunner.hunt.clock import ManualClock, SystemClock
from bladerunner.hunt.heartbeats import MAX_BEATS, Beat, add_beat, read_beat
from bladerunner.k8s import sensor_stream
from bladerunner.k8s.granter import Granter
from bladerunner.policy import checker
from bladerunner.policy.capability import OrderIsolation
from bladerunner.policy.checker import (
    HELD,
    NOT_HELD,
    UNVERIFIED,
    Answer,
    Baseline,
    ContainmentQuestion,
    GranterChecker,
    judge_isolation,
    judge_suspension,
)
from bladerunner.policy.containment import Reading
from tests import test_k8s_containment_read as K
from tests.k8s_fakes import SpyClient
from tests.test_policy_containment_reading import HELD as IN_PLACE_READING
from tests.test_policy_engine import START, TARGET

SENSOR = "br-sensor-hs-0123456789abcdef"
NOW = START.timestamp()
STOP = NOW - 100  # when the stopper ended, in whole seconds
MONO = 1000.0
READING = dataclasses.replace(IN_PLACE_READING, stopper_finished=int(STOP))


def reading(**changes: Any) -> Reading:
    return dataclasses.replace(READING, **changes)


def beat(at: float, **changes: Any) -> Beat:
    """A heartbeat whose scan began ``at`` seconds after the stop (now is 100), on a pod that is
    still since two seconds after it."""
    fields: dict[str, Any] = {
        "sensor": SENSOR,
        "stored_mono": MONO - 100 + at,
        "accepted_at": STOP + at,
        "readable": True,
        "scan_start": STOP + at,
        "complete": True,
        "not_stopped": 0,
        "still_since": STOP + 2,
        "still_breaks": 0,
        "still_problem": None,
    }
    return Beat(**{**fields, **changes})


def running(at: float, **changes: Any) -> Beat:
    fields = {"not_stopped": 3, "still_since": None, "still_problem": "not_stopped"}
    return beat(at, **{**fields, **changes})


def partial(at: float, **changes: Any) -> Beat:
    return beat(at, **{"complete": False, "not_stopped": None, "still_since": None, **changes})


STILL = (running(-20), beat(2), beat(32), beat(62), beat(92))


def suspension(
    beats: tuple[Beat, ...] = STILL, baseline: Baseline | None = None, **changes: Any
) -> tuple[str, str]:
    answer, _ = judge_suspension(reading(**changes), beats, START, MONO, baseline)
    return answer.state, answer.code


# --- the isolation ------------------------------------------------------------------------------


def test_an_isolation_holds_with_its_target_its_label_and_its_policy() -> None:
    assert judge_isolation(READING, "read") == Answer(HELD, "isolation_policy_in_place")


@pytest.mark.parametrize("code", ["no_answer", "api_error_403", "list_too_long"])
def test_without_the_granters_reading_the_isolation_is_unverified(code: str) -> None:
    assert judge_isolation(None, code) == Answer(UNVERIFIED, code)


@pytest.mark.parametrize("target", ["ended", "not_running", "recreated", "gone"])
@pytest.mark.parametrize(
    ("others", "others_open", "code"),
    [
        (0, 0, "target_lost"),
        (1, 0, "pod_replaced_isolated"),
        (2, 1, "pod_replaced_not_isolated"),
    ],
)
def test_a_target_that_does_not_run_is_never_held(
    target: str, others: int, others_open: int, code: str
) -> None:
    """With its label and its policy in place: an evicted pod keeps its uid."""
    names = ("a", "b")[:others]
    found = reading(target=target, others=others, others_open=others_open, other_pods=names)
    assert judge_isolation(found, "read") == Answer(NOT_HELD, code)


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"labelled": False}, "quarantine_label_missing"),
        ({"policy": "missing"}, "isolation_policy_missing"),
        ({"policy": "differs"}, "isolation_policy_differs"),
    ],
)
def test_without_its_label_or_its_policy_an_isolation_does_not_hold(
    change: dict[str, Any], code: str
) -> None:
    assert judge_isolation(reading(**change), "read") == Answer(NOT_HELD, code)


NAMES = {"others": 1, "other_pods": ("a",)}


@pytest.mark.parametrize("change", [{}, NAMES, {**NAMES, "others_open": 1}])
def test_a_live_target_is_judged_also_when_the_other_pods_are_unknown(
    change: dict[str, Any],
) -> None:
    """Lb11 security I2: whoever deletes the ReplicaSet does not blind the engine."""
    found = reading(others_known=False, **change)
    assert judge_isolation(found, "read").state == HELD
    missing = reading(others_known=False, policy="missing", **change)
    assert judge_isolation(missing, "read").code == "isolation_policy_missing"


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({}, "target_lost"),
        (NAMES, "target_lost"),  # one is covered, and nobody knows of the rest
        ({**NAMES, "others_open": 1}, "pod_replaced_not_isolated"),
    ],
)
def test_a_target_that_is_gone_is_lost_also_when_the_other_pods_are_unknown(
    change: dict[str, Any], code: str
) -> None:
    found = reading(target="gone", others_known=False, **change)
    assert judge_isolation(found, "read") == Answer(NOT_HELD, code)


EARLIER = {"earlier": 1, "earlier_policies": ("first",)}


def test_an_earlier_policy_that_may_allow_traffic_leaves_the_isolation_unverified() -> None:
    """ADR-016, amendment of 2026-12-19: 72 connections left a pod whose isolation was held."""
    assert judge_isolation(reading(**EARLIER), "read").state == HELD  # it only denies
    opens = reading(**EARLIER, earlier_open=1)
    assert judge_isolation(opens, "read") == Answer(UNVERIFIED, "earlier_policy_present")
    assert judge_isolation(reading(earlier_known=False), "read") == Answer(
        UNVERIFIED, "earlier_policies_unread"
    )


def test_an_earlier_policy_does_not_hide_a_loss() -> None:
    for change in ({"policy": "missing"}, {"labelled": False}, {"target": "gone"}):
        found = reading(**EARLIER, earlier_open=1, **change)
        assert judge_isolation(found, "read").state == NOT_HELD


# --- the suspension: held -------------------------------------------------------------------------


def test_a_suspension_holds_with_two_whole_scans_after_the_stop_and_nothing_run() -> None:
    answer, baseline = judge_suspension(READING, STILL, START, MONO)
    assert answer == Answer(HELD, "nothing_ran_since")
    assert baseline == Baseline(SENSOR, STOP + 2, 0)


def test_a_stillness_from_before_the_stoppers_end_holds_if_the_counter_did_not_change() -> None:
    """The stopper stops everything, the sensor sees it still, and only then the stopper exits."""
    early = beat(-0.5, still_since=STOP - 0.5, still_breaks=2)
    later = [beat(at, still_since=STOP - 0.5, still_breaks=2) for at in (32, 62, 92)]
    assert suspension((running(-20, still_breaks=1), early, *later)) == (HELD, "nothing_ran_since")


def test_a_stillness_from_before_the_stoppers_end_is_unverified_if_the_counter_changed() -> None:
    """Something ran since, and a wall clock set back hid it: the same start, another count."""
    early = beat(-0.5, still_since=STOP - 0.5, still_breaks=1)
    later = [beat(at, still_since=STOP - 0.5, still_breaks=2) for at in (32, 62, 92)]
    assert suspension((early, *later)) == (UNVERIFIED, "baseline_unknown")


def test_a_stillness_from_before_the_stop_with_no_heartbeat_of_it_is_unverified() -> None:
    later = [beat(at, still_since=STOP - 0.5) for at in (32, 62, 92)]
    assert suspension((running(-20), *later)) == (UNVERIFIED, "baseline_unknown")


def test_one_scan_stored_twice_is_one_scan() -> None:
    """Lb11 review I-1: the engine stored it, its answer was lost and the reader sent it again."""
    again = beat(92, stored_mono=MONO - 7)
    assert suspension((running(-20), beat(92), again)) == (UNVERIFIED, "one_heartbeat_only")
    assert suspension((running(-20), beat(62), beat(92), again))[0] == HELD


def test_a_break_counted_around_the_stops_second_is_never_held() -> None:
    """Lb11 review I-2: still at 0.5 s with no break, still at 2.5 s with one. The stopper's end is
    a whole second, so nobody can say the break came before it."""
    later = [beat(at, still_since=STOP + 2.5, still_breaks=1) for at in (2.5, 32, 62, 92)]
    quiet = beat(0.5, still_since=STOP + 0.5)
    assert suspension((running(-20), quiet, *later)) == (UNVERIFIED, "break_order_unknown")
    # Nor when the heartbeat of that second was lost: the last one before it says less breaks.
    assert suspension((running(-20), *later)) == (UNVERIFIED, "break_order_unknown")


def test_a_second_stop_of_a_still_pod_holds_if_its_own_break_was_seen_before() -> None:
    """The second stopper itself ends the first stillness: the sensor says so while it runs."""
    later = [beat(at, still_since=STOP + 2.5, still_breaks=1) for at in (2.5, 32, 62, 92)]
    first = beat(-20, still_since=STOP - 60)
    assert suspension((first, running(-0.5, still_breaks=1), *later)) == (
        HELD,
        "nothing_ran_since",
    )


def test_a_later_stillness_than_the_baselines_is_not_the_same_one() -> None:
    """The counter is the same and the start is not: another sensor process under the name."""
    baseline = Baseline(SENSOR, STOP - 0.5, 0)
    assert suspension(STILL, baseline) == (UNVERIFIED, "baseline_unknown")


# --- the suspension: something ran ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("late", "code"),
    [
        (running(92), "ran_not_stopped"),
        (running(92, not_stopped=0, still_problem="cpu_time"), "ran_cpu_time"),
        (running(92, not_stopped=0, still_problem="traced"), "ran_traced"),
        (beat(92, still_since=STOP + 70, still_breaks=1), "ran_and_stopped_again"),
        (partial(92, still_breaks=1), "ran_and_stopped_again"),
    ],
)
def test_what_ran_after_the_stop_is_lost_not_unverified(late: Beat, code: str) -> None:
    assert suspension((running(-20), beat(2), beat(32), beat(62), late)) == (NOT_HELD, code)


def test_what_ran_and_stopped_before_the_last_heartbeat_is_still_lost() -> None:
    beats = (running(-20), beat(2), running(40, still_breaks=1), beat(70, still_breaks=1))
    assert suspension((*beats, beat(92, still_breaks=1))) == (NOT_HELD, "ran_not_stopped")


def test_a_loss_is_told_also_when_the_sensor_is_gone() -> None:
    assert suspension((beat(2), running(40)), sensor=None) == (NOT_HELD, "ran_not_stopped")


def test_what_ran_before_the_stopper_ended_is_not_a_loss() -> None:
    assert suspension((running(-60), running(0.5), *STILL[1:]))[0] == HELD


def test_verify_detects_a_restart() -> None:
    """The plan's name. The restarted container never saw the stop."""
    assert suspension(restarted=True) == (NOT_HELD, "container_restarted")
    assert suspension(restart_unknown=True) == (UNVERIFIED, "container_start_unknown")


WATCHED = Baseline(SENSOR, STOP + 2, 0)
WOKE = (*STILL[:4], running(92, still_breaks=1))


@pytest.mark.parametrize(
    "change",
    [
        {"target": "ended"},
        {"stopper": "live", "stopper_exit": None, "stopper_finished": None},
        {"stopper_exit": 10},
        {"stopper_finished": None},
        {"resumed": True},
        {"sensor": None},
    ],
)
def test_what_ran_since_a_stop_that_held_is_lost_whatever_else_is_missing(
    change: dict[str, Any],
) -> None:
    """Lb11 review I-5: the baseline is enough, with no word of the granter or of the stopper."""
    assert suspension(WOKE, WATCHED, **change) == (NOT_HELD, "ran_not_stopped")
    answer, _ = judge_suspension(None, WOKE, START, MONO, WATCHED)
    assert answer == Answer(NOT_HELD, "ran_not_stopped")
    still, _ = judge_suspension(None, STILL, START, MONO, WATCHED)
    assert still == Answer(UNVERIFIED, "not_checked")


def test_what_ran_before_the_baseline_is_not_a_loss_of_it() -> None:
    assert suspension((running(-20), running(1), *STILL[1:]), WATCHED)[0] == HELD


# --- the suspension: unverified -------------------------------------------------------------------

NO_RESULT = {"stopper_exit": None, "stopper_finished": None}


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"target": "ended"}, "target_not_running"),
        ({"shared": False}, "process_namespace_not_shared"),
        ({"stopper": "none", **NO_RESULT}, "stopper_not_found"),
        ({"stopper": "live", **NO_RESULT}, "stopper_still_running"),
        ({"stopper_exit": 8}, "stopper_did_not_stop"),
        ({"stopper_exit": None}, "stopper_did_not_stop"),
        ({"stopper_finished": None}, "stopper_undated"),
        ({"resumed": True}, "resumed_since"),
        ({"sensor": None}, "no_sensor_running"),
        ({"sensor": SENSOR + "-1"}, "no_heartbeat"),  # another sensor's heartbeats
        ({"hpa_pin": "open"}, "scale_not_pinned"),
        ({"hpa_pin": "unread"}, "scale_pin_unread"),
    ],
)
def test_a_reading_that_lacks_a_fact_is_unverified(change: dict[str, Any], code: str) -> None:
    assert suspension(**change) == (UNVERIFIED, code)


def test_without_a_reading_the_suspension_is_unverified() -> None:
    answer, baseline = judge_suspension(None, STILL, START, MONO)
    assert (answer.state, baseline) == (UNVERIFIED, None)


@pytest.mark.parametrize(
    ("beats", "code"),
    [
        ((), "no_heartbeat"),
        ((running(-20), beat(92)), "one_heartbeat_only"),
        ((running(-20), partial(32), beat(62), partial(70), beat(92, still_since=STOP + 80)),)
        + ("one_heartbeat_only",),
        (STILL[1:], "sensor_started_after_the_stop"),
        ((*STILL[:4], partial(92)), "scan_partial"),
        ((*STILL[:4], beat(92, readable=False)), "heartbeat_unreadable"),
        ((*STILL[:4], beat(92, accepted_at=None)), "heartbeat_unreadable"),
    ],
)
def test_missing_or_partial_heartbeats_are_unverified(beats: tuple[Beat, ...], code: str) -> None:
    assert suspension(beats) == (UNVERIFIED, code)


def test_a_scan_of_the_second_of_the_stop_is_before_it() -> None:
    """The kubelet's times are whole seconds rounded down: less than a second after one is not
    after the stop."""
    beats = (running(80), beat(90.9, still_since=STOP + 90.9))
    assert suspension(beats, stopper_finished=int(STOP) + 90) == (
        UNVERIFIED,
        "no_scan_since_the_stop",
    )


@pytest.mark.parametrize(
    "old",
    [{"stored_mono": MONO - 91}, {"accepted_at": NOW - 91}, {"scan_start": NOW - 91}],
)
def test_the_last_heartbeat_must_be_recent_by_every_clock(old: dict[str, Any]) -> None:
    """Judged from what was stored; nobody needs to have declared it missing."""
    assert suspension((*STILL[:4], beat(92, **old))) == (UNVERIFIED, "heartbeat_stale")


@pytest.mark.parametrize("field", ["accepted_at", "scan_start"])
def test_a_heartbeat_from_the_future_is_unverified(field: str) -> None:
    ahead = beat(92, **{field: NOW + 6})
    assert suspension((*STILL[:4], ahead)) == (UNVERIFIED, "heartbeat_from_the_future")


def test_the_freshness_limit_is_the_sensor_streams() -> None:
    assert checker.BEAT_FRESH_S == sensor_stream.HEARTBEAT_TIMEOUT_S


# --- a check that goes on from one that held ------------------------------------------------------


def test_a_later_check_goes_on_from_the_baseline_that_held() -> None:
    baseline = Baseline(SENSOR, STOP - 0.5, 2)
    beats = tuple(beat(at, still_since=STOP - 0.5, still_breaks=2) for at in (62, 92))
    assert suspension(beats, baseline) == (HELD, "nothing_ran_since")
    grown = (beats[0], partial(92, still_breaks=3))
    assert suspension(grown, baseline) == (NOT_HELD, "ran_and_stopped_again")
    forgotten = tuple(dataclasses.replace(b, still_breaks=3) for b in beats)
    assert suspension(forgotten, baseline) == (NOT_HELD, "ran_and_stopped_again")


def test_a_new_sensor_after_one_that_held_does_not_hold_by_itself() -> None:
    """Nobody watched between the two: its own count starts again at zero."""
    new = SENSOR + "-1"
    beats = (*STILL[:3], beat(62, sensor=new), beat(92, sensor=new))
    baseline = Baseline(SENSOR, STOP + 2, 0)
    assert suspension(beats, baseline, sensor=new) == (UNVERIFIED, "sensor_changed")
    woke = (*beats, running(95, sensor=new))
    assert suspension(woke, baseline, sensor=new) == (NOT_HELD, "ran_not_stopped")


# --- the heartbeat as it was stored ---------------------------------------------------------------

FIELDS: dict[str, Any] = {
    "poll_s": 2.0,
    "scan_start": 5.5,
    "complete": True,
    "partial": None,
    "not_stopped": 0,
    "stopped": 4,
    "still_since": 5.5,
    "still_breaks": 1,
    "still_break": "cpu_time",
    "still_break_at": 3.0,
    "still_problem": None,
}
ACCEPTED = {"accepted_at": START.isoformat(), "sensor": SENSOR}


def test_a_stored_heartbeat_is_read() -> None:
    assert read_beat({"fields": FIELDS}, ACCEPTED, 7.0) == Beat(
        SENSOR, 7.0, NOW, True, 5.5, True, 0, 5.5, 1, None
    )


@pytest.mark.parametrize(
    "change",
    [
        {"scan_start": None},
        {"scan_start": "5.5"},
        {"scan_start": float("nan")},
        {"complete": None},
        {"not_stopped": None},
        {"not_stopped": True},
        {"not_stopped": -1},
        {"still_breaks": None},
        {"still_since": "5.5"},
        {"still_since": None},  # still or not: a whole scan says one of them
        {"still_problem": "cpu_time"},
        {"complete": False},  # with a count
        {"not_stopped": 5},  # still, with processes that are not stopped
    ],
)
def test_a_heartbeat_of_another_shape_is_not_readable(change: dict[str, Any]) -> None:
    found = read_beat({"fields": {**FIELDS, **change}}, ACCEPTED, 7.0)
    assert found.readable is False
    assert suspension((*STILL, found)) == (UNVERIFIED, "heartbeat_unreadable")


@pytest.mark.parametrize("stored", [None, {}, {"fields": None}, "x"])
def test_a_heartbeat_with_no_fields_is_not_readable(stored: Any) -> None:
    assert read_beat(stored, {}, 7.0).readable is False


def test_the_heartbeats_kept_are_bounded() -> None:
    beats: tuple[Beat, ...] = ()
    for at in range(MAX_BEATS + 5):
        beats = add_beat(beats, beat(at))
    assert len(beats) == MAX_BEATS and beats[-1] == beat(MAX_BEATS + 4)


# --- the checker ----------------------------------------------------------------------------------


class Reader:
    """The granter: one answer per reading, the last one repeated."""

    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.asked: list[Any] = []

    def read_containment(
        self, session_id: str, target: Any, isolation: Any, *, wait_s: float
    ) -> Any:
        self.asked.append((session_id, target, isolation, wait_s))
        found = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        return (None, found) if isinstance(found, str) else (found, "read")


class CheckRig:
    """A checker whose waits move the clock, with the heartbeats that have arrived by then."""

    def __init__(self, *answers: Any, beats: tuple[Beat, ...] = STILL, **question: Any) -> None:
        self.clock = ManualClock(START, MONO)
        self.reader = Reader(*(answers or (READING,)))
        self.beats = beats
        self.slept = 0.0
        self.checker = GranterChecker(self.reader, self.clock, sleep=self._sleep)
        fields: dict[str, Any] = {
            "session_id": "hs-0123456789abcdef",
            "decision_id": "dc-1",
            "target": TARGET,
            "isolation": OrderIsolation("narrow"),
            "suspension": True,
            "beats": self.arrived,
        }
        self.question = ContainmentQuestion(**{**fields, **question})

    def arrived(self) -> tuple[Beat, ...]:
        return tuple(b for b in self.beats if b.scan_start <= NOW + self.slept)

    def _sleep(self, seconds: float) -> None:
        self.slept += seconds
        self.clock.advance(timedelta(seconds=seconds))

    def check(self) -> Any:
        return self.checker.check(self.question)


def test_a_rung_1_is_held_by_both_sources() -> None:
    rig = CheckRig()
    found = rig.check()
    assert (found.isolation.state, found.suspension.state, rig.slept) == (HELD, HELD, 0)
    ((session_id, target, isolation, wait_s),) = rig.reader.asked
    assert (session_id, target.uid) == ("hs-0123456789abcdef", TARGET.uid)
    assert isolation == OrderIsolation("narrow") and 0 < wait_s <= 5


def test_verify_reports_unverified_when_one_source_is_missing() -> None:
    """The plan's name: without the granter neither answer is known; without the sensor, only the
    isolation is."""
    blind = CheckRig("no_answer").check()
    assert blind.isolation == Answer(UNVERIFIED, "no_answer")
    assert blind.suspension.state == UNVERIFIED
    deaf = CheckRig(beats=()).check()
    assert (deaf.isolation.state, deaf.suspension) == (HELD, Answer(UNVERIFIED, "no_heartbeat"))


def test_verify_reports_pod_replaced_on_another_uid() -> None:
    """The plan's name."""
    again = reading(target="recreated", labelled=False, others=1, other_pods=("a",))
    found = CheckRig(again).check()
    assert found.isolation == Answer(NOT_HELD, "pod_replaced_isolated")
    assert found.suspension.state == UNVERIFIED


def test_the_checker_waits_for_the_second_heartbeat_and_reads_again() -> None:
    since = {"still_since": STOP + 101}
    beats = (running(90), beat(101, **since), beat(131, **since), beat(161, **since))
    rig = CheckRig(reading(stopper_finished=int(STOP) + 95), beats=beats)
    assert rig.check().suspension == Answer(HELD, "nothing_ran_since")
    assert 30 <= rig.slept <= 34
    assert len(rig.reader.asked) > 10  # the answer is of its last reading, not of its first


def test_the_wait_ends_and_what_is_unknown_is_unverified() -> None:
    rig = CheckRig(beats=(running(-20), beat(95)))
    assert rig.check().suspension.state == UNVERIFIED
    assert checker.SUSPENSION_WAIT_S <= rig.slept <= checker.SUSPENSION_WAIT_S + 2


def test_a_granter_that_comes_back_is_heard_and_one_that_does_not_is_unverified() -> None:
    assert CheckRig("no_answer", "no_answer", READING).check().isolation.state == HELD
    rig = CheckRig("no_answer")
    assert rig.check().isolation.state == UNVERIFIED
    assert rig.slept <= checker.SUSPENSION_WAIT_S + 2


def test_one_reading_that_fails_after_a_good_while_does_not_end_the_check() -> None:
    """Lb11 review I-6: twelve good readings, a 429, and good ones again."""
    since = {"still_since": STOP + 101}
    beats = (running(90), beat(101, **since), beat(131, **since), beat(161, **since))
    good = reading(stopper_finished=int(STOP) + 95)
    for failed in (1, 14):  # 14 of them are 28 s, more than the isolation's own 20 s
        rig = CheckRig(*[good] * 12, *["api_error_429"] * failed, good, beats=beats)
        found = rig.check()
        assert (found.isolation.state, found.suspension.state) == (HELD, HELD), failed


def test_an_earlier_policy_is_answered_at_once() -> None:
    rig = CheckRig(reading(**EARLIER, earlier_open=1))
    assert rig.check().isolation.code == "earlier_policy_present"
    assert rig.slept == 0


def test_a_replacement_has_its_own_wait_from_when_the_target_went() -> None:
    gone, there = reading(target="ended"), reading(target="ended", **NAMES)
    beats = (running(-20), beat(95))
    rig = CheckRig(*[READING] * 12, *[gone] * 3, there, beats=beats)
    assert rig.check().isolation.code == "pod_replaced_isolated"


def test_a_replacement_is_given_the_time_to_appear() -> None:
    gone = reading(target="ended")
    there = reading(target="ended", others=1, other_pods=("a",))
    assert CheckRig(gone, gone, there).check().isolation.code == "pod_replaced_isolated"
    assert CheckRig(gone).check().isolation.code == "target_lost"


@pytest.mark.parametrize(
    "found", [reading(policy="missing"), reading(sensor=None), reading(restarted=True)]
)
def test_what_no_wait_can_change_is_answered_at_once(found: Reading) -> None:
    rig = CheckRig(found)
    rig.check()
    assert rig.slept == 0


def test_a_session_that_closes_ends_the_wait() -> None:
    rig = CheckRig(beats=(), stopped=lambda: True)
    assert rig.check().suspension.state == UNVERIFIED
    assert rig.slept == 0


def test_an_action_that_does_not_isolate_has_no_check() -> None:
    rig = CheckRig(isolation=None, suspension=False)
    assert rig.check().isolation == Answer(UNVERIFIED, "no_check_for_this_action")
    assert rig.reader.asked == []


def test_an_isolation_alone_never_asks_the_sensor() -> None:
    def never() -> Any:
        raise AssertionError("asked")

    found = CheckRig(suspension=False, beats=never).check()
    assert (found.isolation.state, found.suspension) == (HELD, None)


@pytest.mark.parametrize(("state", "code"), [("ok", "read"), (HELD, "Not a code"), (HELD, "")])
def test_an_answer_of_another_shape_is_refused(state: str, code: str) -> None:
    with pytest.raises(ValueError):
        Answer(state, code)


def test_a_reader_without_its_method_is_refused() -> None:
    with pytest.raises(TypeError):
        GranterChecker(object(), ManualClock(START, MONO))  # type: ignore[arg-type]


def test_a_replacement_wait_starts_again_if_the_target_was_back_meanwhile() -> None:
    gone, there = reading(target="ended"), reading(target="ended", **NAMES)
    beats = (running(-20), beat(95))  # one is missing: the check goes on
    rig = CheckRig(*[gone] * 8, *[READING] * 3, *[gone] * 5, there, beats=beats)
    assert rig.check().isolation.code == "pod_replaced_isolated"


def test_a_start_nobody_knows_is_waited_for_a_while_and_not_the_whole_time() -> None:
    """Lb11 N-4: a container between two runs may still say that it restarted; a time that is
    the same second never changes."""
    unknown = reading(restart_unknown=True)
    rig = CheckRig(unknown)
    assert rig.check().suspension == Answer(UNVERIFIED, "container_start_unknown")
    assert checker.REPLACEMENT_WAIT_S <= rig.slept <= checker.REPLACEMENT_WAIT_S + 2
    rig = CheckRig(unknown, unknown, reading(restarted=True))
    assert rig.check().suspension == Answer(NOT_HELD, "container_restarted")


def test_each_thing_waited_for_has_its_own_time() -> None:
    """Lb11 N-6: 16 s for a start nobody knows take nothing from the pod that replaces the target,
    nor the other way round."""
    unknown = reading(restart_unknown=True)
    gone, there = reading(target="ended"), reading(target="ended", **NAMES)
    rig = CheckRig(*[unknown] * 8, *[gone] * 8, there)
    assert rig.check().isolation == Answer(NOT_HELD, "pod_replaced_isolated")
    rig = CheckRig(*[gone] * 8, *[unknown] * 8, reading(restarted=True))
    assert rig.check().suspension == Answer(NOT_HELD, "container_restarted")


# --- a look that finds the granter's readings taken (Lb11 N-1) ------------------------------------


def test_a_look_waits_its_turn_to_read_and_no_longer_than_its_bound() -> None:
    rig = CheckRig("readings_busy", "readings_busy", READING)
    assert rig.checker.look(rig.question).isolation.state == HELD
    assert len(rig.reader.asked) == 3
    rig = CheckRig("readings_busy")
    assert rig.checker.look(rig.question).isolation == Answer(UNVERIFIED, "readings_busy")
    assert checker.READING_TURN_S <= rig.slept <= checker.READING_TURN_S + 1


def test_a_look_waits_for_two_readings_that_take_all_their_time() -> None:
    """Lb11 N-8: the tenth session reads once two rounds of four have ended, each as slow as a
    reading may be. A shorter turn would leave it without one."""
    rig = CheckRig()
    slow = 2 * checker.READ_TIMEOUT_S

    def taken(*_: Any, **__: Any) -> Any:
        return (READING, "read") if rig.slept > slow else (None, "readings_busy")

    rig.reader.read_containment = taken  # type: ignore[method-assign]
    assert rig.checker.look(rig.question).isolation.state == HELD
    assert slow < rig.slept <= checker.READING_TURN_S


def test_a_look_asks_again_for_nothing_else_and_not_once_the_session_closes() -> None:
    rig = CheckRig("no_answer", READING)
    assert rig.checker.look(rig.question).isolation.code == "no_answer"
    rig = CheckRig("readings_busy", READING, stopped=lambda: True)
    assert rig.checker.look(rig.question).isolation.code == "readings_busy"
    assert rig.slept == 0


def test_ten_contained_sessions_looked_at_at_once_on_a_slow_api_are_all_read() -> None:
    """The real granter reads for four at a time, and goes on keeping the other handlers for a
    contain, a suspend and a revoke: the looks take turns, and none is a doubt for that."""
    busy: list[str] = []

    class Slow(SpyClient):
        def get(self, path: str, query: Any = None) -> dict[str, Any]:
            time.sleep(0.1)
            return super().get(path, query)

    granter = Granter(Slow(K.world()), K.K_GRANT, namespaces=frozenset({K.NS}), clock=lambda: K.NOW)

    class Asks:
        def read_containment(self, *_: Any, **__: Any) -> tuple[Reading | None, str]:
            outcome = granter.perform(K.envelope())
            if not outcome.ok:
                busy.append(outcome.detail)
                return None, outcome.detail
            return Reading.read(json.loads(json.dumps(outcome.containment))), outcome.detail

    looks = GranterChecker(Asks(), SystemClock())
    question = ContainmentQuestion(
        session_id=K.SESSION,
        decision_id="dc-1",
        target=TARGET,
        isolation=K.WIDE,
        suspension=False,
        beats=tuple,
    )
    with ThreadPoolExecutor(10) as pool:
        found = list(pool.map(lambda _: looks.look(question).isolation, range(10)))
    assert found == [Answer(HELD, "isolation_policy_in_place")] * 10
    assert set(busy) == {"readings_busy"}  # there were more than the granter reads at once
