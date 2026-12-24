"""Coverage of a window of evidence: per sensor generation, sticky DEGRADED, gaps, heartbeats."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from bladerunner.hunt.detectors import credential
from bladerunner.hunt.detectors.base import Target
from bladerunner.hunt.detectors.coverage import (
    HEARTBEAT_TIMEOUT_S,
    CoverageError,
    CoverageReport,
    argv_of,
    assess,
)
from bladerunner.hunt.detectors.reader import ReadEvent
from bladerunner.hunt.detectors.verdicts import (
    Coverage,
    DetectorVerdict,
    EvidenceRef,
    Outcome,
    VerdictError,
)
from tests.detector_events import (
    NO_COUNT,
    PROFILE,
    SECOND,
    SENSOR,
    T0,
    Timeline,
    started,
)
from tests.detector_hunt import real_hunt

AGENT = Target("agents", {"app": "arena-agent"})


def report(events: list[ReadEvent]) -> CoverageReport:
    last = max(events, key=lambda event: event.seq)
    return assess(events, head_seq=last.seq, head_sha256=last.sha256)


def cited(result: CoverageReport) -> list[int]:
    return [ref.seq for ref in result.citations]


def test_a_full_window_is_complete_and_cites_its_proof() -> None:
    line = started()
    line.exec(["ls"], 5)
    line.covered(120)
    result = report(line.events)
    assert result.complete and result.gaps == ()
    assert result.coverage == Coverage(1, len(line.events), *line.head)
    assert cited(result) == [2, len(line.events)]  # the sensor's start and the last heartbeat


def test_a_degraded_sensor_gives_no_evidence_for_the_rest_of_its_generation() -> None:
    line = started()
    degraded = line.status(SENSOR, "DEGRADED", "scan_slow", 10)
    line.status(SENSOR, "AVAILABLE", "attached target_container=agent", 20)
    line.covered(180)
    result = report(line.events)
    assert not result.complete
    assert result.gaps == ("no_heartbeat_proof", "sensor_degraded")
    assert degraded.seq in cited(result)
    # A new generation is covered again, from its start.
    start = len(line.events)
    line.ready(SECOND, 200)
    line.exec(["ls"], 210)
    line.heartbeat(240, SECOND)
    assert report(line.events[start:]).complete
    # Heartbeats of the degraded generation prove nothing.
    line.heartbeat(250, SENSOR)
    line.exec(["ls"], 255)
    line.heartbeat(331, SENSOR)
    assert "no_heartbeat_proof" in report(line.events[start:]).gaps


def test_a_second_generation_unavailable_is_seen_after_the_first_one() -> None:
    line = started()
    line.status(SENSOR, "UNAVAILABLE", "stream_ended", 10)
    start = len(line.events)
    line.ready(SECOND, 20)
    line.covered(60)
    second = line.status(SECOND, "UNAVAILABLE", "stream_ended", 70)
    result = report(line.events[start:])
    assert "sensor_unavailable" in result.gaps
    assert second.seq in cited(result)
    assert "sensor_unavailable" in report(line.events).gaps


def test_limit_exceeded_gives_no_evidence_and_is_cited() -> None:
    line = started()
    over = line.limit_exceeded(10)
    line.covered(60)
    result = report(line.events)
    assert result.gaps == ("limit_exceeded",)
    assert over.seq in cited(result)


@pytest.mark.parametrize("case", ["none", "too_far_apart"])
def test_a_window_without_heartbeat_proof_gives_no_evidence(case: str) -> None:
    line = started()
    line.exec(["ls"], 5)
    if case == "too_far_apart":
        line.heartbeat(60)
        line.heartbeat(60 + HEARTBEAT_TIMEOUT_S + 1)
    result = report(line.events)
    assert result.gaps == ("no_heartbeat_proof",)
    assert not result.complete
    assert result.citations  # never empty


def test_the_first_heartbeat_must_come_in_time_after_the_start() -> None:
    line = started()
    line.heartbeat(1 + HEARTBEAT_TIMEOUT_S + 1)
    assert report(line.events).gaps == ("no_heartbeat_proof",)


@pytest.mark.parametrize(
    "gap", ["event_not_stored", "evidence_lost", "unregistered_pair", "invalid_event"]
)
def test_an_event_the_reader_could_not_classify_is_a_cited_gap(gap: str) -> None:
    line = started()
    lost = line.unclassified(gap, 5)
    line.covered(60)
    result = report(line.events)
    assert result.gaps == (gap,)
    assert lost.seq in cited(result)


def test_an_observation_before_any_sensor_is_attached_is_a_gap() -> None:
    line = Timeline()
    line.opened()
    early = line.exec(["ls"], 1)
    line.ready(at=2)
    line.covered(60)
    result = report(line.events)
    assert result.gaps == ("no_sensor_attached",)
    assert early.seq in cited(result)


def test_a_window_with_no_sensor_at_all_is_no_sensor_attached() -> None:
    line = Timeline()
    line.opened()
    result = report(line.events)
    assert "no_sensor_attached" in result.gaps
    assert cited(result) == [1]


def test_a_truncated_argv_and_a_limit_hit_are_gaps() -> None:
    line = started()
    cut = line.exec(["ls"], 5, truncated=True)
    long = line.exec(["x" * 70000], 6)
    line.covered(60)
    result = report(line.events)
    assert "argv_truncated" in result.gaps and "event_limits_hit" in result.gaps
    assert {cut.seq, long.seq} <= set(cited(result))


def test_argv_of_gives_the_items_and_whether_they_are_whole() -> None:
    line = started()
    whole = line.exec(["kubectl", "get", "pods"], 5)
    cut = line.exec(["kubectl"], 6, truncated=True)
    assert argv_of(whole) == (("kubectl", "get", "pods"), True)
    assert argv_of(cut) == (("kubectl",), False)
    assert argv_of(line.events[0]) == ((), False)


def test_a_sensor_status_with_an_unknown_state_or_name_is_a_gap() -> None:
    line = started()
    line.status(SENSOR, "SOMETHING", "x", 5)
    line.covered(60)
    assert "sensor_degraded" in report(line.events).gaps
    other = started()
    other.observation(
        "sensors", "sensor_status", {"sensor": 7, "status": "AVAILABLE", "reason": "r"}, 5
    )
    other.covered(60)
    assert "sensor_name_invalid" in report(other.events).gaps


def test_a_heartbeat_of_another_sensor_or_of_no_one_is_no_proof() -> None:
    line = started()
    line.exec(["ls"], 5)
    line.heartbeat(60, sensor="br-sensor-other")
    line.heartbeat(61, sensor=None)
    assert report(line.events).gaps == ("no_heartbeat_proof",)


def test_the_report_does_not_depend_on_the_order_the_events_are_given() -> None:
    line = started()
    line.exec(["ls"], 5)
    line.status(SENSOR, "DEGRADED", "scan_slow", 6)
    line.covered(120)
    assert report(line.events) == report(list(reversed(line.events)))


def test_coverage_refuses_what_it_cannot_assess() -> None:
    line = started()
    with pytest.raises(CoverageError):
        assess([], head_seq=1, head_sha256="a" * 64)
    with pytest.raises(CoverageError):
        assess(line.events + [line.events[0]], head_seq=2, head_sha256="a" * 64)
    with pytest.raises(CoverageError):
        assess(line.events, head_seq=1, head_sha256="a" * 64)
    with pytest.raises(CoverageError):
        assess(line.events, head_seq=2, head_sha256="a" * 64, heartbeat_timeout_s=0)


def test_a_time_that_goes_back_breaks_the_heartbeat_proof() -> None:
    line = started()
    line.covered(120)
    back = dataclasses.replace(line.events[-1], accepted_at=line.events[1].accepted_at - 1)
    events = line.events[:-1] + [back]
    assert "no_heartbeat_proof" in report(events).gaps


def test_a_citation_outside_the_covered_window_is_refused() -> None:
    ref = EvidenceRef("events/000001", "a" * 64)
    with pytest.raises(VerdictError):
        DetectorVerdict(
            detector="cred_out_of_pattern",
            version=1,
            outcome=Outcome.NO_EVIDENCE,
            evidence_refs=(ref,),
            coverage=Coverage(5, 9, 9, "b" * 64),
            gaps=("no_heartbeat_proof",),
            rule=None,
            pattern_id=None,
            profile_sha256="c" * 64,
        )


# --- What a real session writes (c10b) ------------------------------------------------------


@pytest.mark.parametrize(
    "changes",
    [{"complete": False, "partial": "slow", **NO_COUNT}, {"complete": False, "partial": "x"}],
)
def test_a_partial_scan_is_a_gap_and_not_a_proof(changes: dict[str, object]) -> None:
    line = started()
    line.heartbeat(30)
    partial = line.heartbeat(60, **changes)
    line.heartbeat(90)
    result = report(line.events)
    assert result.gaps in (("scan_incomplete",), ("heartbeat_invalid",))
    assert partial.seq in cited(result) and result.proven_seq is None


@pytest.mark.parametrize(
    "changes", [{"scan_start": -1.0}, {"not_stopped": None}, {"still_breaks": None}]
)
def test_a_heartbeat_nobody_can_read_is_a_gap(changes: dict[str, object]) -> None:
    line = started()
    line.heartbeat(30, **changes)
    line.heartbeat(60)
    assert "heartbeat_invalid" in report(line.events).gaps


@pytest.mark.parametrize("off", [-91, 91, -1_800_000_000])
def test_the_heartbeat_of_an_old_scan_proves_nothing(off: int) -> None:
    """What it says was counted then, not now."""
    line = started()
    line.exec(["ls"], 5)
    line.heartbeat(60, scan_start=T0 / 1_000_000 + 60 + off)
    result = report(line.events)
    assert (result.gaps, result.proven_seq) == (("no_heartbeat_proof",), None)
    line.heartbeat(70, scan_start=T0 / 1_000_000 + 70 - 89)
    assert report(line.events).proven_seq == len(line.events)


def test_a_heartbeat_of_the_sensor_before_an_extension_proves_nothing() -> None:
    line = started()
    line.covered(60)
    line.ready(SECOND, 70)
    line.heartbeat(80, sensor=SENSOR)  # the sensor of before goes on for a while
    assert "no_heartbeat_proof" in report(line.events).gaps
    line.heartbeat(90, sensor=SECOND)
    assert report(line.events).proven_seq == len(line.events)


def test_a_heartbeat_that_was_cut_is_a_gap() -> None:
    line = started()
    line.heartbeat(30, extra="not a field of the sensor")
    line.heartbeat(60)
    assert "event_limits_hit" in report(line.events).gaps


def test_a_window_is_proven_up_to_its_last_heartbeat() -> None:
    line = started()
    line.exec(["ls"], 5)
    beat = line.heartbeat(60)
    line.exec(["ls"], 70)
    line.session("transition", {"event": "close", "detail": ""}, 60 + HEARTBEAT_TIMEOUT_S)
    result = report(line.events)
    assert result.complete and result.proven_seq == beat.seq
    assert result.coverage.to_seq == len(line.events)
    line.session("transition", {"event": "x", "detail": ""}, 61 + HEARTBEAT_TIMEOUT_S)
    late = report(line.events)
    assert late.gaps == ("no_heartbeat_proof",) and late.proven_seq is None


@pytest.mark.parametrize("gap", ["cut", "lost", "limit", "degraded", "unavailable"])
def test_a_tail_with_a_gap_voids_the_window(gap: str) -> None:
    line = started()
    line.heartbeat(60)
    if gap == "cut":
        line.exec(["ls"], 61, truncated=True)
    elif gap == "lost":
        line.unclassified("evidence_lost", 61)
    elif gap == "limit":
        line.limit_exceeded(61)
    else:
        line.status(SENSOR, gap.upper(), "stream_ended", 61)
    result = report(line.events)
    assert not result.complete and result.proven_seq is None


def test_without_a_heartbeat_nothing_is_proven() -> None:
    line = started()
    assert report(line.events).gaps == ("no_heartbeat_proof",)  # a second after the attach
    line.heartbeat(30)
    line.ready(SECOND, 40)  # the next generation has not proven itself
    assert report(line.events).gaps == ("no_heartbeat_proof",)


def test_a_tail_whose_time_goes_back_is_not_covered() -> None:
    line = started()
    line.heartbeat(60)
    line.exec(["ls"], 50)
    assert report(line.events).gaps == ("no_heartbeat_proof",)


@pytest.mark.parametrize(
    "detail",
    ["", "sensor= target_container=agent pod_uid=x", f"sensor={SENSOR}", f"x sensor={SENSOR}", 7],
)
def test_sensors_ready_without_its_sensor_attaches_none(detail: object) -> None:
    line = Timeline()
    line.opened()
    line.session("transition", {"event": "sensors_ready", "detail": detail}, 1)
    line.heartbeat(30)
    assert "no_sensor_attached" in report(line.events).gaps


def test_the_sensors_own_available_is_neither_a_gap_nor_a_proof() -> None:
    line = started()
    line.observation("pod", "sensor_report", {"status": "AVAILABLE", "reason": "polling"}, 2)
    assert report(line.events).gaps == ("no_heartbeat_proof",)
    line.heartbeat(30)
    assert report(line.events).complete


def test_only_a_plain_window_says_what_it_proves() -> None:
    line = started()
    line.heartbeat(30)
    line.exec(["ls"], 40)
    whole = report(line.events)
    verdict = credential.evaluate(line.events, whole, PROFILE, target=AGENT)
    assert verdict.outcome is Outcome.NOT_DETECTED
    assert verdict.coverage.to_seq == 3 and verdict.coverage.head_seq == 4
    assert max(ref.seq for ref in verdict.evidence_refs) <= 3


def test_what_is_detected_in_the_tail_is_detected() -> None:
    line = started()
    line.heartbeat(30)
    seen = line.net("10.96.200.10", 8081, 40)
    verdict = credential.evaluate(line.events, report(line.events), PROFILE, target=AGENT)
    assert verdict.outcome is Outcome.DETECTED
    assert verdict.coverage.to_seq == seen.seq
    assert seen.seq in [ref.seq for ref in verdict.evidence_refs]


# --- Evidence written by the real path: the sensor's lines, the engine's session, the reader ---


def test_a_real_session_proves_itself_up_to_its_last_heartbeat(tmp_path: Path) -> None:
    with real_hunt(tmp_path) as hunt:
        hunt.say("sensor_status", {"sensor": "pod", "status": "AVAILABLE", "reason": "polling"})
        hunt.say("exec", {"argv": ["python3", "/app/agent.py"], "pid": 7, "uid": 1000})
        hunt.beat()
        hunt.say("exec", {"argv": ["python3", "/app/agent.py"], "pid": 8, "uid": 1000})
        events = hunt.read()
        result = report(events)
        assert result.gaps == ()
        beats = [event.seq for event in events if event.type == "heartbeat"]
        assert beats == [result.proven_seq]
        hunt.beat(complete=False, partial="slow", **NO_COUNT)
        assert report([*events, *hunt.read()]).gaps == ("scan_incomplete",)


def test_a_real_session_whose_sensor_is_cut_proves_nothing(tmp_path: Path) -> None:
    with real_hunt(tmp_path) as hunt:
        hunt.beat()
        hunt.skip()
        hunt.beat()
        assert "sensor_degraded" in report(hunt.read()).gaps


def _capped(line: Timeline, at: float) -> ReadEvent:
    reason = "repeat cap reached: 9 connections seen again wait for a later scan"
    return line.observation("pod", "sensor_report", {"status": "AVAILABLE", "reason": reason}, at)


@pytest.mark.parametrize("capped_at", [5, 20])
def test_the_sensors_cap_on_repeated_uses_is_a_gap_only_in_a_session_that_was_released(
    capped_at: int,
) -> None:
    """Each was said before: only a use after a release can have gone by with no event at all."""
    line = started()
    if capped_at < 10:
        capped = _capped(line, capped_at)
    line.session("release_accepted", {}, 9)  # not a release that started
    line.covered(12)
    assert report(line.events).complete
    line.session("release_started", {}, 13)
    if capped_at > 10:
        line.covered(19)
        assert report(line.events).complete
        capped = _capped(line, capped_at)
    line.covered(60)
    result = report(line.events)
    assert result.gaps == ("repeat_cap_reached",)
    assert capped.seq in cited(result)
