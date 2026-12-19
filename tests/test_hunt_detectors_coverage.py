"""Coverage of a window of evidence: per sensor generation, sticky DEGRADED, gaps, heartbeats."""

from __future__ import annotations

import dataclasses

import pytest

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
from tests.detector_events import SECOND, SENSOR, Timeline, started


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
    line.heartbeat(260, SENSOR)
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


@pytest.mark.parametrize("case", ["none", "too_far_apart", "observation_after_the_last"])
def test_a_window_without_heartbeat_proof_gives_no_evidence(case: str) -> None:
    line = started()
    line.exec(["ls"], 5)
    if case == "too_far_apart":
        line.heartbeat(60)
        line.heartbeat(60 + HEARTBEAT_TIMEOUT_S + 1)
    elif case == "observation_after_the_last":
        line.covered(120)
        line.exec(["ls"], 130)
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


def test_a_heartbeat_of_another_sensor_or_malformed_is_no_proof() -> None:
    line = started()
    line.exec(["ls"], 5)
    line.heartbeat(60, sensor="br-sensor-other")
    line.session("sensor_heartbeat", {"sensor": 7}, 61)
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
