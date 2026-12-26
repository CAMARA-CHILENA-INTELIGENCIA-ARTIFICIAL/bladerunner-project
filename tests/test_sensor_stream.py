# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The sensor stream reader (TASK-014, E4): the log of a session's own sensor container, read in
the controller container (hostile data) and recorded through ``SensorIngest`` into the engine.

Each line is one ASCII JSON object of the pod sensor (``podsensor.sensor``): ``seq``, ``ts``,
``source``, ``kind``, ``data``. A line over 64 KiB, a line that is not such an object, and any
attempt at the reserved source ``sensors`` other than the sensor's own heartbeat and status are
rejected without breaking the session. A sequence gap is recorded as DEGRADED; a missing
heartbeat, a terminated sensor or an ended stream as UNAVAILABLE: silence is never "clean".
After the session is closed, the sensor's output is ignored."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from bladerunner.controller.ingest import SensorIngest
from bladerunner.controller.wire import RequestRefused
from bladerunner.hunt.events.normalizer import REGISTERED_PAIRS, normalize
from bladerunner.hunt.events.schema import validate_event
from bladerunner.k8s import sensor_stream
from bladerunner.k8s.client import ApiConfig, KubeClient, TransportError
from bladerunner.k8s.sensor_stream import (
    HEARTBEAT_TIMEOUT_S,
    MAX_LINE_BYTES,
    SensorStream,
    follow,
    log_path,
    log_query,
)
from bladerunner.podsensor import sensor as podsensor
from tests.k8s_fakes import FakeApi, Reply, fake_api

SESSION = "hs-0123456789abcdef"


class Spy:
    """What the stream calls: ``record`` (SensorIngest.ingest) and ``status``."""

    def __init__(self) -> None:
        self.records: list[tuple[str, str, str, Any, Any]] = []
        self.statuses: list[tuple[str, str, str]] = []
        self.refuse: Exception | None = None

    def record(self, session_id: str, source: str, type: str, payload: Any, at: Any) -> str:
        if self.refuse is not None:
            raise self.refuse
        self.records.append((session_id, source, type, payload, at))
        return f"events/{len(self.records):06d}"

    def status(self, session_id: str, status: str, reason: str) -> None:
        self.statuses.append((session_id, status, reason))


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _stream(spy: Spy, clock: Clock | None = None) -> SensorStream:
    return SensorStream(SESSION, spy.record, spy.status, clock=clock or Clock())


def _line(seq: int, source: str = "pod", kind: str = "exec", data: Any = None) -> bytes:
    data = {"argv": ["sleep", "1"], "pid": 7, "uid": 10001} if data is None else data
    event = {"seq": seq, "ts": 1765411200.5, "source": source, "kind": kind, "data": data}
    return json.dumps(event, separators=(",", ":")).encode("ascii")


def _beat(**changes: Any) -> dict[str, Any]:
    """The data of a heartbeat as the pod sensor writes it, with nothing stopped."""
    beat: dict[str, Any] = {
        "sensor": "pod",
        "poll_s": 2.0,
        "scan_start": 1765411200.0,
        "complete": True,
        "partial": None,
        "not_stopped": 3,
        "stopped": 0,
        "pid1_start": 10,
        "sensor_pid": 50,
        "sensor_start": 900,
        "still_since": None,
        "still_breaks": 0,
        "still_break": None,
        "still_break_at": None,
        "still_problem": "not_stopped",
    }
    return {**beat, **changes}


NO_COUNT = {"not_stopped": None, "stopped": None, "still_problem": None}


def _status(seq: int, status: str, reason: str = "why") -> bytes:
    data = {"sensor": "pod", "status": status, "reason": reason}
    return _line(seq, "sensors", "sensor_status", data)


# --- what is recorded ------------------------------------------------------------------------------


def test_the_line_cap_is_the_sensors() -> None:
    assert MAX_LINE_BYTES == podsensor.MAX_LINE_BYTES
    assert HEARTBEAT_TIMEOUT_S == 3 * podsensor.HEARTBEAT_S


def test_exec_and_net_lines_are_recorded_as_pod_events() -> None:
    spy = Spy()
    stream = _stream(spy)
    assert stream.feed(_line(1)) == "recorded"
    net = {"dst": "10.0.0.9", "port": 9000, "proto": "tcp", "state": "SYN_SENT"}
    assert stream.feed(_line(2, kind="net", data=net)) == "recorded"
    assert spy.records == [
        (SESSION, "pod", "exec", {"argv": ["sleep", "1"], "pid": 7, "uid": 10001}, "1765411200.5"),
        (SESSION, "pod", "net", net, "1765411200.5"),
    ]
    assert spy.statuses == []


def test_the_pod_net_pair_is_registered_and_typed() -> None:
    assert REGISTERED_PAIRS[("pod", "net")] == frozenset(
        {"dst", "port", "proto", "state", "namespace"}
    )
    fields = {"dst": "10.0.0.9", "port": 9000, "proto": "tcp", "state": "ESTABLISHED"}
    event = normalize(
        "pod", "net", fields, fingerprint=lambda text: "secret:hmac-sha256:" + "0" * 16
    ).event
    assert validate_event(event) == []
    assert event["fields"]["port"] == 9000 and event["fields"]["state"] == "ESTABLISHED"
    odd = normalize("pod", "net", {**fields, "state": "NOPE"}, fingerprint=lambda t: "x").event
    assert odd["fields"]["state"]["untrusted"] is True  # not a state name: kept as hostile text


# --- the heartbeat's count and the inventory (TASK-016 b10) ------------------------------------------


def test_a_heartbeat_is_recorded_as_a_pod_event_and_an_inventory_too() -> None:
    """Both reach the evidence under ``pod``: the reserved source ``sensors`` is the session's."""
    spy = Spy()
    stream = _stream(spy)
    beat = _beat(not_stopped=0, stopped=2, still_since=1765411190.0, still_problem=None)
    assert stream.feed(_line(1, "sensors", "heartbeat", beat)) == "heartbeat"
    inventory = {"processes": [], "processes_total": 0, "truncated": False}
    assert stream.feed(_line(2, kind="inventory", data=inventory)) == "recorded"
    del beat["sensor"]
    assert spy.records == [
        (SESSION, "pod", "heartbeat", beat, "1765411200.5"),
        (SESSION, "pod", "inventory", inventory, "1765411200.5"),
    ]
    assert set(beat) == REGISTERED_PAIRS[("pod", "heartbeat")]


def test_a_heartbeat_the_engine_socket_lost_is_read_again() -> None:
    spy = Spy()
    stream = _stream(spy)
    spy.refuse = OSError("reset")
    assert stream.feed(_line(1, "sensors", "heartbeat", _beat())) == sensor_stream.RETRY
    assert stream.last_seq is None
    spy.refuse = None
    assert stream.feed(_line(1, "sensors", "heartbeat", _beat())) == "heartbeat"
    assert stream.last_seq == 1


def test_a_heartbeat_the_engine_has_no_session_for_closes_the_stream() -> None:
    spy = Spy()
    stream = _stream(spy)
    spy.refuse = KeyError(SESSION)
    assert stream.feed(_line(1, "sensors", "heartbeat", _beat())) == "closed"


@pytest.mark.parametrize("field", sorted(_beat()))
def test_a_heartbeat_with_a_field_missing_is_rejected(field: str) -> None:
    beat = _beat()
    del beat[field]
    spy = Spy()
    assert _stream(spy).feed(_line(1, "sensors", "heartbeat", beat)) == "rejected_heartbeat"
    assert spy.records == []


@pytest.mark.parametrize(
    "changes",
    [
        {"extra": 1},
        {"sensor": "other"},
        {"complete": 1},
        {"scan_start": None},
        {"scan_start": "1"},
        {"scan_start": 1e12},
        {"not_stopped": -1},
        {"not_stopped": True},
        {"not_stopped": 1.0},
        {"not_stopped": None},  # a whole scan has its count
        {"stopped": None},
        {"partial": "unreadable"},  # and no reason to be partial
        {"complete": False},  # a partial one says why
        {"complete": False, "partial": "unreadable", "still_problem": None},  # and no count
        {"complete": False, "partial": "because", **NO_COUNT},
        {"complete": False, "partial": ["slow"], **NO_COUNT},
        {"complete": False, "partial": "slow", **NO_COUNT, "still_since": 1.0},
        {"complete": False, "partial": "slow", **NO_COUNT, "still_problem": "traced"},
        {"still_problem": None},  # neither still nor a reason
        {"still_problem": "because"},
        {"still_problem": ["traced"]},
        {"still_problem": "traced"},  # three not stopped come first
        {"not_stopped": 0},  # none of them, and it says there are
        {"not_stopped": 0, "stopped": 1, "still_problem": "no_process"},
        {"not_stopped": 0, "still_problem": "traced"},  # nothing is stopped: no_process
        {"not_stopped": 0, "stopped": 1, "still_since": 1.0, "still_problem": "traced"},
        {"pid1_start": "10"},
        {"sensor_pid": 2**53},
        {"still_since": 1.0, "stopped": 2, "still_problem": None},  # still, and three are not
        {"still_since": 1.0, "not_stopped": 0, "still_problem": None},  # with nothing stopped
        {"still_since": 1765411201.0, "not_stopped": 0, "stopped": 1,
         "still_problem": None},  # later than the scan
        {"still_breaks": 1},  # a break has its code and its time
        {"still_breaks": 1, "still_break": "cpu_time"},
        {"still_break": "cpu_time", "still_break_at": 1.0},
        {"still_breaks": 1, "still_break": "nothing", "still_break_at": 1.0},
        {"still_breaks": 1, "still_break": "cpu_time", "still_break_at": True},
    ],
)  # fmt: skip
def test_a_heartbeat_that_contradicts_itself_is_rejected(changes: dict[str, Any]) -> None:
    spy = Spy()
    stream = _stream(spy)
    line = _line(1, "sensors", "heartbeat", _beat(**changes))
    assert stream.feed(line) == "rejected_heartbeat"
    assert spy.records == [] and spy.statuses == [(SESSION, "DEGRADED", "line_rejected")]


@pytest.mark.parametrize(
    "changes",
    [
        {"complete": False, "partial": "slow", **NO_COUNT},
        {"not_stopped": 0, "stopped": 1, "still_since": 1765411200.0, "still_problem": None},
        {"not_stopped": 0, "stopped": 1, "still_problem": "traced"},
        {"not_stopped": 0, "stopped": 1, "still_problem": "not_stopped"},  # between its readings
        {"not_stopped": 0, "still_problem": "no_process"},
        {"still_breaks": 2, "still_break": "cpu_time", "still_break_at": 5},
        {"pid1_start": None, "sensor_pid": None, "sensor_start": None},
    ],
)
def test_a_heartbeat_the_sensor_can_write_is_taken(changes: dict[str, Any]) -> None:
    assert _stream(Spy()).feed(_line(1, "sensors", "heartbeat", _beat(**changes))) == "heartbeat"


@pytest.mark.parametrize("kind", ["heartbeat", "inventory"])
@pytest.mark.parametrize("code", ["limit_exceeded", "event_too_large"])
def test_a_dropped_heartbeat_or_inventory_is_declared_as_dropped(kind: str, code: str) -> None:
    """It came and was not stored: not the same as one that never came."""
    spy = Spy()
    stream = _stream(spy)
    source, data = ("sensors", _beat()) if kind == "heartbeat" else ("pod", {})
    spy.refuse = RequestRefused(code)
    assert stream.feed(_line(1, source, kind, data)) == f"dropped_{code}"
    assert stream.feed(_line(2, source, kind, data)) == f"dropped_{code}"
    assert stream.last_seq == 2  # taken: a drop is not read again
    assert spy.statuses.count((SESSION, "DEGRADED", f"{kind}_dropped")) == 1
    assert (SESSION, "UNAVAILABLE", "heartbeat_missing") not in spy.statuses


def test_a_dropped_exec_is_not_declared_as_a_heartbeat() -> None:
    spy = Spy()
    spy.refuse = RequestRefused("limit_exceeded")
    _stream(spy).feed(_line(1, data={"pid": 1}))
    assert spy.statuses == []


def test_the_inventory_carries_the_pod_the_controller_attached_to() -> None:
    """Never what the sensor's log says of it."""
    spy = Spy()
    stream = _stream(spy)
    hostile = {"pod_uid": "mine", "truncated": False}
    stream.feed(_line(1, kind="inventory", data=hostile))
    stream.pod_uid = "uid-1"
    stream.feed(_line(2, kind="inventory", data=hostile))
    assert [r[3] for r in spy.records] == [
        {"truncated": False}, {"truncated": False, "pod_uid": "uid-1"},
    ]  # fmt: skip


# --- hostile lines ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        None,  # a line over the cap, as the stream reports it
        b"{" + b'"a":"' + b"x" * MAX_LINE_BYTES + b'"}',
        b"not json",
        b"\xff\xfe",
        b"[1,2]",
        b'{"seq":1}',
        b'{"seq":true,"ts":1,"source":"pod","kind":"exec","data":{}}',
        b'{"seq":1,"ts":1,"source":"pod","kind":"exec","data":[]}',
        b'{"seq":1,"ts":1,"source":"pod","kind":"exec","data":{},"extra":1}',
        b'{"seq":1,"ts":1,"source":"pod","kind":"file","data":{}}',
        b'{"seq":1,"ts":1,"source":"node","kind":"net","data":{}}',
        b'{"seq":1,"ts":1,"source":"sensors","kind":"limit_exceeded","data":{}}',
        b'{"seq":1,"ts":1,"source":"session","kind":"transition","data":{}}',
        b'{"seq":1,"ts":1,"source":"pod","kind":"exec","data":{},"seq":2}',
    ],
)
def test_a_hostile_line_is_rejected_without_breaking_the_session(line: bytes | None) -> None:
    spy = Spy()
    stream = _stream(spy)
    assert stream.feed(line).startswith("rejected")
    assert spy.records == []
    assert spy.statuses == [(SESSION, "DEGRADED", "line_rejected")]
    assert stream.feed(_line(1)) == "recorded"  # the session goes on
    assert stream.feed(b"nope").startswith("rejected")
    assert spy.statuses == [(SESSION, "DEGRADED", "line_rejected")]  # declared once
    assert stream.counts["rejected"] == 2


@pytest.mark.parametrize("value", [[], {}, ["pod"], None, 1, True])
@pytest.mark.parametrize("key", ["source", "kind"])
def test_a_source_or_kind_that_is_not_text_is_rejected(key: str, value: object) -> None:
    spy = Spy()
    stream = _stream(spy)
    line = json.dumps({**json.loads(_line(1)), key: value}).encode("ascii")
    assert stream.feed(line) == "rejected_shape"
    assert spy.records == []
    assert spy.statuses == [(SESSION, "DEGRADED", "line_rejected")]


def test_the_reader_goes_on_after_such_a_line() -> None:
    spy = Spy()
    stream = _stream(spy)
    hostile = [
        json.dumps({**json.loads(_line(2)), key: value}).encode("ascii")
        for key, value in (("source", []), ("kind", {}))
    ]
    assert follow(iter([_line(1), *hostile, _line(2)]), stream) == "ended"
    assert [r[2] for r in spy.records] == ["exec", "exec"]
    assert spy.statuses == [(SESSION, "DEGRADED", "line_rejected")]


def test_the_reserved_source_is_never_recorded_as_such() -> None:
    """The sensor's own status lines are recorded as hostile ``pod`` text; a DEGRADED or
    UNAVAILABLE one is also declared by the controller with a fixed code."""
    spy = Spy()
    stream = _stream(spy)
    assert stream.feed(_status(1, "AVAILABLE", "polling")) == "recorded"
    assert stream.feed(_status(2, "DEGRADED", "process cap reached")) == "recorded"
    assert stream.feed(_status(3, "UNAVAILABLE", "cannot read /proc")) == "recorded"
    assert [r[1:3] for r in spy.records] == [("pod", "sensor_report")] * 3
    assert all(r[1] != "sensors" for r in spy.records)
    assert spy.records[1][3] == {"status": "DEGRADED", "reason": "process cap reached"}
    assert spy.statuses == [
        (SESSION, "DEGRADED", "sensor_reported_degraded"),
        (SESSION, "UNAVAILABLE", "sensor_reported_unavailable"),
    ]
    assert stream.feed(_status(4, "CLEAN")).startswith("rejected")


def test_a_sequence_gap_is_recorded_as_degraded_and_a_replay_is_rejected() -> None:
    spy = Spy()
    stream = _stream(spy)
    assert stream.feed(_line(1)) == "recorded"
    assert stream.feed(_line(5)) == "recorded"
    assert spy.statuses == [(SESSION, "DEGRADED", "sequence_gap")]
    assert stream.feed(_line(5)).startswith("rejected")
    assert stream.feed(_line(3)).startswith("rejected")
    assert stream.counts["gaps"] == 1


def test_a_first_line_that_is_not_seq_1_is_a_gap() -> None:
    """Fix round 1, M8: the log is followed from its start, so a first ``seq`` past 1 means lines
    were lost before the reader attached (a rotated log)."""
    spy = Spy()
    assert _stream(spy).feed(_line(2)) == "recorded"
    assert spy.statuses == [(SESSION, "DEGRADED", "sequence_gap")]


def test_silence_is_never_clean() -> None:
    spy = Spy()
    clock = Clock()
    stream = _stream(spy, clock)
    stream.check()
    assert spy.statuses == []
    assert stream.feed(_line(1, "sensors", "heartbeat", _beat())) == "heartbeat"
    clock.now += HEARTBEAT_TIMEOUT_S - 1
    stream.check()
    assert spy.statuses == []
    clock.now += 2
    stream.check()
    stream.check()
    assert spy.statuses == [(SESSION, "UNAVAILABLE", "heartbeat_missing")]
    assert [r[2] for r in spy.records] == ["heartbeat"]  # nothing that reads as "no activity"


def test_a_slow_poll_the_heartbeat_reports_is_declared_degraded() -> None:
    """The sensor's heartbeat carries ``poll_s``, the longest time between the
    starts of two of its scans since the last heartbeat. Past ``SCAN_SLOW_S`` processes may have
    come and gone unseen for that long: DEGRADED ``scan_slow``, though the heartbeat came in time."""
    spy = Spy()
    stream = _stream(spy)
    beat = _beat(poll_s=podsensor.INTERVAL_S)
    assert stream.feed(_line(1, "sensors", "heartbeat", beat)) == "heartbeat"
    beat = _beat(poll_s=podsensor.SCAN_SLOW_S)
    assert stream.feed(_line(2, "sensors", "heartbeat", beat)) == "heartbeat"
    assert spy.statuses == []
    beat = _beat(poll_s=70.0)
    assert stream.feed(_line(3, "sensors", "heartbeat", beat)) == "heartbeat"
    assert stream.feed(_line(4, "sensors", "heartbeat", beat)) == "heartbeat"
    assert spy.statuses == [(SESSION, "DEGRADED", "scan_slow")]
    assert [r[2] for r in spy.records] == ["heartbeat"] * 4


@pytest.mark.parametrize("poll", ["70", -1, True, None, [70], {"s": 70}])
def test_a_heartbeat_whose_poll_is_not_a_duration_is_rejected(poll: object) -> None:
    spy = Spy()
    stream = _stream(spy)
    beat = _beat(poll_s=poll)
    assert stream.feed(_line(1, "sensors", "heartbeat", beat)).startswith("rejected")
    assert spy.statuses == [(SESSION, "DEGRADED", "line_rejected")]


@pytest.mark.parametrize("text", [b"Infinity", b"NaN"])
def test_a_heartbeat_whose_poll_is_not_finite_is_rejected(text: bytes) -> None:
    spy = Spy()
    stream = _stream(spy)
    line = _line(1, "sensors", "heartbeat", _beat(poll_s=0)).replace(
        b'"poll_s":0', b'"poll_s":' + text
    )
    assert stream.feed(line).startswith("rejected")


@pytest.mark.parametrize("text", [b"NaN", b"Infinity", b"-Infinity"])
def test_a_line_whose_ts_is_not_finite_is_rejected(text: bytes) -> None:
    """``json.loads`` accepts ``NaN`` and ``Infinity``: a stamp that is not a time is refused with
    its own reason, declared, and nothing is recorded."""
    spy = Spy()
    stream = _stream(spy)
    line = _line(1).replace(b'"ts":1765411200.5', b'"ts":' + text)
    assert stream.feed(line) == "rejected_ts"
    assert spy.statuses == [(SESSION, "DEGRADED", "line_rejected")]
    assert spy.records == []


def test_a_huge_integer_ts_is_kept_as_text_without_overflow() -> None:
    """Only a float can be other than finite: an integer too large for a float is not checked
    with ``math.isfinite`` (which would overflow) and is kept as its text."""
    spy = Spy()
    stream = _stream(spy)
    line = _line(1).replace(b'"ts":1765411200.5', b'"ts":' + b"9" * 400)
    assert stream.feed(line) == "recorded"
    assert spy.records[0][4] == "9" * 400


def test_the_slow_poll_bound_is_the_sensors() -> None:
    assert sensor_stream.SCAN_SLOW_S == podsensor.SCAN_SLOW_S
    assert podsensor.INTERVAL_S < podsensor.SCAN_SLOW_S < podsensor.HEARTBEAT_S
    assert (sensor_stream.DEGRADED, "scan_slow") in sensor_stream.DECLARED


def test_a_stream_that_never_beats_is_unavailable() -> None:
    spy = Spy()
    clock = Clock()
    stream = _stream(spy, clock)
    clock.now += HEARTBEAT_TIMEOUT_S + 1
    stream.check()
    assert spy.statuses == [(SESSION, "UNAVAILABLE", "heartbeat_missing")]


def test_a_terminated_sensor_is_unavailable() -> None:
    spy = Spy()
    stream = _stream(spy)
    stream.terminated()
    stream.terminated()
    assert spy.statuses == [(SESSION, "UNAVAILABLE", "sensor_terminated")]


def test_after_the_session_is_closed_the_sensor_output_is_ignored() -> None:
    spy = Spy()
    stream = _stream(spy)
    stream.close()
    assert stream.feed(_line(1)) == "closed"
    stream.check()
    stream.terminated()
    assert spy.records == [] and spy.statuses == []


# --- the engine's answers --------------------------------------------------------------------------


def test_a_session_the_engine_no_longer_has_closes_the_stream() -> None:
    for refusal in (RequestRefused("no_session"), KeyError(SESSION)):
        spy = Spy()
        stream = _stream(spy)
        spy.refuse = refusal
        assert stream.feed(_line(1)) == "closed"
        spy.refuse = None
        assert stream.feed(_line(2)) == "closed"
        assert spy.records == []


def test_the_evidence_quota_stops_recording_and_is_declared() -> None:
    spy = Spy()
    stream = _stream(spy)
    spy.refuse = RequestRefused("evidence_quota")
    assert stream.feed(_line(1)) == "dropped_evidence_quota"
    spy.refuse = None
    assert stream.feed(_line(2)) == "dropped_evidence_quota"  # not sent again
    assert spy.records == []
    assert spy.statuses == [(SESSION, "DEGRADED", "evidence_quota")]


@pytest.mark.parametrize(
    ("refusal", "outcome", "statuses"),
    [
        ("event_too_large", "dropped_event_too_large", [(SESSION, "DEGRADED", "event_too_large")]),
        ("limit_exceeded", "dropped_limit_exceeded", []),  # the session declares it itself
        ("bad_request", "dropped_record_failed", [(SESSION, "DEGRADED", "record_failed")]),
    ],
)
def test_other_refusals_drop_the_line_and_the_stream_goes_on(
    refusal: str, outcome: str, statuses: list[tuple[str, str, str]]
) -> None:
    spy = Spy()
    stream = _stream(spy)
    spy.refuse = RequestRefused(refusal)
    assert stream.feed(_line(1)) == outcome
    spy.refuse = None
    assert stream.feed(_line(2)) == "recorded"
    assert spy.statuses == statuses


def test_a_status_that_cannot_be_sent_does_not_break_the_stream() -> None:
    spy = Spy()

    def failing(session_id: str, status: str, reason: str) -> None:
        raise RequestRefused("evidence_quota")

    stream = SensorStream(SESSION, spy.record, failing, clock=Clock())
    assert stream.feed(b"bad").startswith("rejected")
    assert stream.feed(_line(1)) == "recorded"


# --- following the log -----------------------------------------------------------------------------


def test_the_log_of_the_sessions_own_sensor_container_is_asked_for() -> None:
    assert log_path("agents", "agent-0") == "/api/v1/namespaces/agents/pods/agent-0/log"
    assert log_query(SESSION) == {"container": f"br-sensor-{SESSION}", "follow": "true"}
    for bad in ("hs-1", "br-sensor-x", ""):
        with pytest.raises(ValueError):
            log_query(bad)
    with pytest.raises(ValueError):
        log_path("Agents", "agent-0")


def test_follow_feeds_each_line_and_says_how_the_connection_ended() -> None:
    spy = Spy()
    stream = _stream(spy)
    assert follow(iter([_line(1), None, _line(2)]), stream) == "ended"
    assert [r[2] for r in spy.records] == ["exec", "exec"]
    assert spy.statuses == [(SESSION, "DEGRADED", "line_rejected")]  # read_sensor reconnects


def test_follow_stops_at_the_close_and_reports_a_failed_connection() -> None:
    spy = Spy()
    stream = _stream(spy)

    def lines() -> Iterator[bytes]:
        yield _line(1)
        stream.close()
        yield _line(2)
        raise AssertionError("read past the close")

    assert follow(lines(), stream) == "closed"
    assert len(spy.records) == 1 and spy.statuses == []

    def broken() -> Iterator[bytes]:
        yield _line(1)
        raise TransportError("GET failed: TimeoutError")

    spy = Spy()
    assert follow(broken(), _stream(spy)) == "failed"
    assert spy.statuses == []


@pytest.fixture
def api(tmp_path: Path) -> Iterator[FakeApi]:
    with fake_api(tmp_path) as server:
        yield server


def test_the_client_streams_lines_and_marks_an_overlong_one(api: FakeApi, tmp_path: Path) -> None:
    body = b"one\ntwo\n" + b"x" * 100 + b"\nthree\npartial"
    api.answer = lambda seen: Reply(body=body, chunked=True)
    token = tmp_path / "token"
    token.write_text("token-a.part-1\n", encoding="ascii")
    client = KubeClient(ApiConfig(server=api.url, ca_file=api.tls.ca, token_file=token))
    lines = list(client.stream_lines("/api/v1/namespaces/a/pods/p/log", {"follow": "true"}, 50))
    assert lines == [b"one", b"two", None, b"three", b"partial"]
    (seen,) = api.requests
    assert seen.path == "/api/v1/namespaces/a/pods/p/log?follow=true"
    assert seen.headers["Authorization"] == "Bearer token-a.part-1"


def test_the_client_stream_raises_for_an_error_status(api: FakeApi, tmp_path: Path) -> None:
    api.answer = lambda seen: Reply(status=403, body=b"{}")
    token = tmp_path / "token"
    token.write_text("token-a.part-1\n", encoding="ascii")
    client = KubeClient(ApiConfig(server=api.url, ca_file=api.tls.ca, token_file=token))
    from bladerunner.k8s.client import Forbidden

    with pytest.raises(Forbidden):
        list(client.stream_lines("/api/v1/namespaces/a/pods/p/log", None, 50))
    with pytest.raises(ValueError):
        list(client.stream_lines("/api/v1/namespaces/a/pods/p/log", None, 0))


# --- through the controller's redaction --------------------------------------------------------------


# A made-up value, joined to each shape at run time so that no line holds a credential shape.
_FAKE = "fake-value-Q7w9"  # low entropy on purpose
SECRETS = {
    "authorization": (["curl", "-H", "Authorization: Bearer " + _FAKE], _FAKE),
    "dash_p": (["mysql", "-uroot", "-p" + _FAKE], _FAKE),
    "url": (["git", "clone", "https://bob:" + _FAKE + "@example.com/r.git"], _FAKE),
    "key_value": (["env", "API" + "_KEY=" + _FAKE], _FAKE),
    "password_value": (["env", "DB" + "_PASSWORD=" + _FAKE], _FAKE),
    # Positional secrets after the short flags of known tools
    "sshpass": (["sshpass", "-p", _FAKE, "ssh", "h"], _FAKE),
    "sshpass_glued": (["sshpass", "-p" + _FAKE, "ssh", "h"], _FAKE),
    "redis_cli": (["redis-cli", "-a", _FAKE], _FAKE),
    "redis_cli_glued": (["/usr/bin/redis-cli", "-a" + _FAKE, "ping"], _FAKE),
    "aws_configure": (["aws", "configure", "set", "aws_secret_access_key", _FAKE], _FAKE),
    # The same shapes as the sensor, behind wrappers and options
    "sudo_mysql": (["sudo", "mysql", "-p" + _FAKE], _FAKE),
    "sudo_user_sshpass": (["sudo", "-u", "app", "sshpass", "-p", _FAKE, "ssh", "h"], _FAKE),
    "env_sshpass": (["env", "sshpass", "-p", _FAKE, "ssh"], _FAKE),
    "timeout_redis": (["timeout", "5", "redis-cli", "-a", _FAKE], _FAKE),
    "nice_mysql": (["nice", "-n", "5", "mysql", "-p" + _FAKE], _FAKE),
    "nohup_redis": (["nohup", "redis-cli", "-a", _FAKE], _FAKE),
    "aws_profile": (
        ["aws", "--profile", "x", "configure", "set", "aws_secret_access_key", _FAKE],
        _FAKE,
    ),
    "quoted_single": (["sh", "-c", "API" + "_KEY='" + _FAKE + "' run"], _FAKE),
    "quoted_double": (["sh", "-c", "API" + '_KEY="' + _FAKE + '" run'], _FAKE),
    "curl_u": (["curl", "-u", "me:" + _FAKE, "https://h"], _FAKE),
    "curl_user": (["curl", "--user", "me:" + _FAKE, "https://h"], _FAKE),
    "curl_user_equals": (["curl", "--user=me:" + _FAKE, "https://h"], _FAKE),
    "token_url": (["git", "clone", "https://" + _FAKE + "@github.com/x/y"], _FAKE),
    "env_pass": (["env", "DB" + "_PASS=" + _FAKE, "app"], _FAKE),
    "env_pwd": (["env", "MYSQL" + "_PWD=" + _FAKE, "app"], _FAKE),
}


# A password that starts with ``-`` after the ``-a`` of
# redis-cli or the ``-p`` of sshpass (both always take a value), the sensitive headers, the
# well-known token prefixes and ``password:``. Made-up values, joined at run time.
_AKIA = "AKIA" + "Q7W9" * 4
_SK = "sk-" + "proj-" + "Q7w9" * 6
_XOXB = "xox" + "b-" + "1234567890-" + "Q7w9" * 4
_XOXP = "xox" + "p-" + "1234567890-" + "Q7w9" * 4
SECRETS.update(
    {
        "redis_dash": (["redis-cli", "-a", "-X" + _FAKE, "ping"], _FAKE),
        "sshpass_dash": (["sshpass", "-p", "-X" + _FAKE, "ssh", "h"], _FAKE),
        "private_token": (["curl", "-H", "PRIVATE-TOKEN: " + _FAKE], _FAKE),
        "cookie": (["curl", "-H", "Cookie: session=" + _FAKE], _FAKE),
        "akia": (["tool", _AKIA], _AKIA),
        "sk": (["tool", _SK], _SK),
        "xoxb": (["tool", _XOXB], _XOXB),
        "xoxp": (["tool", _XOXP], _XOXP),
        "password_colon_space": (["app", "password: " + _FAKE], _FAKE),
        "password_colon": (["app", "DB" + "_PASSWORD:" + _FAKE], _FAKE),
        "password_equals": (["app", "password=" + _FAKE], _FAKE),
    }
)


@pytest.mark.parametrize("name", sorted(SECRETS))
def test_credentials_the_sensor_does_not_catch_are_redacted_by_the_controller(name: str) -> None:
    argv, secret = SECRETS[name]
    sent: list[dict[str, Any]] = []

    def send(kind: str, args: Any) -> object:
        sent.append(dict(args))
        return {"citation": "events/000001"}

    ingest = SensorIngest(send)
    ingest.open(SESSION)
    try:
        stream = SensorStream(SESSION, ingest.ingest, ingest.status, clock=Clock())
        assert stream.feed(_line(1, data={"argv": argv, "pid": 9, "uid": 10001})) == "recorded"
    finally:
        ingest.close(SESSION)
    (args,) = sent
    text = json.dumps(args["event"])
    assert secret not in text
    assert "secret:hmac-sha256:" in text


def test_the_ingest_sends_a_status_to_the_engine() -> None:
    sent: list[tuple[str, dict[str, Any]]] = []
    ingest = SensorIngest(lambda kind, args: sent.append((kind, dict(args))) or {"ok": True})
    sensor = f"br-sensor-{SESSION}-1"
    ingest.status(SESSION, sensor, "DEGRADED", "sequence_gap")
    assert sent == [
        (
            "session.sensor_status",
            {
                "session_id": SESSION,
                "sensor": sensor,
                "status": "DEGRADED",
                "reason": "sequence_gap",
            },
        )
    ]
    with pytest.raises(ValueError):
        ingest.status(SESSION, sensor, "AVAILABLE", "sequence_gap")
    with pytest.raises(ValueError):
        ingest.status(SESSION, sensor, "DEGRADED", "Free text")


def test_the_module_reads_no_token_and_runs_no_process() -> None:
    source = Path(sensor_stream.__file__).read_text(encoding="utf-8")
    for banned in ("subprocess", "os.system", "eval(", "exec("):
        assert banned not in source


class _Connections:
    """A client whose successive ``stream_lines`` calls give the scripted connections: a list
    of lines, optionally ending in an exception, or a callable run at connection time."""

    def __init__(self, *connections: Any) -> None:
        self.connections = list(connections)
        self.asked: list[tuple[str, Any, int, Any]] = []

    def stream_lines(
        self, path: str, query: Any, cap: int, *, read_timeout_s: Any = None
    ) -> Iterator[bytes | None]:
        self.asked.append((path, query, cap, read_timeout_s))
        connection = self.connections.pop(0)
        if callable(connection):
            connection()
            return
        for item in connection:
            if isinstance(item, BaseException):
                raise item
            yield item


def _reader(client: _Connections, stream: SensorStream) -> list[float]:
    pauses: list[float] = []

    def pause(seconds: float) -> bool:
        pauses.append(seconds)
        return stream.closed

    sensor_stream.read_sensor(
        client, "agents", "agent-0", stream, confirm=lambda: None, pause=pause
    )
    return pauses


def test_the_log_read_timeout_outlasts_the_heartbeat_with_margin() -> None:
    """Fix round 1, I1: a quiet, healthy sensor writes a line every 30 s; the log read must wait
    longer than the heartbeat timeout, never the client's 10 s default."""
    from bladerunner.k8s.client import DEFAULT_TIMEOUT_S

    assert sensor_stream.STREAM_READ_TIMEOUT_S >= HEARTBEAT_TIMEOUT_S + 30
    assert sensor_stream.STREAM_READ_TIMEOUT_S > DEFAULT_TIMEOUT_S
    stream = _stream(Spy())
    client = _Connections([_line(1)], stream.close)
    _reader(client, stream)
    assert client.asked[0] == (
        "/api/v1/namespaces/agents/pods/agent-0/log",
        log_query(SESSION),
        MAX_LINE_BYTES,
        sensor_stream.STREAM_READ_TIMEOUT_S,
    )


def test_a_quiet_healthy_sensor_is_never_declared() -> None:
    """Sixty seconds without a line, heartbeats every 30 s: nothing is declared."""
    spy = Spy()
    clock = Clock()
    stream = _stream(spy, clock)
    assert stream.feed(_line(1, "sensors", "heartbeat", _beat())) == "heartbeat"
    for n in range(2, 6):
        clock.now += 30
        stream.check()
        assert stream.feed(_line(n, "sensors", "heartbeat", _beat())) == "heartbeat"
    clock.now += 60
    stream.check()
    assert spy.statuses == []


def test_the_client_waits_the_stream_read_timeout_not_the_config_one(
    api: FakeApi, tmp_path: Path
) -> None:
    import threading

    hang = threading.Event()
    api.answer = lambda seen: Reply(body=b"one\n", chunked=True, hang=hang)
    token = tmp_path / "token"
    token.write_text("token-a.part-1\n", encoding="ascii")
    config = ApiConfig(server=api.url, ca_file=api.tls.ca, token_file=token, timeout_s=0.3)
    client = KubeClient(config)
    timer = threading.Timer(1.0, hang.set)
    timer.start()
    try:
        lines = list(client.stream_lines("/api/v1/x/log", None, 50, read_timeout_s=5.0))
    finally:
        timer.cancel()
        hang.set()
    assert lines == [b"one"]


def test_a_dropped_connection_reconnects_and_resumes_without_duplicates() -> None:
    spy = Spy()
    stream = _stream(spy)
    client = _Connections(
        [_line(1), _line(2), TransportError("GET failed: TimeoutError")],
        [_line(1), _line(2), _line(3)],  # the log again from its start, then one new line
        stream.close,
    )
    pauses = _reader(client, stream)
    assert [r[4] for r in spy.records] == ["1765411200.5"] * 3
    assert stream.counts["recorded"] == 3 and stream.counts["rejected"] == 0
    assert spy.statuses == []
    assert pauses == [sensor_stream.RECONNECT_MIN_S] * 2  # a connection with news resets it
    assert len(client.asked) == 3


def test_a_reconnect_that_lost_lines_is_a_gap() -> None:
    spy = Spy()
    stream = _stream(spy)
    client = _Connections([_line(1), _line(2)], [_line(5)], stream.close)
    _reader(client, stream)
    assert spy.statuses == [(SESSION, "DEGRADED", "sequence_gap")]
    assert stream.counts["gaps"] == 1


def test_a_replay_after_new_lines_is_still_rejected() -> None:
    """Only the lines already read, at the start of a reconnection, are skipped as duplicates."""
    spy = Spy()
    stream = _stream(spy)
    client = _Connections([_line(1), _line(2)], [_line(1), _line(3), _line(2)], stream.close)
    _reader(client, stream)
    assert stream.counts["rejected"] == 1
    assert spy.statuses == [(SESSION, "DEGRADED", "line_rejected")]


def test_reconnections_back_off_and_a_dead_log_is_unavailable_until_the_close() -> None:
    spy = Spy()
    stream = _stream(spy)
    quiet = [[TransportError("GET failed: ConnectionRefusedError")] for _ in range(8)]
    client = _Connections([_line(1)], *quiet, stream.close)
    pauses = _reader(client, stream)
    assert pauses[0] == sensor_stream.RECONNECT_MIN_S
    assert pauses == sorted(pauses) and max(pauses) == sensor_stream.RECONNECT_MAX_S
    assert spy.statuses == [(SESSION, "UNAVAILABLE", "stream_unavailable")]  # once
    assert len(client.asked) == 10


def test_the_reader_stops_at_the_close_without_reconnecting() -> None:
    stream = _stream(Spy())
    stream.close()
    client = _Connections()
    assert _reader(client, stream) == []
    assert client.asked == []


def test_a_closed_stream_wakes_a_pause() -> None:
    import threading

    stream = _stream(Spy())
    threading.Timer(0.1, stream.close).start()
    assert stream.wait(10.0) is True
    assert _stream(Spy()).wait(0.01) is False


@pytest.mark.parametrize("bad", [0, -1.0, float("nan"), float("inf"), True, "5"])
def test_the_stream_read_timeout_must_be_a_positive_number(
    api: FakeApi, tmp_path: Path, bad: Any
) -> None:
    token = tmp_path / "token"
    token.write_text("token-a.part-1\n", encoding="ascii")
    client = KubeClient(ApiConfig(server=api.url, ca_file=api.tls.ca, token_file=token))
    with pytest.raises(ValueError):
        list(client.stream_lines("/api/v1/x/log", None, 50, read_timeout_s=bad))
    assert api.requests == []


# --- a declaration is kept until it is sent ---------------------------------------


class _Flaky:
    """A status channel that fails its first ``failures`` calls with a wire error."""

    def __init__(self, failures: int) -> None:
        self.failures = failures
        self.sent: list[tuple[str, str, str]] = []

    def __call__(self, session_id: str, status: str, reason: str) -> None:
        from bladerunner.controller.wire import WireError

        if self.failures > 0:
            self.failures -= 1
            raise WireError("the engine socket dropped the connection")
        self.sent.append((session_id, status, reason))


def test_a_declaration_lost_on_the_wire_is_sent_again() -> None:
    spy, flaky, clock = Spy(), _Flaky(1), Clock()
    stream = SensorStream(SESSION, spy.record, flaky, clock=clock)
    stream.feed(_line(1))
    stream.feed(_line(5))  # a gap: DEGRADED sequence_gap, lost on the wire
    assert flaky.sent == []
    stream.check()  # the next check sends it again
    assert flaky.sent == [(SESSION, "DEGRADED", "sequence_gap")]
    stream.check()
    stream.feed(_line(9))  # another gap: declared once only
    assert flaky.sent == [(SESSION, "DEGRADED", "sequence_gap")]


def test_a_declaration_is_kept_until_it_is_sent_or_the_session_ends() -> None:
    """A status is never given up while the session runs; the close ends it."""
    spy, flaky = Spy(), _Flaky(200)
    stream = SensorStream(SESSION, spy.record, flaky, clock=Clock())
    stream.feed(b"not json")
    for _ in range(199):
        stream.check()
    assert flaky.sent == [] and stream.pending() == [("DEGRADED", "line_rejected")]
    assert stream.feed(_line(1)) == "recorded"  # the stream goes on
    stream.check()  # the 201st try goes through
    assert flaky.sent == [(SESSION, "DEGRADED", "line_rejected")]
    assert stream.pending() == []


def test_a_declaration_the_engine_has_no_session_for_closes_the_stream() -> None:
    def gone(session_id: str, status: str, reason: str) -> None:
        raise RequestRefused("no_session")

    stream = SensorStream(SESSION, Spy().record, gone, clock=Clock())
    stream.feed(b"not json")
    assert stream.closed


def test_a_declaration_is_not_sent_after_the_close() -> None:
    spy, flaky = Spy(), _Flaky(1)
    stream = SensorStream(SESSION, spy.record, flaky, clock=Clock())
    stream.feed(b"not json")
    stream.close()
    stream.check()
    assert flaky.sent == []


# --- the heartbeat is checked on its own timer --------------------------------------


def _endless(stream: SensorStream, line: Any) -> Iterator[bytes | None]:
    """One connection that never ends while the stream is open: ``line(n)`` every few ms, or
    nothing at all (a line without its newline, held open)."""
    import time

    n = 0
    while not stream.closed:
        time.sleep(0.005)
        n += 1
        if line is not None:
            yield line(n)


class _Held:
    def __init__(self, stream: SensorStream, line: Any) -> None:
        self.stream, self.line = stream, line

    def stream_lines(self, *args: Any, **kwargs: Any) -> Iterator[bytes | None]:
        return _endless(self.stream, self.line)


@pytest.mark.parametrize(
    "line",
    [
        lambda n: b"garbage that is not json",
        lambda n: _line(2**53 - 1) if n == 1 else _line(7),  # a seq jump, then only replays
        None,  # an endless line: nothing ever arrives
    ],
    ids=["garbage", "seq_jump_then_replays", "endless_line"],
)
def test_a_connection_held_open_without_heartbeats_is_unavailable(line: Any) -> None:
    import threading
    import time

    spy = Spy()
    stream = SensorStream(
        SESSION, spy.record, spy.status, clock=time.monotonic, heartbeat_timeout_s=0.3
    )
    reader = threading.Thread(
        target=sensor_stream.read_sensor,
        args=(_Held(stream, line), "agents", "agent-0", stream),
        kwargs={"confirm": lambda: None},
    )
    timer = threading.Thread(target=sensor_stream.keep_checking, args=(stream, 0.05))
    reader.start()
    timer.start()
    try:
        deadline = time.monotonic() + 10
        while (SESSION, "UNAVAILABLE", "heartbeat_missing") not in spy.statuses:
            assert time.monotonic() < deadline, spy.statuses
            time.sleep(0.02)
    finally:
        stream.close()
        reader.join(5)
        timer.join(5)
    assert not reader.is_alive() and not timer.is_alive()


def test_the_timer_stops_at_the_close() -> None:
    import threading

    stream = _stream(Spy())
    timer = threading.Thread(target=sensor_stream.keep_checking, args=(stream, 30.0))
    timer.start()
    stream.close()
    timer.join(5)
    assert not timer.is_alive()
    with pytest.raises(ValueError):
        sensor_stream.keep_checking(stream, 0)


# --- --until: the session's expiry ends the reading ------------------------------------------------


def test_the_stream_closes_at_the_sessions_expiry_and_an_extension_moves_it() -> None:
    spy, clock = Spy(), Clock()
    wall = [100.0]
    stream = SensorStream(
        SESSION, spy.record, spy.status, clock=clock, expires_at=160.0, wall=lambda: wall[0]
    )
    wall[0] = 150.0
    stream.check()
    assert not stream.closed
    stream.extend(260.0)
    wall[0] = 200.0
    stream.check()
    assert not stream.closed
    wall[0] = 260.0
    clock.now += 10_000  # long silent too: nothing is declared after the expiry
    stream.check()
    assert stream.closed
    assert spy.statuses == []
    assert stream.feed(_line(1)) == "closed"


# --- a terminated sensor's log is not read again and again ------------------------


def test_after_the_sensor_terminated_the_log_is_read_no_more() -> None:
    spy = Spy()
    stream = _stream(spy)
    client = _Connections([_line(1), _line(2)])  # the log ends: the container stopped
    asked: list[int] = []

    def terminated() -> bool:
        asked.append(1)
        return True

    pauses = sensor_stream.read_sensor(
        client,
        "agents",
        "agent-0",
        stream,
        confirm=lambda: None,
        pause=lambda s: False,
        terminated=terminated,
    )
    assert pauses is None
    assert len(client.asked) == 1 and asked == [1]
    assert spy.statuses == [(SESSION, "UNAVAILABLE", "sensor_terminated")]
    assert stream.counts["recorded"] == 2


def test_a_failed_read_of_a_terminated_sensor_is_drained_once() -> None:
    spy = Spy()
    stream = _stream(spy)
    client = _Connections(
        [_line(1), TransportError("GET failed: ConnectionResetError")],
        [_line(1), _line(2), _line(3)],  # the whole log, once more: the lines the failure cut
    )
    sensor_stream.read_sensor(
        client,
        "agents",
        "agent-0",
        stream,
        confirm=lambda: None,
        pause=lambda s: False,
        terminated=lambda: True,
    )
    assert len(client.asked) == 2
    assert stream.counts["recorded"] == 3 and stream.counts["duplicates"] == 1
    assert spy.statuses == [(SESSION, "UNAVAILABLE", "sensor_terminated")]


def test_a_sensor_whose_state_cannot_be_read_is_read_again() -> None:
    spy = Spy()
    stream = _stream(spy)
    client = _Connections([_line(1)], [_line(2)], stream.close)

    def unknown() -> bool:
        raise TransportError("GET failed: TimeoutError")

    sensor_stream.read_sensor(
        client,
        "agents",
        "agent-0",
        stream,
        confirm=lambda: None,
        pause=lambda s: stream.closed,
        terminated=unknown,
    )
    assert len(client.asked) == 3
    assert spy.statuses == []


def test_a_failing_check_does_not_stop_the_timer() -> None:
    calls: list[int] = []

    class Broken(SensorStream):
        def check(self) -> None:
            calls.append(1)
            if len(calls) == 2:
                self.close()
            raise RuntimeError("broken")

    stream = Broken(SESSION, Spy().record, Spy().status, clock=Clock())
    sensor_stream.keep_checking(stream, 0.01)
    assert len(calls) == 2


# --- a fresh stream per sensor ----------------------------------------------------


def test_the_log_of_an_extensions_sensor_is_its_own() -> None:
    assert sensor_stream.log_query(SESSION, 3) == {
        "container": f"br-sensor-{SESSION}-3",
        "follow": "true",
    }
    with pytest.raises(ValueError):
        sensor_stream.log_query(SESSION, 99)


# --- a fresh stream per sensor, and the hand-over ---------------------------------


def test_a_stream_reads_the_log_of_its_own_generation() -> None:
    spy = Spy()
    stream = SensorStream(SESSION, spy.record, spy.status, clock=Clock(), generation=2)
    assert stream.generation == 2
    client = _Connections([_line(1)])
    sensor_stream.read_sensor(
        client,
        "agents",
        "agent-0",
        stream,
        confirm=lambda: None,
        pause=lambda s: False,
        terminated=lambda: True,
    )
    assert client.asked[0][1] == {"container": f"br-sensor-{SESSION}-2", "follow": "true"}


def test_a_sensor_read_again_skips_what_was_read() -> None:
    """W1: an extension after the expiry close reads the same sensor again (one per pod)."""
    spy = Spy()
    stream = SensorStream(SESSION, spy.record, spy.status, clock=Clock(), after_seq=2)
    stream.reconnected()
    assert stream.feed(_line(1)) == "duplicate"
    assert stream.feed(_line(2)) == "duplicate"
    assert stream.feed(_line(3)) == "recorded"
    assert spy.statuses == []


@pytest.mark.parametrize("after_seq", [0, -1, True, 1.0, 2**53])
def test_after_seq_must_be_a_seq(after_seq: object) -> None:
    with pytest.raises(ValueError):
        SensorStream(SESSION, Spy().record, Spy().status, after_seq=after_seq)  # type: ignore[arg-type]


def test_a_sensor_whose_pod_is_gone_is_declared_with_that_code() -> None:
    """The reader's ``terminated`` may name its code: the pod is gone."""
    spy = Spy()
    stream = _stream(spy)
    client = _Connections([_line(1)])
    sensor_stream.read_sensor(
        client,
        "agents",
        "agent-0",
        stream,
        confirm=lambda: None,
        pause=lambda s: False,
        terminated=lambda: "target_gone",
    )
    assert spy.statuses == [(SESSION, "UNAVAILABLE", "target_gone")]
    assert len(client.asked) == 1


# --------------------------------------------------------------------------------------------------


def test_a_retrying_stream_only_sends_its_statuses_then_ends() -> None:
    """The stream of an extension sensor that was never attached declares no
    heartbeat; once its statuses are sent it closes, so its timer ends."""
    spy, flaky, clock = Spy(), _Flaky(1), Clock()
    stream = SensorStream(SESSION, spy.record, flaky, clock=clock, generation=1)
    stream.retry_only()
    assert stream.retrying
    stream.ended("extension_sensor_not_attached")  # lost on the wire
    clock.now += 10_000
    stream.check()
    assert flaky.sent == [(SESSION, "UNAVAILABLE", "extension_sensor_not_attached")]
    assert stream.closed  # sent: nothing left, so the timer ends


def test_a_gap_is_declared_degraded() -> None:
    spy = Spy()
    stream = _stream(spy)
    stream.degraded("handover_gap")
    stream.degraded("handover_gap")
    assert spy.statuses == [(SESSION, "DEGRADED", "handover_gap")]
    stream.close()
    stream.degraded("other")
    assert len(spy.statuses) == 1


# --- an engine socket error never loses an observation silently --------------------


class _SocketDown(Spy):
    """The engine socket refuses the record of the line of pid ``down`` once (OSError)."""

    def __init__(self, error: OSError, down: int = 22) -> None:
        super().__init__()
        self.error = error
        self.down = down

    def record(self, session_id: str, source: str, type: str, payload: Any, at: Any) -> str:
        if payload.get("pid") == self.down and self.error is not None:
            error, self.error = self.error, None  # type: ignore[assignment]
            raise error
        return super().record(session_id, source, type, payload, at)


def _pid_line(seq: int, pid: int) -> bytes:
    return _line(seq, data={"argv": ["x"], "pid": pid, "uid": 10001})


@pytest.mark.parametrize(
    "error",
    [
        ConnectionRefusedError(111, "refused"),
        BrokenPipeError(32, "pipe"),
        FileNotFoundError(2, "x"),
    ],
)
def test_a_record_lost_on_the_engine_socket_is_declared_and_read_again(error: OSError) -> None:
    """Three lines, the engine socket fails on the second. It is declared
    DEGRADED (record_failed), the connection ends without taking the line, and the next one,
    which gives the log again from its start, records it: nothing is lost in silence."""
    spy = _SocketDown(error)
    stream = _stream(spy)
    lines = [_pid_line(1, 11), _pid_line(2, 22), _pid_line(3, 33)]
    client = _Connections(list(lines), list(lines), stream.close)
    _reader(client, stream)
    assert [record[3]["pid"] for record in spy.records] == [11, 22, 33]
    assert spy.statuses == [(SESSION, "DEGRADED", "record_failed")]
    assert stream.counts["duplicates"] == 1  # the first line, given again
    assert stream.counts["gaps"] == 0


def test_a_record_the_wire_drops_is_not_taken_either() -> None:
    from bladerunner.controller.wire import WireError

    spy = _SocketDown(WireError("dropped"))  # type: ignore[arg-type]
    stream = _stream(spy)
    assert stream.feed(_pid_line(1, 11)) == "recorded"
    assert stream.feed(_pid_line(2, 22)) == "retry"
    assert stream.last_seq == 1
    assert spy.statuses == [(SESSION, "DEGRADED", "record_failed")]


# --- a flood does not hold the heartbeats back (security review C-m3: the reader's queue) ---------


class Slow:
    """The path of a line past the reader (normalizer, redaction worker, the engine's socket and
    its disk), which takes ``cost_s`` of the clock; the reader is one, and in order."""

    def __init__(self, clock: Clock, cost_s: float) -> None:
        self.clock, self.cost_s = clock, cost_s
        self.came: dict[str, list[float]] = {
            "exec": [],
            "net": [],
            "heartbeat": [],
            "inventory": [],
        }
        self.statuses: list[tuple[str, str]] = []

    def record(self, session_id: str, source: str, kind: str, payload: Any, at: Any) -> str:
        self.clock.now += self.cost_s
        self.came[kind].append(self.clock.now)
        return "events/000001"

    def status(self, session_id: str, state: str, code: str) -> None:
        self.statuses.append((state, code))


def _flooded(kind: str, per_scan: int, scans: int, cost_s: float) -> tuple[Slow, list[float]]:
    """The lines of a sensor that finds ``per_scan`` new things at each poll, read in their order
    by a reader that is never before the sensor. Returns also how late each heartbeat and each
    inventory was stored."""
    clock = Clock()
    path = Slow(clock, cost_s)
    stream = SensorStream(SESSION, path.record, path.status, clock=clock)
    began, seq, late = clock.now, 0, []
    for scan in range(1, scans + 1):
        printed = began + 2.0 * scan
        clock.now = max(clock.now, printed)
        lines = [(kind, None)] * per_scan
        if scan % 30 == 0:
            lines.append(("inventory", {"processes": []}))
        if scan % 15 == 0:
            lines.append(("heartbeat", _beat()))
        for found, data in lines:
            seq += 1
            source = "sensors" if found == "heartbeat" else "pod"
            stream.feed(_line(seq, source, found, data))
            if found != kind:
                late.append(clock.now - printed)
    return path, late


@pytest.mark.parametrize("kind", ["exec", "net"])
def test_a_flood_does_not_hold_the_heartbeats_and_inventories_back(kind: str) -> None:
    """The suspect starts 1000 processes a second for ten minutes and each line costs 10 ms past
    the reader: read one by one, the last heartbeat would come an hour late. A heartbeat older than
    90 s verifies nothing."""
    path, late = _flooded(kind, per_scan=2000, scans=300, cost_s=0.01)
    assert len(path.came["heartbeat"]) == 20 and len(path.came["inventory"]) == 10
    assert max(late) < 10
    assert path.statuses == [("DEGRADED", "events_shed")]


def test_what_the_reader_sheds_the_session_would_have_dropped() -> None:
    """More than the session's own rate always reaches it, so nothing it would store is lost here,
    and it counts drops as before."""
    from bladerunner.hunt.sensor_limits import SensorLimits

    assert sensor_stream.EVENT_RATE > SensorLimits().rate
    assert sensor_stream.EVENT_BURST > SensorLimits().burst
    path, _ = _flooded("exec", per_scan=2000, scans=30, cost_s=0.0)
    assert len(path.came["exec"]) >= 60 * SensorLimits().rate + SensorLimits().burst


def test_a_sensor_within_the_rate_loses_no_line() -> None:
    path, _ = _flooded("exec", per_scan=100, scans=300, cost_s=0.001)
    assert len(path.came["exec"]) == 100 * 300
    assert path.statuses == []


def test_a_quiet_hour_does_not_save_up_a_longer_burst() -> None:
    """Review RR2-4: the bucket is never over ``EVENT_BURST``."""
    clock, spy = Clock(), Spy()
    stream = SensorStream(SESSION, spy.record, spy.status, clock=clock)
    assert stream.feed(_line(1)) == "recorded"
    clock.now += 3600
    done = [stream.feed(_line(n)) for n in range(2, sensor_stream.EVENT_BURST + 52)]
    assert done == ["recorded"] * sensor_stream.EVENT_BURST + ["shed"] * 50


def test_a_flood_whose_status_cannot_be_sent_costs_no_call_for_each_line() -> None:
    """Review RR2-3: shedding is what keeps the heartbeats on time, so a line shed costs nothing:
    the status that failed is sent again by ``check``, as any other."""
    tried: list[str] = []
    spy, fails = Spy(), True

    def status(session_id: str, state: str, code: str) -> None:
        tried.append(code)
        if fails:
            raise OSError("the engine socket is down")

    stream = SensorStream(SESSION, spy.record, status, clock=Clock())
    for n in range(1, sensor_stream.EVENT_BURST + 2001):
        stream.feed(_line(n))
    assert stream.counts["shed"] == 2000 and tried == ["events_shed"]
    stream.check()
    assert tried == ["events_shed"] * 2 and stream.pending() == [("DEGRADED", "events_shed")]
    fails = False
    stream.check()
    stream.check()
    assert tried == ["events_shed"] * 3 and stream.pending() == []


def test_a_shed_line_is_taken_and_counted() -> None:
    """It leaves no gap, and a log read again from its start skips it."""
    spy = Spy()
    stream = _stream(spy)
    done = [stream.feed(_line(n)) for n in range(1, sensor_stream.EVENT_BURST + 3)]
    assert done[-2:] == ["shed", "shed"]
    assert stream.counts["shed"] == 2 and stream.counts["gaps"] == 0
    assert stream.last_seq == sensor_stream.EVENT_BURST + 2
    assert stream.feed(_line(sensor_stream.EVENT_BURST + 3, "sensors", "heartbeat", _beat())) == (
        "heartbeat"
    )
