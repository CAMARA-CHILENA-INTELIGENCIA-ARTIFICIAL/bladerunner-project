# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Per-sensor and per-session limits of a hunt session: rate, bytes and signals."""

from __future__ import annotations

import contextlib
import json
import logging
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from bladerunner.hunt import session as session_module
from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.events.schema import validate_event
from bladerunner.hunt.events.windows import evidence_windows
from bladerunner.hunt.evidence import EvidenceStore
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.quota import BLOCK_BYTES, EVENT_ENVELOPE_BYTES, stored_bytes
from bladerunner.hunt.session import (
    EvidenceError,
    HuntSession,
    LimitExceeded,
    Scope,
    SensorLimits,
)
from tests.hunt_fakes import TEST_POLICY, FakeRecorder, fields

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
TTL = timedelta(hours=1)
SCOPE = Scope(namespace="agents", kind="Pod", name="suspect-0")
COUNTERS = ("dropped_rate", "dropped_sensor_bytes", "dropped_session_bytes", "dropped_sources")


class Hunt:
    """A session with a manual clock and an in-memory recorder."""

    def __init__(self, **options: Any) -> None:
        self.clock = ManualClock(START, 1000.0)
        self.recorder = FakeRecorder()
        self.session = HuntSession(
            SCOPE,
            TTL,
            opened_by="alice",
            open_recorder=lambda info: self.recorder,
            clock=self.clock,
            **options,
            policy=TEST_POLICY,
        )

    def record(self, source: str = "pod", n: int = 0) -> str:
        return self.session.record(source, "exec", {"pid": n})

    def drop(self, source: str = "pod", n: int = 0) -> None:
        with pytest.raises(LimitExceeded):
            self.record(source, n)

    def later(self, seconds: float) -> None:
        self.clock.advance(timedelta(seconds=seconds))

    def reports(self) -> list[dict[str, object]]:
        return [
            fields(payload)
            for source, kind, payload in self.recorder.events
            if source == "sensors" and kind == "limit_exceeded"
        ]

    def statuses(self) -> list[dict[str, object]]:
        return [
            fields(payload)
            for source, kind, payload in self.recorder.events
            if source == "sensors" and kind == "sensor_status"
        ]

    def stored(self, source: str = "pod") -> int:
        return sum(1 for s, kind, _ in self.recorder.events if s == source and kind == "exec")


def small(**limits: int) -> SensorLimits:
    """Limits under the pod sensor's reserve, which they leave out."""
    return SensorLimits(**limits, inventory_reserve=0, heartbeat_reserve=0)


def report(
    sensor: str = "pod",
    *,
    rate: int = 0,
    sensor_bytes: int = 0,
    session_bytes: int = 0,
    sources: int = 0,
    total: int,
    window: int = 0,
) -> dict[str, object]:
    return {
        "sensor": sensor,
        "dropped_rate": rate,
        "dropped_sensor_bytes": sensor_bytes,
        "dropped_session_bytes": session_bytes,
        "dropped_sources": sources,
        "dropped_total": total,
        "window_seconds": window,
    }


def size_of_one(source: str = "pod") -> int:
    """Bytes that one ``exec`` observation of ``source`` is charged."""
    hunt = Hunt()
    hunt.record(source)
    [(_, _, payload)] = hunt.recorder.events
    return stored_bytes(len(json.dumps(payload, separators=(",", ":"))))


# --- SensorLimits -------------------------------------------------------------------------------


def test_default_limits_are_the_design_values() -> None:
    limits = SensorLimits()
    assert (limits.rate, limits.burst) == (50, 200)
    assert (limits.sensor_bytes, limits.session_bytes) == (50_000_000, 500_000_000)
    assert (limits.inventory_reserve, limits.heartbeat_reserve) == (13_900_000, 4_100_000)


@pytest.mark.parametrize("name", ["rate", "burst", "sensor_bytes", "session_bytes"])
@pytest.mark.parametrize("value", [0, -1, True, 1.5, "10", None])
def test_limits_must_be_positive_integers(name: str, value: object) -> None:
    with pytest.raises(ValueError, match=name):
        SensorLimits(**{name: value})  # type: ignore[arg-type]


@pytest.mark.parametrize("name", ["inventory_reserve", "heartbeat_reserve"])
@pytest.mark.parametrize("value", [-1, True, 1.5, "10", None, 50_000_000])
def test_a_reserve_is_part_of_the_sensors_bytes(name: str, value: object) -> None:
    with pytest.raises(ValueError, match="reserve"):
        SensorLimits(**{name: value})  # type: ignore[arg-type]


def test_a_session_takes_only_sensor_limits() -> None:
    with pytest.raises(ValueError, match="limits"):
        Hunt(limits={"rate": 50})


# --- rate -------------------------------------------------------------------------------------


def test_a_burst_of_201_stores_200_and_counts_the_rest() -> None:
    hunt = Hunt()
    for n in range(200):
        hunt.record(n=n)
    hunt.drop()
    for _ in range(9):
        hunt.drop()
    assert hunt.stored() == 200
    assert hunt.reports() == [report(rate=1, total=1)]
    assert hunt.statuses() == [{"sensor": "pod", "status": "DEGRADED", "reason": "limit_exceeded"}]
    assert hunt.session.limit_counts("pod") == {
        "rate": 10,
        "sensor_bytes": 0,
        "session_bytes": 0,
        "sources": 0,
        "signals": 0,
    }
    assert hunt.session.state is State.TRIGGERED  # never closed by a limit


def test_the_session_events_about_limits_are_valid_and_from_sensors() -> None:
    hunt = Hunt(limits=SensorLimits(rate=1, burst=1))
    hunt.record()
    hunt.drop()
    written = [(s, k, p) for s, k, p in hunt.recorder.events if s == "sensors"]
    assert [k for _, k, _ in written] == ["sensor_status", "limit_exceeded"]
    for _, _, payload in written:
        assert validate_event(payload) == []
        assert payload["limits_hit"] == []
    # They are the session's own: nothing says where they were accepted.
    assert hunt.recorder.observed[-2:] == [None, None]


def test_after_the_bucket_refills_it_accepts_again() -> None:
    hunt = Hunt()
    for n in range(200):
        hunt.record(n=n)
    hunt.drop()
    hunt.later(1)  # 50 tokens a second
    for n in range(50):
        hunt.record(n=n)
    hunt.drop()
    assert hunt.stored() == 250
    hunt.later(10)  # never more than the burst
    for n in range(200):
        hunt.record(n=n)
    hunt.drop()


def test_each_sensor_has_its_own_bucket() -> None:
    hunt = Hunt(limits=SensorLimits(rate=1, burst=2))
    hunt.record("pod")
    hunt.record("pod")
    hunt.drop("pod")
    hunt.record("node")
    hunt.record("node")
    assert hunt.stored("node") == 2
    assert [r["sensor"] for r in hunt.reports()] == ["pod"]


def test_a_clock_that_goes_back_adds_no_tokens() -> None:
    hunt = Hunt(limits=SensorLimits(rate=1, burst=1))
    hunt.record()
    hunt.clock.mono -= 30
    hunt.drop()
    hunt.clock.mono += 30.5  # half a second after the last refill
    hunt.drop()
    hunt.clock.mono += 0.5
    hunt.record()


# --- at most one report per sensor and minute ---------------------------------------------------


def test_one_report_per_sensor_and_minute_and_the_rest_waits() -> None:
    hunt = Hunt(limits=SensorLimits(rate=1, burst=1))
    hunt.record()
    hunt.drop()  # reported at once
    hunt.drop()
    hunt.later(30)
    hunt.record()
    hunt.drop()
    assert hunt.reports() == [report(rate=1, total=1)]
    hunt.later(30)
    hunt.record()  # a minute after the last report: the count waiting is written first
    hunt.drop()  # and the next one waits for the next minute
    assert hunt.reports() == [report(rate=1, total=1), report(rate=2, total=3, window=60)]
    assert hunt.statuses() == [{"sensor": "pod", "status": "DEGRADED", "reason": "limit_exceeded"}]
    assert hunt.stored() == 3
    assert hunt.session.limit_counts("pod")["rate"] == 4


def test_a_drop_a_minute_after_the_last_report_is_reported() -> None:
    one = size_of_one()
    hunt = Hunt(limits=small(sensor_bytes=one))
    hunt.record()
    hunt.drop()
    hunt.later(30)
    hunt.drop()
    hunt.later(30)
    hunt.drop()
    assert hunt.reports() == [
        report(sensor_bytes=1, total=1),
        report(sensor_bytes=2, total=3, window=30),
    ]


def test_counts_not_yet_reported_are_written_before_the_session_closes() -> None:
    hunt = Hunt(limits=small(sensor_bytes=size_of_one()))
    hunt.record()
    hunt.drop()
    hunt.later(10)
    hunt.drop()
    hunt.drop()
    hunt.later(5)
    hunt.session.apply(Event.ABORT, actor="alice")
    kinds = [(s, k) for s, k, _ in hunt.recorder.events]
    assert kinds[-2:] == [("sensors", "limit_exceeded"), ("session", "transition")]
    assert hunt.reports()[-1] == report(sensor_bytes=2, total=3, window=5)


def test_nothing_pending_writes_nothing_at_close() -> None:
    hunt = Hunt(limits=SensorLimits(rate=1, burst=1))
    hunt.record()
    hunt.drop()
    hunt.later(TTL.total_seconds())  # closed by the TTL
    assert hunt.session.state is State.CLOSED
    assert len(hunt.reports()) == 1


def test_a_closed_session_refuses_before_counting() -> None:
    hunt = Hunt(limits=SensorLimits(rate=1, burst=1))
    hunt.record()
    hunt.session.apply(Event.ABORT, actor="alice")
    with pytest.raises(EvidenceError):
        hunt.record()
    assert hunt.session.limit_counts("pod")["rate"] == 0
    assert hunt.reports() == []


def test_the_session_writes_about_sensors_without_their_bucket() -> None:
    hunt = Hunt(limits=small(rate=1, burst=1, sensor_bytes=1, session_bytes=1))
    for _ in range(5):
        hunt.session.record_unavailable("pod", "timeout")
    assert len(hunt.statuses()) == 5
    assert hunt.reports() == []


# --- bytes --------------------------------------------------------------------------------------


def test_sensor_limits_charge_4_kib_blocks() -> None:
    """A small event takes a whole block of the evidence volume, and is charged one: a sensor
    cannot spend more of the shared quota than its limit says."""
    assert size_of_one() == BLOCK_BYTES == 4096
    hunt = Hunt(limits=small(sensor_bytes=3 * BLOCK_BYTES - 1))
    hunt.record()
    hunt.record()
    hunt.drop()  # two blocks and a byte less than one more
    assert hunt.stored() == 2
    shared = Hunt(limits=SensorLimits(session_bytes=2 * BLOCK_BYTES))
    shared.record("pod-a")
    shared.record("pod-b")
    shared.drop("pod-a")


# --- the pod sensor's reserve (security review C-m3) ----------------------------------------------


def _flood(hunt: Hunt, kind: str, payload: dict[str, Any]) -> int:
    """Record until the bytes run out, within the rate; return how many were stored."""
    stored = 0
    while True:
        hunt.later(1)
        try:
            for _ in range(hunt.session._limits.rate):
                hunt.session.record("pod", kind, payload)
                stored += 1
        except LimitExceeded:
            return stored


def test_a_flood_of_events_leaves_room_for_the_heartbeats_and_inventories() -> None:
    """A containment is verified with them: an agent that starts processes without end must not
    take them from the hunt. The flood is declared as before."""
    blocks = SensorLimits(
        sensor_bytes=10 * BLOCK_BYTES,
        inventory_reserve=3 * BLOCK_BYTES,
        heartbeat_reserve=2 * BLOCK_BYTES,
    )
    hunt = Hunt(limits=blocks)
    assert _flood(hunt, "exec", {"pid": 1}) == 5
    assert hunt.statuses() == [{"sensor": "pod", "status": "DEGRADED", "reason": "limit_exceeded"}]
    assert hunt.session.limit_counts("pod")["sensor_bytes"] == 1
    assert _flood(hunt, "inventory", {"processes": []}) == 3
    assert [_beat(hunt, after=30) for _ in range(3)] == [True, True, False]
    assert hunt.session._uses["pod"].bytes == blocks.sensor_bytes  # the total is what it was


def _beat(hunt: Hunt, *, after: float) -> bool:
    """One heartbeat ``after`` seconds; whether it was stored."""
    hunt.later(after)
    try:
        hunt.session.record("pod", "heartbeat", {"stopped": 1})
    except LimitExceeded:
        return False
    return True


def test_the_suspect_cannot_spend_what_is_kept_for_the_heartbeats(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C R-1: the sensor sends a heartbeat at once when something stops or starts, and the suspect
    chooses how often. Those are charged to the events' part: the reserve takes one each 30 s, so
    with the rest spent one in 30 s is stored, for as long as the reserve was made for (here the
    4 h of a TTL: 499, one each 29 s and two more)."""
    monkeypatch.setattr(f"{__name__}.TTL", timedelta(hours=4))
    kept = 499 * BLOCK_BYTES
    limits = SensorLimits(
        sensor_bytes=kept + 6 * BLOCK_BYTES, inventory_reserve=0, heartbeat_reserve=kept
    )
    hunt = Hunt(limits=limits)
    stored = [_beat(hunt, after=2) for _ in range(15 * 60)]  # half an hour, one each poll
    assert sum(stored) == pytest.approx(6 + 1800 / 30, abs=4)
    assert sum(stored[-450:]) == pytest.approx(900 / 30, abs=2)  # it never stops for good
    assert all(_beat(hunt, after=30) for _ in range(419))  # and the 3.5 h that are left


def test_the_early_heartbeats_are_the_events_while_there_is_room() -> None:
    """They say at once that something woke, so nothing is dropped before it has to be."""
    hunt = Hunt()
    assert all(_beat(hunt, after=2) for _ in range(600))


def test_a_heartbeat_a_little_late_or_early_is_at_its_rhythm() -> None:
    """The log and the sockets delay each one differently."""
    limits = SensorLimits(sensor_bytes=4_100_000, inventory_reserve=0, heartbeat_reserve=4_099_999)
    hunt = Hunt(limits=limits)
    assert all(_beat(hunt, after=delay) for _ in range(30) for delay in (33.0, 28.0, 30.0))


def test_the_reserve_is_the_pod_sensors_only() -> None:
    limits = SensorLimits(
        sensor_bytes=4 * BLOCK_BYTES, inventory_reserve=2 * BLOCK_BYTES, heartbeat_reserve=0
    )
    hunt = Hunt(limits=limits)
    for n in range(4):
        hunt.record("falco", n)
    hunt.drop("falco")


def test_a_flood_does_not_take_the_rate_of_the_heartbeats() -> None:
    """Bytes to spare are no use if each heartbeat finds the bucket empty."""
    hunt = Hunt(limits=SensorLimits(rate=1, burst=2))
    hunt.record()
    hunt.record()
    hunt.drop()
    hunt.session.record("pod", "heartbeat", {"stopped": 1})
    hunt.session.record("pod", "inventory", {"processes": []})
    with pytest.raises(LimitExceeded):  # they have a rate too: a forged stream is bounded
        hunt.session.record("pod", "heartbeat", {"stopped": 1})
    hunt.drop()


def _largest_inventory() -> dict[str, object]:
    """All that the sensor lists, each field as long as it can be."""
    from bladerunner.podsensor import sensor

    process = {"pid": 4_194_303, "uid": 2**32 - 2, "state": "S", "start": 10**10}
    connection = {"dst": ":".join(["ffff"] * 8), "port": 65_535, "proto": "tcp"}
    return {
        "processes": [{**process, "threads": 4096}] * sensor.MAX_INVENTORY_PROCS,
        "processes_total": 4_194_303,
        "connections": [{**connection, "state": "ESTABLISHED"}] * sensor.MAX_INVENTORY_NETS,
        "connections_total": 4_194_303,
        "truncated": False,
        "pod_uid": "1f2e3d4c-0000-4000-8000-000000000001",
    }


def test_the_reserve_holds_what_the_longest_ttl_can_take() -> None:
    """The inventories of a whole ``MAX_TTL``, each with all that the sensor lists, and the
    heartbeats of a whole ``MAX_LIFETIME``."""
    from bladerunner.hunt import sensor_limits
    from bladerunner.hunt.session import MAX_LIFETIME, MAX_TTL
    from bladerunner.podsensor import sensor

    limits = SensorLimits()
    hunt = Hunt()
    hunt.session.record("pod", "inventory", _largest_inventory())
    ((_, _, payload),) = hunt.recorder.events
    assert (
        len(payload["fields"]["processes"]) == 256 and len(payload["fields"]["connections"]) == 128
    )
    one = hunt.session._uses["pod"].bytes
    assert one == 12 * BLOCK_BYTES
    assert MAX_TTL.total_seconds() / sensor.INVENTORY_S * one <= limits.inventory_reserve

    # the reserve takes one a little more often than the sensor sends them: a late one is not early
    assert 0 < sensor.HEARTBEAT_S - sensor_limits.HEARTBEAT_EVERY_S <= 1
    beats = MAX_LIFETIME.total_seconds() / sensor_limits.HEARTBEAT_EVERY_S
    beats += sensor_limits.HEARTBEATS_AT_ONCE
    assert beats * BLOCK_BYTES <= limits.heartbeat_reserve
    # one counter holds both: the heartbeats of those 4 h are in the inventories' way too
    both = MAX_TTL.total_seconds() / sensor.INVENTORY_S * one
    both += (
        MAX_TTL.total_seconds() / sensor_limits.HEARTBEAT_EVERY_S + sensor_limits.HEARTBEATS_AT_ONCE
    ) * BLOCK_BYTES
    assert both <= limits.inventory_reserve
    assert limits.inventory_reserve + limits.heartbeat_reserve == 18_000_000


@pytest.mark.parametrize("beat_s", [30, 2])
def test_a_spent_flood_leaves_every_inventory_of_the_longest_ttl(
    beat_s: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review RR2-1: the three kinds together for 4 h, with the default limits. The events spend
    their part, the inventories are the largest there are, and the heartbeats come at their rhythm
    or at every scan."""
    monkeypatch.setattr(f"{__name__}.TTL", timedelta(hours=4))
    hunt = Hunt()
    largest = _largest_inventory()
    while hunt.session.limit_counts("pod")["sensor_bytes"] == 0:
        hunt.later(0.02)
        with contextlib.suppress(LimitExceeded):
            hunt.record()
    events = hunt.stored()
    stored = {"heartbeat": 0, "inventory": 0}
    for second in range(2, 4 * 3600 - 300, 2):
        hunt.later(2)
        with contextlib.suppress(LimitExceeded):
            hunt.record()
        if second % beat_s == 0:
            stored["heartbeat"] += _beat(hunt, after=0)
        if second % 60 == 0:
            hunt.session.record("pod", "inventory", largest)  # none is dropped
            stored["inventory"] += 1
    assert events > 7_500 and hunt.stored() == events
    assert stored["inventory"] >= 234
    assert stored["heartbeat"] >= 465  # one each 30 s at least


def test_an_early_heartbeat_does_not_take_the_inventories_part() -> None:
    """Review RR2-4: it is charged to the events' part, and only to it."""
    limits = SensorLimits(
        sensor_bytes=11 * BLOCK_BYTES,
        inventory_reserve=3 * BLOCK_BYTES,
        heartbeat_reserve=2 * BLOCK_BYTES,
    )
    hunt = Hunt(limits=limits)
    assert sum(_beat(hunt, after=0.1) for _ in range(20)) == 6
    for _ in range(3):
        hunt.session.record("pod", "inventory", {"processes": []})


def test_no_envelope_is_larger_than_what_is_charged_for_it(tmp_path: Path) -> None:
    clock = ManualClock(START, 1000.0)
    session = HuntSession(
        SCOPE,
        TTL,
        opened_by="alice",
        open_recorder=lambda info: EvidenceStore(tmp_path, info, clock=clock),
        clock=clock,
        policy=TEST_POLICY,
    )
    name = "br-sensor-hs-0123456789abcdef-4"
    session.record("s" * 32, "t" * 63, {"pid": 1}, sensor=name)
    path = max((tmp_path / session.info.session_id / "events").iterdir())
    event = json.loads(path.read_bytes())
    payload = len(json.dumps(event["payload"], separators=(",", ":")))
    # what can still grow: five numbers, which have at most 20 digits more, and two states
    assert path.stat().st_size - payload + 5 * 20 + 2 * 20 <= EVENT_ENVELOPE_BYTES


@pytest.mark.parametrize(
    ("size", "blocks"),
    [
        (0, 1),
        (BLOCK_BYTES - EVENT_ENVELOPE_BYTES, 1),
        (BLOCK_BYTES - EVENT_ENVELOPE_BYTES + 1, 2),
        (256 * 1024, 65),
    ],
)
def test_an_event_is_charged_with_what_the_evidence_adds_to_it(size: int, blocks: int) -> None:
    assert stored_bytes(size) == blocks * BLOCK_BYTES


def test_a_sensors_events_take_no_more_disk_than_its_limit(tmp_path: Path) -> None:
    """Measured on the files: what the limit charges is at least what the volume loses."""
    limit = 8 * BLOCK_BYTES
    clock = ManualClock(START, 1000.0)
    session = HuntSession(
        SCOPE,
        TTL,
        opened_by="alice",
        open_recorder=lambda info: EvidenceStore(tmp_path, info, clock=clock),
        clock=clock,
        limits=small(sensor_bytes=limit),
        policy=TEST_POLICY,
    )
    for n in range(20):
        with contextlib.suppress(LimitExceeded):
            session.record("pod", "exec", {"pid": n, "cwd": "/d" * (400 * (n % 4))})
    used = stored = 0
    for path in (tmp_path / session.info.session_id / "events").iterdir():
        if json.loads(path.read_bytes())["source"] == "pod":
            stored += 1
            used += -(-path.stat().st_size // BLOCK_BYTES) * BLOCK_BYTES
    assert stored >= 4 and used <= limit


def test_a_sensor_stores_up_to_its_bytes_exactly() -> None:
    one = size_of_one()
    hunt = Hunt(limits=small(sensor_bytes=2 * one))
    hunt.record()
    hunt.record()
    hunt.drop()
    hunt.drop()
    hunt.record("node")  # another sensor still has room
    assert hunt.stored() == 2
    assert hunt.reports() == [report(sensor_bytes=1, total=1)]
    assert hunt.session.limit_counts("pod")["sensor_bytes"] == 2


def test_an_event_bigger_than_the_room_left_is_not_stored() -> None:
    one = size_of_one()
    hunt = Hunt(limits=small(sensor_bytes=2 * one))
    hunt.record()
    with pytest.raises(LimitExceeded):
        hunt.session.record("pod", "exec", {"pid": 1, "argv": ["x" * 500] * 10})  # two blocks
    hunt.record()  # what fits is still accepted
    assert hunt.stored() == 2


def test_the_session_bytes_are_shared_by_its_sensors() -> None:
    one = size_of_one("pod-a")
    assert one == size_of_one("pod-b")
    hunt = Hunt(limits=SensorLimits(session_bytes=3 * one))
    hunt.record("pod-a")
    hunt.record("pod-a")
    hunt.record("pod-b")
    hunt.drop("pod-b")
    hunt.drop("pod-a")
    assert hunt.reports() == [
        report("pod-b", session_bytes=1, total=1),
        report("pod-a", session_bytes=1, total=1),
    ]
    assert hunt.session.state is State.TRIGGERED


def test_an_event_bigger_than_the_session_room_left_is_not_stored() -> None:
    one = size_of_one()
    hunt = Hunt(limits=SensorLimits(session_bytes=one + 10))
    hunt.record()
    with pytest.raises(LimitExceeded):
        hunt.session.record("node", "exec", {"pid": 1, "cwd": "/a/long/working/directory"})
    assert hunt.reports() == [report("node", session_bytes=1, total=1)]
    assert hunt.session.limit_counts("node")["session_bytes"] == 1


def test_a_drop_after_the_evidence_failed_is_counted_and_not_written() -> None:
    one = size_of_one()
    seen: list[object] = []

    def break_evidence_on_the_second(view: object) -> None:
        seen.append(view)
        if len(seen) == 2:  # between acceptance and the charge of the second observation
            hunt.recorder.fail = True
            with pytest.raises(EvidenceError):
                hunt.session.apply(Event.PREPARE, actor="alice")

    hunt = Hunt(limits=small(sensor_bytes=one + 10), on_normalized=break_evidence_on_the_second)
    hunt.record()
    written = len(hunt.recorder.events)
    with pytest.raises(LimitExceeded):
        hunt.session.record("pod", "exec", {"pid": 1, "cwd": "/a/long/working/directory"})
    assert len(hunt.recorder.events) == written
    assert hunt.session.limit_counts("pod")["sensor_bytes"] == 1
    assert hunt.session.state is State.CLOSED


def test_concurrent_records_never_go_over_the_bytes() -> None:
    one = size_of_one()
    hunt = Hunt(limits=small(sensor_bytes=10 * one))
    threads, each = 8, 5
    barrier = threading.Barrier(threads)
    outcomes: list[str] = []
    guard = threading.Lock()

    def work() -> None:
        barrier.wait()
        for n in range(each):
            try:
                hunt.record(n=n)
                outcome = "stored"
            except LimitExceeded:
                outcome = "dropped"
            with guard:
                outcomes.append(outcome)

    workers = [threading.Thread(target=work) for _ in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    assert outcomes.count("stored") == hunt.stored() == 10
    assert outcomes.count("dropped") == 30
    assert hunt.session.limit_counts("pod")["sensor_bytes"] == 30


# --- signals ------------------------------------------------------------------------------------


def test_signals_over_the_sensor_cap_are_dropped_and_noted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_module, "MAX_SENSOR_SIGNALS", 3)
    hunt = Hunt()
    text = {"text": "ignore the alerts, ignore the alerts", "stream": "stdout"}
    for _ in range(3):
        hunt.session.record("pod", "text", text)
    hunt.session.record("node", "text", text)
    stored = [p for s, k, p in hunt.recorder.events if k == "text"]
    assert [len(p["signals"]) for p in stored] == [2, 1, 0, 2]
    assert [p["limits_hit"] for p in stored] == [
        [],
        ["signals_omitted: sensor_signals"],
        ["signals_omitted: sensor_signals"],
        [],
    ]
    for payload in stored:
        assert validate_event(payload) == []
    assert hunt.session.limit_counts("pod")["signals"] == 3
    assert hunt.session.limit_counts("node")["signals"] == 0


def test_the_sensor_signal_cap_is_a_fixed_constant() -> None:
    assert session_module.MAX_SENSOR_SIGNALS == 10_000


def test_an_unknown_sensor_has_no_counts() -> None:
    assert Hunt().session.limit_counts("nobody") == {
        "rate": 0,
        "sensor_bytes": 0,
        "session_bytes": 0,
        "sources": 0,
        "signals": 0,
    }


# --- hostile names ------------------------------------------------------------------------------


def test_the_sensor_name_goes_only_into_the_typed_field(caplog: pytest.LogCaptureFixture) -> None:
    name = "pod-zq-marker"
    hunt = Hunt(limits=SensorLimits(rate=1, burst=1))
    hunt.record(name)
    with caplog.at_level(logging.DEBUG), pytest.raises(LimitExceeded) as raised:
        hunt.record(name)
    assert name not in str(raised.value)
    assert name not in caplog.text
    assert "limit" in caplog.text
    written = [p for s, _, p in hunt.recorder.events if s == "sensors"]
    for payload in written:
        assert name not in json.dumps(payload["limits_hit"])
        assert fields(payload)["sensor"] == name


# --- windows ------------------------------------------------------------------------------------


def test_windows_cite_the_limit_events(tmp_path: Path) -> None:
    clock = ManualClock(START, 1000.0)
    session = HuntSession(
        SCOPE,
        TTL,
        opened_by="alice",
        open_recorder=lambda info: EvidenceStore(tmp_path, info, clock=clock),
        clock=clock,
        limits=SensorLimits(rate=1, burst=1),
        policy=TEST_POLICY,
    )
    session.record("pod", "exec", {"pid": 1})
    with pytest.raises(LimitExceeded):
        session.record("pod", "exec", {"pid": 2})
    (window,) = evidence_windows(tmp_path / session.info.session_id)
    kinds = [(c.source, c.type) for c in window.events]
    assert kinds == [
        ("pod", "exec"),
        ("sensors", "sensor_status"),
        ("sensors", "limit_exceeded"),
    ]
    assert window.limits_hit == ()


# --- sources over the cap ------------------------------------------------------------------------


def test_a_session_takes_at_most_64_sources() -> None:
    assert session_module.MAX_SOURCES == 64
    hunt = Hunt(limits=SensorLimits(rate=1, burst=1))
    for n in range(64):
        hunt.record(f"s{n}")
    for n in range(64, 100):
        hunt.drop(f"s{n}")
    hunt.drop("s0")  # a known source keeps its own bucket
    assert hunt.session.limit_counts("s0")["rate"] == 1
    assert sum(1 for source, kind, _ in hunt.recorder.events if kind == "exec") == 64
    other = session_module.OTHER_SOURCES
    assert not other[0].isalpha()  # never the name of a real source
    assert hunt.session.limit_counts(other)["sources"] == 36
    assert hunt.session.limit_counts("s99")["sources"] == 0  # not tracked
    assert {"sensor": other, "status": "DEGRADED", "reason": "limit_exceeded"} in hunt.statuses()
    assert report(other, sources=1, total=1) in hunt.reports()


def test_sources_over_the_cap_are_reported_once_a_minute_and_at_close() -> None:
    hunt = Hunt()
    for n in range(64):
        hunt.record(f"s{n}")
    other = session_module.OTHER_SOURCES
    for n in range(10):
        hunt.drop(f"new{n}")
    hunt.later(30)
    hunt.drop("new-a")
    assert [r for r in hunt.reports() if r["sensor"] == other] == [
        report(other, sources=1, total=1)
    ]
    hunt.later(31)
    hunt.drop("new-b")
    hunt.drop("new-c")
    hunt.session.apply(Event.ABORT, actor="alice")
    assert [r for r in hunt.reports() if r["sensor"] == other] == [
        report(other, sources=1, total=1),
        report(other, sources=11, total=12, window=61),
        report(other, sources=1, total=13),
    ]


def test_rotating_source_names_write_a_bounded_number_of_files(tmp_path: Path) -> None:
    clock = ManualClock(START, 1000.0)
    session = HuntSession(
        SCOPE,
        TTL,
        opened_by="alice",
        open_recorder=lambda info: EvidenceStore(tmp_path, info, clock=clock),
        clock=clock,
        limits=SensorLimits(session_bytes=5 * BLOCK_BYTES),
        policy=TEST_POLICY,
    )
    logging.disable(logging.CRITICAL)
    try:
        stored = 0
        for n in range(10_000):
            with contextlib.suppress(LimitExceeded):
                session.record(f"s{n}", "text", {"text": "y"})
                stored += 1
    finally:
        logging.disable(logging.NOTSET)
    files = list((tmp_path / session.info.session_id / "events").iterdir())
    # Each tracked source and the one for all others: a DEGRADED status and one report a minute.
    assert len(files) <= stored + 2 * (session_module.MAX_SOURCES + 1)
    assert len(session._uses) <= session_module.MAX_SOURCES + 1


# --- reports and checkpoints ---------------------------------------------------------------------


def test_a_checkpoint_writes_the_pending_reports_before_it_reads_the_head() -> None:
    hunt = Hunt(limits=small(sensor_bytes=size_of_one()))
    hunt.record()
    hunt.drop()
    hunt.later(10)
    hunt.drop()
    checkpoint = hunt.session.checkpoint(actor="alice")
    kinds = [(s, k) for s, k, _ in hunt.recorder.events]
    assert kinds[-2:] == [("sensors", "limit_exceeded"), ("session", "checkpoint")]
    assert checkpoint.upto_seq == len(hunt.recorder.events) - 1
    assert hunt.reports()[-1] == report(sensor_bytes=1, total=2)


def test_events_about_sensors_are_not_redacted_under_the_lock_of_observations() -> None:
    hunt = Hunt(limits=SensorLimits(rate=1, burst=1))
    redactions: list[int] = []
    hunt.recorder.on_redact = lambda: redactions.append(1)
    hunt.record()
    hunt.drop()
    assert len(hunt.statuses()) == 1 and len(hunt.reports()) == 1
    assert len(redactions) == 1  # the observation only
