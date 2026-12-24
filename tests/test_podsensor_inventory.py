# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The pod sensor's inventory and the count of processes not stopped (TASK-016 b10; ADR-016 items
7 and 10 and its second amendment), over a fake ``/proc``.

The heartbeat says, for the scan it names by its start, how many processes are not stopped,
threads included, leaving out only the sensor and PID 1 (by PID and start time) and zombies with
no live thread. A scan that could not read everything gives no count: never a zero that is not
one. Once everything is stopped it keeps a baseline of each thread's CPU time and context
switches, and says when the pod stopped being still."""

from __future__ import annotations

import dataclasses
import io
import json
import shutil
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from bladerunner.hunt.heartbeats import Beat, add_beat, read_beat
from bladerunner.k8s import sensor_stream
from bladerunner.podsensor import sensor
from bladerunner.policy.checker import (
    HELD,
    NOT_HELD,
    NOTHING_RAN,
    SENSOR_LATE,
    UNVERIFIED,
    Answer,
    judge_suspension,
)
from tests.test_policy_checker import READING

OWN = 50  # the sensor's pid in the fake /proc
START = 1000.0


class Proc:
    """A fake ``/proc`` with the pause process (PID 1) and the sensor itself."""

    patch: pytest.MonkeyPatch
    slow_s = 0.0  # what its slow reads take, added to the sensor's lifetime

    def __init__(self, root: Path, *, pause: bool = True) -> None:
        self.root = root / "proc"
        self.now = [START]  # the fake monotonic clock, which a slow read moves
        (self.root / "net").mkdir(parents=True)
        self.sockets([])
        if pause:
            self.add(1, uid=65535, state="S", start=10, argv=b"/pause\0")
        self.add(OWN, uid=61000, state="R", start=900, argv=b"python\0")

    def sockets(self, rows: list[tuple[str, str, str]], name: str = "tcp") -> None:
        head = "  sl  local_address rem_address   st\n"
        body = "".join(f"  {i}: {a} {b} {s}\n" for i, (a, b, s) in enumerate(rows))
        (self.root / "net" / name).write_text(head + body, encoding="ascii")

    def add(self, pid: int, *, uid: int = 1000, state: str = "S", start: int = 100,
            argv: bytes = b"agent\0", comm: str = "agent") -> Path:  # fmt: skip
        folder = self.root / str(pid)
        folder.mkdir()
        (folder / "cmdline").write_bytes(argv)
        self.thread(pid, pid, uid=uid, state=state, start=start, comm=comm)
        return folder

    def thread(self, pid: int, tid: int, *, uid: int = 1000, state: str = "S", start: int = 100,
               cpu: int = 5, voluntary: int = 7, forced: int = 3, tracer: int = 0,
               comm: str = "agent") -> None:  # fmt: skip
        task = self.root / str(pid) / "task" / str(tid)
        task.mkdir(parents=True, exist_ok=True)
        rest = [state] + ["0"] * 10 + [str(cpu), "0"] + ["0"] * 6 + [str(start)] + ["0"] * 30
        stat = f"{tid} ({comm}) " + " ".join(rest) + "\n"
        status = (
            f"Name:\tagent\nTracerPid:\t{tracer}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
            f"voluntary_ctxt_switches:\t{voluntary}\nnonvoluntary_ctxt_switches:\t{forced}\n"
        )
        folders = [task, self.root / str(pid)] if tid == pid else [task]
        for folder in folders:
            (folder / "stat").write_text(stat, encoding="ascii")
            (folder / "status").write_text(status, encoding="ascii")

    def remove(self, pid: int) -> None:
        shutil.rmtree(self.root / str(pid))


@pytest.fixture
def proc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Proc:
    found = Proc(tmp_path)
    found.patch = monkeypatch
    return found


def _run(
    proc: Proc,
    scans: int = 1,
    steps: dict[int, Callable[[], object]] | None = None,
    wall: Callable[[float], float] | None = None,
) -> list[dict[str, Any]]:
    """Run the sensor for ``scans`` scans; ``steps[n]`` runs between scan ``n`` and the next.
    ``proc.now`` is the monotonic clock; ``wall`` gives the wall clock from it (default: same)."""
    now, out, done = proc.now, io.StringIO(), [0]
    now[0] = START
    wall = wall or (lambda mono: mono)

    def sleep(seconds: float) -> None:
        done[0] += 1
        now[0] += seconds
        if steps and done[0] in steps:
            steps[done[0]]()

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(sensor, "_own_pid", lambda root: str(OWN))
        sensor.run(
            proc=proc.root,
            out=out,
            clock=lambda: wall(now[0]),
            mono=lambda: now[0],
            sleep=sleep,
            until=START + scans * sensor.INTERVAL_S + proc.slow_s,
            sa_dir=proc.root / "no-sa",
        )
    lines = out.getvalue().splitlines()
    assert all(len(line) + 1 <= sensor.MAX_LINE_BYTES for line in lines)
    return [json.loads(line) for line in lines]


def _beats(proc: Proc, scans: int, steps: Any = None, wall: Any = None) -> list[dict[str, Any]]:
    """The heartbeats' data; with ``HEARTBEAT_S`` at 0 there is one per scan but the last."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(sensor, "HEARTBEAT_S", 0.0)
        events = _run(proc, scans, steps, wall)
    beats = [e["data"] for e in events if e["kind"] == "heartbeat"]
    for beat in beats:  # the controller takes every one the sensor can write
        assert sensor_stream.beat_problem(beat) is None, (sensor_stream.beat_problem(beat), beat)
    return beats


def _beat(proc: Proc) -> dict[str, Any]:
    return _beats(proc, 1)[0]


def _inventories(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [e["data"] for e in events if (e["source"], e["kind"]) == ("pod", "inventory")]


# --- the inventory ---------------------------------------------------------------------------------


def test_the_inventory_lists_live_processes_and_current_connections_bounded(proc: Proc) -> None:
    proc.add(7, uid=1234, state="S", start=111)
    proc.add(8, uid=1234, state="Z", start=112, argv=b"")  # a zombie is not alive
    proc.thread(7, 9, state="R", start=113)
    proc.sockets([
        ("0100007F:1F90", "00000000:0000", "0A"),
        ("0100007F:C350", "0200000A:01BB", "01"),
        ("0100007F:C351", "0200000A:01BB", "01"),  # the same peer: one entry, counted twice
    ])  # fmt: skip
    (found,) = _inventories(_run(proc))
    assert found == {
        "processes": [
            {"pid": 1, "uid": 65535, "state": "S", "start": 10, "threads": 1},
            {"pid": 7, "uid": 1234, "state": "S", "start": 111, "threads": 2},
        ],
        "processes_total": 2,
        "connections": [
            {"dst": "10.0.0.2", "port": 443, "proto": "tcp", "state": "ESTABLISHED"},
            {"dst": "127.0.0.1", "port": 8080, "proto": "tcp", "state": "LISTEN"},
        ],
        "connections_total": 3,
        "truncated": False,
    }
    for pid in range(100, 100 + sensor.MAX_INVENTORY_PROCS + 5):
        proc.add(pid)
    proc.sockets([
        (f"{i:08X}:1F90", "00000000:0000", "0A") for i in range(sensor.MAX_INVENTORY_NETS + 5)
    ] + [("0100007F:C350", "0200000A:01BB", "01")])  # fmt: skip
    (found,) = _inventories(_run(proc))
    assert len(found["processes"]) == sensor.MAX_INVENTORY_PROCS
    assert found["processes_total"] == sensor.MAX_INVENTORY_PROCS + 7
    assert len(found["connections"]) == sensor.MAX_INVENTORY_NETS
    assert found["connections_total"] == sensor.MAX_INVENTORY_NETS + 6
    assert found["connections"][0]["state"] == "ESTABLISHED"  # listeners never push it out
    assert found["truncated"] is True


def test_a_process_state_is_its_lowest_live_thread_not_the_folders_listing_order(
    proc: Proc, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ext4 lists ``task/`` in hash order, NTFS by name: the state must not depend on which."""
    proc.add(7, uid=1234, state="S", start=111)
    proc.thread(7, 9, state="R", start=113)
    proc.thread(7, 11, state="T", start=114)
    listed = Path.iterdir
    monkeypatch.setattr(Path, "iterdir", lambda self: iter(sorted(listed(self), reverse=True)))
    (found,) = _inventories(_run(proc))
    assert [p["state"] for p in found["processes"] if p["pid"] == 7] == ["S"]


def test_the_inventory_comes_at_the_first_scan_and_then_at_its_interval(proc: Proc) -> None:
    scans = int(2 * sensor.INVENTORY_S / sensor.INTERVAL_S) + 1
    stamps = [e["ts"] for e in _run(proc, scans) if e["kind"] == "inventory"]
    assert stamps == [START + n * sensor.INVENTORY_S for n in range(3)]


def test_the_largest_inventory_fits_in_one_line(proc: Proc) -> None:
    for pid in range(4_000_000, 4_000_000 + sensor.MAX_INVENTORY_PROCS):
        proc.add(pid, uid=4_294_967_294, start=2**62)
    proc.sockets([
        (f"{'F' * 24}{i:08X}:FFFF", "0" * 32 + ":0000", "0A")
        for i in range(sensor.MAX_INVENTORY_NETS)
    ], "tcp6")  # fmt: skip
    (found,) = _inventories(_run(proc))  # _run checks the line cap
    assert len(found["connections"]) == sensor.MAX_INVENTORY_NETS


def test_connections_that_cannot_be_read_are_null_never_an_empty_list(proc: Proc) -> None:
    (proc.root / "net" / "tcp").unlink()
    (found,) = _inventories(_run(proc))
    assert found["connections"] is None and found["connections_total"] is None


def test_a_kernel_without_ipv6_still_has_connections(proc: Proc) -> None:
    (found,) = _inventories(_run(proc))  # no tcp6 file at all
    assert found["connections"] == [] and found["connections_total"] == 0


def test_tcp6_that_is_there_and_cannot_be_read_is_null(proc: Proc) -> None:
    (proc.root / "net" / "tcp6").mkdir()  # a read that fails, not a file that is absent
    (found,) = _inventories(_run(proc))
    assert found["connections"] is None


def test_a_process_whose_uid_cannot_be_read_is_listed_without_it(proc: Proc) -> None:
    proc.add(7)
    (proc.root / "7" / "status").write_text("Name:\tx\n", encoding="ascii")
    (found,) = _inventories(_run(proc))
    assert found["processes"][1]["uid"] is None


# --- the count -------------------------------------------------------------------------------------


def test_the_heartbeat_counts_stopped_processes_of_other_uids(proc: Proc) -> None:
    proc.add(7, uid=1000, state="T")
    proc.add(8, uid=2000, state="T")
    proc.add(9, uid=0, state="S")
    beat = _beat(proc)
    assert (beat["complete"], beat["partial"]) == (True, None)
    assert (beat["stopped"], beat["not_stopped"]) == (2, 1)
    assert beat["scan_start"] == START
    assert (beat["pid1_start"], beat["sensor_pid"], beat["sensor_start"]) == (10, OWN, 900)


def test_a_process_is_stopped_only_if_every_live_thread_is(proc: Proc) -> None:
    proc.add(7, state="T")
    proc.thread(7, 70, state="S")  # the leader stopped, another thread not
    proc.add(8, state="Z")
    proc.thread(8, 80, state="R")  # a leader that ended while its thread works on
    proc.add(9, state="Z")
    proc.thread(9, 90, state="T")
    proc.add(11, state="t")  # a tracing stop is not a stop by signal
    beat = _beat(proc)
    assert (beat["stopped"], beat["not_stopped"]) == (1, 3)


def test_zombies_with_no_live_thread_are_left_out(proc: Proc) -> None:
    proc.add(7, state="T")
    proc.add(8, state="Z")
    proc.add(9, state="X")
    beat = _beat(proc)
    assert (beat["stopped"], beat["not_stopped"]) == (1, 0)


def test_the_left_out_are_named_by_pid_and_start_never_by_name(proc: Proc) -> None:
    proc.add(7, uid=65535, state="S", argv=b"/pause\0", comm="pause")
    proc.add(8, uid=61000, state="S", argv=b"python\0", comm="python")
    assert _beat(proc)["not_stopped"] == 2


def test_a_pid_left_out_with_another_start_time_is_counted(proc: Proc) -> None:
    proc.add(7, state="T")

    def reused() -> None:
        proc.remove(1)
        proc.add(1, state="S", start=5000)

    first, second = _beats(proc, 2, {1: reused})
    assert first["not_stopped"] == 0
    assert second["not_stopped"] == 1 and second["pid1_start"] == 10


def test_without_its_own_pid_the_sensor_counts_itself(proc: Proc) -> None:
    """Who it is cannot be read: nothing is left out for it, so no zero can be wrong."""
    proc.add(7, state="T")
    stat = proc.root / str(OWN) / "task" / str(OWN) / "stat"
    whole = stat.read_bytes()
    stat.write_bytes(b"")  # unreadable when the sensor begins, readable from the first scan on
    real = sensor._start_time

    def unreadable_at_first(root: Path, pid: int | None) -> int | None:
        found = real(root, pid)
        if pid == OWN:
            stat.write_bytes(whole)
        return found

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(sensor, "_start_time", unreadable_at_first)
        beat = _beat(proc)
    assert beat["sensor_start"] is None and beat["pid1_start"] == 10
    assert (beat["complete"], beat["not_stopped"], beat["stopped"]) == (True, 1, 1)


def test_a_pid_of_its_own_that_cannot_be_read_is_none(
    proc: Proc, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refused(path: Path, strict: bool = False) -> Path:
        raise PermissionError(13, "no")

    monkeypatch.setattr(Path, "resolve", refused)
    assert sensor._own_pid(proc.root) == ""


# --- a partial scan --------------------------------------------------------------------------------


def _partial(beat: dict[str, Any]) -> str:
    assert beat["complete"] is False
    assert beat["not_stopped"] is None and beat["stopped"] is None and beat["still_since"] is None
    return str(beat["partial"])


def test_a_scan_past_the_process_cap_gives_no_count(
    proc: Proc, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sensor, "MAX_PROCS_PER_SCAN", 3)
    proc.add(7, state="T")
    assert _beat(proc)["complete"] is True
    proc.add(8, state="T")
    assert _partial(_beat(proc)) == "process_cap"


def test_a_scan_past_the_thread_cap_gives_no_count(
    proc: Proc, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sensor, "MAX_THREADS_PER_SCAN", 4)
    proc.add(7, state="T")
    proc.thread(7, 70, state="T")
    assert _beat(proc)["complete"] is True
    proc.thread(7, 71, state="T")
    assert _partial(_beat(proc)) == "thread_cap"


@pytest.mark.parametrize("stat", [b"", b"garbage", b"7 (x) T 0 0", b"7 (x) T " + b"z " * 40])
def test_a_stat_that_cannot_be_read_gives_no_count(proc: Proc, stat: bytes) -> None:
    proc.add(7, state="T")
    (proc.root / "7" / "task" / "7" / "stat").write_bytes(stat)
    assert _partial(_beat(proc)) == "unreadable"


def test_a_refused_read_gives_no_count(proc: Proc, monkeypatch: pytest.MonkeyPatch) -> None:
    proc.add(7, state="T")
    real = sensor._read_head

    def refused(path: Path, limit: int) -> bytes:
        if path.parts[-4:] == ("7", "task", "7", "stat"):
            raise PermissionError(13, "hidepid")
        return real(path, limit)

    monkeypatch.setattr(sensor, "_read_head", refused)
    assert _partial(_beat(proc)) == "unreadable"


@pytest.mark.parametrize("status", ["Name:\tx\n", "TracerPid:\tx\n"])
def test_counters_that_cannot_be_read_give_no_count(proc: Proc, status: str) -> None:
    proc.add(7, state="T")
    (proc.root / "7" / "task" / "7" / "status").write_text(status, encoding="ascii")
    assert _partial(_beat(proc)) == "unreadable"


def test_a_slow_scan_gives_no_count(proc: Proc) -> None:
    proc.add(7, state="T")
    _slow(proc, 1, sensor.SCAN_SLOW_S + 1, nth=2)  # the first read is the start, before any scan
    assert _partial(_beat(proc)) == "slow"


def _slow(proc: Proc, pid: int, seconds: float, name: str = "stat", nth: int = 1) -> None:
    """The ``nth`` read of a file of ``pid``'s first thread from the first scan on takes so."""
    real, seen, path = sensor._read_head, [0], ("task", str(pid), name)
    proc.slow_s = seconds

    def slow(where: Path, limit: int) -> bytes:
        if where.parts[-3:] == path:
            seen[0] += 1
            if seen[0] == nth:
                proc.now[0] += seconds
        return real(where, limit)

    proc.patch.setattr(sensor, "_read_head", slow)


@pytest.mark.parametrize("name", ["stat", "status"])
@pytest.mark.parametrize("nth", [1, 2])
def test_a_scan_whose_last_read_is_slow_gives_no_count_and_no_baseline(
    proc: Proc, name: str, nth: int
) -> None:
    """I-1: the time is checked to the end of the scan, in the count and in the second reading."""
    proc.add(7, state="T")
    proc.add(70, state="T")
    _slow(proc, 70, 60.0, name, nth)
    first, second = _beats(proc, 2)
    assert _partial(first) == "slow"
    assert first["still_problem"] is None and first["still_breaks"] == 0
    assert second["still_since"] == START + 60.0 + sensor.INTERVAL_S  # a later, whole scan


def test_the_second_reading_stops_at_the_time_too(proc: Proc) -> None:
    proc.add(7, state="T")
    proc.add(70, state="T")
    _slow(proc, 7, 60.0, nth=2)
    first, second = _beats(proc, 2)
    assert _partial(first) == "slow"
    assert second["still_since"] is not None


def test_a_second_reading_that_fails_gives_no_count(
    proc: Proc, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc.add(7, state="T")
    stat = proc.root / "7" / "task" / "7" / "stat"
    _between(proc, monkeypatch, lambda: stat.write_bytes(b""))
    assert _partial(_beat(proc)) == "unreadable"


def test_a_break_found_by_a_scan_that_then_ran_slow_is_not_lost(proc: Proc) -> None:
    """The count was whole: the break stands, and only the new baseline waits."""
    proc.add(7, state="T")

    def wake() -> None:
        proc.thread(7, 7, state="T", cpu=6)
        _slow(proc, 7, 60.0, nth=2)

    proc.slow_s = 60.0
    _, slow, after = _beats(proc, 3, {1: wake})
    assert _partial(slow) == "slow"
    assert (slow["still_breaks"], slow["still_break"]) == (1, "cpu_time")
    assert after["still_since"] is not None and after["still_breaks"] == 1


def test_a_process_without_its_first_thread_was_not_stopped(proc: Proc) -> None:
    proc.add(7, state="T")
    proc.add(8, state="T")
    proc.thread(8, 80, state="T")
    shutil.rmtree(proc.root / "8" / "task" / "8")
    assert _beat(proc)["not_stopped"] == 1


def test_the_threads_of_one_process_are_not_read_past_the_time(proc: Proc) -> None:
    proc.add(7, state="T")
    for tid in range(70, 90):
        proc.thread(7, tid, state="T")
    reads, real = [0], sensor._read_head
    proc.slow_s = 20.0

    def slow(where: Path, limit: int) -> bytes:
        if where.parts[-4] == "7":
            reads[0] += 1
            proc.now[0] += 4.0
        return real(where, limit)

    proc.patch.setattr(sensor, "_read_head", slow)
    assert _partial(_beat(proc)) == "slow"
    assert reads[0] < 21  # fewer than its threads: the rest of the process was left


def test_a_slow_scan_never_changes_the_baseline(proc: Proc) -> None:
    proc.add(7, state="T")

    def wake() -> None:
        proc.thread(7, 7, state="T", cpu=6)
        _slow(proc, 7, 60.0)

    proc.slow_s = 60.0
    before, slow, after = _beats(proc, 3, {1: wake})
    assert before["still_since"] == START
    assert _partial(slow) == "slow"
    assert (after["still_break"], after["still_breaks"]) == ("cpu_time", 1)


# --- what changes during the scan ------------------------------------------------------------------


def _during(monkeypatch: pytest.MonkeyPatch, change: Callable[[], None]) -> None:
    """Run ``change`` once, right after the census listed the processes."""
    real, left = sensor._pids, [change]

    def pids(root: Path) -> list[int]:
        found = real(root)
        if left:
            left.pop()()
        return found

    monkeypatch.setattr(sensor, "_pids", pids)


def test_a_process_that_goes_away_during_the_scan_was_not_stopped(
    proc: Proc, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc.add(7, state="T")
    proc.add(8, state="T")
    _during(monkeypatch, lambda: proc.remove(8))
    assert _beat(proc)["not_stopped"] == 1


def test_a_process_that_appears_during_the_scan_is_counted(
    proc: Proc, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A fork whose parent stops before it is read would otherwise leave a false zero."""
    proc.add(7, state="T")
    _during(monkeypatch, lambda: proc.add(8, state="T") and None)
    assert _beat(proc)["not_stopped"] == 1


# --- the baseline ----------------------------------------------------------------------------------


def _still(beat: dict[str, Any]) -> tuple[Any, ...]:
    return (
        beat["still_since"],
        beat["still_breaks"],
        beat["still_break"],
        beat["still_break_at"],
    )


def test_stillness_starts_at_the_first_scan_with_everything_stopped(proc: Proc) -> None:
    proc.add(7, state="S")
    beats = _beats(proc, 4, {2: lambda: proc.thread(7, 7, state="T")})
    second = START + 2 * sensor.INTERVAL_S
    assert [_still(b) for b in beats] == [
        (None, 0, None, None),
        (None, 0, None, None),
        (second, 0, None, None),
        (second, 0, None, None),
    ]


@pytest.mark.parametrize(
    ("change", "code", "again"),
    [
        (lambda p: p.thread(7, 7, state="T", cpu=6), "cpu_time", True),
        (lambda p: p.thread(7, 7, state="T", voluntary=8), "context_switches", True),
        (lambda p: p.thread(7, 7, state="T", forced=4), "context_switches", True),
        (lambda p: p.add(8, state="T"), "thread_appeared", True),
        (lambda p: p.thread(7, 70, state="T"), "thread_appeared", True),
        (lambda p: p.thread(7, 7, state="T", start=101), "thread_gone", True),
        (lambda p: p.remove(9), "thread_gone", True),
        (lambda p: p.thread(9, 9, state="Z"), "thread_gone", True),
        (lambda p: p.thread(7, 7, state="T", tracer=8), "traced", False),
        (lambda p: p.thread(1, 1, start=10, tracer=7), "traced", False),
        (lambda p: p.thread(OWN, OWN, start=900, state="R", tracer=7), "traced", False),
        (lambda p: p.thread(1, 1, start=10, state="T"), "pid1_state", False),
        (lambda p: p.thread(7, 7, state="R"), "not_stopped", False),
        (lambda p: (p.remove(7), p.remove(9)), "no_process", False),
    ],
)
def test_what_breaks_the_stillness(
    proc: Proc, change: Callable[[Proc], object], code: str, again: bool
) -> None:
    """Each break is counted and named; where all is stopped again the baseline starts anew."""
    proc.add(7, state="T")
    proc.add(9, state="T")
    before, after = _beats(proc, 2, {1: lambda: change(proc)})
    at = START + sensor.INTERVAL_S
    assert _still(before) == (START, 0, None, None)
    assert _still(after) == (at if again else None, 1, code, at)


def test_pid_1_may_wake_and_run_without_breaking_the_stillness(proc: Proc) -> None:
    proc.add(7, state="T")
    beats = _beats(proc, 2, {1: lambda: proc.thread(1, 1, start=10, state="R", cpu=9, forced=9)})
    assert _still(beats[1]) == (START, 0, None, None)


def test_a_partial_scan_keeps_the_baseline_and_the_next_whole_one_compares(proc: Proc) -> None:
    proc.add(7, state="T")
    stat = proc.root / "7" / "task" / "7" / "stat"
    beats = _beats(
        proc,
        4,
        {
            1: lambda: stat.write_bytes(b"garbage"),
            2: lambda: proc.thread(7, 7, state="T"),
            3: lambda: proc.thread(7, 7, state="T", cpu=6),
        },
    )
    assert _partial(beats[1]) == "unreadable"
    assert beats[2]["still_since"] == START
    assert beats[3]["still_break"] == "cpu_time"


def test_a_thread_that_ends_while_the_counters_are_read_is_no_stillness(
    proc: Proc, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc.add(7, state="T")
    _between(proc, monkeypatch, lambda: proc.remove(7))
    beat = _beat(proc)
    assert _still(beat) == (None, 0, None, None) and beat["still_problem"] == "thread_gone"


def _between(proc: Proc, monkeypatch: pytest.MonkeyPatch, change: Callable[[], object]) -> None:
    """Run ``change`` once between the two readings of the first scan."""
    real, left = sensor._read_again, [change]

    def again(*args: Any) -> Any:
        if left:
            left.pop()()
        return real(*args)

    monkeypatch.setattr(sensor, "_read_again", again)


@pytest.mark.parametrize(
    ("change", "code"),
    [
        (lambda p: p.thread(7, 7, state="T", cpu=6), "cpu_time"),
        (lambda p: p.thread(7, 7, state="T", voluntary=8), "context_switches"),
        (lambda p: p.thread(7, 7, state="S"), "not_stopped"),
        (lambda p: p.thread(7, 7, state="T", start=101), "thread_gone"),
        (lambda p: p.thread(7, 7, state="Z"), "thread_gone"),
        (lambda p: p.thread(7, 7, state="T", tracer=9), "traced"),
    ],
)
def test_what_moves_while_the_baseline_is_taken_is_no_stillness(
    proc: Proc, monkeypatch: pytest.MonkeyPatch, change: Callable[[Proc], object], code: str
) -> None:
    """M-2: the first whole scan reads every thread twice, and both must say the same."""
    proc.add(7, state="T")
    _between(proc, monkeypatch, lambda: change(proc))
    first, second = _beats(proc, 2)
    assert _still(first) == (None, 0, None, None)
    assert first["still_problem"] == code
    still = code in ("cpu_time", "context_switches")  # stopped again: the next scan starts it
    assert not still or second["still_since"] == START + sensor.INTERVAL_S


@pytest.mark.parametrize(
    ("change", "code"),
    [
        (lambda p: p.thread(7, 7, state="T", tracer=9), "traced"),
        (lambda p: p.thread(1, 1, start=10, tracer=9), "traced"),
        (lambda p: p.thread(1, 1, start=10, state="T"), "pid1_state"),
        (lambda p: p.remove(7), "no_process"),
        (lambda p: p.add(8, state="S"), "not_stopped"),
    ],
)
def test_the_heartbeat_names_why_the_pod_is_not_still_from_the_first_scan(
    proc: Proc, change: Callable[[Proc], object], code: str
) -> None:
    """I-2: with no stillness to break, the reason of the scan itself."""
    proc.add(7, state="T")
    change(proc)
    for beat in _beats(proc, 2):
        assert _still(beat) == (None, 0, None, None)
        assert beat["still_problem"] == code


def test_a_traced_process_is_told_at_once(proc: Proc) -> None:
    proc.add(7, state="T", start=100)
    proc.thread(7, 7, state="T", tracer=9)
    events = _run(proc, 3)
    beats = [e for e in events if e["kind"] == "heartbeat"]
    assert [(e["ts"], e["data"]["still_problem"]) for e in beats] == [(START, "traced")]


def test_an_ordinary_pod_sends_a_heartbeat_at_the_first_scan_and_then_at_its_interval(
    proc: Proc,
) -> None:
    proc.add(7, state="S")
    beats = [e for e in _run(proc, 40) if e["kind"] == "heartbeat"]
    assert [e["ts"] - START for e in beats] == [0.0, 30.0, 60.0]
    assert beats[0]["data"]["poll_s"] == 0.0
    assert beats[0]["data"]["complete"] is True


def _stored(events: list[dict[str, Any]]) -> tuple[Beat, ...]:
    """The heartbeats as the session keeps them."""
    beats: tuple[Beat, ...] = ()
    for event in events:
        if event["kind"] == "heartbeat":
            fields = {k: v for k, v in event["data"].items() if k != "sensor"}
            at = datetime.fromtimestamp(event["ts"], UTC).isoformat()
            said = {"accepted_at": at, "sensor": READING.sensor}
            beats = add_beat(beats, read_beat({"fields": fields}, said, event["ts"]))
    return beats


def _judged(beats: tuple[Beat, ...]) -> Answer:
    """A suspension whose stopper ended at the second second, looked at after the last one."""
    reading = dataclasses.replace(READING, stopper_finished=int(START) + 1)
    end = beats[-1].scan_start
    return judge_suspension(reading, beats, datetime.fromtimestamp(end, UTC), end)[0]


def test_a_pod_stopped_right_after_the_sensor_came_is_verified_and_only_with_that_heartbeat(
    proc: Proc,
) -> None:
    """P1 of the arena: with the first heartbeat 30 s later, a fast suspension had none from before
    it and was ``unverified``. The verifier asks for one as it did."""
    proc.add(7, state="S")
    beats = _stored(_run(proc, 20, {1: lambda: proc.thread(7, 7, state="T")}))
    assert _judged(beats) == Answer(HELD, NOTHING_RAN)
    assert _judged(beats[1:]) == Answer(UNVERIFIED, SENSOR_LATE)


@pytest.mark.parametrize(
    ("stops_at", "answer"),
    [(14, Answer(HELD, NOTHING_RAN)), (16, Answer(NOT_HELD, "ran_not_stopped"))],
)
def test_what_escapes_the_stop_and_stops_by_itself_is_seen_from_the_next_heartbeat_on(
    proc: Proc, stops_at: int, answer: Answer
) -> None:
    """The gap that ADR-016 declares (security H-m1): a heartbeat's period, and not a scan's."""
    proc.add(7, state="S")
    events = _run(proc, 60, {stops_at: lambda: proc.thread(7, 7, state="T")})
    assert _judged(_stored(events)) == answer


# --- the clocks (M-1) ------------------------------------------------------------------------------


def test_a_wall_clock_that_jumps_changes_no_duration(proc: Proc) -> None:
    """Only the stamps are the wall clock's: no scan_slow, no early end, no early inventory."""
    proc.add(7, state="T")
    jumps = {START + sensor.INTERVAL_S: 100.0}

    def wall(mono: float) -> float:
        return mono + sum(by for at, by in jumps.items() if mono >= at)

    events = _run(proc, 10, wall=wall)
    beats = [e["data"] for e in events if e["kind"] == "heartbeat"]
    assert all(beat["poll_s"] <= sensor.INTERVAL_S for beat in beats)
    assert len(_inventories(events)) == 1
    assert events[-1]["ts"] == START + 10 * sensor.INTERVAL_S + 100.0  # the whole lifetime


def test_a_wall_clock_set_back_never_leaves_stillness_after_the_scan(proc: Proc) -> None:
    """``still_since`` follows it back: it may say later than it was, in the new clock, and the
    reader (which refuses one after the scan: ``_beats``) keeps the heartbeat."""
    proc.add(7, state="T")
    beats = _beats(proc, 3, wall=lambda mono: mono - (500.0 if mono > START else 0.0))
    assert [b["still_since"] - b["scan_start"] for b in beats] == [0.0, 0.0, -sensor.INTERVAL_S]
    assert beats[-1]["still_breaks"] == 0


# --- M-4: what no test told apart ------------------------------------------------------------------


def test_the_inventory_of_a_partial_scan_says_it_is_cut(proc: Proc) -> None:
    proc.add(7)
    (proc.root / "7" / "task" / "7" / "stat").write_bytes(b"")
    (found,) = _inventories(_run(proc))
    assert found["truncated"] is True


def test_the_heartbeat_comes_at_once_when_the_stillness_starts_or_breaks(proc: Proc) -> None:
    proc.add(7, state="S")
    events = _run(
        proc,
        9,
        {
            2: lambda: proc.thread(7, 7, state="T"),
            5: lambda: proc.thread(7, 7, state="R"),
        },
    )
    stamps = [e["ts"] for e in events if e["kind"] == "heartbeat"]
    assert stamps == [START, START + 2 * sensor.INTERVAL_S, START + 5 * sensor.INTERVAL_S]


def test_the_codes_are_the_ones_the_controller_takes() -> None:
    assert sensor_stream.PARTIAL_CODES == set(sensor.PARTIAL_CODES)
    assert sensor_stream.BREAK_CODES == set(sensor.BREAK_CODES)
