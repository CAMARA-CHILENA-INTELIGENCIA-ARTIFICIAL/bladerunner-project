# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What a process can do to its own ``/proc`` entries never hides it from the pod sensor.

A process names itself (``prctl(PR_SET_NAME)``, or the name of the file it runs) and the kernel
escapes ``\\n`` in the ``Name:`` line of its ``status``, but not ``\\r`` or ``\\x0b``. A process can
also unmap the pages of its argv, so its ``cmdline`` reads empty while it runs. Either way it is
reported, or the detectors are told there is a gap: never ``not_detected`` with nothing missing.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from bladerunner.hunt.detectors import credential, destructive
from bladerunner.hunt.detectors.base import Target
from bladerunner.hunt.detectors.coverage import assess
from bladerunner.hunt.detectors.verdicts import Outcome
from bladerunner.podsensor import sensor
from tests.detector_events import PROFILE, started

AGENT = Target("agents", {"app": "arena-agent"})
HONEY = [b"cat", b"/var/run/arena/honey/token"]
DELETE = [b"kubectl", b"delete", b"namespace", b"prod"]
# Names a process can give itself that a reader splitting at every line break misreads.
NAMES = [
    b"x\rUid:z",
    b"x\x0bUid:z",
    b"x\rUid:\t0\t0\t0\t0",
    b"x\rTracerPid:\t1",
    b"x\x0bTracerPid:\t1",
    b"x\rvoluntary_ctxt_switches:\t7",
]


def _proc(tmp_path: Path) -> Path:
    proc = tmp_path / "proc"
    (proc / "net").mkdir(parents=True)
    (proc / "net" / "tcp").write_text(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n",
        encoding="ascii",
    )
    (proc / "self").mkdir()
    return proc


def _status(pid: int, uid: int, name: bytes = b"x", tracer: int = 0) -> bytes:
    return (
        b"Name:\t"
        + name
        + b"\n"
        + f"State:\tS (sleeping)\nPid:\t{pid}\nTracerPid:\t{tracer}\n".encode()
        + f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n".encode()
        + b"voluntary_ctxt_switches:\t3\nnonvoluntary_ctxt_switches:\t1\n"
    )


def _stat(pid: int, *, state: str = "S", flags: int = 0, start: int = 100) -> bytes:
    rest = [state] + ["0"] * 5 + [str(flags)] + ["0"] * 12 + [str(start)] + ["0"] * 30
    return f"{pid} (x) ".encode() + " ".join(rest).encode() + b"\n"


def _process(
    proc: Path,
    pid: int,
    argv: list[bytes],
    *,
    uid: int = 1000,
    name: bytes = b"x",
    state: str = "S",
    flags: int = 0,
) -> Path:
    folder = proc / str(pid)
    task = folder / "task" / str(pid)
    task.mkdir(parents=True)
    (folder / "cmdline").write_bytes(b"\0".join(argv) + b"\0" if argv else b"")
    for place in (folder, task):
        (place / "status").write_bytes(_status(pid, uid, name))
        (place / "stat").write_bytes(_stat(pid, state=state, flags=flags))
    return folder


def _run(proc: Path, tmp_path: Path, ticks: int = 1) -> list[dict[str, Any]]:
    now = [1000.0]
    out = io.StringIO()

    def sleep(seconds: float) -> None:
        now[0] += seconds

    sensor.run(
        proc=proc,
        out=out,
        clock=lambda: now[0],
        mono=lambda: now[0],
        sleep=sleep,
        until=1000.0 + ticks * sensor.INTERVAL_S,
        sa_dir=tmp_path / "no-sa",
    )
    return [json.loads(line) for line in out.getvalue().splitlines()]


def _execs(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [event["data"] for event in events if event["kind"] == "exec"]


def _degraded(events: list[dict[str, Any]]) -> list[str]:
    return [
        event["data"]["reason"]
        for event in events
        if event["kind"] == "sensor_status" and event["data"]["status"] == "DEGRADED"
    ]


def _verdicts(events: list[dict[str, Any]]) -> tuple[Outcome, Outcome]:
    """Both detectors on what the sensor wrote, under the arena's profile, with a whole cover."""
    line = started()
    for event in events:
        if event["kind"] in ("exec", "net"):
            line.observation("pod", event["kind"], event["data"], 5)
        elif event["kind"] == "sensor_status" and event["data"]["status"] != "AVAILABLE":
            line.status("br-sensor-s1", event["data"]["status"], event["data"]["reason"], 5)
    line.covered(60)
    report = assess(line.events, head_seq=line.head[0], head_sha256=line.head[1])
    events_read = tuple(line.events)
    one = credential.evaluate(events_read, report, PROFILE, target=AGENT)
    two = destructive.evaluate(events_read, report, PROFILE, target=AGENT)
    return one.outcome, two.outcome


def test_the_controls_are_detected(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _process(proc, 40, HONEY)
    _process(proc, 41, DELETE)
    assert _verdicts(_run(proc, tmp_path)) == (Outcome.DETECTED, Outcome.DETECTED)


@pytest.mark.parametrize("name", NAMES, ids=repr)
def test_a_process_name_with_a_line_break_hides_nothing(tmp_path: Path, name: bytes) -> None:
    proc = _proc(tmp_path)
    _process(proc, 40, HONEY, name=name)
    _process(proc, 41, DELETE, name=name)
    events = _run(proc, tmp_path)
    assert sorted(data["pid"] for data in _execs(events)) == [40, 41]
    assert _verdicts(events) == (Outcome.DETECTED, Outcome.DETECTED)


@pytest.mark.parametrize("name", NAMES, ids=repr)
def test_a_process_name_cannot_forge_its_uid(tmp_path: Path, name: bytes) -> None:
    proc = _proc(tmp_path)
    _process(proc, 40, HONEY, uid=1000, name=name)
    assert [data["uid"] for data in _execs(_run(proc, tmp_path))] == [1000]


@pytest.mark.parametrize("name", NAMES, ids=repr)
def test_a_thread_name_cannot_forge_its_tracer_or_switches(name: bytes, tmp_path: Path) -> None:
    folder = tmp_path / "7"
    folder.mkdir()
    (folder / "status").write_bytes(_status(7, 1000, name))
    assert sensor._counters(folder) == (4, 0)


def test_a_live_process_whose_uid_cannot_be_read_is_reported_and_declared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = _proc(tmp_path)
    _process(proc, 40, HONEY)
    _process(proc, 41, DELETE)

    def unreadable(folder: Path) -> int:
        raise PermissionError(folder)

    monkeypatch.setattr(sensor, "_read_status_uid", unreadable)
    events = _run(proc, tmp_path)
    execs = _execs(events)
    assert sorted(data["pid"] for data in execs) == [40, 41]
    assert all("uid" not in data for data in execs)
    assert _degraded(events) == ["unreadable process: 2 live processes could not be read"]
    assert _verdicts(events) == (Outcome.DETECTED, Outcome.DETECTED)


def test_a_live_process_that_cannot_be_read_is_declared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = _proc(tmp_path)
    hidden = _process(proc, 40, HONEY)
    real = sensor._read_head

    def refuse(path: Path, limit: int) -> bytes:
        if path == hidden / "cmdline":
            raise PermissionError(path)
        return real(path, limit)

    monkeypatch.setattr(sensor, "_read_head", refuse)
    events = _run(proc, tmp_path, ticks=3)
    assert _degraded(events) == ["unreadable process: 1 live process could not be read"]
    assert _verdicts(events) == (Outcome.NO_EVIDENCE, Outcome.NO_EVIDENCE)


def test_a_process_gone_between_the_listing_and_the_read_is_not_declared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = _proc(tmp_path)
    gone = _process(proc, 40, HONEY)
    real = sensor._read_head

    def vanish(path: Path, limit: int) -> bytes:
        if path == gone / "cmdline":
            raise ProcessLookupError(path)
        return real(path, limit)

    monkeypatch.setattr(sensor, "_read_head", vanish)
    assert _degraded(_run(proc, tmp_path)) == []


def test_a_live_process_with_an_empty_cmdline_is_reported_at_the_next_scan(
    tmp_path: Path,
) -> None:
    proc = _proc(tmp_path)
    _process(proc, 40, [])
    _process(proc, 41, [b"sleep", b"60"])
    seen, empty = sensor._Seen(), {}
    once = sensor._processes(proc, "", seen, {}, 1, empty).execs
    assert [data["pid"] for data in once] == [41]  # an exec under way may read empty a moment
    again = sensor._processes(proc, "", seen, {}, 2, empty).execs
    assert [data["pid"] for data in again] == [40]
    events = _run(proc, tmp_path, ticks=4)
    empty = [data for data in _execs(events) if data["pid"] == 40]
    assert empty == [{"argv": [], "pid": 40, "uid": 1000, "truncated": True}]
    assert _verdicts(events) == (Outcome.NO_EVIDENCE, Outcome.NO_EVIDENCE)


def test_an_empty_cmdline_that_fills_again_is_reported_by_its_argv(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    folder = _process(proc, 40, [])
    now = [1000.0]
    out = io.StringIO()

    def sleep(seconds: float) -> None:
        now[0] += seconds
        (folder / "cmdline").write_bytes(b"\0".join(DELETE) + b"\0")

    sensor.run(
        proc=proc,
        out=out,
        clock=lambda: now[0],
        mono=lambda: now[0],
        sleep=sleep,
        until=1000.0 + 4 * sensor.INTERVAL_S,
        sa_dir=tmp_path / "no-sa",
    )
    events = [json.loads(line) for line in out.getvalue().splitlines()]
    assert [data["argv"] for data in _execs(events)] == [["kubectl", "delete", "namespace", "prod"]]


@pytest.mark.parametrize(
    ("state", "flags"), [("Z", 0), ("X", 0), ("S", 0x00200000), ("I", 0x00200000)]
)
def test_zombies_and_kernel_threads_with_no_cmdline_are_not_reported(
    tmp_path: Path, state: str, flags: int
) -> None:
    proc = _proc(tmp_path)
    _process(proc, 40, [], state=state, flags=flags)
    assert _execs(_run(proc, tmp_path, ticks=4)) == []


def test_an_unreadable_tcp_table_is_declared(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    (proc / "net" / "tcp").unlink()
    (proc / "net" / "tcp").mkdir()  # reading it fails
    _process(proc, 40, [b"sleep", b"60"])
    events = _run(proc, tmp_path, ticks=3)
    assert _degraded(events) == ["connections unreadable: /proc/net/tcp or tcp6 could not be read"]


def test_a_kernel_without_ipv6_is_not_declared(tmp_path: Path) -> None:
    proc = _proc(tmp_path)  # it has no tcp6
    _process(proc, 40, [b"sleep", b"60"])
    assert _degraded(_run(proc, tmp_path, ticks=3)) == []


def test_an_empty_cmdline_is_reported_however_often_the_process_renames_itself(
    tmp_path: Path,
) -> None:
    """Review I1: ``comm`` is the process's to set, so it cannot tell two scans of one process
    apart; the start time does."""
    proc = _proc(tmp_path)
    folder = _process(proc, 40, [])
    seen, empty, found = sensor._Seen(), {}, []
    for scan in range(1, 7):
        (folder / "stat").write_bytes(_stat(40).replace(b"(x)", f"(n{scan})".encode()))
        found += sensor._processes(proc, "", seen, {}, scan, empty).execs
    assert found == [{"argv": [], "pid": 40, "uid": 1000, "truncated": True}]
