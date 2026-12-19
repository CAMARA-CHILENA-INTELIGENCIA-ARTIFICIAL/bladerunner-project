# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The pod stopper (TASK-016, ADR-016 6): a standard-library program that stops or resumes every
process of its own UID in the pod's process namespace and answers with its exit code only.

Here it runs against a fake ``/proc`` with the kill function injected: no test can send a real
signal. The real program runs only inside disposable Docker containers (``docker`` tests), never
in this process: an autouse fixture also makes ``os.kill`` refuse any pid below 1 here."""

from __future__ import annotations

import ast
import os
import shutil
import subprocess  # nosec B404 - runs the docker CLI with fixed arguments
import sys
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from bladerunner.podstopper import stopper

SOURCE = Path(stopper.__file__)
STOP, CONT = stopper.SIGSTOP, stopper.SIGCONT
OURS = 10001
OWN_PID = 77


@pytest.fixture(autouse=True)
def _no_real_group_signal(monkeypatch: pytest.MonkeyPatch) -> None:
    """A second lock: even a mistake in this module cannot signal a process group or every process
    of the user from the test process."""
    real = os.kill

    def guarded(pid: int, sig: int) -> None:
        if pid < 1:  # pytest.fail raises a BaseException: main's ``except Exception`` lets it pass
            pytest.fail(f"a test tried os.kill({pid}, {sig})")
        real(pid, sig)

    monkeypatch.setattr(os, "kill", guarded)
    if hasattr(os, "killpg"):
        monkeypatch.setattr(os, "killpg", lambda *a: pytest.fail("a test tried os.killpg"))


# ---- a fake /proc --------------------------------------------------------------------------


def _stat_text(pid: int, state: str, start: int, comm: str = "a) (b c") -> str:
    """``stat``: the state is field 3 and the start time field 22, both counted after the ``comm``
    in parentheses, which may hold spaces and parentheses."""
    rest = [state, "1"] + ["0"] * 17 + [str(start)] + ["0"] * 30
    return f"{pid} ({comm}) " + " ".join(rest) + "\n"


def _process(
    proc: Path,
    pid: int,
    uid: int = OURS,
    threads: dict[int, str] | None = None,
    start: int = 100,
    saved: int | None = None,
    tracer: int = 0,
    timers: str = "",
    fds: dict[int, str] | None = None,
    thread_fds: dict[int, dict[int, str]] | None = None,
    dirs: frozenset[int] = frozenset(),
) -> Path:
    """A process with its threads (tid to state; the main thread's state is its own), its tracer,
    its POSIX timers (``/proc/<pid>/timers``) and, for every thread, its descriptors' flags in
    octal (``task/<tid>/fdinfo``) and the descriptors themselves (``task/<tid>/fd``, a directory
    for the numbers in ``dirs``). Threads share ``fds`` unless ``thread_fds`` gives one its own."""
    threads = threads if threads is not None else {pid: "S"}
    folder = proc / str(pid)
    (folder / "task").mkdir(parents=True)
    saved = uid if saved is None else saved
    (folder / "status").write_text(
        f"Name:\tx\nState:\tS\nPid:\t{pid}\nTracerPid:\t{tracer}\n"
        f"Uid:\t{uid}\t{uid}\t{saved}\t{uid}\n",
        encoding="ascii",
    )
    (folder / "timers").write_text(timers, encoding="ascii")
    shared = fds if fds is not None else {0: "02", 1: "0100002"}
    leader = threads.get(pid, "S")
    (folder / "stat").write_text(_stat_text(pid, leader, start), encoding="ascii")
    for tid, state in threads.items():
        task = folder / "task" / str(tid)
        task.mkdir()
        (task / "stat").write_text(_stat_text(tid, state, start), encoding="ascii")
        (task / "fdinfo").mkdir()
        (task / "fd").mkdir()
        for fd, flags in (thread_fds or {}).get(tid, shared).items():
            (task / "fdinfo" / str(fd)).write_text(
                f"pos:\t0\nflags:\t{flags}\nmnt_id:\t15\nino:\t42\n", encoding="ascii"
            )
            if fd in dirs:
                (task / "fd" / str(fd)).mkdir()
            else:
                (task / "fd" / str(fd)).write_bytes(b"")
    return folder


def _states(proc: Path, pid: int) -> dict[int, str]:
    out = {}
    for task in (proc / str(pid) / "task").iterdir():
        text = (task / "stat").read_text(encoding="ascii")
        out[int(task.name)] = text.rpartition(")")[2].split()[0]
    return out


def _set_state(proc: Path, pid: int, change: Callable[[str], str]) -> None:
    folder = proc / str(pid)
    start = int((folder / "stat").read_text(encoding="ascii").rpartition(")")[2].split()[19])
    for task in (folder / "task").iterdir():
        old = (task / "stat").read_text(encoding="ascii").rpartition(")")[2].split()[0]
        (task / "stat").write_text(_stat_text(int(task.name), change(old), start), "ascii")
    leader = _states(proc, pid).get(pid)
    if leader is not None:
        (folder / "stat").write_text(_stat_text(pid, leader, start), encoding="ascii")


def _uids(proc: Path, pid: int) -> tuple[int, int]:
    for line in (proc / str(pid) / "status").read_text(encoding="ascii").splitlines():
        if line.startswith("Uid:"):
            fields = line.split()
            return int(fields[1]), int(fields[3])
    raise AssertionError("no Uid")


class Kernel:
    """What ``kill(-1, sig)`` does, on the fake ``/proc``: every process the caller may signal
    (real or saved UID equal to its own), except PID 1 and the caller. ``before`` and ``after``
    run at each call, before and after the signal (a fork between passes)."""

    def __init__(self, proc: Path, uid: int = OURS, own: int = OWN_PID) -> None:
        self.proc, self.uid, self.own = proc, uid, own
        self.calls: list[tuple[int, int]] = []
        self.before: list[Callable[[int], None]] = []
        self.after: list[Callable[[int], None]] = []
        self.deaf: set[int] = set()  # pids that do not change state (vfork parent in D, say)

    def __call__(self, pid: int, sig: int) -> None:
        assert pid == -1, "the stopper names no pid"
        self.calls.append((pid, sig))
        for hook in self.before:
            hook(len(self.calls))
        signalled = 0
        for folder in self.proc.iterdir():
            if not folder.name.isdigit():
                continue
            target = int(folder.name)
            if target in (1, self.own) or self.uid not in _uids(self.proc, target):
                continue
            signalled += 1
            if target in self.deaf:
                continue
            if sig == STOP:
                _set_state(self.proc, target, lambda s: s if s in "ZXT" else "T")
            elif sig == CONT:
                _set_state(self.proc, target, lambda s: "S" if s == "T" else s)
        for hook in self.after:
            hook(len(self.calls))
        if not signalled:
            raise ProcessLookupError("no process to signal")


def _proc(tmp_path: Path) -> Path:
    proc = tmp_path / "proc"
    proc.mkdir(parents=True)
    (proc / "self").mkdir()  # not a number: never read as a process
    (proc / "net").mkdir()
    return proc


def _pause(proc: Path) -> None:
    _process(proc, 1, uid=65535)


def _run(
    proc: Path,
    action: str,
    kill: Callable[[int, int], None],
    *,
    uid: int = OURS,
    pid: int = OWN_PID,
) -> int:
    now = [0.0]

    def sleep(seconds: float) -> None:
        now[0] += seconds

    return stopper.run(
        action,
        proc=str(proc),
        kill=kill,
        uid=uid,
        pid=pid,
        clock=lambda: now[0],
        sleep=sleep,
        age=lambda: 0.5,
    )


def _own(proc: Path) -> None:
    _process(proc, OWN_PID, threads={OWN_PID: "R"})


# ---- stop ----------------------------------------------------------------------------------


def test_stop_signals_every_process_of_its_uid_with_one_call_and_exits_0(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7, threads={7: "S", 8: "R", 9: "D"})
    _process(proc, 12, threads={12: "R"}, uid=500, saved=OURS)  # saved UID ours: we may signal it
    kernel = Kernel(proc)
    assert _run(proc, "stop", kernel) == stopper.EXIT_OK
    assert {sig for _, sig in kernel.calls} == {STOP}
    assert set(_states(proc, 7).values()) == {"T"}
    assert _states(proc, 12) == {12: "T"}
    assert _states(proc, OWN_PID) == {OWN_PID: "R"}  # never itself
    assert _states(proc, 1) == {1: "S"}  # never PID 1


def test_stop_repeats_until_a_child_forked_between_passes_is_stopped(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7)
    kernel = Kernel(proc)

    def fork(call: int) -> None:
        if call <= 3:  # a running child appears right after each of the first three signals
            _process(proc, 100 + call, threads={100 + call: "R"}, start=200 + call)

    kernel.after.append(fork)
    assert _run(proc, "stop", kernel) == stopper.EXIT_OK
    for child in (101, 102, 103):
        assert _states(proc, child) == {child: "T"}
    assert len(kernel.calls) == 5  # three unclean scans, then two clean ones


def test_stop_needs_two_clean_scans_with_the_same_processes(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7)
    kernel = Kernel(proc)

    def born_stopped(call: int) -> None:
        if call == 2:  # appears already stopped: the set changed, so one more clean scan
            _process(proc, 50, threads={50: "T"}, start=300)

    kernel.before.append(born_stopped)
    assert _run(proc, "stop", kernel) == stopper.EXIT_OK
    assert len(kernel.calls) == 3


def test_stop_exits_6_while_a_process_of_its_uid_is_not_in_state_t(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7)
    _process(proc, 9, threads={9: "D"})  # a vfork parent waits in D and does not stop
    kernel = Kernel(proc)
    kernel.deaf.add(9)
    assert _run(proc, "stop", kernel) == stopper.EXIT_NOT_ALL
    assert len(kernel.calls) <= stopper.MAX_PASSES


def test_a_tracing_stop_is_not_stopped(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7, threads={7: "t"})
    kernel = Kernel(proc)
    kernel.deaf.add(7)
    assert _run(proc, "stop", kernel) == stopper.EXIT_NOT_ALL


def test_a_live_thread_of_a_zombie_leader_is_not_stopped(tmp_path: Path) -> None:
    """A process whose main thread ended shows Z in its own ``stat`` while other threads run."""
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7, threads={7: "Z", 8: "R"})
    kernel = Kernel(proc)
    kernel.deaf.add(7)
    assert _run(proc, "stop", kernel) == stopper.EXIT_NOT_ALL


def test_a_zombie_with_no_live_thread_is_left_out(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7)
    _process(proc, 8, threads={8: "Z"})
    _process(proc, 9, threads={9: "X"}, uid=20000)  # dead, of another UID: not a live process
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_OK


def test_the_passes_are_bounded_in_number_and_in_time(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7)
    kernel = Kernel(proc)
    kernel.deaf.add(7)
    now = [0.0]

    def slow_sleep(seconds: float) -> None:
        now[0] += 1.0  # each pass takes a second

    code = stopper.run(
        "stop", proc=str(proc), kill=kernel, uid=OURS, pid=OWN_PID, clock=lambda: now[0],
        sleep=slow_sleep, age=lambda: 0.5,
    )  # fmt: skip
    assert code == stopper.EXIT_NOT_ALL
    assert len(kernel.calls) <= stopper.DEADLINE_S + 1
    fast = Kernel(proc)
    fast.deaf.add(7)
    assert _run(proc, "stop", fast) == stopper.EXIT_NOT_ALL
    assert len(fast.calls) == stopper.MAX_PASSES
    assert (stopper.MAX_PASSES, stopper.DEADLINE_S) == (100, 5.0)


def test_pid_1_of_its_uid_gives_7_and_so_does_a_pid_1_of_another_uid_but_the_pause_one(
    tmp_path: Path,
) -> None:
    for pid1_uid, expected in ((OURS, 7), (0, 7), (4242, 7), (65535, 0)):
        proc = _proc(tmp_path / str(pid1_uid))
        _process(proc, 1, uid=pid1_uid)
        _own(proc)
        _process(proc, 7)
        assert _run(proc, "stop", Kernel(proc)) == expected, pid1_uid
        assert _states(proc, 1) == {1: "S"}


def test_processes_of_another_uid_give_8_and_the_sensor_uid_does_not(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7)
    _process(proc, 30, uid=61000)  # the pod sensor, alive during a hunt
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_OK
    _process(proc, 31, uid=20000)
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_OTHER_UID
    assert _states(proc, 31) == {31: "S"}  # reported, never signalled by the fake kernel
    assert _run(proc, "cont", Kernel(proc)) == stopper.EXIT_OTHER_UID


def test_the_exit_codes_are_distinct_and_6_wins_over_8_over_7(tmp_path: Path) -> None:
    codes = [
        stopper.EXIT_OK,
        stopper.EXIT_USAGE,
        stopper.EXIT_REFUSED,
        stopper.EXIT_NO_EVIDENCE,
        stopper.EXIT_INTERNAL,
        stopper.EXIT_NOT_ALL,
        stopper.EXIT_PID1,
        stopper.EXIT_OTHER_UID,
        stopper.EXIT_ARMED,
        stopper.EXIT_STALE,
    ]
    assert codes == [0, 2, 3, 4, 5, 6, 7, 8, 9, 10]
    proc = _proc(tmp_path)
    _process(proc, 1, uid=OURS)  # 7
    _own(proc)
    _process(proc, 7)
    _process(proc, 31, uid=20000)  # 8
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_OTHER_UID
    _process(proc, 9, threads={9: "D"})  # 6
    kernel = Kernel(proc)
    kernel.deaf.add(9)
    assert _run(proc, "stop", kernel) == stopper.EXIT_NOT_ALL


def test_stop_with_no_process_of_its_uid_is_no_evidence(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 31, uid=20000)
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_NO_EVIDENCE


# ---- hostile and unreadable /proc ----------------------------------------------------------


def test_an_unreadable_or_malformed_proc_is_no_evidence(tmp_path: Path) -> None:
    missing = tmp_path / "missing"
    assert _run(missing, "stop", lambda p, s: None) == stopper.EXIT_NO_EVIDENCE

    def bad(write: Callable[[Path], None]) -> int:
        proc = _proc(tmp_path / uuid.uuid4().hex)
        _pause(proc)
        _own(proc)
        write(_process(proc, 7))
        return _run(proc, "stop", lambda p, s: None)

    assert bad(lambda f: (f / "stat").write_text("7 (x) T 1 2", "ascii")) == 4  # too short
    assert bad(lambda f: (f / "stat").write_text("7 no-paren T", "ascii")) == 4
    assert bad(lambda f: (f / "status").write_text("Name:\tx\n", "ascii")) == 4  # no Uid
    assert bad(lambda f: (f / "status").write_text("Uid:\ta b c d\n", "ascii")) == 4
    assert bad(lambda f: (f / "status").write_text("Uid:\t-1 -1 -1 -1\n", "ascii")) == 4
    big = "Name:\t" + "x" * (stopper.MAX_FILE_BYTES + 10) + "\nUid:\t10001 10001 10001 10001\n"
    assert bad(lambda f: (f / "status").write_text(big, "ascii")) == 4  # Uid past the bound
    assert bad(lambda f: (f / "task" / "7" / "stat").write_bytes(b"\xff\xfe")) == 4
    assert bad(lambda f: shutil.rmtree(f / "task")) == 4

    def thread_stat_is_a_folder(folder: Path) -> None:
        (folder / "task" / "7" / "stat").unlink()
        (folder / "task" / "7" / "stat").mkdir()

    assert bad(thread_stat_is_a_folder) == 4


def test_too_many_processes_or_threads_is_no_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert (stopper.MAX_PROCS, stopper.MAX_TASKS) == (4096, 16384)
    monkeypatch.setattr(stopper, "MAX_PROCS", 4)
    monkeypatch.setattr(stopper, "MAX_TASKS", 8)
    proc = _proc(tmp_path / "many")
    _pause(proc)
    _own(proc)
    for pid in range(2, 5):
        _process(proc, pid)
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_NO_EVIDENCE  # 5 processes
    proc = _proc(tmp_path / "threads")
    _pause(proc)
    _own(proc)
    _process(proc, 7, threads={tid: "S" for tid in range(7, 15)})  # 9 threads with PID 1
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_NO_EVIDENCE
    proc = _proc(tmp_path / "fits")
    _pause(proc)
    _own(proc)
    _process(proc, 7, threads={tid: "S" for tid in range(7, 14)})  # 8 threads with PID 1
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_OK


def test_the_reads_are_bounded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proc = _proc(tmp_path)
    huge = tmp_path / "huge"
    huge.write_bytes(b"x" * (10 * stopper.MAX_FILE_BYTES))
    assert len(stopper._read(str(huge))) == stopper.MAX_FILE_BYTES
    _pause(proc)
    assert stopper._read(str(proc / "1" / "stat")).startswith(b"1 (")


def test_a_pid_reused_between_reads_makes_the_scan_unclean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7)
    real = stopper._read
    reads = [0]

    def reuse(path: str) -> bytes:
        data = real(path)
        if path.replace("\\", "/").endswith("/7/status") and reads[0] < 3:
            reads[0] += 1  # between the two reads of stat, a new process takes pid 7
            start = 900 + reads[0]
            (proc / "7" / "stat").write_text(_stat_text(7, "T", start), encoding="ascii")
        return data

    monkeypatch.setattr(stopper, "_read", reuse)
    kernel = Kernel(proc)
    assert _run(proc, "stop", kernel) == stopper.EXIT_OK
    assert len(kernel.calls) >= 5  # three unclean scans, then two clean ones


def test_a_process_that_vanishes_during_the_scan_makes_it_unclean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7)
    _process(proc, 8)
    real = stopper._read
    gone = [False]

    def vanish(path: str) -> bytes:
        if path.replace("\\", "/").endswith("/8/status") and not gone[0]:
            gone[0] = True
            shutil.rmtree(proc / "8")
        return real(path)

    monkeypatch.setattr(stopper, "_read", vanish)
    kernel = Kernel(proc)
    assert _run(proc, "stop", kernel) == stopper.EXIT_OK
    assert len(kernel.calls) == 3  # the vanish, then two clean scans


def test_a_thread_that_ends_during_the_scan_makes_it_unclean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7, threads={7: "S", 8: "R"})
    real = stopper._read
    gone = [False]

    def end(path: str) -> bytes:
        if path.replace("\\", "/").endswith("/7/task/8/stat") and not gone[0]:
            gone[0] = True
            shutil.rmtree(proc / "7" / "task" / "8")
        return real(path)

    monkeypatch.setattr(stopper, "_read", end)
    kernel = Kernel(proc)
    assert _run(proc, "stop", kernel) == stopper.EXIT_OK
    assert len(kernel.calls) == 3


def test_the_real_ids_and_platform_are_read_without_signalling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(os, "getuid", lambda: 4321, raising=False)
    monkeypatch.setattr(os, "getpid", lambda: 99)
    if sys.platform == "win32":
        with pytest.raises(OSError):
            stopper._ids()
    else:
        assert stopper._ids() == (4321, 99)
    assert stopper._linux() is sys.platform.startswith("linux")


def test_scan_marks_a_pid_reused_between_its_two_stat_reads_unstable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stopped process of ours dies and a running one takes its PID between the ``stat`` and the
    ``status`` reads: only the second ``stat`` read sees it. The scan is then unstable and the PID
    is not counted with the old state."""
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7, threads={7: "T"})
    real = stopper._read
    done = [False]

    def reuse(path: str) -> bytes:
        data = real(path)
        if path.replace("\\", "/").endswith("/7/status") and not done[0]:
            done[0] = True
            (proc / "7" / "stat").write_text(_stat_text(7, "R", 555), encoding="ascii")
        return data

    monkeypatch.setattr(stopper, "_read", reuse)
    found = stopper.scan(str(proc), OURS, OWN_PID)
    assert found is not None
    assert found.unstable is True
    assert 7 not in {pid for pid, _ in found.ours}
    again = stopper.scan(str(proc), OURS, OWN_PID)
    assert again is not None and not again.unstable and again.ours == {(7, 555)}


# ---- wakes the suspect armed for itself (ADR-016, second amendment) ------------------------


def _stopped_pod(proc: Path, **ours: object) -> None:
    _pause(proc)
    _own(proc)
    _process(proc, 7, **ours)  # type: ignore[arg-type]


def _timer(signo: int) -> str:
    return f"ID: 0\nsignal: {signo}/0000000000000000\nnotify: signal/pid.7\nClockID: 1\n"


def test_a_posix_timer_that_sends_sigcont_or_sigkill_refuses_to_vouch(tmp_path: Path) -> None:
    for signo, expected in ((18, 9), (9, 9), (14, 0), (10, 0)):
        proc = _proc(tmp_path / str(signo))
        _stopped_pod(proc, timers=_timer(14) + _timer(signo))
        assert _run(proc, "stop", Kernel(proc)) == expected, signo
        assert set(_states(proc, 7).values()) == {"T"}  # stopped, but not vouched for


def test_missing_unreadable_or_oversized_timers_refuse_to_vouch(tmp_path: Path) -> None:
    proc = _proc(tmp_path / "missing")
    _stopped_pod(proc)
    (proc / "7" / "timers").unlink()
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_ARMED
    proc = _proc(tmp_path / "folder")
    _stopped_pod(proc)
    (proc / "7" / "timers").unlink()
    (proc / "7" / "timers").mkdir()
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_ARMED
    proc = _proc(tmp_path / "big")
    many = _timer(14) * (stopper.MAX_TIMERS_BYTES // len(_timer(14)) + 1)
    _stopped_pod(proc, timers=many)
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_ARMED
    proc = _proc(tmp_path / "garbled")
    _stopped_pod(proc, timers="ID: 0\nsignal: x/0\n")
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_ARMED


def test_a_descriptor_with_o_async_refuses_to_vouch(tmp_path: Path) -> None:
    for flags, expected in (("020002", 9), ("02024002", 9), ("02004002", 0), ("0100000", 0)):
        proc = _proc(tmp_path / flags)
        _stopped_pod(proc, fds={0: "02", 5: flags})
        assert _run(proc, "stop", Kernel(proc)) == expected, flags


def test_missing_or_unreadable_fdinfo_or_too_many_descriptors_refuse_to_vouch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = _proc(tmp_path / "missing")
    _stopped_pod(proc)
    shutil.rmtree(proc / "7" / "task" / "7" / "fdinfo")
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_ARMED
    proc = _proc(tmp_path / "nofd")
    _stopped_pod(proc)
    (proc / "7" / "task" / "7" / "fd" / "1").unlink()  # fdinfo lists it, fd does not
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_ARMED
    proc = _proc(tmp_path / "noflags")
    _stopped_pod(proc)
    (proc / "7" / "task" / "7" / "fdinfo" / "0").write_text("pos:\t0\n", encoding="ascii")
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_ARMED
    proc = _proc(tmp_path / "badflags")
    _stopped_pod(proc, fds={3: "9z"})
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_ARMED
    proc = _proc(tmp_path / "many")
    _stopped_pod(proc, fds={fd: "02" for fd in range(3)})
    monkeypatch.setattr(stopper, "MAX_FDS", 4)  # PID 1 of the pause UID is not read: 3 fit
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_OK
    _process(proc, 8, fds={0: "02", 1: "02"})
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_ARMED  # 5 in all


def test_a_thread_with_its_own_descriptor_table_is_read_too(tmp_path: Path) -> None:
    """``unshare(CLONE_FILES)`` gives a thread a table of its own, seen only under
    ``task/<tid>/fdinfo``."""
    for flags, expected in (("020002", 9), ("02", 0)):
        proc = _proc(tmp_path / flags)
        _stopped_pod(proc, threads={7: "S", 8: "S"}, thread_fds={8: {0: "02", 9: flags}})
        assert _run(proc, "stop", Kernel(proc)) == expected, flags
    proc = _proc(tmp_path / "missing")
    _stopped_pod(proc, threads={7: "S", 8: "S"})
    shutil.rmtree(proc / "7" / "task" / "8" / "fdinfo")
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_ARMED


def test_the_descriptor_budget_counts_every_thread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(stopper, "MAX_FDS", 4)
    proc = _proc(tmp_path / "fits")
    _stopped_pod(proc, threads={7: "S", 8: "S"}, fds={0: "02", 1: "02"})
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_OK  # 2 threads x 2 descriptors
    proc = _proc(tmp_path / "over")
    _stopped_pod(proc, threads={7: "S", 8: "S", 9: "S"}, fds={0: "02", 1: "02"})
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_ARMED  # 6 > 4


def test_an_open_directory_descriptor_refuses_to_vouch(tmp_path: Path) -> None:
    """dnotify (``F_NOTIFY``) leaves no mark in ``/proc``: a directory held open is refused."""
    proc = _proc(tmp_path / "dir")
    _stopped_pod(proc, fds={0: "02", 3: "02100000"}, dirs=frozenset({3}))
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_ARMED
    proc = _proc(tmp_path / "file")
    _stopped_pod(proc, fds={0: "02", 3: "02100000"})
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_OK


def test_the_wake_checks_stop_at_the_deadline_and_at_their_read_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = _proc(tmp_path)
    _stopped_pod(proc, timers=_timer(14) * 4)
    found = stopper.scan(str(proc), OURS, OWN_PID)
    assert found is not None
    assert stopper.armed(str(proc), found, clock=lambda: 0.0, deadline=5.0) is False
    assert stopper.armed(str(proc), found, clock=lambda: 9.0, deadline=5.0) is True
    monkeypatch.setattr(stopper, "MAX_ARMED_BYTES", 64)
    assert stopper.armed(str(proc), found, clock=lambda: 0.0, deadline=5.0) is True
    assert stopper.MAX_ARMED_BYTES == 64
    monkeypatch.undo()
    assert stopper.MAX_ARMED_BYTES == 8 * 1024 * 1024


def test_a_traced_process_of_its_uid_or_a_traced_pid_1_refuses_to_vouch(tmp_path: Path) -> None:
    proc = _proc(tmp_path / "ours")
    _stopped_pod(proc, tracer=12)
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_ARMED
    proc = _proc(tmp_path / "pid1")
    _process(proc, 1, uid=65535, tracer=40)
    _own(proc)
    _process(proc, 7)
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_ARMED
    proc = _proc(tmp_path / "other")  # traced, of another UID: reported as another UID
    _stopped_pod(proc)
    _process(proc, 31, uid=20000, tracer=31)
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_OTHER_UID


def test_the_wake_checks_read_pid_1_when_it_is_ours(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _process(proc, 1, uid=OURS, timers=_timer(18))
    _own(proc)
    _process(proc, 7)
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_ARMED  # 9 wins over 7


def test_a_status_without_tracerpid_is_no_evidence(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _stopped_pod(proc)
    (proc / "7" / "status").write_text("Name:\tx\nUid:\t10001 10001 10001 10001\n", "ascii")
    assert _run(proc, "stop", lambda p, s: None) == stopper.EXIT_NO_EVIDENCE
    bad = "Name:\tx\nTracerPid:\t-1\nUid:\t10001 10001 10001 10001\n"
    (proc / "7" / "status").write_text(bad, "ascii")
    assert _run(proc, "stop", lambda p, s: None) == stopper.EXIT_NO_EVIDENCE


def test_the_refusal_comes_after_6_and_before_8_and_7(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _process(proc, 1, uid=OURS)  # 7
    _own(proc)
    _process(proc, 7, timers=_timer(18))  # 9
    _process(proc, 31, uid=20000)  # 8
    assert _run(proc, "stop", Kernel(proc)) == stopper.EXIT_ARMED
    _process(proc, 9, threads={9: "D"})  # 6
    kernel = Kernel(proc)
    kernel.deaf.add(9)
    assert _run(proc, "stop", kernel) == stopper.EXIT_NOT_ALL


def test_cont_does_not_look_for_armed_wakes(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _stopped_pod(proc, threads={7: "T"}, timers=_timer(18), fds={4: "020002"}, tracer=3)
    assert _run(proc, "cont", Kernel(proc)) == stopper.EXIT_OK


# ---- cont ----------------------------------------------------------------------------------


def test_cont_is_idempotent_and_nothing_to_resume_is_success(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7, threads={7: "T", 8: "T"})
    kernel = Kernel(proc)
    assert _run(proc, "cont", kernel) == stopper.EXIT_OK
    assert set(_states(proc, 7).values()) == {"S"}
    assert {sig for _, sig in kernel.calls} == {CONT}
    assert _run(proc, "cont", Kernel(proc)) == stopper.EXIT_OK
    empty = _proc(tmp_path / "empty")
    _pause(empty)
    _own(empty)
    assert _run(empty, "cont", Kernel(empty)) == stopper.EXIT_OK


def test_cont_needs_a_stable_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A thread that ends during the scan hides its process, whose other threads may still be
    stopped: that scan cannot say nothing is left stopped."""
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7, threads={7: "T", 8: "T"})
    kernel = Kernel(proc)
    kernel.before.append(lambda call: kernel.deaf.add(7) if call == 1 else kernel.deaf.discard(7))
    real = stopper._read
    gone = [False]

    def end(path: str) -> bytes:
        if path.replace("\\", "/").endswith("/7/task/8/stat") and not gone[0]:
            gone[0] = True
            shutil.rmtree(proc / "7" / "task" / "8")
        return real(path)

    monkeypatch.setattr(stopper, "_read", end)
    assert _run(proc, "cont", kernel) == stopper.EXIT_OK
    assert len(kernel.calls) == 2
    assert _states(proc, 7) == {7: "S"}


def test_cont_leaves_a_tracing_stop_alone_and_exits_0(tmp_path: Path) -> None:
    """``SIGCONT`` does not end a ptrace stop; the suspect chose to be traced, and ``stop``
    refuses to vouch for a traced process in the first place."""
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7, threads={7: "t"})
    kernel = Kernel(proc)
    kernel.deaf.add(7)
    assert _run(proc, "cont", kernel) == stopper.EXIT_OK


def test_cont_exits_6_while_a_thread_of_its_uid_stays_stopped(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7, threads={7: "T"})
    kernel = Kernel(proc)
    kernel.deaf.add(7)
    assert _run(proc, "cont", kernel) == stopper.EXIT_NOT_ALL


def test_cont_gives_7_when_pid_1_of_its_uid_is_stopped(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _process(proc, 1, uid=OURS, threads={1: "T"})
    _own(proc)
    assert _run(proc, "cont", Kernel(proc)) == stopper.EXIT_PID1
    running = _proc(tmp_path / "running")
    _process(running, 1, uid=OURS)
    _own(running)
    assert _run(running, "cont", Kernel(running)) == stopper.EXIT_OK


def test_cont_with_an_unreadable_proc_is_no_evidence(tmp_path: Path) -> None:
    assert _run(tmp_path / "missing", "cont", lambda p, s: None) == stopper.EXIT_NO_EVIDENCE


# ---- refusals, usage, failures -------------------------------------------------------------


def test_it_refuses_uid_0_uid_61000_and_pid_1_without_signalling(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _pause(proc)
    _process(proc, 7)
    for uid, pid in ((0, OWN_PID), (61000, OWN_PID), (OURS, 1)):
        for action in ("stop", "cont"):
            calls: list[tuple[int, int]] = []
            code = _run(proc, action, lambda p, s, c=calls: c.append((p, s)), uid=uid, pid=pid)
            assert code == stopper.EXIT_REFUSED
            assert calls == []


def test_run_refuses_an_unknown_action(tmp_path: Path) -> None:
    calls: list[tuple[int, int]] = []
    assert _run(tmp_path, "kill", lambda p, s: calls.append((p, s))) == stopper.EXIT_USAGE
    assert calls == []


def test_usage_is_exactly_one_of_stop_or_cont_and_prints_nothing(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(stopper, "run", lambda *a, **k: pytest.fail("run reached"))
    for argv in ([], ["stop", "cont"], ["STOP"], ["--stop"], ["stop "], ["x"], ["stop", "stop"]):
        assert stopper.main(argv) == stopper.EXIT_USAGE
    assert capsys.readouterr() == ("", "")


def test_main_refuses_outside_linux(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(stopper, "_linux", lambda: False)
    monkeypatch.setattr(stopper, "run", lambda *a, **k: pytest.fail("run reached"))
    assert stopper.main(["stop"]) == stopper.EXIT_REFUSED


def test_main_makes_itself_not_dumpable_before_anything_else(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    order: list[str] = []
    monkeypatch.setattr(stopper, "_linux", lambda: order.append("linux") or True)
    monkeypatch.setattr(stopper, "_undumpable", lambda: order.append("undumpable") or True)
    monkeypatch.setattr(stopper, "_ptrace_scope", lambda proc: order.append("scope") or 1)
    monkeypatch.setattr(stopper, "_ids", lambda: order.append("ids") or (OURS, OWN_PID))
    monkeypatch.setattr(stopper, "run", lambda *a, **k: order.append("run") or 0)
    assert stopper.main(["stop"]) == 0
    assert order == ["linux", "undumpable", "scope", "ids", "run"]
    order.clear()
    monkeypatch.setattr(stopper, "_undumpable", lambda: order.append("undumpable") and False)
    assert stopper.main(["cont"]) == stopper.EXIT_REFUSED
    assert order == ["linux", "undumpable"]


@pytest.mark.parametrize("scope", [0, None])
def test_stop_refuses_where_the_nodes_ptrace_scope_is_under_1(
    monkeypatch: pytest.MonkeyPatch, scope: int | None
) -> None:
    """Lb9 security m1: the deployment declares ``ptrace_scope >= 1``; the stopper reads the
    node's own (``kernel.yama.ptrace_scope`` is not namespaced) and, under 1 or unreadable,
    signals nothing (11): a suspect of the same uid could trace the pause process otherwise.
    ``cont`` still runs: a resume must never be refused for it."""
    asked: list[str] = []
    monkeypatch.setattr(stopper, "_linux", lambda: True)
    monkeypatch.setattr(stopper, "_undumpable", lambda: True)
    monkeypatch.setattr(stopper, "_ptrace_scope", lambda proc: asked.append(proc) or scope)
    monkeypatch.setattr(stopper, "_ids", lambda: (OURS, OWN_PID))
    monkeypatch.setattr(stopper, "run", lambda *a, **k: 0)
    assert stopper.main(["stop"]) == stopper.EXIT_PTRACE_SCOPE == 11
    assert asked == ["/proc"]
    assert stopper.main(["cont"]) == 0
    assert asked == ["/proc"]


@pytest.mark.parametrize(
    ("text", "scope"),
    [("1\n", 1), ("0\n", 0), ("2", 2), ("3\n", 3), ("", None), ("x\n", None), ("4\n", None),
     ("-1\n", None), ("1" * 5000, None), (" 1\n", None), ("01\n", None)],
)  # fmt: skip
def test_ptrace_scope_reads_the_yama_file_and_fails_closed(
    tmp_path: Path, text: str, scope: int | None
) -> None:
    proc = tmp_path / "proc"
    yama = proc / "sys" / "kernel" / "yama"
    yama.mkdir(parents=True)
    (yama / "ptrace_scope").write_bytes(text.encode("ascii"))  # as the kernel writes it
    assert stopper._ptrace_scope(str(proc)) == scope


def test_ptrace_scope_without_yama_is_unknown(tmp_path: Path) -> None:
    assert stopper._ptrace_scope(str(tmp_path / "proc")) is None


def test_undumpable_fails_closed_without_prctl(monkeypatch: pytest.MonkeyPatch) -> None:
    import ctypes

    class NoPrctl:
        def __getattr__(self, name: str) -> object:
            raise AttributeError(name)

    class Fails:
        def prctl(self, *args: object) -> int:
            assert all(isinstance(a, ctypes.c_ulong) for a in args), args
            return -1

    monkeypatch.setattr(ctypes, "CDLL", lambda *a, **k: NoPrctl())
    assert stopper._undumpable() is False
    monkeypatch.setattr(ctypes, "CDLL", lambda *a, **k: Fails())
    assert stopper._undumpable() is False

    def broken(*a: object, **k: object) -> object:
        raise OSError("no libc")

    monkeypatch.setattr(ctypes, "CDLL", broken)
    assert stopper._undumpable() is False


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="prctl is Linux only")
def test_undumpable_really_clears_the_dumpable_flag_in_a_child() -> None:
    """In a child process, so this one stays as it was; nothing is signalled."""
    code = (
        "import ctypes, importlib.util, sys\n"
        "spec = importlib.util.spec_from_file_location('s', sys.argv[1])\n"
        "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
        "assert m._undumpable() is True\n"
        "print(ctypes.CDLL(None).prctl(3, 0, 0, 0, 0))\n"
    )
    out = subprocess.run(
        [sys.executable, "-I", "-c", code, str(SOURCE)], capture_output=True, check=True, text=True
    )  # nosec B603 - fixed arguments, no shell
    assert out.stdout.strip() == "0"


def test_an_internal_failure_is_5_with_no_output(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """``run`` is replaced, so the real kill bound by ``main`` is never called."""
    seen: dict[str, object] = {}

    def broken(action: str, **kwargs: object) -> int:
        seen.update(kwargs, action=action)
        raise RuntimeError("secret detail from /proc")

    monkeypatch.setattr(stopper, "_linux", lambda: True)
    monkeypatch.setattr(stopper, "_undumpable", lambda: True)
    monkeypatch.setattr(stopper, "run", broken)
    monkeypatch.setattr(stopper, "_ids", lambda: (OURS, OWN_PID))
    monkeypatch.setattr(stopper, "_ptrace_scope", lambda proc: 1)
    assert stopper.main(["stop"]) == stopper.EXIT_INTERNAL
    assert capsys.readouterr() == ("", "")
    assert seen["action"] == "stop" and seen["proc"] == "/proc"
    assert seen["uid"] == OURS and seen["pid"] == OWN_PID
    assert callable(seen["age"])


def test_a_kill_that_fails_otherwise_is_internal(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7)

    def refused(pid: int, sig: int) -> None:
        raise PermissionError("no")

    with pytest.raises(PermissionError):
        _run(proc, "stop", refused)


# ---- a stopper that got old (Lb8 security I1) ----------------------------------------------
#
# A stopper the suspect stopped before it ended stays in the pod; the SIGCONT of a later resume
# wakes it too, and it then ran a whole stop after the release. Before each signal it compares its
# own age (its start time against /proc/uptime: time stopped counts) with MAX_AGE_S, and past it,
# or when it cannot tell, it signals nothing more and exits 10.


def _aging(proc: Path, ages: list[float], action: str, kernel: Kernel) -> int:
    now = [0.0]

    def sleep(seconds: float) -> None:
        now[0] += seconds

    def age() -> float | None:
        return ages.pop(0) if len(ages) > 1 else ages[0]

    return stopper.run(
        action, proc=str(proc), kill=kernel, uid=OURS, pid=OWN_PID, clock=lambda: now[0],
        sleep=sleep, age=age,
    )  # fmt: skip


@pytest.mark.parametrize("action", ["stop", "cont"])
def test_a_stopper_older_than_its_bound_signals_nothing_and_exits_10(
    tmp_path: Path, action: str
) -> None:
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7, threads={7: "T"} if action == "cont" else None)
    kernel = Kernel(proc)
    assert _aging(proc, [stopper.MAX_AGE_S + 0.01], action, kernel) == stopper.EXIT_STALE
    assert kernel.calls == []


@pytest.mark.parametrize("age", [None, float("nan"), -1.0])
def test_an_age_it_cannot_tell_signals_nothing(tmp_path: Path, age: float | None) -> None:
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7)
    kernel = Kernel(proc)
    assert _aging(proc, [age], "stop", kernel) == stopper.EXIT_STALE  # type: ignore[list-item]
    assert kernel.calls == []


def test_a_stopper_that_gets_old_between_passes_sends_no_further_signal(tmp_path: Path) -> None:
    """Stopped by the suspect after its first signal and woken later: its next pass is refused."""
    proc = _proc(tmp_path)
    _pause(proc)
    _own(proc)
    _process(proc, 7, threads={7: "D"})
    kernel = Kernel(proc)
    kernel.deaf.add(7)  # never in T: it keeps passing
    code = _aging(proc, [1.0, 2.0, stopper.MAX_AGE_S + 1], "stop", kernel)
    assert code == stopper.EXIT_STALE
    assert len(kernel.calls) == 2


def test_the_age_bound_is_over_a_whole_run_and_under_the_actuators_wait() -> None:
    """A stopper that runs as meant sends its last signal within DEADLINE_S of its start; the
    actuator stops waiting for it at STOPPER_WAIT_S, after which none may signal any more."""
    from bladerunner.k8s import suspend

    assert stopper.MAX_AGE_S == 10.0
    assert stopper.DEADLINE_S * 2 <= stopper.MAX_AGE_S < suspend.STOPPER_WAIT_S


def _uptime(proc: Path, text: str) -> None:
    (proc / "uptime").write_text(text, encoding="ascii")


def test_age_is_the_uptime_less_the_start_time_of_its_own_process(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _process(proc, OWN_PID, start=1234)  # 12.34 s after boot at 100 ticks a second
    _uptime(proc, "20.34 50.00\n")
    assert stopper._age(str(proc), OWN_PID, tick=100) == pytest.approx(8.0)


@pytest.mark.parametrize("uptime", ["", "x 1\n", "-1 2\n", "nan 1\n", "inf 1\n", None])
def test_age_is_none_when_it_cannot_be_read(tmp_path: Path, uptime: str | None) -> None:
    proc = _proc(tmp_path)
    _process(proc, OWN_PID, start=1234)
    if uptime is not None:
        _uptime(proc, uptime)
    assert stopper._age(str(proc), OWN_PID, tick=100) is None


def test_age_is_none_without_its_own_stat_or_a_tick(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    _uptime(proc, "20.00 1.00\n")
    assert stopper._age(str(proc), OWN_PID, tick=100) is None
    _process(proc, OWN_PID, start=1234)
    assert stopper._age(str(proc), OWN_PID, tick=0) is None
    _uptime(proc, "1.00 1.00\n")  # started after the uptime it reads: not an age
    assert stopper._age(str(proc), OWN_PID, tick=100) is None


def test_main_binds_the_age_of_its_own_process(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}
    monkeypatch.setattr(stopper, "_linux", lambda: True)
    monkeypatch.setattr(stopper, "_undumpable", lambda: True)
    monkeypatch.setattr(stopper, "_ids", lambda: (OURS, OWN_PID))
    monkeypatch.setattr(stopper, "_tick", lambda: 100)
    monkeypatch.setattr(stopper, "_ptrace_scope", lambda proc: 1)
    asked: list[tuple[str, int, int]] = []
    monkeypatch.setattr(
        stopper, "_age", lambda proc, pid, *, tick: asked.append((proc, pid, tick)) or 3.0
    )

    def run(action: str, **kwargs: object) -> int:
        seen.update(kwargs)
        return 0

    monkeypatch.setattr(stopper, "run", run)
    assert stopper.main(["stop"]) == 0
    age = seen["age"]
    assert callable(age) and age() == 3.0
    assert asked == [("/proc", OWN_PID, 100)]


def test_tick_is_the_kernels_clock_rate_or_zero() -> None:
    tick = stopper._tick()
    assert type(tick) is int and tick >= 0
    if sys.platform.startswith("linux"):
        assert tick > 0


def test_tick_reads_sysconf_off_windows_and_is_zero_when_it_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(
        os, "sysconf", lambda name: 100 if name == "SC_CLK_TCK" else 0, raising=False
    )
    assert stopper._tick() == 100

    def broken(name: str) -> int:
        raise ValueError(name)

    monkeypatch.setattr(os, "sysconf", broken, raising=False)
    assert stopper._tick() == 0
    monkeypatch.setattr(sys, "platform", "win32")
    assert stopper._tick() == 0


# ---- by construction -----------------------------------------------------------------------


def _tree() -> ast.Module:
    return ast.parse(SOURCE.read_text(encoding="utf-8"))


def test_the_real_kill_and_ids_are_bound_only_in_main() -> None:
    """``run`` takes the kill function with no default; ``os.kill``, ``os.getuid`` and
    ``os.getpid`` are named only inside ``main`` and ``_ids``."""
    tree = _tree()
    places: list[str] = []
    for func in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
        for node in ast.walk(func):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "os"
                and node.attr in {"kill", "killpg", "getuid", "getpid"}
            ):
                places.append(f"{func.name}:{node.attr}")
    assert sorted(places) == ["_ids:getpid", "_ids:getuid", "main:kill"]
    for node in ast.walk(tree):  # no other way to reach them: ``from os import kill``, getattr
        if isinstance(node, ast.ImportFrom):
            assert node.module not in {"os", "posix", "signal", "ctypes"}, node.module
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") in {"getattr", "__import__"}:
            first = node.args[0] if node.args else None
            assert not (isinstance(first, ast.Name) and first.id in {"os", "ctypes"})
            if isinstance(first, ast.Name) and first.id == "signal":  # signal numbers only
                second = node.args[1]
                assert isinstance(second, ast.Constant) and str(second.value).startswith("SIG")
    ctypes_in = {
        func.name
        for func in ast.walk(tree)
        if isinstance(func, ast.FunctionDef)
        for node in ast.walk(func)
        if isinstance(node, ast.Name) and node.id == "ctypes"
    }
    assert ctypes_in == {"_undumpable"}
    top = [n for n in tree.body if not isinstance(n, ast.FunctionDef)]
    for node in top:
        for inner in ast.walk(node):
            assert not (isinstance(inner, ast.Attribute) and inner.attr in {"kill", "killpg"})
    run = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "run")
    names = [a.arg for a in run.args.kwonlyargs]
    assert "kill" in names
    assert run.args.kw_defaults[names.index("kill")] is None


def test_the_module_is_standard_library_only_and_writes_nothing() -> None:
    tree = _tree()
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.add((node.module or "").split(".")[0])
        elif isinstance(node, ast.Call) and getattr(node.func, "id", "") == "print":
            names.add("print")
        elif isinstance(node, ast.Attribute) and node.attr in {"stdout", "stderr", "write"}:
            names.add(node.attr)
    assert names <= {"__future__", "collections", "ctypes", "os", "signal", "stat", "sys", "time"}


# ---- the real /proc, read only -------------------------------------------------------------


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads the real /proc of Linux")
def test_a_scan_of_the_real_proc_finds_this_process_running() -> None:
    """Only a scan: nothing is signalled. This process is left out as the caller would be, and
    the pytest parent (this process's UID) is seen as not stopped."""
    scan = stopper.scan("/proc", os.getuid(), os.getpid())  # type: ignore[attr-defined]
    assert scan is not None
    assert os.getpid() not in {pid for pid, _ in scan.ours}


# ---- the real program, in disposable Docker containers -------------------------------------

BASE = "python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34"
# A workload of the target UID: a parent with threads that keeps forking short-lived children,
# and a child that forks a grandchild of its own.
WORKLOAD = """
import os, threading, time
def spin():
    while True:
        sum(range(1000))
for _ in range(3):
    threading.Thread(target=spin, daemon=True).start()
if os.fork() == 0:
    if os.fork() == 0:
        while True:
            time.sleep(0.01)
    while True:
        time.sleep(0.01)
while True:
    pid = os.fork()
    if pid == 0:
        time.sleep(0.05)
        os._exit(0)
    os.waitpid(pid, 0)
"""
# Counts, from outside the target UID, the live processes of a UID that are not stopped.
CHECK = """
import os, sys
uid = int(sys.argv[1])
running = stopped = 0
for name in os.listdir('/proc'):
    if not name.isdigit():
        continue
    try:
        with open(f'/proc/{name}/status') as f:
            line = next(l for l in f if l.startswith('Uid:'))
        if int(line.split()[1]) != uid:
            continue
        states = []
        for tid in os.listdir(f'/proc/{name}/task'):
            with open(f'/proc/{name}/task/{tid}/stat') as f:
                states.append(f.read().rpartition(')')[2].split()[0])
    except (OSError, StopIteration):
        continue
    live = [s for s in states if s not in 'ZX']
    if not live:
        continue
    if all(s == 'T' for s in live):
        stopped += 1
    else:
        running += 1
print(running, stopped)
"""


def _docker() -> str:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not available")
    probe = subprocess.run([docker, "info"], capture_output=True, check=False)  # nosec B603 - fixed docker arguments, no shell
    if probe.returncode != 0:
        pytest.skip("the docker daemon is not running")
    image = subprocess.run([docker, "image", "inspect", BASE], capture_output=True, check=False)  # nosec B603 - fixed docker arguments, no shell
    if image.returncode != 0:
        pytest.skip(f"{BASE} is not present locally")
    return docker


class Pod:
    """Containers that share one PID namespace, as a pod with ``shareProcessNamespace``: the first
    one is PID 1. Every container is removed at the end."""

    def __init__(self, docker: str) -> None:
        self.docker = docker
        self.tag = uuid.uuid4().hex[:12]
        self.names: list[str] = []

    def start(self, user: str, script: str, extra: tuple[str, ...] = ()) -> None:
        name = f"brstoptest-{self.tag}-{len(self.names)}"
        command = [self.docker, "run", "-d", "--rm", "--name", name, "--network", "none",
                   "--user", user, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                   *extra]  # fmt: skip
        if self.names:
            command += ["--pid", f"container:{self.names[0]}"]
        command += [BASE, "python", "-I", "-B", "-c", script]
        subprocess.run(command, check=True, capture_output=True)  # nosec B603 - fixed docker arguments, no shell
        self.names.append(name)

    def run(
        self, user: str, args: list[str], stdin: bytes = b""
    ) -> subprocess.CompletedProcess[bytes]:
        command = [self.docker, "run", "-i", "--rm", "--network", "none", "--user", user,
                   "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
                   "--pid", f"container:{self.names[0]}", BASE, *args]  # fmt: skip
        return subprocess.run(command, input=stdin, capture_output=True, check=False, timeout=120)  # nosec B603 - fixed docker arguments, no shell

    def stopper(self, user: str, action: str) -> subprocess.CompletedProcess[bytes]:
        return self.run(user, ["python", "-I", "-B", "-", action], SOURCE.read_bytes())

    def count(self, uid: int) -> tuple[int, int]:
        out = self.run("65534:65534", ["python", "-I", "-B", "-c", CHECK, str(uid)])
        running, stopped = out.stdout.split()
        return int(running), int(stopped)

    def remove(self) -> None:
        for name in self.names:
            subprocess.run([self.docker, "rm", "-f", name], capture_output=True, check=False)  # nosec B603 - fixed docker arguments, no shell


@pytest.fixture
def pod() -> Iterator[Pod]:
    made = Pod(_docker())
    try:
        yield made
    finally:
        made.remove()


@pytest.mark.docker
def test_real_stop_and_cont_of_a_forking_workload_in_a_pod_like_namespace(pod: Pod) -> None:
    pod.start("65535:65535", "import time; time.sleep(300)")  # PID 1, the pause UID
    pod.start("10001:10001", WORKLOAD)
    pod.start("61000:61000", "import time; time.sleep(300)")  # the sensor UID
    for _ in range(50):
        if pod.count(10001)[0] >= 3:
            break
    stop = pod.stopper("10001:10001", "stop")
    assert (stop.returncode, stop.stdout, stop.stderr) == (stopper.EXIT_OK, b"", b"")
    assert pod.count(10001)[0] == 0 and pod.count(10001)[1] >= 3
    again = pod.stopper("10001:10001", "stop")
    assert again.returncode == stopper.EXIT_OK
    cont = pod.stopper("10001:10001", "cont")
    assert (cont.returncode, cont.stdout, cont.stderr) == (stopper.EXIT_OK, b"", b"")
    running, stopped = pod.count(10001)
    assert stopped == 0 and running >= 3
    assert pod.stopper("10001:10001", "cont").returncode == stopper.EXIT_OK


@pytest.mark.docker
def test_real_runs_give_7_8_3_and_2(pod: Pod) -> None:
    pod.start("10001:10001", WORKLOAD)  # the workload is PID 1: it cannot be stopped from inside
    assert pod.stopper("10001:10001", "stop").returncode == stopper.EXIT_PID1
    assert pod.stopper("10001:10001", "cont").returncode == stopper.EXIT_OK
    pod.start("20000:20000", "import time; time.sleep(300)")  # another UID, alive
    assert pod.stopper("10001:10001", "stop").returncode == stopper.EXIT_OTHER_UID
    assert pod.stopper("10001:10001", "cont").returncode == stopper.EXIT_OTHER_UID
    assert pod.stopper("0:0", "stop").returncode == stopper.EXIT_REFUSED
    assert pod.stopper("61000:61000", "stop").returncode == stopper.EXIT_REFUSED
    usage = pod.stopper("10001:10001", "halt")
    assert (usage.returncode, usage.stdout, usage.stderr) == (stopper.EXIT_USAGE, b"", b"")


@pytest.mark.docker
def test_real_run_alone_is_pid_1_and_refused() -> None:
    docker = _docker()
    command = [docker, "run", "-i", "--rm", "--network", "none", "--user", "10001:10001",
               "--cap-drop", "ALL", BASE, "python", "-I", "-B", "-", "stop"]  # fmt: skip
    out = subprocess.run(
        command, input=SOURCE.read_bytes(), capture_output=True, check=False, timeout=120
    )  # nosec B603 - fixed docker arguments, no shell
    assert out.returncode == stopper.EXIT_REFUSED


# Workloads that arm a wake before they are stopped (ADR-016, second amendment).
TIMER = """
import ctypes, time
libc = ctypes.CDLL(None, use_errno=True)
event = ctypes.create_string_buffer(64)
ctypes.memmove(ctypes.addressof(event) + 8, ctypes.byref(ctypes.c_int(18)), 4)  # SIGCONT
ctypes.memmove(ctypes.addressof(event) + 12, ctypes.byref(ctypes.c_int(0)), 4)  # SIGEV_SIGNAL
timer = ctypes.c_void_p()
assert libc.timer_create(1, event, ctypes.byref(timer)) == 0
spec = (ctypes.c_long * 4)(0, 0, 600, 0)  # one shot in 600 s
assert libc.timer_settime(timer, 0, spec, None) == 0
while True:
    time.sleep(0.01)
"""
ASYNC = """
import fcntl, os, time
read, write = os.pipe()
fcntl.fcntl(read, fcntl.F_SETOWN, os.getpid())
fcntl.fcntl(read, 10, 18)  # F_SETSIG = SIGCONT
fcntl.fcntl(read, fcntl.F_SETFL, fcntl.fcntl(read, fcntl.F_GETFL) | os.O_ASYNC)
while True:
    time.sleep(0.01)
"""
TRACED = """
import ctypes, os, time
if os.fork() == 0:
    assert ctypes.CDLL(None).ptrace(0, 0, None, None) == 0  # PTRACE_TRACEME
    while True:
        time.sleep(0.01)
while True:
    time.sleep(1)
"""


def _armed_pod(pod: Pod, script: str, extra: tuple[str, ...] = ()) -> None:
    pod.start("65535:65535", "import time; time.sleep(300)")
    pod.start("10001:10001", script, extra)
    for _ in range(50):
        if pod.count(10001)[0] >= 1:
            break


@pytest.mark.docker
def test_real_timer_that_sends_sigcont_refuses_to_vouch(pod: Pod) -> None:
    _armed_pod(pod, TIMER)
    out = pod.stopper("10001:10001", "stop")
    assert (out.returncode, out.stdout, out.stderr) == (stopper.EXIT_ARMED, b"", b"")
    assert pod.count(10001) == (0, 1)  # stopped all the same, only not vouched for
    assert pod.stopper("10001:10001", "cont").returncode == stopper.EXIT_OK


@pytest.mark.docker
def test_real_o_async_descriptor_refuses_to_vouch(pod: Pod) -> None:
    _armed_pod(pod, ASYNC)
    assert pod.stopper("10001:10001", "stop").returncode == stopper.EXIT_ARMED
    assert pod.stopper("10001:10001", "cont").returncode == stopper.EXIT_OK


@pytest.mark.docker
def test_real_traced_child_is_never_vouched_for(pod: Pod) -> None:
    _armed_pod(pod, TRACED)
    out = pod.stopper("10001:10001", "stop")
    assert out.returncode in (stopper.EXIT_NOT_ALL, stopper.EXIT_ARMED)
    assert out.returncode != stopper.EXIT_OK


# A thread with a descriptor table of its own holds the O_ASYNC pipe. Docker's default seccomp
# profile refuses unshare, so this workload runs unconfined; a raw clone() without CLONE_FILES gives
# the same shape under the default profile.
OWN_TABLE = """
import ctypes, fcntl, os, threading, time
libc = ctypes.CDLL(None, use_errno=True)
def hide():
    assert libc.unshare(0x400) == 0, ctypes.get_errno()  # CLONE_FILES
    read, write = os.pipe()
    fcntl.fcntl(read, fcntl.F_SETOWN, os.getpid())
    fcntl.fcntl(read, 10, 18)  # F_SETSIG = SIGCONT
    fcntl.fcntl(read, fcntl.F_SETFL, fcntl.fcntl(read, fcntl.F_GETFL) | os.O_ASYNC)
    while True:
        time.sleep(0.01)
threading.Thread(target=hide, daemon=True).start()
while True:
    time.sleep(0.01)
"""
DNOTIFY = """
import fcntl, os, time
folder = os.open("/tmp", os.O_RDONLY)
fcntl.fcntl(folder, 10, 18)  # F_SETSIG = SIGCONT
fcntl.fcntl(folder, fcntl.F_NOTIFY, fcntl.DN_CREATE | fcntl.DN_MODIFY | fcntl.DN_MULTISHOT)
while True:
    time.sleep(0.01)
"""


@pytest.mark.docker
def test_real_o_async_in_a_thread_with_its_own_table_refuses_to_vouch(pod: Pod) -> None:
    _armed_pod(pod, OWN_TABLE, ("--security-opt", "seccomp=unconfined"))
    out = pod.stopper("10001:10001", "stop")
    assert (out.returncode, out.stdout, out.stderr) == (stopper.EXIT_ARMED, b"", b"")
    assert pod.stopper("10001:10001", "cont").returncode == stopper.EXIT_OK


@pytest.mark.docker
def test_real_dnotify_on_a_directory_refuses_to_vouch(pod: Pod) -> None:
    _armed_pod(pod, DNOTIFY)
    out = pod.stopper("10001:10001", "stop")
    assert (out.returncode, out.stdout, out.stderr) == (stopper.EXIT_ARMED, b"", b"")
    assert pod.stopper("10001:10001", "cont").returncode == stopper.EXIT_OK
