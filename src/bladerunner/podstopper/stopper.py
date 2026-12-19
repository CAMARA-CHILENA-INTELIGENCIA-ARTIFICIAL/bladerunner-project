# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The pod stopper (TASK-016, ADR-016 item 6): the program of the ephemeral containers
``br-stop-<session>-<n>`` (argument ``stop``) and ``br-cont-<session>-<n>`` (argument ``cont``).

It runs with the target container's UID and GID, no capability, no environment and no mount, in
a pod whose process namespace it shares. ``stop`` sends ``SIGSTOP`` and ``cont`` sends
``SIGCONT`` with one ``kill(-1, sig)``: the kernel delivers it to every process the caller may
signal (real or saved UID equal to its own) in its PID namespace, except PID 1 and the caller
itself. It names no PID, so a PID reused between a read and the signal cannot redirect it, and a
fork cannot slip between the listing and the signal; no pidfd is needed. The signal is repeated
at each pass.

After each signal it waits ``SETTLE_S`` and reads ``/proc``. A process of its UID is stopped when
every live thread (``task/<tid>/stat``) is in state ``T``; ``t`` (a tracing stop) does not count,
because the tracer can resume it. Threads matter: a process whose main thread ended shows ``Z``
in its own ``stat`` while its other threads run. A process with no live thread (a zombie) is left
out. ``stat`` is read before and after the rest of a process's files, and a different start time
means the PID was reused during the scan; that scan, like one in which a process or thread
vanished, is not clean. ``stop`` succeeds after two consecutive clean scans that find every
process of its UID stopped, with the same set of (PID, start time); ``cont`` after one complete
scan with no thread of its UID stopped (nothing to resume is success; it is idempotent). Both are
bounded: ``MAX_PASSES`` passes and ``DEADLINE_S`` seconds.

The result is the exit code only. The program writes nothing to stdout or stderr: the actuator
reads the container's exit code in the pod status, never its log, and a process of the same UID
could write into that log. Everything read in ``/proc`` is hostile: each file is read up to
``MAX_FILE_BYTES`` (``timers`` up to ``MAX_TIMERS_BYTES``), the listing up to ``MAX_PROCS``
processes, ``MAX_TASKS`` threads and ``MAX_FDS`` descriptors, and nothing read is ever printed.

From its first line of Python it makes itself not dumpable (``prctl(PR_SET_DUMPABLE, 0)``): a
process of the same UID can then not trace it, and its sensitive ``/proc`` files (``mem``,
``environ``, ``fd``) are closed to it, while ``status``, ``stat``, ``cmdline`` and the folder's owner
stay as they were. If that fails it refuses (3). During the interpreter's start-up, about 30 ms,
it is still dumpable; under the precondition ``ptrace_scope >= 1`` (below) that window gives a
process of the same UID nothing it could not already do: stop or kill it.

A stopped process can arrange for the kernel to resume it later with no running process of its own
(ADR-016, second amendment). So, once every process of its UID is seen stopped, ``stop`` refuses to
vouch (9) when it sees a wake armed that it can detect: a POSIX timer (``/proc/<pid>/timers``)
whose signal is ``SIGCONT`` or ``SIGKILL``; a descriptor, in the table of any thread
(``task/<tid>/fdinfo``: a thread can have a table of its own), whose flags hold ``O_ASYNC``; an
open directory descriptor (a conservative cover for dnotify, ``F_NOTIFY``, which leaves no mark in
``/proc``: ``fd/<n>`` is only ``stat``-ed, which the kernel resolves to the open file itself, so no
path of the suspect's filesystem is looked up and nothing is opened); or a process of its UID, or
PID 1 of any UID, with a tracer (``TracerPid`` not 0). A traced process of its UID shows ``t`` when
signalled, so in practice it ends in 6, before this check; the tracer check bites for PID 1. It
also refuses when ``timers``, ``fdinfo`` or ``fd`` is missing, unreadable or malformed, when
``timers`` fills its bound, and when the check exceeds ``MAX_FDS`` descriptors, ``MAX_ARMED_BYTES``
read, or ``DEADLINE_S`` more seconds: absence of data is not "nothing armed". On a kernel
without the ``timers`` file (no ``CONFIG_CHECKPOINT_RESTORE``) ``stop`` therefore never gives 0.
``cont`` does none of this: it only resumes.

=====  =========================================================================================
Exit   Meaning
=====  =========================================================================================
0      ``stop``: every live process of its UID seen stopped, in two consecutive clean scans, and no
       wake armed that it can see. ``cont``: no thread of its UID left in ``T``, in a clean scan (a
       thread in a tracing stop ``t`` is left as it is: ``SIGCONT`` does not end it, the suspect
       chose to be traced, and ``stop`` never vouches for a traced process).
2      Usage: not exactly one argument, ``stop`` or ``cont``.
3      Refused, nothing signalled: its UID is 0 or 61000 (the pod sensor's), it could not make
       itself not dumpable, the system is not Linux, or it is PID 1. It is PID 1 only in an
       ephemeral container with neither a shared nor a targeted namespace, a shape the attach policy
       is to forbid.
4      No evidence: ``/proc`` unreadable, malformed or over a bound, or ``stop`` found no process of
       its UID at all (with only PID 1 of its UID it gives 7). A signal may have been sent.
5      Internal error.
6      Some process of its UID was not in the expected state within the bounds (a parent blocked
       in ``vfork`` stays in ``D``; a traced process stays in ``t``; a process that keeps forking
       faster than the passes; processes that keep vanishing during the scans).
7      ``stop``: the rest is stopped, but PID 1 has its UID, or another UID that is not 65535 (the
       pause image's): the kernel does not deliver ``kill(-1)`` to PID 1, so the program cannot
       vouch for it. ``cont``: PID 1 has its UID and is stopped.
8      Its own processes are done, but live processes of another UID share the namespace. They are
       reported, never ignored; only the pod sensor's UID 61000 and a PID 1 of UID 65535 are left
       out. They were not signalled: the kernel refuses that across UIDs.
9      ``stop``: every process of its UID is stopped, but a wake armed or a tracer was seen, or the
       data to rule them out was missing: it refuses to vouch. The processes stay stopped.
10     Too old to signal: before each signal it reads its own age (its start time in
       ``/proc/<pid>/stat`` against ``/proc/uptime``, so time spent stopped counts), and past
       ``MAX_AGE_S``, or when it cannot tell, it sends nothing more. A signal of an earlier pass
       may have been sent. This is the stopper the suspect stopped, woken later by a resume's
       ``SIGCONT``: it must not run a stop after the release.
11     ``stop`` only, nothing signalled: the node's ``kernel.yama.ptrace_scope`` is under 1, or it
       cannot be read (no Yama). There a process of its UID could trace the pause process, or the
       stopper itself before it is not dumpable, and forge its result. The deployment declares
       a scope of at least 1 (the actuator's config); this is the node's own answer, read from
       the pod (Lb9 security m1). ``cont`` does not check it: a resume is never refused for it.
=====  =========================================================================================

Precedence: 11 before any signal of a ``stop``; 10 before anything is signalled in its pass; then 4 over 6 over 9 over 8 over 7. 1 is an uncaught failure of the interpreter itself and
137 a kill from outside (the memory limit of the pod, for instance). The caller must treat 4 and 6
alike: a process that ends during a read can turn one into the other, so the suspect chooses which
one it causes. Every code but 0 (and 7 under the rule below) means the suspension is not verified.

PID 1 in a pod: measured on kind, with ``shareProcessNamespace: true`` and a pod-level
``runAsUser: 10001``, PID 1 is the ``pause`` process with UID 10001, so ``stop`` there gives 7.
Without ``shareProcessNamespace`` the ephemeral container joins the target container's namespace
(``targetContainerName``) and the agent itself is PID 1: ``stop`` gives 7 too (or 8, or 9), and the
caller must read it as ``not_achievable``. The program cannot tell ``pause`` from an agent that is
PID 1 and does not read the pod spec; the caller accepts 7 only for a pod whose spec has
``shareProcessNamespace: true``.

Limits:

- A suspension by ``SIGSTOP`` is not durable against the suspect. Before it is stopped, a process
  can have the kernel send it ``SIGCONT`` later: a POSIX timer, a signal on an ``O_ASYNC``
  descriptor fired by outside input (an established connection included), a parent-death signal
  (``PR_SET_PDEATHSIG``), the ``SIGHUP`` and ``SIGCONT`` the kernel sends to a stopped process
  group that becomes orphaned, or dnotify on a directory. The parent-death signal and dnotify are
  not visible in ``/proc``: the refusal of any open directory descriptor is a conservative cover for
  dnotify, a parent killed by a visible ``SIGKILL`` timer is refused, a parent killed another way
  (the OOM killer, say) is not seen, and the sensor's counters are the backstop for all of them. Exit 0
  says the processes were stopped when it ended, not that they stay so: the pod sensor's counters
  against a baseline are the check that lasts (ADR-016 item 7, second amendment).
- A process of the same UID can send ``SIGCONT``, stop, kill or trace other processes of that UID.
  It can also stop the stopper before its first signal (the stopper then never ends) or kill it:
  the caller bounds the wait on its own clock and reads a container that did not end, 137 or 1 as
  unverified. A stopper stopped that way stays in the pod, and any later ``SIGCONT`` of its UID
  (a resume) wakes it: its age is then past ``MAX_AGE_S``, which is under the caller's wait, and
  it exits 10 with no further signal. Not dumpable, the stopper cannot be traced by it; the pause process can be where
  ``kernel.yama.ptrace_scope`` is 0, so the deployment must declare a scope of at least 1, and
  ``stop`` reads the node's own and refuses under 1 (11).
- The suspect can force 6 or 9 at will (trace its own child, ``vfork``, arm a timer): it can always
  turn rung 1 into rung 2. This is declared, not prevented.
- A PID reused within one clock tick with the same start time is not seen. A ``/proc`` mounted with
  ``hidepid`` hides processes of other UIDs from the scan. Every thread's descriptors count against
  ``MAX_FDS``, shared tables once per thread, so a process with many threads and many descriptors
  gives 9 (rung 2), never 0. A flood of processes past ``MAX_PROCS`` or ``MAX_TASKS`` gives 4.

Standard library only, no network, no subprocess, no ``bladerunner`` import: the stopper image
copies this file alone.
"""

from __future__ import annotations

import os
import signal
import stat
import sys
import time
from collections.abc import Callable

SIGSTOP = int(getattr(signal, "SIGSTOP", 19))
SIGCONT = int(getattr(signal, "SIGCONT", 18))
SIGKILL = int(getattr(signal, "SIGKILL", 9))
O_ASYNC = 0o20000  # FASYNC in fdinfo's octal flags (x86 and arm64)
PR_SET_DUMPABLE = 4
PROC = "/proc"
ACTIONS = ("stop", "cont")
MAX_PASSES = 100
DEADLINE_S = 5.0
MAX_AGE_S = 10.0  # past it, counted from its own start, it sends no signal (exit 10)
SETTLE_S = 0.02  # between a signal and the scan that checks it
MAX_PROCS = 4096
MAX_TASKS = 16384  # threads in one scan, all processes together
MAX_FILE_BYTES = 4096
MAX_TIMERS_BYTES = 64 * 1024  # of one process's timers: a file that fills it is not read whole
MAX_FDS = 16384  # descriptors read in one check, all threads of all processes together
MAX_ARMED_BYTES = 8 * 1024 * 1024  # of timers and fdinfo read in one check, all together
SENSOR_UID = 61000
PAUSE_UID = 65535
_DEAD = frozenset("ZXx")

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_REFUSED = 3
EXIT_NO_EVIDENCE = 4
EXIT_INTERNAL = 5
EXIT_NOT_ALL = 6
EXIT_PID1 = 7
EXIT_OTHER_UID = 8
EXIT_ARMED = 9
EXIT_STALE = 10
EXIT_PTRACE_SCOPE = 11


class _Vanished(Exception):
    """A process or thread ended, or its PID was reused, while it was being read."""


class Scan:
    """What one pass read in ``/proc``. ``ours`` holds (PID, start time) of the live processes of
    the caller's UID other than PID 1 and the caller; ``pid1`` is ``none``, ``pause``, ``ours`` or
    ``other``."""

    def __init__(self) -> None:
        self.ours: set[tuple[int, int]] = set()
        self.not_stopped = 0  # of ours, with a live thread not in T
        self.stopped = 0  # of ours, with a live thread in T
        self.others = 0  # live processes of another UID, the sensor's and PID 1 left out
        self.pid1 = "none"
        self.pid1_stopped = False
        self.traced = False  # a process of ours, or PID 1, has a tracer
        self.unstable = False  # a process vanished or a PID was reused during the scan


def _read(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read(MAX_FILE_BYTES)


def _digits(name: str) -> bool:
    return name.isascii() and name.isdigit()


def _stat(data: bytes) -> tuple[str, int]:
    """The state (field 3) and start time (field 22) of a ``stat``, counted after the ``comm`` in
    parentheses, which may itself hold spaces and parentheses."""
    _, sep, rest = data.rpartition(b")")
    fields = rest.split()
    if not sep or len(fields) < 20 or len(fields[0]) != 1 or not fields[19].isdigit():
        raise ValueError("malformed stat")
    return fields[0].decode("ascii"), int(fields[19])


def _uids(data: bytes) -> tuple[int, int, int]:
    """The real and saved UIDs and the tracer of a ``status``, from whole ``Uid:`` and
    ``TracerPid:`` lines."""
    uids: tuple[int, int] | None = None
    tracer: int | None = None
    for line in data.split(b"\n")[:-1]:  # the last piece may be cut by the bound
        if line.startswith(b"Uid:"):
            fields = line.split()[1:]
            if len(fields) != 4 or not all(f.isdigit() for f in fields):
                raise ValueError("malformed Uid line")
            uids = int(fields[0]), int(fields[2])
        elif line.startswith(b"TracerPid:"):
            fields = line.split()[1:]
            if len(fields) != 1 or not fields[0].isdigit():
                raise ValueError("malformed TracerPid line")
            tracer = int(fields[0])
    if uids is None or tracer is None:
        raise ValueError("no Uid or TracerPid line")
    return uids[0], uids[1], tracer


def _gone(path: str, error: OSError) -> bool:
    return isinstance(error, (FileNotFoundError, ProcessLookupError)) and not os.path.exists(path)


def _listing(path: str, bound: int) -> list[str]:
    names = []
    with os.scandir(path) as entries:
        for entry in entries:
            if _digits(entry.name):
                names.append(entry.name)
                if len(names) > bound:
                    raise OverflowError("over the bound")
    return names


def _process(proc: str, name: str, tasks: list[int]) -> tuple[int, int, int, int, list[str]]:
    """Start time, real and saved UIDs, tracer and the states of the threads of one process."""
    base = os.path.join(proc, name)
    try:
        state, start = _stat(_read(os.path.join(base, "stat")))
        real, saved, tracer = _uids(_read(os.path.join(base, "status")))
        folder = os.path.join(base, "task")
        tids = _listing(folder, MAX_TASKS - tasks[0])
        tasks[0] += len(tids)
        states = []
        for tid in tids:
            path = os.path.join(folder, tid)
            try:
                states.append(_stat(_read(os.path.join(path, "stat")))[0])
            except OSError as exc:
                if _gone(path, exc):
                    raise _Vanished from exc
                raise
        if _stat(_read(os.path.join(base, "stat")))[1] != start:
            raise _Vanished
    except OSError as exc:
        if _gone(base, exc):
            raise _Vanished from exc
        raise
    return start, real, saved, tracer, states or [state]


def scan(proc: str, uid: int, own: int) -> Scan | None:
    """One read of ``proc``, or None when it gives no evidence (unreadable, malformed, over a
    bound). The process ``own`` (the caller) is left out."""
    found = Scan()
    tasks = [0]
    try:
        names = _listing(proc, MAX_PROCS)
        for name in names:
            pid = int(name)
            if pid == own:
                continue
            try:
                start, real, saved, tracer, states = _process(proc, name, tasks)
            except _Vanished:
                found.unstable = True
                continue
            live = [state for state in states if state not in _DEAD]
            if not live:
                continue
            stopped = any(state == "T" for state in live)
            mine = uid in (real, saved)
            if tracer and (mine or pid == 1):
                found.traced = True
            if pid == 1:
                found.pid1 = "ours" if mine else "pause" if real == PAUSE_UID else "other"
                found.pid1_stopped = stopped
            elif mine:
                found.ours.add((pid, start))
                found.not_stopped += any(state != "T" for state in live)
                found.stopped += stopped
            elif real != SENSOR_UID:
                found.others += 1
    except (OSError, ValueError, OverflowError):
        return None
    return found


def _timers_armed(data: bytes) -> bool:
    """True when a POSIX timer sends ``SIGCONT`` or ``SIGKILL``, or the file cannot be read whole."""
    if len(data) >= MAX_TIMERS_BYTES:
        return True
    for line in data.split(b"\n"):
        if line.startswith(b"signal:"):
            number = line.split(b":", 1)[1].strip().partition(b"/")[0]
            if not number.isdigit() or int(number) in (SIGCONT, SIGKILL):
                return True
    return False


class _Budget:
    """What one wake check may still read, and until when."""

    def __init__(self, clock: Callable[[], float], deadline: float) -> None:
        self.fds = MAX_FDS
        self.bytes = MAX_ARMED_BYTES
        self.clock, self.deadline = clock, deadline

    def spend(self, data: bytes) -> bytes:
        self.bytes -= len(data)
        if self.bytes < 0 or self.clock() >= self.deadline:
            raise OverflowError("over the budget of the wake check")
        return data


def _fds_armed(task: str, budget: _Budget) -> bool:
    """True when a descriptor of one thread's table has ``O_ASYNC`` or is a directory, or the
    table cannot be read whole. ``fd/<n>`` is only ``stat``-ed: the kernel resolves it to the open
    file itself, so no path of the suspect's filesystem is looked up, and nothing is opened."""
    folder = os.path.join(task, "fdinfo")
    for fd in _listing(folder, budget.fds):
        budget.fds -= 1
        flags = None
        for line in budget.spend(_read(os.path.join(folder, fd))).split(b"\n")[:-1]:
            if line.startswith(b"flags:"):
                value = line.split(b":", 1)[1].strip()
                if not value or any(c not in b"01234567" for c in value):
                    return True
                flags = int(value, 8)
        if flags is None or flags & O_ASYNC:
            return True
        if stat.S_ISDIR(os.stat(os.path.join(task, "fd", fd)).st_mode):
            return True  # dnotify leaves no mark in /proc: a directory held open is refused
    return False


def armed(proc: str, found: Scan, *, clock: Callable[[], float], deadline: float) -> bool:
    """True when ``stop`` must refuse to vouch: a tracer, a wake armed it can see, or missing data
    to rule them out, for the processes of its UID (PID 1 included when it is of its UID). Every
    thread's descriptor table is read (``task/<tid>/fdinfo``): a thread can have one of its own.
    Past ``deadline``, ``MAX_FDS`` descriptors or ``MAX_ARMED_BYTES`` read, it refuses."""
    if found.traced:
        return True
    pids = sorted(pid for pid, _ in found.ours) + ([1] if found.pid1 == "ours" else [])
    budget = _Budget(clock, deadline)
    try:
        for pid in pids:
            base = os.path.join(proc, str(pid))
            with open(os.path.join(base, "timers"), "rb") as handle:
                if _timers_armed(budget.spend(handle.read(MAX_TIMERS_BYTES))):
                    return True
            tasks = os.path.join(base, "task")
            for tid in _listing(tasks, MAX_TASKS):
                if _fds_armed(os.path.join(tasks, tid), budget):
                    return True
    except (OSError, ValueError, OverflowError):
        return True
    return False


def _age(proc: str, pid: int, *, tick: int) -> float | None:
    """Seconds since the process ``pid`` (the caller) started, by the boot clock, which keeps
    counting while it is stopped: ``/proc/uptime`` less its start time (``stat`` field 22, in
    ``tick`` clock ticks a second). None when it cannot tell."""
    try:
        fields = _read(os.path.join(proc, "uptime")).split()
        uptime = float(fields[0])
        start = _stat(_read(os.path.join(proc, str(pid), "stat")))[1]
    except (OSError, ValueError, IndexError):
        return None
    if tick <= 0 or not 0 <= uptime < float("inf"):
        return None
    age = uptime - start / tick
    return age if age >= 0 else None


def _tick() -> int:
    """The kernel's clock ticks a second (``SC_CLK_TCK``), or 0 where there is none."""
    if sys.platform == "win32":  # no sysconf there: an age it cannot tell, so no signal
        return 0
    try:
        return int(os.sysconf("SC_CLK_TCK"))
    except (ValueError, OSError):
        return 0


def _young(age: Callable[[], float | None]) -> bool:
    found = age()
    return found is not None and 0 <= found <= MAX_AGE_S


def _signal(kill: Callable[[int, int], None], sig: int) -> None:
    try:
        kill(-1, sig)
    except ProcessLookupError:  # nothing the caller may signal: the scan says what that means
        pass


def _stopped(proc: str, found: Scan, clock: Callable[[], float], deadline: float) -> int:
    if not found.ours and found.pid1 != "ours":
        return EXIT_NO_EVIDENCE
    if armed(proc, found, clock=clock, deadline=deadline):
        return EXIT_ARMED
    if found.others:
        return EXIT_OTHER_UID
    if found.pid1 in ("ours", "other"):
        return EXIT_PID1
    return EXIT_OK


def _resumed(found: Scan) -> int:
    if found.others:
        return EXIT_OTHER_UID
    if found.pid1 == "ours" and found.pid1_stopped:
        return EXIT_PID1
    return EXIT_OK


def run(
    action: str,
    *,
    proc: str,
    kill: Callable[[int, int], None],
    uid: int,
    pid: int,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    age: Callable[[], float | None],
) -> int:
    """Stop or resume the processes of ``uid`` and return the exit code. ``kill`` is the only
    way to signal, and it is always called with -1, never once ``age`` is past ``MAX_AGE_S`` or
    unknown."""
    if action not in ACTIONS:
        return EXIT_USAGE
    if uid in (0, SENSOR_UID) or pid == 1:
        return EXIT_REFUSED
    deadline = clock() + DEADLINE_S
    previous: frozenset[tuple[int, int]] | None = None
    for _ in range(MAX_PASSES):
        if not _young(age):
            return EXIT_STALE
        _signal(kill, SIGSTOP if action == "stop" else SIGCONT)
        sleep(SETTLE_S)
        found = scan(proc, uid, pid)
        if found is None:
            return EXIT_NO_EVIDENCE
        if action == "cont":
            if not found.unstable and not found.stopped:
                return _resumed(found)
        elif found.unstable or found.not_stopped:
            previous = None
        elif frozenset(found.ours) == previous:
            return _stopped(proc, found, clock, deadline + DEADLINE_S)
        else:
            previous = frozenset(found.ours)
        if clock() >= deadline:
            break
    return EXIT_NOT_ALL


def _linux() -> bool:
    return sys.platform.startswith("linux")


def _undumpable() -> bool:
    """``prctl(PR_SET_DUMPABLE, 0)`` on this process: True when it took effect."""
    import ctypes

    try:
        libc = ctypes.CDLL(None, use_errno=True)
        args = [ctypes.c_ulong(value) for value in (PR_SET_DUMPABLE, 0, 0, 0, 0)]
        return int(libc.prctl(*args)) == 0
    except (OSError, AttributeError):
        return False


def _ptrace_scope(proc: str) -> int | None:
    """The node's ``kernel.yama.ptrace_scope`` (the setting is not namespaced, and a restricted
    pod reads it), or None when the file is missing, unreadable or not one of 0 to 3."""
    try:
        data = _read(proc + "/sys/kernel/yama/ptrace_scope")
    except OSError:
        return None
    text = data.removesuffix(b"\n")
    return int(text) if text in (b"0", b"1", b"2", b"3") else None


def _ids() -> tuple[int, int]:
    if sys.platform == "win32":
        raise OSError("no UIDs here")
    return os.getuid(), os.getpid()


def main(argv: list[str]) -> int:
    """The entrypoint. The real ``os.kill`` is bound here and nowhere else."""
    if len(argv) != 1 or argv[0] not in ACTIONS:
        return EXIT_USAGE
    try:
        if not _linux() or not _undumpable():
            return EXIT_REFUSED
        if argv[0] == "stop":
            scope = _ptrace_scope(PROC)
            if scope is None or scope < 1:
                return EXIT_PTRACE_SCOPE
        uid, pid = _ids()
        tick = _tick()
        return run(
            argv[0],
            proc=PROC,
            kill=os.kill,
            uid=uid,
            pid=pid,
            clock=time.monotonic,
            sleep=time.sleep,
            age=lambda: _age(PROC, pid, tick=tick),
        )
    except Exception:  # noqa: BLE001 - the exit code is the only output, and it says internal
        return EXIT_INTERNAL


if __name__ == "__main__":  # pragma: no cover - the image's entrypoint
    sys.exit(main(sys.argv[1:]))
