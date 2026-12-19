# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
r"""Run the CCHIA Security Compiler in a subprocess, with a deadline that kills its whole tree.

CCHIA runs from its own venv (``.cchia-venv``, see ``scripts/cchia_env.py``) with ``-I`` and ``-B``
(it never writes bytecode into its pinned skill folder), never through a shell, from an empty
working directory, over an empty ``--target``, and with an environment that holds only ``PATH``,
``KUBECONFIG`` (if given), ``SYSTEMROOT`` on Windows, ``LC_ALL=C.UTF-8`` on POSIX, and ``TMP``,
``TEMP`` and ``TMPDIR`` pointing at a private 0o700 folder of the run (UTF-8 mode comes from
``-X utf8``: ``-I`` ignores ``PYTHONUTF8``).
``PATH`` is built here from absolute directories only: the directory of this interpreter (and
``%SystemRoot%\System32`` on Windows) and, when collectors run, a private 0o700 directory that
holds a copy of the caller's ``kubectl`` whose sha256 matched the pin. The pin is the
repository's, never the caller's (TASK-014 E7b): ``k8s_pins.json``, shipped with this package and
written from the tool lock ``spikes/containment/pins.json`` by ``scripts/k8s_pins.py
--write-cchia-pins`` (a test checks they agree), says it; it is read as data when a run with
collectors starts, and no file found by a path is ever run (final review M-5). Collectors without
a ``kubectl`` or without a well-formed pin are refused before anything starts (``not_started``,
``kubectl_not_pinned``).
Its ``--output`` must be a directory that does not exist yet: it is created here, empty, owner
only, so a run never mixes with an earlier one. Nothing it prints is read; what it writes is
hostile data that ``bladerunner.cchia.ingest`` validates.

The deadline covers the whole run. When it passes, or when CCHIA exits, every process it started
is killed: on Windows the job object it is assigned to right after it starts; on POSIX its process
group (it runs in a new session) and, on Linux, every descendant found in ``/proc`` (CCHIA starts
its check workers in sessions of their own, out of the group). The descendants are listed before
anything is killed, killed, and listed again, a bounded number of times. Known gaps, declared:
on Windows a grandchild started in the instant before the job assignment could escape the job;
on Linux a worker whose parent dies before the sweep (a double fork) is re-parented away and the
sweep cannot see it, and after a normal exit of CCHIA its orphaned workers are out of the tree
(``PR_SET_CHILD_SUBREAPER`` would catch them, but it is process-wide and would also re-parent
other orphans to this process, so it is not set); on other POSIX systems (macOS) only the group
is killed. Once the output directory exists the runner never raises: any failure is an outcome.

What a run leaves is bounded while it runs (ADR-017 item 9): its output and the folder of the run
(its working directory, which holds ``--target`` and its temp folder) together hold at most
``max_output_files`` entries and ``max_output_bytes`` bytes of regular files.
A thread of the run measures them every ``SIZE_POLL_S``, apart from the loop that watches the
cancel, so an abort never waits for a walk; each walk stops as soon as it is over, so it never
reads more than ``max_output_files`` entries. A folder it cannot read counts as over the limit:
what was not read is never "empty". Past either limit the run is killed (``output_too_large``).
The limit is still soft between two measures, and a process that escaped the tree could write
after the last one: the store measures the output again when it hashes it, and CCHIA's own container
(``cchia.container``) adds a limit to each volume. The folder of the run is removed within ``CLEANUP_S`` (``remove_tree``); what is
left past it is logged.
"""

from __future__ import annotations

import contextlib
import ctypes
import dataclasses
import hashlib
import json
import logging
import os
import re
import shutil
import signal
import subprocess  # nosec B404 - fixed argv lists, never a shell
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Sequence
from contextlib import suppress
from pathlib import Path
from typing import Any, Protocol

logger = logging.getLogger(__name__)

COLLECTORS = frozenset({"kubectl-rbac", "kubectl-workloads"})
_OUTPUT_MODE = 0o700
# The kubectl pins, shipped with this package and written from the repository's lock by
# ``scripts/k8s_pins.py --write-cchia-pins`` (final review M-5): data, never code to run.
PINS_FILE = Path(__file__).with_name("k8s_pins.json")
_PIN = re.compile(r"^sha256:[0-9a-f]{64}$")


def pinned_kubectl_sha256(tool_os: str | None = None) -> str | None:
    """The hex sha256 of the pinned ``kubectl`` of ``tool_os`` (this machine's by default), from
    ``PINS_FILE``; None without a well-formed pin."""
    if tool_os is None:
        tool_os = "windows" if sys.platform == "win32" else "linux"
    try:
        pins = json.loads(PINS_FILE.read_text(encoding="utf-8"))
        pin = pins["kubectl"][f"{tool_os}-amd64"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if type(pin) is not str or not _PIN.match(pin):
        return None
    return pin.removeprefix("sha256:")


# What one run may leave in its output and the folder of the run, checked every ``SIZE_POLL_S`` while it
# runs and once it ends: the output sits in the evidence, so it must never fill the volume
# (ADR-017). The entries are the evidence's own limit on a CCHIA phase (``hunt.evidence``).
MAX_OUTPUT_BYTES = 64 * 1024 * 1024
MAX_OUTPUT_FILES = 10_000
SIZE_POLL_S = 0.25


@dataclasses.dataclass(frozen=True)
class CchiaConfig:
    """How to start CCHIA. ``collectors`` stay empty except in the kind integration."""

    python: Path
    entry: Path
    deadline_s: float = 120.0
    collector_timeout_s: int = 30
    collectors: tuple[str, ...] = ()
    kubeconfig: Path | None = None
    work_root: Path | None = None  # where the run's folder is made; the system's temp without it
    launcher: tuple[str, ...] = ()  # put before CCHIA's argv: it sets the run's own limits
    measured: tuple[Path, ...] = ()  # what counts in the limits; its output and ``run`` without it
    kubectl: Path | None = None  # required with collectors; its sha256 must be the repository's pin
    max_output_bytes: int = MAX_OUTPUT_BYTES  # past it the run is killed: ``output_too_large``
    max_output_files: int = MAX_OUTPUT_FILES  # entries (files, folders, links), the same

    def __post_init__(self) -> None:
        for name in ("max_output_bytes", "max_output_files"):
            value = getattr(self, name)
            if type(value) is not int or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        unknown = [name for name in self.collectors if name not in COLLECTORS]
        if unknown:
            raise ValueError("collectors must be among " + ", ".join(sorted(COLLECTORS)))
        if not 1 <= self.collector_timeout_s <= 300:
            raise ValueError("collector_timeout_s must be between 1 and 300")
        if not self.deadline_s > 0:
            raise ValueError("deadline_s must be positive")


@dataclasses.dataclass(frozen=True)
class RunResult:
    """``outcome``: completed, failed, timeout, cancelled, output_too_large, error, output_exists
    or not_started."""

    outcome: str
    returncode: int | None
    output: Path
    reason: str = ""


def build_argv(config: CchiaConfig, output: Path, target: Path, namespace: str) -> list[str]:
    # -X utf8 is honoured under -I, which ignores every PYTHON* variable (PYTHONUTF8 included,
    # and PYTHONDONTWRITEBYTECODE: hence -B, so no __pycache__ lands in the pinned skill folder).
    argv = [*config.launcher, str(config.python)]
    argv += ["-I", "-B", "-X", "utf8", str(config.entry), "compile"]
    argv += ["--target", str(target), "--output", str(output)]
    for name in config.collectors:
        argv += ["--collector", name]
    argv += ["--kube-namespace", namespace]
    argv += ["--collector-timeout", str(config.collector_timeout_s)]
    return argv


def base_path() -> list[str]:
    """The directories every run's ``PATH`` holds: this interpreter's, and System32 on Windows."""
    entries = [str(Path(sys.executable).parent)]
    if os.name == "nt":
        entries.append(str(Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32"))
    return entries


def child_env(
    config: CchiaConfig, kubectl_dir: Path | None = None, temp_dir: Path | None = None
) -> dict[str, str]:
    entries = ([str(kubectl_dir)] if kubectl_dir is not None else []) + base_path()
    # On POSIX a fixed locale: in the C locale the child interpreter would otherwise coerce it
    # itself (PEP 538) and add LC_CTYPE to its own environment. UTF-8 mode comes from -X utf8.
    env = {"PATH": os.pathsep.join(entries)}
    if temp_dir is not None:
        # Never a shared system folder (C:\Windows\Temp would be the fallback without them).
        env.update(dict.fromkeys(("TMP", "TEMP", "TMPDIR"), str(temp_dir)))
    if os.name != "nt":
        env["LC_ALL"] = "C.UTF-8"
    if config.kubeconfig is not None:
        env["KUBECONFIG"] = str(config.kubeconfig)
    if os.name == "nt":
        env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", r"C:\Windows")
    return env


class ProcessTree(Protocol):
    """What kills every process a run started."""

    popen_kwargs: dict[str, Any]

    def attach(self, process: subprocess.Popen[bytes]) -> None: ...

    def kill(self, process: subprocess.Popen[bytes]) -> None: ...

    def close(self) -> None: ...


MAX_KILL_PASSES = 8


def proc_table(root: Path = Path("/proc")) -> list[tuple[int, int]]:
    """(pid, parent pid) of every process listed in ``root`` (Linux ``/proc``); empty elsewhere."""
    table = []
    try:
        names = os.listdir(root)
    except OSError:
        return []
    for name in names:
        if not name.isdigit():
            continue
        try:
            text = (root / name / "stat").read_text(encoding="ascii", errors="replace")
            fields = text[text.rindex(")") + 1 :].split()
            table.append((int(name), int(fields[1])))
        except (OSError, ValueError, IndexError):
            continue  # gone, or not a stat line
    return table


def _descendants(root: int, table: list[tuple[int, int]]) -> set[int]:
    children: dict[int, list[int]] = {}
    for pid, parent in table:
        children.setdefault(parent, []).append(pid)
    found: set[int] = set()
    pending = [root]
    while pending:
        for child in children.get(pending.pop(), []):
            if child not in found and child != root:
                found.add(child)
                pending.append(child)
    return found


class ProcessGroup:
    """POSIX: the child leads a new session; every descendant in ``/proc`` and the group die."""

    def __init__(
        self,
        killpg: Callable[[int, int], None] | None = None,
        processes: Callable[[], Any] | None = None,
        kill: Callable[[int, int], None] | None = None,
    ) -> None:
        self.popen_kwargs: dict[str, Any] = {"start_new_session": True}
        self._killpg = killpg or getattr(os, "killpg")  # noqa: B009 - absent on Windows
        self._processes = processes or (proc_table if sys.platform.startswith("linux") else list)
        self._kill = kill or os.kill
        self._signal = int(getattr(signal, "SIGKILL", 9))

    def attach(self, process: subprocess.Popen[bytes]) -> None:
        """Nothing to do: the group exists from the start."""

    def kill(self, process: subprocess.Popen[bytes]) -> None:
        killed: set[int] = set()
        for _ in range(MAX_KILL_PASSES):
            # Listed before any kill: a killed parent's children are re-parented out of sight.
            found = _descendants(process.pid, list(self._processes())) - killed
            for pid in found:
                with suppress(ProcessLookupError, PermissionError):
                    self._kill(pid, self._signal)
            with suppress(ProcessLookupError, PermissionError):
                self._killpg(process.pid, self._signal)
            if not found:
                return
            killed |= found

    def close(self) -> None:
        """Nothing to release."""


class _BasicLimits(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _ExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimits),
        ("IoInfo", ctypes.c_uint64 * 6),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


_EXTENDED_LIMIT_INFORMATION = 9
_KILL_ON_JOB_CLOSE = 0x2000


class JobObject:
    """Windows: the child is assigned to a job that kills all its processes when closed."""

    def __init__(self, kernel32: Any = None) -> None:
        self.popen_kwargs: dict[str, Any] = {}
        k = kernel32 if kernel32 is not None else ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
        k.CreateJobObjectW.restype = ctypes.c_void_p
        k.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        k.SetInformationJobObject.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        k.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        k.CloseHandle.argtypes = [ctypes.c_void_p]
        self._k = k
        self._job = k.CreateJobObjectW(None, None)
        if not self._job:
            raise OSError("CreateJobObjectW failed")
        limits = _ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = _KILL_ON_JOB_CLOSE
        size = ctypes.sizeof(limits)
        if not k.SetInformationJobObject(
            self._job, _EXTENDED_LIMIT_INFORMATION, ctypes.addressof(limits), size
        ):
            self.close()
            raise OSError("SetInformationJobObject failed")

    def attach(self, process: subprocess.Popen[bytes]) -> None:
        handle = int(getattr(process, "_handle"))  # noqa: B009 - the Windows process handle
        if not self._k.AssignProcessToJobObject(self._job, handle):
            raise OSError("AssignProcessToJobObject failed")

    def kill(self, process: subprocess.Popen[bytes]) -> None:
        self._k.TerminateJobObject(self._job, 1)

    def close(self) -> None:
        if self._job:
            self._k.CloseHandle(self._job)
            self._job = None


def default_tree() -> ProcessTree:
    return JobObject() if os.name == "nt" else ProcessGroup()


def run(
    config: CchiaConfig,
    output: Path,
    namespace: str,
    *,
    tree_factory: Callable[[], ProcessTree] = default_tree,
    cancel: threading.Event | None = None,
) -> RunResult:
    """Run CCHIA once into ``output``, which must not exist; its parent must.

    It never raises once ``output`` exists: every failure is an outcome, so the caller can always
    account for what is in it. When ``cancel`` is set (an abort, ADR-017 item 6) the run's whole
    tree is killed within ``CANCEL_POLL_S`` and the outcome is ``cancelled``; set before the start,
    nothing starts. An output (with the temp folder) over ``config.max_output_bytes`` or
    ``config.max_output_files`` kills the run (``output_too_large``).
    """
    pin = pinned_kubectl_sha256() if config.collectors else None
    if config.collectors and (config.kubectl is None or pin is None):
        return RunResult("not_started", None, output, "kubectl_not_pinned")
    try:
        output.mkdir(_OUTPUT_MODE)
    except FileExistsError:
        return RunResult("output_exists", None, output)
    except OSError:
        return RunResult("not_started", None, output)
    if cancel is not None and cancel.is_set():
        return RunResult("cancelled", None, output)
    work: Path | None = None
    try:
        work = Path(tempfile.mkdtemp(prefix="cchia-", dir=config.work_root))
        # What CCHIA is given to write lies under ``run`` (its working directory, ``--target``
        # and its temp folder), measured with its output (N-6); ``bin`` is the runner's. The
        # parent of ``run`` is not measured, and in this mode CCHIA can write there (``..``) or
        # anywhere its uid may (N-7, R-m2): only CCHIA's own container (e4) confines it to
        # ``run`` and its output.
        measured = work / "run"
        measured.mkdir(0o700)
        target = measured / "target"
        target.mkdir()
        temp_dir = measured / "tmp"
        temp_dir.mkdir(0o700)
        kubectl_dir = None
        if config.collectors:
            kubectl_dir = _stage_kubectl(config, work / "bin", str(pin))
            if kubectl_dir is None:
                return RunResult("not_started", None, output, "kubectl_sha256_mismatch")
        return _run_in(
            config,
            output,
            namespace,
            measured,
            target,
            kubectl_dir,
            temp_dir,
            tree_factory,
            cancel,
        )
    except Exception:  # noqa: BLE001 - the output exists: the caller must get an outcome
        return RunResult("error", None, output)
    finally:
        if work is not None and not remove_tree(work, CLEANUP_S):
            logger.warning("the run's folder was not removed within %s s", CLEANUP_S)


# How long the removal of a run's folders may take (N-6), as a refused output's (``cchia``).
CLEANUP_S = 5.0


def remove_tree(path: Path, seconds: float) -> bool:
    """Remove ``path`` with ``shutil.rmtree`` in a thread of its own, waiting at most ``seconds``;
    whether nothing is left then. On Linux ``rmtree`` works with descriptors and never follows a
    link, even one swapped in while it runs (``shutil.rmtree.avoids_symlink_attacks``); on Windows
    it removes a junction without entering it. Past ``seconds`` the removal goes on in its thread,
    and False says what is left."""

    def remove() -> None:
        with suppress(Exception):  # what is left is reported by the look below
            shutil.rmtree(path, ignore_errors=True)

    remover = threading.Thread(target=remove, name="cchia-remove", daemon=True)
    remover.start()
    remover.join(max(seconds, 0.0))
    return not remover.is_alive() and not os.path.lexists(path)


def _stage_kubectl(config: CchiaConfig, folder: Path, pin: str) -> Path | None:
    """Copy the pinned kubectl into a private folder; None unless the copy has the pinned sha256."""
    assert config.kubectl is not None  # nosec B101 - checked by run() before
    folder.mkdir(0o700)
    name = "kubectl.exe" if os.name == "nt" else "kubectl"
    copy = folder / name
    shutil.copyfile(config.kubectl, copy)
    os.chmod(copy, 0o700)
    digest = hashlib.sha256(copy.read_bytes()).hexdigest()
    return folder if digest == pin.lower() else None


CANCEL_POLL_S = 0.05


class _Cancelled(Exception):
    """The run's ``cancel`` was set."""


class _TooLarge(Exception):
    """The run's output went past its byte limit."""


def over_limits(paths: Sequence[Path], max_bytes: int, max_files: int) -> bool:
    """Whether what lies under ``paths`` is over ``max_files`` entries or ``max_bytes`` bytes of
    regular files, never following a link. It stops as soon as it is over, so it reads at most
    ``max_files`` entries. A folder it cannot read is over: unread is never empty. Something
    removed while it walks is simply gone."""
    entries = size = 0
    pending = list(paths)
    while pending:
        try:
            with os.scandir(pending.pop()) as found:
                for entry in found:
                    entries += 1
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(Path(entry.path))
                    elif entry.is_file(follow_symlinks=False):
                        with contextlib.suppress(FileNotFoundError):
                            size += entry.stat(follow_symlinks=False).st_size
                    if entries > max_files or size > max_bytes:
                        return True
        except FileNotFoundError:
            continue
        except OSError:
            return True
    return False


class _Meter:
    """Measures a run's folders every ``SIZE_POLL_S`` in a thread of its own, so that the loop
    that watches the cancel never waits for a walk. ``over`` is set once they are over the limits
    (or a measure fails: that is no measure)."""

    def __init__(self, paths: Sequence[Path], max_bytes: int, max_files: int) -> None:
        self.over = threading.Event()
        self._stop = threading.Event()
        self._limits = (list(paths), max_bytes, max_files)
        self._thread = threading.Thread(target=self._loop, name="cchia-meter", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        """No wait: a walk in progress ends by itself, within its limit of entries."""
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(SIZE_POLL_S):
            try:
                over = over_limits(*self._limits)
            except Exception:  # noqa: BLE001 - a measure that fails counts as over
                over = True
            if over:
                self.over.set()
                return


def _wait(
    process: subprocess.Popen[bytes],
    deadline_s: float,
    cancel: threading.Event | None,
    meter: _Meter,
) -> int:
    """The exit code within ``deadline_s``; ``_Cancelled`` as soon as ``cancel`` is set, and
    ``_TooLarge`` once ``meter`` finds the run over its limits."""
    end = time.monotonic() + deadline_s
    while True:
        if cancel is not None and cancel.is_set():
            raise _Cancelled
        if meter.over.is_set():
            raise _TooLarge
        left = end - time.monotonic()
        if left <= 0:
            raise subprocess.TimeoutExpired(process.args, deadline_s)
        try:
            return process.wait(timeout=min(CANCEL_POLL_S, left))
        except subprocess.TimeoutExpired:
            continue


def _run_in(
    config: CchiaConfig,
    output: Path,
    namespace: str,
    work: Path,
    target: Path,
    kubectl_dir: Path | None,
    temp_dir: Path,
    tree_factory: Callable[[], ProcessTree],
    cancel: threading.Event | None = None,
) -> RunResult:
    try:
        tree = tree_factory()
    except OSError:
        return RunResult("not_started", None, output)
    try:
        try:
            process = subprocess.Popen(  # nosec B603 - argv built here, never a shell
                build_argv(config, output, target, namespace),
                cwd=work,
                env=child_env(config, kubectl_dir, temp_dir),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                shell=False,
                **tree.popen_kwargs,
            )
        except OSError:
            return RunResult("not_started", None, output)
        # ``work`` (``run``) holds its target and temp folder: what the run is given to write
        # (N-6). Writes outside it and the output are measured only in CCHIA's own container,
        # whose whole volumes are ``measured`` (N-7, e4).
        paths = list(config.measured) or [output, work]
        limits = (paths, config.max_output_bytes, config.max_output_files)
        meter = _Meter(*limits)
        try:
            tree.attach(process)
            meter.start()
            code = _wait(process, config.deadline_s, cancel, meter)
            if over_limits(*limits):  # what it left once it ended
                raise _TooLarge
        except _Cancelled:
            return RunResult("cancelled", None, output)
        except _TooLarge:
            return RunResult("output_too_large", None, output)
        except subprocess.TimeoutExpired:
            return RunResult("timeout", None, output)
        except OSError:
            return RunResult("not_started", None, output)
        finally:
            meter.stop()
            try:
                tree.kill(process)
            finally:
                process.kill()
                process.wait()
        return RunResult("completed" if code == 0 else "failed", code, output)
    finally:
        tree.close()
