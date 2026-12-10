# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Run the CCHIA Security Compiler in a subprocess, with a deadline that kills its whole tree.

CCHIA runs from its own venv (``.cchia-venv``, see ``scripts/cchia_env.py``) with ``-I``, never
through a shell, from an empty working directory, over an empty ``--target``, and with an
environment that holds only ``PATH``, ``KUBECONFIG`` (if given) and, on Windows, ``SYSTEMROOT``.
Its ``--output`` must be a directory that does not exist yet: it is created here, empty, owner
only, so a run never mixes with an earlier one. Nothing it prints is read; what it writes is
hostile data that ``bladerunner.cchia.ingest`` validates.

The deadline covers the whole run. When it passes, or when CCHIA exits, every process it started
is killed: on POSIX its process group (it runs in a new session), on Windows the job object it is
assigned to right after it starts. A grandchild started in the instant before that assignment
could escape the job (Windows); CCHIA starts none that early.
"""

from __future__ import annotations

import ctypes
import dataclasses
import os
import signal
import subprocess  # nosec B404 - fixed argv lists, never a shell
import tempfile
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Any, Protocol

COLLECTORS = frozenset({"kubectl-rbac", "kubectl-workloads"})
_OUTPUT_MODE = 0o700


@dataclasses.dataclass(frozen=True)
class CchiaConfig:
    """How to start CCHIA. ``collectors`` stay empty except in the kind integration."""

    python: Path
    entry: Path
    deadline_s: float = 120.0
    collector_timeout_s: int = 30
    collectors: tuple[str, ...] = ()
    kubeconfig: Path | None = None
    path: str = ""  # PATH of the child; empty means os.defpath
    kubectl: Path | None = None
    kubectl_sha256: str | None = None

    def __post_init__(self) -> None:
        unknown = [name for name in self.collectors if name not in COLLECTORS]
        if unknown:
            raise ValueError("collectors must be among " + ", ".join(sorted(COLLECTORS)))
        if not 1 <= self.collector_timeout_s <= 300:
            raise ValueError("collector_timeout_s must be between 1 and 300")
        if not self.deadline_s > 0:
            raise ValueError("deadline_s must be positive")


@dataclasses.dataclass(frozen=True)
class RunResult:
    """``outcome``: completed, failed, timeout, output_exists or not_started."""

    outcome: str
    returncode: int | None
    output: Path
    reason: str = ""


def build_argv(config: CchiaConfig, output: Path, target: Path, namespace: str) -> list[str]:
    argv = [str(config.python), "-I", str(config.entry), "compile"]
    argv += ["--target", str(target), "--output", str(output)]
    for name in config.collectors:
        argv += ["--collector", name]
    argv += ["--kube-namespace", namespace]
    argv += ["--collector-timeout", str(config.collector_timeout_s)]
    return argv


def child_env(config: CchiaConfig) -> dict[str, str]:
    env = {"PATH": config.path or os.defpath}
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


class ProcessGroup:
    """POSIX: the child leads a new session, and the whole group is killed."""

    def __init__(
        self,
        killpg: Callable[[int, int], None] | None = None,
        processes: Callable[[], Any] | None = None,
        kill: Callable[[int, int], None] | None = None,
    ) -> None:
        self.popen_kwargs: dict[str, Any] = {"start_new_session": True}
        self._killpg = killpg or getattr(os, "killpg")  # noqa: B009 - absent on Windows
        self._signal = int(getattr(signal, "SIGKILL", 9))

    def attach(self, process: subprocess.Popen[bytes]) -> None:
        """Nothing to do: the group exists from the start."""

    def kill(self, process: subprocess.Popen[bytes]) -> None:
        with suppress(ProcessLookupError, PermissionError):
            self._killpg(process.pid, self._signal)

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
) -> RunResult:
    """Run CCHIA once into ``output``, which must not exist; its parent must."""
    try:
        output.mkdir(_OUTPUT_MODE)
    except FileExistsError:
        return RunResult("output_exists", None, output)
    except OSError:
        return RunResult("not_started", None, output)
    with tempfile.TemporaryDirectory(prefix="cchia-") as work:
        target = Path(work) / "target"
        target.mkdir()
        return _run_in(config, output, namespace, Path(work), target, tree_factory)


def _run_in(
    config: CchiaConfig,
    output: Path,
    namespace: str,
    work: Path,
    target: Path,
    tree_factory: Callable[[], ProcessTree],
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
                env=child_env(config),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                shell=False,
                **tree.popen_kwargs,
            )
        except OSError:
            return RunResult("not_started", None, output)
        try:
            tree.attach(process)
            code = process.wait(timeout=config.deadline_s)
        except subprocess.TimeoutExpired:
            return RunResult("timeout", None, output)
        except OSError:
            return RunResult("not_started", None, output)
        finally:
            tree.kill(process)
            process.kill()
            process.wait()
        return RunResult("completed" if code == 0 else "failed", code, output)
    finally:
        tree.close()


MAX_KILL_PASSES = 0


def proc_table(root: Path = Path("/proc")) -> list[tuple[int, int]]:
    """Skeleton."""
    return []
