# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``bladerunner-cchia``: container ``cchia`` of the ``bladerunner-controller`` pod (ADR-017 item 8
and amendment 1, points 3 to 6). It runs the CCHIA Security Compiler, third-party code that reads
the suspect's namespace, away from everything else: a uid of its own, no ServiceAccount token, no
key, no signer and no evidence mounted.

It answers the engine's uid only, on a Unix socket (``controller.wire``), one run at a time:

* ``cchia.run`` ``{run_id, namespace, deadline_s, token}`` -> ``{outcome, returncode, reason}``.
  ``busy`` while another one runs.
* ``cchia.cancel`` ``{run_id}``: kills that run, now or as it begins.
* ``cchia.done`` ``{run_id}``: the engine has copied that run's output, which is deleted.

A run: no process of an earlier one may be left (``sweep``: what is found is killed, and if any
survives the run is refused, ``leftover_process``), and both its volumes are emptied. The token goes
into a kubeconfig, 0600, in ``work_dir``, a memory volume that only this container mounts; it is
deleted as the run ends, however it ends. The output goes to ``output_dir``, which the engine mounts
read-only: the run's folder there is 0700 until every process of the run is dead, and only then, if
the run completed, readable to the engine.

CCHIA runs with this process's uid, so a run could try to outlive itself here. Three things keep it
from that: the sweep is ``kill(-1)`` by the namespace's first process, which no fork escapes; this
process is not dumpable (``protect_memory``), so a run can neither trace it nor read its memory,
where the next token will be; and a run that replaced the socket ends the container. A container that
may not be clean ends (``leave``), and the kubelet starts it afresh: so does one whose run outlasts
its deadline by ``WATCHDOG_S``.

Nothing a run leaves stops the next one: ``wipe`` empties both volumes before and after each run,
folders without permissions and of any depth included; the socket gets its mode back; a socket that
was replaced ends the container, which empties the socket's folder as it starts. All this container
can write is in memory volumes with a size, so a run that fills one gets an error: no write of it
can have the kubelet evict the pod, where the engine and its evidence are. A run starts under limits
of its own (``LAUNCHER``: processes, size of a file, no core).
"""

from __future__ import annotations

import base64
import ctypes
import json
import os
import re
import secrets
import stat
import sys
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from bladerunner.cchia.runner import (
    CLEANUP_S,
    MAX_OUTPUT_BYTES,
    CchiaConfig,
    RunResult,
    run,
)
from bladerunner.controller.processes import ENGINE_SOCKET_MODE, SocketService, _main
from bladerunner.controller.settings import MAX_AFTER_DEADLINE_S, CchiaContainerSettings
from bladerunner.controller.wire import Handler, RequestRefused
from bladerunner.k8s.client import ApiConfig
from bladerunner.policy.cchia_token import CchiaToken

LEFTOVER_PROCESS: Final = "leftover_process"
LEFTOVER_FILES: Final = "leftover_files"
SOCKET_REPLACED: Final = "socket_replaced"
OUTPUT: Final = "out"  # of a run's folder in ``output_dir``
SWEEP_S: Final = 2.0
WATCHDOG_S = 15.0  # past a run's deadline: its cleanup (``CLEANUP_S``), two sweeps and a margin
_LEAVE_S: Final = 0.5  # for the answer that says why to reach the engine
_MAX_CANCELLED: Final = 64
_RUN_ID: Final = re.compile(r"run-[0-9a-f]{32}", re.ASCII)
_NAMESPACE: Final = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?", re.ASCII)
_SIGKILL: Final = 9
# Before CCHIA's argv. The limits are hard, so nothing of the run can raise them. RLIMIT_NPROC counts
# every thread of this uid on the node (the granter's too, in its own pod); this process itself
# has no such limit, so it still starts the threads that cancel a run and sweeps.
LAUNCHER: Final = (
    sys.executable,
    "-I",
    "-c",
    "import os, resource as r, sys\n"  # noqa: ISC004 - one argument in three lines
    "for what, limit in ((r.RLIMIT_NPROC, 512), (r.RLIMIT_FSIZE, 1 << 26), (r.RLIMIT_CORE, 0)):\n"
    "    r.setrlimit(what, (limit, limit))\n"
    "os.execv(sys.argv[1], sys.argv[1:])",
)
_PR_SET_DUMPABLE: Final = 4


def _reap() -> None:
    """Take the exit of every dead child: the orphans of a run are this process's."""
    with suppress(ChildProcessError):
        while os.waitpid(-1, getattr(os, "WNOHANG"))[0]:  # noqa: B009 - POSIX only
            pass


def sweep(
    root: Path = Path("/proc"),
    *,
    me: int | None = None,
    kill: Callable[[int, int], None] = os.kill,
    reap: Callable[[], None] = _reap,
    seconds: float = SWEEP_S,
) -> bool:
    """Kill every process of this container but this one, and whether none is left. A list that
    cannot be read, or without this process in it, is never "none". It kills only as the first
    process of its own namespace, where ``kill(-1)`` reaches the container's processes alone, all
    at once: a process that forks while it dies leaves no child behind."""
    me = os.getpid() if me is None else me
    end = time.monotonic() + seconds
    while True:
        try:
            found = {int(name) for name in os.listdir(root) if name.isdigit()}
        except OSError:
            return False
        if me not in found:
            return False
        if found == {me}:
            return True
        if me != 1 or time.monotonic() >= end:
            return False
        with suppress(ProcessLookupError, PermissionError):
            kill(-1, _SIGKILL)
        reap()
        time.sleep(0.02)


def protect_memory() -> None:
    """Make this process not dumpable: another process of its uid cannot trace it, nor read
    ``/proc/1/mem``, whatever the node's ``ptrace_scope``. ``OSError`` if it cannot."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE) failed")


def wipe(root: Path, seconds: float, keep: str | None = None) -> bool:
    """Empty ``root``, but for ``keep``, following no link; False if something is left. For after a
    ``sweep``, when nothing else writes there. A folder gets its permissions back before it is read,
    and its own folders are moved up into ``root`` rather than entered: no depth is too much."""
    end = time.monotonic() + seconds
    try:
        while True:
            entries = [entry for entry in os.scandir(root) if entry.name != keep]
            if not entries:
                return True
            for entry in entries:
                if entry.is_dir(follow_symlinks=False):
                    os.chmod(entry.path, stat.S_IRWXU)
                    for inner in list(os.scandir(entry.path)):
                        if time.monotonic() >= end:
                            return False
                        if inner.is_dir(follow_symlinks=False):
                            os.chmod(inner.path, stat.S_IRWXU)  # a folder moves only if writable
                            os.rename(inner.path, root / f"wipe-{secrets.token_hex(8)}")
                        else:
                            os.unlink(inner.path)
                    os.rmdir(entry.path)
                else:
                    os.unlink(entry.path)
                if time.monotonic() >= end:
                    return not [e for e in os.scandir(root) if e.name != keep]
    except OSError:
        return False


def kubeconfig(server: str, ca: bytes, token: CchiaToken, namespace: str) -> str:
    """One cluster, one user, one context: a fixed server and its CA, and the run's token. In JSON,
    which is YAML."""
    cluster = {"server": server, "certificate-authority-data": base64.b64encode(ca).decode()}
    context = {"cluster": "session", "user": "session", "namespace": namespace}
    return json.dumps(
        {
            "apiVersion": "v1",
            "kind": "Config",
            "clusters": [{"name": "session", "cluster": cluster}],
            "users": [{"name": "session", "user": {"token": token.token}}],
            "contexts": [{"name": "session", "context": context}],
            "current-context": "session",
        }
    )


@dataclass(frozen=True)
class _Request:
    run_id: str
    namespace: str
    deadline_s: float
    token: CchiaToken = field(repr=False)


def _run_id(args: Mapping[str, object]) -> str:
    value = args.get("run_id")
    if type(value) is not str or not _RUN_ID.fullmatch(value):
        raise RequestRefused("bad_request")
    return value


def _only_run_id(args: Mapping[str, object]) -> str:
    if set(args) != {"run_id"}:
        raise RequestRefused("bad_request")
    return _run_id(args)


def _request(args: Mapping[str, object]) -> _Request:
    if set(args) != {"run_id", "namespace", "deadline_s", "token"}:
        raise RequestRefused("bad_request")
    namespace, deadline = args["namespace"], args["deadline_s"]
    if type(namespace) is not str or not _NAMESPACE.fullmatch(namespace):
        raise RequestRefused("bad_request")
    if type(deadline) not in (int, float) or not 0 < deadline <= MAX_AFTER_DEADLINE_S:  # type: ignore[operator]
        raise RequestRefused("bad_request")
    try:
        token = CchiaToken(args["token"], 1)  # type: ignore[arg-type]
    except ValueError:
        raise RequestRefused("bad_request") from None
    return _Request(_run_id(args), namespace, float(deadline), token)  # type: ignore[arg-type]


class Runs:
    """The runs of the container, one at a time. See the module."""

    def __init__(
        self,
        settings: CchiaContainerSettings,
        server: str,
        ca: bytes,
        *,
        sweep: Callable[[], bool],
        leave: Callable[[int], None],
        own_socket: Callable[[], bool],
        runner: Callable[..., RunResult] = run,
        launcher: tuple[str, ...] = (),
    ) -> None:
        self.server = server
        self._settings = settings
        self._ca = ca
        self._sweep = sweep
        self._leave = leave
        self._own_socket = own_socket
        self._runner = runner
        self._launcher = launcher
        self._work, self._output = Path(settings.work_dir), Path(settings.output_dir)
        self._one = threading.Lock()  # held by the run in progress
        self._leaving: str | None = None
        self._lock = threading.Lock()  # of the two below
        self._current: tuple[str, threading.Event] | None = None
        self._cancelled: deque[str] = deque(maxlen=_MAX_CANCELLED)

    def handlers(self) -> dict[str, Handler]:
        return {
            "cchia.run": self._handle_run,
            "cchia.cancel": self._cancel,
            "cchia.done": self._done,
        }

    def _cancel(self, args: Mapping[str, object]) -> object:
        run_id = _only_run_id(args)
        with self._lock:
            self._cancelled.append(run_id)
            if self._current is not None and self._current[0] == run_id:
                self._current[1].set()
        return {}

    def _done(self, args: Mapping[str, object]) -> object:
        run_id = _only_run_id(args)
        if not self._one.acquire(blocking=False):
            raise RequestRefused("busy")
        try:
            folder = self._output / run_id
            if not folder.is_dir() or not wipe(folder, CLEANUP_S):
                return {"deleted": False}
            folder.rmdir()
            return {"deleted": True}
        finally:
            self._one.release()

    def _handle_run(self, args: Mapping[str, object]) -> object:
        request = _request(args)
        if not self._one.acquire(blocking=False):
            raise RequestRefused("busy")
        watchdog = threading.Timer(request.deadline_s + WATCHDOG_S, self._leave, [1])
        watchdog.daemon = True
        try:
            watchdog.start()
            done = self._run(request)
        finally:
            watchdog.cancel()
            self._one.release()
        return {"outcome": done[0], "returncode": done[1], "reason": done[2]}

    def _unclean(self, why: str) -> tuple[str, None, str]:
        """Nothing more runs here: the container ends, once this answer has left."""
        self._leaving = why
        self._leave(1)
        return why, None, ""

    def _run(self, request: _Request) -> tuple[str, int | None, str]:
        end = time.monotonic() + request.deadline_s
        if self._leaving is not None:
            return self._leaving, None, ""
        if not self._sweep():
            return self._unclean(LEFTOVER_PROCESS)
        if not self._empty():
            return self._unclean(LEFTOVER_FILES)
        cancel = threading.Event()
        with self._lock:
            self._current = (request.run_id, cancel)
            if request.run_id in self._cancelled:
                cancel.set()
        top, folder = self._output / request.run_id, self._work / request.run_id
        try:
            done = self._start(request, top, folder, end, cancel)
        finally:
            with self._lock:
                self._current = None
        if not self._sweep():  # every process of the run is dead before anything is readable
            self._empty()
            return self._unclean(LEFTOVER_PROCESS)
        if not self._own_socket():
            self._empty()
            return self._unclean(SOCKET_REPLACED)
        output = top / OUTPUT
        if done.outcome == "completed" and not all(
            path.is_dir() and not path.is_symlink() for path in (top, output)
        ):
            done = RunResult("error", None, output)  # the run put something else in its place
        if not self._empty(top if done.outcome == "completed" else None):
            return self._unclean(LEFTOVER_FILES)
        if done.outcome == "completed":
            for path in (output, top):  # its folder last: nothing is seen half open
                # Read-only for the engine, its one other reader, through the pod's fsGroup.
                os.chmod(path, 0o750)  # nosec B103 - a folder: x is needed to list it
        return done.outcome, done.returncode, done.reason

    def _start(
        self, request: _Request, top: Path, folder: Path, end: float, cancel: threading.Event
    ) -> RunResult:
        output = top / OUTPUT
        path = folder / "kubeconfig"
        try:
            top.mkdir(0o700)
            folder.mkdir(0o700)
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as file:
                file.write(kubeconfig(self.server, self._ca, request.token, request.namespace))
            left = end - time.monotonic()
            if left <= 0:
                return RunResult("timeout", None, output)
            kubectl = Path(self._settings.kubectl)
            copied = kubectl.stat().st_size if kubectl.is_file() else 0  # by the runner, measured
            config = CchiaConfig(
                python=Path(self._settings.python),
                entry=Path(self._settings.entry),
                kubectl=kubectl,
                collectors=self._settings.collectors,
                kubeconfig=path,
                work_root=folder,
                deadline_s=left,
                launcher=self._launcher,
                measured=(self._output, self._work),
                max_output_bytes=MAX_OUTPUT_BYTES + copied,
            )
            return self._runner(config, output, request.namespace, cancel=cancel)
        except Exception:  # noqa: BLE001 - no run ends without its sweep, nor with its text told
            return RunResult("error", None, output)
        finally:
            with suppress(OSError):
                path.unlink()

    def _empty(self, top: Path | None = None) -> bool:
        """Empty both volumes, but for the output of the run in ``top``: of what this run, an
        earlier one or an earlier life of this container left. Within ``CLEANUP_S``."""
        end = time.monotonic() + CLEANUP_S
        roots = [(self._work, None), (self._output, None if top is None else top.name)]
        if top is not None:
            roots.append((top, OUTPUT))
        return all(wipe(root, end - time.monotonic(), keep) for root, keep in roots)


def _leave_soon(code: int) -> None:
    timer = threading.Timer(_LEAVE_S, os._exit, [code])
    timer.daemon = True
    timer.start()


@dataclass
class CchiaRuntime:
    runs: Runs
    service: SocketService
    _made: os.stat_result | None = field(default=None, init=False)

    def own_socket(self) -> bool:
        """Whether the socket is the one this process made, after a ``sweep``: with its mode given
        back if a run changed it, and alone in its folder. A run has this process's uid, so it can
        change the folder; nothing but this process listens on the socket it made."""
        path, made = Path(self.service.path), self._made
        try:
            info = os.lstat(path)
            if made is None or not os.path.samestat(info, made):
                return False
            if info.st_mode != made.st_mode:
                os.chmod(path, stat.S_IMODE(made.st_mode))
        except OSError:
            return False
        return wipe(path.parent, CLEANUP_S, keep=path.name)

    def start(self) -> None:
        os.umask(0o022)  # what a run writes is readable once its folder is
        folder = Path(self.service.path).parent  # a volume of this container's own
        if not wipe(folder, CLEANUP_S):  # a run may have put anything in the socket's place
            raise RuntimeError("the socket's folder cannot be emptied")
        self.service.start()
        self._made = os.lstat(self.service.path)

    def stop(self) -> None:
        self.service.stop()


def build_container(settings: CchiaContainerSettings) -> CchiaRuntime:
    if os.getpid() != 1:  # its sweep would kill processes that are not its own
        raise RuntimeError("bladerunner-cchia runs only as the first process of its container")
    protect_memory()
    server = ApiConfig.in_cluster(os.environ).server
    ca = Path(settings.ca_file).read_bytes()
    runtime: CchiaRuntime
    runs = Runs(
        settings,
        server,
        ca,
        sweep=sweep,
        leave=_leave_soon,
        own_socket=lambda: runtime.own_socket(),
        launcher=LAUNCHER,
    )
    uids = frozenset({settings.engine_uid})
    service = SocketService(settings.socket, ENGINE_SOCKET_MODE, runs.handlers(), uids)
    runtime = CchiaRuntime(runs, service)
    return runtime


def main(argv: Sequence[str] | None = None) -> int:
    return _main(argv, "bladerunner-cchia", CchiaContainerSettings.load, build_container)
