# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Sign and verify with ``ssh-keygen -Y``.

``ssh-keygen`` is a system requirement, outside the Python runtime. Its path is fixed, never looked
up on ``PATH``: ``/usr/bin/ssh-keygen`` on POSIX and ``System32\\OpenSSH\\ssh-keygen.exe`` under
the Windows directory (read from the OS API, not from an environment variable) on Windows. A
deployment may set another absolute path with ``configure``. Before its first use the path must
pass a trust check: on POSIX the file and every directory up to ``/`` (also after resolving
symbolic links) are owned by root and not writable by group or others; on Windows the path is
under the Windows directory and no component of it is a link or reparse point (a junction). What
runs is the path that was checked, resolved. Then a version probe runs once; its result, pass or
fail, is kept until ``configure``, except that a failed probe is run again once
``NEGATIVE_PROBE_TTL_S`` have passed (one probe at a time, under the process cap). Just before
every run, once the run holds its process slot, the trust check runs again and must still give the
same path; on Linux the file is then opened (``O_PATH|O_NOFOLLOW``), the opened inode is checked
again (``fstat``) and that inode is what runs (``/proc/self/fd/N``), so a file swapped in or
hard-linked after the check never runs. A path that fails either check is never run for a signature:
``sign`` raises ``SshKeygenUntrusted`` and the verifier rejects with ``signer_tool_untrusted``.

Every call is an argv list without a shell and with a timeout. Only exit code 0 is success; a
timeout, an exception or a missing binary is a rejection. ``find_principals`` only proposes
candidates: the decision is always ``verify`` for one named principal and namespace.

This module requires OpenSSH >= 8.2 (-Y find-principals). The probe runs ``-Y find-principals``
without arguments, which OpenSSH 8.2 and later answer with "Too few arguments for
find-principals"; an older ssh-keygen answers otherwise and is not trusted.
"""

import contextlib
import ctypes
import logging
import ntpath
import os
import posixpath
import stat
import subprocess  # nosec B404 - fixed argv lists, never a shell
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import ModuleType
from typing import IO, Protocol, cast

from bladerunner.approval.reasons import ReasonCode

NAMESPACE = "bladerunner-approval"
TIMEOUT_S: float = 10
MAX_SIGNATURE_BYTES = 64 * 1024
MAX_PAYLOAD_BYTES = 64 * 1024  # an approval payload is a few hundred bytes
DEFAULT_POSIX_PATH = "/usr/bin/ssh-keygen"
_CLEANUP_S = 0.2
_IS_WINDOWS = os.name == "nt"
_MAX_PATH = 260
_PROBE_MARK = "Too few arguments for find-principals"
# At most this many ssh-keygen processes run at once in this process, whatever the number of
# requests; a run waits at most SSH_KEYGEN_SLOT_WAIT_S for a slot and is refused without one.
MAX_CONCURRENT_SSH_KEYGEN = 4
SSH_KEYGEN_SLOT_WAIT_S: float = 5
_slots = threading.BoundedSemaphore(MAX_CONCURRENT_SSH_KEYGEN)
# Linux runs the checked inode by its descriptor; elsewhere the path is checked again just before
# the start, and the window between that check and the start remains.
_EXEC_BY_HANDLE = sys.platform.startswith("linux") and hasattr(os, "O_PATH")
_HANDLE_FLAGS = (
    getattr(os, "O_PATH", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
)
_OWNER_UID = 0  # who must own the binary and its directories on POSIX: root
# A failed probe is kept this long (monotonic seconds), then run again: a binary that timed out
# once, under load, is not refused until the next ``configure``.
NEGATIVE_PROBE_TTL_S: float = 60
_clock: Callable[[], float] = time.monotonic
_probe_lock = threading.Lock()  # one probe at a time: requests that need one wait for its result

logger = logging.getLogger(__name__)
# Set by the first non-zero ``find-principals``: the warning is logged once per process, so hostile
# requests, which all exit non-zero, cannot flood the log. The lock makes it once across threads.
_warned_find_principals = False
_warn_lock = threading.Lock()


class SshKeygenMissing(RuntimeError):
    """The ``ssh-keygen`` binary cannot be used."""


class SshKeygenUntrusted(SshKeygenMissing):
    """The configured ``ssh-keygen`` is missing, failed the trust check or is older than 8.2."""


class SshKeygenFailed(RuntimeError):
    """``sign`` ran ssh-keygen but it timed out, crashed or returned a non-zero code."""


class SshKeygenBusy(SshKeygenFailed):
    """No ssh-keygen slot was free within ``SSH_KEYGEN_SLOT_WAIT_S``: nothing was started.

    ``sign``, ``verify``, ``find_principals`` and ``tool_trusted`` raise it; the verifier rejects
    with ``signer_busy``. A probe that found no slot is not kept: it said nothing of the binary.
    """


class _StatResult(Protocol):
    @property
    def st_mode(self) -> int: ...

    @property
    def st_uid(self) -> int: ...


_Stat = Callable[[str], _StatResult]
_RealPath = Callable[[str], str]

# The deployment's path (None: the default of this OS); the last probe of it as (configured path,
# resolved path, passed, monotonic time); and a counter that ``configure`` bumps so that a check that was running
# then is not cached.
_state_lock = threading.Lock()
_configured: str | None = None
_probed: tuple[str, str, bool, float] | None = None
_generation = 0
_REPARSE_POINT = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT: junctions, symlinks, mount points


def configure(path: Path) -> None:
    """Use ``path`` as ssh-keygen from now on. It must be absolute; it is checked before its first
    use, and any earlier result (pass or failed probe) is dropped. Raises ValueError for a
    relative path."""
    global _configured, _probed, _generation
    candidate = Path(path)
    if not candidate.is_absolute():
        raise ValueError("the ssh-keygen path must be absolute")
    with _state_lock:
        _configured = str(candidate)
        _probed = None
        _generation += 1


def _forget_binary() -> None:
    """Back to the default path, with nothing checked. For tests."""
    global _configured, _probed, _generation
    with _state_lock:
        _configured = None
        _probed = None
        _generation += 1


def _windows_directory() -> str | None:
    """The Windows directory from ``GetSystemWindowsDirectoryW``; None off Windows or on failure.

    Never ``SystemRoot`` or ``windir``: the environment is the caller's to change.
    """
    windll = vars(ctypes).get("windll")  # only defined on Windows
    if windll is None:
        return None
    buffer = ctypes.create_unicode_buffer(_MAX_PATH)
    try:
        length = int(windll.kernel32.GetSystemWindowsDirectoryW(buffer, _MAX_PATH))
    except (AttributeError, OSError):
        return None
    if not 0 < length < _MAX_PATH:
        return None
    return str(buffer.value)


def _default_path(windows: bool) -> str | None:
    """The fixed path of this OS; None on Windows when the Windows directory cannot be read."""
    if not windows:
        return DEFAULT_POSIX_PATH
    folder = _windows_directory()
    if folder is None:
        return None
    return ntpath.join(folder, "System32", "OpenSSH", "ssh-keygen.exe")


def configured_path() -> str | None:
    """The configured path, or the default of this OS. What runs is the path that the trust
    check resolves from it (on Windows, the same path)."""
    with _state_lock:
        configured = _configured
    return configured if configured is not None else _default_path(_IS_WINDOWS)


def _chain(
    path: str, lstat: _Stat, pathmod: ModuleType, entry: Callable[[_StatResult, bool], bool]
) -> bool:
    """``entry`` holds for ``path`` (first) and every directory above it, up to the root."""
    current, first = path, True
    while True:
        if not entry(lstat(current), first):
            return False
        parent = pathmod.dirname(current)
        if parent == current:
            return True
        current, first = parent, False


def _posix_entry(info: _StatResult, first: bool, links: bool) -> bool:
    """Owned by root and, unless a link (only if ``links``), not writable by group or others: the
    file (``first``) a regular executable, a parent a directory."""
    mode = info.st_mode
    if info.st_uid != _OWNER_UID:
        return False
    if stat.S_ISLNK(mode):
        return links
    if mode & 0o022:
        return False
    if first:
        return stat.S_ISREG(mode) and bool(mode & 0o111)
    return stat.S_ISDIR(mode)


def _posix_trusted(path: str, lstat: _Stat, realpath: _RealPath) -> str | None:
    """The resolved path to run, or None. The chain of ``path`` as given (root-owned links
    allowed) and the chain of its resolved path (no links) must both pass ``_posix_entry``."""
    if not posixpath.isabs(path) or posixpath.normpath(path) != path:
        return None
    try:
        if not _chain(path, lstat, posixpath, lambda info, first: _posix_entry(info, first, True)):
            return None
        real = realpath(path)
        if not posixpath.isabs(real):
            return None
        if not _chain(real, lstat, posixpath, lambda info, first: _posix_entry(info, first, False)):
            return None
    except (OSError, ValueError):
        return None
    return real


def _windows_entry(info: _StatResult, first: bool) -> bool:
    """No symlink and no reparse point (a junction); the file regular, a parent a directory."""
    if stat.S_ISLNK(info.st_mode):
        return False
    if int(getattr(info, "st_file_attributes", 0)) & _REPARSE_POINT:
        return False
    return stat.S_ISREG(info.st_mode) if first else stat.S_ISDIR(info.st_mode)


def _windows_trusted(
    path: str, windows_dir: str | None, lstat: _Stat, realpath: _RealPath
) -> str | None:
    """The path to run, or None.

    ``path`` itself must be normalized and under ``windows_dir`` (case-insensitive, on a separator
    boundary: ``C:\\WindowsEvil`` is not under ``C:\\Windows``); no component of it, up to the
    drive, may be a link or reparse point; and it must resolve to itself, so that what was checked
    is what runs.
    """
    if not windows_dir:
        return None
    root = ntpath.normcase(ntpath.normpath(windows_dir)).rstrip("\\")
    if not ntpath.splitdrive(root)[0] or not ntpath.isabs(root):
        return None
    if ntpath.normpath(path) != path or not ntpath.normcase(path).startswith(root + "\\"):
        return None
    try:
        if not _chain(path, lstat, ntpath, _windows_entry):
            return None
        real = realpath(path)
    except (OSError, ValueError):
        return None
    if ntpath.normcase(ntpath.normpath(real)) != ntpath.normcase(path):
        return None
    return real


def _trusted(path: str, windows: bool = _IS_WINDOWS) -> str | None:
    """The path to run if ``path`` passes the trust check of the OS, else None."""
    if windows:
        return _windows_trusted(path, _windows_directory(), os.lstat, os.path.realpath)
    return _posix_trusted(path, os.lstat, os.path.realpath)


def _probe(path: str) -> bool:
    """OpenSSH >= 8.2: ``-Y find-principals`` without arguments says "Too few arguments"."""
    with _slot():
        done = _spawn([path, "-Y", "find-principals"], None)
    return done is not None and _PROBE_MARK in done[2].decode("utf-8", errors="replace")


def _binary() -> str | None:
    """The path to run: the configured ssh-keygen as resolved by the trust check, if it passed
    that check and the probe; None otherwise.

    The trust check runs again on every call until the probe has passed (it starts no process).
    The probe's result is kept for this configured and resolved path until ``configure``; a failed
    one only for ``NEGATIVE_PROBE_TTL_S``, then the probe runs again. One probe runs at a time and
    the requests that need it wait for its result, so hostile requests cannot multiply probes. A
    probe that found no free slot raises SshKeygenBusy and is not kept. Tests replace this function
    to run a fake binary.
    """
    global _probed
    path = configured_path()
    if path is None:
        return None
    with _state_lock:
        probed, generation = _probed, _generation
    if probed is not None and probed[0] == path and probed[2]:
        return probed[1]
    resolved = _trusted(path)
    if resolved is None:
        return None
    with _probe_lock:
        with _state_lock:
            probed = _probed
        if probed is not None and probed[:2] == (path, resolved):
            if probed[2]:
                return resolved  # another request's probe just passed
            if _clock() - probed[3] < NEGATIVE_PROBE_TTL_S:
                return None  # this very path failed the probe a moment ago
        passed = _probe(resolved)
        with _state_lock:
            if _generation == generation:
                _probed = (path, resolved, passed, _clock())
    return resolved if passed else None


def tool_trusted() -> bool:
    """Whether the configured ssh-keygen passed the trust check and the probe."""
    return _binary() is not None


def _stop(proc: "subprocess.Popen[bytes]") -> None:
    """Kill the child and give up on any descendant that still holds the pipes."""
    with contextlib.suppress(OSError):
        proc.kill()
    try:
        proc.communicate(timeout=_CLEANUP_S)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        pass
    # stdout and stderr are left to the garbage collector: closing a pipe that a reader
    # thread is blocked on waits for the descendant that still holds it.
    with contextlib.suppress(OSError, ValueError):
        cast("IO[bytes]", proc.stdin).close()  # always a pipe: Popen was given stdin=PIPE
    with contextlib.suppress(subprocess.TimeoutExpired, OSError):
        proc.wait(timeout=_CLEANUP_S)


@contextlib.contextmanager
def _slot() -> Iterator[None]:
    """Hold one of MAX_CONCURRENT_SSH_KEYGEN slots, from before the check that precedes a start to
    after its cleanup; raise SshKeygenBusy if none is free within SSH_KEYGEN_SLOT_WAIT_S."""
    if not _slots.acquire(timeout=SSH_KEYGEN_SLOT_WAIT_S):
        raise SshKeygenBusy("no ssh-keygen slot was free: nothing was started")
    try:
        yield
    finally:
        _slots.release()


def _spawn(
    argv: list[str],
    payload: bytes | None,
    *,
    executable: str | None = None,
    pass_fds: tuple[int, ...] = (),
) -> tuple[int, bytes, bytes] | None:
    """Run ``argv`` at once; (returncode, stdout, stderr), or None on anything that is not a clean
    run. The caller holds a slot (``_slot``).

    The wall time is bounded by TIMEOUT_S plus a short cleanup, even if a descendant of
    the child keeps the pipes open after the kill.
    """
    try:
        proc = subprocess.Popen(  # nosec B603 - argv is a list built here, no shell
            argv,
            executable=executable,
            pass_fds=pass_fds,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
        )
    except (OSError, ValueError):  # ValueError: NUL or lone surrogate in an argument
        return None
    try:
        out, err = proc.communicate(payload if payload is not None else b"", timeout=TIMEOUT_S)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        _stop(proc)
        return None
    return proc.returncode, out, err


@contextlib.contextmanager
def _launch(binary: str) -> Iterator[tuple[str, tuple[int, ...]] | None]:
    """What to start for ``binary``, checked again just before the start: (executable, descriptors
    to pass), or None if it no longer passes.

    The trust check of the configured path runs again (it starts no process) and must still give
    ``binary``. On Linux the file is then opened with ``O_PATH|O_NOFOLLOW``, the opened inode must
    pass the file check (root-owned, not writable by group or others, a regular executable), and
    the executable is that inode, ``/proc/self/fd/N``, kept open until the run ends.
    """
    path = configured_path()
    if path is None or _trusted(path) != binary:
        yield None
        return
    if not _EXEC_BY_HANDLE:
        yield binary, ()
        return
    try:
        fd = os.open(binary, _HANDLE_FLAGS)
    except OSError:
        yield None
        return
    try:
        checked = _posix_entry(os.fstat(fd), True, False)
        yield (f"/proc/self/fd/{fd}", (fd,)) if checked else None
    finally:
        os.close(fd)


def _untrusted() -> SshKeygenUntrusted:
    return SshKeygenUntrusted(
        f"{ReasonCode.SIGNER_TOOL_UNTRUSTED.value}: the configured ssh-keygen"
        f" ({configured_path()}) is missing, not trusted or older than OpenSSH 8.2"
    )


def _run(args: list[str], payload: bytes | None) -> tuple[int, bytes] | None:
    """Run the trusted ssh-keygen; (returncode, stdout), or None if the run was not clean.

    An untrusted tool is not a run that failed: it raises SshKeygenUntrusted, also when the tool
    fails the check just before the start, in the middle of a request."""
    binary = _binary()
    if binary is None:
        raise _untrusted()
    # The slot first: nothing that can wait sits between the check of ``_launch`` and the start.
    with _slot(), _launch(binary) as launch:
        if launch is None:
            raise _untrusted()
        executable, fds = launch
        handle = executable if executable != binary else None
        done = _spawn([binary, *args], payload, executable=handle, pass_fds=fds)
    return None if done is None else (done[0], done[1])


def sign(payload: bytes, key: Path) -> bytes:
    """Sign ``payload`` (stdin) with ``key`` in the approval namespace; the signature is stdout.

    Raises SshKeygenUntrusted if the configured binary is missing or fails the trust check or the
    probe, and SshKeygenFailed on a timeout, an OS error, an invalid argument (NUL), a payload
    over MAX_PAYLOAD_BYTES or a non-zero exit code. It never returns empty bytes.
    """
    if _binary() is None:
        raise _untrusted()
    if len(payload) > MAX_PAYLOAD_BYTES:
        raise SshKeygenFailed("payload is too large to sign")
    done = _run(["-Y", "sign", "-f", str(key), "-n", NAMESPACE], payload)
    if done is None or done[0] != 0 or not done[1]:
        raise SshKeygenFailed("ssh-keygen -Y sign failed")
    return done[1]


@contextlib.contextmanager
def _signature_file(signature: bytes) -> Iterator[str]:
    fd, name = tempfile.mkstemp(prefix="br-sig-", suffix=".sig")
    try:
        try:
            handle = os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)
            raise
        with handle:
            handle.write(signature)
        yield name
    finally:
        with contextlib.suppress(OSError):
            os.unlink(name)


def verify(
    payload: bytes,
    signature: bytes,
    signers: Path,
    principal: str,
    namespace: str = NAMESPACE,
) -> bool:
    """True only if ssh-keygen exits 0 for this principal and namespace.

    It raises SshKeygenUntrusted when the tool is not trusted (also when it stops being trusted
    just before the run) and SshKeygenBusy when no slot was free: nothing ran in either case. Any
    other failure is False."""
    if len(signature) > MAX_SIGNATURE_BYTES or len(payload) > MAX_PAYLOAD_BYTES:
        return False
    try:
        with _signature_file(signature) as sig_path:
            done = _run(
                [
                    "-Y",
                    "verify",
                    "-f",
                    str(signers),
                    "-I",
                    principal,
                    "-n",
                    namespace,
                    "-s",
                    sig_path,
                ],
                payload,
            )
    except OSError:
        return False
    return done is not None and done[0] == 0


def find_principals(signature: bytes, signers: Path) -> tuple[str, ...] | None:
    """Candidate principals whose key made ``signature``; None if ssh-keygen could not run.

    ``()`` means that it ran and matched no key (ssh-keygen exits non-zero then, as it does for
    a malformed signature). None means that it did not run or did not finish: a missing file, a
    timeout, an OS error, an argument it cannot take, a signature over the cap, or a child killed
    by a signal.

    It raises SshKeygenUntrusted when the tool is not trusted, and SshKeygenBusy when no slot was
    free: nothing ran in either case.

    It ignores the namespace, so it never decides anything by itself. Its output may be a
    pattern or a list from the signers file: callers must only pass to ``verify -I`` principals
    taken from the parsed AllowedSigners, never a raw value returned here.
    """
    if len(signature) > MAX_SIGNATURE_BYTES:
        return None
    try:
        with _signature_file(signature) as sig_path:
            done = _run(["-Y", "find-principals", "-f", str(signers), "-s", sig_path], None)
    except OSError:
        return None
    if done is None or done[0] < 0:
        return None
    if done[0] != 0:
        _warn_find_principals(done[0])
        return ()
    lines = done[1].decode("utf-8", errors="replace").splitlines()
    return tuple(line.strip() for line in lines if line.strip())


def _warn_find_principals(returncode: int) -> None:
    """Log, once per process, that find-principals exited non-zero. Only the exit code: never
    its output or a path, which come from the request or name temporary files."""
    global _warned_find_principals
    with _warn_lock:
        if _warned_find_principals:
            return
        _warned_find_principals = True
    logger.warning(
        "ssh-keygen -Y find-principals exited %d: no known key matched, or this ssh-keygen lacks"
        " find-principals (requires OpenSSH >= 8.2); logged once per process",
        returncode,
    )
