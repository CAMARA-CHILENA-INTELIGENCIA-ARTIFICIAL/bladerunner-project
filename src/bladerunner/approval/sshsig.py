# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Sign and verify with ``ssh-keygen -Y``.

``ssh-keygen`` is a system requirement, outside the Python runtime. Its path is fixed, never looked
up on ``PATH``: ``/usr/bin/ssh-keygen`` on POSIX and ``System32\\OpenSSH\\ssh-keygen.exe`` under
the Windows directory (read from the OS API, not from an environment variable) on Windows. A
deployment may set another absolute path with ``configure``. Before its first use the path must
pass a trust check: on POSIX the file and every directory up to ``/`` (also after resolving
symbolic links) are owned by root and not writable by group or others; on Windows the resolved
file is under the Windows directory. Then a version probe runs once. A path that fails either
check is never run for a signature: ``sign`` raises ``SshKeygenUntrusted`` and the verifier
rejects with ``signer_tool_untrusted``.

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
import tempfile
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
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


class _StatResult(Protocol):
    @property
    def st_mode(self) -> int: ...

    @property
    def st_uid(self) -> int: ...


_Stat = Callable[[str], _StatResult]
_RealPath = Callable[[str], str]

# The deployment's path (None: the default of this OS), the path that passed both checks, and a
# counter that ``configure`` bumps so that a check that was running then is not cached.
_state_lock = threading.Lock()
_configured: str | None = None
_verified: str | None = None
_generation = 0


def configure(path: Path) -> None:
    """Use ``path`` as ssh-keygen from now on. It must be absolute; it is checked before its first
    use, and any path checked before is checked again. Raises ValueError for a relative path."""
    global _configured, _verified, _generation
    candidate = Path(path)
    if not candidate.is_absolute():
        raise ValueError("the ssh-keygen path must be absolute")
    with _state_lock:
        _configured = str(candidate)
        _verified = None
        _generation += 1


def _forget_binary() -> None:
    """Back to the default path, with nothing checked. For tests."""
    global _configured, _verified, _generation
    with _state_lock:
        _configured = None
        _verified = None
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
    """The path that will be checked and run: the configured one or the default of this OS."""
    with _state_lock:
        configured = _configured
    return configured if configured is not None else _default_path(_IS_WINDOWS)


def _posix_chain(path: str, lstat: _Stat, links: bool) -> bool:
    """``path`` and every directory up to ``/``: owned by root, no group or other write.

    The file must be a regular executable and each parent a directory. A symbolic link (only if
    ``links``) must be owned by root; what it points to is checked through the resolved chain.
    """
    current, first = path, True
    while True:
        if not _posix_entry(lstat(current), first, links):
            return False
        parent = posixpath.dirname(current)
        if parent == current:
            return True
        current, first = parent, False


def _posix_entry(info: _StatResult, first: bool, links: bool) -> bool:
    """One entry of the chain: the file (``first``) or a directory, or a link if ``links``."""
    mode = info.st_mode
    if info.st_uid != 0:
        return False
    if stat.S_ISLNK(mode):
        return links
    if mode & 0o022:
        return False
    if first:
        return stat.S_ISREG(mode) and bool(mode & 0o111)
    return stat.S_ISDIR(mode)


def _posix_trusted(path: str, lstat: _Stat, realpath: _RealPath) -> bool:
    """The chain of ``path`` as given and the chain of its resolved path both pass."""
    if not posixpath.isabs(path) or posixpath.normpath(path) != path:
        return False
    try:
        if not _posix_chain(path, lstat, links=True):
            return False
        real = realpath(path)
        return posixpath.isabs(real) and _posix_chain(real, lstat, links=False)
    except (OSError, ValueError):
        return False


def _windows_trusted(
    path: str, windows_dir: str | None, realpath: _RealPath, stat_of: _Stat
) -> bool:
    """The resolved ``path`` is a regular file under ``windows_dir`` (case-insensitive, on a
    separator boundary: ``C:\\WindowsEvil`` is not under ``C:\\Windows``)."""
    if not windows_dir:
        return False
    root = ntpath.normcase(ntpath.normpath(windows_dir)).rstrip("\\")
    if not ntpath.splitdrive(root)[0] or not ntpath.isabs(root):
        return False
    try:
        real = realpath(path)
        regular = stat.S_ISREG(stat_of(real).st_mode)
    except (OSError, ValueError):
        return False
    return regular and ntpath.normcase(ntpath.normpath(real)).startswith(root + "\\")


def _trusted(path: str, windows: bool = _IS_WINDOWS) -> bool:
    if windows:
        return _windows_trusted(path, _windows_directory(), os.path.realpath, os.stat)
    return _posix_trusted(path, os.lstat, os.path.realpath)


def _probe(path: str) -> bool:
    """OpenSSH >= 8.2: ``-Y find-principals`` without arguments says "Too few arguments"."""
    done = _spawn([path, "-Y", "find-principals"], None)
    return done is not None and _PROBE_MARK in done[2].decode("utf-8", errors="replace")


def _binary() -> str | None:
    """The configured ssh-keygen if it passed the trust check and the probe; None otherwise.

    A pass is kept for this path until ``configure``; a failure is not kept, so the next call
    checks again. Tests replace this function to run a fake binary.
    """
    global _verified
    path = configured_path()
    if path is None:
        return None
    with _state_lock:
        if _verified == path:
            return path
        generation = _generation
    if not (_trusted(path) and _probe(path)):
        return None
    with _state_lock:
        if _generation == generation:
            _verified = path
    return path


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


def _spawn(argv: list[str], payload: bytes | None) -> tuple[int, bytes, bytes] | None:
    """Run ``argv``; (returncode, stdout, stderr), or None on anything that is not a clean run.

    The wall time is bounded by TIMEOUT_S plus a short cleanup, even if a descendant of
    the child keeps the pipes open after the kill.
    """
    try:
        proc = subprocess.Popen(  # nosec B603 - argv is a list built here, no shell
            argv,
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


def _run(args: list[str], payload: bytes | None) -> tuple[int, bytes] | None:
    """Run the trusted ssh-keygen; (returncode, stdout), or None if it is untrusted or the run
    was not clean."""
    binary = _binary()
    if binary is None:
        return None
    done = _spawn([binary, *args], payload)
    return None if done is None else (done[0], done[1])


def sign(payload: bytes, key: Path) -> bytes:
    """Sign ``payload`` (stdin) with ``key`` in the approval namespace; the signature is stdout.

    Raises SshKeygenUntrusted if the configured binary is missing or fails the trust check or the
    probe, and SshKeygenFailed on a timeout, an OS error, an invalid argument (NUL), a payload
    over MAX_PAYLOAD_BYTES or a non-zero exit code. It never returns empty bytes.
    """
    if _binary() is None:
        raise SshKeygenUntrusted(
            f"{ReasonCode.SIGNER_TOOL_UNTRUSTED.value}: the configured ssh-keygen"
            f" ({configured_path()}) is missing, not trusted or older than OpenSSH 8.2"
        )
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
    """True only if ssh-keygen exits 0 for this principal and namespace. Never raises."""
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
    a malformed signature). None means that it did not run or did not finish: no binary, a
    timeout, an OS error, an argument it cannot take, a signature over the cap, or a child killed
    by a signal.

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
