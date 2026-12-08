# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Sign and verify with ``ssh-keygen -Y``.

``ssh-keygen`` is a system requirement, outside the Python runtime. Every call is an argv
list without a shell and with a timeout. Only exit code 0 is success; a timeout, an
exception or a missing binary is a rejection. ``find_principals`` only proposes candidates:
the decision is always ``verify`` for one named principal and namespace.

This module requires OpenSSH >= 8.2 (-Y find-principals). An older ssh-keygen has ``-Y sign`` and
``-Y verify`` but exits non-zero on every ``find-principals``, so every signature is then an unknown
signer: fail-closed, and the first such exit is logged once per process (``find_principals``).
"""

import contextlib
import logging
import ntpath
import os
import posixpath
import stat
import subprocess  # nosec B404 - fixed argv lists, never a shell
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import IO, cast

NAMESPACE = "bladerunner-approval"
TIMEOUT_S: float = 10
MAX_SIGNATURE_BYTES = 64 * 1024
MAX_PAYLOAD_BYTES = 64 * 1024  # an approval payload is a few hundred bytes
_CLEANUP_S = 0.2
_IS_WINDOWS = os.name == "nt"

logger = logging.getLogger(__name__)
# Set by the first non-zero ``find-principals``: the warning is logged once per process, so hostile
# requests, which all exit non-zero, cannot flood the log. The lock makes it once across threads.
_warned_find_principals = False
_warn_lock = threading.Lock()


class SshKeygenMissing(RuntimeError):
    """The ``ssh-keygen`` binary cannot be found."""


class SshKeygenFailed(RuntimeError):
    """``sign`` ran ssh-keygen but it timed out, crashed or returned a non-zero code."""


# The absolute path found, once found. A miss is never kept: a later PATH may have the binary.
_found: list[str] = []


def _forget_binary() -> None:
    """Drop the path that was found; the next call searches again. For tests."""
    _found.clear()


def _searchable(entry: str, pathmod: ModuleType) -> bool:
    """Whether a ``PATH`` entry may be searched: absolute, and on Windows with a drive or share.

    An empty or relative entry (``.``) resolves against the current directory, where a binary can
    be planted. On Windows, Python 3.12 and older call a drive-less entry such as ``/tools/bin``
    absolute, but it is relative to the current drive.
    """
    if not entry or not pathmod.isabs(entry):
        return False
    return pathmod is not ntpath or bool(ntpath.splitdrive(entry)[0])


def _binary() -> str | None:
    """Resolve ``ssh-keygen``; a found path is kept, and ``_forget_binary`` drops it.

    Only ``<entry>/ssh-keygen`` (``ssh-keygen.exe`` on Windows) of each searchable ``PATH`` entry
    is looked at, and it must be a regular file that may be executed. The current directory is
    never consulted, so a file planted there can neither be chosen nor stop the search, and no
    ``PATHEXT`` lookup is made: a ``.cmd``/``.bat`` would run through cmd.exe.
    """
    if _found:
        return _found[0]
    pathmod = ntpath if _IS_WINDOWS else posixpath
    name = "ssh-keygen.exe" if _IS_WINDOWS else "ssh-keygen"
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not _searchable(entry, pathmod):
            continue
        candidate: str = pathmod.join(entry, name)
        try:
            regular = stat.S_ISREG(os.stat(candidate).st_mode)
        except (OSError, ValueError):
            continue
        if regular and os.access(candidate, os.X_OK):
            _found[:] = [candidate]
            return candidate
    return None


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


def _run(args: list[str], payload: bytes | None) -> tuple[int, bytes] | None:
    """Run ssh-keygen; (returncode, stdout), or None on anything that is not a clean run.

    The wall time is bounded by TIMEOUT_S plus a short cleanup, even if a descendant of
    the child keeps the pipes open after the kill.
    """
    binary = _binary()
    if binary is None:
        return None
    try:
        proc = subprocess.Popen(  # nosec B603 - argv is a list built here, no shell
            [binary, *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
        )
    except (OSError, ValueError):  # ValueError: NUL or lone surrogate in an argument
        return None
    try:
        out, _ = proc.communicate(payload if payload is not None else b"", timeout=TIMEOUT_S)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        _stop(proc)
        return None
    return proc.returncode, out


def sign(payload: bytes, key: Path) -> bytes:
    """Sign ``payload`` (stdin) with ``key`` in the approval namespace; the signature is stdout.

    Raises SshKeygenMissing if the binary is missing and SshKeygenFailed on a timeout, an
    OS error, an invalid argument (NUL), a payload over MAX_PAYLOAD_BYTES or a non-zero exit
    code. It never returns empty bytes.
    """
    if _binary() is None:
        raise SshKeygenMissing("ssh-keygen was not found on PATH")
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
