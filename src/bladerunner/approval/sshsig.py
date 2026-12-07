# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Sign and verify with ``ssh-keygen -Y``.

``ssh-keygen`` is a system requirement, outside the Python runtime. Every call is an argv
list without a shell and with a timeout. Only exit code 0 is success; a timeout, an
exception or a missing binary is a rejection. ``find_principals`` only proposes candidates:
the decision is always ``verify`` for one named principal and namespace.
"""

import contextlib
import functools
import os
import shutil
import subprocess  # nosec B404 - fixed argv lists, never a shell
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import IO, cast

NAMESPACE = "bladerunner-approval"
TIMEOUT_S: float = 10
MAX_SIGNATURE_BYTES = 64 * 1024
MAX_PAYLOAD_BYTES = 64 * 1024  # an approval payload is a few hundred bytes
_CLEANUP_S = 0.2
_IS_WINDOWS = os.name == "nt"


class SshKeygenMissing(RuntimeError):
    """The ``ssh-keygen`` binary cannot be found."""


class SshKeygenFailed(RuntimeError):
    """``sign`` ran ssh-keygen but it timed out, crashed or returned a non-zero code."""


@functools.lru_cache(maxsize=1)
def _binary() -> str | None:
    """Resolve ``ssh-keygen`` once; tests reset it with ``_binary.cache_clear()``.

    Only absolute ``PATH`` entries are searched, and the answer must be an absolute path:
    an empty or relative entry (``.``) and the current directory, which Windows searches
    first, would let a planted binary receive the private key path or accept any signature.
    On Windows only a real ``.exe`` is accepted: a ``.cmd``/``.bat`` found through PATHEXT
    would run through cmd.exe and its argument parsing.
    """
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            continue
        found = shutil.which("ssh-keygen", path=entry)
        if found is None or not os.path.isabs(found):
            continue
        if _IS_WINDOWS and not found.lower().endswith(".exe"):
            return None
        return found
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


def find_principals(signature: bytes, signers: Path) -> tuple[str, ...]:
    """Candidate principals whose key made ``signature``; empty on any failure.

    It ignores the namespace, so it never decides anything by itself. Its output may be a
    pattern or a list from the signers file: callers must only pass to ``verify -I`` principals
    taken from the parsed AllowedSigners, never a raw value returned here.
    """
    if len(signature) > MAX_SIGNATURE_BYTES:
        return ()
    try:
        with _signature_file(signature) as sig_path:
            done = _run(["-Y", "find-principals", "-f", str(signers), "-s", sig_path], None)
    except OSError:
        return ()
    if done is None or done[0] != 0:
        return ()
    lines = done[1].decode("utf-8", errors="replace").splitlines()
    return tuple(line.strip() for line in lines if line.strip())
