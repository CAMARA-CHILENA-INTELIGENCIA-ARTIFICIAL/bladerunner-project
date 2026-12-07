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
from pathlib import Path

NAMESPACE = "bladerunner-approval"
TIMEOUT_S: float = 10


class SshKeygenMissing(RuntimeError):
    """The ``ssh-keygen`` binary cannot be found."""


class SshKeygenFailed(RuntimeError):
    """``sign`` ran ssh-keygen but it timed out, crashed or returned a non-zero code."""


@functools.lru_cache(maxsize=1)
def _binary() -> str | None:
    """Resolve ``ssh-keygen`` once; tests reset it with ``_binary.cache_clear()``."""
    return shutil.which("ssh-keygen")


def _run(args: list[str], payload: bytes | None) -> subprocess.CompletedProcess[bytes] | None:
    """Run ssh-keygen; None on a missing binary, a timeout or an OS error."""
    binary = _binary()
    if binary is None:
        return None
    try:
        return subprocess.run(  # nosec B603 - argv is a list built here, no shell
            [binary, *args],
            input=payload if payload is not None else b"",
            capture_output=True,
            shell=False,
            timeout=TIMEOUT_S,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None


def sign(payload: bytes, key: Path) -> bytes:
    """Sign ``payload`` (stdin) with ``key`` in the approval namespace; the signature is stdout.

    Raises SshKeygenMissing if the binary is missing and SshKeygenFailed on a timeout, an
    OS error or a non-zero exit code. It never returns empty bytes.
    """
    if _binary() is None:
        raise SshKeygenMissing("ssh-keygen was not found on PATH")
    done = _run(["-Y", "sign", "-f", str(key), "-n", NAMESPACE], payload)
    if done is None or done.returncode != 0 or not done.stdout:
        raise SshKeygenFailed("ssh-keygen -Y sign failed")
    return done.stdout


@contextlib.contextmanager
def _signature_file(signature: bytes):  # type: ignore[no-untyped-def]
    fd, name = tempfile.mkstemp(prefix="br-sig-", suffix=".sig")
    try:
        with os.fdopen(fd, "wb") as handle:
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
    return done is not None and done.returncode == 0


def find_principals(signature: bytes, signers: Path) -> tuple[str, ...]:
    """Candidate principals whose key made ``signature``; empty on any failure.

    It ignores the namespace, so it never decides anything by itself.
    """
    try:
        with _signature_file(signature) as sig_path:
            done = _run(["-Y", "find-principals", "-f", str(signers), "-s", sig_path], None)
    except OSError:
        return ()
    if done is None or done.returncode != 0:
        return ()
    lines = done.stdout.decode("utf-8", errors="replace").splitlines()
    return tuple(line.strip() for line in lines if line.strip())
