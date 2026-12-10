# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Private files a process reads at startup: the capability keys (ADR-014, D5).

A key comes from a mounted Secret. Kubernetes mounts each item as a link into a ``..data``
folder, owned by root, with the volume's ``defaultMode`` (0400 or 0440 with ``fsGroup``). So
``read_private_file`` resolves the link, opens the file it points to without following a further
link, and checks what it opened (``fstat``, never the path again):

* a regular file;
* owned by root or by the process's effective user;
* not writable by group or others, and not readable by others (``trust_problem``).

Anything else raises ``FileTrustError`` with a fixed reason and the process does not start. A
key is never read from the environment or argv. The check runs on POSIX only: the processes run
in Linux containers; on any other system the read is refused.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Final, Protocol

from bladerunner.policy.capability import MAX_KEY_BYTES, OrderKey

# A key file may end with a line break (CRLF at most).
MAX_KEY_FILE_BYTES: Final = MAX_KEY_BYTES + 2


class FileTrustError(ValueError):
    """The file is missing, unreadable, too large or not private: the process must not start."""


class _Stat(Protocol):
    @property
    def st_mode(self) -> int: ...
    @property
    def st_uid(self) -> int: ...


def trust_problem(info: _Stat, euid: int) -> str | None:
    """Why the opened file is not private to this process, or None."""
    if not stat.S_ISREG(info.st_mode):
        return "not_regular"
    if info.st_uid not in (0, euid):
        return "bad_owner"
    if info.st_mode & 0o022:
        return "writable_by_others"
    if info.st_mode & 0o007:
        return "readable_by_others"
    return None


def read_private_file(path: Path, max_bytes: int) -> bytes:
    """The bytes of the private file at ``path`` (at most ``max_bytes``), or ``FileTrustError``."""
    if os.name != "posix":
        raise FileTrustError("private files are read on POSIX only")
    real = os.path.realpath(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(real, flags)
    except OSError:
        raise FileTrustError("unreadable") from None
    try:
        problem = trust_problem(os.fstat(fd), getattr(os, "geteuid")())  # noqa: B009 - POSIX only
        if problem is not None:
            raise FileTrustError(problem)
        chunks: list[bytes] = []
        size = 0
        while size <= max_bytes:
            chunk = os.read(fd, max_bytes + 1 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    finally:
        os.close(fd)
    if size > max_bytes:
        raise FileTrustError("too_large")
    return b"".join(chunks)


def load_order_key(path: Path) -> OrderKey:
    """The capability key in the private file at ``path``; a trailing line break is dropped."""
    material = read_private_file(path, MAX_KEY_FILE_BYTES).rstrip(b"\r\n")
    try:
        return OrderKey(material)
    except ValueError:
        raise FileTrustError("bad_key") from None
