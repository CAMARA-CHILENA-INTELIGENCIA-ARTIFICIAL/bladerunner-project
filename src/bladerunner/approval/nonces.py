# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Single-use nonces: one file per consumed nonce, created exclusively so that two racing
threads or processes cannot both win. The file is the record; nothing is ever deleted.

On POSIX the nonce directory is opened once per consumption (``O_DIRECTORY|O_NOFOLLOW``), checked
with ``fstat`` and the file is created relative to that descriptor (``dir_fd``), so a directory
swapped for a symbolic link after the check fails closed instead of sending the record elsewhere.
Windows has no ``dir_fd``: there the directory is checked (no link or junction) just before the
file is created by its path, and a short window remains between the two (see ``SECURITY.md``)."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path

from bladerunner.hunt.session import SESSION_ID

NONCE = re.compile(r"[0-9a-f]{32}")

_DIRNAME = ".approval-nonces"
_FLAGS = (
    os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
)
# Directories can be opened and fsynced only on POSIX.
_FSYNC_DIR = hasattr(os, "O_DIRECTORY")
# Files created relative to an opened directory: POSIX only.
_DIR_FD = os.open in os.supports_dir_fd and hasattr(os, "O_DIRECTORY")
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
# Windows marks symlinks and junctions with this attribute; lstat does not follow either.
_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)


def _fsync_dir(path: Path) -> None:
    dir_fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _record(fd: int, session_id: str) -> None:
    try:
        os.write(fd, session_id.encode("ascii"))
        os.fsync(fd)
    finally:
        os.close(fd)


class NonceStore:
    """Records consumed nonces under ``<root>/.approval-nonces/``.

    ``root`` is the evidence root (the parent of the ``hs-*`` session folders) and must exist.
    The nonce is not secret, so each file holds only the session id. A reparse point in the
    nonce directory fails closed, including a cloud placeholder such as a OneDrive folder.
    """

    def __init__(self, root: Path) -> None:
        self._dir = root / _DIRNAME

    def consume(self, session_id: str, nonce: str) -> bool:
        """Return True the first time a (session, nonce) pair is consumed, False after that.

        An invalid format raises ``ValueError`` before the disk is touched. Any other disk error
        (``OSError``) propagates and is never turned into True: the caller treats an exception as a
        rejection, so a failing disk cannot let a nonce be used twice.
        """
        if not SESSION_ID.fullmatch(session_id) or not NONCE.fullmatch(nonce):
            raise ValueError("invalid session id or nonce format")
        name = hashlib.sha256(f"{session_id}:{nonce}".encode("ascii")).hexdigest()
        self._ensure_dir()
        if _DIR_FD:
            return self._create_at(name, session_id)
        try:
            fd = os.open(self._dir / name, _FLAGS, 0o600)
        except FileExistsError:
            return False
        _record(fd, session_id)
        if _FSYNC_DIR:
            _fsync_dir(self._dir)
        return True

    def _create_at(self, name: str, session_id: str) -> bool:
        """Create ``name`` inside the directory as opened now, never through a link to it."""
        dir_fd = os.open(self._dir, _DIR_FLAGS)  # a symlink fails here (O_NOFOLLOW)
        try:
            if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
                raise NotADirectoryError("the nonce directory is not a plain directory")
            try:
                fd = os.open(name, _FLAGS, 0o600, dir_fd=dir_fd)
            except FileExistsError:
                return False
            _record(fd, session_id)
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        return True

    def _ensure_dir(self) -> None:
        """Create the directory if needed and refuse anything that is not a real directory.

        A symlink or junction would send the nonce files, and so the record of what was spent,
        somewhere this store does not own.
        """
        created = False
        try:
            self._dir.mkdir(parents=False)
            created = True
        except FileExistsError:
            pass
        except PermissionError:
            # Windows reports a concurrent mkdir of the same directory this way.
            if not self._dir.is_dir():
                raise
        info = os.lstat(self._dir)
        is_link = stat.S_ISLNK(info.st_mode) or bool(
            getattr(info, "st_file_attributes", 0) & _REPARSE_POINT
        )
        if is_link or not stat.S_ISDIR(info.st_mode):
            raise NotADirectoryError("the nonce directory is not a plain directory")
        if created and _FSYNC_DIR:
            _fsync_dir(self._dir.parent)  # make the new directory entry durable
