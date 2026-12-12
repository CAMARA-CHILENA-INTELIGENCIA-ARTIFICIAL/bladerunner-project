# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The local socket servers of the controller pod (ADR-014, D5 and D9).

* The **engine** serves a Unix socket in an ``emptyDir`` shared with the controller container;
  it answers only the controller's uid (``allow_uids``, from ``SO_PEERCRED``). The two
  containers run as different users and share no process namespace.
* The **controller** serves a Unix socket for the operator's CLI, reached with
  ``kubectl exec ... -c controller -- bladerunner-ctl <cmd>``; it answers only its own uid. The
  commands are in ``controller.ctl`` and ``controller.operator``.
* Each client checks the server's uid too before it sends anything (``checked_unix_client``):
  the engine on the controller's resolver socket, the controller on the engine socket.

``ControlServer`` runs on any listening stream socket: one request per connection
(``controller.wire``), a thread per connection, at most ``max_connections`` at a time, each with
a timeout over its whole request. ``RESERVED_SLOTS`` more are kept for an abort
(``RESERVED_OPS``), so that slow commands (a signed one may take 25-30 s) never keep it waiting: a
connection that finds the general slots full takes a reserved one, and is answered only if its
request is an abort (anything else gets ``busy``). Past those too, a connection is closed
unanswered. A connection the authorizer refuses is closed unanswered. ``unix_listener`` and
``unix_client`` are POSIX only, and the peer's uid is read on Linux only: elsewhere ``peer_uid``
is None, so ``allow_uids`` and ``checked_unix_client`` refuse.
"""

from __future__ import annotations

import logging
import os
import socket
import stat
import struct
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Final

from bladerunner.controller.wire import Handler, WireError, answer

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT_S: Final = 5.0
DEFAULT_MAX_CONNECTIONS: Final = 8
RESERVED_OPS: Final = frozenset({"session.abort"})
RESERVED_SLOTS: Final = 2
_ACCEPT_POLL_S: Final = 0.2
_CREDENTIALS: Final = struct.Struct("3i")  # struct ucred: pid, uid, gid


class ControlServer:
    """Answers each connection on ``listener`` with ``handlers``. See the module."""

    def __init__(
        self,
        listener: socket.socket,
        handlers: Mapping[str, Handler],
        *,
        authorize: Callable[[socket.socket], bool],
        timeout_s: float = DEFAULT_TIMEOUT_S,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
    ) -> None:
        if not timeout_s > 0 or type(max_connections) is not int or max_connections <= 0:
            raise ValueError("timeout_s and max_connections must be positive")
        self._listener = listener
        self._handlers = dict(handlers)
        self._authorize = authorize
        self._timeout_s = timeout_s
        self._slots = threading.BoundedSemaphore(max_connections)
        self._reserved = threading.BoundedSemaphore(RESERVED_SLOTS)
        self._max = max_connections
        self._lock = threading.Lock()
        self._active = 0
        self._closed = threading.Event()

    def active(self) -> int:
        """How many connections are being answered now."""
        with self._lock:
            return self._active

    def serve_forever(self) -> None:
        """Accept until ``close``."""
        self._listener.settimeout(_ACCEPT_POLL_S)
        while not self._closed.is_set():
            try:
                conn, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                if self._closed.is_set():
                    return
                raise
            if self._slots.acquire(blocking=False):
                slots = self._slots
            elif self._reserved.acquire(blocking=False):
                slots = self._reserved  # answered only if it is an abort
            else:
                conn.close()  # too many at once: unanswered
                continue
            with self._lock:
                self._active += 1
            threading.Thread(target=self._serve, args=(conn, slots), daemon=True).start()

    def _serve(self, conn: socket.socket, slots: threading.BoundedSemaphore) -> None:
        admit = None if slots is self._slots else _is_reserved
        try:
            with conn:
                deadline = time.monotonic() + self._timeout_s  # the whole request, not a read
                conn.settimeout(self._timeout_s)
                if not self._authorize(conn):
                    return
                answer(conn, self._handlers, deadline=deadline, admit=admit)
        except (WireError, OSError) as exc:
            logger.warning("a local connection failed: %s", type(exc).__name__)
        finally:
            with self._lock:
                self._active -= 1
            slots.release()

    def close(self) -> None:
        """Stop accepting; connections in progress end within their timeout."""
        self._closed.set()
        self._listener.close()


def _is_reserved(kind: object) -> bool:
    return type(kind) is str and kind in RESERVED_OPS


def peer_uid(conn: socket.socket) -> int | None:
    """The uid of the process at the other end of a Unix socket (Linux), else None."""
    option = getattr(socket, "SO_PEERCRED", None)
    if option is None:
        return None
    try:
        raw = conn.getsockopt(socket.SOL_SOCKET, option, _CREDENTIALS.size)
    except OSError:
        return None
    _, uid, _ = _CREDENTIALS.unpack(raw)
    return int(uid)


def allow_uids(uids: frozenset[int]) -> Callable[[socket.socket], bool]:
    """An authorizer that admits only a peer whose uid is in ``uids``."""

    def authorize(conn: socket.socket) -> bool:
        uid = peer_uid(conn)
        return uid is not None and uid in uids

    return authorize


def _unix_family() -> int:
    family = getattr(socket, "AF_UNIX", None)
    if family is None or os.name != "posix":
        raise OSError("Unix sockets are POSIX only")
    return int(family)


def unix_listener(path: Path, mode: int) -> socket.socket:
    """A Unix socket listening at ``path`` with permissions ``mode``. A stale socket file there
    is replaced; any other file is not (``FileExistsError``)."""
    family = _unix_family()
    try:
        existing = os.lstat(path)
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISSOCK(existing.st_mode):
            raise FileExistsError(f"{path} exists and is not a socket")
        os.unlink(path)
    listener = socket.socket(family, socket.SOCK_STREAM)
    # bind creates the socket with 0o777 & ~umask: exactly ``mode``, never wider, no chmod
    previous = os.umask(0o777 & ~mode)
    try:
        listener.bind(str(path))
    except OSError:
        listener.close()
        raise
    finally:
        os.umask(previous)
    listener.listen(DEFAULT_MAX_CONNECTIONS + RESERVED_SLOTS)
    return listener


def unix_client(path: Path, timeout_s: float) -> socket.socket:
    """A connection to the Unix socket at ``path``."""
    conn = socket.socket(_unix_family(), socket.SOCK_STREAM)
    conn.settimeout(timeout_s)
    try:
        conn.connect(str(path))
    except OSError:
        conn.close()
        raise
    return conn


def checked_unix_client(path: Path, uid: int, timeout_s: float) -> socket.socket:
    """A connection to the Unix socket at ``path`` whose server runs as ``uid``
    (``SO_PEERCRED``), checked before anything is sent; ``ConnectionRefusedError`` otherwise."""
    conn = unix_client(path, timeout_s)
    if peer_uid(conn) != uid:
        conn.close()
        raise ConnectionRefusedError(f"the server of {path.name} does not run as uid {uid}")
    return conn
