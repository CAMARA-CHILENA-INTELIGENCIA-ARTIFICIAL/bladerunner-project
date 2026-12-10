"""Skeleton (red)."""

from __future__ import annotations

import socket
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any


class ControlServer:
    def __init__(
        self, listener: socket.socket, handlers: Mapping[str, Any], **options: Any
    ) -> None:
        self._listener = listener

    def serve_forever(self) -> None:
        return None

    def active(self) -> int:
        return 0

    def close(self) -> None:
        self._listener.close()


def peer_uid(conn: socket.socket) -> int | None:
    return 0


def allow_uids(uids: frozenset[int]) -> Callable[[socket.socket], bool]:
    return lambda conn: True


def unix_listener(path: Path, mode: int) -> socket.socket:
    return socket.socket()


def unix_client(path: Path, timeout_s: float) -> socket.socket:
    return socket.socket()
