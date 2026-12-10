"""Skeleton (red)."""

from __future__ import annotations

import socket
from collections.abc import Callable, Mapping
from typing import Any

MAX_MESSAGE_BYTES = 64 * 1024


class WireError(Exception):
    pass


class RequestRefused(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def send_message(sock: socket.socket, value: Mapping[str, object]) -> None:
    return None


def recv_message(sock: socket.socket) -> dict[str, Any]:
    return {}


def answer(sock: socket.socket, handlers: Mapping[str, Callable[..., object]]) -> None:
    return None


def call(sock: socket.socket, op: str, args: Mapping[str, object] | None = None) -> object:
    return None
