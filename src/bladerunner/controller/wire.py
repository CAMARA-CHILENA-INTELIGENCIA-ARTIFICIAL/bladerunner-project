# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The messages on the local sockets of the controller pod (ADR-014, D5 and D9).

One request and one answer per connection. Each message is a 4-byte big-endian length and that
many bytes of one JSON object in UTF-8, at most ``MAX_MESSAGE_BYTES``, with no duplicate field.

* A request is ``{"op": <name>, "args": {...}}``.
* An answer is ``{"ok": true, "result": <JSON>}`` or ``{"ok": false, "error": <code>}``.

The codes are fixed: ``bad_request``, ``unknown_op``, ``internal_error``, or the code a handler
refuses with (``RequestRefused``). A handler's exception text never reaches the peer or the log.
Anything that is not a well-formed message raises ``WireError``.
"""

from __future__ import annotations

import json
import logging
import re
import socket
import struct
from collections.abc import Callable, Mapping
from typing import Any, Final

logger = logging.getLogger(__name__)

MAX_MESSAGE_BYTES: Final = 64 * 1024
_HEADER: Final = struct.Struct(">I")
_CODE: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

Handler = Callable[[Mapping[str, object]], object]


PROTOCOL_VERSION: Final = 1


class WireError(Exception):
    """The peer closed early or sent something that is not a message."""


class DeadlineExceeded(WireError):
    """The request's deadline passed before its answer arrived."""


class RequestRefused(Exception):
    """A handler's refusal: ``code`` is what the peer gets."""

    def __init__(self, code: str) -> None:
        if type(code) is not str or not _CODE.fullmatch(code):
            code = "internal_error"
        super().__init__(code)
        self.code = code


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found: dict[str, Any] = {}
    for key, value in pairs:
        if key in found:
            raise ValueError("duplicate field")
        found[key] = value
    return found


def send_message(sock: socket.socket, value: Mapping[str, object]) -> None:
    """Send one message; ``WireError`` if it is over the cap."""
    data = json.dumps(value, separators=(",", ":")).encode()
    if len(data) > MAX_MESSAGE_BYTES:
        raise WireError("the message is over the cap")
    sock.sendall(_HEADER.pack(len(data)) + data)


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = sock.recv(min(remaining, 65536))
        if not chunk:
            raise WireError("the peer closed the connection")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_message(sock: socket.socket) -> dict[str, Any]:
    """Receive one message; ``WireError`` for anything else."""
    (size,) = _HEADER.unpack(_recv_exact(sock, _HEADER.size))
    if size > MAX_MESSAGE_BYTES:
        raise WireError("the message is over the cap")
    try:
        value = json.loads(_recv_exact(sock, size).decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeDecodeError, ValueError):
        raise WireError("the message is not JSON") from None
    if type(value) is not dict:
        raise WireError("the message is not a JSON object")
    return value


def _dispatch(request: dict[str, Any], handlers: Mapping[str, Handler]) -> dict[str, object]:
    op, args = request.get("op"), request.get("args")
    if set(request) != {"op", "args"} or type(op) is not str or type(args) is not dict:
        return {"ok": False, "error": "bad_request"}
    handler = handlers.get(op)
    if handler is None:
        return {"ok": False, "error": "unknown_op"}
    try:
        result = handler(args)
    except RequestRefused as exc:
        return {"ok": False, "error": exc.code}
    except Exception as exc:  # noqa: BLE001 - a failed handler is a code, never a crash or text
        logger.error("the %s handler failed: %s", op, type(exc).__name__)
        return {"ok": False, "error": "internal_error"}
    return {"ok": True, "result": result}


def answer(sock: socket.socket, handlers: Mapping[str, Handler]) -> None:
    """Read one request from ``sock`` and send its answer."""
    send_message(sock, _dispatch(recv_message(sock), handlers))


def call(
    sock: socket.socket,
    op: str,
    args: Mapping[str, object] | None = None,
    *,
    deadline_s: float = 5.0,
) -> object:
    """Send one request and return its result; ``RequestRefused`` with the peer's code."""
    send_message(sock, {"op": op, "args": dict(args or {})})
    reply = recv_message(sock)
    ok = reply.get("ok")
    if ok is True and set(reply) == {"ok", "result"}:
        return reply["result"]
    error = reply.get("error")
    if ok is False and set(reply) == {"ok", "error"} and type(error) is str:
        raise RequestRefused(error)
    raise WireError("the answer is malformed")
