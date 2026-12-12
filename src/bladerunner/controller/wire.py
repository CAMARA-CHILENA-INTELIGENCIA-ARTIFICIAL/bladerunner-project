# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The messages on the local sockets of the controller pod (ADR-014 as amended on 2026-12-10).

Protocol version 1 (``PROTOCOL_VERSION``). One request and one answer per connection. Each
message is a 4-byte big-endian length and that many bytes of one JSON object in UTF-8, at most
``MAX_MESSAGE_BYTES`` (1 MiB), with no duplicate field.

* A request is ``{"v": 1, "type": <name>, "args": {...}}``.
* An answer is ``{"v": 1, "ok": true, "result": <JSON>}`` or ``{"v": 1, "ok": false,
  "error": <code>}``.

The codes are fixed: ``bad_version``, ``bad_request``, ``unknown_type``, ``too_large``,
``internal_error``, or the code a handler refuses with (``RequestRefused``). A frame over the cap
is answered ``too_large`` without reading its body, and the connection is then dropped; a frame
that is not a JSON object is answered ``bad_request``. A handler's exception text never reaches
the peer or the log. ``call`` gives every request a deadline over the whole exchange
(``DeadlineExceeded``): a peer that never answers, or trickles its answer, cannot stretch it.
Everything else that is not a well-formed message raises ``WireError``.
"""

from __future__ import annotations

import json
import logging
import re
import socket
import struct
import time
from collections.abc import Callable, Mapping
from typing import Any, Final

logger = logging.getLogger(__name__)

MAX_MESSAGE_BYTES: Final = 1024 * 1024
DEFAULT_DEADLINE_S: Final = 5.0
_HEADER: Final = struct.Struct(">I")
_CODE: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_TYPE: Final = re.compile(r"^[a-z][a-z0-9_.]{0,63}$")

Handler = Callable[[Mapping[str, object]], object]


PROTOCOL_VERSION: Final = 1


class WireError(Exception):
    """The peer closed early or sent something that is not a message."""


class DeadlineExceeded(WireError):
    """The request's deadline passed before its answer arrived."""


class FrameTooLarge(WireError):
    """The peer announced a message over the cap; its body was not read."""


class BadMessage(WireError):
    """A whole frame arrived, but it is not one JSON object."""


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


def _recv_exact(sock: socket.socket, size: int, deadline: float | None) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        if deadline is not None:
            left = deadline - time.monotonic()
            if left <= 0:
                raise DeadlineExceeded("the deadline passed")
            sock.settimeout(left)
        try:
            chunk = sock.recv(min(remaining, 65536))
        except TimeoutError:
            if deadline is not None:
                raise DeadlineExceeded("the deadline passed") from None
            raise
        if not chunk:
            raise WireError("the peer closed the connection")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_message(sock: socket.socket, *, deadline: float | None = None) -> dict[str, Any]:
    """Receive one message by ``deadline`` (``time.monotonic``); ``WireError`` for anything
    else: ``FrameTooLarge`` and ``BadMessage`` among them."""
    (size,) = _HEADER.unpack(_recv_exact(sock, _HEADER.size, deadline))
    if size > MAX_MESSAGE_BYTES:
        raise FrameTooLarge("the message is over the cap")
    try:
        body = _recv_exact(sock, size, deadline)
        value = json.loads(body.decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise BadMessage("the message is not JSON") from None
    if type(value) is not dict:
        raise BadMessage("the message is not a JSON object")
    return value


def _error(code: str) -> dict[str, object]:
    return {"v": PROTOCOL_VERSION, "ok": False, "error": code}


def _dispatch(request: dict[str, Any], handlers: Mapping[str, Handler]) -> dict[str, object]:
    version = request.get("v")
    if type(version) is not int or version != PROTOCOL_VERSION:
        return _error("bad_version")
    kind, args = request.get("type"), request.get("args")
    if set(request) != {"v", "type", "args"} or type(kind) is not str or type(args) is not dict:
        return _error("bad_request")
    if not _TYPE.fullmatch(kind):
        return _error("bad_request")
    handler = handlers.get(kind)
    if handler is None:
        return _error("unknown_type")
    try:
        result = handler(args)
    except RequestRefused as exc:
        return _error(exc.code)
    except Exception as exc:  # noqa: BLE001 - a failed handler is a code, never a crash or text
        logger.error("the %s handler failed: %s", kind, type(exc).__name__)
        return _error("internal_error")
    return {"v": PROTOCOL_VERSION, "ok": True, "result": result}


def answer(
    sock: socket.socket,
    handlers: Mapping[str, Handler],
    *,
    deadline: float | None = None,
    admit: Callable[[object], bool] | None = None,
) -> None:
    """Read one request from ``sock`` by ``deadline`` (``time.monotonic``) and send its answer.
    The deadline bounds the whole request, so a peer that trickles it cannot hold the
    connection longer (``DeadlineExceeded``). A frame over the cap is answered and then raised
    (``FrameTooLarge``): its body is never read. A request whose type ``admit`` refuses is
    answered ``busy`` and not dispatched."""
    try:
        request = recv_message(sock, deadline=deadline)
    except FrameTooLarge:
        send_message(sock, _error("too_large"))
        raise
    except BadMessage:
        send_message(sock, _error("bad_request"))
        return
    if admit is not None and not admit(request.get("type")):
        send_message(sock, _error("busy"))
        return
    reply = _dispatch(request, handlers)
    try:
        send_message(sock, reply)
    except WireError:
        send_message(sock, _error("too_large"))


def call(
    sock: socket.socket,
    op: str,
    args: Mapping[str, object] | None = None,
    *,
    deadline_s: float = DEFAULT_DEADLINE_S,
) -> object:
    """Send one request of type ``op`` and return its result within ``deadline_s`` seconds;
    ``RequestRefused`` with the peer's code, ``DeadlineExceeded`` past the deadline."""
    if not deadline_s > 0:
        raise ValueError("deadline_s must be positive")
    deadline = time.monotonic() + deadline_s
    sock.settimeout(deadline_s)
    try:
        send_message(sock, {"v": PROTOCOL_VERSION, "type": op, "args": dict(args or {})})
    except TimeoutError:
        raise DeadlineExceeded("the deadline passed") from None
    reply = recv_message(sock, deadline=deadline)
    if reply.get("v") != PROTOCOL_VERSION or type(reply.get("v")) is not int:
        raise RequestRefused("bad_version")
    ok = reply.get("ok")
    if ok is True and set(reply) == {"v", "ok", "result"}:
        return reply["result"]
    error = reply.get("error")
    if ok is False and set(reply) == {"v", "ok", "error"} and type(error) is str:
        raise RequestRefused(error)
    raise WireError("the answer is malformed")
