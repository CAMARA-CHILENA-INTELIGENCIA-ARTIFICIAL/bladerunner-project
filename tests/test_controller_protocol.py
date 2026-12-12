# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Version 1 of the controller-engine socket protocol (ADR-014 as amended on 2026-12-10).

A message is a 4-byte big-endian length and one JSON object, at most ``MAX_MESSAGE_BYTES``.
Every request names the protocol version and a type, and has a deadline. A malformed, oversized,
unknown-type or wrong-version message is answered with a fixed code and never stops the server.
"""

from __future__ import annotations

import json
import socket
import struct
import threading
import time
from collections.abc import Iterator, Mapping

import pytest

from bladerunner.controller.server import ControlServer
from bladerunner.controller.wire import (
    MAX_MESSAGE_BYTES,
    PROTOCOL_VERSION,
    DeadlineExceeded,
    RequestRefused,
    answer,
    call,
    recv_message,
)


def _pair() -> tuple[socket.socket, socket.socket]:
    left, right = socket.socketpair()
    left.settimeout(5)
    right.settimeout(5)
    return left, right


def _frame(value: object) -> bytes:
    data = value if isinstance(value, bytes) else json.dumps(value).encode()
    return struct.pack(">I", len(data)) + data


def _served(handlers: Mapping[str, object], raw: bytes) -> object:
    left, right = _pair()
    with left, right:
        left.sendall(raw)
        try:
            answer(right, handlers)  # type: ignore[arg-type]
        except Exception:  # noqa: BLE001, S110 - only the answer the peer got counts here
            pass
        return recv_message(left)


def test_the_protocol_is_version_1_with_a_cap_of_one_mebibyte() -> None:
    assert PROTOCOL_VERSION == 1
    assert MAX_MESSAGE_BYTES == 1024 * 1024


def test_a_request_names_the_version_and_its_type() -> None:
    left, right = _pair()
    with left, right:
        seen: list[object] = []

        def peer() -> None:
            seen.append(recv_message(right))
            right.sendall(_frame({"v": 1, "ok": True, "result": "pong"}))

        thread = threading.Thread(target=peer)
        thread.start()
        assert call(left, "ping", {"a": 1}) == "pong"
        thread.join(5)
    assert seen == [{"v": 1, "type": "ping", "args": {"a": 1}}]


@pytest.mark.parametrize(
    ("raw", "error"),
    [
        (_frame({"type": "ping", "args": {}}), "bad_version"),
        (_frame({"v": 2, "type": "ping", "args": {}}), "bad_version"),
        (_frame({"v": True, "type": "ping", "args": {}}), "bad_version"),
        (_frame({"v": 1, "type": "nope", "args": {}}), "unknown_type"),
        (_frame({"v": 1, "type": "Ping!", "args": {}}), "bad_request"),
        (_frame(b"{not json"), "bad_request"),
        (_frame(b"[1, 2]"), "bad_request"),
        (struct.pack(">I", MAX_MESSAGE_BYTES + 1), "too_large"),
    ],
)
def test_a_bad_request_gets_a_fixed_code(raw: bytes, error: str) -> None:
    assert _served({"ping": lambda args: "pong"}, raw) == {"v": 1, "ok": False, "error": error}


def test_an_answer_over_the_cap_becomes_a_code() -> None:
    big = {"big": lambda args: "x" * MAX_MESSAGE_BYTES}
    raw = _frame({"v": 1, "type": "big", "args": {}})
    assert _served(big, raw) == {"v": 1, "ok": False, "error": "too_large"}


def test_an_answer_of_another_version_is_refused() -> None:
    left, right = _pair()
    with left, right:
        right.sendall(_frame({"v": 2, "ok": True, "result": "pong"}))
        with pytest.raises(RequestRefused) as refused:
            call(left, "ping")
        assert refused.value.code == "bad_version"


def test_a_peer_that_never_answers_misses_the_deadline() -> None:
    left, right = _pair()
    with left, right:
        started = time.monotonic()
        with pytest.raises(DeadlineExceeded):
            call(left, "ping", deadline_s=0.2)
        assert time.monotonic() - started < 1.0


def test_a_trickling_peer_cannot_stretch_the_deadline() -> None:
    left, right = _pair()
    stop = threading.Event()

    def trickle() -> None:
        right.sendall(struct.pack(">I", 1000))
        while not stop.wait(0.05):
            try:
                right.sendall(b" ")
            except OSError:
                return

    with left, right:
        thread = threading.Thread(target=trickle, daemon=True)
        thread.start()
        started = time.monotonic()
        with pytest.raises(DeadlineExceeded):
            call(left, "ping", deadline_s=0.3)
        assert time.monotonic() - started < 1.0
        stop.set()
        thread.join(5)


@pytest.fixture
def server() -> Iterator[int]:
    listener = socket.create_server(("127.0.0.1", 0))
    control = ControlServer(
        listener, {"ping": lambda args: "pong"}, authorize=lambda conn: True, timeout_s=1
    )
    thread = threading.Thread(target=control.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(listener.getsockname()[1])
    finally:
        control.close()
        thread.join(5)


def test_bad_messages_never_stop_the_server(server: int) -> None:
    garbage = [
        _frame(b"{not json"),
        struct.pack(">I", MAX_MESSAGE_BYTES + 1),
        _frame({"v": 1, "type": "nope", "args": {}}),
        _frame({"v": 9, "type": "ping", "args": {}}),
        b"\x00",
    ]
    for raw in garbage:
        with socket.create_connection(("127.0.0.1", server), timeout=5) as conn:
            conn.sendall(raw)
            conn.shutdown(socket.SHUT_WR)
            conn.recv(1024)
    with socket.create_connection(("127.0.0.1", server), timeout=5) as conn:
        assert call(conn, "ping") == "pong"
