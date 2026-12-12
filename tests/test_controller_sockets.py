# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The local sockets of the controller pod (ADR-014, D5 and D9): controller and engine over a
Unix socket in an emptyDir, and the operator's CLI to the controller over a local Unix socket.

The framing and the server run on any stream socket, so they are tested here with socket pairs
and TCP on 127.0.0.1; the Unix socket itself (its mode and the peer's uid) is POSIX only and is
tested in the Linux container."""

from __future__ import annotations

import json
import os
import socket
import stat
import struct
import threading
import time
from collections.abc import Iterator, Mapping
from pathlib import Path

import pytest

from bladerunner.controller.server import (
    ControlServer,
    allow_uids,
    peer_uid,
    unix_client,
    unix_listener,
)
from bladerunner.controller.wire import (
    MAX_MESSAGE_BYTES,
    RequestRefused,
    WireError,
    answer,
    call,
    recv_message,
    send_message,
)

POSIX_SOCKETS = hasattr(socket, "AF_UNIX") and os.name == "posix"


def _pair() -> tuple[socket.socket, socket.socket]:
    left, right = socket.socketpair()
    left.settimeout(5)
    right.settimeout(5)
    return left, right


# --- framing ---------------------------------------------------------------------------------


def test_a_message_is_one_length_prefixed_json_object() -> None:
    left, right = _pair()
    with left, right:
        send_message(left, {"v": 1, "type": "ping", "args": {}})
        assert recv_message(right) == {"v": 1, "type": "ping", "args": {}}


@pytest.mark.parametrize(
    "raw",
    [
        struct.pack(">I", MAX_MESSAGE_BYTES + 1),
        struct.pack(">I", 2) + b"[]",
        struct.pack(">I", 3) + b"{x}",
        struct.pack(">I", 16) + b'{"a": 1, "a": 2}',
        struct.pack(">I", 10) + b"{}",  # closed before the body is complete
        b"\x00\x00",  # closed in the header
    ],
)
def test_a_bad_frame_is_refused(raw: bytes) -> None:
    left, right = _pair()
    with right:
        left.sendall(raw)
        left.close()
        with pytest.raises(WireError):
            recv_message(right)


def test_a_message_over_the_cap_is_not_sent() -> None:
    left, right = _pair()
    with left, right, pytest.raises(WireError):
        send_message(left, {"x": "y" * MAX_MESSAGE_BYTES})


def _served(handlers: Mapping[str, object], request: object) -> object:
    left, right = _pair()
    with left, right:
        left.sendall(_frame(request))
        answer(right, handlers)  # type: ignore[arg-type]
        return recv_message(left)


def _frame(value: object) -> bytes:
    data = json.dumps(value).encode()
    return struct.pack(">I", len(data)) + data


def test_answer_dispatches_to_the_handler_of_the_op() -> None:
    handlers = {"echo": lambda args: {"seen": args["x"]}}
    assert _served(handlers, {"v": 1, "type": "echo", "args": {"x": 1}}) == {
        "v": 1,
        "ok": True,
        "result": {"seen": 1},
    }


@pytest.mark.parametrize(
    ("request_", "error"),
    [
        ({"v": 1, "type": "nope", "args": {}}, "unknown_type"),
        ({"v": 1, "type": 3, "args": {}}, "bad_request"),
        ({"v": 1, "type": "echo", "args": []}, "bad_request"),
        ({"v": 1, "type": "echo", "args": {}, "extra": 1}, "bad_request"),
        ({"v": 1, "type": "refuse", "args": {}}, "not_now"),
        ({"v": 1, "type": "crash", "args": {}}, "internal_error"),
    ],
)
def test_answer_refuses_with_a_code(request_: object, error: str) -> None:
    def refuse(args: Mapping[str, object]) -> object:
        raise RequestRefused("not_now")

    def crash(args: Mapping[str, object]) -> object:
        raise RuntimeError("secret detail")

    handlers = {"echo": lambda args: args, "refuse": refuse, "crash": crash}
    assert _served(handlers, request_) == {"v": 1, "ok": False, "error": error}


def test_call_returns_the_result_or_raises_the_code() -> None:
    left, right = _pair()
    with left, right:
        thread = threading.Thread(target=answer, args=(right, {"ping": lambda args: "pong"}))
        thread.start()
        assert call(left, "ping") == "pong"
        thread.join(5)
    left, right = _pair()
    with left, right:
        thread = threading.Thread(target=answer, args=(right, {}))
        thread.start()
        with pytest.raises(RequestRefused) as refused:
            call(left, "ping", {"a": 1})
        assert refused.value.code == "unknown_type"
        thread.join(5)


def test_call_refuses_a_malformed_answer() -> None:
    left, right = _pair()
    with left, right:
        right.sendall(_frame({"v": 1, "ok": "yes"}))
        with pytest.raises(WireError):
            call(left, "ping")


# --- the server --------------------------------------------------------------------------------


@pytest.fixture
def tcp_server() -> Iterator[tuple[ControlServer, int, list[bool]]]:
    """A server on 127.0.0.1 whose authorizer the test sets."""
    allow = [True]
    listener = socket.create_server(("127.0.0.1", 0))
    server = ControlServer(
        listener, {"ping": lambda args: "pong"}, authorize=lambda conn: allow[0], timeout_s=2
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, listener.getsockname()[1], allow
    finally:
        server.close()
        thread.join(5)


def _ask(port: int) -> object:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
        return call(conn, "ping")


def test_the_server_answers_each_connection(
    tcp_server: tuple[ControlServer, int, list[bool]],
) -> None:
    _, port, _ = tcp_server
    assert _ask(port) == "pong"
    assert _ask(port) == "pong"


def test_the_server_closes_a_connection_it_does_not_authorize(
    tcp_server: tuple[ControlServer, int, list[bool]],
) -> None:
    _, port, allow = tcp_server
    allow[0] = False
    with pytest.raises((WireError, OSError)):
        _ask(port)


def test_the_server_bounds_its_connections() -> None:
    listener = socket.create_server(("127.0.0.1", 0))
    hold = threading.Event()

    def slow(args: Mapping[str, object]) -> object:
        hold.wait(5)
        return "late"

    server = ControlServer(listener, {"slow": slow}, authorize=lambda c: True, max_connections=1)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = listener.getsockname()[1]
    try:
        first = socket.create_connection(("127.0.0.1", port), timeout=5)
        send_message(first, {"v": 1, "type": "slow", "args": {}})
        for _ in range(200):  # until the first one is being served
            if server.active() == 1:
                break
            threading.Event().wait(0.01)
        with pytest.raises(RequestRefused, match="busy"):
            _ask(port)  # one at a time: the reserved slot answers only an abort
        hold.set()
        assert recv_message(first) == {"v": 1, "ok": True, "result": "late"}
        first.close()
    finally:
        server.close()
        thread.join(5)


def test_a_peer_without_credentials_is_not_authorized() -> None:
    left, right = _pair()
    with left, right:
        if not POSIX_SOCKETS:
            assert peer_uid(right) is None
        assert allow_uids(frozenset({-5}))(right) is False


def test_unix_sockets_are_posix_only(tmp_path: Path) -> None:
    if POSIX_SOCKETS:
        pytest.skip("POSIX: see the Linux tests")
    with pytest.raises(OSError):
        unix_listener(tmp_path / "x.sock", 0o600)
    with pytest.raises(OSError):
        unix_client(tmp_path / "x.sock", 1.0)


# --- POSIX only: run in the Linux container ---------------------------------------------------


@pytest.mark.skipif(not POSIX_SOCKETS, reason="Unix sockets: run in the Linux container")
def test_the_unix_socket_has_the_given_mode_and_knows_its_peer(tmp_path: Path) -> None:
    path = tmp_path / "run" / "control.sock"
    path.parent.mkdir()
    listener = unix_listener(path, 0o600)
    assert stat.S_ISSOCK(os.lstat(path).st_mode)
    assert stat.S_IMODE(os.lstat(path).st_mode) == 0o600
    server = ControlServer(
        listener,
        {"ping": lambda args: "pong"},
        authorize=allow_uids(frozenset({os.geteuid()})),
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with unix_client(path, 5.0) as conn:
            assert peer_uid(conn) == os.geteuid()
            assert call(conn, "ping") == "pong"
    finally:
        server.close()
        thread.join(5)


@pytest.mark.skipif(not POSIX_SOCKETS, reason="Unix sockets: run in the Linux container")
def test_the_unix_socket_group_mode_is_exact_and_the_umask_is_restored(tmp_path: Path) -> None:
    previous = os.umask(0o022)
    try:
        listener = unix_listener(tmp_path / "resolver.sock", 0o660)
        try:
            assert stat.S_IMODE(os.lstat(tmp_path / "resolver.sock").st_mode) == 0o660
        finally:
            listener.close()
        assert os.umask(0o022) == 0o022
    finally:
        os.umask(previous)


@pytest.mark.skipif(not POSIX_SOCKETS, reason="Unix sockets: run in the Linux container")
def test_another_uid_is_not_answered(tmp_path: Path) -> None:
    path = tmp_path / "engine.sock"
    server = ControlServer(
        unix_listener(path, 0o660),
        {"ping": lambda args: "pong"},
        authorize=allow_uids(frozenset({os.geteuid() + 1})),
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with unix_client(path, 5.0) as conn, pytest.raises((WireError, OSError)):
            call(conn, "ping")
    finally:
        server.close()
        thread.join(5)


@pytest.mark.skipif(not POSIX_SOCKETS, reason="Unix sockets: run in the Linux container")
def test_a_stale_socket_is_replaced_but_another_file_is_not(tmp_path: Path) -> None:
    path = tmp_path / "control.sock"
    unix_listener(path, 0o600).close()
    unix_listener(path, 0o600).close()  # the stale socket file is replaced
    regular = tmp_path / "regular"
    regular.write_text("x")
    with pytest.raises(FileExistsError):
        unix_listener(regular, 0o600)


# --- what the POSIX paths read, with stand-ins on any system ---------------------------------


class _Conn:
    def __init__(self, raw: bytes | None) -> None:
        self.raw = raw

    def getsockopt(self, level: int, option: int, size: int) -> bytes:
        if self.raw is None:
            raise OSError("not a Unix socket")
        return self.raw


def test_peer_uid_reads_the_credentials_of_the_peer(monkeypatch: pytest.MonkeyPatch) -> None:
    from bladerunner.controller import server as server_module

    monkeypatch.setattr(server_module.socket, "SO_PEERCRED", 17, raising=False)
    conn = _Conn(struct.pack("3i", 42, 10001, 10001))
    assert peer_uid(conn) == 10001  # type: ignore[arg-type]
    assert allow_uids(frozenset({10001}))(conn) is True  # type: ignore[arg-type]
    assert allow_uids(frozenset({10002}))(conn) is False  # type: ignore[arg-type]
    assert peer_uid(_Conn(None)) is None  # type: ignore[arg-type]


def test_the_server_checks_its_limits() -> None:
    listener = socket.create_server(("127.0.0.1", 0))
    with listener:
        with pytest.raises(ValueError):
            ControlServer(listener, {}, authorize=lambda c: True, timeout_s=0)
        with pytest.raises(ValueError):
            ControlServer(listener, {}, authorize=lambda c: True, max_connections=0)


def test_an_accept_failure_that_is_not_a_close_is_raised() -> None:
    class Broken:
        def settimeout(self, value: float) -> None:
            pass

        def accept(self) -> tuple[socket.socket, object]:
            raise OSError("broken")

        def close(self) -> None:
            pass

    server = ControlServer(Broken(), {}, authorize=lambda c: True)  # type: ignore[arg-type]
    with pytest.raises(OSError):
        server.serve_forever()


def test_a_peer_that_sends_nothing_is_dropped(
    tcp_server: tuple[ControlServer, int, list[bool]],
) -> None:
    server, port, _ = tcp_server
    socket.create_connection(("127.0.0.1", port), timeout=5).close()
    threading.Event().wait(0.5)  # longer than one accept poll
    for _ in range(300):
        if server.active() == 0:
            break
        threading.Event().wait(0.01)
    assert server.active() == 0
    assert _ask(port) == "pong"


def test_a_refusal_code_that_is_not_a_code_becomes_internal_error() -> None:
    assert RequestRefused("Free text!").code == "internal_error"


def test_the_server_bounds_the_whole_request_not_each_read() -> None:
    """A peer that trickles its frame, one byte inside each read's timeout, is dropped once the
    request's time is up (M3 of the c4a3 review)."""
    listener = socket.create_server(("127.0.0.1", 0))
    server = ControlServer(
        listener, {"ping": lambda args: "pong"}, authorize=lambda c: True, timeout_s=0.5
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = listener.getsockname()[1]
    dropped_after = None
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as peer:
            peer.sendall(struct.pack(">I", 64))
            start = time.monotonic()
            while time.monotonic() - start < 3.0:
                try:
                    peer.sendall(b" ")
                except OSError:
                    dropped_after = time.monotonic() - start
                    break
                if server.active() == 0:
                    dropped_after = time.monotonic() - start
                    break
                time.sleep(0.2)
    finally:
        server.close()
        thread.join(5)
    assert dropped_after is not None, "the trickling peer was served for 3 s"
    assert dropped_after < 1.5


def test_an_abort_has_slots_of_its_own() -> None:
    """With every general slot held by a slow command, ``session.abort`` is still answered on a
    reserved slot (``RESERVED_SLOTS``); anything else that lands there is answered ``busy``."""
    from bladerunner.controller.server import RESERVED_OPS, RESERVED_SLOTS

    assert RESERVED_OPS == frozenset({"session.abort"})
    assert RESERVED_SLOTS >= 1
    listener = socket.create_server(("127.0.0.1", 0))
    hold = threading.Event()

    def slow(args: Mapping[str, object]) -> object:
        hold.wait(10)
        return "late"

    def abort(args: Mapping[str, object]) -> object:
        return {"state": "closed"}

    server = ControlServer(
        listener,
        {"slow": slow, "session.abort": abort},
        authorize=lambda c: True,
        max_connections=2,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = listener.getsockname()[1]
    held: list[socket.socket] = []
    try:
        for _ in range(2):
            conn = socket.create_connection(("127.0.0.1", port), timeout=10)
            send_message(conn, {"v": 1, "type": "slow", "args": {}})
            held.append(conn)
        for _ in range(500):
            if server.active() == 2:
                break
            threading.Event().wait(0.01)
        started = time.monotonic()
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            assert call(conn, "session.abort", {}) == {"state": "closed"}
        assert time.monotonic() - started < 5
        with pytest.raises(RequestRefused, match="busy"):
            _ask(port)
        hold.set()
        for conn in held:
            assert recv_message(conn) == {"v": 1, "ok": True, "result": "late"}
    finally:
        hold.set()
        for conn in held:
            conn.close()
        server.close()
        thread.join(5)
