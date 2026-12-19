# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The HTTP receiver of the granter's and the actuator's orders: ``POST /v1/orders``.

Plain HTTP from the standard library, inside the cluster behind a ``NetworkPolicy`` that admits
the controller pod only. The MAC of each order gives the integrity; the orders are not secret, and
the one answer that is (the granter's ``cchia_token``) is sealed before it gets here.
Every peer is hostile (the controller container is assumed compromisable), so the receiver
bounds what one can hold:

* **the whole request**, not each read: a connection that has not sent its headers and its
  body within ``read_deadline_s`` (``READ_DEADLINE_S``) is cut, however it trickles them;
* **the handler threads**: at most ``max_handlers`` (``MAX_HANDLERS``) requests are served at
  once. ``reserved_handlers`` more (``RESERVED_HANDLERS``) take a request only when every other
  one is busy, and answer only an order whose action is ``reserved_action`` (503 otherwise),
  with ``RESERVED_READ_DEADLINE_S``. The actuator reserves them for ``cancel`` and the
  granter for ``revoke``, so either is served while peers hold the general handlers only. A
  connection takes a handler before its action is known, so peers that also hold the reserved
  ones still hold it back. Past every handler a connection is closed at once, never queued. A handler is free again before its answer is written, so a peer that
  has its answer can send its next order at once.

What a peer that keeps every handler busy can still do is delay an order: the engine's cancel is
sent once and the actuator then stops at the order's own expiry (60 s at most).
"""

from __future__ import annotations

import http.server
import json
import logging
import socket
import threading
from typing import Any, Final, Protocol

from bladerunner.policy.capability import MAX_ENVELOPE_BYTES

logger = logging.getLogger(__name__)

ORDERS_PATH: Final = "/v1/orders"
READ_DEADLINE_S: Final = 10  # seconds a peer has to send its whole request
RESERVED_READ_DEADLINE_S: Final = 2.0
MAX_HANDLERS: Final = 16
RESERVED_HANDLERS: Final = 2


class _Outcome(Protocol):
    @property
    def ok(self) -> bool: ...

    @property
    def detail(self) -> str: ...


class Performer(Protocol):
    """The receiving end of the orders: the granter or the actuator."""

    def perform(self, envelope: bytes) -> _Outcome: ...


def _names_action(body: bytes, action: str) -> bool:
    """Whether the envelope's order names ``action``. Unverified: ``perform`` verifies it."""
    try:
        data = json.loads(body)
        return (
            type(data) is dict
            and type(data.get("order")) is dict
            and (data["order"].get("action") == action)
        )
    except (ValueError, RecursionError):
        return False


class OrderServer(http.server.ThreadingHTTPServer):
    """A ``ThreadingHTTPServer`` with a bounded number of handler threads. See the module."""

    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        handler: type[http.server.BaseHTTPRequestHandler],
        *,
        max_handlers: int,
        reserved_handlers: int,
    ) -> None:
        if type(max_handlers) is not int or max_handlers <= 0:
            raise ValueError("max_handlers must be a positive integer")
        if type(reserved_handlers) is not int or reserved_handlers < 0:
            raise ValueError("reserved_handlers must be a non-negative integer")
        self._general = threading.BoundedSemaphore(max_handlers)
        self._reserved = threading.BoundedSemaphore(reserved_handlers or 1)
        self._has_reserved = reserved_handlers > 0
        self._slot = threading.local()
        super().__init__(address, handler)

    def process_request(self, request: Any, client_address: Any) -> None:
        if self._general.acquire(blocking=False):
            reserved = False
        elif self._has_reserved and self._reserved.acquire(blocking=False):
            reserved = True
        else:
            self.shutdown_request(request)  # every handler is busy: closed, never queued
            return
        thread = threading.Thread(
            target=self._serve_in_slot,
            args=(request, client_address, reserved),
            name="order-handler",
            daemon=True,
        )
        try:
            thread.start()
        except RuntimeError:
            (self._reserved if reserved else self._general).release()
            self.shutdown_request(request)

    def _serve_in_slot(self, request: Any, client_address: Any, reserved: bool) -> None:
        self._slot.reserved = reserved
        self._slot.held = self._reserved if reserved else self._general
        try:
            self.finish_request(request, client_address)
        except Exception as exc:  # noqa: BLE001 - one request never stops the receiver
            logger.warning("an order request failed: %s", type(exc).__name__)
        finally:
            self.release_slot()
            self.shutdown_request(request)

    def release_slot(self) -> None:
        """For the handler: free its slot, once. Called before the answer is written, so a peer
        that has its answer never finds the slot still taken by its own finished request."""
        held = getattr(self._slot, "held", None)
        if held is not None:
            self._slot.held = None
            held.release()

    def in_reserved_slot(self) -> bool:
        """For the handler: whether its request took a reserved handler."""
        return bool(getattr(self._slot, "reserved", False))


def make_order_server(
    performer: Performer,
    address: tuple[str, int],
    *,
    read_deadline_s: float = READ_DEADLINE_S,
    max_handlers: int = MAX_HANDLERS,
    reserved_handlers: int = 0,
    reserved_action: str | None = None,
) -> OrderServer:
    """The receiver of ``performer`` on ``address``. Not started. See the module."""
    if not read_deadline_s > 0:
        raise ValueError("read_deadline_s must be positive")
    if reserved_handlers and reserved_action is None:
        raise ValueError("reserved handlers answer one action, which must be named")

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = read_deadline_s  # each read; the timer below bounds the whole request

        def setup(self) -> None:
            super().setup()
            server: OrderServer = self.server  # type: ignore[assignment]
            self._reserved = server.in_reserved_slot()
            deadline = (
                min(read_deadline_s, RESERVED_READ_DEADLINE_S)
                if self._reserved
                else read_deadline_s
            )
            self._timer = threading.Timer(deadline, self._cut)
            self._timer.daemon = True
            self._timer.start()

        def _cut(self) -> None:
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        def finish(self) -> None:
            self._timer.cancel()
            try:
                super().finish()
            except OSError:
                pass

        def do_POST(self) -> None:
            if self.path != ORDERS_PATH:
                self._answer(404, None)
                return
            declared = self.headers.get("Content-Length")
            if declared is None or not declared.isdecimal():
                self._answer(411, None)
                return
            length = int(declared)
            if length > MAX_ENVELOPE_BYTES:
                self._answer(413, None)
                return
            body = self.rfile.read(length)
            if len(body) != length:  # cut at its deadline, or the peer left
                self.close_connection = True
                return
            self._timer.cancel()  # the request is in: what follows is bounded by the API calls
            if self._reserved and not _names_action(body, reserved_action or ""):
                self._answer(503, None)
                return
            outcome = performer.perform(body)
            answer: dict[str, object] = {"ok": outcome.ok, "detail": outcome.detail}
            scope = getattr(outcome, "scope", None)  # a contain grant's (ADR-015 item 5)
            if scope is not None:
                answer["scope"] = dict(scope)
            isolation = getattr(outcome, "isolation", None)  # its form (ADR-016 item 2)
            if isolation is not None:
                answer["isolation"] = dict(isolation)
            cchia = getattr(outcome, "cchia", None)  # how CCHIA's own rights went (ADR-017 item 2)
            if cchia is not None:
                answer["cchia"] = cchia
            sealed = getattr(outcome, "sealed", None)  # CCHIA's token, encrypted (ADR-017 item 1)
            if sealed is not None:
                answer["sealed"] = sealed
            notes = getattr(outcome, "notes", ())  # an action's (k8s.actuator.Outcome)
            if notes:
                answer["notes"] = list(notes)
            self._answer(200, answer)

        def _answer(self, status: int, value: object) -> None:
            data = json.dumps(value).encode() if value is not None else b""
            server: OrderServer = self.server  # type: ignore[assignment]
            server.release_slot()  # the request is done: only this short write and the close remain
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: Any) -> None:
            pass  # nothing of a request reaches the log

    return OrderServer(
        address, Handler, max_handlers=max_handlers, reserved_handlers=reserved_handlers
    )
