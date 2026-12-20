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
  once. When all are busy, a new connection takes the handler of the one that has been sending its
  request for longest, which is cut: peers that only hold connections (CCHIA's container, which has
  the engine's address and no key) hold back nobody. A request that is in is never cut, and one
  that was cut is never performed. ``reserved_handlers`` more (``RESERVED_HANDLERS``) take a
  request only when every other one is performing, and answer only an order whose action is
  ``reserved_action`` (503 otherwise): ``cancel`` in the actuator, ``revoke`` in the granter. Past
  every handler a connection is closed at once, never queued. A handler is free again before its
  answer is written, so a peer that has its answer can send its next order at once.

What a peer can still do is open connections faster than an order is read, and so cut some orders:
the engine's cancel is sent once and the actuator then stops at the order's own expiry (60 s at
most).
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
READ_DEADLINE_S: Final = 2  # seconds a peer has to send its whole request, of 16 KiB at most
MAX_HANDLERS: Final = 16
RESERVED_HANDLERS: Final = 2
_BACKLOG: Final = 128  # connections the kernel keeps until they are taken
_UNWINDING: Final = 64  # threads of cut connections that may still be ending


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


class _Slot:
    """One connection's handler: ``reserved`` or general; ``cut`` once another one took it."""

    def __init__(self, request: Any, reserved: bool) -> None:
        self.request, self.reserved = request, reserved
        self.held, self.cut = True, False


class OrderServer(http.server.ThreadingHTTPServer):
    """A ``ThreadingHTTPServer`` with a bounded number of handler threads. See the module."""

    daemon_threads = True
    request_queue_size = _BACKLOG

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
        self._lock = threading.Lock()  # of the three below
        self._free = {False: max_handlers, True: reserved_handlers}  # by ``reserved``
        self._reading: list[_Slot] = []  # whose request is not in yet, oldest first
        self._live = threading.BoundedSemaphore(max_handlers + reserved_handlers + _UNWINDING)
        self._mine = threading.local()
        super().__init__(address, handler)

    def _take(self, request: Any) -> tuple[_Slot | None, _Slot | None]:
        """A slot for ``request``, and the one that was cut to make room."""
        with self._lock:
            for reserved in (False, True):
                if self._free[reserved] > 0:
                    self._free[reserved] -= 1
                    slot, cut = _Slot(request, reserved), None
                    break
                cut = next((s for s in self._reading if s.reserved is reserved), None)
                if cut is not None:
                    self._reading.remove(cut)
                    cut.held, cut.cut = False, True
                    slot = _Slot(request, reserved)
                    break
            else:
                return None, None
            self._reading.append(slot)
            return slot, cut

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._live.acquire(blocking=False):
            self.shutdown_request(request)
            return
        slot, cut = self._take(request)
        if cut is not None:
            _hang_up(cut.request)
        if slot is None:
            self._live.release()
            self.shutdown_request(request)  # every handler is performing: closed, never queued
            return
        thread = threading.Thread(
            target=self._serve_in_slot,
            args=(slot, client_address),
            name="order-handler",
            daemon=True,
        )
        try:
            thread.start()
        except RuntimeError:
            self._release(slot)
            self._live.release()
            self.shutdown_request(request)

    def _serve_in_slot(self, slot: _Slot, client_address: Any) -> None:
        self._mine.slot = slot
        try:
            self.finish_request(slot.request, client_address)
        except Exception as exc:  # noqa: BLE001 - one request never stops the receiver
            if not slot.cut:  # a peer could fill the log with those that are
                logger.warning("an order request failed: %s", type(exc).__name__)
        finally:
            self._release(slot)
            self.shutdown_request(slot.request)
            self._live.release()

    def _release(self, slot: _Slot) -> None:
        with self._lock:
            if slot in self._reading:
                self._reading.remove(slot)
            if slot.held:
                slot.held = False
                self._free[slot.reserved] += 1

    def begin(self) -> bool:
        """For the handler, with its request in: whether it still has its slot, which nobody takes
        from here on. Without it the request is not performed: its peer was cut."""
        slot: _Slot = self._mine.slot
        with self._lock:
            if slot in self._reading:
                self._reading.remove(slot)
            return not slot.cut

    def release_slot(self) -> None:
        """For the handler: free its slot, once. Called before the answer is written, so a peer
        that has its answer never finds the slot still taken by its own finished request."""
        self._release(self._mine.slot)

    def in_reserved_slot(self) -> bool:
        """For the handler: whether its request took a reserved handler."""
        return bool(self._mine.slot.reserved)


def _hang_up(connection: Any) -> None:
    try:
        connection.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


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
            self._timer = threading.Timer(read_deadline_s, _hang_up, [self.connection])
            self._timer.daemon = True
            self._timer.start()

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
            receiver: OrderServer = self.server  # type: ignore[assignment]
            if not receiver.begin():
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
            containment = getattr(outcome, "containment", None)  # a reading (ADR-016 item 7)
            if containment is not None:
                answer["containment"] = dict(containment)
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
