# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The granter: the receiving end of the engine's ``K_grant`` orders (ADR-014, D5; diseño §4).

It runs in its own Deployment (``bladerunner-granter``) with its own ServiceAccount, which may
``create``, ``delete``, ``get``, ``list`` and ``watch`` rolebindings in the huntable namespaces
and ``bind`` only the two session cluster roles; never ``escalate``, ``update`` or ``patch``
(``deploy/k8s/bladerunner-system``). It holds ``K_grant`` and acts on nothing but an order signed
with it. ``Granter.perform`` checks, for every envelope:

1. the MAC, the shape, the kind (``grant``), the action (``GRANT_ACTIONS``), the expiry and the
   single use of the nonce (``policy.capability.OrderVerifier``);
2. that the order's namespace is one of the huntable namespaces it was configured with;
3. that the target is a Pod: a session binding names its target pod (D11).

What it executes in this batch (C16, the deployment skeleton):

* ``revoke``: lists the rolebindings of the namespace with the session's label and deletes each
  one whose ``roleRef`` is a ``bladerunner-session-*`` cluster role, with its uid as a
  precondition;
* ``grant_observe``, ``grant_contain`` and ``regrant`` answer ``not_implemented``: the binding
  shape (subject, expiry annotation, target-pod annotation), the reaper loop and the extension
  are C17. An order carries no expiry today; C17 adds what the binding needs.

``make_server`` is the receiver: plain HTTP from the standard library, ``POST /v1/orders``,
inside the cluster behind a ``NetworkPolicy`` that admits the controller pod only. The MAC gives
the integrity. An outcome is a fixed code, never free text.
"""

from __future__ import annotations

import http.server
import json
import logging
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final, Protocol

from bladerunner.k8s.client import ApiError, KubeError
from bladerunner.policy.capability import (
    KIND_GRANT,
    MAX_ENVELOPE_BYTES,
    Order,
    OrderKey,
    OrderRefused,
    OrderVerifier,
)

logger = logging.getLogger(__name__)

GRANT_OBSERVE: Final = "grant_observe"
GRANT_CONTAIN: Final = "grant_contain"
REVOKE: Final = "revoke"
REGRANT: Final = "regrant"
GRANT_ACTIONS: Final = frozenset({GRANT_OBSERVE, GRANT_CONTAIN, REVOKE, REGRANT})
SESSION_LABEL: Final = "bladerunner.io/session"
SESSION_ROLE_PREFIX: Final = "bladerunner-session-"
ORDERS_PATH: Final = "/v1/orders"
RBAC_BASE: Final = "/apis/rbac.authorization.k8s.io/v1"

_DETAIL: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_LABEL: Final = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_NAME: Final = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_UID: Final = re.compile(r"^[0-9a-f-]{1,64}$")


@dataclass(frozen=True)
class GrantOutcome:
    """What the granter answers: ``detail`` is an identifier code, never free text."""

    ok: bool
    detail: str

    def __post_init__(self) -> None:
        if type(self.detail) is not str or not _DETAIL.fullmatch(self.detail):
            raise ValueError("detail must be an identifier code")


class BindingClient(Protocol):
    """What the granter needs of ``KubeClient``."""

    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]: ...

    def delete(
        self, path: str, *, uid: str | None = None, propagation: str | None = None
    ) -> dict[str, Any]: ...


class _Malformed(Exception):
    """The API's answer is not what a list of rolebindings looks like."""


class Granter:
    """Verifies each ``K_grant`` order and carries it out. See the module."""

    def __init__(
        self,
        client: BindingClient,
        key: OrderKey,
        *,
        namespaces: frozenset[str],
        clock: Callable[[], float] = time.time,
    ) -> None:
        if type(namespaces) is not frozenset or not namespaces:
            raise ValueError("namespaces must be a non-empty frozenset")
        if any(type(n) is not str or not _LABEL.fullmatch(n) for n in namespaces):
            raise ValueError("namespaces must be DNS labels")
        self._client = client
        self._namespaces = namespaces
        self._verifier = OrderVerifier(key, kind=KIND_GRANT, actions=GRANT_ACTIONS, clock=clock)

    def perform(self, envelope: bytes) -> GrantOutcome:
        """Verify ``envelope`` and carry out its order. Never raises for what it is sent."""
        try:
            order = self._verifier.verify(envelope)
        except OrderRefused as exc:
            return GrantOutcome(False, exc.reason)
        if order.target.namespace not in self._namespaces:
            return GrantOutcome(False, "namespace_not_huntable")
        if order.target.kind != "Pod":
            return GrantOutcome(False, "unsupported_target")
        if order.action != REVOKE:
            return GrantOutcome(False, "not_implemented")  # the binding shape is C17
        try:
            self._revoke(order)
        except _Malformed:
            return GrantOutcome(False, "malformed_answer")
        except ApiError as exc:
            return GrantOutcome(False, f"api_error_{exc.status}")
        except KubeError:
            return GrantOutcome(False, "api_unreachable")
        return GrantOutcome(True, "revoked")

    def _revoke(self, order: Order) -> None:
        collection = f"{RBAC_BASE}/namespaces/{order.target.namespace}/rolebindings"
        found = self._client.get(
            collection, {"labelSelector": f"{SESSION_LABEL}={order.session_id}"}
        )
        items = found.get("items")
        if type(items) is not list:
            raise _Malformed
        for item in items:
            name, uid, role = _binding_fields(item)
            if not role.startswith(SESSION_ROLE_PREFIX):
                logger.warning("%s: binding %s is not a session binding", order.session_id, name)
                continue
            self._client.delete(f"{collection}/{name}", uid=uid)


def _binding_fields(item: object) -> tuple[str, str, str]:
    """``(name, uid, roleRef.name)`` of one listed rolebinding, or ``_Malformed``."""
    if type(item) is not dict:
        raise _Malformed
    metadata, role_ref = item.get("metadata"), item.get("roleRef")
    if type(metadata) is not dict or type(role_ref) is not dict:
        raise _Malformed
    name, uid, role = metadata.get("name"), metadata.get("uid"), role_ref.get("name")
    if (
        type(name) is not str
        or not _NAME.fullmatch(name)
        or type(uid) is not str
        or not _UID.fullmatch(uid)
        or type(role) is not str
    ):
        raise _Malformed
    return name, uid, role


def make_server(granter: Granter, address: tuple[str, int]) -> http.server.ThreadingHTTPServer:
    """The HTTP receiver of ``granter`` on ``address``: ``POST /v1/orders``. Not started."""

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 10  # seconds a client may take to send its request

        def do_POST(self) -> None:
            if self.path != ORDERS_PATH:
                self._answer(404, None)
                return
            declared = self.headers.get("Content-Length")
            if declared is None or not declared.isdecimal():
                self._answer(411, None)
                return
            if int(declared) > MAX_ENVELOPE_BYTES:
                self._answer(413, None)
                return
            body = self.rfile.read(int(declared))
            outcome = granter.perform(body)
            self._answer(200, {"ok": outcome.ok, "detail": outcome.detail})

        def _answer(self, status: int, value: object) -> None:
            data = json.dumps(value).encode() if value is not None else b""
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: Any) -> None:
            pass  # nothing of a request reaches the log

    server = http.server.ThreadingHTTPServer(address, Handler)
    server.daemon_threads = True
    return server
