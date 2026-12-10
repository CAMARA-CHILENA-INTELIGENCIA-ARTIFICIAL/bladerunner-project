# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The engine's client of the actuator process (ADR-014, D5).

``RemoteActuator`` is a ``GuardedActuator``: the engine gives it an order with a one-use
capability and a ``CancelToken``, and the sealed ``apply`` of the base spends the capability and
asks the token before the hook runs. Its hook sends nothing but the order the engine signed with
``K_act`` (``ActionOrder.signed``): without one it refuses (``CapabilityRefused``), and it never
holds a key, so it cannot make or change an order. The actuator process checks the MAC, the
expiry, the nonce and the target before any call to the cluster (``k8s.actuator``).

The transport is plain HTTP from the standard library to ``<url>/v1/orders``, inside the cluster
and behind a ``NetworkPolicy`` that admits the controller pod only; the MAC gives the integrity.
The answer must be ``{"ok": bool, "detail": <code>}`` in at most ``MAX_ANSWER_BYTES``; anything
else, or no answer within ``timeout_s``, raises, and the engine records ``actuator_error``.
"""

from __future__ import annotations

import http.client
import json
import re
from typing import Final
from urllib.parse import urlsplit

from bladerunner.policy.actuators import (
    ActionOrder,
    ActionResult,
    CapabilityRefused,
    GuardedActuator,
)
from bladerunner.policy.models import ActionName, Rung

ORDERS_PATH: Final = "/v1/orders"
MAX_ANSWER_BYTES: Final = 4096
_DETAIL: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def parse_url(url: str) -> tuple[str, int]:
    """``(host, port)`` of a plain ``http://host:port`` base URL, or ``ValueError``."""
    parts = urlsplit(url)
    if (
        parts.scheme != "http"
        or not parts.hostname
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
        or parts.username is not None
    ):
        raise ValueError("url must be http://host:port")
    return parts.hostname, parts.port or 80


def post_envelope(host: str, port: int, envelope: bytes, timeout_s: float) -> tuple[bool, str]:
    """POST a signed envelope to ``/v1/orders`` and return the receiver's ``(ok, detail)``.

    Raises for no answer within ``timeout_s``, a status other than 200, an answer over
    ``MAX_ANSWER_BYTES`` or one that is not ``{"ok": bool, "detail": <code>}``.
    """
    connection = http.client.HTTPConnection(host, port, timeout=timeout_s)
    try:
        connection.request(
            "POST", ORDERS_PATH, body=envelope, headers={"Content-Type": "application/json"}
        )
        response = connection.getresponse()
        status = response.status
        raw = response.read(MAX_ANSWER_BYTES + 1)
    finally:
        connection.close()
    if status != 200 or len(raw) > MAX_ANSWER_BYTES:
        raise ConnectionError(f"the receiver answered {status}")
    answer = json.loads(raw)
    if (
        type(answer) is not dict
        or type(answer.get("ok")) is not bool
        or type(answer.get("detail")) is not str
        or not _DETAIL.fullmatch(answer["detail"])
    ):
        raise ValueError("the receiver's answer is malformed")
    return answer["ok"], answer["detail"]


class RemoteActuator(GuardedActuator):
    """Carries the engine's signed orders of one action to the actuator process at ``url``."""

    def __init__(self, action: ActionName, rung: Rung, url: str, *, timeout_s: float = 5.0) -> None:
        super().__init__(action, rung)
        self._host, self._port = parse_url(url)
        if not timeout_s > 0:
            raise ValueError("timeout_s must be positive")
        self._timeout_s = timeout_s

    def _apply(self, order: ActionOrder) -> ActionResult:
        if order.signed is None:
            raise CapabilityRefused("no_signed_order")
        ok, detail = post_envelope(self._host, self._port, order.signed, self._timeout_s)
        return ActionResult(order.decision_id, self.action, ok, detail)
