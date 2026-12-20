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
The answer must be ``{"ok": bool, "detail": <code>}``, with the action's ``notes`` (codes) if
any, in at most ``MAX_ANSWER_BYTES``. A
connection that cannot be made is known to come before the send (``NotSent``): it raises, and the
engine records ``actuator_error``. Once connected, the order may have reached the actuator
process and been applied: no answer within ``timeout_s``, a status other than 200 or an answer
that is not that shape is ``REMOTE_UNANSWERED``, a ``partial_`` code that the session records as
authorized (possibly applied), never ``apply_failed``.

The wait for an action is ``ACTION_WAIT_S``: longer than the actuator's deadline plus the timeout of
the last call it may have started, so an action that ends is heard of, and shorter than the life
of its order (``DEFAULT_ORDER_TTL_S``, less the second its expiry is rounded down by). ``suspend``
has a deadline, a wait (``SUSPEND_WAIT_S``) and an order life of its own, in the same relation
(``policy.capability.SUSPEND_DEADLINE_S``). It is the wait
for the answer; a connection is given ``CONNECT_TIMEOUT_S`` at most. The actuator client's timeout
runs for each wait on its socket, so an API server that trickles an answer can still outlast it.
"""

from __future__ import annotations

import http.client
import json
import logging
import re
from typing import Final
from urllib.parse import urlsplit

from bladerunner.policy.actuators import (
    ActionOrder,
    ActionResult,
    CapabilityRefused,
    GuardedActuator,
    valid_notes,
)
from bladerunner.policy.capability import (
    ACTION_DEADLINE_S,
    ACTUATOR_CLIENT_TIMEOUT_S,
    RELEASE_ACTION,
    SUSPEND_ACTION,
    SUSPEND_DEADLINE_S,
)
from bladerunner.policy.containment import Reading
from bladerunner.policy.isolation import IsolationChoice
from bladerunner.policy.models import ActionName, Rung

logger = logging.getLogger(__name__)

ORDERS_PATH: Final = "/v1/orders"
MAX_ANSWER_BYTES: Final = 4096
ACTION_WAIT_S: Final = ACTION_DEADLINE_S + ACTUATOR_CLIENT_TIMEOUT_S + 1.0
SUSPEND_WAIT_S: Final = SUSPEND_DEADLINE_S + ACTUATOR_CLIENT_TIMEOUT_S + 1.0
CONNECT_TIMEOUT_S: Final = 5.0
# The engine's cancel of an earlier order (``policy.engine.CancelSender``): each post gets
# ``CANCEL_TIMEOUT_S`` for its connection and as much for its answer, and ``cancel_unanswered``
# starts none after ``CANCEL_TIMEOUT_S``, so it returns within ``CANCEL_UNANSWERED_MAX_S``. The
# policy loader's floor of ``containing_s`` counts it (Lb9 review I2).
CANCEL_TIMEOUT_S: Final = 2.0
CANCEL_UNANSWERED_MAX_S: Final = 3 * CANCEL_TIMEOUT_S
# The order of a release never left: nothing was undone.
RELEASE_NOT_SENT: Final = "release_not_sent"
# The order was sent, or may have been, and no usable answer came: it may have been applied.
REMOTE_UNANSWERED: Final = "partial_remote_unanswered"
_DETAIL: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def action_wait_s(action: str) -> float:
    """How long the engine waits for the answer to ``action``."""
    return SUSPEND_WAIT_S if action in (SUSPEND_ACTION, RELEASE_ACTION) else ACTION_WAIT_S


class NotSent(ConnectionError):
    """The connection to the receiver could not be made: nothing was sent."""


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
    ok, detail, _ = post_action_envelope(host, port, envelope, timeout_s)
    return ok, detail


def post_action_envelope(
    host: str, port: int, envelope: bytes, timeout_s: float
) -> tuple[bool, str, tuple[str, ...]]:
    """``post_envelope`` for the actuator: its answer may also carry ``notes``, a list of at
    most ``MAX_NOTES`` distinct codes. Any other key, or notes of another shape, is malformed."""
    answer = _post(host, port, envelope, timeout_s)
    if (
        type(answer) is not dict
        or not set(answer) <= {"ok", "detail", "notes"}
        or type(answer.get("ok")) is not bool
        or type(answer.get("detail")) is not str
        or not _DETAIL.fullmatch(answer["detail"])
    ):
        raise ValueError("the receiver's answer is malformed")
    notes = answer.get("notes", [])
    if type(notes) is not list or not valid_notes(tuple(notes)):
        raise ValueError("the receiver's notes are malformed")
    return answer["ok"], answer["detail"], tuple(notes)


def post_grant_envelope(
    host: str, port: int, envelope: bytes, timeout_s: float
) -> tuple[bool, str, dict[str, object] | None, dict[str, object] | None, str | None]:
    """``post_envelope`` for the granter: its answer may also carry a contain grant's scope and
    the form of the isolation, and how CCHIA's rights went (``read_grant_answer``)."""
    return read_grant_answer(_post(host, port, envelope, timeout_s))


def post_token_envelope(
    host: str, port: int, envelope: bytes, timeout_s: float
) -> tuple[bool, str, str | None]:
    """``post_envelope`` for a ``cchia_token`` order: its answer also carries the sealed token
    (``read_token_answer``)."""
    return read_token_answer(_post(host, port, envelope, timeout_s))


def read_token_answer(answer: object) -> tuple[bool, str, str | None]:
    """``(ok, detail, sealed)`` of the granter's answer to a ``cchia_token`` order, or
    ``ValueError``. An ok, and only an ok, carries the sealed token (``policy.cchia_token``)."""
    if (
        type(answer) is not dict
        or type(answer.get("ok")) is not bool
        or set(answer) != {"ok", "detail"} | ({"sealed"} if answer["ok"] else set())
        or type(answer["detail"]) is not str
        or not _DETAIL.fullmatch(answer["detail"])
        or type(answer.get("sealed", "")) is not str
    ):
        raise ValueError("the receiver's answer is malformed")
    return answer["ok"], answer["detail"], answer.get("sealed")


def post_containment_envelope(
    host: str, port: int, envelope: bytes, timeout_s: float
) -> tuple[bool, str, Reading | None]:
    """``post_envelope`` for the granter's ``check_containment`` (``read_containment_answer``)."""
    return read_containment_answer(_post(host, port, envelope, timeout_s))


def read_containment_answer(answer: object) -> tuple[bool, str, Reading | None]:
    """``(ok, detail, reading)`` of the granter's answer to ``check_containment``, or
    ``ValueError``: an ok carries a whole reading, and anything else carries none."""
    if (
        type(answer) is not dict
        or type(answer.get("ok")) is not bool
        or set(answer) != {"ok", "detail"} | ({"containment"} if answer["ok"] else set())
        or type(answer["detail"]) is not str
        or not _DETAIL.fullmatch(answer["detail"])
    ):
        raise ValueError("the granter's answer is malformed")
    reading = Reading.read(answer["containment"]) if answer["ok"] else None
    return answer["ok"], answer["detail"], reading


_SCOPE_KEYS: Final = frozenset(
    {"pod", "replicaset", "deployment", "hpa", "isolation_policy", "gitops"}
)
FLUX_HELD: Final = "gitops_object_held"
_GITOPS: Final = frozenset({FLUX_HELD, "no_sign_of_flux"})  # k8s.gitops
_OBJECT_NAME: Final = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_OBJECT_UID: Final = re.compile(r"^[0-9a-f-]{1,64}$")
_ISOLATION: Final = re.compile(r"^br-hs-[0-9a-f]{16}-isolate$")


def _named(value: object, *, optional: bool) -> dict[str, str] | None:
    if value is None and optional:
        return None
    if (
        type(value) is not dict
        or set(value) != {"name", "uid"}
        or type(value["name"]) is not str
        or not _OBJECT_NAME.fullmatch(value["name"])
        or type(value["uid"]) is not str
        or not _OBJECT_UID.fullmatch(value["uid"])
    ):
        raise ValueError("a scope part is a name and a uid")
    return {"name": value["name"], "uid": value["uid"]}


def read_grant_answer(
    answer: object,
) -> tuple[bool, str, dict[str, object] | None, dict[str, object] | None, str | None]:
    """``(ok, detail, scope, isolation, cchia)`` of a granter's answer, or ``ValueError``. Only a grant
    that was made carries a scope (ADR-015 item 5): the target pod, its ReplicaSet, Deployment and
    HPA (each a name and a uid, or None), the session's isolation policy and whether an action would
    hold the Deployment and the HPA against Flux (ADR-016 item 8). Only an ok carries
    the form of the isolation (ADR-016 item 2): ``wide`` with the hash, or ``narrow`` with the
    reason (``policy.isolation.IsolationChoice``). ``cchia`` is the code of how CCHIA's own rights
    went (ADR-017 item 2), with an ok or without it."""
    if (
        type(answer) is not dict
        or not set(answer) <= {"ok", "detail", "scope", "isolation", "cchia"}
        or type(answer.get("ok")) is not bool
        or type(answer.get("detail")) is not str
        or not _DETAIL.fullmatch(answer["detail"])
    ):
        raise ValueError("the receiver's answer is malformed")
    cchia = answer.get("cchia")
    if "cchia" in answer and (type(cchia) is not str or not _DETAIL.fullmatch(cchia)):
        raise ValueError("the state of cchia's rights is malformed")
    isolation = None
    if "isolation" in answer:
        if answer["ok"] is not True:
            raise ValueError("the isolation form comes with an ok only")
        isolation = IsolationChoice.read(answer["isolation"]).answer()
    if "scope" not in answer:
        return answer["ok"], answer["detail"], None, isolation, cchia
    scope = answer["scope"]
    if answer["ok"] is not True or type(scope) is not dict or set(scope) != _SCOPE_KEYS:
        raise ValueError("the scope is malformed")
    policy = scope["isolation_policy"]
    if type(policy) is not str or not _ISOLATION.fullmatch(policy):
        raise ValueError("the scope's isolation policy is malformed")
    read: dict[str, object] = {"pod": _named(scope["pod"], optional=False)}
    for key in ("replicaset", "deployment", "hpa"):
        read[key] = _named(scope[key], optional=True)
    read["isolation_policy"] = policy
    flux = scope["gitops"]
    if (
        type(flux) is not dict
        or set(flux) != {key for key in ("deployment", "hpa") if read[key] is not None}
        or any(type(code) is not str or code not in _GITOPS for code in flux.values())
    ):
        raise ValueError("what the scope says of Flux is malformed")
    read["gitops"] = dict(flux)
    return True, answer["detail"], read, isolation, cchia


def _post(host: str, port: int, envelope: bytes, timeout_s: float) -> object:
    """The receiver's answer as JSON, or raises (see ``post_envelope``)."""
    connection = http.client.HTTPConnection(host, port, timeout=min(timeout_s, CONNECT_TIMEOUT_S))
    try:
        try:
            connection.connect()
        except OSError as exc:
            raise NotSent(type(exc).__name__) from exc
        connection.sock.settimeout(timeout_s)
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
    answer: object = json.loads(raw)
    return answer


class RemoteActuator(GuardedActuator):
    """Carries the engine's signed orders of one action to the actuator process at ``url``."""

    def __init__(
        self, action: ActionName, rung: Rung, url: str, *, timeout_s: float | None = None
    ) -> None:
        super().__init__(action, rung)
        self._host, self._port = parse_url(url)
        if timeout_s is None:
            timeout_s = action_wait_s(ActionName(action).value)
        if not timeout_s > 0:
            raise ValueError("timeout_s must be positive")
        self._timeout_s = timeout_s

    def _apply(self, order: ActionOrder) -> ActionResult:
        if order.signed is None:
            raise CapabilityRefused("no_signed_order")
        try:
            ok, detail, notes = post_action_envelope(
                self._host, self._port, order.signed, self._timeout_s
            )
        except NotSent:
            raise  # before the send: the engine records ``actuator_error``
        except Exception:  # noqa: BLE001 - sent, or may have been: possibly applied
            logger.error("%s: no usable answer from the actuator process", order.decision_id)
            return ActionResult(order.decision_id, self.action, False, REMOTE_UNANSWERED)
        return ActionResult(order.decision_id, self.action, ok, detail, notes)


class RemoteReleaser:
    """Carries the engine's signed releases to the actuator process at ``url`` (ADR-016 item 9).
    No ``GuardedActuator``: a release is no action of a rung, and what allows it is the signature
    the session checked, not a capability."""

    def __init__(self, url: str) -> None:
        self._host, self._port = parse_url(url)

    def release(self, signed: bytes) -> tuple[bool, str, tuple[str, ...]]:
        """``(ok, detail, notes)``: ``release_not_sent`` if the order never left, and
        ``REMOTE_UNANSWERED`` if it may have and no usable answer came."""
        try:
            return post_action_envelope(
                self._host, self._port, signed, action_wait_s(RELEASE_ACTION)
            )
        except NotSent:
            return False, RELEASE_NOT_SENT, ()
        except Exception:  # noqa: BLE001 - sent, or may have been: possibly undone
            logger.error("no usable answer from the actuator process to a release")
            return False, REMOTE_UNANSWERED, ()
