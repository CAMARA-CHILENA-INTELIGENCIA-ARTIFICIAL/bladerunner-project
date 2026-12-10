# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The Kubernetes actuator: the receiving end of the engine's orders (ADR-014, D5 and D7).

It runs in its own Deployment (``bladerunner-actuator``) with its own ServiceAccount, which holds
nothing at rest and, during a contain session, what the session's ``RoleBinding`` grants. It
holds ``K_act`` and acts on nothing but an order signed with it. ``KubernetesActuator.perform``,
which a subclass cannot redefine, runs these steps for every envelope:

1. the ``OrderVerifier`` checks the MAC, the shape, the kind (``act``), the action, the expiry
   and the single use of the nonce (``policy.capability``);
2. a ``cancel`` order marks its decision canceled: a later order of that decision does nothing,
   and a hook still running makes no further call. The answer says whether a call had started
   (``canceled_late``) or not (``canceled_clean``);
3. a decision stays bound to the first target (with its uid) an order named for it: an order of
   that decision for another object or uid is refused (``target_mismatch``);
4. the target's kind must be one the resolver knows (``k8s.resolver.KINDS``);
5. the hook ``_run`` of the subclass gets the order and a ``Mutations``, the only path it has to
   the cluster. ``Mutations`` acts on the order's target only, reads the cancel table right
   before each call, starts every JSON patch with ``{"op": "test", "path": "/metadata/uid"}``
   and sends every DELETE with ``preconditions.uid``, so a pod recreated under the same name is
   never touched (409 or 422).

An outcome is a fixed code. A canceled decision is ``canceled`` only if none of its calls had
started; once one had, it is ``canceled_partial``, whatever the hook returned or swallowed: the
evidence can never say ``canceled`` for something that was applied.

``QuarantineLabelActuator`` is the only action in M1-C: the test label
``bladerunner.io/quarantine`` on a pod. It is on no rung of the ladder and nothing in the
engine sends it; only an order signed with ``K_act`` reaches it (diseño §12). The rung 1-2
actuators are TASK-016.

``make_server`` is the receiver: plain HTTP from the standard library, ``POST /v1/orders`` with
the envelope as the body, inside the cluster behind a ``NetworkPolicy`` that admits the
controller pod only. The MAC gives the integrity; the orders are not secret.

Python is not a sandbox: the sealed methods and the private client stop a subclass that was
written carelessly, not hostile code loaded into this process.
"""

from __future__ import annotations

import http.server
import json
import logging
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, ClassVar, Final, Protocol

from bladerunner.k8s.client import ApiError, Conflict, KubeError, Unprocessable
from bladerunner.k8s.resolver import KINDS, object_path
from bladerunner.policy.capability import (
    KIND_ACT,
    MAX_ENVELOPE_BYTES,
    Order,
    OrderKey,
    OrderRefused,
    OrderTarget,
    OrderVerifier,
)

logger = logging.getLogger(__name__)

QUARANTINE_ACTION: Final = "quarantine_label_test"
QUARANTINE_LABEL: Final = "bladerunner.io/quarantine"
CANCEL_ACTION: Final = "cancel"
MAX_DECISIONS: Final = 4096
# How long a decision is remembered (its target and whether it was canceled), in seconds.
DECISION_RETENTION_S: Final = 600
ORDERS_PATH: Final = "/v1/orders"

_DETAIL: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_PATCH_OPS: Final = frozenset({"add", "remove", "replace", "test"})
_SEALED: Final = frozenset({"__init__", "perform", "_perform"})


@dataclass(frozen=True)
class Outcome:
    """What the actuator answers: ``detail`` is an identifier code, never free text."""

    ok: bool
    detail: str

    def __post_init__(self) -> None:
        if type(self.detail) is not str or not _DETAIL.fullmatch(self.detail):
            raise ValueError("detail must be an identifier code")


class MutatingClient(Protocol):
    """What the actuator needs of ``KubeClient``."""

    def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]: ...

    def merge_patch(self, path: str, obj: Mapping[str, object]) -> dict[str, Any]: ...

    def delete(
        self, path: str, *, uid: str | None = None, propagation: str | None = None
    ) -> dict[str, Any]: ...


class ActionRefused(Exception):
    """Raised by a hook that refuses its order: the outcome is ``detail``, not ok."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class _Canceled(Exception):
    """The decision was canceled before a call: the call is not made."""


@dataclass
class _Decision:
    target: OrderTarget
    until: float  # on the receiver's clock, the one the orders' expiry is read on
    canceled: bool = False
    started: bool = False
    refused: bool = field(default=False)  # a call was refused after the cancel


class Mutations:
    """The only way a hook changes the cluster: on the order's target, with its uid."""

    __slots__ = ("_client", "_path", "_proceed", "_uid")

    def __init__(self, client: MutatingClient, target: OrderTarget, proceed: Callable[[], None]):
        self._client = client
        self._path = object_path(target.kind, target.namespace, target.name)
        self._uid = target.uid
        self._proceed = proceed

    def patch(self, ops: list[dict[str, object]]) -> dict[str, Any]:
        """A JSON patch of the target, after a test of its uid."""
        if type(ops) is not list or not ops:
            raise ValueError("ops must be a non-empty list")
        for op in ops:
            if (
                type(op) is not dict
                or op.get("op") not in _PATCH_OPS
                or type(op.get("path")) is not str
            ):
                raise ValueError("each op must be an add, remove, replace or test with a path")
        self._proceed()  # right before the call
        body: list[dict[str, object]] = [
            {"op": "test", "path": "/metadata/uid", "value": self._uid},
            *ops,
        ]
        return self._client.patch(self._path, body)

    def merge_labels(self, labels: Mapping[str, str]) -> dict[str, Any]:
        """A JSON merge patch of the target that sets ``labels`` and carries its uid, which the
        API server treats as a precondition (a recreated object is not changed). A merge patch
        never drops the labels it does not name."""
        if type(labels) is not dict or not labels:
            raise ValueError("labels must be a non-empty dict")
        self._proceed()  # right before the call
        body = {"metadata": {"uid": self._uid, "labels": dict(labels)}}
        return self._client.merge_patch(self._path, body)

    def delete(self, *, propagation: str | None = None) -> dict[str, Any]:
        """Delete the target, on the condition that its uid is the order's."""
        self._proceed()  # right before the call
        return self._client.delete(self._path, uid=self._uid, propagation=propagation)


class KubernetesActuator:
    """Base of the actuators that run in the actuator Deployment. See the module.

    A subclass names its ``actions`` and implements ``_run``; it cannot redefine ``__init__``,
    ``perform`` or ``_perform`` (``TypeError`` when the class is created).
    """

    actions: ClassVar[frozenset[str]] = frozenset()

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        redefined = _SEALED & set(vars(cls))
        if redefined:
            raise TypeError(f"{cls.__name__} redefines sealed {sorted(redefined)}")

    def __init__(
        self, client: MutatingClient, key: OrderKey, *, clock: Callable[[], float] = time.time
    ) -> None:
        actions = type(self).actions
        if type(actions) is not frozenset or not actions or CANCEL_ACTION in actions:
            raise ValueError("an actuator names the actions it executes, never cancel")
        self.__client = client
        self.__verifier = OrderVerifier(
            key, kind=KIND_ACT, actions=actions | {CANCEL_ACTION}, clock=clock
        )
        self.__clock = clock
        self.__lock = threading.Lock()
        self.__decisions: dict[str, _Decision] = {}
        self._max_decisions = MAX_DECISIONS

    def perform(self, envelope: bytes) -> Outcome:
        """Verify ``envelope`` and carry out its order. Never raises for what it is sent."""
        try:
            order = self.__verifier.verify(envelope)
        except OrderRefused as exc:
            return Outcome(False, exc.reason)
        return self._perform(order)

    def _perform(self, order: Order) -> Outcome:
        decision_id = str(order.decision_id)  # an act order always names one (Order checks it)
        with self.__lock:
            now = self.__clock()
            for stale in [d for d, state in self.__decisions.items() if not now < state.until]:
                del self.__decisions[stale]
            state = self.__decisions.get(decision_id)
            if state is None:
                if len(self.__decisions) >= self._max_decisions:
                    return Outcome(False, "busy")
                state = _Decision(order.target, now + DECISION_RETENTION_S)
                self.__decisions[decision_id] = state
            if order.action == CANCEL_ACTION:
                state.canceled = True
                return Outcome(True, "canceled_late" if state.started else "canceled_clean")
            if state.target != order.target:
                return Outcome(False, "target_mismatch")
            if state.canceled:
                return Outcome(False, "canceled")
        if order.target.kind not in KINDS:
            return Outcome(False, "unsupported_target")

        def proceed() -> None:
            with self.__lock:
                if state.canceled:
                    state.refused = True
                    raise _Canceled
                state.started = True

        outcome = self.__run(order, Mutations(self.__client, order.target, proceed))
        with self.__lock:
            if state.refused:  # whatever the hook returned or swallowed
                return Outcome(False, "canceled_partial" if state.started else "canceled")
        return outcome

    def __run(self, order: Order, mutations: Mutations) -> Outcome:
        try:
            detail = self._run(order, mutations)
        except _Canceled:
            return Outcome(False, "canceled")  # corrected by the caller if a call had started
        except ActionRefused as exc:
            return Outcome(False, exc.detail)
        except (Conflict, Unprocessable) as exc:
            return Outcome(False, f"precondition_failed_{exc.status}")
        except ApiError as exc:
            return Outcome(False, f"api_error_{exc.status}")
        except KubeError:
            return Outcome(False, "api_unreachable")
        except Exception as exc:  # noqa: BLE001 - any failure is a failed action, never a crash
            logger.error("%s: the actuator failed: %s", order.decision_id, type(exc).__name__)
            return Outcome(False, "actuator_error")
        if type(detail) is not str or not _DETAIL.fullmatch(detail):
            return Outcome(False, "actuator_bad_result")
        return Outcome(True, detail)

    def _run(self, order: Order, mutations: Mutations) -> str:
        """The action: return a detail code. Change the cluster through ``mutations`` only."""
        raise NotImplementedError


class QuarantineLabelActuator(KubernetesActuator):
    """The M1-C test action: label a pod ``bladerunner.io/quarantine=<session>``, uid-tested.

    On no rung of the ladder; only an order signed with ``K_act`` reaches it.

    A pod with no labels map answers 422 to ``add /metadata/labels/<key>`` (JSON patch cannot
    add under a missing member), the same code as a failed uid test. So a 422 is followed by one
    JSON merge patch ``{"metadata": {"uid": <uid>, "labels": {<label>: <session>}}}``: the API
    server treats the uid as a precondition, so a recreated pod is not changed (409, the outcome
    ``precondition_failed_409``), and a merge never drops a label it does not name, so labels
    added between the two calls are kept (M2 of the c4a1 review). The cancel table is read
    before each of the two calls. The integration test against kind (batch c4a2) records the
    codes the API answers.
    """

    actions = frozenset({QUARANTINE_ACTION})

    def _run(self, order: Order, mutations: Mutations) -> str:
        if order.target.kind != "Pod":
            raise ActionRefused("unsupported_target")
        label = QUARANTINE_LABEL.replace("~", "~0").replace("/", "~1")
        try:
            mutations.patch(
                [{"op": "add", "path": f"/metadata/labels/{label}", "value": order.session_id}]
            )
        except Unprocessable:  # no labels map, or another uid: the uid precondition decides again
            mutations.merge_labels({QUARANTINE_LABEL: order.session_id})
        return "quarantined"


def make_server(
    actuator: KubernetesActuator, address: tuple[str, int]
) -> http.server.ThreadingHTTPServer:
    """The HTTP receiver of ``actuator`` on ``address``: ``POST /v1/orders``. Not started."""

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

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
            outcome = actuator.perform(body)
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
