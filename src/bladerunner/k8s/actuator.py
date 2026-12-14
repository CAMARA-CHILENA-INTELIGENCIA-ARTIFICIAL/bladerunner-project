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

``make_server`` is the receiver (``k8s.receiver``): plain HTTP from the standard library,
``POST /v1/orders`` with the envelope as the body, inside the cluster behind a ``NetworkPolicy``
that admits the controller pod only, each request bounded in time and the handlers in number,
with handlers kept for ``cancel``. The MAC gives the integrity; the orders are not secret.

Python is not a sandbox: the sealed methods and the private client stop a subclass that was
written carelessly, not hostile code loaded into this process.
"""

from __future__ import annotations

import logging
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, ClassVar, Final, Protocol

from bladerunner.k8s.client import ApiError, Conflict, KubeError, Unprocessable
from bladerunner.k8s.receiver import (
    MAX_HANDLERS,
    READ_DEADLINE_S,
    RESERVED_HANDLERS,
    OrderServer,
    make_order_server,
)
from bladerunner.k8s.resolver import KINDS, object_path
from bladerunner.policy.capability import (
    KIND_ACT,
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

_DETAIL: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_DETAIL_MAX: Final = 64
_AMBIGUOUS: Final = re.compile(r"^(api_unreachable|actuator_error|api_error_5[0-9]{2})$")
_PARTIAL: Final = "partial_"  # a failure after a call returned: the target may be changed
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


def _ambiguous(detail: str) -> bool:
    """Whether a failed call may still have applied: its answer was lost, or it is a 5xx."""
    return _AMBIGUOUS.fullmatch(detail) is not None


@dataclass
class _Decision:
    target: OrderTarget
    until: float  # on the receiver's clock, the one the orders' expiry is read on
    canceled: bool = False
    started: bool = False
    completed: int = 0  # calls that returned
    refused: bool = field(default=False)  # a call was refused after the cancel


class Mutations:
    """The only way a hook changes the cluster: on the order's target, with its uid."""

    __slots__ = ("_client", "_done", "_path", "_proceed", "_uid")

    def __init__(
        self,
        client: MutatingClient,
        target: OrderTarget,
        proceed: Callable[[], None],
        done: Callable[[], None] = lambda: None,
    ):
        self._done = done  # told after each call that returned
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
        result = self._client.patch(self._path, body)
        self._done()
        return result

    def delete(self, *, propagation: str | None = None) -> dict[str, Any]:
        """Delete the target, on the condition that its uid is the order's."""
        self._proceed()  # right before the call
        result = self._client.delete(self._path, uid=self._uid, propagation=propagation)
        self._done()
        return result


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

        def done() -> None:
            with self.__lock:
                state.completed += 1

        outcome = self.__run(order, Mutations(self.__client, order.target, proceed, done))
        with self.__lock:
            if state.refused:  # whatever the hook returned or swallowed
                return Outcome(False, "canceled_partial" if state.started else "canceled")
            if (
                not outcome.ok
                and (state.completed or (state.started and _ambiguous(outcome.detail)))
                and not outcome.detail.startswith(_PARTIAL)
            ):
                # A call returned, or the first one was sent and may have applied (a lost answer,
                # a 5xx, an unexpected error): the target may be changed (rule 5). A refusal
                # (409, 422, other 4xx) of the first call is a clean failure.
                return Outcome(False, (_PARTIAL + outcome.detail)[:_DETAIL_MAX])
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
    more JSON patch: the uid test, ``{"op": "test", "path": "/metadata/labels", "value": null}``
    (which passes only while the pod has no labels map) and the add of the whole map. A
    recreated pod fails the uid test of both calls (422, ``precondition_failed_422``), and a
    labels map that appeared between the two calls fails the null test (422): it is never
    replaced, and the action fails rather than drop a label. The cancel table is read before
    each call. tests/integration/test_k8s_uid_precondition.py checks these codes on kind.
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
        except Unprocessable:  # no labels map, or another uid: both are tested again
            mutations.patch(
                [
                    {"op": "test", "path": "/metadata/labels", "value": None},
                    {
                        "op": "add",
                        "path": "/metadata/labels",
                        "value": {QUARANTINE_LABEL: order.session_id},
                    },
                ]
            )
        return "quarantined"


def make_server(
    actuator: KubernetesActuator,
    address: tuple[str, int],
    *,
    read_deadline_s: float = READ_DEADLINE_S,
    max_handlers: int = MAX_HANDLERS,
    reserved_handlers: int = RESERVED_HANDLERS,
) -> OrderServer:
    """The HTTP receiver of ``actuator`` on ``address``: ``POST /v1/orders``. Not started.

    Its reserved handlers answer only ``cancel`` (``k8s.receiver``)."""
    return make_order_server(
        actuator,
        address,
        read_deadline_s=read_deadline_s,
        max_handlers=max_handlers,
        reserved_handlers=reserved_handlers,
        reserved_action=CANCEL_ACTION,
    )
