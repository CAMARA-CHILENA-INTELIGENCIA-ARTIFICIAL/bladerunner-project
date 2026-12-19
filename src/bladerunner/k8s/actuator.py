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
   Sessions number their decisions alike, so a decision is named by its session too;
3. a decision stays bound to the first target (with its uid) an order named for it: an order of
   that decision for another object or uid is refused (``target_mismatch``);
4. the hook ``_run`` of the subclass gets the order and a ``ScopedCluster`` (``k8s.contain``), the
   only path it has to the cluster: the objects of the order's scope, once the actuator's own
   rights and the scope were checked, each write with a test of the uid of the object it writes;
5. right before each call, a read included, the cancel table, the action's deadline
   (``ACTION_DEADLINE_S`` from here, ``SUSPEND_DEADLINE_S`` for ``suspend``, on the monotonic
   clock) and the order's expiry are read.
   Past any of them no further call is made.

An order issued before this actuator was built is refused (``issued_before_start``): the nonces
and the cancel table it may have been in are gone.

An outcome is a fixed code. A canceled decision is ``canceled`` only if none of its writes had
started; once one had, it is ``canceled_partial``, whatever the hook returned or swallowed: the
evidence can never say ``canceled`` for something that was applied. In the same way an action cut
by its deadline or its order's expiry is ``deadline_exceeded`` or ``order_expired``, with the prefix
``partial_`` once a write had started, and any other failure has that prefix once a write
returned or may have applied. A read changes nothing and never makes an outcome partial.
A hook that swallows a refusal of ``ScopedCluster`` or of the API server and returns a success is
not believed unless a write returned: the outcome is the refusal's.

A hook may return an ``Outcome`` with up to ``MAX_NOTES`` distinct note codes, which the answer
carries; a partial or ``canceled_partial`` outcome keeps them, a clean refusal has none.

``IsolateActuator`` is the deployed action, ``isolate_network`` (rung 2, ADR-016 item 5): it
creates the session's isolation policy in the order's form through ``ScopedCluster.isolate`` and
then sets the quarantine label. Its notes say what it applied and that the isolation is not
verified. ``QuarantineLabelActuator`` (the label alone) is kept for the tests and is not
deployed. Suspend (rung 1) is not wired yet.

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
from typing import Any, ClassVar, Final

from bladerunner.k8s.client import ApiError, Conflict, KubeError, Unprocessable
from bladerunner.k8s.contain import (
    ActionRefused,
    ContainClient,
    ScopedCluster,
)
from bladerunner.k8s.isolate import (
    ENDED_PHASES,
    ESTABLISHED_CONNECTIONS_MAY_PERSIST,
    ISOLATE_NETWORK,
    ISOLATION_APPLIED,
    ISOLATION_NOT_VERIFIED,
    ISOLATION_POLICY_ALREADY_PRESENT,
    ISOLATION_POLICY_APPLIED,
    LABEL_NOT_APPLICABLE,
    PARTIAL_LABEL_FAILED_ISOLATED,
    PARTIAL_LABEL_FAILED_NOT_ISOLATED,
    QUARANTINE_LABEL_APPLIED,
    TARGET_ENDED,
)
from bladerunner.k8s.receiver import (
    MAX_HANDLERS,
    READ_DEADLINE_S,
    RESERVED_HANDLERS,
    OrderServer,
    make_order_server,
)
from bladerunner.policy.capability import (
    CANCEL_ACTION,
    KIND_ACT,
    WIDE,
    Order,
    OrderKey,
    OrderRefused,
    OrderTarget,
    OrderVerifier,
    action_deadline_s,
)

logger = logging.getLogger(__name__)

QUARANTINE_ACTION: Final = "quarantine_label_test"
QUARANTINE_LABEL: Final = "bladerunner.io/quarantine"
MAX_DECISIONS: Final = 4096
# How long a decision is remembered (its target and whether it was canceled), in seconds.
DECISION_RETENTION_S: Final = 600

_DETAIL: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_DETAIL_MAX: Final = 64
MAX_NOTES: Final = 8
_PARTIAL: Final = "partial_"  # a failure after a write: the cluster may be changed
DEADLINE_EXCEEDED: Final = "deadline_exceeded"
ORDER_EXPIRED: Final = "order_expired"
_SEALED: Final = frozenset({"__init__", "perform", "_perform"})


@dataclass(frozen=True)
class Outcome:
    """What the actuator answers: ``detail`` is an identifier code, never free text, and
    ``notes`` at most ``MAX_NOTES`` distinct codes of what was applied or not checked."""

    ok: bool
    detail: str
    notes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if type(self.detail) is not str or not _DETAIL.fullmatch(self.detail):
            raise ValueError("detail must be an identifier code")
        if (
            type(self.notes) is not tuple
            or len(self.notes) > MAX_NOTES
            or len(set(self.notes)) != len(self.notes)
            or any(type(n) is not str or not _DETAIL.fullmatch(n) for n in self.notes)
        ):
            raise ValueError("notes must be distinct identifier codes")


class _Canceled(Exception):
    """The decision was canceled before a call: the call is not made."""


class _Stopped(Exception):
    """The action is past its deadline or its order's expiry: the call is not made."""


@dataclass
class _Decision:
    target: OrderTarget
    until: float  # on the receiver's clock, the one the orders' expiry is read on
    canceled: bool = False
    started: bool = False  # a write was about to be sent
    landed: bool = False  # a write returned, or may have applied
    refused: bool = field(default=False)  # a call was refused after the cancel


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
        self,
        client: ContainClient,
        key: OrderKey,
        *,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        actions = type(self).actions
        if type(actions) is not frozenset or not actions or CANCEL_ACTION in actions:
            raise ValueError("an actuator names the actions it executes, never cancel")
        self.__client = client
        self.__verifier = OrderVerifier(
            key,
            kind=KIND_ACT,
            actions=actions | {CANCEL_ACTION},
            clock=clock,
            not_before=clock(),
        )
        self.__clock = clock
        self.__monotonic = monotonic
        self.__lock = threading.Lock()
        self.__decisions: dict[tuple[str, str], _Decision] = {}
        self._max_decisions = MAX_DECISIONS

    def perform(self, envelope: bytes) -> Outcome:
        """Verify ``envelope`` and carry out its order. Never raises for what it is sent."""
        try:
            order = self.__verifier.verify(envelope)
        except OrderRefused as exc:
            return Outcome(False, exc.reason)
        return self._perform(order)

    def _perform(self, order: Order) -> Outcome:
        deadline = self.__monotonic() + action_deadline_s(order.action)
        # An act order always names its decision (Order checks it), numbered within its session.
        decision = (order.session_id, str(order.decision_id))
        with self.__lock:
            now = self.__clock()
            for stale in [d for d, state in self.__decisions.items() if not now < state.until]:
                del self.__decisions[stale]
            state = self.__decisions.get(decision)
            if state is None:
                if len(self.__decisions) >= self._max_decisions:
                    return Outcome(False, "busy")
                state = _Decision(order.target, now + DECISION_RETENTION_S)
                self.__decisions[decision] = state
            if order.action == CANCEL_ACTION:
                state.canceled = True
                return Outcome(True, "canceled_late" if state.started else "canceled_clean")
            if state.target != order.target:
                return Outcome(False, "target_mismatch")
            if state.canceled:
                return Outcome(False, "canceled")
        stopped: list[str] = []  # why a call was refused for the time it took

        def proceed(write: bool) -> None:
            with self.__lock:
                if state.canceled:
                    state.refused = True
                    raise _Canceled
                if not stopped and not self.__monotonic() < deadline:
                    stopped.append(DEADLINE_EXCEEDED)
                if not stopped and not self.__clock() < order.exp:
                    stopped.append(ORDER_EXPIRED)
                if stopped:
                    raise _Stopped
                state.started = state.started or write

        def landed() -> None:
            with self.__lock:
                state.landed = True

        refusals: list[Exception] = []
        cluster = ScopedCluster(self.__client, order, proceed, landed, refusals.append)
        outcome = self.__run(order, cluster)
        notes = outcome.notes  # what the hook says it applied: kept once a write had started
        with self.__lock:
            if state.refused:  # whatever the hook returned or swallowed
                if not state.started:
                    return Outcome(False, "canceled")
                return Outcome(False, "canceled_partial", notes)
            if stopped:  # the same
                if not state.started:
                    return Outcome(False, stopped[0])
                return Outcome(False, _PARTIAL + stopped[0], notes)
            if outcome.ok and refusals and not state.landed:  # swallowed, and nothing was written
                return self.__coded(order, refusals[0])
            if not outcome.ok and state.landed and not outcome.detail.startswith(_PARTIAL):
                # A write returned, or was sent and may have applied (a lost answer, a 5xx, an
                # unexpected error): the cluster may be changed (rule 5). A refusal (409, 422,
                # other 4xx) of the only write is a clean failure.
                return Outcome(False, (_PARTIAL + outcome.detail)[:_DETAIL_MAX], notes)
        return outcome

    def __run(self, order: Order, cluster: ScopedCluster) -> Outcome:
        try:
            detail = self._run(order, cluster)
        except Exception as exc:  # noqa: BLE001 - any failure is a failed action, never a crash
            return self.__coded(order, exc)
        if type(detail) is Outcome:
            return detail
        if type(detail) is not str or not _DETAIL.fullmatch(detail):
            return Outcome(False, "actuator_bad_result")
        return Outcome(True, detail)

    @staticmethod
    def __coded(order: Order, exc: Exception) -> Outcome:
        """The outcome of an action that ended with ``exc``."""
        if isinstance(exc, _Canceled):
            return Outcome(False, "canceled")  # corrected by the caller if a write had started
        if isinstance(exc, _Stopped):
            return Outcome(False, DEADLINE_EXCEEDED)  # the caller says which, and if partial
        if isinstance(exc, ActionRefused):
            return Outcome(False, exc.detail)
        if isinstance(exc, (Conflict, Unprocessable)):
            return Outcome(False, f"precondition_failed_{exc.status}")
        if isinstance(exc, ApiError):
            return Outcome(False, f"api_error_{exc.status}")
        if isinstance(exc, KubeError):
            return Outcome(False, "api_unreachable")
        logger.error("%s: the actuator failed: %s", order.decision_id, type(exc).__name__)
        return Outcome(False, "actuator_error")

    def _run(self, order: Order, cluster: ScopedCluster) -> str | Outcome:
        """The action: return a detail code (a success), or an ``Outcome`` with its notes. Reach
        the cluster through ``cluster`` only."""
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

    def _run(self, order: Order, cluster: ScopedCluster) -> str:
        _label(order, cluster)
        return "quarantined"


def _label(order: Order, cluster: ScopedCluster) -> None:
    """The quarantine label on the target pod (see ``QuarantineLabelActuator``)."""
    label = QUARANTINE_LABEL.replace("~", "~0").replace("/", "~1")
    try:
        cluster.patch_pod(
            [{"op": "add", "path": f"/metadata/labels/{label}", "value": order.session_id}]
        )
    except Unprocessable:  # no labels map, or another uid: both are tested again
        cluster.patch_pod(
            [
                {"op": "test", "path": "/metadata/labels", "value": None},
                {
                    "op": "add",
                    "path": "/metadata/labels",
                    "value": {QUARANTINE_LABEL: order.session_id},
                },
            ]
        )


class IsolateActuator(KubernetesActuator):
    """``isolate_network`` (rung 2; ADR-016 items 1, 5, 7 and 11): the session's isolation policy
    in the order's form, then the quarantine label. The deployed actuator.

    The policy comes first: the wide form acts on its creation, so ``ScopedCluster.isolate``
    reads the pod's uid right before it, and builds the object itself. An identical policy of the
    session's own is taken as made; another under that name is ``isolation_policy_differs``, with
    nothing written. Then the label, as ``QuarantineLabelActuator`` writes it. If it fails, the
    action is ``partial_label_failed_isolated`` in the wide form (the policy covers the pod by
    its hash) and ``partial_label_failed_not_isolated`` in the narrow one. A target that already
    ended (``Failed``, ``Succeeded``: an evicted pod keeps its object and uid) gets the wide
    policy, which covers its replacement, and no label (``target_ended``,
    ``label_not_applicable``); in the narrow form it gets nothing (``target_ended``), since that
    policy would select no pod.

    Every result after the policy says ``isolation_policy_applied`` (or
    ``isolation_policy_already_present`` when an identical one was there and nothing was written),
    ``established_connections_may_persist`` (a Calico Deny does not cut what was established) and
    ``isolation_not_verified``: what was applied, never that it held. Checking it is a later
    step of the engine.
    """

    actions = frozenset({ISOLATE_NETWORK})

    def _run(self, order: Order, cluster: ScopedCluster) -> Outcome:
        isolation = order.isolation
        wide = isolation is not None and isolation.form == WIDE
        status = cluster.read_pod().get("status")
        phase = status.get("phase") if type(status) is dict else None
        ended = phase in ENDED_PHASES
        if ended and not wide:
            return Outcome(False, TARGET_ENDED)
        made = cluster.isolate()
        applied = [
            ISOLATION_POLICY_APPLIED if made == "created" else ISOLATION_POLICY_ALREADY_PRESENT
        ]
        tail = (ESTABLISHED_CONNECTIONS_MAY_PERSIST, ISOLATION_NOT_VERIFIED)
        if ended:
            notes = (*applied, TARGET_ENDED, LABEL_NOT_APPLICABLE, *tail)
            return Outcome(True, ISOLATION_APPLIED, notes)
        try:
            _label(order, cluster)
        except Exception:  # noqa: BLE001 - the policy is there: the action is partial
            failed = PARTIAL_LABEL_FAILED_ISOLATED if wide else PARTIAL_LABEL_FAILED_NOT_ISOLATED
            return Outcome(False, failed, (*applied, *tail))
        return Outcome(True, ISOLATION_APPLIED, (*applied, QUARANTINE_LABEL_APPLIED, *tail))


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
