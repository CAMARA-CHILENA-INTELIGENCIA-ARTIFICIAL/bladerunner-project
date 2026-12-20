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

``IsolateActuator`` is ``isolate_network`` (rung 2, ADR-016 item 5): it creates the session's
isolation policy in the order's form through ``ScopedCluster.isolate`` and then sets the
quarantine label. Its notes say what it applied and that the isolation is not verified.
``ContainActuator``, the deployed one, runs that action and ``suspend`` (rung 1, D10): the pins,
the same isolation, its read back, and only then the stopper (``k8s.suspend``), with the
settings the deployment declares (``SuspendSettings``: the stopper image by digest, the nodes'
``ptrace_scope``), without which it does not start; and ``release_containment`` (ADR-016 item 9,
``k8s.release``), which undoes them in its own order. ``QuarantineLabelActuator`` (the label
alone) is kept for the tests and is not deployed.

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

import bladerunner.k8s.pins as pin_verbs
import bladerunner.k8s.release as release_verbs
import bladerunner.k8s.suspend as stopper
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
from bladerunner.k8s.suspend import (
    SUSPEND_NOT_APPLICABLE,
    SuspendSettings,
    suspend_sigstop_result,
)
from bladerunner.policy.capability import (
    CANCEL_ACTION,
    KIND_ACT,
    RELEASE_ACTION,
    SUSPEND_ACTION,
    WIDE,
    Order,
    OrderKey,
    OrderRefused,
    OrderTarget,
    OrderVerifier,
    action_deadline_s,
)
from bladerunner.policy.release import NOT_COMPLETE, RELEASED
from bladerunner.policy.suspension import (
    ISOLATED_NOT_SUSPENDED,
    ISOLATION_NOT_IN_PLACE,
    ISOLATION_OBJECTS_IN_PLACE,
    SCALE_NOT_PINNED,
    SIGNAL_SENT,
    STOPPED_CODES,
    SUSPEND_NOT_ATTEMPTED,
    SUSPENDED_AND_ISOLATED,
)

logger = logging.getLogger(__name__)

QUARANTINE_ACTION: Final = "quarantine_label_test"
QUARANTINE_LABEL: Final = "bladerunner.io/quarantine"
MAX_DECISIONS: Final = 4096
# How long a decision is remembered (its target and whether it was canceled), in seconds.
DECISION_RETENTION_S: Final = 600

_DETAIL: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_DETAIL_MAX: Final = 64
MAX_NOTES: Final = (
    24  # a suspend says the most: 10 of the pins with Flux, 5 of the isolation, 3 of its stop
)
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


class _NotesKept(Exception):
    """A hook's ``cause``, raised after it applied what ``notes`` say: the outcome is the one of
    ``cause``, with those notes (a pin's prior value is needed by the release: Lb9 review I1)."""

    def __init__(self, cause: Exception, notes: tuple[str, ...]) -> None:
        super().__init__(type(cause).__name__)
        self.cause = cause
        self.notes = notes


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
    # Whether the actuator attaches the stopper for ``suspend``: then it does not start without
    # the settings the deployment declares (``SuspendSettings``).
    stops: ClassVar[bool] = False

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
        suspend: SuspendSettings | None = None,
    ) -> None:
        actions = type(self).actions
        if type(actions) is not frozenset or not actions or CANCEL_ACTION in actions:
            raise ValueError("an actuator names the actions it executes, never cancel")
        if suspend is not None and type(suspend) is not SuspendSettings:
            raise ValueError("suspend must be SuspendSettings")
        if type(self).stops and (SUSPEND_ACTION not in actions or suspend is None):
            raise ValueError("an actuator that attaches the stopper needs its SuspendSettings")
        self.__suspend = suspend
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

    @property
    def suspend_settings(self) -> SuspendSettings | None:
        """What the deployment declared for ``suspend``; None for an actuator without it."""
        return self.__suspend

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
        except _NotesKept as kept:
            coded = self.__coded(order, kept.cause)
            return Outcome(coded.ok, coded.detail, kept.notes)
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
        return _isolate(order, cluster)


def _isolate(order: Order, cluster: ScopedCluster) -> Outcome:
    """``isolate_network``, as ``IsolateActuator`` describes it."""
    isolation = order.isolation
    wide = isolation is not None and isolation.form == WIDE
    status = cluster.read_pod().get("status")
    phase = status.get("phase") if type(status) is dict else None
    ended = phase in ENDED_PHASES
    if ended and not wide:
        return Outcome(False, TARGET_ENDED)
    made = cluster.isolate()
    applied = [ISOLATION_POLICY_APPLIED if made == "created" else ISOLATION_POLICY_ALREADY_PRESENT]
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


class ContainActuator(KubernetesActuator):
    """The deployed actuator: ``isolate_network`` (rung 2), as ``IsolateActuator`` runs it, and
    ``suspend`` (rung 1; ADR-013 item 1, ADR-016 item 5, D10), which runs, in this order:

    1. the pins of the controllers the order's scope names (``k8s.pins``), in ADR-013 item 1's
       order: the Deployment paused, the HPA with both directions ``Disabled``, and the
       ReplicaSet's declaration (it is never written). Each answers a code and, once pinned, its
       prior value as a note (``pins.prior_note``) for the release. The pod is
       read first, so a refusal of ``ScopedCluster``'s check (the scope, the rights) stops
       everything before any write. A pin that fails afterwards, refused for its own object
       included, is recorded (``*_pin_failed``) and does not stop the isolation. An HPA of the
       scope that is not pinned (and not gone) adds ``scale_not_pinned``: it can scale the
       paused Deployment, so the answer never counts for rung 1. Once a pin was tried, an
       exception that ends the action keeps the pins' notes (``_NotesKept``);
    2. the isolation, exactly as ``isolate_network``. If it fails (a label that did not land, an
       ended target in the narrow form), the answer is that failure with
       ``suspend_not_attempted``: no stopper is attached to a pod that is not isolated;
    3. the isolation read back: the session's policy as the order's form builds it
       (``ScopedCluster.isolation_held``) and the target pod with the quarantine label of the
       session and no deletion under way. Otherwise ``partial_isolation_not_in_place``, with
       ``isolation_not_verified`` and ``suspend_not_attempted``. Once read back, the note is
       ``isolation_objects_in_place`` instead of ``isolation_not_verified``: the API objects are
       there, not that the dataplane enforces them (the checker's part). An ended target in the wide
       form has no label to read: its policy alone is read back, and it is not suspended
       (``suspend_not_applicable``);
    4. the stopper (``k8s.suspend.suspend_sigstop_result``) with the deployment's settings. Its
       code is a note, and ``signal_sent`` follows whenever a stopper may have run.

    The answer is ``suspended_and_isolated`` when the stopper said stopped, and
    ``isolated_not_suspended`` otherwise (not achievable, unverified, refused): the isolation is
    in place either way, and the engine counts it for rung 2 (``policy.suspension``).

    ``release_containment`` runs the steps of ``k8s.release``. It answers ``containment_released``
    only if every one was done, else ``release_not_complete``; the notes have the code of each step
    that was tried, also when the action was cut."""

    actions = frozenset({ISOLATE_NETWORK, SUSPEND_ACTION, RELEASE_ACTION})
    stops = True
    release_clock: Callable[[], float] = staticmethod(time.monotonic)
    release_pause: Callable[[float], None] = staticmethod(time.sleep)

    def _run(self, order: Order, cluster: ScopedCluster) -> Outcome:
        if order.action == SUSPEND_ACTION:
            return self._suspend(order, cluster)
        if order.action == RELEASE_ACTION:
            return self._release(order, cluster)
        return _isolate(order, cluster)

    def _release(self, order: Order, cluster: ScopedCluster) -> Outcome:
        settings = self.suspend_settings
        assert settings is not None  # nosec B101 - the constructor requires it for this class
        notes: list[str] = []
        try:
            whole = release_verbs.release_steps(
                cluster,
                order,
                notes,
                image=settings.stopper_image,
                wait_s=stopper.STOPPER_WAIT_S,
                pause=self.release_pause,
                clock=self.release_clock,
            )
        except Exception as exc:
            if not notes:
                raise
            raise _NotesKept(exc, tuple(notes)) from exc
        return Outcome(whole, RELEASED if whole else NOT_COMPLETE, tuple(notes))

    def _suspend(self, order: Order, cluster: ScopedCluster) -> Outcome:
        cluster.read_pod()  # the scope's check: refused, nothing is written
        pinned = _pins(order, cluster)
        try:
            return self._isolate_then_stop(order, cluster, pinned)
        except Exception as exc:
            if not pinned:
                raise
            raise _NotesKept(exc, pinned) from exc

    def _isolate_then_stop(
        self, order: Order, cluster: ScopedCluster, pinned: tuple[str, ...]
    ) -> Outcome:
        """Steps 2 to 4 of ``suspend``, after the pins."""
        settings = self.suspend_settings
        assert settings is not None  # nosec B101 - the constructor requires it for this class
        isolated = _isolate(order, cluster)
        found = tuple(n for n in isolated.notes if n != ISOLATION_NOT_VERIFIED)
        if not isolated.ok:
            notes = (*pinned, *isolated.notes, SUSPEND_NOT_ATTEMPTED)
            return Outcome(False, isolated.detail, notes)
        ended = TARGET_ENDED in isolated.notes
        if not _in_place(order, cluster, ended=ended):
            notes = (*pinned, *found, ISOLATION_NOT_VERIFIED, SUSPEND_NOT_ATTEMPTED)
            return Outcome(False, ISOLATION_NOT_IN_PLACE, notes)
        if ended:
            notes = (*pinned, *found, ISOLATION_OBJECTS_IN_PLACE, SUSPEND_NOT_APPLICABLE)
            return Outcome(True, ISOLATED_NOT_SUSPENDED, notes)
        result = suspend_sigstop_result(
            cluster,
            order.session_id,
            image=settings.stopper_image,
            ptrace_scope_declared=settings.ptrace_scope_declared,
            wait_s=stopper.STOPPER_WAIT_S,
        )
        signal = (SIGNAL_SENT,) if result.signal_sent else ()
        notes = (*pinned, *found, ISOLATION_OBJECTS_IN_PLACE, result.code, *signal)
        detail = SUSPENDED_AND_ISOLATED if result.code in STOPPED_CODES else ISOLATED_NOT_SUSPENDED
        return Outcome(True, detail, notes)


def _pins(order: Order, cluster: ScopedCluster) -> tuple[str, ...]:
    """Step 1 of ``ContainActuator``'s ``suspend``: each pin's code and its prior value, in
    ADR-013 item 1's order, and ``scale_not_pinned`` for an HPA of the scope left unpinned."""
    scope = order.scope
    steps: list[tuple[Callable[[ScopedCluster, str], pin_verbs.PinResult], str]] = []
    if scope is not None and scope.deployment is not None:
        steps.append((pin_verbs.pin_deployment, pin_verbs.DEPLOYMENT_PIN_FAILED))
    if scope is not None and scope.hpa is not None:
        steps.append((pin_verbs.pin_hpa, pin_verbs.HPA_PIN_FAILED))
    if scope is not None and scope.replicaset is not None:
        steps.append((pin_verbs.pin_replicaset, pin_verbs.PIN_REPLICASET_NOT_READ))
    notes: list[str] = []
    scale_pinned = True
    for pin, failed in steps:
        try:
            result = pin(cluster, order.session_id)
        except (KubeError, ActionRefused):  # a lost answer, or its own object recreated since
            result = pin_verbs.PinResult(failed, None)  # the check: recorded, the isolation goes on
        notes.append(result.code)
        prior = pin_verbs.prior_note(result)
        if prior is not None:
            notes.append(prior)
        if result.scale is not None:
            notes.append(result.scale)
        if result.gitops is not None:
            notes.append(result.gitops)
        if pin is pin_verbs.pin_hpa:
            scale_pinned = result.pinned or result.code == pin_verbs.HPA_PIN_NOT_APPLICABLE
    if not scale_pinned:
        notes.append(SCALE_NOT_PINNED)
    return tuple(notes)


def _in_place(order: Order, cluster: ScopedCluster, *, ended: bool) -> bool:
    """Step 3: the policy as the order's form builds it and, unless the target ended, the pod
    with the session's quarantine label and no deletion under way. A failed read is False."""
    try:
        if not cluster.isolation_held():
            return False
        if ended:
            return True
        metadata = cluster.read_pod().get("metadata")
    except (ActionRefused, KubeError):
        return False
    if type(metadata) is not dict or metadata.get("deletionTimestamp") is not None:
        return False
    labels = metadata.get("labels")
    return type(labels) is dict and labels.get(QUARANTINE_LABEL) == order.session_id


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
