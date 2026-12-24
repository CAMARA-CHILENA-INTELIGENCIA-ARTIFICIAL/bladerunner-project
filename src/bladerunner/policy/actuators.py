# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Actuators and one-use capabilities.

An actuator changes the cluster. It acts only on an ``ActionOrder`` that carries a ``Capability``:
an opaque permission for one decision and one action, issued by the policy engine and spent once.
Python is not a sandbox; the capability stops a mistake or an unwired caller, not hostile code
running in the same process.

An order also carries the ``CancelToken`` of its action (``hunt.gate``), which the session cancels
when it stops the action (an abort, the TTL, the deadline). ``GuardedActuator.apply`` asks it once
before the hook, and an actuator whose hook makes more than one call that changes the cluster
must ask it (``order.cancel.proceed()``) again just before each of them. A canceled order is
reported as ``canceled``, with nothing applied.

``apply``, ``revert`` and ``_guard`` are sealed: a subclass that redefines one is refused when
the class is created; the base calls ``GuardedActuator._guard`` through the class, never an
instance attribute; the engine refuses an actuator that carries a sealed name on the instance,
at construction and again before each call, and calls ``GuardedActuator.apply(actuator, order)``
itself. So, short of reflection after those checks, the capability is spent and the token asked
before a hook runs. A hook can still lie in what it returns: the engine takes ``canceled`` only
when the order's token was canceled before the base started the hook
(``CancelToken.canceled_before_start``), and records any other ``canceled``, including one after
the hook canceled the token itself or after an abort while it ran, as ``canceled_after_start``:
the action may have been applied, and its entry stays ``authorized`` (M4 of the c1 review; I1
and N1 of the c3 review). The same rule covers ``RemoteActuator``: its hook sends the order, so a
remote ``canceled`` counts only for a cancel before the send.

Since ADR-014 the actuator that changes the cluster runs in its own process: the engine also
signs each order with ``K_act`` (``ActionOrder.signed``, ``policy.capability``), and
``policy.remote.RemoteActuator`` carries it there.
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from typing import Final, NoReturn, Protocol

from bladerunner.hunt.gate import CancelToken
from bladerunner.hunt.proposals import TargetRef
from bladerunner.policy.models import ACTION_RUNGS, ActionName, Rung

_TOKEN: Final = object()
_DECISION_ID: Final = re.compile(r"^dc-[0-9]{1,9}$")
_DETAIL: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
# What an actuator reports for an order whose token was canceled before it started.
CANCELED: Final = "canceled"
# The most notes an action's result carries.
MAX_NOTES: Final = 24  # the actuator's own (k8s.actuator.MAX_NOTES): a suspend says the most
# What a subclass of GuardedActuator may not redefine.
SEALED: Final = frozenset({"apply", "revert", "_guard"})

__all__ = [
    "ACTION_RUNGS",
    "ActionOrder",
    "ActionResult",
    "Actuator",
    "Capability",
    "CapabilityRefused",
    "GuardedActuator",
]


class CapabilityRefused(PermissionError):
    """The order was refused before any action. ``reason`` is a fixed code."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"capability refused: {reason}")
        self.reason = reason


class Capability:
    """A one-use permission for one (decision_id, action, target). Only the engine makes one."""

    __slots__ = ("_action", "_decision_id", "_lock", "_spent", "_target")

    def __init__(
        self, token: object, decision_id: str, action: ActionName, target: TargetRef
    ) -> None:
        if token is not _TOKEN:
            raise TypeError("only the policy engine issues a Capability")
        self._decision_id = decision_id
        self._action = action
        self._target = target
        self._spent = False
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return "Capability(<opaque>)"

    def __copy__(self) -> Capability:
        raise TypeError("a Capability cannot be copied")

    def __deepcopy__(self, memo: object) -> Capability:
        raise TypeError("a Capability cannot be copied")

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError("a Capability cannot be pickled")

    def _spend(self, decision_id: str, action: ActionName, target: TargetRef) -> None:
        with self._lock:
            if (
                decision_id != self._decision_id
                or action is not self._action
                or target != self._target
            ):
                raise CapabilityRefused("foreign_capability")
            if self._spent:
                raise CapabilityRefused("spent_capability")
            self._spent = True


def _issue_capability(decision_id: str, action: ActionName, target: TargetRef) -> Capability:
    """Issue a capability. The policy engine is the only caller.

    Private, and not in ``__all__``: ``tests/test_policy_static.py`` reports any reference to it
    outside this module and the engine.
    """
    if not isinstance(decision_id, str) or not _DECISION_ID.fullmatch(decision_id):
        raise ValueError("decision_id must look like dc-<n>")
    if not isinstance(target, TargetRef):
        raise TypeError("target must be a TargetRef")
    return Capability(_TOKEN, decision_id, ActionName(action), target)


@dataclass(frozen=True)
class ActionOrder:
    """What to do to which object, on which decision, with which permission, and the token
    that says whether the action may still start. ``signed`` is the same order signed with
    ``K_act`` for the actuator process, when the engine holds that key."""

    decision_id: str
    target: TargetRef
    capability: Capability | None
    cancel: CancelToken = field(default_factory=CancelToken, compare=False, repr=False)
    signed: bytes | None = field(default=None, compare=False, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.decision_id, str) or not _DECISION_ID.fullmatch(self.decision_id):
            raise ValueError("decision_id must look like dc-<n>")
        if not isinstance(self.target, TargetRef):
            raise TypeError("target must be a TargetRef")
        if self.capability is not None and not isinstance(self.capability, Capability):
            raise TypeError("capability must be a Capability or None")
        if type(self.cancel) is not CancelToken:
            raise TypeError("cancel must be a CancelToken")
        if self.signed is not None and type(self.signed) is not bytes:
            raise TypeError("signed must be bytes or None")


@dataclass(frozen=True)
class ActionResult:
    """What an actuator reports. ``detail`` is an identifier code, never free text, and
    ``notes`` at most ``MAX_NOTES`` distinct codes of what it applied or did not check (the
    Kubernetes actuator's, such as ``isolation_not_verified``)."""

    decision_id: str
    action: ActionName
    ok: bool
    detail: str
    notes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not _DETAIL.fullmatch(self.detail):
            raise ValueError("detail must be an identifier code")
        if not valid_notes(self.notes):
            raise ValueError("notes must be distinct identifier codes")


def valid_notes(notes: object) -> bool:
    """Whether ``notes`` is a tuple of at most ``MAX_NOTES`` distinct identifier codes."""
    return (
        type(notes) is tuple
        and len(notes) <= MAX_NOTES
        and len(set(notes)) == len(notes)
        and all(type(n) is str and _DETAIL.fullmatch(n) for n in notes)
    )


class Actuator(Protocol):
    """Something that applies and reverts one containment action."""

    action: ActionName
    rung: Rung

    def apply(self, order: ActionOrder) -> ActionResult: ...

    def revert(self, order: ActionOrder) -> ActionResult: ...


class GuardedActuator:
    """Base class: refuses an order without a valid capability before calling the hooks.

    A subclass implements ``_apply`` and ``_revert``; it cannot redefine ``apply``, ``revert`` or
    ``_guard`` (``TypeError`` when the class is created).
    """

    def __init_subclass__(cls, **kwargs: object) -> None:
        super().__init_subclass__(**kwargs)
        redefined = SEALED & set(vars(cls))
        if redefined:
            raise TypeError(f"{cls.__name__} redefines sealed {sorted(redefined)}")

    def __init__(self, action: ActionName, rung: Rung) -> None:
        action = ActionName(action)
        if ACTION_RUNGS[action] != rung:
            raise ValueError(f"{action.value} belongs to rung {int(ACTION_RUNGS[action])}")
        self.action = action
        self.rung = Rung(rung)

    def _guard(self, order: ActionOrder) -> None:
        capability = order.capability
        if capability is None:
            raise CapabilityRefused("no_capability")
        capability._spend(order.decision_id, self.action, order.target)

    def apply(self, order: ActionOrder) -> ActionResult:
        GuardedActuator._guard(self, order)  # through the class: never an instance's _guard
        if not order.cancel.proceed():
            return ActionResult(order.decision_id, self.action, False, CANCELED)
        return self._apply(order)

    def revert(self, order: ActionOrder) -> ActionResult:
        GuardedActuator._guard(self, order)  # through the class: never an instance's _guard
        return self._revert(order)

    def _apply(self, order: ActionOrder) -> ActionResult:
        raise NotImplementedError

    def _revert(self, order: ActionOrder) -> ActionResult:
        raise NotImplementedError
