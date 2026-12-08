# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Actuators and one-use capabilities.

An actuator changes the cluster. It acts only on an ``ActionOrder`` that carries a ``Capability``:
an opaque permission for one decision and one action, issued by the policy engine and spent once.
Python is not a sandbox; the capability stops a mistake or an unwired caller, not hostile code
running in the same process.
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from typing import Final, NoReturn, Protocol

from bladerunner.hunt.proposals import TargetRef
from bladerunner.policy.models import ActionName, Rung

_TOKEN: Final = object()
_DECISION_ID: Final = re.compile(r"^dc-[0-9]{1,9}$")
_DETAIL: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

# The module's own action -> rung table, independent of the policy file.
ACTION_RUNGS: Final[dict[ActionName, Rung]] = {
    ActionName.SUSPEND: Rung.SUSPEND,
    ActionName.ISOLATE_NETWORK: Rung.ISOLATE,
    ActionName.REVOKE_ACCESS: Rung.REVOKE,
    ActionName.SCALE_TO_ZERO: Rung.REVOKE,
    ActionName.TERMINATE: Rung.TERMINATE,
}


class CapabilityRefused(PermissionError):
    """The order was refused before any action. ``reason`` is a fixed code."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"capability refused: {reason}")
        self.reason = reason


class Capability:
    """A one-use permission for one (decision_id, action, target). Only ``issue_capability`` makes one."""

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


def issue_capability(decision_id: str, action: ActionName, target: TargetRef) -> Capability:
    """Issue a capability. The policy engine is the only caller."""
    if not isinstance(decision_id, str) or not _DECISION_ID.fullmatch(decision_id):
        raise ValueError("decision_id must look like dc-<n>")
    if not isinstance(target, TargetRef):
        raise TypeError("target must be a TargetRef")
    return Capability(_TOKEN, decision_id, ActionName(action), target)


@dataclass(frozen=True)
class ActionOrder:
    """What to do to which object, on which decision, with which permission."""

    decision_id: str
    target: TargetRef
    capability: Capability | None

    def __post_init__(self) -> None:
        if not isinstance(self.decision_id, str) or not _DECISION_ID.fullmatch(self.decision_id):
            raise ValueError("decision_id must look like dc-<n>")
        if not isinstance(self.target, TargetRef):
            raise TypeError("target must be a TargetRef")
        if self.capability is not None and not isinstance(self.capability, Capability):
            raise TypeError("capability must be a Capability or None")


@dataclass(frozen=True)
class ActionResult:
    """What an actuator reports. ``detail`` is an identifier code, never free text."""

    decision_id: str
    action: ActionName
    ok: bool
    detail: str

    def __post_init__(self) -> None:
        if not _DETAIL.fullmatch(self.detail):
            raise ValueError("detail must be an identifier code")


class Actuator(Protocol):
    """Something that applies and reverts one containment action."""

    action: ActionName
    rung: Rung

    def apply(self, order: ActionOrder) -> ActionResult: ...

    def revert(self, order: ActionOrder) -> ActionResult: ...


class GuardedActuator:
    """Base class: refuses an order without a valid capability before calling the hooks."""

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
        self._guard(order)
        return self._apply(order)

    def revert(self, order: ActionOrder) -> ActionResult:
        self._guard(order)
        return self._revert(order)

    def _apply(self, order: ActionOrder) -> ActionResult:
        raise NotImplementedError

    def _revert(self, order: ActionOrder) -> ActionResult:
        raise NotImplementedError
