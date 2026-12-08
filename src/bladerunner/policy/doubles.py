# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Test doubles for the policy engine: spies that record the orders a guarded actuator accepted."""

from __future__ import annotations

import threading

from bladerunner.policy.actuators import (
    ACTION_RUNGS,
    ActionOrder,
    ActionResult,
    GuardedActuator,
)
from bladerunner.policy.models import ActionName, Rung


class SpyActuator(GuardedActuator):
    """Records ``(method, order)`` for each accepted call and reports success."""

    def __init__(self, action: ActionName, rung: Rung) -> None:
        super().__init__(action, rung)
        self.calls: list[tuple[str, ActionOrder]] = []
        self._calls_lock = threading.Lock()

    def _record(self, method: str, order: ActionOrder) -> ActionResult:
        with self._calls_lock:
            self.calls.append((method, order))
        return ActionResult(order.decision_id, self.action, True, "spy_ok")

    def _apply(self, order: ActionOrder) -> ActionResult:
        return self._record("apply", order)

    def _revert(self, order: ActionOrder) -> ActionResult:
        return self._record("revert", order)


def make_spies() -> dict[ActionName, SpyActuator]:
    """One spy per action, each on its own rung."""
    return {action: SpyActuator(action, rung) for action, rung in ACTION_RUNGS.items()}


class FakeContainmentChecker:
    """Says whether a containment held: ``held`` for every order, unless ``answers`` names the
    decision. Records each order it was shown. Not wired to any cluster."""

    def __init__(self, held: bool = True) -> None:
        self.held = held
        self.answers: dict[str, bool] = {}
        self.orders: list[ActionOrder] = []
        self._orders_lock = threading.Lock()

    def check(self, order: ActionOrder) -> bool:
        with self._orders_lock:
            self.orders.append(order)
        return self.answers.get(order.decision_id, self.held)
