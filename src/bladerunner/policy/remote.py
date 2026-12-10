# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Skeleton of the engine's client of the actuator process (C15): not implemented yet."""

from __future__ import annotations

from bladerunner.policy.actuators import ActionOrder, ActionResult, GuardedActuator
from bladerunner.policy.models import ActionName, Rung


class RemoteActuator(GuardedActuator):
    def __init__(self, action: ActionName, rung: Rung, url: str, *, timeout_s: float = 5.0) -> None:
        super().__init__(action, rung)

    def _apply(self, order: ActionOrder) -> ActionResult:
        return ActionResult(order.decision_id, self.action, True, "skeleton")
