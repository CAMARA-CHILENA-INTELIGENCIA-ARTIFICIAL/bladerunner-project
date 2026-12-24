# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Test doubles for the policy engine: spies that record the orders a guarded actuator accepted."""

from __future__ import annotations

import threading
from typing import Any

from bladerunner.policy.actuators import ActionOrder, ActionResult, GuardedActuator
from bladerunner.policy.checker import (
    HELD,
    ISOLATION_POLICY_IN_PLACE,
    NOT_CHECKED,
    NOT_HELD,
    NOTHING_RAN,
    POLICY_MISSING,
    UNVERIFIED,
    Answer,
    Baseline,
    ContainmentCheck,
    ContainmentQuestion,
)
from bladerunner.policy.models import ACTION_RUNGS, ActionName, Rung
from bladerunner.policy.suspension import (
    ISOLATION_OBJECTS_IN_PLACE,
    SIGNAL_SENT,
    SUSPENDED_AND_ISOLATED,
)

# What the deployed actuator answers for a suspension that held (``k8s.actuator``): the spy of
# ``suspend`` answers it too, so that a ladder of spies reaches rung 1.
_SUSPENDED = (ISOLATION_OBJECTS_IN_PLACE, "suspend_stopped", SIGNAL_SENT)


class SpyActuator(GuardedActuator):
    """Records ``(method, order)`` for each accepted call and reports success: ``spy_ok``, or
    for ``suspend`` a suspension that held (``suspended_and_isolated``)."""

    def __init__(self, action: ActionName, rung: Rung) -> None:
        super().__init__(action, rung)
        self.calls: list[tuple[str, ActionOrder]] = []
        self._calls_lock = threading.Lock()

    def _record(self, method: str, order: ActionOrder) -> ActionResult:
        with self._calls_lock:
            self.calls.append((method, order))
        if self.action is ActionName.SUSPEND:
            return ActionResult(
                order.decision_id, self.action, True, SUSPENDED_AND_ISOLATED, _SUSPENDED
            )
        return ActionResult(order.decision_id, self.action, True, "spy_ok")

    def _apply(self, order: ActionOrder) -> ActionResult:
        return self._record("apply", order)

    def _revert(self, order: ActionOrder) -> ActionResult:
        return self._record("revert", order)


def make_spies() -> dict[ActionName, SpyActuator]:
    """One spy per action, each on its own rung."""
    return {action: SpyActuator(action, rung) for action, rung in ACTION_RUNGS.items()}


class FakeContainmentChecker:
    """Says whether a containment held: ``held`` for every action, unless ``answers`` names the
    decision, with a bool for both answers or a whole ``ContainmentCheck``. Records each question,
    and its decision and target as an order. ``now`` is what a later ``look`` finds; without it,
    nothing changed. Not wired to any cluster."""

    def __init__(self, held: bool = True) -> None:
        self.held = held
        self.answers: dict[str, Any] = {}
        self.now: ContainmentCheck | None = None
        self.orders: list[ActionOrder] = []
        self.questions: list[ContainmentQuestion] = []
        self.looks: list[tuple[ContainmentQuestion, Baseline | None]] = []
        self._orders_lock = threading.Lock()

    def check(self, question: ContainmentQuestion) -> ContainmentCheck:
        with self._orders_lock:
            self.orders.append(ActionOrder(question.decision_id, question.target, None))
            self.questions.append(question)
        return self._answer(question)

    def look(
        self, question: ContainmentQuestion, baseline: Baseline | None = None
    ) -> ContainmentCheck:
        with self._orders_lock:
            self.looks.append((question, baseline))
        return self._answer(question) if self.now is None else self.now

    def _answer(self, question: ContainmentQuestion) -> ContainmentCheck:
        answer = self.answers.get(question.decision_id, self.held)
        if type(answer) is ContainmentCheck:
            return answer
        if answer is not True:
            suspension = Answer(UNVERIFIED, NOT_CHECKED) if question.suspension else None
            return ContainmentCheck(Answer(NOT_HELD, POLICY_MISSING), suspension)
        isolation = Answer(HELD, ISOLATION_POLICY_IN_PLACE)
        if not question.suspension:
            return ContainmentCheck(isolation)
        return ContainmentCheck(
            isolation, Answer(HELD, NOTHING_RAN), baseline=Baseline("br-sensor", 0.0, 0)
        )
