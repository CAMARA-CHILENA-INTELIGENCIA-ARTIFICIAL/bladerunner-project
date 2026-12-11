# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""When the engine authorizes containment it asks the granter for the session's contain binding
first (C17): the actuator's ServiceAccount holds nothing at rest. The actuator is called only once
the granter answered that it granted; otherwise the action is not attempted and the session
records ``contain_not_granted``."""

from __future__ import annotations

import json
from typing import Any

import pytest

from bladerunner.hunt.lifecycle import State
from bladerunner.policy.capability import OrderKey, OrderTarget
from bladerunner.policy.engine import CONTAIN_NOT_GRANTED, PolicyEngine
from bladerunner.policy.grants import GrantSender
from bladerunner.policy.models import ActionName
from tests.test_policy_engine import UID, Rig

K_ACT = OrderKey(b"a" * 32)
K_GRANT = OrderKey(b"g" * 32)
POD = OrderTarget(kind="Pod", namespace="agents", name="suspect-0", uid=UID)


class Granter:
    def __init__(self, rig: Rig, answer: tuple[bool, str]) -> None:
        self.rig = rig
        self.answer = answer
        self.orders: list[dict[str, Any]] = []
        self.actuator_calls_before: list[int] = []

    def __call__(self, url: str, envelope: bytes, timeout_s: float) -> tuple[bool, str]:
        self.orders.append(json.loads(envelope)["order"])
        self.actuator_calls_before.append(len(self.rig.spies[ActionName.SUSPEND].calls))
        return self.answer


def _rig(answer: tuple[bool, str]) -> tuple[Rig, GrantSender, Granter]:
    rig = Rig(order_key=K_ACT)
    granter = Granter(rig, answer)
    sender = GrantSender(
        K_GRANT,
        "http://granter:8080",
        post=granter,
        clock=lambda: rig.clock.now().timestamp(),
        poll_s=0.01,
    )
    sender.register(rig.session.info.session_id, lambda: POD)
    rig.engine._grant_sender = sender  # what the engine process passes at build
    return rig, sender, granter


def _decided(rig: Rig) -> Any:
    record = rig.engine.propose(rig.proposal())
    return rig.engine.decide(record.proposal_id)


def test_the_contain_binding_is_granted_before_the_actuator_is_called() -> None:
    rig, sender, granter = _rig((True, "granted"))
    sender.start()
    try:
        result = rig.engine.execute(_decided(rig))
    finally:
        sender.close()
    assert result.ok
    (order,) = granter.orders
    assert order["action"] == "grant_contain"
    assert order["session_id"] == rig.session.info.session_id
    assert order["expires_at"] == int(rig.session.expires_at.timestamp())
    assert granter.actuator_calls_before == [0]
    assert len(rig.spies[ActionName.SUSPEND].calls) == 1


def test_a_contain_binding_not_granted_stops_the_action() -> None:
    rig, sender, granter = _rig((False, "api_error_403"))
    sender.start()
    try:
        result = rig.engine.execute(_decided(rig))
    finally:
        sender.close()
    assert (result.ok, result.detail) == (False, CONTAIN_NOT_GRANTED)
    assert rig.spies[ActionName.SUSPEND].calls == []
    assert rig.session.state is State.VERIFYING  # action_finished recorded, ok false


def test_the_engine_takes_only_a_grant_sender() -> None:
    rig = Rig(order_key=K_ACT)
    with pytest.raises(TypeError):
        PolicyEngine(
            rig.policy,
            [],
            rig.verifier,
            rig.checker,
            rig.clock,
            grant_sender=object(),  # type: ignore[arg-type]
        )
