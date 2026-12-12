# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""An abort between ``authorize`` and the actuator cancels the order (D7, TASK-024)."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from bladerunner.hunt.gate import CancelToken
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.policy import engine as engine_module
from bladerunner.policy.actuators import CANCELED, ActionOrder, ActionResult
from bladerunner.policy.models import ActionName
from tests.test_policy_engine import POLICY, TARGET, Rig

HOUR = timedelta(hours=1)


def test_an_abort_after_the_capability_and_before_apply_cancels_the_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    real = engine_module._issue_capability

    def issue_then_abort(*args: Any) -> Any:
        capability = real(*args)
        rig.session.apply(Event.ABORT, actor="alice", detail="operator")
        return capability

    monkeypatch.setattr(engine_module, "_issue_capability", issue_then_abort)
    result = rig.engine.execute(decision)
    assert rig.calls() == []
    assert (result.ok, result.detail) == (False, "canceled")
    assert rig.session.state is State.CLOSED
    (listed,) = rig.recorder.of_type("containment_active")
    assert [rung["status"] for rung in listed["rungs"]] == ["canceled"]


def test_an_abort_once_the_actuator_started_leaves_the_entry_authorized() -> None:
    """The residual window: a call already made when the cancel arrives may have applied."""
    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    spy = rig.spies[ActionName.SUSPEND]
    real = spy._apply

    def abort_mid_call(order: ActionOrder) -> ActionResult:
        rig.session.apply(Event.ABORT, actor="alice")
        assert order.cancel.canceled and not order.cancel.proceed()
        return real(order)

    spy._apply = abort_mid_call  # type: ignore[method-assign]
    assert rig.engine.execute(decision).ok
    (listed,) = rig.recorder.of_type("containment_active")
    assert [rung["status"] for rung in listed["rungs"]] == ["authorized"]


def _authorized(rig: Rig) -> Any:
    """A decision authorized by hand, as ``execute`` does, with its token."""
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    token = CancelToken()
    rig.session.engine_authorize(
        rig.engine._binding,  # type: ignore[arg-type]
        decision,
        actor="policy_engine",
        gate=lambda context: None,
        cancel=token,
    )
    return decision, token


def test_the_ttl_due_during_the_action_cancels_its_token() -> None:
    import dataclasses

    rig = Rig(
        policy=dataclasses.replace(POLICY, deadlines={"containing_s": HOUR, "verifying_s": HOUR})
    )
    _, token = _authorized(rig)
    rig.clock.advance(timedelta(minutes=31))
    assert rig.session.state is State.CONTAINING  # the TTL never closes an action state
    assert token.canceled and not token.proceed()


def test_the_token_refuses_by_itself_past_the_deadline() -> None:
    rig = Rig()
    _, token = _authorized(rig)
    rig.clock.mono += POLICY.deadlines["containing_s"].total_seconds()  # nobody polls
    assert not token.proceed()
    assert token.canceled


def test_a_missed_deadline_aborts_and_lists_the_action_canceled() -> None:
    rig = Rig()
    _, token = _authorized(rig)
    rig.clock.advance(POLICY.deadlines["containing_s"])
    assert rig.session.state is State.CLOSED
    assert token.canceled
    (listed,) = rig.recorder.of_type("containment_active")
    assert [rung["status"] for rung in listed["rungs"]] == ["canceled"]


def test_a_canceled_order_is_reported_canceled_and_finished() -> None:
    rig = Rig()
    decision, token = _authorized(rig)
    token.cancel()
    target = TARGET
    capability = engine_module._issue_capability(decision.decision_id, ActionName.SUSPEND, target)
    result = rig.spies[ActionName.SUSPEND].apply(
        ActionOrder(decision.decision_id, target, capability, token)
    )
    assert (result.ok, result.detail) == (False, CANCELED)
    assert rig.calls() == []


def test_the_token() -> None:
    token = CancelToken()
    assert repr(token) == "CancelToken(canceled=False)"
    assert token.proceed() and not token.canceled
    assert token.cancel() is False  # it had started: it may have been applied
    assert not token.proceed()
    fresh = CancelToken()
    assert fresh.cancel() is True and fresh.cancel() is True
    assert not fresh.proceed()
    assert fresh.cancel() is True  # a clean cancel stays clean
    timed = CancelToken()
    timed.set_deadline(lambda: 5.0, 10.0)
    with pytest.raises(RuntimeError):
        timed.set_deadline(lambda: 5.0, 20.0)
    assert timed.proceed()


def test_what_carries_a_token_is_checked() -> None:
    with pytest.raises(TypeError):
        ActionOrder("dc-1", TARGET, None, object())  # type: ignore[arg-type]
    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    with pytest.raises(TypeError):
        rig.session.engine_authorize(
            rig.engine._binding,  # type: ignore[arg-type]
            decision,
            actor="policy_engine",
            gate=lambda context: None,
            cancel=object(),  # type: ignore[arg-type]
        )


# --- fix round 2, N1: only a cancel before the hook started is recorded as canceled ------------

AFTER_START = "canceled_after_start"


def _finished(rig: Rig) -> list[tuple[object, object]]:
    return [
        (t["ok"], t["result"])
        for t in rig.recorder.of_type("transition")
        if t["event"] == "action_finished"
    ]


def test_the_token_knows_whether_it_was_canceled_before_the_start() -> None:
    before = CancelToken()
    before.cancel()
    assert getattr(before, "canceled_before_start", None) is True
    after = CancelToken()
    assert after.proceed()
    after.cancel()
    assert getattr(after, "canceled_before_start", None) is False
    untouched = CancelToken()
    assert getattr(untouched, "canceled_before_start", None) is False


def test_a_hook_that_applies_cancels_and_says_canceled_is_recorded_as_maybe_applied() -> None:
    rig = Rig()
    decision = rig.engine.decide(rig.engine.propose(rig.proposal()).proposal_id)
    spy = rig.spies[ActionName.SUSPEND]
    real = spy._apply

    def apply_then_cancel(order: ActionOrder) -> ActionResult:
        real(order)  # it applied the action...
        order.cancel.cancel()  # ...canceled its own token...
        return ActionResult(order.decision_id, ActionName.SUSPEND, False, CANCELED)  # ...and lies

    spy._apply = apply_then_cancel  # type: ignore[method-assign]
    result = rig.engine.execute(decision)
    assert rig.calls() != []
    assert (result.ok, result.detail) == (False, AFTER_START)
    assert _finished(rig) == [(False, AFTER_START)]
    assert rig.session._active.entry["status"] == "authorized"  # type: ignore[attr-defined]


def test_an_abort_during_the_hook_is_recorded_as_maybe_applied() -> None:
    rig = Rig()
    decision = rig.engine.decide(rig.engine.propose(rig.proposal()).proposal_id)
    spy = rig.spies[ActionName.SUSPEND]
    real = spy._apply

    def abort_mid_call(order: ActionOrder) -> ActionResult:
        real(order)  # a call was made...
        rig.session.apply(Event.ABORT, actor="alice")  # ...when the abort lands
        assert not order.cancel.proceed()
        return ActionResult(order.decision_id, ActionName.SUSPEND, False, CANCELED)  # honest

    spy._apply = abort_mid_call  # type: ignore[method-assign]
    result = rig.engine.execute(decision)
    assert (result.ok, result.detail) == (False, AFTER_START)
    (listed,) = rig.recorder.of_type("containment_active")
    assert [rung["status"] for rung in listed["rungs"]] == ["authorized"]


def test_an_abort_before_the_start_is_still_recorded_as_canceled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig = Rig()
    decision = rig.engine.decide(rig.engine.propose(rig.proposal()).proposal_id)
    orders: list[ActionOrder] = []
    real_order = engine_module.ActionOrder
    real_issue = engine_module._issue_capability

    def keep(*args: Any) -> ActionOrder:
        orders.append(real_order(*args))
        return orders[-1]

    def issue_then_abort(*args: Any) -> Any:
        capability = real_issue(*args)
        rig.session.apply(Event.ABORT, actor="alice", detail="operator")
        return capability

    monkeypatch.setattr(engine_module, "ActionOrder", keep)
    monkeypatch.setattr(engine_module, "_issue_capability", issue_then_abort)
    result = rig.engine.execute(decision)
    assert rig.calls() == []
    assert (result.ok, result.detail) == (False, CANCELED)
    assert getattr(orders[-1].cancel, "canceled_before_start", None) is True  # the one applied
    (listed,) = rig.recorder.of_type("containment_active")
    assert [rung["status"] for rung in listed["rungs"]] == ["canceled"]
