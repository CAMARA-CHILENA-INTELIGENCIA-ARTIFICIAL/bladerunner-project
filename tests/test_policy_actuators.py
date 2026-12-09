# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Actuators and one-use capabilities: a guarded actuator acts only on an order the engine authorised."""

from __future__ import annotations

import copy
import pickle
import threading

import pytest

from bladerunner.hunt.proposals import TargetRef
from bladerunner.policy import ActionName, Rung
from bladerunner.policy.actuators import (
    ActionOrder,
    ActionResult,
    Capability,
    CapabilityRefused,
    GuardedActuator,
    _issue_capability,
)
from bladerunner.policy.doubles import SpyActuator, make_spies

UID = "11111111-2222-3333-4444-555555555555"


def _target() -> TargetRef:
    return TargetRef(cluster="c1", namespace="agents", kind="Pod", name="p1", uid=UID)


def _order(
    decision_id: str = "dc-1", action: ActionName = ActionName.SUSPEND, cap: bool = True
) -> ActionOrder:
    capability = _issue_capability(decision_id, action, _target()) if cap else None
    return ActionOrder(decision_id=decision_id, target=_target(), capability=capability)


def _spy() -> SpyActuator:
    return SpyActuator(ActionName.SUSPEND, Rung.SUSPEND)


def test_capability_cannot_be_built_directly() -> None:
    with pytest.raises(TypeError):
        Capability("dc-1", ActionName.SUSPEND, _target())  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        Capability(object(), "dc-1", ActionName.SUSPEND, _target())  # type: ignore[arg-type]


def test_order_validates_decision_id() -> None:
    with pytest.raises(ValueError):
        ActionOrder(decision_id="x", target=_target(), capability=None)
    with pytest.raises(TypeError):
        ActionOrder(decision_id="dc-1", target="t", capability=None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ActionOrder(decision_id="dc-1", target=_target(), capability="c")  # type: ignore[arg-type]


def test_result_validates_detail() -> None:
    assert ActionResult("dc-1", ActionName.SUSPEND, True, "ok").ok
    with pytest.raises(ValueError):
        ActionResult("dc-1", ActionName.SUSPEND, True, "not an identifier!")


@pytest.mark.parametrize("method", ["apply", "revert"])
def test_no_capability_refused(method: str) -> None:
    spy = _spy()
    with pytest.raises(CapabilityRefused) as exc:
        getattr(spy, method)(_order(cap=False))
    assert exc.value.reason == "no_capability"
    assert isinstance(exc.value, PermissionError)
    assert spy.calls == []


@pytest.mark.parametrize("method", ["apply", "revert"])
def test_capability_accepted_once_then_spent(method: str) -> None:
    spy = _spy()
    order = _order()
    result = getattr(spy, method)(order)
    assert result.ok and result.decision_id == "dc-1" and result.action is ActionName.SUSPEND
    for again in ("apply", "revert"):
        with pytest.raises(CapabilityRefused) as exc:
            getattr(spy, again)(order)
        assert exc.value.reason == "spent_capability"
    assert [c[0] for c in spy.calls] == [method]


def test_capability_of_another_decision_refused_and_not_spent() -> None:
    spy = _spy()
    foreign = _issue_capability("dc-2", ActionName.SUSPEND, _target())
    with pytest.raises(CapabilityRefused) as exc:
        spy.apply(ActionOrder("dc-1", _target(), foreign))
    assert exc.value.reason == "foreign_capability"
    assert spy.calls == []
    spy.apply(ActionOrder("dc-2", _target(), foreign))
    assert len(spy.calls) == 1


def test_capability_of_another_action_refused() -> None:
    spy = _spy()
    cap = _issue_capability("dc-1", ActionName.ISOLATE_NETWORK, _target())
    with pytest.raises(CapabilityRefused) as exc:
        spy.apply(ActionOrder("dc-1", _target(), cap))
    assert exc.value.reason == "foreign_capability"
    assert spy.calls == []


def test_refused_order_does_not_spend() -> None:
    spy = _spy()
    cap = _issue_capability("dc-1", ActionName.SUSPEND, _target())
    with pytest.raises(CapabilityRefused):
        spy.apply(ActionOrder("dc-3", _target(), cap))
    spy.apply(ActionOrder("dc-1", _target(), cap))
    assert len(spy.calls) == 1


def test_spy_records_accepted_calls_only() -> None:
    spy = _spy()
    order = _order()
    with pytest.raises(CapabilityRefused):
        spy.apply(_order(cap=False))
    spy.apply(order)
    assert spy.calls == [("apply", order)]


def test_concurrent_spend_exactly_one_succeeds() -> None:
    spy = _spy()
    order = _order()
    n = 16
    barrier = threading.Barrier(n)
    outcomes: list[str] = []
    lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        try:
            spy.apply(order)
            res = "ok"
        except CapabilityRefused as exc:
            res = exc.reason
        with lock:
            outcomes.append(res)

    threads = [threading.Thread(target=worker) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert outcomes.count("ok") == 1
    assert outcomes.count("spent_capability") == n - 1
    assert len(spy.calls) == 1


@pytest.mark.parametrize(
    ("action", "rung"),
    [
        (ActionName.SUSPEND, Rung.ISOLATE),
        (ActionName.ISOLATE_NETWORK, Rung.SUSPEND),
        (ActionName.REVOKE_ACCESS, Rung.TERMINATE),
        (ActionName.SCALE_TO_ZERO, Rung.ISOLATE),
        (ActionName.TERMINATE, Rung.REVOKE),
    ],
)
def test_wrong_rung_for_action_rejected(action: ActionName, rung: Rung) -> None:
    with pytest.raises(ValueError):
        SpyActuator(action, rung)


def test_make_spies_covers_the_five_actions() -> None:
    spies = make_spies()
    assert set(spies) == set(ActionName)
    assert {a: s.rung for a, s in spies.items()} == {
        ActionName.SUSPEND: Rung.SUSPEND,
        ActionName.ISOLATE_NETWORK: Rung.ISOLATE,
        ActionName.REVOKE_ACCESS: Rung.REVOKE,
        ActionName.SCALE_TO_ZERO: Rung.REVOKE,
        ActionName.TERMINATE: Rung.TERMINATE,
    }


def test_base_hooks_are_abstract() -> None:
    base = GuardedActuator(ActionName.SUSPEND, Rung.SUSPEND)
    with pytest.raises(NotImplementedError):
        base.apply(_order())
    with pytest.raises(NotImplementedError):
        base.revert(_order())


def test_capability_repr_is_opaque_and_issue_validates() -> None:
    assert repr(_issue_capability("dc-1", ActionName.SUSPEND, _target())) == "Capability(<opaque>)"
    with pytest.raises(ValueError):
        _issue_capability("nope", ActionName.SUSPEND, _target())
    with pytest.raises(TypeError):
        _issue_capability("dc-1", ActionName.SUSPEND, "t")  # type: ignore[arg-type]


def test_capability_cannot_be_copied_or_pickled() -> None:
    cap = _issue_capability("dc-1", ActionName.SUSPEND, _target())
    for clone in (copy.copy, copy.deepcopy, lambda c: pickle.loads(pickle.dumps(c))):
        with pytest.raises(TypeError):
            clone(cap)
    for proto in range(pickle.HIGHEST_PROTOCOL + 1):
        with pytest.raises(TypeError):
            pickle.dumps(cap, protocol=proto)


def test_capability_bound_to_target() -> None:
    spy = _spy()
    cap = _issue_capability("dc-1", ActionName.SUSPEND, _target())
    other = TargetRef(
        cluster="c1",
        namespace="agents",
        kind="Pod",
        name="p1",
        uid="99999999-2222-3333-4444-555555555555",
    )
    with pytest.raises(CapabilityRefused) as exc:
        spy.apply(ActionOrder("dc-1", other, cap))
    assert exc.value.reason == "foreign_capability"
    assert spy.calls == []
    spy.apply(ActionOrder("dc-1", _target(), cap))
    assert len(spy.calls) == 1
