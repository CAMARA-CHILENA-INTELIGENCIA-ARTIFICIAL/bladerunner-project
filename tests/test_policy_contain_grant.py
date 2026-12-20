# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The engine asks the granter for the session's contain binding once, when a signed promotion to
``enforce`` is accepted (ADR-015 item 4; C17): the actuator's ServiceAccount holds nothing at rest
and an ``observe`` session never holds contain rights. ``execute`` asks nothing: the actuator is
called only if that grant was granted; otherwise the action is not attempted and the session
records ``contain_not_granted``, or ``contain_grant_unknown`` if the binding may exist. Here ``ask_contain`` stands for the promotion's request."""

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
from tests.test_policy_grants import with_scope

K_ACT = OrderKey(b"a" * 32)
K_GRANT = OrderKey(b"g" * 32)
POD = OrderTarget(kind="Pod", namespace="agents", name="suspect-0", uid=UID)


class Granter:
    def __init__(self, rig: Rig, answer: tuple[bool, str]) -> None:
        self.rig = rig
        self.answer = answer
        self.orders: list[dict[str, Any]] = []
        self.actuator_calls_before: list[int] = []

    def __call__(self, url: str, envelope: bytes, timeout_s: float) -> tuple[Any, ...]:
        self.orders.append(json.loads(envelope)["order"])
        self.actuator_calls_before.append(len(self.rig.spies[ActionName.SUSPEND].calls))
        return with_scope(envelope, self.answer)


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


def _promoted(rig: Rig, sender: GrantSender) -> tuple[str, str]:
    """What the promotion asks the granter (``EngineSessions.promote``)."""
    until = int(rig.session.expires_at.timestamp())
    return sender.ask_contain(rig.session.info.session_id, until, wait_s=5)


def _decided(rig: Rig) -> Any:
    record = rig.engine.propose(rig.proposal())
    return rig.engine.decide(record.proposal_id)


def test_the_contain_binding_is_granted_before_the_actuator_is_called() -> None:
    rig, sender, granter = _rig((True, "granted"))
    sender.start()
    try:
        assert _promoted(rig, sender) == ("granted", "granted")
        result = rig.engine.execute(_decided(rig))
    finally:
        sender.close()
    assert result.ok
    (order,) = granter.orders  # execute asked nothing more
    assert order["action"] == "grant_contain"
    assert order["promoted"] is True
    assert order["session_id"] == rig.session.info.session_id
    assert order["expires_at"] == int(rig.session.expires_at.timestamp())
    assert granter.actuator_calls_before == [0]
    assert len(rig.spies[ActionName.SUSPEND].calls) == 1


def _orders_sent(rig: Rig) -> list[dict[str, Any]]:
    """The orders the engine signed, as the spy actuator got them."""
    calls = rig.spies[ActionName.SUSPEND].calls
    return [json.loads(order.signed or b"{}")["order"] for _, order in calls]


def test_the_order_carries_the_scope_the_granter_answered_and_the_narrow_form() -> None:
    rig, sender, _ = _rig((True, "granted"))
    owners: dict[str, object] = {
        "replicaset": {"name": "suspect-7d9f", "uid": "1111-aaaa"},
        "deployment": {"name": "suspect", "uid": "2222-bbbb"},
        "hpa": {"name": "suspect-hpa", "uid": "3333-cccc"},
    }
    post = sender._post

    def with_owners(url: str, envelope: bytes, timeout_s: float) -> tuple[Any, ...]:
        ok, detail, scope = post(url, envelope, timeout_s)
        assert isinstance(scope, dict)
        flux = {"deployment": "gitops_object_held", "hpa": "no_sign_of_flux"}
        return ok, detail, {**scope, **owners, "gitops": flux}

    sender._post = with_owners
    sender.start()
    try:
        assert _promoted(rig, sender) == ("granted", "granted")
        before = int(rig.clock.now().timestamp())
        assert rig.engine.execute(_decided(rig)).ok
    finally:
        sender.close()
    (order,) = _orders_sent(rig)
    assert order["scope"] == {
        "pod": {"name": POD.name, "uid": POD.uid},
        **owners,
        "gitops": ["deployment"],  # only what the grant declared: the actuator freezes no other
    }
    assert order["isolation"] == {"form": "narrow", "hash": None}
    assert before <= order["issued_at"] <= int(rig.clock.now().timestamp())


def test_no_action_runs_on_a_contain_grant_whose_scope_is_not_known() -> None:
    rig, sender, _ = _rig((True, "granted"))
    sender.start()
    try:
        _promoted(rig, sender)
        sender._scopes.clear()
        result = rig.engine.execute(_decided(rig))
    finally:
        sender.close()
    assert (result.ok, result.detail) == (False, "contain_scope_missing")
    assert rig.spies[ActionName.SUSPEND].calls == []


def test_without_a_grant_sender_the_order_names_the_target_pod_only() -> None:
    rig = Rig(order_key=K_ACT)
    assert rig.engine.execute(_decided(rig)).ok
    (order,) = _orders_sent(rig)
    assert order["scope"] == {
        "pod": {"name": POD.name, "uid": POD.uid},
        "replicaset": None,
        "deployment": None,
        "hpa": None,
        "gitops": [],
    }


def test_contain_is_never_granted_without_promotion() -> None:
    # An enforce session that no promotion took there (in process) asks nothing at execute: no
    # grant was made, so the actuator is not called and the action is recorded as not granted.
    rig, sender, granter = _rig((True, "granted"))
    sender.start()
    try:
        result = rig.engine.execute(_decided(rig))
    finally:
        sender.close()
    assert (result.ok, result.detail) == (False, CONTAIN_NOT_GRANTED)
    assert granter.orders == []
    assert rig.spies[ActionName.SUSPEND].calls == []
    assert rig.session.state is State.VERIFYING


def test_a_contain_binding_not_granted_stops_the_action() -> None:
    rig, sender, _ = _rig((False, "api_error_403"))
    sender.start()
    try:
        assert _promoted(rig, sender) == ("refused", "api_error_403")
        result = rig.engine.execute(_decided(rig))
    finally:
        sender.close()
    assert (result.ok, result.detail) == (False, CONTAIN_NOT_GRANTED)
    assert rig.spies[ActionName.SUSPEND].calls == []
    assert rig.session.state is State.VERIFYING  # action_finished recorded, ok false


def test_an_unknown_contain_grant_calls_no_actuator_and_is_recorded_as_unknown() -> None:
    """The order left and no usable answer came: the binding may exist. No actuator is called,
    and ``action_finished`` says unknown, never that contain was not granted."""
    rig, sender, _ = _rig((False, "api_unreachable"))
    sender.start()
    try:
        assert _promoted(rig, sender) == ("unknown", "api_unreachable")
        result = rig.engine.execute(_decided(rig))
    finally:
        sender.close()
    assert (result.ok, result.detail) == (False, "contain_grant_unknown")
    assert rig.spies[ActionName.SUSPEND].calls == []
    finished = [
        payload
        for _, type_, payload in rig.recorder.events
        if type_ == "transition" and payload["event"] == "action_finished"
    ]
    assert [p["result"] for p in finished] == ["contain_grant_unknown"]
    assert rig.session.state is State.VERIFYING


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


def test_a_second_action_in_the_session_finds_its_contain_binding_granted() -> None:
    """As amended by ADR-015, the contain binding granted at the promotion is the
    one every action of the session uses; no execute asks for it again."""
    from bladerunner.k8s.client import Conflict
    from bladerunner.k8s.granter import Granter as RealGranter
    from tests.k8s_fakes import SpyClient

    rig = Rig(order_key=K_ACT)
    session_id = rig.session.info.session_id
    spy = SpyClient()
    granter = RealGranter(
        spy, K_GRANT, namespaces=frozenset({"agents"}), clock=lambda: rig.clock.now().timestamp()
    )

    class Api(SpyClient):
        """The binding is created once; the next POST answers 409 and a GET returns it."""

        def __init__(self) -> None:
            super().__init__()
            self.made: dict[str, Any] = {}

        def create(self, path: str, obj: Any) -> dict[str, Any]:
            super().create(path, obj)
            name = f"{path}/{obj['metadata']['name']}"  # a Role and its binding share a name
            if name in self.made:
                raise Conflict(409, "POST")
            self.made[name] = obj
            return obj

        def get(self, path: str, query: Any = None) -> dict[str, Any]:
            self.calls.append(("GET", path, query))
            if path == f"/api/v1/namespaces/agents/pods/{POD.name}":  # the granter's own read
                return {"metadata": {"name": POD.name, "uid": POD.uid}}
            if path.endswith("/roles"):  # the contain Roles of the namespace: none of another
                return {"items": []}
            return self.made[path]

    api = Api()
    granter._client = api

    def post(url: str, envelope: bytes, timeout_s: float) -> tuple[Any, ...]:
        outcome = granter.perform(envelope)
        return outcome.ok, outcome.detail, outcome.scope

    sender = GrantSender(
        K_GRANT,
        "http://granter:8080",
        post=post,
        clock=lambda: rig.clock.now().timestamp(),
        poll_s=0.01,
    )
    sender.register(session_id, lambda: POD)
    rig.engine._grant_sender = sender
    sender.start()
    try:
        until = int(rig.session.expires_at.timestamp())
        assert sender.ask_contain(session_id, until, wait_s=5)[0] == "granted"
        first = _decided(rig)
        assert rig.engine.execute(first).ok
        assert rig.engine.verify(first).held
        rig.engine.continue_hunt(first)
        record = rig.engine.propose(rig.proposal(rung=2))
        second = rig.engine.decide(record.proposal_id)
        result = rig.engine.execute(second)
    finally:
        sender.close()
    assert result.ok, result
    assert [o for s, a, o in sender.outcomes() if a == "grant_contain"] == ["granted"]
    rbac = "/apis/rbac.authorization.k8s.io/v1/namespaces/agents"
    assert list(api.made) == [  # the contain Role and its binding, made once
        f"{rbac}/roles/br-{session_id}-contain",
        f"{rbac}/rolebindings/br-{session_id}-contain",
    ]
