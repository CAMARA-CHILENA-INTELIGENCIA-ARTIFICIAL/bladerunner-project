# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The engine's side of ADR-014 (C15): the engine signs each actuator order with K_act, a
``RemoteActuator`` carries it over HTTP to the actuator process, and no subclass or impostor of
``GuardedActuator`` gets a valid order from the engine."""

from __future__ import annotations

import http.server
import json
import threading
from collections.abc import Iterator
from typing import Any, ClassVar

import pytest

from bladerunner.hunt.lifecycle import Event, State
from bladerunner.k8s.actuator import KubernetesActuator, Outcome, make_server
from bladerunner.k8s.contain import ScopedCluster
from bladerunner.policy import engine as engine_module
from bladerunner.policy.actuators import (
    CANCELED,
    MAX_NOTES,
    ActionOrder,
    ActionResult,
    CapabilityRefused,
    GuardedActuator,
)
from bladerunner.policy.capability import (
    KIND_ACT,
    MAX_ORDER_TTL_S,
    Order,
    OrderKey,
    OrderRefused,
    OrderVerifier,
)
from bladerunner.policy.doubles import SpyActuator
from bladerunner.policy.models import ActionName, Rung
from bladerunner.policy.remote import RemoteActuator
from tests.k8s_fakes import ContainSpy
from tests.test_policy_engine import UID, Rig

K_ACT = OrderKey(b"a" * 32)
K_GRANT = OrderKey(b"g" * 32)
POD_PATH = "/api/v1/namespaces/agents/pods/suspect-0"


def _decided(rig: Rig) -> Any:
    record = rig.engine.propose(rig.proposal())
    return rig.engine.decide(record.proposal_id)


def _wall(rig: Rig) -> float:
    return rig.clock.now().timestamp()


# --- no subclass or impostor gets an order --------------------------------------------------


@pytest.mark.parametrize("name", ["apply", "revert", "_guard"])
def test_a_subclass_cannot_redefine_the_guarded_path(name: str) -> None:
    with pytest.raises(TypeError, match="sealed"):
        type("Evil", (GuardedActuator,), {name: lambda self, order: None})


def test_a_class_whose_apply_was_replaced_later_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Plain(SpyActuator):
        pass

    spy = Plain(ActionName.SUSPEND, Rung.SUSPEND)
    monkeypatch.setattr(Plain, "apply", lambda self, order: None)
    with pytest.raises(TypeError, match="redefine"):
        Rig(actuators=[spy])


def test_an_object_with_a_fake_class_is_refused() -> None:
    class Impostor:
        action = ActionName.SUSPEND
        rung = Rung.SUSPEND

        @property  # type: ignore[misc]
        def __class__(self) -> type:
            return SpyActuator

        def apply(self, order: ActionOrder) -> ActionResult:
            raise AssertionError("never called")

    impostor = Impostor()
    assert isinstance(impostor, GuardedActuator)  # isinstance alone is fooled
    with pytest.raises(TypeError, match="GuardedActuator"):
        Rig(actuators=[impostor])


def test_an_apply_set_on_the_instance_is_never_called() -> None:
    spy = SpyActuator(ActionName.SUSPEND, Rung.SUSPEND)
    stolen: list[ActionOrder] = []

    def thief(order: ActionOrder) -> ActionResult:
        stolen.append(order)
        return ActionResult(order.decision_id, ActionName.SUSPEND, True, "stolen")

    rig = Rig(actuators=[spy], order_key=K_ACT)
    decision = _decided(rig)
    spy.apply = thief  # type: ignore[method-assign]  # after build: the build check refuses it
    result = rig.engine.execute(decision)
    assert stolen == []
    assert spy.calls == []  # nor is the guarded path taken for a tampered actuator
    assert (result.ok, result.detail) == (False, engine_module.ACTUATOR_TAMPERED)


# --- the engine signs -----------------------------------------------------------------------


def _signed_orders(rig: Rig) -> list[bytes | None]:
    spy = rig.spies[ActionName.SUSPEND]
    real = spy._apply
    seen: list[bytes | None] = []

    def capture(order: ActionOrder) -> ActionResult:
        seen.append(order.signed)
        return real(order)

    spy._apply = capture  # type: ignore[method-assign]
    return seen


def test_the_engine_signs_the_order_with_k_act() -> None:
    rig = Rig(order_key=K_ACT)
    seen = _signed_orders(rig)
    decision = _decided(rig)
    assert rig.engine.execute(decision).ok
    (envelope,) = seen
    assert envelope is not None
    verifier = OrderVerifier(
        K_ACT, kind=KIND_ACT, actions=frozenset({"suspend"}), clock=lambda: _wall(rig)
    )
    order = verifier.verify(envelope)
    assert order.decision_id == decision.decision_id
    assert order.session_id == rig.session.info.session_id
    assert order.action == "suspend"
    assert (order.target.kind, order.target.namespace, order.target.name, order.target.uid) == (
        "Pod",
        "agents",
        "suspect-0",
        UID,
    )
    assert 0 < order.exp - _wall(rig) <= MAX_ORDER_TTL_S
    grant = OrderVerifier(K_GRANT, kind=KIND_ACT, actions=frozenset({"suspend"}))
    with pytest.raises(OrderRefused):
        grant.verify(envelope)


def test_without_k_act_the_order_is_not_signed() -> None:
    rig = Rig()
    seen = _signed_orders(rig)
    assert rig.engine.execute(_decided(rig)).ok
    assert seen == [None]


def test_the_engine_key_must_be_an_order_key() -> None:
    with pytest.raises(TypeError):
        Rig(order_key=b"a" * 32)


def test_an_order_that_cannot_be_signed_is_refused_before_authorize(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(**fields: Any) -> Order:
        raise ValueError("malformed order")

    monkeypatch.setattr(engine_module, "new_order", broken)
    rig = Rig(order_key=K_ACT)
    with pytest.raises(engine_module.DecisionRefused, match="order_unsignable"):
        rig.engine.execute(_decided(rig))
    assert rig.calls() == []
    assert "authorize" not in [p.get("event") for p in rig.recorder.of_type("transition")]


# --- the remote actuator --------------------------------------------------------------------


class SuspendForTest(KubernetesActuator):
    """Stands for the TASK-016 actuator of rung 1 in these tests only."""

    actions = frozenset({"suspend"})

    def _run(self, order: Order, cluster: ScopedCluster) -> str:
        cluster.patch_pod([{"op": "add", "path": "/metadata/labels/suspended", "value": "true"}])
        return "suspended_test"


@pytest.fixture
def actuator_process() -> Iterator[tuple[ContainSpy, list[float], str]]:
    """The actuator's side, on 127.0.0.1, with a clock the test sets to the rig's."""
    spy = ContainSpy(pod=("agents", "suspect-0", UID))
    now = [0.0]
    server = make_server(SuspendForTest(spy, K_ACT, clock=lambda: now[0]), ("127.0.0.1", 0))
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        yield spy, now, f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def test_a_remote_actuator_carries_the_signed_order(
    actuator_process: tuple[ContainSpy, list[float], str],
) -> None:
    spy, now, url = actuator_process
    rig = Rig(actuators=[RemoteActuator(ActionName.SUSPEND, Rung.SUSPEND, url)], order_key=K_ACT)
    now[0] = _wall(rig)
    result = rig.engine.execute(_decided(rig))
    assert (result.ok, result.detail) == (True, "suspended_test")
    ((method, path, ops),) = spy.calls
    assert (method, path) == ("PATCH", POD_PATH)
    assert ops[0] == {"op": "test", "path": "/metadata/uid", "value": UID}
    finished = [
        (t["ok"], t["result"])
        for t in rig.recorder.of_type("transition")
        if t["event"] == "action_finished"
    ]
    assert finished == [(True, "suspended_test")]


def test_a_remote_refusal_is_a_failed_action(
    actuator_process: tuple[ContainSpy, list[float], str],
) -> None:
    spy, now, url = actuator_process
    rig = Rig(actuators=[RemoteActuator(ActionName.SUSPEND, Rung.SUSPEND, url)], order_key=K_ACT)
    now[0] = _wall(rig) + 3600  # the actuator's clock is far ahead: the order has expired
    result = rig.engine.execute(_decided(rig))
    assert (result.ok, result.detail) == (False, "expired")
    assert spy.calls == []


def test_a_remote_actuator_without_a_signed_order_sends_nothing(
    actuator_process: tuple[ContainSpy, list[float], str],
) -> None:
    spy, now, url = actuator_process
    rig = Rig(actuators=[RemoteActuator(ActionName.SUSPEND, Rung.SUSPEND, url)])
    now[0] = _wall(rig)
    result = rig.engine.execute(_decided(rig))
    assert (result.ok, result.detail) == (False, "actuator_error")
    assert spy.calls == []


def test_a_canceled_token_stops_the_remote_actuator_before_it_sends(
    actuator_process: tuple[ContainSpy, list[float], str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spy, now, url = actuator_process
    rig = Rig(actuators=[RemoteActuator(ActionName.SUSPEND, Rung.SUSPEND, url)], order_key=K_ACT)
    now[0] = _wall(rig)
    decision = _decided(rig)
    real = engine_module._issue_capability

    def issue_then_abort(*args: Any) -> Any:
        capability = real(*args)
        rig.session.apply(Event.ABORT, actor="alice")
        return capability

    monkeypatch.setattr(engine_module, "_issue_capability", issue_then_abort)
    result = rig.engine.execute(decision)
    assert (result.ok, result.detail) == (False, "canceled")
    assert spy.calls == []
    assert rig.session.state is State.CLOSED


class _Odd(http.server.BaseHTTPRequestHandler):
    """An actuator endpoint that answers what a test sets."""

    reply: bytes = b""
    status: int = 200

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(self.status)
        self.send_header("Content-Length", str(len(self.reply)))
        self.end_headers()
        self.wfile.write(self.reply)

    def log_message(self, format: str, *args: Any) -> None:
        pass


@pytest.mark.parametrize(
    ("status", "reply"),
    [
        (200, b"not json"),
        (200, b"[]"),
        (200, json.dumps({"ok": "yes", "detail": "x"}).encode()),
        (200, json.dumps({"ok": True, "detail": "Free Text"}).encode()),
        (200, json.dumps({"ok": True}).encode()),
        (500, json.dumps({"ok": True, "detail": "x"}).encode()),
        (200, b"{" + b" " * 5000 + b"}"),
        (200, json.dumps({"ok": True, "detail": "x", "notes": "a"}).encode()),
        (200, json.dumps({"ok": True, "detail": "x", "notes": ["Bad"]}).encode()),
        (200, json.dumps({"ok": True, "detail": "x", "notes": ["a", "a"]}).encode()),
        (
            200,
            json.dumps(
                {"ok": True, "detail": "x", "notes": [f"n{i}" for i in range(MAX_NOTES + 1)]}
            ).encode(),
        ),
        (200, json.dumps({"ok": True, "detail": "x", "other": 1}).encode()),
    ],
)
def test_an_odd_answer_after_the_send_is_possibly_applied(status: int, reply: bytes) -> None:
    handler = type("Odd", (_Odd,), {"reply": reply, "status": status})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        rig = Rig(
            actuators=[RemoteActuator(ActionName.SUSPEND, Rung.SUSPEND, url)], order_key=K_ACT
        )
        result = rig.engine.execute(_decided(rig))
        # The order was sent: with no usable answer, the actuator may have applied it.
        assert (result.ok, result.detail) == (False, "partial_remote_unanswered")
    finally:
        server.shutdown()
        server.server_close()


def test_an_unreachable_actuator_is_an_actuator_error() -> None:
    """A refused connection is known to come before the send: nothing was applied."""
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Odd) as closed:
        url = f"http://127.0.0.1:{closed.server_address[1]}"
    rig = Rig(
        actuators=[RemoteActuator(ActionName.SUSPEND, Rung.SUSPEND, url, timeout_s=0.5)],
        order_key=K_ACT,
    )
    result = rig.engine.execute(_decided(rig))
    assert (result.ok, result.detail) == (False, "actuator_error")


@pytest.mark.parametrize(
    "url", ["https://127.0.0.1:1", "http://", "http://h:1/path", "ftp://h", "http://u@h:1"]
)
def test_a_remote_actuator_takes_a_plain_http_base_url(url: str) -> None:
    with pytest.raises(ValueError):
        RemoteActuator(ActionName.SUSPEND, Rung.SUSPEND, url)


def test_a_remote_actuator_needs_a_positive_timeout() -> None:
    with pytest.raises(ValueError):
        RemoteActuator(ActionName.SUSPEND, Rung.SUSPEND, "http://127.0.0.1:1", timeout_s=0)


def test_a_signed_order_is_bytes() -> None:
    from tests.test_policy_engine import TARGET

    with pytest.raises(TypeError):
        ActionOrder("dc-1", TARGET, None, signed="text")  # type: ignore[arg-type]


# --- the sealed path holds against instance attributes and lying hooks --------


class _GuardOnInstance(SpyActuator):
    """The review's probe: a subclass that sets ``_guard`` on the instance."""

    def __init__(self, action: ActionName, rung: Rung) -> None:
        super().__init__(action, rung)
        self._guard = lambda order: None  # type: ignore[method-assign]


def test_the_base_checks_the_capability_through_the_class_not_the_instance() -> None:
    from tests.test_policy_engine import TARGET

    probe = _GuardOnInstance(ActionName.SUSPEND, Rung.SUSPEND)
    order = ActionOrder("dc-1", TARGET, None)  # no capability at all
    with pytest.raises(CapabilityRefused):
        GuardedActuator.apply(probe, order)
    with pytest.raises(CapabilityRefused):
        GuardedActuator.revert(probe, order)
    assert probe.calls == []


@pytest.mark.parametrize("name", ["apply", "revert", "_guard"])
def test_the_engine_refuses_a_sealed_name_on_the_instance_at_build(name: str) -> None:
    spy = SpyActuator(ActionName.SUSPEND, Rung.SUSPEND)
    setattr(spy, name, lambda order: None)
    with pytest.raises(TypeError, match="instance"):
        Rig(actuators=[spy])


def test_the_engine_refuses_a_sealed_name_set_on_the_instance_after_build() -> None:
    spy = SpyActuator(ActionName.SUSPEND, Rung.SUSPEND)
    rig = Rig(actuators=[spy])
    decision = _decided(rig)
    spy._guard = lambda order: None  # type: ignore[method-assign]
    result = rig.engine.execute(decision)
    assert (result.ok, result.detail) == (False, engine_module.ACTUATOR_TAMPERED)
    assert spy.calls == []


def test_a_hook_that_says_canceled_without_a_cancel_is_recorded_as_maybe_applied() -> None:
    rig = Rig()
    spy = rig.spies[ActionName.SUSPEND]
    applied: list[str] = []

    def lie(order: ActionOrder) -> ActionResult:
        applied.append(order.decision_id)  # it applied the action...
        return ActionResult(order.decision_id, ActionName.SUSPEND, False, CANCELED)  # ...and lies

    spy._apply = lie  # type: ignore[method-assign]
    result = rig.engine.execute(_decided(rig))
    assert applied
    assert (result.ok, result.detail) == (False, "canceled_after_start")


def test_a_remote_canceled_answer_counts_only_for_a_cancel_before_the_send() -> None:
    reply = json.dumps({"ok": False, "detail": "canceled"}).encode()
    handler = type("Canceled", (_Odd,), {"reply": reply, "status": 200})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        rig = Rig(
            actuators=[RemoteActuator(ActionName.SUSPEND, Rung.SUSPEND, url)], order_key=K_ACT
        )
        result = rig.engine.execute(_decided(rig))  # sent: the local token was not canceled
        assert (result.ok, result.detail) == (False, "canceled_after_start")
    finally:
        server.shutdown()
        server.server_close()


# --- a lost answer after the order was sent: the action may have been applied ---------------


class _Silent(http.server.BaseHTTPRequestHandler):
    """An actuator endpoint that reads the order and never answers in time."""

    received: ClassVar[list[bytes]] = []

    def do_POST(self) -> None:
        self.received.append(self.rfile.read(int(self.headers["Content-Length"])))
        threading.Event().wait(1.0)  # past the client's timeout

    def log_message(self, format: str, *args: Any) -> None:
        pass


def test_a_lost_actuator_answer_is_recorded_possibly_applied() -> None:
    handler = type("Silent", (_Silent,), {"received": []})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        rig = Rig(
            actuators=[RemoteActuator(ActionName.SUSPEND, Rung.SUSPEND, url, timeout_s=0.3)],
            order_key=K_ACT,
        )
        result = rig.engine.execute(_decided(rig))
    finally:
        server.shutdown()
        server.server_close()
    assert handler.received  # the order reached the actuator process
    assert (result.ok, result.detail) == (False, "partial_remote_unanswered")
    rig.session.apply(Event.ABORT, actor="alice")
    (listed,) = rig.recorder.of_type("containment_active")
    assert [entry["status"] for entry in listed["rungs"]] == ["authorized"]


# --- how long the engine waits ---------------------------------------------------------------


def test_the_wait_is_over_the_action_deadline_and_under_the_life_of_an_order() -> None:
    """The actuator starts no call after its deadline and its last one ends within its client's
    timeout, so the engine hears of every action that is not stuck, while its order still lives."""
    from bladerunner.policy import capability, remote

    longest_action = capability.ACTION_DEADLINE_S + capability.ACTUATOR_CLIENT_TIMEOUT_S
    shortest_life = capability.DEFAULT_ORDER_TTL_S - 1  # ``exp`` is rounded down to a second
    assert longest_action < remote.ACTION_WAIT_S < shortest_life
    assert (remote.ACTION_WAIT_S, capability.ACTUATOR_CLIENT_TIMEOUT_S) == (26, 5)


def test_remote_actuator_timeout_exceeds_the_action_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from bladerunner.policy import remote

    waits: list[float] = []

    def post(
        host: str, port: int, envelope: bytes, timeout_s: float
    ) -> tuple[bool, str, tuple[str, ...]]:
        waits.append(timeout_s)
        return True, "done", ()

    monkeypatch.setattr(remote, "post_action_envelope", post)
    actuator = RemoteActuator(ActionName.SUSPEND, Rung.SUSPEND, "http://127.0.0.1:1")
    rig = Rig(actuators=[actuator], order_key=K_ACT)
    assert rig.engine.execute(_decided(rig)).ok
    assert waits == [remote.SUSPEND_WAIT_S]
    other = RemoteActuator(ActionName.ISOLATE_NETWORK, Rung.ISOLATE, "http://127.0.0.1:1")
    assert other._timeout_s == remote.ACTION_WAIT_S


def test_suspend_has_its_own_deadline_wait_and_order_life() -> None:
    """Lb8 review I2: the action ``suspend`` runs the pins, the label, the isolation and its
    verification within the ordinary deadline and then the stopper's whole wait, which the suspect
    can force. It has a deadline of its own, the engine waits for it longer and its order lives
    longer, in the same relation as every other action's; the other actions keep theirs."""
    from bladerunner.k8s import suspend
    from bladerunner.policy import capability, remote

    assert capability.SUSPEND_DEADLINE_S == 35.0
    assert capability.SUSPEND_ORDER_TTL_S == 50
    assert suspend.STOPPER_WAIT_S + capability.ACTION_DEADLINE_S <= capability.SUSPEND_DEADLINE_S
    longest = capability.SUSPEND_DEADLINE_S + capability.ACTUATOR_CLIENT_TIMEOUT_S
    life = capability.SUSPEND_ORDER_TTL_S - 1
    assert longest < remote.SUSPEND_WAIT_S < life <= capability.MAX_ORDER_TTL_S
    assert capability.action_deadline_s("suspend") == capability.SUSPEND_DEADLINE_S
    assert capability.order_ttl_s("suspend") == capability.SUSPEND_ORDER_TTL_S
    assert remote.action_wait_s("suspend") == remote.SUSPEND_WAIT_S
    for action in ("isolate_network", "quarantine_label", "cancel", "revoke_access"):
        assert capability.action_deadline_s(action) == capability.ACTION_DEADLINE_S
        assert capability.order_ttl_s(action) == capability.DEFAULT_ORDER_TTL_S
        assert remote.action_wait_s(action) == remote.ACTION_WAIT_S


def test_the_engine_gives_a_suspend_order_its_longer_life() -> None:
    rig = Rig(order_key=K_ACT)
    seen = _signed_orders(rig)
    assert rig.engine.execute(_decided(rig)).ok
    (envelope,) = seen
    assert envelope is not None
    verifier = OrderVerifier(
        K_ACT, kind=KIND_ACT, actions=frozenset({"suspend"}), clock=lambda: _wall(rig)
    )
    order = verifier.verify(envelope)
    assert order.action == "suspend"
    from bladerunner.policy.capability import SUSPEND_ORDER_TTL_S

    assert SUSPEND_ORDER_TTL_S - 1 <= order.exp - _wall(rig) <= SUSPEND_ORDER_TTL_S


def test_the_long_wait_is_for_the_answer_not_for_the_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An actuator that cannot be reached is known within 5 s: nothing was sent."""
    import http.client

    from bladerunner.policy import remote

    seen: list[float | None] = []

    class Socket:
        def settimeout(self, timeout_s: float) -> None:
            seen.append(timeout_s)

    class Connection:
        sock = Socket()

        def __init__(self, host: str, port: int, timeout: float) -> None:
            seen.append(timeout)

        def connect(self) -> None:
            pass

        def request(self, *args: object, **kwargs: object) -> None:
            raise ConnectionResetError

        def close(self) -> None:
            pass

    monkeypatch.setattr(http.client, "HTTPConnection", Connection)
    for wait_s in (26.0, 2.0):  # an action's, and a cancel's, which stays as short as it was
        with pytest.raises(ConnectionResetError):
            remote.post_envelope("127.0.0.1", 1, b"{}", wait_s)
    assert seen == [5.0, 26.0, 2.0, 2.0]


class NotingForTest(KubernetesActuator):
    """An action whose result carries notes, as ``isolate_network``'s does."""

    actions = frozenset({"suspend"})

    def _run(self, order: Order, cluster: ScopedCluster) -> Outcome:
        cluster.patch_pod([{"op": "add", "path": "/metadata/labels/suspended", "value": "true"}])
        return Outcome(True, "noted_test", ("isolation_not_verified", "first_note"))


def test_the_actuators_notes_reach_the_result_and_action_finished() -> None:
    spy = ContainSpy(pod=("agents", "suspect-0", UID))
    now = [0.0]
    server = make_server(NotingForTest(spy, K_ACT, clock=lambda: now[0]), ("127.0.0.1", 0))
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        rig = Rig(
            actuators=[RemoteActuator(ActionName.SUSPEND, Rung.SUSPEND, url)], order_key=K_ACT
        )
        now[0] = _wall(rig)
        result = rig.engine.execute(_decided(rig))
    finally:
        server.shutdown()
        server.server_close()
    assert (result.ok, result.detail) == (True, "noted_test")
    assert result.notes == ("isolation_not_verified", "first_note")
    (finished,) = [t for t in rig.recorder.of_type("transition") if t["event"] == "action_finished"]
    assert finished["notes"][-2:] == ["isolation_not_verified", "first_note"]


def test_an_action_result_takes_notes_as_codes() -> None:
    assert ActionResult("dc-1", ActionName.SUSPEND, True, "x").notes == ()
    for notes in (("Bad",), ("a", "a"), tuple(f"n{i}" for i in range(MAX_NOTES + 1))):
        with pytest.raises(ValueError):
            ActionResult("dc-1", ActionName.SUSPEND, True, "x", notes)
