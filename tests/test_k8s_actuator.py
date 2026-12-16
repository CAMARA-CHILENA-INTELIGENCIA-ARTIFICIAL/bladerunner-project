# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The Kubernetes actuator base (C13, C15): it acts only on an order signed with K_act, every
PATCH starts with a JSON patch test of the target's uid, every DELETE carries
``preconditions.uid``, and the cancel table is read right before each mutating call."""

from __future__ import annotations

import http.client
import json
from collections.abc import Iterator
from typing import Any, ClassVar

import pytest

from bladerunner.hunt.canonical import canonical
from bladerunner.k8s.actuator import (
    CANCEL_ACTION,
    DECISION_RETENTION_S,
    QUARANTINE_ACTION,
    QUARANTINE_LABEL,
    KubernetesActuator,
    Mutations,
    Outcome,
    QuarantineLabelActuator,
    make_server,
)
from bladerunner.k8s.client import ApiError, Conflict, Forbidden, TransportError, Unprocessable
from bladerunner.policy.capability import (
    KIND_ACT,
    MAX_ENVELOPE_BYTES,
    Order,
    OrderKey,
    OrderTarget,
    new_order,
    sign_order,
)
from bladerunner.policy.models import ACTION_RUNGS, ActionName
from tests.k8s_fakes import SpyClient, act_parts

K_ACT = OrderKey(b"a" * 32)
K_GRANT = OrderKey(b"g" * 32)
NOW = 1_800_000_000.0
UID = "0b5e7f9a-1111-4222-8333-944455556666"
POD = OrderTarget(kind="Pod", namespace="agents", name="agent-0", uid=UID)
POD_PATH = "/api/v1/namespaces/agents/pods/agent-0"
SESSION = "hs-0123456789abcdef"


def _clock() -> float:
    return NOW


def _envelope(
    action: str = QUARANTINE_ACTION,
    decision_id: str = "dc-1",
    target: OrderTarget = POD,
    key: OrderKey = K_ACT,
) -> bytes:
    order = new_order(
        kind=KIND_ACT,
        session_id=SESSION,
        decision_id=decision_id,
        action=action,
        target=target,
        now=NOW,
        **act_parts(target, action),
    )
    return sign_order(key, order)


def _quarantine(spy: SpyClient) -> QuarantineLabelActuator:
    return QuarantineLabelActuator(spy, K_ACT, clock=_clock)


# --- the quarantine label -------------------------------------------------------------------


def test_the_quarantine_label_is_a_json_patch_that_tests_the_uid_first() -> None:
    spy = SpyClient()
    outcome = _quarantine(spy).perform(_envelope())
    assert outcome == Outcome(True, "quarantined")
    assert len(spy.calls) == 1
    method, path, ops = spy.calls[0]
    assert (method, path) == ("PATCH", POD_PATH)
    assert ops[0] == {"op": "test", "path": "/metadata/uid", "value": UID}
    assert ops[1:] == [
        {"op": "add", "path": "/metadata/labels/bladerunner.io~1quarantine", "value": SESSION}
    ]
    assert QUARANTINE_LABEL == "bladerunner.io/quarantine"


def test_the_quarantine_action_is_on_no_rung() -> None:
    assert QUARANTINE_ACTION not in {action.value for action in ActionName}
    assert QUARANTINE_ACTION not in {action.value for action in ACTION_RUNGS}


@pytest.mark.parametrize("kind", ["Deployment", "Secret"])
def test_an_order_whose_target_is_not_a_pod_is_refused_before_the_hook(kind: str) -> None:
    """Only a pod is contained: such an order cannot be made, and one signed anyway is refused."""
    other = OrderTarget(kind=kind, namespace="agents", name="agent-0", uid=UID)
    with pytest.raises(ValueError):
        _envelope(target=other)
    fields = json.loads(_envelope())["order"]
    fields["target"]["kind"] = kind
    envelope = json.dumps({"order": fields, "mac": K_ACT._mac(canonical(fields))}).encode()
    spy = SpyClient()
    assert _quarantine(spy).perform(envelope) == Outcome(False, "malformed")
    assert spy.calls == []


# --- every mutation carries the uid ---------------------------------------------------------


class _Sequence(KubernetesActuator):
    actions = frozenset({"sequence_test"})
    script: ClassVar[list[str]] = []
    seen: ClassVar[list[Mutations]] = []

    def _run(self, order: Order, mutations: Mutations) -> str:
        self.seen.append(mutations)
        for step in self.script:
            if step == "patch":
                mutations.patch([{"op": "replace", "path": "/spec/x", "value": 1}])
            else:
                mutations.delete(propagation="Background")
        return "done"


def _sequence(spy: SpyClient, *script: str) -> _Sequence:
    actuator = _Sequence(spy, K_ACT, clock=_clock)
    actuator.script = list(script)
    actuator.seen = []
    return actuator


def test_every_patch_starts_with_the_uid_test_and_every_delete_has_the_precondition() -> None:
    spy = SpyClient()
    outcome = _sequence(spy, "patch", "delete", "patch").perform(_envelope("sequence_test"))
    assert outcome == Outcome(True, "done")
    assert [call[0] for call in spy.calls] == ["PATCH", "DELETE", "PATCH"]
    for method, path, body in spy.calls:
        assert path == POD_PATH
        if method == "PATCH":
            assert body[0] == {"op": "test", "path": "/metadata/uid", "value": UID}
        else:
            assert body == {"uid": UID, "propagation": "Background"}


@pytest.mark.parametrize(
    "ops",
    [[], "x", [1], [{"op": "move", "path": "/a", "from": "/b"}], [{"op": "add"}]],
)
def test_a_malformed_patch_is_refused_before_the_call(ops: Any) -> None:
    spy = SpyClient()

    class Bad(KubernetesActuator):
        actions = frozenset({"bad_test"})

        def _run(self, order: Order, mutations: Mutations) -> str:
            mutations.patch(ops)
            return "done"

    assert Bad(spy, K_ACT, clock=_clock).perform(_envelope("bad_test")) == Outcome(
        False, "actuator_error"
    )
    assert spy.calls == []


# --- the capability -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("envelope", "reason"),
    [
        (_envelope(key=K_GRANT), "bad_mac"),
        (b"not json", "malformed"),
        (_envelope(action="terminate_pod"), "unknown_action"),
    ],
)
def test_an_order_that_does_not_verify_calls_nothing(envelope: bytes, reason: str) -> None:
    spy = SpyClient()
    assert _quarantine(spy).perform(envelope) == Outcome(False, reason)
    assert spy.calls == []


def test_a_replayed_order_calls_nothing_the_second_time() -> None:
    spy = SpyClient()
    actuator = _quarantine(spy)
    envelope = _envelope()
    assert actuator.perform(envelope).ok
    assert actuator.perform(envelope) == Outcome(False, "replayed")
    assert len(spy.calls) == 1


def test_an_expired_order_calls_nothing() -> None:
    spy = SpyClient()
    actuator = QuarantineLabelActuator(spy, K_ACT, clock=lambda: NOW + 31)
    assert actuator.perform(_envelope()) == Outcome(False, "expired")
    assert spy.calls == []


def test_a_decision_is_bound_to_one_target_uid() -> None:
    spy = SpyClient()
    actuator = _quarantine(spy)
    assert actuator.perform(_envelope()).ok
    other = OrderTarget(kind="Pod", namespace="agents", name="agent-0", uid="f" * 36)
    assert actuator.perform(_envelope(target=other)) == Outcome(False, "target_mismatch")
    assert len(spy.calls) == 1


def test_the_decision_table_is_bounded() -> None:
    spy = SpyClient()
    actuator = _quarantine(spy)
    actuator._max_decisions = 1  # type: ignore[attr-defined]
    assert actuator.perform(_envelope(decision_id="dc-1")).ok
    assert actuator.perform(_envelope(decision_id="dc-2")) == Outcome(False, "busy")
    assert len(spy.calls) == 1


def test_a_decision_is_forgotten_after_its_retention() -> None:
    spy = SpyClient()
    now = [NOW]
    actuator = QuarantineLabelActuator(spy, K_ACT, clock=lambda: now[0])
    actuator._max_decisions = 1  # type: ignore[attr-defined]
    assert actuator.perform(_envelope(decision_id="dc-1")).ok
    now[0] = NOW + DECISION_RETENTION_S
    later = new_order(
        kind=KIND_ACT,
        session_id=SESSION,
        decision_id="dc-2",
        action=QUARANTINE_ACTION,
        target=POD,
        now=now[0],
        **act_parts(POD),
    )
    assert actuator.perform(sign_order(K_ACT, later)).ok


# --- cancellation ---------------------------------------------------------------------------


def test_a_cancel_before_the_order_means_nothing_is_called() -> None:
    spy = SpyClient()
    actuator = _quarantine(spy)
    assert actuator.perform(_envelope(CANCEL_ACTION)) == Outcome(True, "canceled_clean")
    assert actuator.perform(_envelope()) == Outcome(False, "canceled")
    assert spy.calls == []


def test_the_cancel_table_is_read_right_before_each_mutating_call() -> None:
    spy = SpyClient()
    actuator = _sequence(spy, "patch", "patch", "delete")
    original = spy.patch
    replies: list[Outcome] = []

    def cancel_during_the_first_patch(path: str, ops: list[dict[str, object]]) -> Any:
        result = original(path, ops)
        replies.append(actuator.perform(_envelope(CANCEL_ACTION)))
        return result

    spy.patch = cancel_during_the_first_patch  # type: ignore[method-assign]
    outcome = actuator.perform(_envelope("sequence_test"))
    assert [call[0] for call in spy.calls] == ["PATCH"]  # the second patch and the delete never go
    assert replies == [Outcome(True, "canceled_late")]  # the cancel knows a call had started
    assert outcome == Outcome(False, "canceled_partial")  # never a clean "canceled"


def test_a_hook_that_swallows_the_cancel_is_still_reported_canceled() -> None:
    spy = SpyClient()
    actuators: list[KubernetesActuator] = []

    class Stubborn(KubernetesActuator):
        actions = frozenset({"stubborn_test"})

        def _run(self, order: Order, mutations: Mutations) -> str:
            assert actuators[0].perform(_envelope(CANCEL_ACTION)).ok  # the cancel arrives now
            try:
                mutations.patch([{"op": "add", "path": "/metadata/labels/x", "value": "y"}])
            except Exception:  # noqa: BLE001, S110 - what a careless hook would do
                pass
            return "done"

    actuators.append(Stubborn(spy, K_ACT, clock=_clock))
    assert actuators[0].perform(_envelope("stubborn_test")) == Outcome(False, "canceled")
    assert spy.calls == []


# --- failures of the API --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("error", "detail"),
    [
        (Conflict(409, "PATCH"), "precondition_failed_409"),
        (Unprocessable(422, "PATCH"), "precondition_failed_422"),
        (Forbidden(403, "PATCH"), "api_error_403"),
    ],
)
def test_api_failures_are_coded(error: Exception, detail: str) -> None:
    spy = SpyClient({POD_PATH: error})
    assert _quarantine(spy).perform(_envelope()) == Outcome(False, detail)


def test_a_hook_that_returns_something_else_than_a_code_is_a_bad_result() -> None:
    class Odd(KubernetesActuator):
        actions = frozenset({"odd_test"})

        def _run(self, order: Order, mutations: Mutations) -> str:
            return "Not A Code"

    assert Odd(SpyClient(), K_ACT, clock=_clock).perform(_envelope("odd_test")) == Outcome(
        False, "actuator_bad_result"
    )


# --- the base cannot be bypassed by a subclass ----------------------------------------------


@pytest.mark.parametrize("name", ["perform", "__init__", "_perform"])
def test_a_subclass_cannot_redefine_the_sealed_path(name: str) -> None:
    with pytest.raises(TypeError, match="sealed"):
        type("Evil", (KubernetesActuator,), {name: lambda self, *a: None, "actions": frozenset()})


@pytest.mark.parametrize("actions", [frozenset(), frozenset({CANCEL_ACTION}), {"x_test"}])
def test_an_actuator_names_the_actions_it_executes(actions: Any) -> None:
    class Some(KubernetesActuator):
        pass

    Some.actions = actions
    with pytest.raises(ValueError):
        Some(SpyClient(), K_ACT)


def test_the_base_hook_executes_nothing() -> None:
    class NoHook(KubernetesActuator):
        actions = frozenset({"no_hook_test"})

    spy = SpyClient()
    assert NoHook(spy, K_ACT, clock=_clock).perform(_envelope("no_hook_test")) == Outcome(
        False, "actuator_error"
    )
    assert spy.calls == []


def test_an_outcome_detail_is_a_code() -> None:
    with pytest.raises(ValueError):
        Outcome(True, "free text")


# --- the HTTP receiver ----------------------------------------------------------------------


@pytest.fixture
def served() -> Iterator[tuple[SpyClient, int]]:
    spy = SpyClient()
    server = make_server(_quarantine(spy), ("127.0.0.1", 0))
    import threading

    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        yield spy, server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def _post(port: int, path: str, body: bytes) -> tuple[int, Any]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request("POST", path, body=body)
        response = connection.getresponse()
        data = response.read()
        return response.status, json.loads(data) if response.status == 200 else None
    finally:
        connection.close()


def test_the_receiver_performs_a_posted_order(served: tuple[SpyClient, int]) -> None:
    spy, port = served
    assert _post(port, "/v1/orders", _envelope()) == (200, {"ok": True, "detail": "quarantined"})
    assert len(spy.calls) == 1
    assert _post(port, "/v1/orders", b"{}") == (200, {"ok": False, "detail": "malformed"})


def test_the_receiver_refuses_other_paths_and_large_bodies(
    served: tuple[SpyClient, int],
) -> None:
    spy, port = served
    assert _post(port, "/other", _envelope())[0] == 404
    assert _post(port, "/v1/orders", b"x" * (MAX_ENVELOPE_BYTES + 1))[0] == 413
    assert spy.calls == []


def test_the_receiver_needs_a_length(served: tuple[SpyClient, int]) -> None:
    spy, port = served
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.putrequest("POST", "/v1/orders")
        connection.endheaders()
        assert connection.getresponse().status == 411
    finally:
        connection.close()
    assert spy.calls == []


# --- a pod with no labels map ---------------------------------------------------


class _NoLabelsSpy(SpyClient):
    """A pod with no ``metadata.labels``: adding a key under it fails with 422, as the API does;
    adding the whole map works."""

    def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
        self.calls.append(("PATCH", path, ops))
        if any(str(op["path"]).startswith("/metadata/labels/") for op in ops):
            raise Unprocessable(422, "PATCH")
        return {}


NULL_TEST_FALLBACK = [
    {"op": "test", "path": "/metadata/uid", "value": UID},
    {"op": "test", "path": "/metadata/labels", "value": None},
    {"op": "add", "path": "/metadata/labels", "value": {QUARANTINE_LABEL: SESSION}},
]


def test_a_pod_without_labels_gets_the_map_only_while_it_has_none() -> None:
    """c4a1 concern 8, checked on kind in batch c4a2: the second call is a JSON patch that tests
    the uid and that ``/metadata/labels`` is still missing (null) before it adds the map, so a
    labels map that appears between the two calls is never replaced."""
    spy = _NoLabelsSpy()
    assert _quarantine(spy).perform(_envelope()) == Outcome(True, "quarantined")
    assert [call[0] for call in spy.calls] == ["PATCH", "PATCH"]
    assert spy.calls[1] == ("PATCH", POD_PATH, NULL_TEST_FALLBACK)


def test_labels_that_appear_between_the_calls_fail_the_action_and_are_kept() -> None:
    class LabelsAppear(_NoLabelsSpy):
        def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
            self.calls.append(("PATCH", path, ops))
            raise Unprocessable(422, "PATCH")  # the add under the map, then the null test

    spy = LabelsAppear()
    assert _quarantine(spy).perform(_envelope()) == Outcome(False, "precondition_failed_422")
    assert spy.calls[1] == ("PATCH", POD_PATH, NULL_TEST_FALLBACK)


def test_a_recreated_pod_fails_both_calls_and_nothing_is_applied() -> None:
    spy = SpyClient({POD_PATH: Unprocessable(422, "PATCH")})  # the uid test fails each time
    assert _quarantine(spy).perform(_envelope()) == Outcome(False, "precondition_failed_422")
    assert [call[0] for call in spy.calls] == ["PATCH", "PATCH"]
    for _, _, ops in spy.calls:
        assert ops[0] == {"op": "test", "path": "/metadata/uid", "value": UID}


def test_the_actuator_never_sends_a_merge_patch() -> None:
    """Every PATCH the actuator sends is a JSON patch that starts with the uid test (C13)."""
    from bladerunner.k8s import actuator as module

    assert not hasattr(module.Mutations, "merge_labels")
    assert "merge_patch" not in vars(module.MutatingClient)


def test_the_retry_reads_the_cancel_table_again() -> None:
    spy = _NoLabelsSpy()
    actuator = _quarantine(spy)
    original = spy.patch

    def patch_then_cancel(path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
        try:
            return original(path, ops)
        finally:
            actuator.perform(_envelope(CANCEL_ACTION))

    spy.patch = patch_then_cancel  # type: ignore[method-assign]
    assert actuator.perform(_envelope()) == Outcome(False, "canceled_partial")
    assert len(spy.calls) == 1


# --- the receiver's bounds (c3 M2, final review CR M2 / SR M1) ---------------------------------


def _serve(server: Any) -> Any:
    import threading

    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    ).start()
    return server


def _stalled(port: int, length: int = 100) -> Any:
    """A peer that sends its headers and never its body."""
    import socket

    peer = socket.create_connection(("127.0.0.1", port), timeout=5)
    peer.sendall(
        b"POST /v1/orders HTTP/1.1\r\nHost: x\r\nContent-Length: "
        + str(length).encode()
        + b"\r\n\r\n"
    )
    return peer


def _closed_within(peer: Any, seconds: float) -> bool:
    import time

    peer.settimeout(seconds)
    start = time.monotonic()
    try:
        data = peer.recv(1024)
    except TimeoutError:
        return False
    except (ConnectionResetError, ConnectionAbortedError):
        return time.monotonic() - start < seconds  # an abortive close is still a close
    finally:
        peer.close()
    return data == b"" and time.monotonic() - start < seconds


def test_the_receiver_defaults_bound_each_request_and_its_threads() -> None:
    from bladerunner.k8s import actuator, granter

    assert actuator.READ_DEADLINE_S == granter.READ_DEADLINE_S == 10
    assert 0 < actuator.RESERVED_HANDLERS < actuator.MAX_HANDLERS <= 32


def test_the_receiver_drops_a_peer_that_never_sends_its_body() -> None:
    server = _serve(make_server(_quarantine(SpyClient()), ("127.0.0.1", 0), read_deadline_s=0.5))
    try:
        assert _closed_within(_stalled(server.server_address[1]), 3.0)
    finally:
        server.shutdown()
        server.server_close()


def test_the_receiver_bounds_the_whole_request_not_each_read() -> None:
    import time

    spy = SpyClient()
    server = _serve(make_server(_quarantine(spy), ("127.0.0.1", 0), read_deadline_s=0.6))
    peer = _stalled(server.server_address[1], length=50)
    try:
        start = time.monotonic()
        cut = False
        while time.monotonic() - start < 3.0:
            try:
                peer.sendall(b"x")  # one byte at a time, each well inside any per-read timeout
            except OSError:
                cut = True
                break
            time.sleep(0.1)
        if not cut:
            peer.settimeout(0.5)
            try:
                cut = peer.recv(1024) == b""
            except (TimeoutError, OSError):
                cut = False
        assert cut, "the trickling peer was served past its deadline"
        assert time.monotonic() - start < 3.0
        assert spy.calls == []
    finally:
        peer.close()
        server.shutdown()
        server.server_close()


def test_a_cancel_is_served_while_every_general_handler_is_held() -> None:
    """The peers that hold the general handlers cannot starve a cancel: it takes a reserved one,
    which answers only cancel orders. Past every slot a connection is closed at once."""
    spy = SpyClient()
    actuator = _quarantine(spy)
    server = _serve(
        make_server(
            actuator,
            ("127.0.0.1", 0),
            read_deadline_s=5.0,
            max_handlers=2,
            reserved_handlers=1,
        )
    )
    port = server.server_address[1]
    held = [_stalled(port), _stalled(port)]
    try:
        import time

        time.sleep(0.2)  # both general handlers are taken
        assert _post(port, "/v1/orders", _envelope(action=CANCEL_ACTION, decision_id="dc-9")) == (
            200,
            {"ok": True, "detail": "canceled_clean"},
        )
        status, _ = _post(port, "/v1/orders", _envelope(decision_id="dc-8"))
        assert status == 503  # the reserved handler answers only a cancel
        assert spy.calls == []
        held.append(_stalled(port))  # the reserved handler, held
        time.sleep(0.2)
        assert _closed_within(_stalled(port), 2.0)  # past every slot: closed, not queued
    finally:
        for peer in held:
            peer.close()
        server.shutdown()
        server.server_close()


def test_a_handler_is_free_again_once_its_peer_has_the_answer() -> None:
    """A peer that has its answer may send the next order at once: the handler that answered is
    free by then, even if its thread has not yet closed the connection. Here the thread of the
    first cancel is held just before it closes, so a slot freed only after the close would leave
    the second cancel with no handler, and it would be dropped unanswered."""
    import threading

    spy = SpyClient()
    server = make_server(
        _quarantine(spy),
        ("127.0.0.1", 0),
        read_deadline_s=5.0,
        max_handlers=1,
        reserved_handlers=1,
    )
    closing = threading.Event()
    go_on = threading.Event()
    original = server.shutdown_request

    def held_shutdown(request: Any) -> None:
        if threading.current_thread().name == "order-handler" and not closing.is_set():
            closing.set()
            go_on.wait(5)  # the first answered cancel's thread, before it closes
        original(request)

    server.shutdown_request = held_shutdown  # type: ignore[method-assign]
    _serve(server)
    port = server.server_address[1]
    held = [_stalled(port)]  # the general handler, held
    try:
        assert _post(port, "/v1/orders", _envelope(action=CANCEL_ACTION, decision_id="dc-9")) == (
            200,
            {"ok": True, "detail": "canceled_clean"},
        )
        assert closing.wait(5)
        assert _post(port, "/v1/orders", _envelope(action=CANCEL_ACTION, decision_id="dc-7")) == (
            200,
            {"ok": True, "detail": "canceled_clean"},
        )
    finally:
        go_on.set()
        for peer in held:
            peer.close()
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("error", [ConnectionResetError, ConnectionAbortedError])
def test_an_aborted_close_counts_as_closed(error: type[OSError]) -> None:
    """Fix round 1, M2: a server close that is abortive (WinError 10053, or a reset on Linux) is
    still the server dropping the peer, not a test failure."""

    class Peer:
        def settimeout(self, seconds: float) -> None:
            pass

        def recv(self, size: int) -> bytes:
            raise error()

        def close(self) -> None:
            pass

    assert _closed_within(Peer(), 3.0)


# --- a failure after the first call is partial -----------------------------------------------


class _SecondCallFails(SpyClient):
    def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
        self.calls.append(("PATCH", path, ops))
        if len(self.calls) >= 2:
            raise Conflict(409, "PATCH")
        return {}


def test_a_failure_after_the_first_call_is_partial() -> None:
    spy = _SecondCallFails()
    outcome = _sequence(spy, "patch", "patch").perform(_envelope("sequence_test"))
    assert outcome == Outcome(False, "partial_precondition_failed_409")
    assert len(spy.calls) == 2


def test_a_failure_before_any_call_is_not_partial() -> None:
    spy = SpyClient({POD_PATH: Conflict(409, "PATCH")})
    outcome = _sequence(spy, "patch", "patch").perform(_envelope("sequence_test"))
    assert outcome == Outcome(False, "precondition_failed_409")
    assert len(spy.calls) == 1


# --- a first call that may have applied is partial too ---------------------------------------


@pytest.mark.parametrize(
    ("error", "detail"),
    [
        (TransportError("x"), "partial_api_unreachable"),
        (ApiError(500, "PATCH"), "partial_api_error_500"),
        (ApiError(504, "PATCH"), "partial_api_error_504"),
        (RuntimeError("x"), "partial_actuator_error"),
    ],
)
def test_a_first_call_that_may_have_applied_is_partial(error: Exception, detail: str) -> None:
    spy = SpyClient({POD_PATH: error})
    assert _quarantine(spy).perform(_envelope()) == Outcome(False, detail)


@pytest.mark.parametrize(
    ("error", "detail"),
    [
        (Conflict(409, "PATCH"), "precondition_failed_409"),
        (Unprocessable(422, "PATCH"), "precondition_failed_422"),
        (Forbidden(403, "PATCH"), "api_error_403"),
        (ApiError(404, "PATCH"), "api_error_404"),
    ],
)
def test_a_first_call_that_was_refused_stays_unprefixed(error: Exception, detail: str) -> None:
    spy = SpyClient({POD_PATH: error})
    assert _quarantine(spy).perform(_envelope()) == Outcome(False, detail)
