# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The granter's receiver (ADR-014, D5; C16 and C17): it acts only on an order signed with
``K_grant``, of a kind it executes, once and before it expires, in a huntable namespace.
``grant_observe`` and ``grant_contain`` create the session's binding of that mode, ``regrant``
deletes and creates each one again with the order's expiry, and ``revoke`` deletes them."""

from __future__ import annotations

import http.client
import json
import socket
import threading
from collections.abc import Iterator
from typing import Any

import pytest

from bladerunner.k8s.client import ApiError, Conflict, Forbidden, NotFound, TransportError
from bladerunner.k8s.granter import (
    GRANT_ACTIONS,
    SESSION_LABEL,
    Granter,
    GrantOutcome,
    make_server,
)
from bladerunner.k8s.session_rbac import (
    EXPIRES_AT_ANNOTATION,
    cchia_role,
    session_binding,
    session_role,
    stamp,
)
from bladerunner.policy.capability import (
    KIND_ACT,
    KIND_GRANT,
    Order,
    OrderKey,
    OrderTarget,
    new_order,
    sign_order,
)
from bladerunner.policy.cchia_token import CchiaToken, TokenRefused, open_token
from tests.k8s_fakes import SpyClient, act_parts

K_ACT = OrderKey(b"a" * 32)
K_GRANT = OrderKey(b"g" * 32)
NOW = 1_800_000_000.0
UID = "0b5e7f9a-1111-4222-8333-944455556666"
POD = OrderTarget(kind="Pod", namespace="agents", name="agent-0", uid=UID)
SESSION = "hs-0123456789abcdef"
BINDINGS = "/apis/rbac.authorization.k8s.io/v1/namespaces/agents/rolebindings"
ROLES = "/apis/rbac.authorization.k8s.io/v1/namespaces/agents/roles"
POD_PATH = "/api/v1/namespaces/agents/pods/agent-0"
BARE_POD = {"metadata": {"name": "agent-0", "namespace": "agents", "uid": UID}}


def _envelope(
    action: str = "revoke",
    *,
    kind: str = KIND_GRANT,
    target: OrderTarget = POD,
    key: OrderKey = K_GRANT,
    now: float = NOW,
    expires_at: int | None = None,
    session_id: str = SESSION,
) -> bytes:
    order = new_order(
        kind=kind,
        session_id=session_id,
        decision_id="dc-1" if kind == KIND_ACT else None,
        action=action,
        target=target,
        now=now,
        expires_at=expires_at,
        promoted=True if action == "grant_contain" else None,  # ADR-015 item 4
        **(act_parts(target, action) if kind == KIND_ACT else {}),
    )
    return sign_order(key, order)


def _binding(name: str, role: str, uid: str = "1111-2222") -> dict[str, Any]:
    return {
        "metadata": {"name": name, "uid": uid, "labels": {SESSION_LABEL: SESSION}},
        "roleRef": {"kind": "ClusterRole", "name": role},
    }


def _granter(spy: SpyClient, now: float = NOW) -> Granter:
    return Granter(spy, K_GRANT, namespaces=frozenset({"agents"}), clock=lambda: now)


def test_the_granter_executes_the_seven_grant_actions() -> None:
    expected = {"grant_observe", "grant_contain", "revoke", "regrant"}
    expected |= {"check_isolation", "check_containment", "cchia_token"}
    assert frozenset(expected) == GRANT_ACTIONS


def test_with_cchia_off_the_granter_gives_its_account_nothing() -> None:
    spy = SpyClient({BINDINGS: {"items": []}, ROLES: {"items": []}})
    granter = Granter(
        spy, K_GRANT, namespaces=frozenset({"agents"}), clock=lambda: NOW, cchia=False
    )
    outcome = granter.perform(_envelope("grant_observe", expires_at=int(NOW) + 1800))
    assert outcome.ok and outcome.cchia is None
    assert "POST" in {call[0] for call in spy.calls} and "cchia" not in str(spy.calls)
    calls = len(spy.calls)
    assert granter.perform(_envelope("cchia_token")) == GrantOutcome(False, "cchia_off")
    assert len(spy.calls) == calls


def test_revoke_deletes_the_session_bindings_with_their_uid() -> None:
    spy = SpyClient(
        {
            BINDINGS: {
                "items": [
                    _binding(
                        "br-hs-0123456789abcdef-observe", "bladerunner-session-observe", "1111-0001"
                    ),
                    _binding("someone-else", "admin", "1111-0002"),
                ]
            }
        }
    )
    assert _granter(spy).perform(_envelope()) == GrantOutcome(True, "revoked")
    method, path, query = spy.calls[0]
    assert (method, path) == ("GET", BINDINGS)
    assert query == {"labelSelector": f"{SESSION_LABEL}={SESSION}"}
    assert spy.calls[1:-1] == [
        (
            "DELETE",
            f"{BINDINGS}/br-hs-0123456789abcdef-observe",
            {"uid": "1111-0001", "propagation": None},
        )
    ]
    assert spy.calls[-1] == ("GET", ROLES, {"labelSelector": f"{SESSION_LABEL}={SESSION}"})


UNTIL = int(NOW) + 1800


@pytest.mark.parametrize("mode", ["observe"])  # contain: tests/test_k8s_granter_contain.py
def test_a_grant_creates_the_session_binding_of_its_mode(mode: str) -> None:
    spy = SpyClient()
    outcome = _granter(spy).perform(_envelope(f"grant_{mode}", expires_at=UNTIL))
    assert outcome == GrantOutcome(True, "granted", cchia="granted" if mode == "observe" else None)
    assert [c for c in spy.calls if c[1] != ROLES] == [
        (
            "POST",
            BINDINGS,
            session_binding(
                session_id=SESSION,
                mode=mode,
                namespace="agents",
                target_pod="agent-0",
                expires_at=UNTIL,
            ),
        )
        for mode in (mode, "cchia")  # ADR-017 item 2: CCHIA's own, at each open
    ]


@pytest.mark.parametrize(
    ("expires_at", "detail"),
    [
        (None, "no_expiry"),
        (int(NOW), "expiry_past"),
        (int(NOW) - 60, "expiry_past"),
        (int(NOW) + 8 * 3600 + 1, "expiry_too_long"),
    ],
)
@pytest.mark.parametrize("action", ["grant_observe", "grant_contain", "regrant"])
def test_a_grant_needs_an_expiry_within_eight_hours(
    action: str, expires_at: int | None, detail: str
) -> None:
    spy = SpyClient()
    outcome = _granter(spy).perform(_envelope(action, expires_at=expires_at))
    assert outcome == GrantOutcome(False, detail)
    assert spy.calls == []


def test_a_grant_up_to_eight_hours_ahead_is_created() -> None:
    spy = SpyClient()
    envelope = _envelope("grant_observe", expires_at=int(NOW) + 8 * 3600)
    assert _granter(spy).perform(envelope) == GrantOutcome(True, "granted", cchia="granted")


def test_a_grant_the_api_refuses_is_coded() -> None:
    spy = SpyClient({BINDINGS: Forbidden(403, "POST")})
    outcome = _granter(spy).perform(_envelope("grant_observe", expires_at=UNTIL))
    assert outcome == GrantOutcome(False, "api_error_403")


def test_regrant_deletes_and_creates_each_session_binding_with_the_new_expiry() -> None:
    spy = SpyClient(
        {
            BINDINGS: {
                "items": [
                    _binding(f"br-{SESSION}-observe", "bladerunner-session-observe", "1111-0001"),
                    _binding("someone-else", "admin", "1111-0003"),
                    _binding("br-other", "bladerunner-session-other", "1111-0004"),
                ]
            }
        }
    )
    outcome = _granter(spy).perform(_envelope("regrant", expires_at=UNTIL))
    assert outcome == GrantOutcome(True, "regranted", cchia="no_cchia_binding")
    assert spy.calls[0] == ("GET", BINDINGS, {"labelSelector": f"{SESSION_LABEL}={SESSION}"})
    assert spy.calls[1] == ("GET", ROLES, {"labelSelector": f"{SESSION_LABEL}={SESSION}"})
    assert spy.calls[-1] == spy.calls[0]  # CCHIA's part lists its own, and has no binding
    spy.calls = [spy.calls[0], *spy.calls[2:-1]]  # no session Role: test_k8s_session_role

    def created(mode: str) -> tuple[str, str, object]:
        body = session_binding(
            session_id=SESSION,
            mode=mode,
            namespace="agents",
            target_pod="agent-0",
            expires_at=UNTIL,
        )
        return ("POST", BINDINGS, body)

    assert spy.calls[1:] == [
        ("DELETE", f"{BINDINGS}/br-{SESSION}-observe", {"uid": "1111-0001", "propagation": None}),
        created("observe"),
    ]  # the contain binding and Role: tests/test_k8s_granter_contain.py
    assert not any(call[0] in ("PATCH", "MERGE") for call in spy.calls)  # never a patch


def test_regrant_without_a_binding_creates_nothing() -> None:
    spy = SpyClient({BINDINGS: {"items": [_binding("someone-else", "admin", "1111-0003")]}})
    outcome = _granter(spy).perform(_envelope("regrant", expires_at=UNTIL))
    assert outcome == GrantOutcome(False, "nothing_to_regrant")
    assert [call[0] for call in spy.calls] == ["GET"]  # no binding: the Roles are not read


@pytest.mark.parametrize(
    ("envelope", "reason"),
    [
        (_envelope(key=K_ACT), "bad_mac"),
        (_envelope(kind=KIND_ACT, key=K_GRANT), "wrong_kind"),
        (_envelope("delete_everything"), "unknown_action"),
        (_envelope(now=NOW - 3600), "expired"),
        (b"{}", "malformed"),
    ],
)
def test_an_order_that_does_not_verify_calls_nothing(envelope: bytes, reason: str) -> None:
    spy = SpyClient()
    assert _granter(spy).perform(envelope) == GrantOutcome(False, reason)
    assert spy.calls == []


def test_a_replayed_order_calls_nothing_the_second_time() -> None:
    spy = SpyClient({BINDINGS: {"items": []}})
    granter = _granter(spy)
    envelope = _envelope()
    assert granter.perform(envelope).ok
    calls = len(spy.calls)
    assert granter.perform(envelope) == GrantOutcome(False, "replayed")
    assert len(spy.calls) == calls


def test_a_namespace_outside_the_huntable_ones_is_refused() -> None:
    spy = SpyClient()
    other = OrderTarget(kind="Pod", namespace="kube-system", name="x", uid=UID)
    assert _granter(spy).perform(_envelope(target=other)) == GrantOutcome(
        False, "namespace_not_huntable"
    )
    assert spy.calls == []


def test_a_target_that_is_not_a_pod_is_refused() -> None:
    spy = SpyClient()
    deployment = OrderTarget(kind="Deployment", namespace="agents", name="x", uid=UID)
    assert _granter(spy).perform(_envelope(target=deployment)) == GrantOutcome(
        False, "unsupported_target"
    )


@pytest.mark.parametrize(
    ("error", "detail"),
    [(Forbidden(403, "GET"), "api_error_403"), (TransportError("x"), "api_unreachable")],
)
def test_api_failures_are_coded(error: Exception, detail: str) -> None:
    spy = SpyClient({BINDINGS: error})
    assert _granter(spy).perform(_envelope()) == GrantOutcome(False, detail)


def test_a_malformed_list_is_refused() -> None:
    spy = SpyClient({BINDINGS: {"items": "nope"}})
    assert _granter(spy).perform(_envelope()) == GrantOutcome(False, "malformed_answer")


def test_the_granter_checks_what_it_is_given() -> None:
    with pytest.raises(ValueError):
        Granter(SpyClient(), K_GRANT, namespaces=frozenset())
    with pytest.raises(ValueError):
        Granter(SpyClient(), K_GRANT, namespaces=frozenset({"Not_A_Label"}))
    with pytest.raises(ValueError):
        GrantOutcome(True, "Free text")


# --- the HTTP receiver ---------------------------------------------------------------------


@pytest.fixture
def served() -> Iterator[tuple[SpyClient, int]]:
    spy = SpyClient({BINDINGS: {"items": []}})
    server = make_server(_granter(spy), ("127.0.0.1", 0))
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        yield spy, server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def _post(port: int, path: str, body: bytes | None, length: bool = True) -> tuple[int, Any]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.putrequest("POST", path)
        if length:
            connection.putheader("Content-Length", str(len(body or b"")))
        connection.endheaders(body)
        response = connection.getresponse()
        raw = response.read()
        return response.status, json.loads(raw) if raw else None
    finally:
        connection.close()


def test_the_receiver_performs_a_posted_order(served: tuple[SpyClient, int]) -> None:
    _, port = served
    assert _post(port, "/v1/orders", _envelope()) == (200, {"ok": True, "detail": "revoked"})


def test_the_receiver_refuses_other_paths_large_bodies_and_no_length(
    served: tuple[SpyClient, int],
) -> None:
    spy, port = served
    assert _post(port, "/v1/other", b"{}")[0] == 404
    try:
        assert _post(port, "/v1/orders", b"x" * (17 * 1024))[0] == 413
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        pass  # refused and closed with its body unread: the peer may lose the answer
    assert _post(port, "/v1/orders", None, length=False)[0] == 411
    assert spy.calls == []


@pytest.mark.parametrize("held", ["nothing", "headers", "body"])
def test_peers_that_hold_connections_do_not_hold_back_an_order(held: str) -> None:
    """CCHIA's container has the engine's address (ADR-017 item 8): it can connect, without a key.
    Whoever has not sent its whole request gives its handler to the next peer, the oldest first."""
    spy = SpyClient({BINDINGS: {"items": []}, ROLES: {"items": []}})
    server = make_server(_granter(spy), ("127.0.0.1", 0), read_deadline_s=30)
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    ).start()
    port = server.server_address[1]
    sent = {"nothing": b"", "headers": b"POST /v1/orders HTTP/1.1\r\nContent-Le"}.get(
        held, b"POST /v1/orders HTTP/1.1\r\nContent-Length: 900\r\n\r\n{"
    )
    peers = []
    try:
        for _ in range(40):
            peer = socket.create_connection(("127.0.0.1", port), 5)
            peer.sendall(sent)
            peers.append(peer)
        for order in (_envelope(), _envelope("grant_observe", expires_at=int(NOW) + 1800)):
            assert _post(port, "/v1/orders", order)[0] == 200
        peers[0].settimeout(5)
        try:
            assert peers[0].recv(1) == b""  # the oldest was cut, long before its deadline
        except ConnectionError:
            pass
    finally:
        for peer in peers:
            peer.close()
        server.shutdown()
        server.server_close()


def test_a_request_that_lost_its_handler_is_never_performed() -> None:
    """Cut to make room just as its last byte arrived: not done, so never done unanswered."""
    spy = SpyClient({BINDINGS: {"items": []}, ROLES: {"items": []}})
    server = make_server(_granter(spy), ("127.0.0.1", 0), max_handlers=1, reserved_handlers=0)
    server.begin = lambda: False
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    ).start()
    try:
        with pytest.raises((OSError, http.client.HTTPException)):
            _post(server.server_address[1], "/v1/orders", _envelope())
        assert spy.calls == []
    finally:
        server.shutdown()
        server.server_close()


def test_a_cut_connection_cannot_go_on_and_every_handler_is_free_again() -> None:
    spy = SpyClient({BINDINGS: {"items": []}, ROLES: {"items": []}})
    server = make_server(_granter(spy), ("127.0.0.1", 0), max_handlers=1, reserved_handlers=1)
    try:
        first, none = server._take("first")
        second, cut = server._take("second")
        assert none is None and cut is first
        server._mine.slot = first
        assert server.begin() is False  # its last byte came as it was cut
        server.release_slot()  # it frees nothing: its handler is the second's
        server._mine.slot = second
        assert server.begin() is True
        third, cut = server._take("third")  # the second performs: never cut
        assert third.reserved and cut is None
        for slot in (first, second, third, third):
            server._release(slot)
        assert server._free == {False: 1, True: 1} and server._reading == []
    finally:
        server.server_close()


def test_the_receiver_reserves_handlers_for_revoke() -> None:
    """With every general handler held by a grant the API does not answer, a ``revoke`` is still
    served, on a reserved handler; any other order that lands there is answered 503."""
    go_on = threading.Event()
    held = threading.Semaphore(0)

    class SlowCreate(SpyClient):
        def create(self, path: str, obj: Any) -> dict[str, Any]:
            held.release()
            go_on.wait(20)
            return super().create(path, obj)

    spy = SlowCreate({BINDINGS: {"items": []}, ROLES: {"items": []}})
    server = make_server(_granter(spy), ("127.0.0.1", 0), max_handlers=2)
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    ).start()
    port = server.server_address[1]
    expires_at = int(NOW) + 1800
    grants = [
        threading.Thread(
            target=_post,
            args=(
                port,
                "/v1/orders",
                _envelope("grant_observe", expires_at=expires_at, session_id=session_id),
            ),
            daemon=True,
        )
        for session_id in (f"hs-{n:016x}" for n in range(2))  # one session's wait their turn
    ]
    try:
        for grant in grants:
            grant.start()
        for _ in grants:
            assert held.acquire(timeout=5), "a general handler was not taken"
        assert _post(port, "/v1/orders", _envelope()) == (200, {"ok": True, "detail": "revoked"})
        status, _ = _post(port, "/v1/orders", _envelope("grant_observe", expires_at=expires_at))
        assert status == 503
    finally:
        go_on.set()
        for grant in grants:
            grant.join(5)
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize(
    "item",
    [
        "x",
        {"metadata": "x", "roleRef": {}},
        {"metadata": {"name": "Bad Name", "uid": "1111"}, "roleRef": {"name": "r"}},
        {"metadata": {"name": "b", "uid": "1111"}, "roleRef": {"name": 3}},
    ],
)
def test_a_malformed_binding_in_the_list_is_refused(item: object) -> None:
    spy = SpyClient({BINDINGS: {"items": [item]}})
    assert _granter(spy).perform(_envelope()) == GrantOutcome(False, "malformed_answer")
    assert [call[0] for call in spy.calls] == ["GET"]


# --- grant_contain is idempotent for its session ------------------------------


def _existing(**changes: Any) -> dict[str, Any]:
    body = session_binding(
        session_id=SESSION,
        mode="contain",
        namespace="agents",
        target_pod="agent-0",
        expires_at=UNTIL - 600,  # an earlier expiry: never extended on this path
    )
    body["metadata"]["uid"] = "1111-0009"
    for path, value in changes.items():
        *parents, leaf = path.split(".")
        node = body
        for part in parents:
            node = node[int(part)] if part.isdigit() else node[part]
        node[leaf] = value
    return body


CONTAIN = f"{BINDINGS}/br-{SESSION}-contain"


def test_a_contain_grant_that_already_exists_with_the_same_shape_is_already_granted() -> None:
    spy = SpyClient({POD_PATH: BARE_POD, BINDINGS: Conflict(409, "POST"), CONTAIN: _existing()})
    outcome = _granter(spy).perform(_envelope("grant_contain", expires_at=UNTIL))
    assert outcome.ok and outcome.detail == "already_granted"
    assert [call[:2] for call in spy.calls] == [
        ("GET", ROLES),  # no contain Role of another session in the namespace
        ("GET", POD_PATH),
        ("POST", ROLES),
        ("POST", BINDINGS),
        ("GET", CONTAIN),
    ]


@pytest.mark.parametrize(
    "change",
    [
        {"roleRef.name": "bladerunner-session-observe"},
        {"roleRef.kind": "ClusterRole"},
        {"subjects.0.name": "bladerunner-controller"},
        {"subjects.0.namespace": "default"},
        {"metadata.labels.bladerunner.io/session": "hs-ffffffffffffffff"},
        {"metadata.labels.bladerunner.io/mode": "observe"},
        {"metadata.annotations.bladerunner.io/target-pod": "agent-1"},
        {"metadata.annotations": "x"},
        {"subjects": []},
        {"metadata": "x"},
    ],
)
def test_an_existing_contain_binding_of_another_shape_is_refused(change: dict[str, Any]) -> None:
    ((path, value),) = change.items()
    if "bladerunner.io/" in path:  # a key with dots: set it by hand
        head, key = path.split(".bladerunner.io/", 1)
        existing = _existing()
        node = existing
        for part in head.split("."):
            node = node[part]
        node[f"bladerunner.io/{key}"] = value
    else:
        existing = _existing(**{path: value})
    spy = SpyClient({POD_PATH: BARE_POD, BINDINGS: Conflict(409, "POST"), CONTAIN: existing})
    outcome = _granter(spy).perform(_envelope("grant_contain", expires_at=UNTIL))
    assert outcome == GrantOutcome(False, "binding_mismatch")
    # The contain Roles and the pod read, the Role and the binding tried, the binding read:
    # nothing deleted or changed.
    assert [call[0] for call in spy.calls] == ["GET", "GET", "POST", "POST", "GET"]


def test_an_existing_binding_that_cannot_be_read_is_coded() -> None:
    spy = SpyClient(
        {POD_PATH: BARE_POD, BINDINGS: Conflict(409, "POST"), CONTAIN: Forbidden(403, "GET")}
    )
    outcome = _granter(spy).perform(_envelope("grant_contain", expires_at=UNTIL))
    assert outcome == GrantOutcome(False, "api_error_403")


# --- grant_observe is idempotent for its session -------

ROLE = f"{ROLES}/br-{SESSION}-observe"
OBSERVE = f"{BINDINGS}/br-{SESSION}-observe"


CCHIA_ROLE = f"{ROLES}/br-{SESSION}-cchia"
CCHIA_BINDING = f"{BINDINGS}/br-{SESSION}-cchia"


def _cchia(kind: str, path: str | None = None, value: Any = None) -> dict[str, Any]:
    """The session's cchia Role or binding as the API stores it, with ``path`` set."""
    parts: dict[str, Any] = {
        "session_id": SESSION,
        "namespace": "agents",
        "target_pod": "agent-0",
        "expires_at": UNTIL,
    }
    body = cchia_role(**parts) if kind == "role" else session_binding(mode="cchia", **parts)
    body["metadata"]["uid"] = "1111-0012" if kind == "role" else "1111-0013"
    body["metadata"]["creationTimestamp"] = stamp(int(NOW) - 10)
    return body if path is None else _set(body, path, value)


def _set(body: dict[str, Any], path: str, value: Any) -> dict[str, Any]:
    """``body`` with ``path`` set; a key with dots (a label or annotation) follows its ``|``."""
    head, _, key = path.partition("|")
    node: Any = body
    parts = head.split(".")
    for part in parts[:-1]:
        node = node[int(part)] if part.isdigit() else node[part]
    leaf = parts[-1]
    if key:
        node = node[leaf]
        leaf = key
    node[int(leaf) if leaf.isdigit() else leaf] = value
    return body


def _role(path: str | None = None, value: Any = None) -> dict[str, Any]:
    body = session_role(
        session_id=SESSION, namespace="agents", target_pod="agent-0", expires_at=UNTIL
    )
    body["metadata"]["uid"] = "1111-0010"
    return body if path is None else _set(body, path, value)


def _observe(path: str | None = None, value: Any = None) -> dict[str, Any]:
    body = session_binding(
        session_id=SESSION,
        mode="observe",
        namespace="agents",
        target_pod="agent-0",
        expires_at=UNTIL,
    )
    body["metadata"]["uid"] = "1111-0011"
    return body if path is None else _set(body, path, value)


def test_a_retried_observe_grant_whose_role_was_made_creates_its_binding() -> None:
    """The first grant made the Role, then its answer (or the binding's create) was lost."""
    spy = SpyClient({ROLES: Conflict(409, "POST"), ROLE: _role(), CCHIA_ROLE: _cchia("role")})
    outcome = _granter(spy).perform(_envelope("grant_observe", expires_at=UNTIL))
    assert outcome == GrantOutcome(True, "granted", cchia="granted")
    assert [call[:2] for call in spy.calls] == [
        ("POST", ROLES),
        ("GET", ROLE),
        ("POST", BINDINGS),
        ("POST", ROLES),
        ("GET", CCHIA_ROLE),
        ("POST", BINDINGS),
    ]


def test_a_retried_observe_grant_that_was_made_whole_is_already_granted() -> None:
    spy = SpyClient(
        {
            ROLES: Conflict(409, "POST"),
            ROLE: _role(),
            BINDINGS: Conflict(409, "POST"),
            OBSERVE: _observe(),
            CCHIA_ROLE: _cchia("role"),
            CCHIA_BINDING: _cchia("binding"),
        }
    )
    outcome = _granter(spy).perform(_envelope("grant_observe", expires_at=UNTIL))
    assert outcome == GrantOutcome(True, "already_granted", cchia="already_granted")
    assert [call[0] for call in spy.calls] == ["POST", "GET"] * 4  # nothing changed


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("rules.0.resourceNames", ["agent-1"]),
        ("rules.1.verbs", ["get", "list"]),
        ("rules", []),
        ("metadata.labels|bladerunner.io/session", "hs-ffffffffffffffff"),
        ("metadata.labels|extra", "x"),
        ("metadata.annotations|bladerunner.io/target-pod", "agent-1"),
        ("metadata.annotations|bladerunner.io/expires-at", str(UNTIL + 60)),
        ("metadata.annotations", "x"),
        ("metadata", "x"),
    ],
)
def test_an_existing_observe_role_of_another_shape_is_refused(path: str, value: Any) -> None:
    spy = SpyClient({ROLES: Conflict(409, "POST"), ROLE: _role(path, value)})
    outcome = _granter(spy).perform(_envelope("grant_observe", expires_at=UNTIL))
    assert outcome == GrantOutcome(False, "role_mismatch")
    assert [call[0] for call in spy.calls] == ["POST", "GET"]  # no binding to it is made


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("roleRef.name", "bladerunner-session-contain"),
        ("subjects.0.name", "bladerunner-actuator"),
        ("subjects", []),
        ("metadata.labels|bladerunner.io/mode", "contain"),
        ("metadata.annotations|bladerunner.io/target-pod", "agent-1"),
        ("metadata.annotations|bladerunner.io/expires-at", str(UNTIL + 60)),
        ("metadata", "x"),
    ],
)
def test_an_existing_observe_binding_of_another_shape_is_refused(path: str, value: Any) -> None:
    spy = SpyClient(
        {
            ROLES: Conflict(409, "POST"),
            ROLE: _role(),
            BINDINGS: Conflict(409, "POST"),
            OBSERVE: _observe(path, value),
        }
    )
    outcome = _granter(spy).perform(_envelope("grant_observe", expires_at=UNTIL))
    assert outcome == GrantOutcome(False, "binding_mismatch")
    assert [call[0] for call in spy.calls] == ["POST", "GET", "POST", "GET"]


# --- TASK-034 (ADR-017 item 2): the session's cchia Role and binding -----------------------------


class Cluster:
    """The Roles and bindings of ``agents`` in memory: creates (409 on a name taken), gets, lists
    by label and deletes with their uid, as the API server does."""

    def __init__(self, *objects: tuple[str, dict[str, Any]]) -> None:
        self.objects = {f"{path}/{obj['metadata']['name']}": obj for path, obj in objects}
        self.calls: list[tuple[str, str]] = []

    def create(self, path: str, obj: Any) -> dict[str, Any]:
        self.calls.append(("POST", path))
        key = f"{path}/{obj['metadata']['name']}"
        if key in self.objects:
            raise Conflict(409, "POST")
        stored = json.loads(json.dumps(obj))
        stored["metadata"]["uid"] = f"{len(self.calls):08d}"
        stored["metadata"]["creationTimestamp"] = stamp(int(NOW))
        self.objects[key] = stored
        return dict(stored)

    def get(self, path: str, query: Any = None) -> dict[str, Any]:
        self.calls.append(("GET", path))
        if path in self.objects:
            return self.objects[path]
        if path not in (ROLES, BINDINGS):
            raise NotFound(404, "GET")
        key, _, value = (query or {}).get("labelSelector", "=").partition("=")
        return {
            "items": [
                obj
                for name, obj in self.objects.items()
                if name.rpartition("/")[0] == path
                and (not key or obj["metadata"].get("labels", {}).get(key) == value)
            ]
        }

    def delete(self, path: str, *, uid: Any = None, propagation: Any = None) -> dict[str, Any]:
        self.calls.append(("DELETE", path))
        assert uid == self.objects[path]["metadata"]["uid"], "a delete carries the object's uid"
        del self.objects[path]
        return {}

    def names(self) -> set[str]:
        return set(self.objects)


OF_THE_SESSION = {ROLE, OBSERVE, CCHIA_ROLE, CCHIA_BINDING}


def test_the_granter_creates_and_revokes_the_session_cchia_role() -> None:
    other = session_role(
        session_id="hs-ffffffffffffffff", namespace="agents", target_pod="p", expires_at=UNTIL
    )
    cluster = Cluster((ROLES, {**other, "metadata": {**other["metadata"], "uid": "99"}}))
    others = cluster.names()
    granter = _granter(cluster)  # type: ignore[arg-type]
    assert granter.perform(_envelope("grant_observe", expires_at=UNTIL)).ok
    assert cluster.names() - others == OF_THE_SESSION
    role, binding = cluster.objects[CCHIA_ROLE], cluster.objects[CCHIA_BINDING]
    assert role["rules"] == _cchia("role")["rules"]
    assert binding["roleRef"]["name"] == f"br-{SESSION}-cchia"
    assert binding["subjects"] == [
        {"kind": "ServiceAccount", "name": "bladerunner-cchia", "namespace": "bladerunner-system"}
    ]
    for made in (role, binding):  # the observe binding's label and expiry
        assert made["metadata"]["labels"][SESSION_LABEL] == SESSION
        assert (
            made["metadata"]["annotations"] == cluster.objects[OBSERVE]["metadata"]["annotations"]
        )
    assert granter.perform(_envelope()) == GrantOutcome(True, "revoked")
    assert cluster.names() == others


def test_the_cchia_role_is_regranted_with_the_session() -> None:
    cluster = Cluster()
    granter = _granter(cluster)  # type: ignore[arg-type]
    granter.perform(_envelope("grant_observe", expires_at=UNTIL))
    outcome = granter.perform(_envelope("regrant", expires_at=UNTIL + 600))
    assert outcome == GrantOutcome(True, "regranted", cchia="regranted")
    assert cluster.names() == OF_THE_SESSION
    for made in cluster.objects.values():
        assert made["metadata"]["annotations"]["bladerunner.io/expires-at"] == stamp(UNTIL + 600)
    assert cluster.objects[CCHIA_ROLE]["rules"] == _cchia("role")["rules"]  # its own shape
    assert cluster.objects[ROLE]["rules"] == _role()["rules"]


def test_a_cchia_binding_alone_is_nothing_to_regrant() -> None:
    """CCHIA's rights never outlive the session's own: with the observe binding gone (expired or
    deleted), an extension does not make only CCHIA's again."""
    cluster = Cluster((ROLES, _cchia("role")), (BINDINGS, _cchia("binding")))
    outcome = _granter(cluster).perform(_envelope("regrant", expires_at=UNTIL + 600))  # type: ignore[arg-type]
    assert outcome == GrantOutcome(False, "nothing_to_regrant")
    assert [method for method, _ in cluster.calls] == ["GET"]


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("rules.0.verbs", ["get", "list", "watch"]),
        ("rules.0.resources", ["pods", "secrets"]),
        ("rules.3.resources", ["*"]),
        ("rules", []),
        ("metadata.labels|bladerunner.io/session", "hs-ffffffffffffffff"),
        ("metadata.annotations|bladerunner.io/expires-at", stamp(UNTIL + 60)),
    ],
)
def test_an_existing_cchia_role_of_another_shape_is_refused(path: str, value: Any) -> None:
    """A Role planted under the session's cchia name is never bound to CCHIA's account."""
    cluster = Cluster((ROLES, _cchia("role", path, value)))
    outcome = _granter(cluster).perform(_envelope("grant_observe", expires_at=UNTIL))  # type: ignore[arg-type]
    assert outcome == GrantOutcome(
        True, "granted", cchia="role_mismatch"
    )  # the session has its own
    assert CCHIA_BINDING not in cluster.names()


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("roleRef.name", f"br-{SESSION}-observe"),
        ("subjects.0.name", "bladerunner-controller"),
        ("metadata.labels|bladerunner.io/mode", "observe"),
    ],
)
def test_an_existing_cchia_binding_of_another_shape_is_refused(path: str, value: Any) -> None:
    cluster = Cluster((BINDINGS, _cchia("binding", path, value)))
    outcome = _granter(cluster).perform(_envelope("grant_observe", expires_at=UNTIL))  # type: ignore[arg-type]
    assert outcome == GrantOutcome(True, "granted", cchia="binding_mismatch")


def test_the_contain_role_is_never_made_by_an_observe_grant() -> None:
    cluster = Cluster()
    _granter(cluster).perform(_envelope("grant_observe", expires_at=UNTIL))  # type: ignore[arg-type]
    assert not [name for name in cluster.names() if name.endswith("-contain")]


# --- TASK-034 (ADR-017 item 1): cchia_token ---------------------------------------------------------

TOKENS = "/api/v1/namespaces/bladerunner-system/serviceaccounts/bladerunner-cchia/token"
JWT = "eyJ" + "hbGciOiJSUzI1NiJ9.eyJzdWIiOiJjY2hpYSJ9.c2lnbmF0dXJl"


def _issued(expires_at: float = NOW + 600, token: object = JWT) -> dict[str, Any]:
    return {"status": {"token": token, "expirationTimestamp": stamp(int(expires_at))}}


class TokenApi(SpyClient):
    """Answers a TokenRequest as the API server does (measured on kind, v1.37.0): it refuses with
    400 to bind a token of one account to a pod that runs as another. Here every pod runs as
    ``bladerunner-controller``, as the controller's does."""

    def create(self, path: str, obj: Any) -> dict[str, Any]:
        answer = super().create(path, obj)
        bound = obj["spec"].get("boundObjectRef") if path == TOKENS else None
        if bound is not None and bound["kind"] == "Pod":
            raise ApiError(400, "POST")
        return answer


def _token_spy(**answers: Any) -> SpyClient:
    return TokenApi(
        {
            CCHIA_BINDING: _cchia("binding"),
            CCHIA_ROLE: _cchia("role"),
            TOKENS: _issued(),
            **answers,
        }
    )


def test_the_simulated_api_refuses_a_token_bound_to_a_pod_of_another_account() -> None:
    bound = {"apiVersion": "v1", "kind": "Pod", "name": "bladerunner-controller-x", "uid": "a"}
    with pytest.raises(ApiError) as refused:
        _token_spy().create(TOKENS, {"spec": {"boundObjectRef": bound}})
    assert refused.value.status == 400


def _token_order() -> Order:
    return new_order(
        kind=KIND_GRANT,
        session_id=SESSION,
        decision_id=None,
        action="cchia_token",
        target=POD,
        now=NOW,
    )


def _ask(spy: SpyClient, now: float = NOW) -> GrantOutcome:
    return _granter(spy, now).perform(sign_order(K_GRANT, _token_order()))


def _writes(spy: SpyClient) -> list[str]:
    return [path for method, path, _ in spy.calls if method != "GET"]


def test_a_cchia_token_is_issued_for_one_run_and_sealed_to_its_order() -> None:
    spy, order = _token_spy(), _token_order()
    outcome = _granter(spy).perform(sign_order(K_GRANT, order))
    assert (outcome.ok, outcome.detail) == (True, "issued")
    assert outcome.sealed is not None and JWT not in repr(outcome)
    assert open_token(K_GRANT, order, outcome.sealed) == CchiaToken(JWT, int(NOW) + 600)
    with pytest.raises(TokenRefused):  # another order's nonce does not open it
        open_token(K_GRANT, _token_order(), outcome.sealed)
    (request,) = [body for method, path, body in spy.calls if method == "POST"]
    assert request == {
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "TokenRequest",
        "spec": {"expirationSeconds": 600},  # bound to no object (ADR-017, amendment 1)
    }
    assert {path for _, path, _ in spy.calls} == {CCHIA_BINDING, CCHIA_ROLE, TOKENS}
    assert _writes(spy) == [TOKENS]


def test_cchia_token_order_needs_k_grant() -> None:
    spy = _token_spy()
    granter = _granter(spy)
    order = _token_order()
    assert granter.perform(sign_order(K_ACT, order)) == GrantOutcome(False, "bad_mac")
    assert granter.perform(_envelope("cchia_token", now=NOW - 3600)).detail == "expired"
    assert spy.calls == []
    assert granter.perform(sign_order(K_GRANT, order)).ok
    assert granter.perform(sign_order(K_GRANT, order)) == GrantOutcome(False, "replayed")
    assert _writes(spy) == [TOKENS]  # one token for one order
    other = OrderTarget(kind="Pod", namespace="kube-system", name="x", uid=UID)
    refused = granter.perform(_envelope("cchia_token", target=other))
    assert refused == GrantOutcome(False, "namespace_not_huntable")


@pytest.mark.parametrize(
    ("where", "path", "value"),
    [
        ("binding", None, None),  # not there
        ("role", None, None),
        ("binding", "roleRef.name", "admin"),
        ("binding", "subjects.0.name", "bladerunner-controller"),
        ("binding", "metadata.labels|bladerunner.io/session", "hs-ffffffffffffffff"),
        ("binding", "metadata.annotations|bladerunner.io/target-pod", "agent-1"),
        ("binding", f"metadata.annotations|{EXPIRES_AT_ANNOTATION}", stamp(int(NOW))),
        ("binding", f"metadata.annotations|{EXPIRES_AT_ANNOTATION}", "soon"),
        ("binding", "metadata.creationTimestamp", stamp(int(NOW) - 8 * 3600)),
        ("binding", "metadata.creationTimestamp", None),
        ("binding", "metadata.deletionTimestamp", stamp(int(NOW))),
        ("binding", "metadata", "x"),
        ("role", "rules", []),
        ("role", "rules.0.verbs", ["get", "list", "watch"]),
        ("role", "metadata.deletionTimestamp", stamp(int(NOW))),
    ],
)
def test_a_cchia_token_is_refused_without_the_session_binding(
    where: str, path: str | None, value: Any
) -> None:
    """Live: there, in the shape the granter makes, not expired, not being deleted."""
    spy = _token_spy()
    key = CCHIA_BINDING if where == "binding" else CCHIA_ROLE
    if path is None:
        del spy.answers[key]
    else:
        spy.answers[key] = _cchia(where, path, value)
    assert _ask(spy) == GrantOutcome(False, "no_cchia_binding")
    assert _writes(spy) == []


@pytest.mark.parametrize(
    ("answer", "detail"),
    [
        (_issued(NOW + 631), "token_expiry"),  # longer than asked plus the margin
        (_issued(NOW + 3600), "token_expiry"),
        (_issued(NOW), "token_expiry"),
        ({"status": {"token": JWT}}, "malformed_answer"),
        ({"status": {"token": JWT, "expirationTimestamp": "soon"}}, "malformed_answer"),
        (_issued(token="a b"), "malformed_answer"),
        (_issued(token=JWT + "\n"), "malformed_answer"),
        (_issued(token="a.b." + "c" * 4096), "malformed_answer"),
        (_issued(token=None), "malformed_answer"),
        ({}, "malformed_answer"),
        (Forbidden(403, "POST"), "api_error_403"),
        (TransportError("x"), "api_unreachable"),
    ],
)
def test_a_token_the_granter_did_not_ask_for_is_refused(answer: Any, detail: str) -> None:
    outcome = _ask(_token_spy(**{TOKENS: answer}))
    assert outcome == GrantOutcome(False, detail)
    assert outcome.sealed is None


def test_a_token_up_to_the_margin_is_taken() -> None:
    assert _ask(_token_spy(**{TOKENS: _issued(NOW + 630)})).ok


def test_the_receiver_answers_the_token_sealed_and_logs_nothing_of_it(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level("DEBUG")
    order = _token_order()
    server = make_server(_granter(_token_spy()), ("127.0.0.1", 0))
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    ).start()
    try:
        status, answer = _post(server.server_address[1], "/v1/orders", sign_order(K_GRANT, order))
    finally:
        server.shutdown()
        server.server_close()
    assert status == 200 and set(answer) == {"ok", "detail", "sealed"}
    assert JWT not in json.dumps(answer) and JWT.split(".")[1] not in json.dumps(answer)
    assert open_token(K_GRANT, order, answer["sealed"]).token == JWT
    assert JWT not in caplog.text
