# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The engine resolves targets only by asking the controller (ADR-014 as amended, C10).

The controller holds the ServiceAccount token and the ``KubeTargetResolver``; the engine has
neither. A controller that does not answer in time is a ``target_unresolved`` refusal, and the
session's lock is never held while the engine waits.
"""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from bladerunner.approval.doubles import StaticTargetResolver
from bladerunner.controller.rpc import resolve_target_handler
from bladerunner.controller.server import ControlServer
from bladerunner.engine.resolver import RemoteTargetResolver, ResolverUnavailable
from bladerunner.hunt.proposals import TargetRef
from tests.test_policy_engine import UID, Rig

TARGET = TargetRef(cluster="local", namespace="agents", kind="Pod", name="suspect-0", uid=UID)
DEADLINE_S = 0.3


def _connector(port: int) -> Callable[[], socket.socket]:
    return lambda: socket.create_connection(("127.0.0.1", port), timeout=5)


@pytest.fixture
def controller() -> Iterator[int]:
    """A controller that answers ``resolve_target`` with a static resolver."""
    resolver = StaticTargetResolver({("local", "agents", "Pod", "suspect-0"): UID})
    listener = socket.create_server(("127.0.0.1", 0))
    server = ControlServer(
        listener,
        {"resolve_target": resolve_target_handler(resolver)},
        authorize=lambda conn: True,
        timeout_s=2,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(listener.getsockname()[1])
    finally:
        server.close()
        thread.join(5)


@pytest.fixture
def silent() -> Iterator[int]:
    """A controller socket that accepts connections and never answers."""
    listener = socket.create_server(("127.0.0.1", 0))
    try:
        yield int(listener.getsockname()[1])
    finally:
        listener.close()


def test_the_engine_gets_the_uid_from_the_controller(controller: int) -> None:
    remote = RemoteTargetResolver(_connector(controller), deadline_s=2)
    assert remote.current_uid(TARGET) == UID
    gone = TARGET.model_copy(update={"name": "suspect-1"})
    assert remote.current_uid(gone) is None


def _answering(reply: object) -> Iterator[int]:
    listener = socket.create_server(("127.0.0.1", 0))
    server = ControlServer(
        listener, {"resolve_target": lambda args: reply}, authorize=lambda c: True, timeout_s=2
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(listener.getsockname()[1])
    finally:
        server.close()
        thread.join(5)


@pytest.mark.parametrize(
    "reply",
    [
        {"uid": 7},
        {"uid": "NOT A UID"},
        {"uid": "x" * 200},
        {"uid": None, "extra": 1},
        ["uid"],
    ],
)
def test_a_malformed_answer_is_unavailable_not_a_uid(reply: object) -> None:
    port_iter = _answering(reply)
    port = next(port_iter)
    try:
        remote = RemoteTargetResolver(_connector(port), deadline_s=2)
        with pytest.raises(ResolverUnavailable):
            remote.current_uid(TARGET)
    finally:
        next(port_iter, None)


def test_a_silent_controller_misses_the_deadline(silent: int) -> None:
    remote = RemoteTargetResolver(_connector(silent), deadline_s=DEADLINE_S)
    started = time.monotonic()
    with pytest.raises(ResolverUnavailable):
        remote.current_uid(TARGET)
    assert time.monotonic() - started < DEADLINE_S + 0.7


def test_an_unreachable_controller_is_unavailable() -> None:
    def refuse() -> socket.socket:
        raise ConnectionRefusedError("no controller")

    with pytest.raises(ResolverUnavailable):
        RemoteTargetResolver(refuse, deadline_s=DEADLINE_S).current_uid(TARGET)


def test_a_silent_controller_is_target_unresolved_without_holding_the_lock(
    silent: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig: Any = Rig()
    remote = RemoteTargetResolver(_connector(silent), deadline_s=DEADLINE_S)
    monkeypatch.setattr(rig.resolver, "current_uid", remote.current_uid)
    outcome: list[object] = []

    def propose() -> None:
        try:
            rig.engine.propose(rig.proposal())
        except Exception as exc:  # noqa: BLE001 - the test reports what was raised
            outcome.append((type(exc).__name__, getattr(exc, "reason", None)))

    started = time.monotonic()
    worker = threading.Thread(target=propose)
    worker.start()
    time.sleep(0.05)
    before = time.monotonic()
    rig.session.record("netflow", "observation", {"bytes_out": 1})
    assert time.monotonic() - before < 0.1  # the lock is free while the engine waits
    worker.join(5)
    assert outcome == [("DecisionRefused", "target_unresolved")]
    assert time.monotonic() - started < DEADLINE_S + 0.7
    assert rig.session.current_proposal is None


@pytest.mark.parametrize(
    "args",
    [
        {},
        {"cluster": "local", "namespace": "agents", "kind": "Pod"},
        {"cluster": "local", "namespace": "agents", "kind": "Pod", "name": 3},
        {"cluster": "local", "namespace": "agents", "kind": "Pod", "name": "a", "x": 1},
        {"cluster": "local", "namespace": "Bad NS", "kind": "Pod", "name": "a"},
    ],
)
def test_the_controller_refuses_a_bad_resolve_request(args: dict[str, object]) -> None:
    from bladerunner.controller.wire import RequestRefused

    handler = resolve_target_handler(StaticTargetResolver({}))
    with pytest.raises(RequestRefused) as refused:
        handler(args)
    assert refused.value.code == "bad_request"


def test_a_failed_cluster_lookup_is_a_code_without_its_text() -> None:
    from bladerunner.controller.wire import RequestRefused

    class Broken:
        def current_uid(self, target: TargetRef) -> str | None:
            raise ConnectionError("token=abc")

    handler = resolve_target_handler(Broken())
    args = {"cluster": "local", "namespace": "agents", "kind": "Pod", "name": "a"}
    with pytest.raises(RequestRefused) as refused:
        handler(args)
    assert refused.value.code == "unresolved"
    with pytest.raises(ValueError):
        RemoteTargetResolver(lambda: socket.socket(), deadline_s=0)


def test_a_refusal_of_the_controller_is_unavailable() -> None:
    """The controller's ``unresolved`` (its cluster lookup failed) is not a uid either."""
    from bladerunner.controller.wire import RequestRefused

    def refuse(args: object) -> object:
        raise RequestRefused("unresolved")

    listener = socket.create_server(("127.0.0.1", 0))
    server = ControlServer(
        listener, {"resolve_target": refuse}, authorize=lambda c: True, timeout_s=2
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        remote = RemoteTargetResolver(_connector(listener.getsockname()[1]), deadline_s=2)
        with pytest.raises(ResolverUnavailable):
            remote.current_uid(TARGET)
    finally:
        server.close()
        thread.join(5)
