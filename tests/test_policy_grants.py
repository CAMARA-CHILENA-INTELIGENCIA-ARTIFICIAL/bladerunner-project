# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The engine's sender of ``K_grant`` orders (C17): ``grant_observe`` when a session opens,
``grant_contain`` when the engine authorizes containment, ``regrant`` on a signed extension and
``revoke`` when the session closes, is aborted or expires.

Orders leave in the order they were asked for, from one thread. A revoke never waits: it marks
the session at once, so no grant asked for before it is processed is sent after it. Whatever the
sender fails to send, the granter's reaper still deletes at the binding's expiry."""

from __future__ import annotations

import json
import logging
import threading
import time
from typing import Any

import pytest

from bladerunner.k8s.granter import GRANT_ACTIONS
from bladerunner.policy.capability import (
    KIND_GRANT,
    OrderKey,
    OrderTarget,
    OrderVerifier,
)
from bladerunner.policy.grants import MAX_GRANT_OUTCOMES, MAX_PENDING, GrantSender

K_GRANT = OrderKey(b"g" * 32)
URL = "http://granter:8080"
NOW = 1_800_000_000.0
UNTIL = int(NOW) + 1800
UID = "0b5e7f9a-1111-4222-8333-944455556666"
POD = OrderTarget(kind="Pod", namespace="agents", name="agent-0", uid=UID)
S1 = "hs-0123456789abcdef"
S2 = "hs-fedcba9876543210"


class Granter:
    """Stands for the granter: verifies each envelope and answers ``answer``."""

    def __init__(self, answer: tuple[bool, str] = (True, "granted")) -> None:
        self.answer = answer
        self.orders: list[Any] = []
        self.hang: threading.Event | None = None
        self.error: Exception | None = None
        self._verifier = OrderVerifier(
            K_GRANT, kind=KIND_GRANT, actions=GRANT_ACTIONS, clock=lambda: NOW
        )

    def __call__(self, url: str, envelope: bytes, timeout_s: float) -> tuple[bool, str]:
        assert url == URL
        if self.hang is not None:
            self.hang.wait(10)
        if self.error is not None:
            raise self.error
        self.orders.append(self._verifier.verify(envelope))
        return self.answer

    def sent(self) -> list[tuple[str, str, int | None]]:
        return [(o.session_id, o.action, o.expires_at) for o in self.orders]


def _sender(granter: Granter, **options: Any) -> GrantSender:
    return GrantSender(K_GRANT, URL, post=granter, clock=lambda: NOW, **options)


def _registered(granter: Granter, *sessions: str, **options: Any) -> GrantSender:
    sender = _sender(granter, **options)
    for session_id in sessions:
        sender.register(session_id, lambda: POD)
    return sender


def test_a_grant_is_an_order_signed_with_k_grant_for_the_sessions_pod() -> None:
    granter = Granter()
    sender = _registered(granter, S1)
    sender.grant_observe(S1, UNTIL)
    assert granter.orders == []  # asked for, not sent: the sender's thread sends
    sender.send_pending()
    (order,) = granter.orders
    assert (order.kind, order.action, order.session_id) == (KIND_GRANT, "grant_observe", S1)
    assert (order.target, order.expires_at, order.decision_id) == (POD, UNTIL, None)
    assert order.exp <= NOW + 60
    assert sender.outcomes() == [(S1, "grant_observe", "granted")]


def test_orders_leave_in_the_order_they_were_asked_for() -> None:
    granter = Granter()
    sender = _registered(granter, S1, S2)
    sender.grant_observe(S1, UNTIL)
    sender.grant_observe(S2, UNTIL)
    sender.regrant(S1, UNTIL + 60)
    sender.send_pending()
    sender.revoke(S2)
    sender.send_pending()
    assert granter.sent() == [
        (S1, "grant_observe", UNTIL),
        (S2, "grant_observe", UNTIL),
        (S1, "regrant", UNTIL + 60),
        (S2, "revoke", None),
    ]


def test_no_grant_is_sent_once_the_session_is_revoked() -> None:
    granter = Granter()
    sender = _registered(granter, S1)
    sender.grant_observe(S1, UNTIL)
    sender.revoke(S1)  # before the grant left: the grant is never sent
    sender.regrant(S1, UNTIL)
    assert sender.grant_contain(S1, UNTIL, wait_s=0.01) is False
    sender.send_pending()
    assert granter.orders == []  # nothing left, so nothing to revoke
    assert sender.outcomes() == [
        (S1, "grant_observe", "session_revoked"),
        (S1, "revoke", "nothing_granted"),
        (S1, "regrant", "session_revoked"),
        (S1, "grant_contain", "session_revoked"),
    ]


def test_a_grant_that_left_is_revoked() -> None:
    granter = Granter()
    sender = _registered(granter, S1)
    sender.grant_observe(S1, UNTIL)
    sender.send_pending()
    sender.revoke(S1)
    sender.grant_observe(S1, UNTIL)
    sender.send_pending()
    assert granter.sent() == [(S1, "grant_observe", UNTIL), (S1, "revoke", None)]


def test_the_target_is_resolved_once_in_the_senders_thread() -> None:
    granter = Granter()
    sender = _sender(granter)
    calls: list[int] = []

    def resolve() -> OrderTarget:
        calls.append(1)
        return POD

    sender.register(S1, resolve)
    assert calls == []
    sender.grant_observe(S1, UNTIL)
    sender.regrant(S1, UNTIL)
    sender.send_pending()
    sender.revoke(S1)
    sender.send_pending()
    assert len(calls) == 1
    assert [o.target for o in granter.orders] == [POD, POD, POD]


@pytest.mark.parametrize("resolved", [None, RuntimeError("controller down")])
def test_an_unresolved_target_is_not_granted_and_has_nothing_to_revoke(
    resolved: object, caplog: pytest.LogCaptureFixture
) -> None:
    granter = Granter()
    sender = _sender(granter)

    def resolve() -> OrderTarget | None:
        if isinstance(resolved, Exception):
            raise resolved
        return None

    sender.register(S1, resolve)
    sender.grant_observe(S1, UNTIL)
    with caplog.at_level(logging.WARNING):
        sender.send_pending()
    sender.revoke(S1)
    sender.send_pending()
    assert granter.orders == []
    assert sender.outcomes() == [
        (S1, "grant_observe", "target_unresolved"),
        (S1, "revoke", "nothing_granted"),
    ]


def test_an_unresolved_target_is_tried_again_at_the_next_grant() -> None:
    granter = Granter()
    sender = _sender(granter)
    answers: list[OrderTarget | None] = [None, POD]
    sender.register(S1, lambda: answers.pop(0))
    sender.grant_observe(S1, UNTIL)
    sender.regrant(S1, UNTIL)
    sender.send_pending()
    assert granter.sent() == [(S1, "regrant", UNTIL)]


def test_a_session_never_registered_gets_nothing() -> None:
    granter = Granter()
    sender = _sender(granter)
    sender.grant_observe(S1, UNTIL)
    sender.send_pending()
    sender.revoke(S1)
    sender.send_pending()
    assert granter.orders == []
    assert sender.outcomes() == [
        (S1, "grant_observe", "target_unresolved"),
        (S1, "revoke", "nothing_granted"),
    ]


def test_a_failed_send_is_recorded_and_the_next_order_still_goes(
    caplog: pytest.LogCaptureFixture,
) -> None:
    granter = Granter()
    sender = _registered(granter, S1, S2)
    granter.error = ConnectionError("no granter")
    sender.grant_observe(S1, UNTIL)
    with caplog.at_level(logging.ERROR):
        sender.send_pending()
    granter.error = None
    sender.grant_observe(S2, UNTIL)
    sender.send_pending()
    assert sender.outcomes() == [
        (S1, "grant_observe", "send_failed"),
        (S2, "grant_observe", "granted"),
    ]
    assert "ConnectionError" in caplog.text
    assert "no granter" not in caplog.text


def test_a_refusal_of_the_granter_is_recorded() -> None:
    granter = Granter((False, "api_error_403"))
    sender = _registered(granter, S1)
    sender.grant_observe(S1, UNTIL)
    sender.send_pending()
    assert sender.outcomes() == [(S1, "grant_observe", "api_error_403")]


def test_grant_contain_waits_for_the_granters_answer() -> None:
    granter = Granter()
    sender = _registered(granter, S1, S2)
    sender.start()
    try:
        assert sender.grant_contain(S1, UNTIL, wait_s=5) is True
        granter.answer = (False, "api_error_409")
        assert sender.grant_contain(S2, UNTIL, wait_s=5) is False
    finally:
        sender.close()
    assert granter.sent() == [(S1, "grant_contain", UNTIL), (S2, "grant_contain", UNTIL)]


def test_grant_contain_gives_up_after_its_wait() -> None:
    granter = Granter()
    sender = _registered(granter, S1)  # never started: nothing is sent
    started = time.monotonic()
    assert sender.grant_contain(S1, UNTIL, wait_s=0.05) is False
    assert time.monotonic() - started < 2


def test_a_revoke_never_waits_for_a_hung_granter() -> None:
    granter = Granter()
    granter.hang = threading.Event()
    sender = _registered(granter, S1)
    sender.start()
    try:
        sender.grant_observe(S1, UNTIL)  # the thread hangs on this one
        started = time.monotonic()
        sender.revoke(S1)
        assert time.monotonic() - started < 0.5
    finally:
        granter.hang.set()
        sender.close()


def test_the_queue_is_bounded_and_a_dropped_revoke_still_stops_the_grants(
    caplog: pytest.LogCaptureFixture,
) -> None:
    assert MAX_PENDING == 1024
    granter = Granter()
    sender = _registered(granter, S1, S2, max_pending=2)
    with caplog.at_level(logging.ERROR):
        sender.grant_observe(S1, UNTIL)
        sender.grant_observe(S2, UNTIL)
        sender.revoke(S1)  # the queue is full: not sent, the reaper deletes at expiry
    assert "not sent" in caplog.text
    sender.send_pending()
    assert granter.sent() == [(S2, "grant_observe", UNTIL)]


def test_the_outcomes_are_bounded() -> None:
    granter = Granter()
    sender = _registered(granter, S1)
    for _ in range(MAX_GRANT_OUTCOMES + 5):
        sender.regrant(S1, UNTIL)
        sender.send_pending()
    assert len(sender.outcomes()) == MAX_GRANT_OUTCOMES


def test_the_thread_sends_until_closed() -> None:
    granter = Granter()
    sender = _registered(granter, S1, poll_s=0.01)
    sender.start()
    try:
        with pytest.raises(RuntimeError):
            sender.start()
        sender.grant_observe(S1, UNTIL)
        deadline = time.monotonic() + 5
        while not granter.orders:
            assert time.monotonic() < deadline
            time.sleep(0.01)
    finally:
        sender.close()
    sender.grant_observe(S1, UNTIL)
    time.sleep(0.05)
    assert len(granter.orders) == 1


def test_the_sender_checks_what_it_is_given() -> None:
    with pytest.raises(TypeError):
        GrantSender(b"g" * 32, URL)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        GrantSender(K_GRANT, "https://granter:8443")
    for options in ({"timeout_s": 0}, {"poll_s": 0}, {"max_pending": 0}):
        with pytest.raises(ValueError):
            GrantSender(K_GRANT, URL, **options)  # type: ignore[arg-type]
    GrantSender(K_GRANT, URL).close()  # never started


def test_the_default_post_goes_to_the_granters_orders_path(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[str, int, bytes, float]] = []

    def post(host: str, port: int, envelope: bytes, timeout_s: float) -> tuple[bool, str]:
        seen.append((host, port, envelope, timeout_s))
        return True, "revoked"

    from bladerunner.policy import grants

    monkeypatch.setattr(grants, "post_envelope", post)
    sender = GrantSender(K_GRANT, URL, timeout_s=1.5, clock=lambda: NOW)
    sender.register(S1, lambda: POD)
    sender.grant_observe(S1, UNTIL)
    sender.send_pending()
    ((host, port, envelope, timeout_s),) = seen
    assert (host, port, timeout_s) == ("granter", 8080, 1.5)
    assert json.loads(envelope)["order"]["action"] == "grant_observe"


def test_the_revoked_sessions_remembered_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    from bladerunner.policy import grants

    monkeypatch.setattr(grants, "MAX_REVOKED", 1)
    granter = Granter()
    sender = _registered(granter, S1, S2)
    sender.revoke(S1)
    sender.revoke(S2)  # S1 is forgotten: a new grant of it would leave
    sender.send_pending()
    sender.register(S1, lambda: POD)
    sender.grant_observe(S1, UNTIL)
    sender.send_pending()
    assert granter.sent() == [(S1, "grant_observe", UNTIL)]


def test_grant_contain_is_false_when_the_queue_is_full() -> None:
    granter = Granter()
    sender = _registered(granter, S1, max_pending=1)
    sender.grant_observe(S1, UNTIL)
    assert sender.grant_contain(S1, UNTIL, wait_s=5) is False
