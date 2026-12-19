# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The engine's sender of ``K_grant`` orders (C17): ``grant_observe`` when a session opens,
``grant_contain`` (``ask_contain``) once, when a signed promotion is accepted, ``regrant`` on a signed extension and
``revoke`` when the session closes, is aborted or expires.

Orders leave in the order they were asked for, from one thread. A revoke never waits: it marks
the session at once, so no grant asked for before it is processed is sent after it. Whatever the
sender fails to send, the granter's reaper still deletes at the binding's expiry."""

from __future__ import annotations

import itertools
import json
import logging
import threading
import time
from collections.abc import Callable
from typing import Any

import pytest

from bladerunner.k8s.granter import GRANT_ACTIONS
from bladerunner.policy import grants as grants_module
from bladerunner.policy.capability import (
    KIND_GRANT,
    OrderKey,
    OrderTarget,
    OrderVerifier,
)
from bladerunner.policy.grants import (
    GRANTED,
    MAX_GRANT_OUTCOMES,
    MAX_PENDING,
    REFUSED,
    UNKNOWN,
    GrantSender,
)
from bladerunner.policy.remote import NotSent

K_GRANT = OrderKey(b"g" * 32)
URL = "http://granter:8080"
NOW = 1_800_000_000.0
UNTIL = int(NOW) + 1800
UID = "0b5e7f9a-1111-4222-8333-944455556666"
POD = OrderTarget(kind="Pod", namespace="agents", name="agent-0", uid=UID)
S1 = "hs-0123456789abcdef"
S2 = "hs-fedcba9876543210"


def with_scope(envelope: bytes, answer: tuple[bool, str]) -> tuple[Any, ...]:
    """``answer`` as the granter gives it: an ok to a contain grant, or to a regrant marked
    promoted, carries the scope (the order's pod, no owner, the session's isolation policy)."""
    order = json.loads(envelope)["order"]
    contain = order["action"] == "grant_contain" or (
        order["action"] == "regrant" and order.get("promoted") is True
    )
    if not (answer[0] and contain):
        return answer
    target = order["target"]
    scope = {
        "pod": {"name": target["name"], "uid": target["uid"]},
        "replicaset": None,
        "deployment": None,
        "hpa": None,
        "isolation_policy": f"br-{order['session_id']}-isolate",
    }
    return (*answer, scope)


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

    def __call__(self, url: str, envelope: bytes, timeout_s: float) -> tuple[Any, ...]:
        assert url == URL
        if self.hang is not None:
            self.hang.wait(10)
        if self.error is not None:
            raise self.error
        order = self._verifier.verify(envelope)
        self.orders.append(order)
        if order.action == "revoke" and self.answer == (True, "granted"):
            return True, "revoked"  # what the granter answers a revoke
        return with_scope(envelope, self.answer)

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
    assert sender.ask_contain(S1, UNTIL, wait_s=0.01)[0] != GRANTED
    sender.send_pending()
    assert granter.orders == []  # nothing left, so nothing to revoke
    assert sender.outcomes() == [
        (S1, "grant_contain", "session_revoked"),  # contain grants go first
        (S1, "grant_observe", "session_revoked"),
        (S1, "regrant", "session_revoked"),
        (S1, "revoke", "nothing_granted"),  # after the orders of its own session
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
        assert sender.ask_contain(S1, UNTIL, wait_s=5)[0] == GRANTED
        granter.answer = (False, "api_error_409")
        assert sender.ask_contain(S2, UNTIL, wait_s=5)[0] != GRANTED
    finally:
        sender.close()
    assert granter.sent() == [(S1, "grant_contain", UNTIL), (S2, "grant_contain", UNTIL)]


def test_grant_contain_gives_up_after_its_wait() -> None:
    granter = Granter()
    sender = _registered(granter, S1)  # never started: nothing is sent
    started = time.monotonic()
    assert sender.ask_contain(S1, UNTIL, wait_s=0.05)[0] != GRANTED
    assert time.monotonic() - started < 2


def test_a_contain_grant_whose_waiter_gave_up_is_never_sent() -> None:
    """The engine recorded ``contain_not_granted`` when its wait
    ended, and the order, still queued, was sent and granted after it: the actuator's binding
    existed while the evidence said it did not. A grant whose waiter gave up before it left is
    dropped (``waiter_gone``); the evidence and the cluster agree."""
    granter = Granter()
    sender = _registered(granter, S1)  # not started: the order waits in the queue
    assert sender.ask_contain(S1, UNTIL, wait_s=0.05)[0] != GRANTED
    sender.send_pending()
    assert granter.sent() == []
    assert sender.outcomes() == [(S1, "grant_contain", "waiter_gone")]


def test_a_contain_grant_already_sent_is_waited_for_to_its_answer() -> None:
    """The waiter's time ran out while the order was on its way: the answer comes within the
    post's own timeout, and the engine gets it rather than a guess."""
    granter = Granter()
    granter.hang = threading.Event()
    sender = _registered(granter, S1)
    sender.start()
    try:
        result: list[bool] = []
        waiter = threading.Thread(
            target=lambda: result.append(sender.ask_contain(S1, UNTIL, wait_s=0.2)[0] == GRANTED)
        )
        waiter.start()
        time.sleep(0.5)  # past the wait: the order is with the granter
        granter.hang.set()
        waiter.join(10)
    finally:
        sender.close()
    assert result == [True]
    assert granter.sent() == [(S1, "grant_contain", UNTIL)]


def _eventually(check: Callable[[], bool], what: str, timeout_s: float = 5.0) -> None:
    deadline = time.monotonic() + timeout_s
    while not check():
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(0.01)


def test_a_started_contain_grant_answered_late_is_unknown_not_refused() -> None:
    """The order left and the granter granted it after the waiter's last wait: the answer is
    ``unknown`` from the moment the order leaves, and the late grant does not change it, since
    the evidence never recorded it."""
    granter = Granter()
    granter.hang = threading.Event()
    sender = _registered(granter, S1, timeout_s=0.05)
    assert sender.contain_answer(S1) == REFUSED  # never asked: nothing can exist
    sender.start()
    try:
        assert sender.ask_contain(S1, UNTIL, wait_s=0.2) == (UNKNOWN, "send_failed")
        assert sender.contain_answer(S1) == UNKNOWN
        granter.hang.set()
        _eventually(lambda: bool(sender.outcomes()), "the late answer")
        assert sender.outcomes() == [(S1, "grant_contain", "granted")]
        assert sender.contain_answer(S1) == UNKNOWN
        assert sender.contain_granted(S1) is False
        sender.revoke(S1)
        assert sender.contain_answer(S1) == REFUSED  # no action runs in a revoked session
    finally:
        granter.hang.set()
        sender.close()


def test_a_contain_grant_on_its_way_is_unknown_until_its_answer() -> None:
    granter = Granter()
    granter.hang = threading.Event()
    sender = _registered(granter, S1)
    sender.start()
    waiter = threading.Thread(target=sender.ask_contain, args=(S1, UNTIL), kwargs={"wait_s": 5})
    try:
        waiter.start()
        _eventually(lambda: sender.contain_answer(S1) == UNKNOWN, "the order to leave")
        granter.hang.set()
        waiter.join(5)
        assert sender.contain_answer(S1) == GRANTED
    finally:
        granter.hang.set()
        sender.close()


def _ask_in_background(sender: GrantSender, session_id: str) -> threading.Thread:
    """``ask_contain`` in a thread, returned once its order is queued."""
    queued = threading.Event()
    enqueue = sender._enqueue

    def enqueued(pending: Any) -> bool:
        accepted = enqueue(pending)
        queued.set()
        return accepted

    sender._enqueue = enqueued  # type: ignore[method-assign]
    waiter = threading.Thread(
        target=sender.ask_contain, args=(session_id, UNTIL), kwargs={"wait_s": 10}, daemon=True
    )
    waiter.start()
    assert queued.wait(5), "the contain order was not queued"
    sender._enqueue = enqueue  # type: ignore[method-assign]
    return waiter


def test_contain_grants_jump_the_observe_queue() -> None:
    """The promotion waits for its contain grant a bounded time, so the observe grants and
    regrants of other sessions, however many, do not go before it."""
    granter = Granter()
    others = [f"hs-{n:016x}" for n in range(100)]
    sender = _registered(granter, S1, S2, *others)
    for session_id in others:
        sender.grant_observe(session_id, UNTIL)
    sender.regrant(S2, UNTIL)
    waiter = _ask_in_background(sender, S1)
    sender.send_pending()
    waiter.join(5)
    sent = [(o.session_id, o.action) for o in granter.orders]
    assert sent[0] == (S1, "grant_contain")
    assert sent[1:] == [(s, "grant_observe") for s in others] + [(S2, "regrant")]
    assert sender.contain_answer(S1) == GRANTED


def test_a_contain_grant_jumps_the_observe_retries_but_never_a_due_revoke() -> None:
    """A contain grant asked for while lost observe grants are sent again goes before the next
    one; a revoke due by then still goes first, as it would have without the contain grant."""
    others = [f"hs-{n:016x}" for n in range(3)]
    mono = Mono()
    granter = Granter()
    sender = _registered(granter, S1, S2, *others, monotonic=mono)
    sender.grant_observe(S2, UNTIL)
    sender.send_pending()
    granter.answer = (False, "api_error_503")
    for session_id in others:
        sender.grant_observe(session_id, UNTIL)
    sender.send_pending()
    granter.answer = (True, "granted")
    granter.orders.clear()
    mono.t += 0.5  # every retry is due
    waiters: list[threading.Thread] = []
    post = sender._post

    def first_then_ask(url: str, envelope: bytes, timeout_s: float) -> Any:
        sender._post = post
        sender.revoke(S2)
        waiters.append(_ask_in_background(sender, S1))
        return post(url, envelope, timeout_s)

    sender._post = first_then_ask
    sender.send_pending()
    waiters[0].join(5)
    assert [(o.session_id, o.action) for o in granter.orders] == [
        (others[0], "grant_observe"),
        (S2, "revoke"),
        (S1, "grant_contain"),
        (others[1], "grant_observe"),
        (others[2], "grant_observe"),
    ]


def test_a_due_revoke_goes_ahead_of_the_queued_orders_of_other_sessions() -> None:
    """Rights that must end do not wait behind grants of other sessions; within its own session
    the revoke still goes after the orders asked for before it."""
    granter = Granter()
    others = [f"hs-{n:016x}" for n in range(20)]
    sender = _registered(granter, S1, *others)
    sender.grant_observe(S1, UNTIL)
    sender.send_pending()
    for session_id in others:
        sender.grant_observe(session_id, UNTIL)
    sender.regrant(S1, UNTIL + 60)
    sender.revoke(S1)
    sender.send_pending()
    assert granter.sent() == [
        (S1, "grant_observe", UNTIL),
        (S1, "revoke", None),
        *((session_id, "grant_observe", UNTIL) for session_id in others),
    ]
    own = [(action, outcome) for s, action, outcome in sender.outcomes() if s == S1]
    assert own[1:] == [("regrant", "session_revoked"), ("revoke", "revoked")]


def test_a_revoke_asked_for_while_the_queue_is_sent_goes_next() -> None:
    granter = Granter()
    others = [f"hs-{n:016x}" for n in range(3)]
    sender = _registered(granter, S1, *others)
    sender.grant_observe(S1, UNTIL)
    sender.send_pending()
    for session_id in others:
        sender.grant_observe(session_id, UNTIL)
    post = sender._post

    def revoke_then(url: str, envelope: bytes, timeout_s: float) -> Any:
        sender._post = post
        sender.revoke(S1)
        return post(url, envelope, timeout_s)

    sender._post = revoke_then
    sender.send_pending()
    assert [(o.session_id, o.action) for o in granter.orders[1:]] == [
        (others[0], "grant_observe"),
        (S1, "revoke"),
        (others[1], "grant_observe"),
        (others[2], "grant_observe"),
    ]


def test_an_order_whose_target_is_still_being_resolved_has_not_left() -> None:
    """The waiter that gives up meanwhile is told the truth (``refused``), and the order is never
    sent afterwards."""
    granter = Granter()
    sender = _sender(granter)
    resolving, go_on = threading.Event(), threading.Event()

    def slow() -> OrderTarget:
        resolving.set()
        go_on.wait(10)
        return POD

    sender.register(S1, slow)
    sender.start()
    answers: list[tuple[str, str]] = []
    waiter = threading.Thread(
        target=lambda: answers.append(sender.ask_contain(S1, UNTIL, wait_s=0.3)), daemon=True
    )
    try:
        waiter.start()
        assert resolving.wait(5)
        waiter.join(8)
        assert answers == [(REFUSED, "waiter_gone")]
        assert sender.contain_answer(S1) == REFUSED
        go_on.set()
        _eventually(lambda: bool(sender.outcomes()), "the order to be given up")
        assert sender.outcomes() == [(S1, "grant_contain", "waiter_gone")]
        assert granter.orders == []
    finally:
        go_on.set()
        sender.close()


def test_a_session_revoked_while_its_target_is_resolved_is_not_granted() -> None:
    granter = Granter()
    sender = _sender(granter)

    def revoked_meanwhile() -> OrderTarget:
        sender.revoke(S1)
        return POD

    sender.register(S1, revoked_meanwhile)
    sender.grant_observe(S1, UNTIL)
    sender.send_pending()
    assert [o.action for o in granter.orders] != ["grant_observe"]
    assert sender.outcomes()[0] == (S1, "grant_observe", "session_revoked")


def test_contain_grants_count_towards_the_bound_of_the_queue() -> None:
    granter = Granter()
    sender = _registered(granter, S1, S2, max_pending=1)
    waiter = _ask_in_background(sender, S1)
    assert sender.ask_contain(S2, UNTIL, wait_s=0.01) == (REFUSED, "not_queued")
    sender.grant_observe(S2, UNTIL)  # dropped too: the contain grant fills the queue
    sender.send_pending()
    waiter.join(5)
    assert [(o.session_id, o.action) for o in granter.orders] == [(S1, "grant_contain")]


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


def test_the_queue_is_bounded_but_a_revoke_is_always_accepted(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Fix round 1, I2: a full queue drops a grant, never a revoke."""
    assert MAX_PENDING == 1024
    granter = Granter()
    sender = _registered(granter, S1, S2, max_pending=1)
    sender.grant_observe(S1, UNTIL)
    sender.send_pending()
    sender.grant_observe(S2, UNTIL)  # the queue is full now
    with caplog.at_level(logging.ERROR):
        sender.regrant(S2, UNTIL)  # dropped
        sender.revoke(S1)  # accepted
    assert "not sent" in caplog.text
    sender.send_pending()
    assert granter.sent() == [
        (S1, "grant_observe", UNTIL),
        (S1, "revoke", None),
        (S2, "grant_observe", UNTIL),
    ]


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

    monkeypatch.setattr(grants, "post_grant_envelope", post)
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
    assert sender.ask_contain(S1, UNTIL, wait_s=5)[0] != GRANTED


# --- a revoke is retried until the granter answers ---------------------------


class Flaky(Granter):
    """Fails the first ``failures`` revokes, then answers ``revoked``."""

    def __init__(self, failures: int, failure: object = ConnectionError("down")) -> None:
        super().__init__((True, "granted"))
        self.failures = failures
        self.failure = failure
        self.revoke_attempts = 0

    def __call__(self, url: str, envelope: bytes, timeout_s: float) -> tuple[bool, str]:
        if json.loads(envelope)["order"]["action"] == "revoke":
            self.revoke_attempts += 1
            if self.revoke_attempts <= self.failures:
                if isinstance(self.failure, Exception):
                    raise self.failure
                return self.failure  # type: ignore[return-value]
            self.answer = (True, "revoked")
        else:
            self.answer = (True, "granted")
        return super().__call__(url, envelope, timeout_s)


class Mono:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        return self.t


def _granted_then_revoked(granter: Granter, mono: Mono, **options: Any) -> GrantSender:
    sender = _registered(granter, S1, monotonic=mono, **options)
    sender.grant_observe(S1, UNTIL)
    sender.send_pending()
    sender.revoke(S1)
    sender.send_pending()
    return sender


@pytest.mark.parametrize("failure", [ConnectionError("down"), (False, "api_error_503")])
def test_a_failed_revoke_is_retried_until_the_granter_answers_revoked(failure: object) -> None:
    granter, mono = Flaky(1, failure), Mono()
    sender = _granted_then_revoked(granter, mono)
    assert sender.pending_revokes() == [S1]
    sender.send_pending()  # not before its backoff
    assert granter.revoke_attempts == 1
    mono.t += 0.5
    sender.send_pending()
    assert granter.revoke_attempts == 2
    assert sender.pending_revokes() == []
    revokes = [o for s, a, o in sender.outcomes() if a == "revoke"]
    assert revokes[-1] == "revoked" and len(revokes) == 2
    sender.send_pending()
    mono.t += 60
    sender.send_pending()
    assert granter.revoke_attempts == 2  # acknowledged: never sent again


def test_the_backoff_doubles_from_half_a_second_up_to_fifteen() -> None:
    granter, mono = Flaky(10**6), Mono()
    sender = _granted_then_revoked(granter, mono)
    attempts = [mono.t]
    seen = granter.revoke_attempts
    while mono.t < 100 + 90:
        mono.t += 0.25
        sender.send_pending()
        if granter.revoke_attempts != seen:
            seen = granter.revoke_attempts
            attempts.append(mono.t)
    gaps = [round(b - a, 2) for a, b in itertools.pairwise(attempts)]
    assert gaps[:7] == [0.5, 1.0, 2.0, 4.0, 8.0, 15.0, 15.0]
    assert sender.pending_revokes() == [S1]


def test_a_revoke_is_given_up_once_the_binding_has_expired() -> None:
    granter, mono = Flaky(10**6), Mono()
    wall = [NOW]
    sender = GrantSender(K_GRANT, URL, post=granter, clock=lambda: wall[0], monotonic=mono)
    sender.register(S1, lambda: POD)
    sender.grant_observe(S1, UNTIL)
    sender.send_pending()
    sender.revoke(S1)
    sender.send_pending()
    wall[0] = float(UNTIL)
    mono.t += 1
    sender.send_pending()
    assert sender.pending_revokes() == []
    assert sender.outcomes()[-1] == (S1, "revoke", "binding_expired")


def test_revokes_of_a_session_are_coalesced() -> None:
    granter, mono = Flaky(0), Mono()
    sender = _registered(granter, S1, monotonic=mono)
    sender.grant_observe(S1, UNTIL)
    sender.send_pending()
    sender.revoke(S1)
    sender.revoke(S1)
    sender.send_pending()
    assert granter.revoke_attempts == 1


def test_close_drains_the_pending_revokes_within_a_bound() -> None:
    granter = Flaky(2)
    sender = _registered(granter, S1, poll_s=0.01)
    sender.grant_observe(S1, UNTIL)
    sender.send_pending()
    sender.revoke(S1)
    sender.send_pending()  # the first attempt fails
    sender.close(drain_s=5)
    assert sender.pending_revokes() == []
    assert granter.revoke_attempts == 3

    stuck = Flaky(10**6)
    other = _registered(stuck, S1, poll_s=0.01)
    other.grant_observe(S1, UNTIL)
    other.send_pending()
    other.revoke(S1)
    started = time.monotonic()
    other.close(drain_s=0.3)
    assert time.monotonic() - started < 3
    assert other.pending_revokes() == [S1]


# --- a lost observe grant is retried -----------------------------------------------


class FlakyGrant(Granter):
    """Fails the first ``failures`` grant_observe orders, then answers ``granted``."""

    def __init__(self, failures: int, failure: object = ConnectionError("down")) -> None:
        super().__init__((True, "granted"))
        self.failures = failures
        self.failure = failure
        self.grant_attempts = 0

    def __call__(self, url: str, envelope: bytes, timeout_s: float) -> tuple[bool, str]:
        if json.loads(envelope)["order"]["action"] == "grant_observe":
            self.grant_attempts += 1
            if self.grant_attempts <= self.failures:
                if isinstance(self.failure, Exception):
                    raise self.failure
                return self.failure  # type: ignore[return-value]
        return super().__call__(url, envelope, timeout_s)


def _observes(sender: GrantSender) -> list[str]:
    return [o for _, a, o in sender.outcomes() if a == "grant_observe"]


@pytest.mark.parametrize("failure", [ConnectionError("down"), (False, "api_error_503")])
def test_a_lost_observe_grant_is_retried_until_granted(failure: object) -> None:
    """Right after a control-plane scale-up the first grant can be lost: it is sent again with
    the revokes' backoff, so the session's open is not refused for it."""
    granter, mono = FlakyGrant(2, failure), Mono()
    sender = _registered(granter, S1, monotonic=mono)
    sender.grant_observe(S1, UNTIL)
    sender.send_pending()
    assert granter.grant_attempts == 1
    sender.send_pending()  # not before its backoff
    assert granter.grant_attempts == 1
    mono.t += 0.5
    sender.send_pending()
    mono.t += 1.0
    sender.send_pending()
    assert granter.grant_attempts == 3
    assert _observes(sender)[-1] == "granted"
    mono.t += 60
    sender.send_pending()
    assert granter.grant_attempts == 3  # granted: never sent again
    assert [o.expires_at for o in granter.orders] == [UNTIL]


def test_a_grant_retry_backs_off_and_is_given_up_after_its_bound() -> None:
    granter, mono = FlakyGrant(10**6), Mono()
    sender = _registered(granter, S1, monotonic=mono)
    sender.grant_observe(S1, UNTIL)
    sender.send_pending()
    attempts = [mono.t]
    seen = granter.grant_attempts
    while mono.t < 100 + 3 * grants_module.GRANT_RETRY_S:
        mono.t += 0.25
        sender.send_pending()
        if granter.grant_attempts != seen:
            seen = granter.grant_attempts
            attempts.append(mono.t)
    gaps = [round(b - a, 2) for a, b in itertools.pairwise(attempts)]
    assert gaps[:6] == [0.5, 1.0, 2.0, 4.0, 8.0, 15.0]
    assert attempts[-1] - attempts[0] <= grants_module.GRANT_RETRY_S
    assert _observes(sender)[-1] == "retry_given_up"


def test_a_grant_retry_stops_once_the_session_is_revoked() -> None:
    granter, mono = FlakyGrant(10**6), Mono()
    sender = _registered(granter, S1, monotonic=mono)
    sender.grant_observe(S1, UNTIL)
    sender.send_pending()
    sender.revoke(S1)  # the open was rolled back
    for _ in range(10):
        mono.t += 15
        sender.send_pending()
    assert granter.grant_attempts == 1


# --- contain at the promotion (ADR-015 item 4) -------------------------------------------------


def test_a_grant_contain_marks_the_session_promoted_and_no_other_order_does() -> None:
    granter = Granter()
    sender = _registered(granter, S1)
    sender.start()
    try:
        sender.grant_observe(S1, UNTIL)
        assert sender.ask_contain(S1, UNTIL, wait_s=5) == ("granted", "granted")
    finally:
        sender.close()
    contain, observe = sorted(granter.orders, key=lambda order: order.action)  # either goes first
    assert observe.promoted is None and "promoted" not in observe.fields()
    assert contain.action == "grant_contain" and contain.promoted is True
    assert contain.fields()["promoted"] is True


@pytest.mark.parametrize(
    ("answer", "error", "expected"),
    [
        ((True, "granted"), None, ("granted", "granted")),
        ((False, "api_error_403"), None, ("refused", "api_error_403")),
        ((True, "granted"), OSError("no answer"), ("unknown", "send_failed")),
        # The connection was never made, so the order did not leave: no binding can exist.
        ((True, "granted"), NotSent("ConnectionRefusedError"), ("refused", "not_sent")),
    ],
)
def test_ask_contain_gives_the_granters_answer(
    answer: tuple[bool, str], error: Exception | None, expected: tuple[str, str]
) -> None:
    granter = Granter(answer)
    granter.error = error
    sender = _registered(granter, S1)
    sender.start()
    try:
        assert sender.ask_contain(S1, UNTIL, wait_s=5) == expected
        assert sender.contain_granted(S1) is (expected[0] == "granted")
        assert sender.contain_answer(S1) == expected[0]
    finally:
        sender.close()


def test_a_contain_grant_is_forgotten_at_the_revoke() -> None:
    granter = Granter()
    sender = _registered(granter, S1)
    sender.start()
    try:
        assert sender.ask_contain(S1, UNTIL, wait_s=5)[0] == "granted"
        sender.revoke(S1)
        assert sender.contain_granted(S1) is False
    finally:
        sender.close()
    assert sender.contain_granted(S2) is False


# --- the granter's own failure may come after it changed the binding: unknown, never refused ---


@pytest.mark.parametrize(
    ("detail", "answer"),
    [
        ("api_unreachable", "unknown"),
        ("api_error_500", "unknown"),
        ("api_error_503", "unknown"),
        ("malformed_answer", "unknown"),
        ("undo_failed", "unknown"),  # revoked while it was made, and left there
        ("api_error_409", "refused"),
        ("scope_changed", "refused"),
        ("not_promoted", "refused"),
    ],
)
def test_a_granter_failure_after_a_possible_change_is_unknown(detail: str, answer: str) -> None:
    granter = Granter((False, detail))
    sender = _registered(granter, S1)
    sender.start()
    try:
        assert sender.ask_contain(S1, UNTIL, wait_s=5) == (answer, detail)
    finally:
        sender.close()


def test_a_forced_pass_sends_each_revoke_once() -> None:
    granter = Granter()
    sender = _registered(granter, S1, S2)
    for session_id in (S1, S2):
        sender.grant_observe(session_id, UNTIL)
    sender.send_pending()
    granter.answer = (False, "api_error_503")
    sender.revoke(S1)
    sender.send_pending()  # fails: not due again for half a second
    sender.revoke(S2)
    granter.orders.clear()
    sender.send_pending(force=True)
    assert [(o.session_id, o.action) for o in granter.orders] == [(S2, "revoke"), (S1, "revoke")]


def test_a_contain_grant_waits_for_one_revoke_not_for_all_those_due() -> None:
    """Three revokes to a granter that does not answer would use up the time a promotion waits.
    The contain order of a revoked session still never leaves."""
    granter = Granter()
    others = [f"hs-{n:016x}" for n in range(3)]
    sender = _registered(granter, S1, *others)
    for session_id in others:
        sender.grant_observe(session_id, UNTIL)
    sender.send_pending()
    granter.orders.clear()
    waiters = [_ask_in_background(sender, S1), _ask_in_background(sender, others[2])]
    for session_id in others:
        sender.revoke(session_id)
    sender.send_pending()
    for waiter in waiters:
        waiter.join(5)
    assert [(o.session_id, o.action) for o in granter.orders] == [
        (others[0], "revoke"),
        (S1, "grant_contain"),
        (others[1], "revoke"),
        (others[2], "revoke"),
    ]
    own = [(action, outcome) for s, action, outcome in sender.outcomes() if s == others[2]]
    assert own[1:] == [("grant_contain", "session_revoked"), ("revoke", "revoked")]
