# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""On abort the engine sends a signed ``cancel(decision_id)`` to the actuator process (D7.2),
off the abort path: an abort waits for nobody, and the outcome of the send is recorded."""

from __future__ import annotations

import json
import threading
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.hunt.gate import CancelToken
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.policy.actuators import ActionOrder, ActionResult
from bladerunner.policy.capability import (
    KIND_ACT,
    OrderKey,
    OrderVerifier,
    order_ttl_s,
)
from bladerunner.policy.engine import CancelSender, PolicyEngine
from bladerunner.policy.models import ActionName
from bladerunner.policy.remote import REMOTE_UNANSWERED
from tests.test_policy_engine import UID, Rig, signed_policy

K_ACT = OrderKey(b"a" * 32)
URL = "http://actuator.bladerunner-system:8080"


class Posts:
    """Stands for the HTTP post: records each envelope and answers ``answer``."""

    def __init__(self, answer: tuple[bool, str] = (True, "canceled_late")) -> None:
        self.sent: list[tuple[str, bytes, float]] = []
        self.answer = answer
        self.hang: threading.Event | None = None

    def __call__(self, url: str, envelope: bytes, timeout_s: float) -> tuple[bool, str]:
        self.sent.append((url, envelope, timeout_s))
        if self.hang is not None:
            self.hang.wait(10)
        return self.answer


def _rig(posts: Posts, **options: Any) -> tuple[Rig, CancelSender]:
    rig = Rig(order_key=K_ACT, **options)
    sender = CancelSender(
        K_ACT, URL, clock=lambda: rig.clock.now().timestamp(), post=posts, timeout_s=1.5
    )
    rig.engine._cancel_sender = sender  # what the engine process passes at build
    return rig, sender


def _abort_during_the_action(rig: Rig, after: Any = None) -> None:
    spy = rig.spies[ActionName.SUSPEND]
    real = spy._apply

    def abort_mid_call(order: ActionOrder) -> ActionResult:
        rig.session.apply(Event.ABORT, actor="alice", detail="operator")
        if after is not None:
            after()
        return real(order)

    spy._apply = abort_mid_call  # type: ignore[method-assign]


def _decided(rig: Rig) -> Any:
    record = rig.engine.propose(rig.proposal())
    return rig.engine.decide(record.proposal_id)


def test_an_abort_during_the_action_sends_a_signed_cancel_of_its_decision() -> None:
    posts = Posts()
    rig, sender = _rig(posts)
    _abort_during_the_action(rig)
    decision = _decided(rig)
    rig.engine.execute(decision)
    assert rig.session.state is State.CLOSED
    assert posts.sent == []  # nothing on the abort path
    sender.poll_once()
    assert len(posts.sent) == 1
    ((url, envelope, timeout_s),) = posts.sent
    assert (url, timeout_s) == (URL, 1.5)
    verifier = OrderVerifier(
        K_ACT,
        kind=KIND_ACT,
        actions=frozenset({"cancel"}),
        clock=lambda: rig.clock.now().timestamp(),
    )
    order = verifier.verify(envelope)
    assert (order.action, order.decision_id) == ("cancel", decision.decision_id)
    assert order.session_id == rig.session.info.session_id
    assert (order.target.name, order.target.uid) == ("suspect-0", UID)
    assert sender.outcomes() == [(decision.decision_id, "canceled_late")]
    sender.poll_once()
    assert len(posts.sent) == 1  # once per decision


def test_an_action_that_finishes_without_an_abort_sends_no_cancel() -> None:
    posts = Posts()
    rig, sender = _rig(posts)
    assert rig.engine.execute(_decided(rig)).ok
    sender.poll_once()
    assert posts.sent == []
    assert sender.outcomes() == []
    assert sender.watched() == 0


def test_a_failed_send_is_recorded_and_not_raised() -> None:
    posts = Posts()

    def refuse(url: str, envelope: bytes, timeout_s: float) -> tuple[bool, str]:
        raise ConnectionRefusedError("down")

    rig, sender = _rig(posts)
    sender._post = refuse
    _abort_during_the_action(rig)
    decision = _decided(rig)
    rig.engine.execute(decision)
    sender.poll_once()
    assert sender.outcomes() == [(decision.decision_id, "send_failed")]


def test_the_abort_does_not_wait_for_a_hung_actuator() -> None:
    posts = Posts()
    posts.hang = threading.Event()
    rig, sender = _rig(posts)
    sender.start()
    try:
        times: list[float] = []

        def wait_for_the_send() -> None:
            deadline = time.monotonic() + 5
            while not posts.sent and time.monotonic() < deadline:
                time.sleep(0.01)

        _abort_during_the_action(rig, after=wait_for_the_send)
        started = time.monotonic()
        rig.engine.execute(_decided(rig))
        times.append(time.monotonic() - started)
        assert posts.sent  # the sender thread is stuck in the post
        started = time.monotonic()
        rig.session.apply(Event.ABORT, actor="bob")  # a second abort: closed already, at once
        times.append(time.monotonic() - started)
        assert all(t < 5 for t in times)
    finally:
        posts.hang.set()
        sender.close()
    assert sender.outcomes()[-1][1] == "canceled_late"


def test_the_sender_checks_what_it_is_given() -> None:
    with pytest.raises(TypeError):
        CancelSender(b"a" * 32, URL)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        CancelSender(K_ACT, "https://actuator:8443")
    with pytest.raises(ValueError):
        CancelSender(K_ACT, URL, timeout_s=0)
    rig = Rig()
    args = (rig.policy, list(rig.spies.values()), rig.verifier, rig.checker, rig.clock)
    with pytest.raises(TypeError):
        PolicyEngine(*args, order_key=K_ACT, cancel_sender=object())  # type: ignore[arg-type]
    with pytest.raises(ValueError):  # a cancel needs the engine to sign its orders
        PolicyEngine(*args, cancel_sender=CancelSender(K_ACT, URL))


def test_the_sender_posts_over_http_to_the_actuator_process() -> None:
    import http.server

    seen: list[bytes] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            seen.append(self.rfile.read(int(self.headers["Content-Length"])))
            body = b'{"ok": true, "detail": "canceled_clean"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.handle_request, daemon=True)
    thread.start()
    try:
        rig = Rig(order_key=K_ACT)
        sender = CancelSender(K_ACT, f"http://127.0.0.1:{server.server_address[1]}")
        rig.engine._cancel_sender = sender
        _abort_during_the_action(rig)
        decision = _decided(rig)
        rig.engine.execute(decision)
        sender.poll_once()
    finally:
        thread.join(5)
        server.server_close()
    assert len(seen) == 1
    assert sender.outcomes() == [(decision.decision_id, "canceled_clean")]


def test_the_watch_table_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    from bladerunner.policy import engine as engine_module

    monkeypatch.setattr(engine_module, "MAX_WATCHED", 1)
    rig, sender = _rig(Posts())
    target = rig.proposal().target
    first, second = CancelToken(), CancelToken()
    sender.watch(first, "hs-0123456789abcdef", "dc-1", target)
    sender.watch(second, "hs-0123456789abcdef", "dc-2", target)
    assert sender.watched() == 1
    sender.unwatch(first)
    assert sender.watched() == 0


def test_the_sender_starts_once_and_closes_without_a_start() -> None:
    sender = CancelSender(K_ACT, URL, poll_s=0.01)
    sender.close()  # never started: nothing to join
    other = CancelSender(K_ACT, URL, poll_s=0.01)
    other.start()
    try:
        with pytest.raises(RuntimeError):
            other.start()
    finally:
        other.close()
    with pytest.raises(ValueError):
        CancelSender(K_ACT, URL, poll_s=0)


# --- an action whose answer never came -------------------------------------------------------


def _unanswered(rig: Rig) -> Any:
    """Execute an action whose order left and got no usable answer. Returns its decision."""
    spy = rig.spies[ActionName.SUSPEND]

    def lost(order: ActionOrder) -> ActionResult:
        return ActionResult(order.decision_id, ActionName.SUSPEND, False, REMOTE_UNANSWERED)

    spy._apply = lost  # type: ignore[method-assign]
    decision = _decided(rig)
    assert rig.engine.execute(decision).detail == REMOTE_UNANSWERED
    return decision


def test_an_abort_after_an_unanswered_action_sends_one_cancel() -> None:
    """The engine stopped waiting, but the actuator may still be working: the abort reaches it."""
    posts = Posts()
    rig, sender = _rig(posts)
    decision = _unanswered(rig)
    sender.poll_once()
    assert posts.sent == []  # nobody stopped it
    assert sender.watched() == 1
    rig.session.apply(Event.ABORT, actor="alice", detail="operator")
    for _ in range(3):
        sender.poll_once()
    assert len(posts.sent) == 1
    order = json.loads(posts.sent[0][1])["order"]
    assert (order["action"], order["decision_id"]) == ("cancel", decision.decision_id)
    assert sender.watched() == 0


def test_an_abort_still_cancels_an_unanswered_action_after_its_verification_failed() -> None:
    posts = Posts()
    rig, sender = _rig(posts)
    decision = _unanswered(rig)
    rig.checker.held = False
    rig.engine.verify(decision)
    assert rig.session.state is not State.CLOSED
    rig.session.apply(Event.ABORT, actor="alice")
    sender.poll_once()
    sender.poll_once()
    assert len(posts.sent) == 1


def test_an_unanswered_action_is_watched_only_until_its_order_expires() -> None:
    posts = Posts()
    rig, sender = _rig(posts)
    _unanswered(rig)
    rig.clock.advance(timedelta(seconds=order_ttl_s("suspend") - 2))  # the rig's action
    sender.poll_once()
    assert sender.watched() == 1
    rig.clock.advance(timedelta(seconds=2))
    sender.poll_once()
    assert sender.watched() == 0  # the actuator makes no call after it
    rig.session.apply(Event.ABORT, actor="alice")
    sender.poll_once()
    assert posts.sent == []


def test_an_abort_while_the_action_hangs_does_not_wait_for_it() -> None:
    posts = Posts()
    rig, sender = _rig(posts)
    spy = rig.spies[ActionName.SUSPEND]
    entered, release = threading.Event(), threading.Event()

    def hung(order: ActionOrder) -> ActionResult:
        entered.set()
        release.wait(10)
        return ActionResult(order.decision_id, ActionName.SUSPEND, False, REMOTE_UNANSWERED)

    spy._apply = hung  # type: ignore[method-assign]
    decision = _decided(rig)
    action = threading.Thread(target=rig.engine.execute, args=(decision,), daemon=True)
    action.start()
    try:
        assert entered.wait(5)
        started = time.monotonic()
        rig.session.apply(Event.ABORT, actor="alice")
        assert time.monotonic() - started < 2
        assert action.is_alive()
        sender.poll_once()
        assert len(posts.sent) == 1  # sent while the action still hangs
    finally:
        release.set()
        action.join(5)
    sender.poll_once()
    assert len(posts.sent) == 1


def test_a_conclusion_after_an_unanswered_action_sends_one_cancel() -> None:
    """Any close counts, not only an abort: nothing of a closed session goes on writing."""
    posts = Posts()
    rig, sender = _rig(posts)
    decision = _unanswered(rig)
    assert rig.engine.verify(decision).held
    sender.poll_once()
    assert posts.sent == []
    rig.engine.conclude(decision)
    assert rig.session.state is State.CLOSED
    sender.poll_once()
    sender.poll_once()
    assert len(posts.sent) == 1


# --- a new action of a session with an unanswered one ----------------------------------------


@pytest.fixture
def signed(tmp_path: Path, approval_keys: dict[str, Path]) -> dict[str, Any]:
    """The options of a rig whose policy knows the test signers."""
    return {"policy": signed_policy(tmp_path, approval_keys), "keys": approval_keys}


def _act_again(rig: Rig, first: Any, posts: Posts) -> list[int]:
    """Fail the verification of ``first`` and execute another decision of the session. Returns
    how many cancels had been sent when its actuator was called."""
    rig.checker.held = False
    rig.engine.verify(first)
    spy = rig.spies[ActionName.SUSPEND]
    before: list[int] = []

    def answered(order: ActionOrder) -> ActionResult:
        before.append(len(posts.sent))
        return ActionResult(order.decision_id, ActionName.SUSPEND, True, "done")

    spy._apply = answered  # type: ignore[method-assign]
    rig.run_signed()
    return before


def test_a_new_action_first_cancels_the_unanswered_one_once(signed: dict[str, Any]) -> None:
    posts = Posts()
    rig, sender = _rig(posts, **signed)
    first = _unanswered(rig)
    assert _act_again(rig, first, posts) == [1]  # sent before the new order left
    order = json.loads(posts.sent[0][1])["order"]
    assert (order["action"], order["decision_id"]) == ("cancel", first.decision_id)
    rig.session.apply(Event.ABORT, actor="alice")
    sender.poll_once()
    assert len(posts.sent) == 1  # the abort sends no second one
    assert sender.watched() == 0


def test_a_new_action_goes_on_if_that_cancel_gets_no_answer(signed: dict[str, Any]) -> None:
    posts = Posts()
    rig, sender = _rig(posts, **signed)

    def lost(url: str, envelope: bytes, timeout_s: float) -> tuple[bool, str]:
        posts.sent.append((url, envelope, timeout_s))
        raise TimeoutError

    sender._post = lost
    first = _unanswered(rig)
    assert _act_again(rig, first, posts) == [1]
    assert sender.outcomes() == [(first.decision_id, "send_failed")]
    sender.poll_once()
    assert len(posts.sent) == 1  # once, also when nobody answered


def test_a_new_action_cancels_nothing_of_another_session_nor_an_expired_order() -> None:
    posts = Posts()
    rig, sender = _rig(posts)
    target = rig.proposal().target
    other, expired, running = CancelToken(), CancelToken(), CancelToken()
    now = int(rig.clock.now().timestamp())
    mine, theirs = "hs-0123456789abcdef", "hs-fedcba9876543210"
    sender.watch(other, theirs, "dc-1", target)
    sender.keep(other, until=now + 20, stopped=lambda: False)
    sender.watch(expired, mine, "dc-1", target)
    sender.keep(expired, until=now, stopped=lambda: False)
    sender.watch(running, mine, "dc-2", target)  # not unanswered: the engine still waits for it
    sender.cancel_unanswered(mine)
    assert posts.sent == []
    assert sender.watched() == 2


def test_the_cancels_before_a_new_action_take_one_timeout_in_all() -> None:
    """The new order is signed already: its life must not run out behind earlier ones. What does
    not fit is left to the sender's thread, and is still sent once."""
    posts = Posts()
    mono = [0.0]

    def slow(url: str, envelope: bytes, timeout_s: float) -> tuple[bool, str]:
        posts.sent.append((url, envelope, timeout_s))
        mono[0] += timeout_s
        raise TimeoutError

    sender = CancelSender(
        K_ACT, URL, post=slow, timeout_s=1.5, clock=lambda: 1000.0, monotonic=lambda: mono[0]
    )
    target = Rig().proposal().target
    session = "hs-0123456789abcdef"
    for number in (1, 2, 3):
        token = CancelToken()
        sender.watch(token, session, f"dc-{number}", target)
        sender.keep(token, until=1020, stopped=lambda: False)
    sender.cancel_unanswered(session)
    assert len(posts.sent) == 1
    sender.poll_once()
    sender.poll_once()
    assert [json.loads(e)["order"]["decision_id"] for _, e, _ in posts.sent] == [
        "dc-1",
        "dc-2",
        "dc-3",
    ]
