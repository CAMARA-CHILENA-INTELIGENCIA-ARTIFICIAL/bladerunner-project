# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""A granter that has just started refuses the orders signed before it did (TASK-034, fix round 2).

Its nonces and the marks of its revokes died with the process before it, so such an order may have
been carried out, or revoked, already. The engine signs again what it still wants: the refusal
proves that nothing was done."""

from __future__ import annotations

import threading
import time
from typing import Any

import pytest

from bladerunner.k8s.granter import GRANT_ACTIONS, Granter, GrantOutcome
from bladerunner.k8s.session_rbac import stamp
from bladerunner.policy.capability import KIND_GRANT, OrderRefused, OrderVerifier
from bladerunner.policy.grants import GRANTED, QUEUED, REFUSED, GrantSender
from bladerunner.policy.remote import NotSent
from tests.test_k8s_granter_revoke import (
    KEY,
    NOW,
    POD,
    SESSION,
    UNTIL,
    Api,
    Clock,
    _envelope,
    _granter,
    _of,
)
from tests.test_policy_grants import with_scope

LATE = "issued_before_start"
URL = "http://granter:8080"


# --- the granter ------------------------------------------------------------------------------------


def test_a_grant_delivered_after_a_revoke_and_a_restart_makes_nothing() -> None:
    """The revoke's mark died with the first granter: only the time of the order is left."""
    api, clock = Api(), Clock()
    late = _envelope("grant_observe")
    first = _granter(api, clock)
    assert first.perform(_envelope("grant_observe")).ok
    clock.now = NOW + 1
    assert first.perform(_envelope("revoke", now=clock.now)).ok
    clock.now = NOW + 2
    assert _granter(api, clock).perform(late) == GrantOutcome(False, LATE)
    assert api.names() == set()


def test_a_grant_delivered_after_a_restart_and_a_revoke_makes_nothing() -> None:
    api, clock = Api(), Clock()
    late = _envelope("grant_observe")
    clock.now = NOW + 2
    second = _granter(api, clock)
    assert second.perform(_envelope("revoke", now=clock.now)).ok
    assert second.perform(late) == GrantOutcome(False, LATE)
    assert api.names() == set()


@pytest.mark.parametrize("action", sorted(GRANT_ACTIONS))
def test_every_order_signed_before_the_start_is_refused(action: str) -> None:
    api, clock = Api(), Clock()
    clock.now = NOW + 0.5  # the same second: the order's time is rounded down, so refused too
    granter = _granter(api, clock)
    assert granter.perform(_envelope(action)) == GrantOutcome(False, LATE)
    assert api.writes == []
    assert granter.perform(_envelope(action, now=NOW + 1)).detail != LATE


# --- the engine ---------------------------------------------------------------------------------------


class World:
    """One clock for the engine and the granter, and a granter that restarts."""

    def __init__(self) -> None:
        self.t = 0.0
        self.api = Api()
        self.orders: list[tuple[str, str]] = []  # (action, answer)
        self.down = False
        self.restart()

    def now(self) -> float:
        return NOW + self.t

    def restart(self) -> None:
        self.granter = Granter(
            self.api, KEY, namespaces=frozenset({"agents"}), clock=self.now, cchia_wait_s=10.0
        )

    def __call__(self, url: str, envelope: bytes, timeout_s: float) -> tuple[Any, ...]:
        if self.down:
            raise NotSent
        outcome = self.granter.perform(envelope)
        self.orders.append((_action(envelope), outcome.detail))
        return outcome.ok, outcome.detail, outcome.scope, outcome.isolation, outcome.cchia

    def sender(self, **options: Any) -> GrantSender:
        options.setdefault("post", self)
        sender = GrantSender(KEY, URL, clock=self.now, monotonic=lambda: self.t, **options)
        sender.register(SESSION, lambda: POD)
        return sender

    def run(self, sender: GrantSender, seconds: float) -> None:
        for _ in range(round(seconds / 0.25)):
            self.t += 0.25
            sender.send_pending()


def _action(envelope: bytes) -> str:
    import json

    return str(json.loads(envelope)["order"]["action"])


def test_a_refused_observe_grant_is_signed_again_and_the_extension_waits_for_it() -> None:
    """Sent before it, the extension would find nothing, and the grant would then make the rights
    with the expiry from before the extension."""
    world = World()
    world.t = 0.5
    world.restart()
    sender = world.sender()
    sender.grant_observe(SESSION, UNTIL)
    sender.regrant(SESSION, UNTIL + 600)
    sender.send_pending()
    assert world.orders == [("grant_observe", LATE)]
    world.run(sender, 1)
    assert world.orders[-2:] == [("grant_observe", "granted"), ("regrant", "regranted")]
    assert world.api.names() == _of("observe", "cchia")
    assert set(world.api.expiries().values()) == {stamp(UNTIL + 600)}


def test_a_refused_extension_is_signed_again() -> None:
    world = World()
    sender = world.sender()
    sender.grant_observe(SESSION, UNTIL)
    sender.send_pending()
    world.t = 5.5
    world.restart()
    sender.regrant(SESSION, UNTIL + 600)
    sender.send_pending()
    assert world.orders[-1] == ("regrant", LATE)
    world.run(sender, 1)
    assert world.orders[-1] == ("regrant", "regranted")
    assert set(world.api.expiries().values()) == {stamp(UNTIL + 600)}
    assert sender.outcomes()[-1] == (SESSION, "regrant", "regranted")


def test_a_refused_extension_whose_session_is_revoked_meanwhile_never_leaves_again() -> None:
    world = World()
    sender = world.sender()
    sender.grant_observe(SESSION, UNTIL)
    sender.send_pending()
    world.t = 5.5
    world.restart()
    sender.regrant(SESSION, UNTIL + 600)
    sender.send_pending()
    sender.revoke(SESSION)
    world.run(sender, 3)
    assert [action for action, _ in world.orders].count("regrant") == 1
    assert (SESSION, "regrant", "session_revoked") in sender.outcomes()
    assert world.orders[-1] == ("revoke", "revoked")
    assert world.api.names() == set()


def test_an_engine_behind_the_granter_gives_an_extension_up_at_its_time_limit() -> None:
    """Its clock is an hour behind: every order is refused, so the asking ends, recorded."""
    world = World()
    sender = world.sender()
    sender.grant_observe(SESSION, UNTIL)
    sender.send_pending()
    world.granter._verifier._not_before = NOW + 3600
    sender.regrant(SESSION, UNTIL + 600)
    world.run(sender, 59)
    assert sender.outcomes()[-1][1:] == ("grant_observe", "granted")  # still asking
    world.run(sender, 3)
    assert sender.outcomes()[-1] == (SESSION, "regrant", LATE)
    sent = len(world.orders)
    world.run(sender, 5)
    assert len(world.orders) == sent


def test_a_refused_revoke_is_signed_again_until_the_granter_takes_it() -> None:
    world = World()
    sender = world.sender()
    sender.grant_observe(SESSION, UNTIL)
    sender.send_pending()
    world.t = 5.5
    world.restart()
    sender.revoke(SESSION)
    sender.send_pending()
    assert world.orders[-1] == ("revoke", LATE)
    assert sender.pending_revokes() == [SESSION]
    assert world.api.names() != set()
    world.run(sender, 2)
    assert world.orders[-1] == ("revoke", "revoked")
    assert sender.pending_revokes() == []
    assert world.api.names() == set()


def test_a_refused_revoke_is_not_taken_as_done_at_the_expiry_of_the_rights() -> None:
    """The first attempt is always sent. One refused for its time is not that attempt."""
    world = World()
    sender = world.sender()
    sender.grant_observe(SESSION, int(NOW) + 100)
    sender.send_pending()
    world.t = 100.5
    world.restart()
    sender.revoke(SESSION)
    sender.send_pending()
    assert world.orders[-1] == ("revoke", LATE)
    world.run(sender, 2)
    assert world.orders[-1] == ("revoke", "revoked")
    assert (SESSION, "revoke", "binding_expired") not in sender.outcomes()


class Contain:
    """Stands for the granter of contain orders: the real verifier, and an answer with a scope."""

    def __init__(self, world: World) -> None:
        self.world = world
        self.answers: list[str] = []
        self.refused = threading.Event()
        self.start()

    def start(self) -> None:
        self.verifier = OrderVerifier(
            KEY,
            kind=KIND_GRANT,
            actions=GRANT_ACTIONS,
            clock=self.world.now,
            not_before=self.world.now(),
        )

    def __call__(self, url: str, envelope: bytes, timeout_s: float) -> tuple[Any, ...]:
        try:
            order = self.verifier.verify(envelope)
        except OrderRefused as exc:
            self.answers.append(exc.reason)
            self.refused.set()
            return False, exc.reason
        self.answers.append("granted")
        if order.action == "check_isolation":
            form = {"form": "narrow", "hash": None, "reason": "granted_narrow"}
            return True, "checked", None, form
        return with_scope(envelope, (True, "granted"))


def _asked(ask: Any) -> tuple[threading.Thread, list[Any]]:
    answers: list[Any] = []
    thread = threading.Thread(target=lambda: answers.append(ask()))
    thread.start()
    return thread, answers


def _send_until(sender: GrantSender, done: Any) -> None:
    deadline = time.monotonic() + 10
    while not done() and time.monotonic() < deadline:
        sender.send_pending()
        time.sleep(0.005)
    assert done()


@pytest.mark.parametrize("ask", ["contain", "regrant", "isolation"])
def test_an_order_waited_for_is_signed_again_within_its_wait(ask: str) -> None:
    world = World()
    contain = Contain(world)
    sender = world.sender(post=contain)
    thread, _ = _asked(lambda: sender.ask_contain(SESSION, UNTIL, wait_s=10))
    _send_until(sender, lambda: not thread.is_alive())
    sender.revoke("hs-ffffffffffffffff")  # nothing of it was granted: it changes nothing here
    world.t = 5.5
    contain.start()
    contain.refused.clear()
    asks = {
        "contain": lambda: sender.ask_contain(SESSION, UNTIL, wait_s=10),
        "regrant": lambda: sender.ask_regrant(SESSION, UNTIL + 600, wait_s=10),
        "isolation": lambda: sender.check_isolation(SESSION, wait_s=10),
    }
    thread, answers = _asked(asks[ask])
    _send_until(sender, contain.refused.is_set)
    assert thread.is_alive()  # not settled: still within its wait
    world.t = 6.1
    _send_until(sender, lambda: not thread.is_alive())
    assert contain.answers == ["granted", LATE, "granted"]
    if ask == "isolation":
        assert answers[0].reason == "granted_narrow"
    else:
        assert answers == [(GRANTED, "granted")]
        world.t = UNTIL + 60 - NOW
        assert sender.contain_granted(SESSION) is (ask == "regrant")


def test_a_refused_contain_whose_wait_ends_is_refused_and_leaves_no_doubt() -> None:
    """The refusal proves that nothing was bound: not ``unknown``, and nothing leaves later."""
    world = World()
    world.t = 0.5
    contain = Contain(world)
    sender = world.sender(post=contain)
    thread, answers = _asked(lambda: sender.ask_contain(SESSION, UNTIL, wait_s=0.5))
    _send_until(sender, contain.refused.is_set)
    thread.join(10)
    assert answers == [(REFUSED, "waiter_gone")]
    assert sender.contain_answer(SESSION) == REFUSED
    world.run(sender, 3)
    assert contain.answers == [LATE]


def test_a_contain_refused_after_its_wait_ended_on_its_way_never_leaves_again() -> None:
    """Its waiter takes the answer of the order on its way and goes: nobody would hear of a
    grant made by another one after it."""
    world = World()
    world.t = 0.5
    contain = Contain(world)
    on_its_way, answer = threading.Event(), threading.Event()

    def slow(url: str, envelope: bytes, timeout_s: float) -> tuple[Any, ...]:
        on_its_way.set()
        assert answer.wait(10)
        return contain(url, envelope, timeout_s)

    sender = world.sender(post=slow)
    leaving: list[Any] = []
    carry = sender._carry

    def seen(pending: Any) -> tuple[bool, str]:
        leaving.append(pending)
        return carry(pending)

    sender._carry = seen  # type: ignore[method-assign]
    asking, answers = _asked(lambda: sender.ask_contain(SESSION, UNTIL, wait_s=0.05))
    sending, _ = _asked(lambda: _send_until(sender, on_its_way.is_set))
    assert on_its_way.wait(10)
    deadline = time.monotonic() + 10
    while not leaving[0].settle and time.monotonic() < deadline:
        time.sleep(0.005)
    answer.set()
    asking.join(10)
    sending.join(10)
    assert answers == [(REFUSED, LATE)]
    world.run(sender, 3)
    assert contain.answers == [LATE]


def test_a_queued_contain_extension_refused_for_its_time_is_signed_again() -> None:
    world = World()
    contain = Contain(world)
    sender = world.sender(post=contain)
    thread, _ = _asked(lambda: sender.ask_contain(SESSION, UNTIL, wait_s=10))
    _send_until(sender, lambda: not thread.is_alive())
    assert sender.begin_action(SESSION, wait_s=1)
    late: list[tuple[str, str]] = []
    asked = sender.ask_regrant(
        SESSION, UNTIL + 600, wait_s=0.01, on_late=lambda *a: late.append(a), closed=lambda: False
    )
    assert asked[0] == QUEUED
    world.t = 5.5
    contain.start()
    sender.end_action(SESSION)
    sender.send_pending()
    assert contain.answers[-1] == LATE and late == []
    world.run(sender, 1)
    assert late == [(GRANTED, "granted")]


def test_a_refused_token_order_is_asked_again() -> None:
    world = World()
    sender = world.sender()
    sender.grant_observe(SESSION, UNTIL)
    sender.send_pending()
    posts = iter([(False, LATE, None), (False, "api_error_403", None)])
    sender._post_token = lambda *_: next(posts)
    thread, answers = _asked(lambda: sender.ask_cchia_token(SESSION, wait_s=10))
    _send_until(sender, lambda: not thread.is_alive())
    assert answers == [(None, "api_error_403")]


def test_an_observe_grant_refused_past_its_time_is_given_up_not_asked_another_minute() -> None:
    world = World()
    world.granter._verifier._not_before = NOW + 3600
    sender = world.sender()
    sender.grant_observe(SESSION, UNTIL)
    world.run(sender, 65)
    assert sender.outcomes()[-1] == (SESSION, "grant_observe", "retry_given_up")
