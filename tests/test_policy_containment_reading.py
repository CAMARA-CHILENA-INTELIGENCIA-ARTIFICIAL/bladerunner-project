# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The granter's reading on its way to the engine: one exact shape, or no reading at all; and the
engine's question, sent from its own thread, which no revoke or promotion waits for."""

from __future__ import annotations

import threading
from typing import Any

import pytest

from bladerunner.policy.capability import (
    KIND_GRANT,
    OrderIsolation,
    OrderKey,
    OrderTarget,
    OrderVerifier,
)
from bladerunner.policy.containment import MAX_NAMES, Reading
from bladerunner.policy.grants import GrantSender
from bladerunner.policy.remote import read_containment_answer, read_grant_answer

K_GRANT = OrderKey(b"g" * 32)
NOW = 1_800_000_000.0
SESSION = "hs-0123456789abcdef"
TARGET = OrderTarget(
    kind="Pod", namespace="agents", name="agent-0", uid="0b5e7f9a-1111-4222-8333-944455556666"
)
HELD = Reading(
    target="running",
    labelled=True,
    policy="in_place",
    others=0,
    others_open=0,
    other_pods=(),
    others_known=True,
    earlier=0,
    earlier_policies=(),
    earlier_open=0,
    earlier_known=True,
    shared=True,
    sensor=f"br-sensor-{SESSION}",
    stopper="ended",
    stopper_exit=0,
    stopper_finished=1_799_999_881,
    resumed=False,
    restarted=False,
    restart_unknown=False,
    deployment_pin="pinned",
    hpa_pin=None,
)


def test_a_reading_goes_and_comes_back_the_same() -> None:
    assert Reading.read(HELD.answer()) == HELD


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("target", "ok"),
        ("labelled", 1),
        ("policy", "present"),
        ("others", -1),
        ("others", True),
        ("others", 2**40),
        ("others_open", 1),  # more open than there are
        ("other_pods", "agent-1"),
        ("other_pods", ["agent-1"]),  # named, and not counted
        ("earlier", "0"),
        ("earlier_policies", [1]),
        ("shared", None),
        ("sensor", "br-sensor-x"),
        ("sensor", "x" * 5000),
        ("stopper", "running"),
        ("stopper_exit", "0"),
        ("stopper_finished", 1.5),
        ("resumed", "no"),
        ("restarted", 0),
        ("restart_unknown", None),
        ("others_known", 1),
        ("earlier_known", "yes"),
        ("earlier_open", 1),  # more open than there are
        ("deployment_pin", "paused"),
        ("hpa_pin", True),
    ],
)
def test_a_reading_of_another_shape_is_refused(field: str, value: Any) -> None:
    with pytest.raises(ValueError):
        Reading.read({**HELD.answer(), field: value})


def test_a_reading_with_a_field_more_or_less_is_refused() -> None:
    answer = HELD.answer()
    with pytest.raises(ValueError):
        Reading.read({**answer, "more": 1})
    del answer["policy"]
    with pytest.raises(ValueError):
        Reading.read(answer)
    for value in (None, [], "x"):
        with pytest.raises(ValueError):
            Reading.read(value)


def test_the_names_are_bounded_and_a_stopper_that_did_not_end_has_no_result() -> None:
    names = [f"agent-{i}" for i in range(MAX_NAMES + 1)]
    with pytest.raises(ValueError):
        Reading.read({**HELD.answer(), "others": 50, "other_pods": names})
    with pytest.raises(ValueError):
        Reading.read({**HELD.answer(), "stopper": "live"})


def test_policies_that_could_not_be_listed_are_not_counted() -> None:
    unread = {**HELD.answer(), "earlier_known": False}
    assert Reading.read(unread).earlier_known is False
    with pytest.raises(ValueError):
        Reading.read({**unread, "earlier": 1, "earlier_policies": ["a"]})


def test_only_an_ok_carries_a_reading_and_an_ok_without_one_is_malformed() -> None:
    answer = {"ok": True, "detail": "read", "containment": HELD.answer()}
    assert read_containment_answer(answer) == (True, "read", HELD)
    refused = {"ok": False, "detail": "no_contain_role"}
    assert read_containment_answer(refused) == (False, "no_contain_role", None)
    for bad in (
        {"ok": True, "detail": "read"},
        {"ok": False, "detail": "read", "containment": HELD.answer()},
        {**answer, "scope": {}},
        {**answer, "ok": 1},
        {**answer, "detail": "Not A Code"},
        None,
    ):
        with pytest.raises(ValueError):
            read_containment_answer(bad)
    with pytest.raises(ValueError):
        read_grant_answer(answer)  # a grant's answer carries none


class Reader:
    def __init__(self, answer: Any) -> None:
        self.answer = answer
        self.orders: list[Any] = []
        self.threads: list[int] = []
        self._verifier = OrderVerifier(
            K_GRANT,
            kind=KIND_GRANT,
            actions=frozenset({"check_containment"}),
            clock=lambda: NOW,
        )

    def __call__(self, url: str, envelope: bytes, timeout_s: float) -> Any:
        self.threads.append(threading.get_ident())
        self.orders.append(self._verifier.verify(envelope))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def _sender(reader: Any) -> GrantSender:
    return GrantSender(
        K_GRANT,
        "http://granter:8080",
        post=lambda *a: (True, "granted"),
        read=reader,
        clock=lambda: NOW,
    )


def test_the_question_leaves_signed_from_the_callers_own_thread() -> None:
    """The sender's one thread carries revokes and promotions: a reading never takes its turn."""
    reader = Reader((True, "read", HELD))
    sender = _sender(reader)  # never started: nothing else could send it
    form = OrderIsolation("wide", "5f8c5f8c")
    assert sender.read_containment(SESSION, TARGET, form, wait_s=3.0) == (HELD, "read")
    (order,) = reader.orders
    assert (order.action, order.session_id, order.target, order.isolation, order.promoted) == (
        "check_containment",
        SESSION,
        TARGET,
        form,
        None,
    )
    assert reader.threads == [threading.get_ident()]


@pytest.mark.parametrize(
    ("answer", "code"),
    [
        ((False, "no_contain_role", None), "no_contain_role"),
        (ConnectionError("down"), "no_answer"),
        (TimeoutError(), "no_answer"),
        ((True, "read", None), "no_answer"),
        ((True, "read", {"target": "running"}), "no_answer"),
        ("nonsense", "no_answer"),
    ],
)
def test_no_usable_answer_is_no_reading(answer: Any, code: str) -> None:
    sender = _sender(Reader(answer))
    assert sender.read_containment(SESSION, TARGET, OrderIsolation("narrow"), wait_s=3.0) == (
        None,
        code,
    )


def test_nothing_is_asked_for_a_revoked_session() -> None:
    reader = Reader((True, "read", HELD))
    sender = _sender(reader)
    sender.revoke(SESSION)
    form = OrderIsolation("narrow")
    assert sender.read_containment(SESSION, TARGET, form, wait_s=3.0) == (None, "session_revoked")
    assert reader.orders == []
