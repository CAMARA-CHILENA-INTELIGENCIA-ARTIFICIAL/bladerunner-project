# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""CCHIA's credential between the granter and the engine (TASK-034, ADR-017 item 1): the sealed
answer, bound to its order, and the engine's side of ``cchia_token`` (``ask_cchia_token``)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from hypothesis import given
from hypothesis import strategies as st

from bladerunner.policy import cchia_token as module
from bladerunner.policy.capability import (
    KIND_GRANT,
    Order,
    OrderKey,
    OrderTarget,
    OrderVerifier,
    new_order,
)
from bladerunner.policy.cchia_token import (
    MAX_TOKEN_CHARS,
    CchiaToken,
    TokenRefused,
    open_token,
    seal_token,
)
from bladerunner.policy.grants import GrantSender
from bladerunner.policy.remote import (
    MAX_ANSWER_BYTES,
    NotSent,
    read_grant_answer,
    read_token_answer,
)

K_GRANT = OrderKey(b"g" * 32)
NOW = 1_800_000_000.0
URL = "http://granter:8080"
SESSION = "hs-0123456789abcdef"
POD = OrderTarget(kind="Pod", namespace="agents", name="agent-0", uid="0b5e7f9a-1111")
JWT = "eyJ" + "hbGciOiJSUzI1NiJ9.eyJzdWIiOiJjY2hpYSJ9.c2lnbmF0dXJl"
TOKEN = CchiaToken(JWT, int(NOW) + 600)


def _order(session_id: str = SESSION) -> Order:
    return new_order(
        kind=KIND_GRANT,
        session_id=session_id,
        decision_id=None,
        action="cchia_token",
        target=POD,
        now=NOW,
    )


# --- the sealed answer ---------------------------------------------------------------------------


def test_a_sealed_token_opens_with_its_key_and_order_only() -> None:
    order = _order()
    sealed = seal_token(K_GRANT, order, TOKEN)
    assert open_token(K_GRANT, order, sealed) == TOKEN
    for key, other in ((OrderKey(b"x" * 32), order), (K_GRANT, _order())):
        with pytest.raises(TokenRefused):
            open_token(key, other, sealed)


def test_a_sealed_token_shows_nothing_and_never_repeats() -> None:
    order = _order()
    one, two = seal_token(K_GRANT, order, TOKEN), seal_token(K_GRANT, order, TOKEN)
    assert one != two  # the same order answered twice (a granter restarted) reuses no keystream
    raw = [base64.b64decode(sealed) for sealed in (one, two)]
    assert raw[0][:32] != raw[1][:32] and raw[0][44:] != raw[1][44:]  # the salt, the ciphertext
    for data in raw:
        assert JWT.encode() not in data and b"token" not in data


@pytest.mark.parametrize("field", ["order_id", "nonce", "session_id"])
def test_each_name_of_the_order_is_bound_to_its_answer(field: str) -> None:
    """The three are the associated data: an answer opens for no order that differs in one."""
    order = _order()
    other = replace(order, **{field: getattr(_order("hs-ffffffffffffffff"), field)})
    with pytest.raises(TokenRefused):
        open_token(K_GRANT, other, seal_token(K_GRANT, order, TOKEN))


def test_the_seal_is_the_librarys_aes_256_gcm() -> None:
    """Opened with ``cryptography`` alone: salt | nonce | ciphertext and tag, the key derived from
    ``K_grant`` and the salt, the order's names as associated data. No cipher of our own."""
    order = _order()
    raw = base64.b64decode(seal_token(K_GRANT, order, TOKEN))
    info = b"bladerunner derived key\x00bladerunner cchia_token v2 aes-256-gcm\x00" + raw[:32]
    key = hmac.new(b"g" * 32, info, hashlib.sha256).digest()
    names = {"nonce": order.nonce, "order_id": order.order_id, "session_id": order.session_id}
    associated = json.dumps(names, sort_keys=True, separators=(",", ":")).encode()
    content = json.loads(AESGCM(key).decrypt(raw[32:44], raw[44:], associated))
    assert content == {"token": JWT, "expires_at": TOKEN.expires_at}


@given(position=st.integers(min_value=0), bit=st.integers(min_value=0, max_value=7))
def test_a_sealed_token_changed_anywhere_is_refused(position: int, bit: int) -> None:
    order = _order()
    data = bytearray(base64.b64decode(seal_token(K_GRANT, order, TOKEN)))
    data[position % len(data)] ^= 1 << bit
    with pytest.raises(TokenRefused):
        open_token(K_GRANT, order, base64.b64encode(bytes(data)).decode())


@pytest.mark.parametrize(
    "sealed", ["", "x", "****", "QUJD", "QUJD" * 10, "\u00e9" * 90, "Q" * 9000]
)
def test_what_is_not_a_sealed_token_is_refused(sealed: str) -> None:
    with pytest.raises(TokenRefused) as refused:
        open_token(K_GRANT, _order(), sealed)
    assert str(refused.value) == "the sealed token was refused"


@pytest.mark.parametrize("sealed", [None, 3, b"QUJD", ["x"]])
def test_a_sealed_token_is_text(sealed: Any) -> None:
    with pytest.raises(TokenRefused):
        open_token(K_GRANT, _order(), sealed)


@pytest.mark.parametrize(
    "data",
    [
        b"not json",
        b"[]",
        b'{"token": "a.b.c"}',
        b'{"token": "a.b.c", "expires_at": 0}',
        b'{"token": "a b", "expires_at": 10}',
        b'{"token": "a.b.c", "expires_at": 10, "more": 1}',
    ],
)
def test_a_well_sealed_answer_of_another_shape_is_refused(data: bytes) -> None:
    order = _order()
    with pytest.raises(TokenRefused):
        open_token(K_GRANT, order, module._seal(K_GRANT, order, data))


def test_the_answers_key_is_not_the_orders_mac() -> None:
    """The keys of the seal are derived with a label no order's canonical JSON can start with."""
    order = _order()
    assert K_GRANT._derive(b"a") != K_GRANT._derive(b"b")
    assert K_GRANT._derive(b"{}").hex() != K_GRANT._mac(b"{}")
    assert seal_token(K_GRANT, order, TOKEN) != seal_token(OrderKey(b"a" * 32), order, TOKEN)


@pytest.mark.parametrize(
    ("token", "expires_at"),
    [
        ("", 10),
        ("a.b", 10),
        ("a.b.c\n", 10),
        ("a.b.c: x", 10),
        ("a.b." + "c" * MAX_TOKEN_CHARS, 10),
        (3, 10),
        ("a.b.c", 0),
        ("a.b.c", True),
        ("a.b.c", 2**53),
    ],
)
def test_a_token_of_another_shape_is_never_built(token: Any, expires_at: Any) -> None:
    with pytest.raises(ValueError) as refused:
        CchiaToken(token, expires_at)
    assert "a.b" not in str(refused.value)


def test_a_token_is_not_shown() -> None:
    assert JWT not in repr(TOKEN) and JWT not in f"{TOKEN} {[TOKEN]}"


def test_the_longest_token_fits_the_answer() -> None:
    longest = CchiaToken("a.b." + "c" * (MAX_TOKEN_CHARS - 4), 2**53 - 1)
    sealed = seal_token(K_GRANT, _order(), longest)
    answer = json.dumps({"ok": True, "detail": "issued", "sealed": sealed})
    assert len(answer) <= MAX_ANSWER_BYTES


# --- the answer on the wire ------------------------------------------------------------------------


def test_the_token_answer_is_read() -> None:
    good = {"ok": True, "detail": "issued", "sealed": "QUJD"}
    assert read_token_answer(good) == (True, "issued", "QUJD")
    assert read_token_answer({"ok": False, "detail": "expired"}) == (False, "expired", None)


@pytest.mark.parametrize(
    "answer",
    [
        [],
        {"ok": True, "detail": "issued"},  # an ok without its token is no ok
        {"ok": False, "detail": "expired", "sealed": "QUJD"},
        {"ok": True, "detail": "issued", "sealed": 3},
        {"ok": True, "detail": "issued", "sealed": "QUJD", "token": JWT},
        {"ok": 1, "detail": "issued", "sealed": "QUJD"},
        {"ok": True, "detail": "Free text", "sealed": "QUJD"},
    ],
)
def test_a_malformed_token_answer_is_refused(answer: object) -> None:
    with pytest.raises(ValueError):
        read_token_answer(answer)


def test_no_other_grant_answer_carries_a_sealed_token() -> None:
    with pytest.raises(ValueError):
        read_grant_answer({"ok": True, "detail": "granted", "sealed": "QUJD"})


# --- the engine's side: ask_cchia_token --------------------------------------------------------------


class Granter:
    """Stands for the granter: verifies each envelope; ``answers`` in turn, the last repeated."""

    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers) or [TOKEN]
        self.orders: list[Order] = []
        self.hang: threading.Event | None = None
        self._verifier = OrderVerifier(
            K_GRANT,
            kind=KIND_GRANT,
            actions=frozenset({"cchia_token", "grant_observe", "revoke"}),
            clock=lambda: NOW,
        )

    def post(self, url: str, envelope: bytes, timeout_s: float) -> tuple[bool, str]:
        order = self._verifier.verify(envelope)
        self.orders.append(order)
        return True, "revoked" if order.action == "revoke" else "granted"

    def post_token(self, url: str, envelope: bytes, timeout_s: float) -> Any:
        if self.hang is not None:
            self.hang.wait(10)
        order = self._verifier.verify(envelope)
        self.orders.append(order)
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, CchiaToken):
            return True, "issued", seal_token(K_GRANT, order, answer)
        return answer

    def actions(self) -> list[str]:
        return [order.action for order in self.orders]


def _asked(
    granter: Granter,
    *,
    wait_s: float = 5.0,
    cancel: threading.Event | None = None,
    before: Callable[[GrantSender], None] | None = None,
    **options: Any,
) -> tuple[GrantSender, CchiaToken | None, str]:
    sender = GrantSender(
        K_GRANT,
        URL,
        post=granter.post,
        post_token=granter.post_token,
        clock=lambda: NOW,
        poll_s=0.01,
        **options,
    )
    sender.register(SESSION, lambda: POD)
    if before is not None:
        before(sender)
    sender.start()
    try:
        token, outcome = sender.ask_cchia_token(SESSION, wait_s=wait_s, cancel=cancel)
    finally:
        sender.close(drain_s=0)
    return sender, token, outcome


def test_the_engine_asks_for_a_token_after_the_sessions_grant() -> None:
    granter = Granter()
    sender, token, outcome = _asked(
        granter, before=lambda s: s.grant_observe(SESSION, int(NOW) + 9)
    )
    assert (token, outcome) == (TOKEN, "issued")
    assert granter.actions() == ["grant_observe", "cchia_token"]
    order = granter.orders[1]
    assert (order.session_id, order.target, order.expires_at) == (SESSION, POD, None)
    assert order.promoted is None
    assert (SESSION, "cchia_token", "issued") in sender.outcomes()
    assert JWT not in repr(sender.outcomes())


def test_each_run_asks_for_its_own_token() -> None:
    granter = Granter()
    sender = GrantSender(
        K_GRANT, URL, post=granter.post, post_token=granter.post_token, clock=lambda: NOW
    )
    sender.register(SESSION, lambda: POD)
    sender.start()
    try:
        for _ in range(2):
            assert sender.ask_cchia_token(SESSION, wait_s=5)[0] == TOKEN
    finally:
        sender.close(drain_s=0)
    assert len({order.nonce for order in granter.orders}) == 2


def test_the_engine_asks_again_while_the_binding_is_not_there_yet() -> None:
    """``grant_observe`` is only queued when the before-pass begins, and may be sent again."""
    missing = (False, "no_cchia_binding", None)
    granter = Granter(missing, NotSent("x"), (False, "api_unreachable", None), TOKEN)
    _, token, outcome = _asked(granter)
    assert (token, outcome) == (TOKEN, "issued")


def test_no_token_within_the_wait_is_none_with_the_reason() -> None:
    started = time.monotonic()
    _, token, outcome = _asked(Granter((False, "no_cchia_binding", None)), wait_s=0.5)
    assert (token, outcome) == (None, "no_cchia_binding")
    assert time.monotonic() - started < 5


@pytest.mark.parametrize("code", ["api_error_400", "api_error_403", "token_expiry", "bad_mac"])
def test_a_refusal_that_will_not_change_is_not_asked_again(code: str) -> None:
    granter = Granter((False, code, None))
    _, token, outcome = _asked(granter)
    assert (token, outcome) == (None, code)
    assert len(granter.orders) == 1


def test_a_token_sealed_for_another_order_is_not_taken(caplog: pytest.LogCaptureFixture) -> None:
    """A replayed or swapped answer: the engine takes no token, and logs none of it."""
    caplog.set_level("DEBUG")
    swapped = (True, "issued", seal_token(K_GRANT, _order(), TOKEN))
    _, token, outcome = _asked(Granter(swapped), wait_s=0.3)
    assert (token, outcome) == (None, "send_failed")
    assert JWT not in caplog.text and swapped[2] not in caplog.text


def test_an_expired_token_is_not_taken() -> None:
    _, token, outcome = _asked(Granter(CchiaToken(JWT, int(NOW))), wait_s=0.3)
    assert (token, outcome) == (None, "send_failed")


def test_an_abort_ends_the_wait_at_once() -> None:
    cancel = threading.Event()
    granter = Granter()
    granter.hang = threading.Event()
    threading.Timer(0.2, cancel.set).start()
    threading.Timer(2.0, granter.hang.set).start()
    sender = GrantSender(
        K_GRANT, URL, post=granter.post, post_token=granter.post_token, clock=lambda: NOW
    )
    sender.register(SESSION, lambda: POD)
    sender.start()
    started = time.monotonic()
    try:
        assert sender.ask_cchia_token(SESSION, wait_s=30, cancel=cancel) == (None, "cancelled")
        assert time.monotonic() - started < 1.5
    finally:
        granter.hang.set()
        sender.close(drain_s=0)


def test_a_revoked_session_gets_no_token() -> None:
    granter = Granter()
    _, token, outcome = _asked(granter, before=lambda s: s.revoke(SESSION))
    assert (token, outcome) == (None, "session_revoked")
    assert "cchia_token" not in granter.actions()


def test_an_order_whose_waiter_left_never_leaves() -> None:
    granter = Granter()
    sender = GrantSender(
        K_GRANT, URL, post=granter.post, post_token=granter.post_token, clock=lambda: NOW
    )
    sender.register(SESSION, lambda: POD)
    assert sender.ask_cchia_token(SESSION, wait_s=0.05) == (None, "waiter_gone")
    sender.send_pending()
    assert granter.orders == []


def test_a_full_queue_gives_no_token() -> None:
    granter = Granter()
    sender = GrantSender(K_GRANT, URL, post=granter.post, clock=lambda: NOW, max_pending=1)
    sender.grant_observe(SESSION, int(NOW) + 9)
    assert sender.ask_cchia_token(SESSION, wait_s=1) == (None, "not_queued")


def test_the_default_post_reads_the_token_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    granter = Granter()
    seen: list[tuple[str, int]] = []

    def post(host: str, port: int, envelope: bytes, timeout_s: float) -> Any:
        seen.append((host, port))
        return granter.post_token(URL, envelope, timeout_s)

    monkeypatch.setattr("bladerunner.policy.grants.post_token_envelope", post)
    sender = GrantSender(K_GRANT, URL, clock=lambda: NOW)
    sender.register(SESSION, lambda: POD)
    sender.start()
    try:
        assert sender.ask_cchia_token(SESSION, wait_s=5)[0] == TOKEN
    finally:
        sender.close(drain_s=0)
    assert seen == [("granter", 8080)]


def test_an_abort_between_two_orders_asks_no_more() -> None:
    cancel = threading.Event()

    class Aborting(Granter):
        def post_token(self, url: str, envelope: bytes, timeout_s: float) -> Any:
            answer = super().post_token(url, envelope, timeout_s)
            cancel.set()
            return answer

    granter = Aborting((False, "no_cchia_binding", None))
    _, token, outcome = _asked(granter, cancel=cancel)
    assert (token, outcome) == (None, "cancelled")
    assert len(granter.orders) == 1


def test_a_malformed_answer_gives_no_token() -> None:
    _, token, outcome = _asked(Granter(("yes", "issued", "QUJD")), wait_s=0.3)
    assert (token, outcome) == (None, "send_failed")


@pytest.mark.parametrize("end", ["deadline", "cancel"])
def test_a_wait_that_ends_as_the_token_arrives_gives_no_token_and_never_raises(end: str) -> None:
    """The token is opened already and its outcome not kept yet when the deadline or the abort
    comes: the run has no credential (re-review 1, R1-5)."""
    granter = Granter()
    opened, go = threading.Event(), threading.Event()
    sender = GrantSender(
        K_GRANT, URL, post=granter.post, post_token=granter.post_token, clock=lambda: NOW
    )
    sender.register(SESSION, lambda: POD)
    settle = sender._settle

    def late(pending: Any, ok: bool, outcome: str) -> None:
        assert pending.token
        opened.set()
        assert go.wait(10)
        settle(pending, ok, outcome)

    sender._settle = late  # type: ignore[method-assign]
    cancel = threading.Event()
    wait_s = 0.5 if end == "deadline" else 30.0
    answers: list[Any] = []

    def ask() -> None:
        try:
            answers.append(sender.ask_cchia_token(SESSION, wait_s=wait_s, cancel=cancel))
        except Exception as exc:  # noqa: BLE001 - what the test looks for
            answers.append(exc)

    asking = threading.Thread(target=ask)
    asking.start()
    sending = threading.Thread(target=lambda: _until_sent(sender, opened))
    sending.start()
    assert opened.wait(10)
    if end == "cancel":
        cancel.set()
    asking.join(10)
    go.set()
    sending.join(10)
    assert answers == [(None, "send_failed" if end == "deadline" else "cancelled")]


def _until_sent(sender: GrantSender, sent: threading.Event) -> None:
    deadline = time.monotonic() + 10
    while not sent.is_set() and time.monotonic() < deadline:
        sender.send_pending()
