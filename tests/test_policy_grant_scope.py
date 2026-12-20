# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The scope of a contain grant, as the granter answers it and the engine records it (ADR-015
item 5): the target pod, its ReplicaSet, its Deployment and its HPA, each by name and uid, and
the session's isolation policy. The answer is read strictly: anything else is not a scope, and
the grant's answer is then not known (``unknown``), never granted."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from bladerunner.policy.grants import GrantSender
from bladerunner.policy.remote import read_grant_answer
from tests.test_policy_grants import K_GRANT, NOW, POD, S1, UID, UNTIL, Granter, _registered

SCOPE: dict[str, Any] = {
    "pod": {"name": "agent-0", "uid": UID},
    "replicaset": {"name": "agent-7d9f", "uid": "1b5e7f9a-1111"},
    "deployment": {"name": "agent", "uid": "2b5e7f9a-1111"},
    "hpa": None,
    "isolation_policy": f"br-{S1}-isolate",
    "gitops": {"deployment": "gitops_object_held"},
}


def test_a_grant_answer_with_a_scope_is_read() -> None:
    assert read_grant_answer({"ok": True, "detail": "granted", "scope": SCOPE}) == (
        True,
        "granted",
        SCOPE,
        None,
        None,
    )
    assert read_grant_answer({"ok": True, "detail": "revoked"}) == (
        True,
        "revoked",
        None,
        None,
        None,
    )


WIDE = {"form": "wide", "hash": "5f8c5f8c", "reason": None}
NARROW = {"form": "narrow", "hash": None, "reason": "replicas_not_one"}


@pytest.mark.parametrize("isolation", [WIDE, NARROW])
def test_a_grant_answer_with_the_isolation_form_is_read(isolation: dict[str, Any]) -> None:
    """ADR-016 item 2: the granter's answer carries the form and, for the narrow one, the reason;
    ``check_isolation`` answers the form alone."""
    answer = {"ok": True, "detail": "granted", "scope": SCOPE, "isolation": isolation}
    assert read_grant_answer(answer) == (True, "granted", SCOPE, isolation, None)
    checked = {"ok": True, "detail": "checked", "isolation": isolation}
    assert read_grant_answer(checked) == (True, "checked", None, isolation, None)


@pytest.mark.parametrize(
    "isolation",
    [
        "wide",
        {"form": "wide", "hash": "5f8c5f8c"},
        {"form": "wide", "hash": None, "reason": None},
        {"form": "wide", "hash": "5f8c5f8c", "reason": "x"},
        {"form": "narrow", "hash": "5f8c5f8c", "reason": "x"},
        {"form": "narrow", "hash": None, "reason": None},
        {"form": "narrow", "hash": None, "reason": "Not A Code"},
        {"form": "both", "hash": None, "reason": "x"},
    ],
)
def test_anything_else_is_not_an_isolation_form(isolation: object) -> None:
    with pytest.raises(ValueError):
        read_grant_answer({"ok": True, "detail": "checked", "isolation": isolation})


def test_an_isolation_form_comes_with_an_ok_only() -> None:
    with pytest.raises(ValueError):
        read_grant_answer({"ok": False, "detail": "no_contain_role", "isolation": NARROW})


def _with(**changes: object) -> dict[str, Any]:
    scope = json.loads(json.dumps(SCOPE))
    scope.update(changes)
    return scope


@pytest.mark.parametrize(
    "scope",
    [
        "x",
        _with(extra=1),
        {k: v for k, v in SCOPE.items() if k != "hpa"},
        {k: v for k, v in SCOPE.items() if k != "gitops"},
        _with(pod=None),
        _with(pod={"name": "Bad Name", "uid": "1"}),
        _with(pod={"name": "agent-0", "uid": "1", "more": "x"}),
        _with(deployment={"name": "agent"}),
        _with(isolation_policy="br-hs-1-isolate"),
        _with(isolation_policy=None),
    ],
)
def test_anything_else_is_not_a_scope(scope: object) -> None:
    with pytest.raises(ValueError):
        read_grant_answer({"ok": True, "detail": "granted", "scope": scope})


def test_a_scope_comes_with_a_grant_only() -> None:
    with pytest.raises(ValueError):
        read_grant_answer({"ok": False, "detail": "ambiguous_hpa", "scope": SCOPE})


class ScopedGranter(Granter):
    def __call__(self, url: str, envelope: bytes, timeout_s: float) -> Any:
        ok, detail = super().__call__(url, envelope, timeout_s)[:2]
        if self.orders[-1].action == "grant_contain":
            return ok, detail, SCOPE
        return ok, detail


def test_ask_contain_keeps_the_scope_the_granter_answered() -> None:
    sender = _registered(ScopedGranter(), S1)
    sender.start()
    try:
        sender.grant_observe(S1, UNTIL)
        assert sender.contain_scope(S1) is None
        assert sender.ask_contain(S1, UNTIL, wait_s=5) == ("granted", "granted")
        assert sender.contain_scope(S1) == SCOPE
        sender.revoke(S1)
        assert sender.contain_scope(S1) is None
    finally:
        sender.close()


@pytest.mark.parametrize(
    "change",
    [
        {"pod": {"name": "agent-1", "uid": UID}},
        {"pod": {"name": "agent-0", "uid": "9b5e7f9a-1111"}},
        {"isolation_policy": "br-hs-fedcba9876543210-isolate"},
    ],
)
def test_a_scope_of_another_target_or_session_is_not_a_grant(change: dict[str, Any]) -> None:
    """The scope must name the order's pod and the session's isolation policy: otherwise the
    answer is not read as a grant, and the cluster may hold a binding (``unknown``)."""

    class Other(Granter):
        def __call__(self, url: str, envelope: bytes, timeout_s: float) -> Any:
            ok, detail = super().__call__(url, envelope, timeout_s)[:2]
            return ok, detail, {**SCOPE, **change}

    sender = _registered(Other(), S1)
    sender.start()
    try:
        assert sender.ask_contain(S1, UNTIL, wait_s=5) == ("unknown", "send_failed")
        assert sender.contain_scope(S1) is None
        assert sender.contain_granted(S1) is False
    finally:
        sender.close()


def test_a_refused_contain_keeps_no_scope() -> None:
    granter = Granter((False, "target_recreated"))
    sender = _registered(granter, S1)
    sender.start()
    try:
        assert sender.ask_contain(S1, UNTIL, wait_s=5) == ("refused", "target_recreated")
        assert sender.contain_scope(S1) is None
    finally:
        sender.close()


def test_the_default_post_reads_the_grant_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    from bladerunner.policy import grants

    def post(host: str, port: int, envelope: bytes, timeout_s: float) -> tuple[bool, str, Any]:
        return True, "granted", SCOPE

    monkeypatch.setattr(grants, "post_grant_envelope", post)
    sender = GrantSender(K_GRANT, "http://granter:8080")
    sender.register(S1, lambda: POD)
    sender.start()
    try:
        assert sender.ask_contain(S1, UNTIL, wait_s=5)[0] == "granted"
        assert sender.contain_scope(S1) == SCOPE
    finally:
        sender.close()


def test_the_promotion_records_the_scope(tmp_path: Path) -> None:
    from tests.hunt_fakes import TEST_PROMOTION, accept_promotion
    from tests.test_engine_session_grants import Rig, _events, _observing

    rig = Rig(tmp_path, promotion_verifiers=lambda session: accept_promotion)
    plain = rig.granter

    sent: list[dict[str, Any]] = []

    def scoped(url: str, envelope: bytes, timeout_s: float) -> Any:
        ok, detail = plain(url, envelope, timeout_s)[:2]
        order = json.loads(envelope)["order"]
        if order["action"] != "grant_contain":
            return ok, detail
        target = order["target"]
        scope = {
            **SCOPE,
            "pod": {"name": target["name"], "uid": target["uid"]},
            "isolation_policy": f"br-{order['session_id']}-isolate",
        }
        sent.append(scope)
        return ok, detail, scope

    rig.grants._post = scoped
    rig.grants.start()
    try:
        session_id = _observing(rig)
        rig.sessions.promote(session_id, actor="carol", approval=TEST_PROMOTION)
    finally:
        rig.grants.close()
    (recorded,) = _events(rig, session_id, "contain_grant")
    assert recorded == {
        "answer": "granted",
        "outcome": "granted",
        "expires_at": recorded["expires_at"],
        "scope": sent[0],
    }
    assert type(recorded["expires_at"]) is int


# --- the regrant of a contained session (a signed extension) ------------------------------------


class RegrantGranter(Granter):
    """Grants contain with ``SCOPE`` and answers each regrant ``regrant`` (with ``SCOPE`` when
    it is a grant)."""

    def __init__(self, regrant: tuple[bool, str] = (True, "regranted"), scope: Any = SCOPE):
        super().__init__()
        self.regrant = regrant
        self.scope = scope

    def __call__(self, url: str, envelope: bytes, timeout_s: float) -> Any:
        ok, detail = super().__call__(url, envelope, timeout_s)[:2]
        action = self.orders[-1].action
        if action == "grant_contain":
            return ok, detail, SCOPE
        if action == "regrant":
            return (*self.regrant, self.scope) if self.regrant[0] else self.regrant
        return ok, detail


def _contained(granter: Granter, wall: list[float]) -> GrantSender:
    from tests.test_policy_grants import URL

    sender = GrantSender(K_GRANT, URL, post=granter, clock=lambda: wall[0])
    sender.register(S1, lambda: POD)
    sender.start()
    assert sender.ask_contain(S1, UNTIL, wait_s=5) == ("granted", "granted")
    return sender


def test_a_regrant_that_reads_other_flux_labels_keeps_what_the_grant_declared() -> None:
    """Labels come and go on a healthy session: it is the same scope, and the suspension is held to
    what was declared before it."""
    declared = {"deployment": "no_sign_of_flux", "hpa": "no_sign_of_flux"}
    other = {**SCOPE, "gitops": dict.fromkeys(declared, "gitops_object_held")}
    sender = _contained(RegrantGranter(scope=other), [1_000_000.0])
    try:
        before = sender.contain_scope(S1)
        assert sender.ask_regrant(S1, UNTIL + 900, wait_s=5) == ("granted", "regranted")
        assert sender.contain_scope(S1) == before == SCOPE
    finally:
        sender.close()


def test_a_granted_regrant_keeps_contain_until_the_new_expiry() -> None:
    wall = [NOW]
    granter = RegrantGranter()
    sender = _contained(granter, wall)
    try:
        later = UNTIL + 1800
        assert sender.ask_regrant(S1, later, wait_s=5) == ("granted", "regranted")
        regrant = granter.orders[-1]
        assert (regrant.action, regrant.expires_at, regrant.promoted) == ("regrant", later, True)
        wall[0] = float(UNTIL + 1)
        assert sender.contain_granted(S1) is True
        assert sender.contain_scope(S1) == SCOPE
        wall[0] = float(later)
        assert sender.contain_granted(S1) is False  # its binding expires then
    finally:
        sender.close()


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        ((False, "scope_changed"), ("refused", "scope_changed")),
        ((False, "not_promoted"), ("refused", "not_promoted")),
    ],
)
def test_a_refused_regrant_ends_contain_at_the_old_expiry(
    answer: tuple[bool, str], expected: tuple[str, str]
) -> None:
    """The granter left the contain Role to expire at its old ``expires-at``: the engine stops
    treating contain as granted then, though the session goes on."""
    wall = [NOW]
    sender = _contained(RegrantGranter(answer), wall)
    try:
        assert sender.ask_regrant(S1, UNTIL + 1800, wait_s=5) == expected
        assert sender.contain_granted(S1) is True  # until the old expiry
        wall[0] = float(UNTIL)
        assert sender.contain_granted(S1) is False
    finally:
        sender.close()


def test_an_unknown_regrant_leaves_contain_unknown_after_the_old_expiry() -> None:
    """The regrant left and its answer is unknown: contain is granted until the old expiry, and
    from then until the new one the binding may exist, so it is unknown, never refused. A later
    refusal tells nothing of the regrant before it."""
    wall = [NOW]
    granter = RegrantGranter((False, "api_unreachable"))
    sender = _contained(granter, wall)
    try:
        assert sender.ask_regrant(S1, UNTIL + 1800, wait_s=5) == ("unknown", "api_unreachable")
        assert sender.contain_answer(S1) == "granted"
        granter.regrant = (False, "scope_changed")
        assert sender.ask_regrant(S1, UNTIL + 3600, wait_s=5) == ("refused", "scope_changed")
        wall[0] = float(UNTIL)
        assert sender.contain_granted(S1) is False
        assert sender.contain_answer(S1) == "unknown"
        wall[0] = float(UNTIL + 1800)  # the latest expiry the binding can have
        assert sender.contain_answer(S1) == "refused"
    finally:
        sender.close()


def test_a_regrant_answering_another_scope_is_not_a_grant() -> None:
    """A regrant never moves the scope: one that answers another scope is not read as a grant
    (``unknown``), and contain ends at the old expiry."""
    wall = [NOW]
    moved = {**SCOPE, "hpa": {"name": "agent-hpa", "uid": "3b5e7f9a-1111"}}
    sender = _contained(RegrantGranter(scope=moved), wall)
    try:
        assert sender.ask_regrant(S1, UNTIL + 1800, wait_s=5) == ("unknown", "send_failed")
        assert sender.contain_scope(S1) == SCOPE
        wall[0] = float(UNTIL)
        assert sender.contain_granted(S1) is False
    finally:
        sender.close()


def test_an_ok_contain_grant_without_a_scope_is_not_a_grant() -> None:
    """The granter always answers a contain grant with the scope it resolved: an ok without one
    is the granter's error, and the engine does not read it as a grant (``unknown``: the binding
    may exist), keeps no scope and never treats contain as granted."""

    class Bare(Granter):
        def __call__(self, url: str, envelope: bytes, timeout_s: float) -> Any:
            return super().__call__(url, envelope, timeout_s)[:2]

    sender = _registered(Bare(), S1)
    sender.start()
    try:
        assert sender.ask_contain(S1, UNTIL, wait_s=5) == ("unknown", "scope_missing")
        assert sender.contain_scope(S1) is None
        assert sender.contain_granted(S1) is False
    finally:
        sender.close()


def test_an_ok_regrant_of_contain_without_a_scope_is_not_a_grant() -> None:
    """A promoted regrant answered ok with no scope regranted observe only (the contain binding
    may be gone): contain ends at the old expiry and the kept scope does not move."""
    wall = [NOW]
    sender = _contained(RegrantGranter(scope=None), wall)
    try:
        assert sender.ask_regrant(S1, UNTIL + 1800, wait_s=5) == ("unknown", "scope_missing")
        assert sender.contain_scope(S1) == SCOPE
        wall[0] = float(UNTIL)
        assert sender.contain_granted(S1) is False
    finally:
        sender.close()
