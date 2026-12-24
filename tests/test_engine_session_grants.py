# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The engine's sessions and the granter (C17): ``grant_observe`` when a session opens, ``revoke``
when it is aborted (without waiting), when its TTL expires and when it closes in any other way,
``regrant`` when a signed extension is accepted. The sweep finds the closed sessions on its own
thread, every ``SWEEP_PERIOD_S``."""

from __future__ import annotations

import json
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from bladerunner.approval.doubles import StaticTargetResolver
from bladerunner.engine.sessions import SWEEP_PERIOD_S, EngineParts, EngineSessions
from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.promotion import PromotionRejected
from bladerunner.hunt.proposals import ApprovalRequest
from bladerunner.hunt.session import ExtensionRejected, HuntSession, SessionInfo
from bladerunner.policy.capability import OrderKey
from bladerunner.policy.engine import CancelSender, EngineError, PolicyEngine
from bladerunner.policy.grants import GrantSender
from tests.hunt_fakes import TEST_PROMOTION, accept_promotion
from tests.test_engine_sessions import make_factory
from tests.test_policy_abort_cancel import K_ACT
from tests.test_policy_engine import POLICY, UID
from tests.test_policy_grants import with_scope

K_GRANT = OrderKey(b"g" * 32)
START = datetime(2027, 1, 15, 8, 0, 0, tzinfo=timezone.utc)
URL = "http://127.0.0.1:9"


class Granter:
    def __init__(self) -> None:
        self.orders: list[dict[str, Any]] = []
        self.fail = False

    def __call__(self, url: str, envelope: bytes, timeout_s: float) -> tuple[Any, ...]:
        if self.fail:
            raise ConnectionError("down")
        order = json.loads(envelope)["order"]
        self.orders.append(order)
        return with_scope(envelope, (True, "revoked" if order["action"] == "revoke" else "granted"))

    def sent(self) -> list[tuple[str, str, int | None]]:
        return [(o["session_id"], o["action"], o["expires_at"]) for o in self.orders]


def accept_extension(session: HuntSession) -> Any:
    def verify(info: SessionInfo, expires_at: datetime, actor: str, request: Any) -> bool:
        return True

    return verify


class Rig:
    def __init__(self, tmp_path: Path, *, wire_grants: bool = True, **options: Any) -> None:
        self.clock = ManualClock(START, 1000.0)
        self.granter = Granter()
        self.grants = GrantSender(
            K_GRANT, URL, post=self.granter, clock=lambda: self.clock.now().timestamp()
        )
        self.resolver = StaticTargetResolver({("local", "agents", "Pod", "suspect-0"): UID})
        base = make_factory(URL)

        def factory(parts: EngineParts) -> PolicyEngine:
            engine = base(parts)
            if not wire_grants:
                engine._grant_sender = None
            return engine

        self.sessions = EngineSessions(
            policy=POLICY,
            evidence_root=tmp_path / "evidence",
            cluster="local",
            resolver=self.resolver,
            cancel_sender=CancelSender(K_ACT, URL),
            grant_sender=self.grants,
            engine_factory=factory,
            clock=self.clock,
            **options,
        )

    def open(self, ttl: timedelta = timedelta(minutes=30), name: str = "suspect-0") -> HuntSession:
        return self.sessions.open(
            namespace="agents",
            kind="Pod",
            name=name,
            ttl=ttl,
            opened_by="alice",
        )

    def send(self) -> list[tuple[str, str, int | None]]:
        self.grants.send_pending()
        return self.granter.sent()


def test_opening_a_session_grants_observe_until_its_expiry_on_the_resolved_pod(
    tmp_path: Path,
) -> None:
    rig = Rig(tmp_path)
    session = rig.open()
    session_id = session.info.session_id
    until = int(session.expires_at.timestamp())
    assert until == int((START + timedelta(minutes=30)).timestamp())
    assert rig.send() == [(session_id, "grant_observe", until)]
    (order,) = rig.granter.orders
    assert order["target"] == {
        "kind": "Pod",
        "namespace": "agents",
        "name": "suspect-0",
        "uid": UID,
    }


def test_a_session_whose_pod_is_gone_is_not_granted(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    session = rig.open(name="suspect-9")  # the resolver knows no such pod
    assert rig.send() == []
    assert rig.grants.outcomes() == [
        (session.info.session_id, "grant_observe", "target_unresolved")
    ]


def test_an_abort_revokes_without_waiting(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    session_id = rig.open().info.session_id
    rig.send()
    assert rig.sessions.abort(session_id, "alice") is State.CLOSED
    assert rig.granter.sent()[-1][1] == "grant_observe"  # the abort sent nothing itself
    assert rig.send()[-1] == (session_id, "revoke", None)


def test_an_expired_ttl_revokes_at_the_next_sweep(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    session_id = rig.open(ttl=timedelta(minutes=1)).info.session_id
    rig.send()
    rig.sessions.sweep()
    assert rig.send() == [(session_id, "grant_observe", rig.granter.orders[0]["expires_at"])]
    rig.clock.advance(timedelta(minutes=2))
    rig.sessions.sweep()
    assert rig.send()[-1] == (session_id, "revoke", None)
    assert rig.sessions.summary() == []
    rig.sessions.sweep()
    assert [s[1] for s in rig.send()].count("revoke") == 1  # once


def test_a_session_closed_in_any_other_way_is_revoked_at_the_next_sweep(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    session = rig.open()
    rig.send()
    session.apply(Event.ABORT, actor="engine", detail="any_close")  # not through EngineSessions
    rig.sessions.sweep()
    assert rig.send()[-1] == (session.info.session_id, "revoke", None)


def test_the_sweep_runs_on_its_own_thread_until_closed(tmp_path: Path) -> None:
    assert SWEEP_PERIOD_S == 1.0
    rig = Rig(tmp_path)
    session_id = rig.open(ttl=timedelta(minutes=1)).info.session_id
    rig.clock.advance(timedelta(minutes=2))
    rig.sessions.start(period_s=0.01)
    try:
        with pytest.raises(RuntimeError):
            rig.sessions.start(period_s=0.01)
        deadline = time.monotonic() + 5
        while (session_id, "revoke", None) not in rig.send():
            assert time.monotonic() < deadline
            time.sleep(0.01)
    finally:
        rig.sessions.close()
    with pytest.raises(ValueError):
        Rig(tmp_path / "other").sessions.start(period_s=0)
    Rig(tmp_path / "third").sessions.close()  # never started


def test_a_sweep_that_fails_does_not_stop_the_thread(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    rig = Rig(tmp_path)
    calls: list[int] = []
    done = threading.Event()

    def failing() -> None:
        calls.append(1)
        if len(calls) >= 2:
            done.set()
        raise RuntimeError("boom")

    rig.sessions.sweep = failing  # type: ignore[method-assign]
    rig.sessions.start(period_s=0.01)
    try:
        assert done.wait(5)
    finally:
        rig.sessions.close()
    assert "RuntimeError" in caplog.text


def test_an_accepted_extension_regrants_until_the_new_expiry(tmp_path: Path) -> None:
    rig = Rig(tmp_path, extension_verifiers=accept_extension)
    session = rig.open()
    session_id = session.info.session_id
    rig.send()
    request = ApprovalRequest(b"{}", ())
    rig.sessions.extend(session_id, timedelta(minutes=10), actor="carol", approval=request)
    until = int((START + timedelta(minutes=40)).timestamp())
    assert rig.send()[-1] == (session_id, "regrant", until)


def test_a_rejected_extension_regrants_nothing(tmp_path: Path) -> None:
    rig = Rig(tmp_path)  # no extension verifier: every extension is denied
    session_id = rig.open().info.session_id
    rig.send()
    with pytest.raises(ExtensionRejected):
        rig.sessions.extend(
            session_id, timedelta(minutes=10), actor="carol", approval=ApprovalRequest(b"{}", ())
        )
    assert [s[1] for s in rig.send()] == ["grant_observe"]
    with pytest.raises(KeyError):
        rig.sessions.extend(
            "hs-0000000000000000",
            timedelta(minutes=1),
            actor="c",
            approval=ApprovalRequest(b"{}", ()),
        )


def test_an_engine_without_the_grant_sender_is_refused(tmp_path: Path) -> None:
    rig = Rig(tmp_path, wire_grants=False)
    with pytest.raises(EngineError):
        rig.open()
    assert rig.sessions.summary() == []
    assert rig.send() == []


def test_the_registry_takes_only_a_grant_sender(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        EngineSessions(
            policy=POLICY,
            evidence_root=tmp_path,
            cluster="local",
            resolver=StaticTargetResolver({}),
            cancel_sender=CancelSender(K_ACT, URL),
            grant_sender=object(),  # type: ignore[arg-type]
            engine_factory=make_factory(URL),
        )


def test_the_engine_status_shows_the_revokes_not_yet_acknowledged(tmp_path: Path) -> None:
    """Fix round 1, I2."""
    from bladerunner.engine.sessions import engine_handlers

    rig = Rig(tmp_path)
    session_id = rig.open().info.session_id
    rig.send()
    status = engine_handlers(rig.sessions)["status"]
    assert status({})["pending_revokes"] == []
    rig.granter.fail = True
    rig.sessions.abort(session_id, "alice")
    assert status({})["pending_revokes"] == [session_id]
    rig.send()
    assert status({})["pending_revokes"] == [session_id]


# --- contain at the promotion (ADR-015 item 4) -------------------------------------------------


def _events(rig: Rig, session_id: str, type: str) -> list[dict[str, Any]]:
    folder = rig.sessions._root / session_id / "events"
    found = [json.loads(name.read_bytes()) for name in sorted(folder.iterdir())]
    return [e["payload"] for e in found if e["source"] == "session" and e["type"] == type]


def _observing(rig: Rig) -> str:
    session = rig.open()
    session.apply(Event.PREPARE, actor="alice")
    session.apply(Event.SENSORS_READY, actor="alice")
    return session.info.session_id


@pytest.mark.parametrize(
    ("fail", "expected"),
    [(False, {"answer": "granted", "outcome": "granted"}), (True, None)],
)
def test_the_promotion_records_the_granter_answer(
    tmp_path: Path, fail: bool, expected: dict[str, str] | None
) -> None:
    rig = Rig(tmp_path, promotion_verifiers=lambda session: accept_promotion)
    rig.grants.start()
    try:
        session_id = _observing(rig)
        rig.granter.fail = fail
        rig.sessions.promote(session_id, actor="carol", approval=TEST_PROMOTION)
    finally:
        rig.grants.close()
    (recorded,) = _events(rig, session_id, "contain_grant")
    if expected is None:  # the granter never answered: the grant may or may not exist
        assert recorded == {
            "answer": "unknown",
            "outcome": "send_failed",
            "expires_at": recorded["expires_at"],
        }
    else:
        (order,) = [o for o in rig.granter.orders if o["action"] == "grant_contain"]
        assert (order["session_id"], order["promoted"]) == (session_id, True)
        assert recorded == {
            **expected,
            "expires_at": order["expires_at"],
            "scope": recorded["scope"],
        }
        assert recorded["scope"]["pod"] == {"name": "suspect-0", "uid": UID}


@pytest.mark.parametrize(
    ("answer", "recorded"),
    [
        ((False, "ambiguous_hpa"), ("refused", "ambiguous_hpa")),
        ((False, "api_unreachable"), ("unknown", "api_unreachable")),
    ],
)
def test_the_granter_answer_is_recorded_in_the_evidence(
    tmp_path: Path, answer: tuple[bool, str], recorded: tuple[str, str]
) -> None:
    """The code the granter answered, not only that contain was not granted."""
    rig = Rig(tmp_path, promotion_verifiers=lambda session: accept_promotion)
    rig.grants._post = lambda url, envelope, timeout_s: answer
    rig.grants.start()
    try:
        session_id = _observing(rig)
        assert rig.sessions.promote(session_id, actor="carol", approval=TEST_PROMOTION) == recorded
        (event,) = _events(rig, session_id, "contain_grant")
    finally:
        rig.grants.close(drain_s=0)
    assert (event["answer"], event["outcome"]) == recorded
    assert "scope" not in event


def test_the_contain_grant_records_the_expiry_it_asked_for(tmp_path: Path) -> None:
    # A signed extension that lands while the answer is awaited regrants contain unpromoted, and
    # the granter keeps the old expiry: the evidence must say when contain ends.
    rig = Rig(tmp_path, promotion_verifiers=lambda session: accept_promotion)
    rig.grants.start()
    try:
        session_id = _observing(rig)
        session = rig.sessions._session(session_id)
        assert session is not None
        until = int(session.expires_at.timestamp())
        rig.sessions.promote(session_id, actor="carol", approval=TEST_PROMOTION)
    finally:
        rig.grants.close()
    (recorded,) = _events(rig, session_id, "contain_grant")
    (order,) = [o for o in rig.granter.orders if o["action"] == "grant_contain"]
    assert recorded["expires_at"] == order["expires_at"] == until


def test_contain_is_never_asked_for_an_observe_session(tmp_path: Path) -> None:
    rig = Rig(tmp_path, promotion_verifiers=lambda session: lambda info, actor, request: None)
    rig.grants.start()
    try:
        session_id = _observing(rig)
        from bladerunner.hunt.promotion import PromotionRejected

        with pytest.raises(PromotionRejected):
            rig.sessions.promote(session_id, actor="carol", approval=TEST_PROMOTION)
        rig.grants.send_pending()
    finally:
        rig.grants.close()
    assert [o for o in rig.granter.orders if o["action"] == "grant_contain"] == []
    assert _events(rig, session_id, "contain_grant") == []
    assert rig.grants.contain_granted(session_id) is False


def test_an_open_proposal_is_evaluated_again_after_promotion(tmp_path: Path) -> None:
    from bladerunner.policy.models import Proposal
    from tests.test_engine_sessions import controller_event
    from tests.test_policy_engine import TARGET

    rig = Rig(tmp_path, promotion_verifiers=lambda session: accept_promotion)
    rig.grants.start()
    try:
        session_id = _observing(rig)
        citation = rig.sessions.record(session_id, "netflow", "observation", controller_event())
        engine = rig.sessions.engine(session_id)
        assert engine is not None
        proposal = Proposal(
            action="suspend",
            rung=1,
            target=TARGET,
            evidence_refs=(citation,),
            skip_from_rung=None,
            justification_sha256=None,
            corroborations=(),
            skip_justification=None,
        )
        proposal_id = engine.propose(proposal).proposal_id
        engine.decide(proposal_id)  # in observe: never execute
        rig.sessions.promote(session_id, actor="carol", approval=TEST_PROMOTION)
    finally:
        rig.grants.close()
    decisions = _events(rig, session_id, "policy_decision")
    assert [d["decision"]["proposal_id"] for d in decisions] == [proposal_id, proposal_id]
    assert decisions[0]["decision"]["outcome"] == "propose_only"
    assert decisions[1]["decision"]["transitions"] > decisions[0]["decision"]["transitions"]
    # A new checkpoint of the proposal, taken after the promotion, for whoever signs next.
    folder = rig.sessions._root / session_id / "events"
    order = [json.loads(n.read_bytes()) for n in sorted(folder.iterdir())]
    kinds = [
        (e["type"], e["payload"].get("proposal_id")) for e in order if e["source"] == "session"
    ]
    promoted = kinds.index(("mode_promoted", None))
    assert ("checkpoint", proposal_id) in kinds[promoted:]


@pytest.mark.parametrize(
    ("answer", "with_scope", "recorded", "held"),
    [
        ((True, "regranted"), True, {"answer": "granted", "outcome": "regranted"}, True),
        ((False, "scope_changed"), False, {"answer": "refused", "outcome": "scope_changed"}, False),
        # An ok without the scope it regranted is not a contain regrant (absence is not granted).
        ((True, "regranted"), False, {"answer": "unknown", "outcome": "scope_missing"}, False),
    ],
)
def test_the_engine_records_the_regrant_answer(
    tmp_path: Path,
    answer: tuple[bool, str],
    with_scope: bool,
    recorded: dict[str, Any],
    held: bool,
) -> None:
    """A signed extension of a session that holds contain regrants it marked promoted, waits for
    the granter's answer and records it (``contain_regrant``) with the new expiry and, for a
    grant, the scope; a refused one, or an ok that names no scope, leaves contain to end at the
    old expiry, and the engine stops treating it as granted then."""
    rig = Rig(
        tmp_path,
        promotion_verifiers=lambda session: accept_promotion,
        extension_verifiers=accept_extension,
    )
    plain = rig.granter
    scopes: list[dict[str, Any]] = []

    def scoped(url: str, envelope: bytes, timeout_s: float) -> Any:
        ok, detail = plain(url, envelope, timeout_s)[:2]
        order = json.loads(envelope)["order"]
        target = order["target"]
        scope = {
            "pod": {"name": target["name"], "uid": target["uid"]},
            "replicaset": None,
            "deployment": None,
            "hpa": None,
            "isolation_policy": f"br-{order['session_id']}-isolate",
        }
        if order["action"] == "grant_contain":
            scopes.append(scope)
            return ok, detail, scope
        if order["action"] == "regrant":
            return (*answer, scope) if with_scope else answer
        return ok, detail

    rig.grants._post = scoped
    rig.grants.start()
    try:
        session_id = _observing(rig)
        rig.sessions.promote(session_id, actor="carol", approval=TEST_PROMOTION)
        session = rig.sessions._session(session_id)
        assert session is not None
        old = int(session.expires_at.timestamp())
        rig.sessions.extend(
            session_id, timedelta(minutes=10), actor="carol", approval=ApprovalRequest(b"{}", ())
        )
        new = int(session.expires_at.timestamp())
    finally:
        rig.grants.close()
    (regrant,) = [o for o in rig.granter.orders if o["action"] == "regrant"]
    assert (regrant["promoted"], regrant["expires_at"]) == (True, new)
    (event,) = _events(rig, session_id, "contain_regrant")
    expected = {**recorded, "expires_at": new}
    if held:
        expected["scope"] = scopes[0]
    assert event == expected
    rig.clock.advance(timedelta(seconds=old - START.timestamp() + 1))
    assert rig.grants.contain_granted(session_id) is held


# --- Fix round 3 (Le-A security re-review 3: N-4) ---


def test_a_late_regrant_answer_never_holds_the_sender_during_a_cchia_pass(
    tmp_path: Path,
) -> None:
    """N-4: the answer of a queued regrant that comes back while its session runs the after-pass
    is handed on without waiting in the sender's one thread: the revoke of another session
    leaves at once, and the answer is still recorded before the seal."""
    in_pass, release = threading.Event(), threading.Event()

    def assessor(phase: str, info: Any, recorder: Any, **_: Any) -> tuple[str, dict[str, Any]]:
        if phase == "after":
            in_pass.set()
            release.wait(10)
        return "cchia_unavailable", {"status": "no_evidence", "reason": "spy"}

    rig = Rig(
        tmp_path,
        promotion_verifiers=lambda session: accept_promotion,
        extension_verifiers=accept_extension,
        assessor=assessor,
    )
    rig.resolver._uids[("local", "agents", "Pod", "other-0")] = (
        "0b9c1f3e-2a4d-4c6e-8f10-123456789abc"
    )
    answered = rig.granter.__call__

    def slow_regrant(url: str, envelope: bytes, timeout_s: float) -> tuple[Any, ...]:
        if json.loads(envelope)["order"]["action"] == "regrant":
            in_pass.wait(5)  # its answer comes back once the after-pass has begun
        return answered(url, envelope, timeout_s)

    rig.grants._post = slow_regrant
    rig.grants.start()
    closer = None
    try:
        session_id = _observing(rig)
        session = rig.sessions.session(session_id)
        assert session is not None
        assert rig.sessions.promote(session_id, actor="carol", approval=TEST_PROMOTION)[0] == (
            "granted"
        )
        other = rig.open(name="other-0").info.session_id
        assert rig.grants.begin_action(session_id, wait_s=1)
        answer = rig.sessions.extend(
            session_id, timedelta(minutes=10), actor="carol", approval=ApprovalRequest(b"{}", ())
        )
        assert answer == ("queued", "regrant_queued")
        rig.grants.end_action(session_id)  # the regrant leaves; its answer is slow
        deadline = time.monotonic() + 5
        while not any(o["action"] == "regrant" for o in rig.granter.orders) and (
            time.monotonic() < deadline
        ):
            time.sleep(0.01)
        closer = threading.Thread(target=lambda: session.close(actor="alice"), daemon=True)
        closer.start()
        assert in_pass.wait(5)
        time.sleep(0.3)  # the late answer has reached the session by now
        asked = time.monotonic()
        rig.sessions.abort(other, "alice")
        while not any(
            (o["session_id"], o["action"]) == (other, "revoke") for o in rig.granter.orders
        ):
            assert time.monotonic() - asked < 1, "the sender waits for another session's pass"
            time.sleep(0.01)
    finally:
        release.set()
        if closer is not None:
            closer.join(5)
        rig.grants.close()
    assert session.manifest_sha256 is not None
    (event,) = _events(rig, session_id, "contain_regrant")
    assert (event["answer"], event["outcome"]) == ("granted", "granted")


# --- Fix round 4 (Le-A re-review 4: R4-m1, N-8) ---


def _two_queued_regrants(rig: Rig) -> tuple[str, HuntSession]:
    """A promoted session with two signed extensions held back by an action; then the action
    ends and both regrants leave, in the sender's order."""
    rig.grants.start()
    session_id = _observing(rig)
    session = rig.sessions.session(session_id)
    assert session is not None
    assert rig.sessions.promote(session_id, actor="carol", approval=TEST_PROMOTION)[0] == "granted"
    assert rig.grants.begin_action(session_id, wait_s=1)
    for _ in range(2):
        answer = rig.sessions.extend(
            session_id, timedelta(minutes=10), actor="carol", approval=ApprovalRequest(b"{}", ())
        )
        assert answer == ("queued", "regrant_queued")
    rig.grants.end_action(session_id)
    return session_id, session


def _late_answer_thread() -> bool:
    return threading.current_thread().name.startswith("regrant-answer-")


def _hold_the_first_late_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    """The first late answer's thread is held 50 ms before it enters the session, as a
    scheduler's preemption would hold it."""
    original = HuntSession._run
    held: list[bool] = []

    def run(self: HuntSession, *args: Any, **kwargs: Any) -> Any:
        if _late_answer_thread() and not held:
            held.append(True)
            time.sleep(0.05)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(HuntSession, "_run", run)


def _until_regrants(rig: Rig, count: int) -> None:
    deadline = time.monotonic() + 5
    while sum(o["action"] == "regrant" for o in rig.granter.orders) < count:
        assert time.monotonic() < deadline, "the regrants did not leave"
        time.sleep(0.01)


def test_late_regrant_answers_are_recorded_in_the_senders_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """N-8: two late regrant answers of one session are recorded in the order the sender handed
    them on, even when the first one's recording is held up (a scheduler's preemption)."""
    _hold_the_first_late_answer(monkeypatch)
    rig = Rig(
        tmp_path,
        promotion_verifiers=lambda session: accept_promotion,
        extension_verifiers=accept_extension,
    )
    try:
        session_id, _ = _two_queued_regrants(rig)
        _until_regrants(rig, 2)
        deadline = time.monotonic() + 5
        while len(_events(rig, session_id, "contain_regrant")) < 2:
            assert time.monotonic() < deadline, "the late answers were not recorded"
            time.sleep(0.01)
    finally:
        rig.grants.close()
    sent = [o["expires_at"] for o in rig.granter.orders if o["action"] == "regrant"]
    recorded = [e["expires_at"] for e in _events(rig, session_id, "contain_regrant")]
    assert sent == sorted(sent)
    assert recorded == sent


def test_late_regrant_answers_keep_the_senders_order_during_a_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """N-8, with the answers handed to a close's after-pass: the sender's order is kept, and the
    sender is never held by the pass."""
    _hold_the_first_late_answer(monkeypatch)
    in_pass, release = threading.Event(), threading.Event()

    def assessor(phase: str, info: Any, recorder: Any, **_: Any) -> tuple[str, dict[str, Any]]:
        if phase == "after":
            in_pass.set()
            release.wait(10)
        return "cchia_unavailable", {"status": "no_evidence", "reason": "spy"}

    rig = Rig(
        tmp_path,
        promotion_verifiers=lambda session: accept_promotion,
        extension_verifiers=accept_extension,
        assessor=assessor,
    )
    answered = rig.granter.__call__
    left = threading.Event()

    def slow_regrant(url: str, envelope: bytes, timeout_s: float) -> tuple[Any, ...]:
        if json.loads(envelope)["order"]["action"] == "regrant":
            left.set()
            in_pass.wait(5)  # its answer comes back once the after-pass has begun
        return answered(url, envelope, timeout_s)

    rig.grants._post = slow_regrant
    closer = None
    try:
        session_id, session = _two_queued_regrants(rig)
        assert left.wait(5), "the regrants did not leave"
        closer = threading.Thread(target=lambda: session.close(actor="alice"), daemon=True)
        closer.start()
        assert in_pass.wait(5)
        time.sleep(0.3)  # both answers have come back by now
    finally:
        release.set()
        if closer is not None:
            closer.join(5)
        rig.grants.close()
    assert session.manifest_sha256 is not None
    recorded = [e["expires_at"] for e in _events(rig, session_id, "contain_regrant")]
    assert len(recorded) == 2
    assert recorded == sorted(recorded)


def test_a_late_regrant_answer_that_fails_is_logged_with_its_type_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """R4-m1: any exception while a late regrant answer is recorded stays in the engine's log,
    with its type and never its message, and never reaches ``threading.excepthook``."""

    original = HuntSession._run

    def broken(self: HuntSession, *args: Any, **kwargs: Any) -> Any:
        if _late_answer_thread():
            raise RuntimeError("secret detail")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(HuntSession, "_run", broken)
    hooked: list[Any] = []
    monkeypatch.setattr(threading, "excepthook", hooked.append)
    rig = Rig(
        tmp_path,
        promotion_verifiers=lambda session: accept_promotion,
        extension_verifiers=accept_extension,
    )
    try:
        with caplog.at_level("ERROR", logger="bladerunner.engine.sessions"):
            session_id, _ = _two_queued_regrants(rig)
            _until_regrants(rig, 2)
            deadline = time.monotonic() + 5
            while sum("RuntimeError" in r.getMessage() for r in caplog.records) < 2:
                assert time.monotonic() < deadline, "the failures were not logged"
                time.sleep(0.01)
            time.sleep(0.1)
    finally:
        rig.grants.close()
    assert hooked == []
    logged = [r.getMessage() for r in caplog.records if "RuntimeError" in r.getMessage()]
    assert all(session_id in m and "secret detail" not in m for m in logged)


# --- Fix round 5 (Le-A re-review 5: R5-m1, the late queue's cleanup, the lost answers' count) ---


def test_a_late_and_a_direct_regrant_answer_keep_the_senders_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R5-m1: a regrant answered late and the next one answered within ``GRANT_WAIT_S`` are
    recorded in the order the sender handed them on, even when the late one's recording is held
    up (a scheduler's preemption)."""
    _hold_the_first_late_answer(monkeypatch)
    rig = Rig(
        tmp_path,
        promotion_verifiers=lambda session: accept_promotion,
        extension_verifiers=accept_extension,
    )
    rig.grants.start()
    second: dict[str, Any] = {}
    try:
        session_id = _observing(rig)
        assert rig.sessions.promote(session_id, actor="carol", approval=TEST_PROMOTION)[0] == (
            "granted"
        )
        assert rig.grants.begin_action(session_id, wait_s=1)
        first = rig.sessions.extend(
            session_id, timedelta(minutes=10), actor="carol", approval=ApprovalRequest(b"{}", ())
        )
        assert first == ("queued", "regrant_queued")

        def extend_again() -> None:
            second["answer"] = rig.sessions.extend(
                session_id,
                timedelta(minutes=10),
                actor="carol",
                approval=ApprovalRequest(b"{}", ()),
            )

        operator = threading.Thread(target=extend_again, daemon=True)
        operator.start()
        time.sleep(0.2)  # the second regrant waits, within GRANT_WAIT_S, behind the first
        rig.grants.end_action(session_id)
        operator.join(10)
        deadline = time.monotonic() + 5
        while len(_events(rig, session_id, "contain_regrant")) < 2:
            assert time.monotonic() < deadline, "the answers were not recorded"
            time.sleep(0.01)
    finally:
        rig.grants.close()
    assert second["answer"] == ("granted", "granted")
    sent = [o["expires_at"] for o in rig.granter.orders if o["action"] == "regrant"]
    recorded = [e["expires_at"] for e in _events(rig, session_id, "contain_regrant")]
    assert sent == sorted(sent)
    assert recorded == sent


def test_late_regrant_answers_left_queued_are_dropped_with_the_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A late regrant answer whose step failed before it took the queue is not kept once the
    session leaves the registry."""

    def broken(self: HuntSession, take: Any) -> int:
        raise RuntimeError("before take")

    monkeypatch.setattr(HuntSession, "record_contain_regrants", broken)
    rig = Rig(
        tmp_path,
        promotion_verifiers=lambda session: accept_promotion,
        extension_verifiers=accept_extension,
    )
    try:
        session_id, session = _two_queued_regrants(rig)
        _until_regrants(rig, 2)
        deadline = time.monotonic() + 5
        while any(t.name.startswith("regrant-answer-") for t in threading.enumerate()):
            assert time.monotonic() < deadline, "the answers' threads did not end"
            time.sleep(0.01)
        assert session_id in rig.sessions._late
        session.close(actor="alice")
        rig.sessions.sweep()
    finally:
        rig.grants.close()
    assert rig.sessions.session(session_id) is None
    assert session_id not in rig.sessions._late


def test_a_refused_batch_of_regrant_answers_logs_how_many_were_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A batch of late regrant answers the session refuses leaves, in the log, how many answers
    were not recorded, with the refusal's type and never its message."""

    def refused(self: HuntSession, payload: Any) -> str:
        raise PromotionRejected("secret detail")

    monkeypatch.setattr(HuntSession, "_contain_regrant", refused)
    rig = Rig(
        tmp_path,
        promotion_verifiers=lambda session: accept_promotion,
        extension_verifiers=accept_extension,
    )
    pattern = re.compile(r"(\d+) contain regrant answers? (?:was|were) not recorded")

    def lost() -> int:
        return sum(
            int(m.group(1))
            for r in caplog.records
            if (m := pattern.search(r.getMessage())) is not None
        )

    try:
        with caplog.at_level("ERROR", logger="bladerunner.engine.sessions"):
            session_id, _ = _two_queued_regrants(rig)
            _until_regrants(rig, 2)
            deadline = time.monotonic() + 5
            while lost() < 2:
                assert time.monotonic() < deadline, "the lost answers were not counted"
                time.sleep(0.01)
            time.sleep(0.1)
    finally:
        rig.grants.close()
    assert lost() == 2
    logged = [r.getMessage() for r in caplog.records if pattern.search(r.getMessage())]
    assert all(
        session_id in m and "PromotionRejected" in m and "secret detail" not in m for m in logged
    )
