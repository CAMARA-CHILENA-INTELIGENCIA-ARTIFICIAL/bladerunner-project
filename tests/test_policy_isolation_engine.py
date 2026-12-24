# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The engine's side of the isolation form (ADR-016 items 2 to 4, as amended on 2026-12-18).

* The granter's answer to the contain grant carries the form; the sender keeps it and the
  promotion records it.
* Right before an action that isolates (``suspend``, ``isolate_network``), the engine asks the
  granter again (``check_isolation``), but only if the form is wide: the answer may turn wide into
  narrow, never the reverse, and without an answer the form is narrow. The order carries the form.
* Once an isolating action may have created the policy, the form is fixed: no later action of the
  session asks again or carries another one.
* A narrow form writes ``replacement_not_covered``, with its reason, before the actuator is called,
  and the action's ``action_finished`` repeats it.
* A promotion is refused while another session holds a contain grant in the namespace, and a
  regrant of contain never runs at the same time as an action of its session."""

from __future__ import annotations

import json
import threading
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.policy import engine as engine_module
from bladerunner.policy.actuators import ActionOrder, ActionResult, GuardedActuator
from bladerunner.policy.capability import OrderKey, OrderTarget
from bladerunner.policy.doubles import make_spies
from bladerunner.policy.engine import DecisionRefused
from bladerunner.policy.grants import GrantSender
from bladerunner.policy.isolation import IsolationChoice
from bladerunner.policy.models import ActionName, Rung
from tests.test_policy_engine import UID, Rig, signed_policy
from tests.test_policy_grants import with_scope

# What the suspend spy answers after the engine's notes (``policy.doubles``).
SPY_SUSPENDED = ("isolation_objects_in_place", "suspend_stopped", "signal_sent")
K_ACT = OrderKey(b"a" * 32)
K_GRANT = OrderKey(b"g" * 32)
POD = OrderTarget(kind="Pod", namespace="agents", name="suspect-0", uid=UID)
HASH = "5f8c5f8c"
WIDE = {"form": "wide", "hash": HASH, "reason": None}
OWNERS: dict[str, object] = {
    "replicaset": {"name": "suspect-7d9f", "uid": "1111-aaaa"},
    "deployment": {"name": "suspect", "uid": "2222-bbbb"},
}


def _narrow(reason: str) -> dict[str, object]:
    return {"form": "narrow", "hash": None, "reason": reason}


class Granter:
    """Answers the contain grant with ``grant`` as its form and each ``check_isolation`` with
    ``check`` (an exception is raised: no usable answer). Notes what the session had recorded and
    whether the actuator had been called when each order arrived."""

    def __init__(self, rig: Rig, grant: dict[str, object], check: object = None) -> None:
        self.rig = rig
        self.grant = grant
        self.check: object = WIDE if check is None else check
        self.orders: list[dict[str, Any]] = []
        self.calls_before: list[int] = []
        self.hang = threading.Event()
        self.hang.set()

    def __call__(self, url: str, envelope: bytes, timeout_s: float) -> tuple[Any, ...]:
        order = json.loads(envelope)["order"]
        self.orders.append(order)
        self.calls_before.append(_actuator_calls(self.rig))
        if order["action"] == "check_isolation":
            if isinstance(self.check, BaseException):
                raise self.check
            if isinstance(self.check, tuple):
                return self.check
            return True, "checked", None, self.check
        if order["action"] == "regrant":
            self.hang.wait(10)
        ok, detail, *rest = with_scope(envelope, (True, "granted"))
        if order["action"] == "grant_contain":
            scope = {**rest[0], **OWNERS}
            return ok, detail, scope, self.grant
        if rest:
            return ok, detail, {**rest[0], **OWNERS}
        return ok, detail

    def actions(self) -> list[str]:
        return [order["action"] for order in self.orders]


def _actuator_calls(rig: Rig) -> int:
    return sum(len(spy.calls) for spy in rig.spies.values())


def _rig(
    grant: dict[str, object], check: object = None, **options: Any
) -> tuple[Rig, GrantSender, Granter]:
    rig = Rig(order_key=K_ACT, **options)
    granter = Granter(rig, grant, check)
    sender = GrantSender(
        K_GRANT,
        "http://granter:8080",
        post=granter,
        clock=lambda: rig.clock.now().timestamp(),
        poll_s=0.01,
    )
    sender.register(rig.session.info.session_id, lambda: POD)
    rig.engine._grant_sender = sender
    return rig, sender, granter


def _promoted(rig: Rig, sender: GrantSender) -> None:
    until = int(rig.session.expires_at.timestamp())
    assert sender.ask_contain(rig.session.info.session_id, until, wait_s=5)[0] == "granted"


def _decided(rig: Rig, rung: int = 1) -> Any:
    record = rig.engine.propose(rig.proposal(rung=rung))
    return rig.engine.decide(record.proposal_id)


def _order(rig: Rig, action: ActionName = ActionName.SUSPEND, n: int = -1) -> dict[str, Any]:
    _, order = rig.spies[action].calls[n]
    return dict(json.loads(order.signed or b"{}")["order"])


def _events(rig: Rig, kind: str) -> list[dict[str, Any]]:
    return [dict(p) for s, t, p in rig.recorder.events if s == "session" and t == kind]


def _finished(rig: Rig) -> dict[str, Any]:
    (step,) = [
        p
        for p in _events(rig, "transition")
        if p.get("event") == "action_finished" and p.get("decision_id") == "dc-1"
    ]
    return step


def _run(rig: Rig, sender: GrantSender, rung: int = 1) -> ActionResult:
    sender.start()
    try:
        _promoted(rig, sender)
        return rig.engine.execute(_decided(rig, rung))
    finally:
        sender.close()


# --- the sender keeps the form and asks again ----------------------------------------------------


def test_the_sender_keeps_the_form_the_contain_grant_answered_until_the_revoke() -> None:
    rig, sender, _ = _rig(WIDE)
    session_id = rig.session.info.session_id
    sender.start()
    try:
        assert sender.contain_isolation(session_id) is None
        _promoted(rig, sender)
        assert sender.contain_isolation(session_id) == IsolationChoice.wide(HASH)
        sender.revoke(session_id)
        assert sender.contain_isolation(session_id) is None
    finally:
        sender.close()


def test_check_isolation_is_a_read_order_with_no_expiry() -> None:
    rig, sender, granter = _rig(WIDE, _narrow("two_live_pods"))
    session_id = rig.session.info.session_id
    sender.start()
    try:
        _promoted(rig, sender)
        answer = sender.check_isolation(session_id, wait_s=5)
    finally:
        sender.close()
    assert answer == IsolationChoice.narrow("two_live_pods")
    order = granter.orders[-1]
    assert order["action"] == "check_isolation"
    assert order["expires_at"] is None
    assert "promoted" not in order


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        (ConnectionError("down"), None),
        ((True, "checked"), None),  # an ok with no form
        ((False, "no_contain_role"), IsolationChoice.narrow("no_contain_role")),
    ],
)
def test_check_isolation_without_a_form_is_none_or_the_refusal(
    check: object, expected: IsolationChoice | None
) -> None:
    rig, sender, _ = _rig(WIDE, check)
    sender.start()
    try:
        _promoted(rig, sender)
        assert sender.check_isolation(rig.session.info.session_id, wait_s=5) == expected
    finally:
        sender.close()


def test_check_isolation_goes_ahead_of_the_observe_orders_waiting() -> None:
    rig, sender, granter = _rig(WIDE)
    session_id = rig.session.info.session_id
    other = "hs-fedcba9876543210"
    sender.register(other, lambda: POD)
    sender.grant_observe(other, int(rig.session.expires_at.timestamp()))
    sender.regrant(other, int(rig.session.expires_at.timestamp()))
    done = threading.Event()
    answer: list[object] = []

    def ask() -> None:
        answer.append(sender.check_isolation(session_id, wait_s=5))
        done.set()

    threading.Thread(target=ask, daemon=True).start()
    deadline = time.monotonic() + 5
    while not sender._contain and time.monotonic() < deadline:
        time.sleep(0.01)
    sender.send_pending()
    assert done.wait(5)
    assert granter.actions()[0] == "check_isolation"


# --- the engine: the form before the action ------------------------------------------------------


def test_a_wide_grant_is_checked_again_and_the_order_carries_the_wide_form() -> None:
    rig, sender, granter = _rig(WIDE, WIDE)
    assert _run(rig, sender).ok
    assert granter.actions() == ["grant_contain", "check_isolation"]
    assert granter.calls_before[-1] == 0  # asked before the actuator
    assert _order(rig)["isolation"] == {"form": "wide", "hash": HASH}
    (recorded,) = _events(rig, "isolation_form")
    assert recorded == {
        "decision_id": "dc-1",
        "form": "wide",
        "hash": HASH,
        "reason": None,
        "source": "checked",
    }
    assert _events(rig, "replacement_not_covered") == []
    assert _finished(rig)["notes"] == list(SPY_SUSPENDED)  # the suspend spy's own, no more


def test_the_check_turns_wide_into_narrow_and_says_so_before_the_action() -> None:
    rig, sender, _ = _rig(WIDE, _narrow("two_live_pods"))
    seen: list[list[str]] = []
    spy = rig.spies[ActionName.SUSPEND]
    record = spy._record

    def noting(method: str, order: ActionOrder) -> ActionResult:
        seen.append([t for _, t, _ in rig.recorder.events])
        return record(method, order)

    spy._record = noting  # type: ignore[method-assign]
    assert _run(rig, sender).ok
    assert _order(rig)["isolation"] == {"form": "narrow", "hash": None}
    (recorded,) = _events(rig, "isolation_form")
    assert (recorded["form"], recorded["reason"], recorded["source"]) == (
        "narrow",
        "two_live_pods",
        "checked",
    )
    assert _events(rig, "replacement_not_covered") == [
        {"decision_id": "dc-1", "reason": "two_live_pods"}
    ]
    (before,) = seen
    assert "replacement_not_covered" in before  # written before the actuator ran
    assert _finished(rig)["notes"] == ["replacement_not_covered", *SPY_SUSPENDED]


def test_the_actuators_notes_follow_the_engines_in_action_finished() -> None:
    rig, sender, _ = _rig(_narrow("two_live_pods"))
    spy = rig.spies[ActionName.SUSPEND]

    def noting(method: str, order: ActionOrder) -> ActionResult:
        spy.calls.append((method, order))
        notes = ("isolation_policy_applied", "replacement_not_covered", "isolation_not_verified")
        return ActionResult(order.decision_id, spy.action, True, "isolation_applied", notes)

    spy._record = noting  # type: ignore[method-assign]
    assert _run(rig, sender).ok
    assert _finished(rig)["notes"] == [
        "replacement_not_covered",
        "isolation_policy_applied",
        "isolation_not_verified",
    ]


@pytest.mark.parametrize(
    ("check", "reason"),
    [
        (ConnectionError("down"), "no_answer"),
        ({"form": "wide", "hash": "abc123", "reason": None}, "hash_changed"),
        ((False, "no_contain_role"), "no_contain_role"),
    ],
)
def test_without_the_same_wide_answer_the_form_is_narrow(check: object, reason: str) -> None:
    rig, sender, _ = _rig(WIDE, check)
    assert _run(rig, sender).ok
    assert _order(rig)["isolation"] == {"form": "narrow", "hash": None}
    assert _events(rig, "replacement_not_covered") == [{"decision_id": "dc-1", "reason": reason}]


def test_a_narrow_grant_is_not_checked_again_and_never_widens() -> None:
    rig, sender, granter = _rig(_narrow("replicas_not_one"), WIDE)
    assert _run(rig, sender).ok
    assert granter.actions() == ["grant_contain"]
    assert _order(rig)["isolation"] == {"form": "narrow", "hash": None}
    (recorded,) = _events(rig, "isolation_form")
    assert (recorded["form"], recorded["source"]) == ("narrow", "granted")
    assert _events(rig, "replacement_not_covered") == [
        {"decision_id": "dc-1", "reason": "replicas_not_one"}
    ]


def test_a_grant_that_answered_no_form_is_narrow() -> None:
    rig, sender, granter = _rig(WIDE)
    granter.grant = None  # type: ignore[assignment]
    assert _run(rig, sender).ok
    assert _events(rig, "replacement_not_covered") == [
        {"decision_id": "dc-1", "reason": "isolation_unknown"}
    ]


def test_an_action_that_does_not_isolate_is_not_checked() -> None:
    """Only ``suspend`` and ``isolate_network`` create the isolation policy (ADR-016 item 5)."""
    assert engine_module.ISOLATING_ACTIONS == frozenset(
        {ActionName.SUSPEND, ActionName.ISOLATE_NETWORK}
    )


def _sessions_rig(tmp_path: Path, isolation: dict[str, object]) -> Any:
    """The engine's sessions, whose granter answers every contain grant with ``isolation``."""
    from tests.hunt_fakes import accept_promotion
    from tests.test_engine_session_grants import Rig as SessionsRig

    rig = SessionsRig(tmp_path, promotion_verifiers=lambda session: accept_promotion)
    post = rig.grants._post

    def with_form(url: str, envelope: bytes, timeout_s: float) -> Any:
        answer = post(url, envelope, timeout_s)
        if json.loads(envelope)["order"]["action"] == "grant_contain":
            return (*answer, isolation)
        return answer

    rig.grants._post = with_form
    return rig


def _promote(rig: Any, session_id: str) -> tuple[str, str]:
    from tests.hunt_fakes import TEST_PROMOTION

    result: tuple[str, str] = rig.sessions.promote(
        session_id, actor="carol", approval=TEST_PROMOTION
    )
    return result


def test_the_promotion_records_the_form(tmp_path: Path) -> None:
    from tests.test_engine_session_grants import _events as session_events
    from tests.test_engine_session_grants import _observing

    rig = _sessions_rig(tmp_path, WIDE)
    rig.grants.start()
    try:
        session_id = _observing(rig)
        _promote(rig, session_id)
    finally:
        rig.grants.close()
    (grant,) = session_events(rig, session_id, "contain_grant")
    assert grant["isolation"] == WIDE


# --- the form is fixed once the policy may exist ------------------------------------------------


class Failing(GuardedActuator):
    """Refused before any call: nothing was applied."""

    def __init__(self, detail: str) -> None:
        super().__init__(ActionName.SUSPEND, Rung.SUSPEND)
        self.detail = detail
        self.calls: list[tuple[str, ActionOrder]] = []

    def _apply(self, order: ActionOrder) -> ActionResult:
        self.calls.append(("apply", order))
        return ActionResult(order.decision_id, self.action, False, self.detail)

    def _revert(self, order: ActionOrder) -> ActionResult:
        raise AssertionError("never")


def _second(rig: Rig, first: Any) -> ActionResult:
    rig.engine.verify(first)
    rig.engine.continue_hunt(first)
    return rig.engine.execute(_decided(rig, rung=2))


def test_once_an_action_may_have_created_the_policy_the_form_is_fixed() -> None:
    rig, sender, granter = _rig(WIDE, WIDE)
    sender.start()
    try:
        _promoted(rig, sender)
        first = _decided(rig)
        assert rig.engine.execute(first).ok
        granter.check = _narrow("two_live_pods")  # the reads change: never asked again
        assert _second(rig, first).ok
    finally:
        sender.close()
    assert granter.actions() == ["grant_contain", "check_isolation"]
    assert _order(rig, ActionName.ISOLATE_NETWORK)["isolation"] == {"form": "wide", "hash": HASH}
    sources = [e["source"] for e in _events(rig, "isolation_form")]
    assert sources == ["checked", "fixed"]


@pytest.mark.parametrize(
    ("detail", "fixed"),
    [
        ("contain_not_bound", False),
        ("target_recreated", False),
        ("partial_label_failed", True),
        # A hook's own cancel may come after a change: the engine reads it as possibly applied.
        ("canceled", True),
    ],
)
def test_the_form_is_fixed_only_by_an_action_that_may_have_applied(
    detail: str, fixed: bool, tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    actuators = [Failing(detail), *[s for a, s in make_spies().items() if a != ActionName.SUSPEND]]
    policy = signed_policy(tmp_path, approval_keys)
    rig, sender, granter = _rig(WIDE, WIDE, actuators=actuators, policy=policy, keys=approval_keys)
    rig.spies = {ActionName.SUSPEND: actuators[0], **{a.action: a for a in actuators[1:]}}  # type: ignore[dict-item]
    sender.start()
    try:
        _promoted(rig, sender)
        first = _decided(rig)
        rig.engine.execute(first)
        granter.check = _narrow("two_live_pods")
        rig.engine.verify(first)
        if rig.session.state.value == "verifying":
            rig.engine.continue_hunt(first)
            rig.engine.execute(_decided(rig, rung=2))
        else:  # it applied nothing: not held (Lb11), and a person signs its rung again
            rig.run_signed()
    finally:
        sender.close()
    checks = granter.actions().count("check_isolation")
    assert checks == (1 if fixed else 2)


# --- one contain grant per namespace, and a regrant never during an action ---------------------


def test_contain_lives_in_the_namespace_from_the_grant_to_the_acknowledged_revoke() -> None:
    rig, sender, _ = _rig(WIDE)
    session_id = rig.session.info.session_id
    sender.start()
    try:
        assert not sender.contain_live_in("agents", besides="hs-fedcba9876543210")
        _promoted(rig, sender)
        assert sender.contain_live_in("agents", besides="hs-fedcba9876543210")
        assert not sender.contain_live_in("agents", besides=session_id)
        assert not sender.contain_live_in("other", besides="hs-fedcba9876543210")
    finally:
        sender.close()
    # A revoke not yet acknowledged: the Role may still be there.
    failing = GrantSender(
        K_GRANT,
        "http://granter:8080",
        post=lambda u, e, t: (False, "api_unreachable"),
        clock=lambda: rig.clock.now().timestamp(),
    )
    failing._targets[session_id] = POD
    failing._had_contain.add(session_id)
    failing.revoke(session_id)
    failing.send_pending()
    assert failing.pending_revokes() == [session_id]
    assert failing.contain_live_in("agents", besides="hs-fedcba9876543210")


def test_a_promotion_is_refused_while_another_session_holds_contain_in_the_namespace(
    tmp_path: Path,
) -> None:
    from bladerunner.hunt.lifecycle import Event
    from bladerunner.hunt.promotion import PromotionRejected
    from tests.test_engine_session_grants import _events as session_events
    from tests.test_engine_session_grants import _observing

    rig = _sessions_rig(tmp_path, WIDE)
    rig.resolver._uids[("local", "agents", "Pod", "suspect-1")] = "9b5e7f9a-1111"
    rig.grants.start()
    try:
        first = _observing(rig)
        second_session = rig.open(name="suspect-1")
        second_session.apply(Event.PREPARE, actor="alice")
        second_session.apply(Event.SENSORS_READY, actor="alice")
        second = second_session.info.session_id
        assert _promote(rig, first)[0] == "granted"
        with pytest.raises(PromotionRejected, match="contain_grant_in_namespace"):
            _promote(rig, second)
    finally:
        rig.grants.close()
    contains = [o for o in rig.granter.orders if o["action"] == "grant_contain"]
    assert [o["session_id"] for o in contains] == [first]
    (rejected,) = session_events(rig, second, "promotion_rejected")
    assert rejected["reason"] == "contain_grant_in_namespace"
    assert session_events(rig, second, "contain_grant") == []


def test_a_contain_regrant_held_by_an_action_answers_queued_and_reports_later() -> None:
    """The wait is bounded by ``wait_s``: the extension's caller has a deadline. The regrant stays
    queued, leaves once the turn is free, and its answer goes to ``on_late``."""
    rig, sender, granter = _rig(WIDE)
    session_id = rig.session.info.session_id
    until = int(rig.session.expires_at.timestamp())
    late: list[tuple[str, str]] = []
    arrived = threading.Event()

    def on_late(answer: str, outcome: str) -> None:
        late.append((answer, outcome))
        arrived.set()

    sender.start()
    try:
        _promoted(rig, sender)
        assert sender.begin_action(session_id, wait_s=1)
        started = time.monotonic()
        answer = sender.ask_regrant(session_id, until + 60, wait_s=0.2, on_late=on_late)
        assert time.monotonic() - started < 2
        assert answer == ("queued", "regrant_queued")
        assert "regrant" not in granter.actions()
        assert late == []
        sender.end_action(session_id)
        assert arrived.wait(5)
    finally:
        sender.close()
    assert late == [("granted", "granted")]
    assert granter.actions()[-1] == "regrant"
    assert sender.contain_granted(session_id)


def test_after_an_unanswered_action_a_regrant_waits_for_its_order_to_expire() -> None:
    rig, sender, granter = _rig(WIDE)
    session_id = rig.session.info.session_id
    _promoted_sync(rig, sender)
    now = rig.clock.now().timestamp()
    assert sender.begin_action(session_id, wait_s=1)
    sender.end_action(session_id, until=now + 30)
    assert sender.action_in_force(session_id)
    late: list[tuple[str, str]] = []
    answer = sender.ask_regrant(
        session_id, int(now) + 3600, wait_s=0.1, on_late=lambda *a: late.append(a)
    )
    assert answer == ("queued", "regrant_queued")
    sender.send_pending()
    assert "regrant" not in granter.actions()  # held while the order may still be acted on
    rig.clock.advance(timedelta(seconds=30))
    assert not sender.action_in_force(session_id)
    sender.send_pending()
    assert granter.actions()[-1] == "regrant"
    assert late == [("granted", "granted")]


def test_a_regrant_slow_to_leave_with_no_action_holding_the_turn_is_not_queued() -> None:
    """``queued`` is only for a regrant held back by an action of its session. One that has not
    left for another reason is given up as any waited order is (``waiter_gone``), never sent."""
    rig, sender, granter = _rig(WIDE)
    session_id = rig.session.info.session_id
    _promoted_sync(rig, sender)
    assert not sender.action_in_force(session_id)
    until = int(rig.clock.now().timestamp()) + 3600
    late: list[tuple[str, str]] = []
    # No sender thread: nothing leaves while it waits.
    answer = sender.ask_regrant(session_id, until, wait_s=0.1, on_late=lambda *a: late.append(a))
    assert answer == ("refused", "waiter_gone")
    sender.send_pending()
    assert "regrant" not in granter.actions()
    assert late == []


def test_a_queued_regrant_never_leaves_once_its_session_is_closed() -> None:
    """Between the close and the sweep's revoke, a regrant that was held must not make the contain
    Role and binding again: it is refused (``session_closed``), and the late answer says so."""
    rig, sender, granter = _rig(WIDE)
    session_id = rig.session.info.session_id
    _promoted_sync(rig, sender)
    closed = threading.Event()
    assert sender.begin_action(session_id, wait_s=1)
    late: list[tuple[str, str]] = []
    until = int(rig.clock.now().timestamp()) + 3600
    answer = sender.ask_regrant(
        session_id, until, wait_s=0.1, on_late=lambda *a: late.append(a), closed=closed.is_set
    )
    assert answer == ("queued", "regrant_queued")
    closed.set()  # concluded, aborted or expired: the revoke comes with the next sweep
    sender.end_action(session_id)
    sender.send_pending()
    assert "regrant" not in granter.actions()
    assert late == [("refused", "session_closed")]
    assert (session_id, "regrant", "session_closed") in sender.outcomes()


def test_extend_passes_the_session_close_to_a_queued_regrant(tmp_path: Path) -> None:
    """The engine's sessions tell the sender when the session is over: past its expiry, the
    queued regrant of a signed extension is never sent."""
    from bladerunner.hunt.proposals import ApprovalRequest
    from tests.hunt_fakes import accept_promotion
    from tests.test_engine_session_grants import Rig as SessionsRig
    from tests.test_engine_session_grants import _observing, accept_extension

    rig = SessionsRig(
        tmp_path,
        promotion_verifiers=lambda session: accept_promotion,
        extension_verifiers=accept_extension,
    )
    rig.grants.start()
    try:
        session_id = _observing(rig)
        assert _promote(rig, session_id)[0] == "granted"
        assert rig.grants.begin_action(session_id, wait_s=1)
        answer = rig.sessions.extend(
            session_id, timedelta(minutes=10), actor="carol", approval=ApprovalRequest(b"{}", ())
        )
        assert answer == ("queued", "regrant_queued")
        rig.clock.advance(timedelta(hours=2))  # past the new expiry, before any sweep
        rig.grants.end_action(session_id)
        deadline = time.monotonic() + 5
        while not any(o[1] == "regrant" for o in rig.grants.outcomes()):
            assert time.monotonic() < deadline
            time.sleep(0.02)
    finally:
        rig.grants.close()
    assert [o for o in rig.granter.orders if o["action"] == "regrant"] == []
    assert (session_id, "regrant", "session_closed") in rig.grants.outcomes()


def test_an_unanswered_action_holds_the_turn_until_its_order_expires() -> None:
    """``execute`` itself keeps the turn for an action whose answer never came: the actuator
    process may still act on its order until it expires."""
    actuators = [
        Failing("partial_remote_unanswered"),
        *[s for a, s in make_spies().items() if a != ActionName.SUSPEND],
    ]
    rig, sender, granter = _rig(WIDE, WIDE, actuators=actuators)
    rig.spies = {ActionName.SUSPEND: actuators[0], **{a.action: a for a in actuators[1:]}}  # type: ignore[dict-item]
    session_id = rig.session.info.session_id
    _promoted_sync(rig, sender)
    decision = _decided(rig)
    checking = threading.Thread(target=sender.send_pending, daemon=True)
    done: list[ActionResult] = []
    run = threading.Thread(target=lambda: done.append(rig.engine.execute(decision)))
    run.start()
    deadline = time.monotonic() + 5
    while not done and time.monotonic() < deadline:
        sender.send_pending()  # the check before the action
        time.sleep(0.01)
    run.join(5)
    del checking
    assert done and done[0].detail == "partial_remote_unanswered"
    assert sender.action_in_force(session_id)
    late: list[tuple[str, str]] = []
    until = int(rig.clock.now().timestamp()) + 3600
    assert (
        sender.ask_regrant(session_id, until, wait_s=0.1, on_late=lambda *a: late.append(a))[0]
        == "queued"
    )
    sender.send_pending()
    assert "regrant" not in granter.actions()
    rig.clock.advance(timedelta(seconds=61))
    assert not sender.action_in_force(session_id)
    sender.send_pending()
    assert late == [("granted", "granted")]


@pytest.mark.parametrize("error", ["evidence", "transition"])
def test_an_isolation_form_that_cannot_be_written_calls_no_actuator(
    error: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``replacement_not_covered`` is written before the action or there is no action."""
    from bladerunner.hunt.session import EvidenceError, TransitionRejected

    rig, sender, _ = _rig(_narrow("replicas_not_one"))
    sender.start()
    try:
        _promoted(rig, sender)

        def refused(*args: Any, **kwargs: Any) -> None:
            raise EvidenceError("x") if error == "evidence" else TransitionRejected("x")

        monkeypatch.setattr(rig.session, "engine_isolation", refused)
        result = rig.engine.execute(_decided(rig))
    finally:
        sender.close()
    assert (result.ok, result.detail) == (False, "isolation_not_recorded")
    assert _actuator_calls(rig) == 0
    assert _finished(rig)["result"] == "isolation_not_recorded"


def test_without_a_grant_sender_the_narrow_form_is_still_declared() -> None:
    """Nothing decided a form: the order is narrow, and the evidence says so before the action."""
    rig = Rig(order_key=K_ACT)
    assert rig.engine.execute(_decided(rig)).ok
    (form,) = _events(rig, "isolation_form")
    assert form == {
        "decision_id": "dc-1",
        "form": "narrow",
        "hash": None,
        "reason": "no_granter",
        "source": "engine",
    }
    (uncovered,) = _events(rig, "replacement_not_covered")
    assert uncovered == {"decision_id": "dc-1", "reason": "no_granter"}
    assert _finished(rig)["notes"] == ["replacement_not_covered", *SPY_SUSPENDED]
    assert _order(rig)["isolation"] == {"form": "narrow", "hash": None}


class Raising(Failing):
    """An actuator that may have created the policy before it raised, or answered nonsense."""

    def _apply(self, order: ActionOrder) -> ActionResult:
        self.calls.append(("apply", order))
        if self.detail == "raise":
            raise RuntimeError("after a call")
        return "nonsense"  # type: ignore[return-value]


@pytest.mark.parametrize("detail", ["raise", "bad"])
def test_an_actuator_that_failed_unexpectedly_fixes_the_form(detail: str) -> None:
    """``actuator_error`` and ``actuator_bad_result`` say nothing of what was applied: the
    policy may exist, so its form is fixed as for any action that may have applied."""
    actuators = [Raising(detail), *[s for a, s in make_spies().items() if a != ActionName.SUSPEND]]
    rig, sender, granter = _rig(WIDE, WIDE, actuators=actuators)
    rig.spies = {ActionName.SUSPEND: actuators[0], **{a.action: a for a in actuators[1:]}}  # type: ignore[dict-item]
    sender.start()
    try:
        _promoted(rig, sender)
        first = _decided(rig)
        assert not rig.engine.execute(first).ok
        granter.check = _narrow("two_live_pods")
        rig.engine.verify(first)
        rig.engine.continue_hunt(first)
        rig.engine.execute(_decided(rig, rung=2))
    finally:
        sender.close()
    assert granter.actions().count("check_isolation") == 1
    assert [e["source"] for e in _events(rig, "isolation_form")] == ["checked", "fixed"]


def test_a_form_fixed_by_another_action_during_the_check_refuses_this_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two actions of the session at once: if the other fixed another form while this one asked
    the granter, this one is refused before anything is spent, and may be run again."""
    rig, sender, _ = _rig(WIDE, WIDE)
    sender.start()
    try:
        _promoted(rig, sender)
        decision = _decided(rig)

        def meanwhile(session_id: str, *, wait_s: float) -> IsolationChoice:
            rig.engine._fixed = IsolationChoice.narrow("two_live_pods")
            return IsolationChoice.wide(HASH)

        monkeypatch.setattr(sender, "check_isolation", meanwhile)
        with pytest.raises(DecisionRefused, match="isolation_changed"):
            rig.engine.execute(decision)
        assert _actuator_calls(rig) == 0
        assert _events(rig, "isolation_form") == []
        assert rig.engine.execute(decision).ok  # not spent: now with the fixed form
    finally:
        sender.close()
    assert _order(rig)["isolation"] == {"form": "narrow", "hash": None}
    assert [e["source"] for e in _events(rig, "isolation_form")] == ["fixed"]


def test_extend_answers_within_the_relay_deadline_while_an_action_holds_the_turn(
    tmp_path: Path,
) -> None:
    """The controller gives a signed extension 25 s. A contain regrant held by an action of the
    session does not make the extension wait for it: the reply says it is queued, and its answer
    is recorded once the granter gives it."""
    from bladerunner.controller.operator import SIGNED_DEADLINE_S
    from bladerunner.engine.sessions import GRANT_WAIT_S
    from bladerunner.hunt.proposals import ApprovalRequest
    from tests.hunt_fakes import accept_promotion
    from tests.test_engine_session_grants import Rig as SessionsRig
    from tests.test_engine_session_grants import _events as session_events
    from tests.test_engine_session_grants import _observing, accept_extension

    rig = SessionsRig(
        tmp_path,
        promotion_verifiers=lambda session: accept_promotion,
        extension_verifiers=accept_extension,
    )
    rig.grants.start()
    try:
        session_id = _observing(rig)
        assert _promote(rig, session_id)[0] == "granted"
        assert rig.grants.begin_action(session_id, wait_s=1)
        started = time.monotonic()
        answer = rig.sessions.extend(
            session_id, timedelta(minutes=10), actor="carol", approval=ApprovalRequest(b"{}", ())
        )
        took = time.monotonic() - started
        assert took < GRANT_WAIT_S + 2 < SIGNED_DEADLINE_S
        assert answer == ("queued", "regrant_queued")
        assert session_events(rig, session_id, "contain_regrant") == []
        rig.grants.end_action(session_id)
        deadline = time.monotonic() + 5
        while not session_events(rig, session_id, "contain_regrant"):
            assert time.monotonic() < deadline
            time.sleep(0.02)
    finally:
        rig.grants.close()
    (event,) = session_events(rig, session_id, "contain_regrant")
    assert (event["answer"], event["outcome"]) == ("granted", "granted")


def test_an_observe_regrant_is_not_held_by_an_action() -> None:
    rig, sender, granter = _rig(WIDE)
    session_id = rig.session.info.session_id
    assert sender.begin_action(session_id, wait_s=1)
    sender.regrant(session_id, int(rig.clock.now().timestamp()) + 3600)
    sender.send_pending()
    assert granter.actions() == ["regrant"]
    sender.end_action(session_id)


def test_an_action_waits_for_a_contain_regrant_in_flight_and_is_refused_past_its_wait(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig, sender, granter = _rig(WIDE, WIDE)
    session_id = rig.session.info.session_id
    until = int(rig.session.expires_at.timestamp())
    monkeypatch.setattr(engine_module, "TURN_WAIT_S", 0.2)
    sender.start()
    try:
        _promoted(rig, sender)
        granter.hang.clear()
        asked = threading.Thread(
            target=lambda: sender.ask_regrant(session_id, until + 60, wait_s=5), daemon=True
        )
        asked.start()
        deadline = time.monotonic() + 5
        while "regrant" not in granter.actions() and time.monotonic() < deadline:
            time.sleep(0.01)
        decision = _decided(rig)
        with pytest.raises(DecisionRefused, match="regrant_in_progress"):
            rig.engine.execute(decision)
        assert _actuator_calls(rig) == 0
        granter.hang.set()
        asked.join(5)
        assert rig.engine.execute(decision).ok  # not spent by the refusal
    finally:
        granter.hang.set()
        sender.close()


def test_execute_holds_the_turn_while_the_actuator_runs() -> None:
    rig, sender, _ = _rig(WIDE, WIDE)
    session_id = rig.session.info.session_id
    during: list[bool] = []
    spy = rig.spies[ActionName.SUSPEND]
    record = spy._record

    def noting(method: str, order: ActionOrder) -> ActionResult:
        during.append(sender.action_in_force(session_id))
        return record(method, order)

    spy._record = noting  # type: ignore[method-assign]
    assert _run(rig, sender).ok
    assert during == [True]
    assert not sender.action_in_force(session_id)


def _promoted_sync(rig: Rig, sender: GrantSender) -> None:
    """The promotion's grant, sent from this thread."""
    session_id = rig.session.info.session_id
    until = int(rig.session.expires_at.timestamp())
    done: list[object] = []
    asked = threading.Thread(
        target=lambda: done.append(sender.ask_contain(session_id, until, wait_s=5))
    )
    asked.start()
    deadline = time.monotonic() + 5
    while not sender._contain and time.monotonic() < deadline:
        time.sleep(0.01)
    sender.send_pending()
    asked.join(5)
    assert done and done[0][0] == "granted"  # type: ignore[index]


# --- the session's step: what it accepts ---------------------------------------------------------


@pytest.mark.parametrize(
    ("isolation", "source"),
    [
        ({"form": "wide", "hash": None, "reason": None}, "checked"),
        ({"form": "wide", "hash": HASH, "reason": "x"}, "checked"),
        ({"form": "narrow", "hash": HASH, "reason": "x"}, "checked"),
        ({"form": "narrow", "hash": None, "reason": "Not a code"}, "checked"),
        ({"form": "narrow", "hash": None}, "checked"),
        (WIDE, "guessed"),
    ],
)
def test_the_session_refuses_an_isolation_form_of_another_shape(
    isolation: dict[str, object], source: str
) -> None:
    rig = Rig()
    decision = _decided(rig)
    with pytest.raises(ValueError):
        rig.session.engine_isolation(
            rig.engine._binding,  # type: ignore[arg-type]
            decision,
            actor="engine",
            isolation=isolation,
            source=source,
        )
    assert _events(rig, "isolation_form") == []


def test_the_isolation_form_is_written_only_for_the_authorized_decision() -> None:
    """Before ``authorize`` there is no action in force: refused, nothing written."""
    from bladerunner.hunt.session import TransitionRejected

    rig = Rig()
    decision = _decided(rig)
    with pytest.raises(TransitionRejected):
        rig.session.engine_isolation(
            rig.engine._binding,  # type: ignore[arg-type]
            decision,
            actor="engine",
            isolation=WIDE,
            source="checked",
        )
    assert _events(rig, "isolation_form") == []


def test_the_isolation_form_needs_the_bound_engine() -> None:
    from bladerunner.hunt.session import TransitionRejected

    rig = Rig()
    decision = _decided(rig)
    with pytest.raises(TransitionRejected):
        rig.session.engine_isolation(
            None,  # type: ignore[arg-type]
            decision,
            actor="engine",
            isolation=WIDE,
            source="checked",
        )


@pytest.mark.parametrize("notes", [["Not a code"], [""], [3]])
def test_action_finished_takes_only_note_codes(notes: list[object]) -> None:
    rig = Rig()
    decision = _decided(rig)
    with pytest.raises(ValueError):
        rig.session.engine_finish(
            rig.engine._binding,  # type: ignore[arg-type]
            decision,
            actor="engine",
            ok=True,
            detail="done",
            notes=notes,  # type: ignore[arg-type]
        )


def test_nobody_else_writes_the_isolation_types() -> None:
    rig = Rig()
    for kind in ("isolation_form", "replacement_not_covered"):
        with pytest.raises(ValueError):
            rig.session.record("session", kind, {"decision_id": "dc-1"})
        with pytest.raises(ValueError):
            rig.session.record("netflow", kind, {"decision_id": "dc-1"})
