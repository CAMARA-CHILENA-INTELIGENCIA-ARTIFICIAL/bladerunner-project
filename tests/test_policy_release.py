# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The engine's side of a signed release (ADR-016 item 9): what it orders, what it believes of the
answer, what it stops watching, and what it looks at afterwards."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Callable, Sequence
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.hunt.heartbeats import Beat
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.proposals import ApprovalRequest
from bladerunner.hunt.release import RELEASE_STEPS, ReleaseRejected
from bladerunner.policy import capability, release, release_turn, remote
from bladerunner.policy.capability import WIDE, OrderKey
from bladerunner.policy.checker import HELD, NOT_HELD, Answer, ContainmentCheck
from bladerunner.policy.doubles import make_spies
from bladerunner.policy.engine import CancelSender, PolicyEngine
from bladerunner.policy.isolation import IsolationChoice
from bladerunner.policy.models import ActionName, Rung
from bladerunner.policy.remote import REMOTE_UNANSWERED, NotSent, RemoteReleaser
from tests.test_policy_containment_engine import BASELINE, IN_PLACE, READING, STILL
from tests.test_policy_engine import STOPPED, TARGET, UID, Rig, Rung1, executed, signed_policy

KEY = OrderKey(b"k" * 32)
NOTES = (
    *STOPPED,
    "deployment_pinned",
    "deployment_prior_unpaused",
    "hpa_pinned",
    "hpa_prior_up_max_down_min",
)
ALL = (
    "resume_sent",
    "resume_unverified",
    "isolation_policy_released",
    "quarantine_label_released",
    "gitops_not_needed",
    "deployment_released",
    "hpa_released",
)
GONE = ContainmentCheck(
    Answer(NOT_HELD, "isolation_policy_missing"),
    None,
    dataclasses.replace(
        READING, policy="missing", labelled=False, resumed=True, deployment_pin="open",
        hpa_pin="open",
    ),
)  # fmt: skip


class Releaser:
    """The actuator process, as the engine sees it."""

    def __init__(
        self,
        ok: bool = True,
        detail: str = "containment_released",
        notes: Sequence[str] = ALL,
        act: Callable[[], None] | None = None,
    ) -> None:
        self.answer, self.act = (ok, detail, tuple(notes)), act
        self.orders: list[dict[str, Any]] = []

    def release(self, signed: bytes) -> tuple[bool, str, tuple[str, ...]]:
        self.orders.append(json.loads(signed)["order"])
        if self.act is not None:
            self.act()
        return self.answer


class Held:
    """A rung 1 that held, back in ``observing``, with an engine that can release."""

    def __init__(
        self,
        releaser: Any = None,
        *,
        notes: Sequence[str] = NOTES,
        signs: bool = True,
        resume: bool = True,
        **rig: Any,
    ) -> None:
        spies = make_spies()
        spies[ActionName.SUSPEND] = Rung1(True, "suspended_and_isolated", tuple(notes))
        self.rig = Rig(actuators=list(spies.values()), order_key=KEY, **rig)
        self.engine, self.session = self.rig.engine, self.rig.session
        self.releaser = Releaser() if releaser is None else releaser
        self.engine._releaser = self.releaser
        self.session.bind_release_verifier(
            lambda info, actor, approval: ("carol@security",) if signs else None
        )
        self.checker = self.rig.checker
        self.checker.answers["dc-1"] = ContainmentCheck(IN_PLACE, STILL, READING, BASELINE)
        decision = executed(self.rig, 1)
        assert self.engine.verify(decision).rung is Rung.SUSPEND
        if resume:
            self.engine.continue_hunt(decision)

    def request(self) -> ApprovalRequest:
        checkpoint = self.session.checkpoint(actor="carol")
        data = self.session.approval_request(
            None,
            checkpoint,
            action="release_containment",
            rung=0,
            target=TARGET,
            valid_for=timedelta(minutes=5),
            session_expires_at=self.session.expires_at,
            applied=self.session.applied or ("dc-1",),
        )
        return ApprovalRequest(data, (b"signature",))

    def release(self) -> Any:
        return self.engine.release(self.request(), actor="carol")

    def written(self, kind: str) -> list[dict[str, Any]]:
        return self.rig.recorder.of_type(kind)

    def beat(self, after_s: float, problem: str | None, *, complete: bool = True) -> Beat:
        """A heartbeat whose scan began ``after_s`` from now."""
        found = complete and problem is None
        return Beat(
            BASELINE.sensor, self.rig.clock.monotonic(), self.rig.clock.now().timestamp(), True,
            scan_start=self.rig.clock.now().timestamp() + after_s, complete=complete,
            not_stopped=0 if found else None, still_since=5.0 if found else None,
            still_problem=problem,
        )  # fmt: skip

    def beats(self, *beats: Beat) -> None:
        self.session._beats = tuple(beats)


# --- the vocabulary -------------------------------------------------------------------------------


def test_the_codes_of_a_release_are_of_its_steps_and_parts() -> None:
    assert {found.step for found in release.CODES.values()} == set(RELEASE_STEPS)
    assert release.STEPS == RELEASE_STEPS
    assert {part for found in release.CODES.values() for part in found.lifts} == {
        "isolation",
        "suspension",
        "pin",
    }
    assert all(len(code) <= 64 for code in release.CODES)
    pins = ("release_failed", "release_unverified", "release_prior_unknown")
    assert {code for code, found in release.CODES.items() if not found.done} == {
        "resume_not_done",
        "resume_stopper_live",
        "resume_refused",
        "release_cont_budget_exhausted",
        "resume_pod_terminating",
        "isolation_policy_differs",
        "isolation_policy_kept_pod_terminating",
        "isolation_policy_kept_pod_unread",
        "isolation_policy_kept_replicas_terminating",
        "isolation_policy_kept_replicas_unknown",
        "isolation_policy_release_failed",
        "isolation_policy_release_unverified",
        "quarantine_label_release_failed",
        *(f"{pin}_{code}" for pin in ("gitops", "deployment", "hpa") for code in pins),
    }


def test_the_steps_are_read_in_the_order_of_the_release() -> None:
    found = release.read_steps(
        ("isolation_policy_absent", "resume_not_needed", "hpa_record_differs")
    )
    assert found is not None
    assert found.steps == (
        {"step": "resume", "code": "resume_not_needed", "done": True},
        {"step": "policy", "code": "isolation_policy_absent", "done": True},
    )
    assert (found.lifted, found.notes, found.complete) == (
        {"isolation"},
        ("hpa_record_differs",),
        False,
    )
    whole = release.read_steps(ALL)
    assert whole is not None
    assert whole.complete
    assert whole.lifted == {"isolation", "suspension", "pin"}


def test_two_codes_of_one_step_say_nothing() -> None:
    assert release.read_steps(("resume_unverified", "resume_not_needed")) is None


def test_a_signal_that_may_have_been_sent_lifts_the_suspension() -> None:
    found = release.read_steps(("resume_sent", "resume_not_done"))
    assert found is not None
    assert (found.lifted, found.steps[0]["done"]) == ({"suspension"}, False)


# --- the order ------------------------------------------------------------------------------------


def test_the_order_carries_what_the_evidence_says_was_there_before() -> None:
    held = Held()
    assert held.release().complete
    (order,) = held.releaser.orders
    assert (order["kind"], order["action"], order["decision_id"]) == (
        "act",
        "release_containment",
        "dc-2",
    )
    assert order["target"]["uid"] == UID
    assert order["release"] == {
        "signal": True,
        "deployment": "deployment_prior_unpaused",
        "hpa": "hpa_prior_up_max_down_min",
        "uncertain": [],
        "gitops": [],
        "gitops_uncertain": [],
    }
    assert order["exp"] - order["issued_at"] == capability.SUSPEND_ORDER_TTL_S
    (written,) = held.written("containment_released")
    assert [step["step"] for step in written["steps"]] == list(RELEASE_STEPS)
    assert written["known"] is True
    assert held.session.state is State.OBSERVING


def test_a_release_needs_a_signature() -> None:
    held = Held(signs=False)
    with pytest.raises(ReleaseRejected, match="signature_rejected"):
        held.release()
    assert held.releaser.orders == []
    assert held.session.applied == ("dc-1",)
    assert held.engine._acting == 0


def test_nothing_is_released_before_the_containment_was_verified() -> None:
    held = Held(resume=False)
    with pytest.raises(ReleaseRejected, match="not_releasable"):
        held.release()
    assert held.releaser.orders == []


@pytest.mark.parametrize("missing", ["_releaser", "_order_key"])
def test_an_engine_that_cannot_release_refuses_with_nothing_spent(missing: str) -> None:
    held = Held()
    asked: list[object] = []
    held.session._verify_release = lambda *args: asked.append(args)  # type: ignore[func-returns-value,assignment]
    setattr(held.engine, missing, None)
    with pytest.raises(ReleaseRejected, match="no_releaser"):
        held.release()
    assert asked == []
    assert held.written("release_rejected")[-1]["reason"] == "no_releaser"


def test_a_release_takes_signed_bytes_only() -> None:
    held = Held()
    with pytest.raises(TypeError):
        held.engine.release(("carol@security",), actor="carol")  # type: ignore[arg-type]


def test_the_engine_takes_only_a_releaser() -> None:
    rig = Rig()
    with pytest.raises(TypeError, match="releaser"):
        PolicyEngine(
            rig.policy, [], rig.verifier, rig.checker, rig.clock, releaser=object()  # type: ignore[arg-type]
        )  # fmt: skip


class Grants:
    """The contain grant of the session, and its turn."""

    def __init__(self, answer: str = "granted", scope: bool = True, turn: bool = True) -> None:
        self.answer, self.scope, self.turn = answer, scope, turn
        self.ended: list[float | None] = []

    def contain_answer(self, session_id: str) -> str:
        return self.answer

    def contain_scope(self, session_id: str) -> dict[str, object] | None:
        pod = {"name": TARGET.name, "uid": UID}
        owners = {"replicaset": None, "deployment": None, "hpa": None}
        return {"pod": pod, **owners, "isolation_policy": "x"} if self.scope else None

    def begin_action(self, session_id: str, *, wait_s: float) -> bool:
        return self.turn

    def end_action(self, session_id: str, *, until: float | None = None) -> None:
        self.ended.append(until)


@pytest.mark.parametrize(
    ("grants", "reason"),
    [
        (Grants(answer="refused"), "contain_not_granted"),
        (Grants(answer="unknown"), "contain_grant_unknown"),
        (Grants(scope=False), "contain_scope_missing"),
        (Grants(turn=False), "regrant_in_progress"),
    ],
)
def test_without_its_rights_or_its_turn_a_release_is_refused_with_nothing_spent(
    grants: Grants, reason: str
) -> None:
    held = Held()
    held.engine._grant_sender = grants  # type: ignore[assignment]
    with pytest.raises(ReleaseRejected, match=reason):
        held.release()
    assert held.releaser.orders == []
    assert held.written("release_started") == []
    assert grants.ended == []


def test_a_release_gives_its_turn_back() -> None:
    held, grants = Held(), Grants()
    held.engine._grant_sender = grants  # type: ignore[assignment]
    held.release()
    assert grants.ended == [None]
    held = Held(signs=False)
    held.engine._grant_sender = grants  # type: ignore[assignment]
    with pytest.raises(ReleaseRejected):
        held.release()
    assert grants.ended == [None, None]


# --- the answer -----------------------------------------------------------------------------------


def test_a_partial_release_says_the_steps_done_and_keeps_watching_the_rest() -> None:
    notes = ("resume_sent", "resume_unverified", "isolation_policy_release_failed")
    held = Held(Releaser(False, "partial_release_not_complete", notes))
    assert not held.release().complete
    (written,) = held.written("release_partial")
    assert [(step["step"], step["done"]) for step in written["steps"]] == [
        ("resume", True),
        ("policy", False),
    ]
    assert written["known"] is True
    watch = held.engine._watch
    assert watch is not None
    assert (watch.isolated, watch.suspension, set(watch.pins)) == (
        True,
        None,
        {"deployment", "hpa"},
    )
    # The processes run again, as asked: no loss. The isolation that is still in place may be lost.
    held.checker.now = ContainmentCheck(IN_PLACE, Answer(NOT_HELD, "ran_cpu_time"), READING)
    held.engine.recheck()
    assert held.written("containment_lost") == []
    held.checker.now = ContainmentCheck(Answer(NOT_HELD, "isolation_policy_missing"), None, READING)
    held.engine.recheck()
    assert [loss["part"] for loss in held.written("containment_lost")] == ["isolation"]


def test_only_the_pin_left_in_place_is_still_watched() -> None:
    notes = (*ALL[:-1], "hpa_release_failed")
    held = Held(Releaser(False, "partial_release_not_complete", notes))
    held.release()
    watch = held.engine._watch
    assert watch is not None
    assert (watch.isolated, set(watch.pins)) == (False, {"hpa"})
    held.checker.now = dataclasses.replace(
        GONE,
        reading=dataclasses.replace(GONE.reading, hpa_pin="pinned"),  # type: ignore[type-var]
    )
    held.engine.recheck()
    assert held.written("containment_lost") == []
    held.checker.now = GONE
    held.engine.recheck()
    (lost,) = held.written("containment_lost")
    assert (lost["part"], lost["object"]) == ("pin", "hpa")
    for said in held.written("containment_rechecked"):
        assert said["isolation"] == "released"


def test_release_after_a_partial_apply_converges() -> None:
    """Each attempt asks for what is left, under a new id and a new signature."""
    notes = ("resume_sent", "resume_unverified", "isolation_policy_release_failed")
    held = Held(Releaser(False, "partial_release_not_complete", notes))
    held.release()
    held.releaser.answer = (True, "containment_released", ("resume_not_needed", *ALL[2:]))
    assert held.release().complete
    first, second = held.releaser.orders
    assert (first["decision_id"], second["decision_id"]) == ("dc-2", "dc-3")
    assert (first["release"]["signal"], second["release"]["signal"]) == (True, False)
    assert second["release"]["deployment"] == "deployment_prior_unpaused"
    assert held.session.applied == ()
    assert held.engine._watch is None


def test_release_is_idempotent() -> None:
    """Nothing applied is left to release: a second one is refused and orders nothing."""
    held = Held()
    held.release()
    with pytest.raises(ReleaseRejected, match="nothing_applied"):
        held.release()
    assert len(held.releaser.orders) == 1


def test_after_a_release_nothing_is_watched_nor_lost() -> None:
    held = Held()
    assert held.engine._fixed is not None
    held.release()
    assert held.engine._watch is None
    assert held.engine._fixed is None
    held.checker.now = GONE
    for _ in range(3):
        held.engine.recheck()
    assert held.written("containment_lost") == []
    assert held.written("containment_rechecked") == []


@pytest.mark.parametrize(
    ("ok", "detail", "notes"),
    [
        (True, "containment_released", ALL[:-1]),  # an ok that does not say every step
        (False, "release_not_complete", ALL),  # every step, and no ok
        (True, "containment_released", (*ALL, "resume_not_needed")),  # two codes of a step
        (False, REMOTE_UNANSWERED, ()),
        (False, "partial_past_deadline", ("resume_sent", "resume_unverified")),
        (False, "canceled_partial", ()),
    ],
)
def test_an_answer_that_is_not_whole_is_never_a_release(
    ok: bool, detail: str, notes: tuple[str, ...]
) -> None:
    held = Held(Releaser(ok, detail, notes))
    assert not held.release().complete
    assert held.written("containment_released") == []
    (written,) = held.written("release_partial")
    assert written["known"] is False
    assert held.session.applied == ("dc-1",)
    assert held.engine._watch is None  # any of it may be undone: none of it can be said lost
    assert held.engine.watching  # but it is looked at, for as long as the session lives
    release_state = held.session.release
    assert release_state is not None
    assert release_state["state"] == "unknown"


def test_a_refusal_before_any_call_undid_nothing() -> None:
    held = Held(Releaser(False, "scope_mismatch", ()))
    held.release()
    (written,) = held.written("release_partial")
    assert (written["known"], written["steps"], written["detail"]) == (True, [], "scope_mismatch")
    watch = held.engine._watch
    assert watch is not None
    assert watch.suspension is not None
    assert held.session._highest_verified == 1


def test_a_releaser_that_fails_is_an_unknown_answer() -> None:
    def fail() -> None:
        raise RuntimeError("secret")

    held = Held(Releaser(act=fail))
    held.release()
    (written,) = held.written("release_partial")
    assert (written["known"], written["detail"]) == (False, REMOTE_UNANSWERED)


def test_an_order_that_cannot_be_signed_undoes_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    held = Held()
    monkeypatch.setattr(held.engine, "_order", lambda *a, **k: None)
    held.release()
    (written,) = held.written("release_partial")
    assert (written["known"], written["detail"]) == (True, "order_unsignable")
    assert held.releaser.orders == []
    assert held.engine._acting == 0


def test_an_abort_while_it_runs_closes_at_once_and_leaves_the_rest() -> None:
    held = Held()
    held.releaser.act = lambda: held.session.apply(Event.ABORT, actor="alice") and None
    assert not held.release().complete
    assert held.session.state is State.CLOSED
    assert held.written("containment_released") == []
    assert held.engine._acting == 0


def test_nothing_is_looked_at_while_a_release_runs() -> None:
    held = Held()
    held.checker.looks.clear()
    held.releaser.act = held.engine.recheck
    held.checker.now = GONE
    held.release()
    assert held.written("containment_lost") == []
    assert held.checker.looks == []


# --- an answer that never came --------------------------------------------------------------------


def test_an_unanswered_release_keeps_its_turn_and_is_canceled_if_the_session_stops() -> None:
    posted: list[dict[str, Any]] = []

    def post(url: str, envelope: bytes, timeout_s: float) -> tuple[bool, str]:
        posted.append(json.loads(envelope)["order"])
        return True, "canceled_late"

    held, grants = Held(Releaser(False, REMOTE_UNANSWERED, ())), Grants()
    sender = CancelSender(
        KEY, "http://actuator:8443", clock=lambda: held.rig.clock.now().timestamp(), post=post
    )
    held.engine._cancel_sender, held.engine._grant_sender = sender, grants  # type: ignore[assignment]
    held.release()
    (order,) = held.releaser.orders
    assert grants.ended == [float(order["exp"])]
    sender.poll_once()
    assert (sender.watched(), posted) == (1, [])
    held.session.apply(Event.ABORT, actor="alice")
    sender.poll_once()
    assert [(c["action"], c["decision_id"]) for c in posted] == [("cancel", "dc-2")]


def test_an_abort_cancels_a_release_that_runs() -> None:
    posted: list[str] = []

    def post(url: str, envelope: bytes, timeout_s: float) -> tuple[bool, str]:
        posted.append(json.loads(envelope)["order"]["decision_id"])
        return True, "canceled_clean"

    held = Held()
    sender = CancelSender(
        KEY, "http://actuator:8443", clock=lambda: held.rig.clock.now().timestamp(), post=post
    )
    held.engine._cancel_sender = sender

    def abort() -> None:
        sender.poll_once()
        assert posted == []
        held.session.apply(Event.ABORT, actor="alice")
        sender.poll_once()

    held.releaser.act = abort
    held.release()
    assert posted == ["dc-2"]


def test_an_answered_release_is_not_watched_any_more() -> None:
    held = Held()
    sender = CancelSender(KEY, "http://actuator:8443", post=lambda *a: (True, "canceled_late"))
    held.engine._cancel_sender = sender
    held.release()
    assert sender.watched() == 0


def test_an_earlier_action_with_no_answer_is_canceled_before_the_release() -> None:
    """M-4: the pins of a suspension that still runs would come after their release."""
    order: list[str] = []

    class Sender(CancelSender):
        def cancel_unanswered(self, session_id: str) -> Any:
            order.append(f"cancel {session_id}")
            return super().cancel_unanswered(session_id)

    held = Held()
    held.engine._cancel_sender = Sender(
        KEY, "http://actuator:8443", post=lambda *a: (True, "canceled_late")
    )
    held.releaser.act = lambda: order.append("release")
    held.release()
    assert order == [f"cancel {held.session.info.session_id}", "release"]


def test_a_retry_after_a_partial_release_names_the_same_form() -> None:
    """M-4: with another form the actuator would find ``isolation_policy_differs``, for ever."""
    notes = ("resume_sent", "resume_unverified", "isolation_policy_release_failed")
    held = Held(Releaser(False, "partial_release_not_complete", notes))

    class Owned(Grants):
        def contain_scope(self, session_id: str) -> dict[str, object] | None:
            found = super().contain_scope(session_id)
            assert found is not None
            names = {"replicaset": "suspect-7c9d8f6b5d", "deployment": "suspect"}
            return found | {kind: {"name": name, "uid": UID} for kind, name in names.items()}

    held.engine._grant_sender = Owned()  # type: ignore[assignment]
    held.engine._fixed = IsolationChoice(WIDE, "7c9d8f6b5d", None)
    held.release()
    held.releaser.answer = (True, "containment_released", ("resume_not_needed", *ALL[2:]))
    held.release()
    first, second = held.releaser.orders
    assert first["isolation"] == second["isolation"]
    assert second["isolation"]["form"] == WIDE
    assert held.engine._fixed is None


def test_a_release_that_never_started_ends_as_not_done() -> None:
    """M-3: its thread could not start, and the signature is spent: another may be signed."""
    held, grants = Held(), Grants()
    held.engine._grant_sender = grants  # type: ignore[assignment]
    plan = held.engine.authorize_release(held.request(), actor="carol")
    held.engine.abandon_release(plan)
    (written,) = held.written("release_partial")
    assert (written["detail"], written["known"], written["steps"]) == (
        "release_not_started",
        True,
        [],
    )
    assert (held.releaser.orders, held.engine._acting, len(grants.ended)) == ([], 0, 1)
    assert held.session._highest_verified == 1
    assert held.release().complete


def test_the_order_names_the_pins_nobody_answered_for() -> None:
    held = Held(notes=STOPPED)
    held.release()
    assert held.releaser.orders[0]["release"] == {
        "signal": True,
        "deployment": None,
        "hpa": None,
        "uncertain": ["deployment", "hpa"],
        "gitops": [],
        "gitops_uncertain": ["deployment", "hpa"],
    }


# --- what is seen afterwards ----------------------------------------------------------------------


def test_after_an_unanswered_release_what_may_be_in_place_is_still_looked_at() -> None:
    """M-2: unknown until something is read, then the four parts, for as long as it lasts."""
    held = Held(Releaser(False, REMOTE_UNANSWERED, ()))
    held.release()
    held.checker.now = ContainmentCheck(Answer("unverified", "api_unreachable"))
    held.engine.recheck()
    assert held.written("release_rechecked")[-1]["in_place"] is None
    pinned = dataclasses.replace(READING, deployment_pin="pinned", hpa_pin="pinned")
    held.checker.now = ContainmentCheck(IN_PLACE, None, pinned)
    held.engine.recheck()
    everything = ["deployment", "hpa", "label", "policy"]
    assert held.written("release_rechecked")[-1]["in_place"] == everything
    _after(held, 2 * release_turn.FOLLOW_S)
    held.engine.recheck()
    held.checker.now = GONE
    held.engine.recheck()
    assert held.written("release_rechecked")[-1]["in_place"] == []


def test_a_pin_nobody_could_read_is_unknown_not_gone() -> None:
    held = Held(Releaser(False, REMOTE_UNANSWERED, ()))
    held.release()
    assert GONE.reading is not None
    unread = dataclasses.replace(GONE.reading, hpa_pin="unread")
    held.checker.now = dataclasses.replace(GONE, reading=unread)
    held.engine.recheck()
    said = held.written("release_rechecked")[-1]["in_place"]
    assert said == ["hpa_unread"]


def test_a_pin_that_comes_after_the_release_found_it_free_is_said() -> None:
    """N-2: the suspension had no answer, the release found nothing, and then it arrived."""
    absent = ("isolation_policy_absent", "quarantine_label_absent")
    pins = ("gitops_absent", "deployment_pin_absent", "hpa_pin_absent")
    held = Held(Releaser(notes=("resume_not_needed", *absent, *pins)), notes=STOPPED)
    assert held.release().complete
    pinned = dataclasses.replace(READING, deployment_pin="pinned", hpa_pin="pinned")
    held.checker.now = ContainmentCheck(IN_PLACE, None, pinned)
    held.engine.recheck()
    everything = ["deployment", "hpa", "label", "policy"]
    assert held.written("release_rechecked")[-1]["in_place"] == everything


def test_a_policy_that_comes_after_the_release_found_none_is_said() -> None:
    """R2-m1: an isolation nobody answered for leaves no uncertain pin, and may come late too."""
    absent = ("isolation_policy_absent", "quarantine_label_absent")
    held = Held(Releaser(notes=(*ALL[:2], *absent, *ALL[4:])))
    assert held.release().complete
    assert held.releaser.orders[0]["release"]["uncertain"] == []
    assert GONE.reading is not None
    late = dataclasses.replace(GONE.reading, policy=READING.policy, labelled=True)
    held.checker.now = dataclasses.replace(GONE, reading=late)
    held.engine.recheck()
    assert held.written("release_rechecked")[-1]["in_place"] == ["label", "policy"]


def test_what_was_absent_and_certain_is_not_said_to_be_left() -> None:
    held = Held(Releaser(notes=(*ALL[:5], "deployment_pin_absent", "hpa_pin_absent")))
    assert held.release().complete
    assert GONE.reading is not None
    pinned = dataclasses.replace(GONE.reading, deployment_pin="pinned", hpa_pin="pinned")
    held.checker.now = dataclasses.replace(GONE, reading=pinned)
    _after(held)
    held.beats(held.beat(-1.0, "cpu_time"))
    held.engine.recheck()
    assert held.written("release_rechecked")[-1]["in_place"] == []


def _after(held: Held, seconds: float = 30.0) -> None:
    held.rig.clock.advance(timedelta(seconds=seconds))


def test_the_resume_is_seen_only_by_the_sensor() -> None:
    held = Held()
    held.release()
    assert held.written("containment_released")[0]["steps"][0]["code"] == "resume_unverified"
    held.checker.now = GONE
    assert held.engine.watching
    held.engine.recheck()
    assert held.written("release_rechecked") == []  # no heartbeat since: nothing to say yet
    _after(held)
    held.beats(held.beat(-1.0, "cpu_time"))
    held.engine.recheck()
    (seen,) = held.written("release_rechecked")
    assert (seen["resume"], seen["stopper"], seen["in_place"]) == ("seen", "none", [])
    held.engine.recheck()
    assert len(held.written("release_rechecked")) == 1
    release_state = held.session.release
    assert release_state is not None
    assert release_state["seen"]["resume"] == "seen"


@pytest.mark.parametrize(("after_s", "says"), [(1.0, "unverified"), (-1.0, "not_seen")])
def test_a_lost_heartbeat_may_be_the_one_that_saw_it_run(after_s: float, says: str) -> None:
    """C-m5: after a still scan the next heartbeat was dropped: nobody knows what it saw. One
    lost before that scan says nothing of it."""
    held = Held()
    held.release()
    held.checker.now = GONE
    _after(held, 300.0)
    still = held.beat(-1.0, None)
    held.beats(still)
    held.session._beats_lost = {still.sensor: still.stored_mono + after_s}
    held.engine.recheck()
    held.checker.now = dataclasses.replace(
        GONE,
        reading=dataclasses.replace(GONE.reading, resumed=False),  # type: ignore[type-var]
    )  # something to write, whatever the resume says
    held.engine.recheck()
    assert held.written("release_rechecked")[-1]["resume"] == says


def test_a_heartbeat_from_before_the_release_shows_no_resume() -> None:
    held = Held()
    held.beats(held.beat(-10.0, "cpu_time"))
    held.release()
    held.checker.now = GONE
    held.engine.recheck()
    assert held.written("release_rechecked") == []


def test_a_pod_that_stays_still_after_the_release_is_said() -> None:
    held = Held()
    held.release()
    held.checker.now = GONE
    _after(held)
    held.beats(held.beat(-1.0, None))
    held.engine.recheck()
    assert held.written("release_rechecked")[-1]["resume"] == "not_seen"
    _after(held)
    held.beats(held.beat(-1.0, "cpu_time"))
    held.engine.recheck()
    assert held.written("release_rechecked")[-1]["resume"] == "seen"


def test_without_a_sensor_the_resume_stays_unverified() -> None:
    held = Held()
    held.release()
    held.checker.now = GONE
    _after(held)
    held.beats(held.beat(-1.0, None, complete=False))
    held.engine.recheck()
    assert held.written("release_rechecked") == []
    _after(held, release_turn.FOLLOW_S)
    held.engine.recheck()
    (said,) = held.written("release_rechecked")
    assert said["resume"] == "unverified"
    assert not held.engine.watching
    held.engine.recheck()
    assert len(held.written("release_rechecked")) == 1


@pytest.mark.parametrize(
    "reading",
    [
        {"stopper": "live", "stopper_exit": None, "stopper_finished": None, "resumed": True},
        {"resumed": False},
    ],
)
def test_a_stopper_that_comes_after_the_release_is_said(reading: dict[str, Any]) -> None:
    held = Held()
    held.release()
    assert GONE.reading is not None
    late = dataclasses.replace(GONE.reading, **reading)
    held.checker.now = dataclasses.replace(GONE, reading=late)
    held.engine.recheck()
    assert held.written("release_rechecked")[-1]["stopper"] == "late"


def test_what_is_in_place_again_after_the_release_is_said() -> None:
    held = Held()
    held.release()
    held.checker.now = ContainmentCheck(
        Answer(HELD, "isolation_policy_in_place"),
        None,
        dataclasses.replace(READING, resumed=True, deployment_pin="pinned", hpa_pin="pinned"),
    )
    held.engine.recheck()
    assert held.written("release_rechecked")[-1]["in_place"] == [
        "deployment",
        "hpa",
        "label",
        "policy",
    ]


def test_what_was_there_before_the_session_is_not_said_to_be_left() -> None:
    """A Deployment that was paused already stays paused."""
    notes = (*ALL[:5], "deployment_left_paused", "hpa_left_disabled")
    held = Held(Releaser(notes=notes))
    assert held.release().complete
    assert GONE.reading is not None
    pinned = dataclasses.replace(GONE.reading, deployment_pin="pinned", hpa_pin="pinned")
    held.checker.now = dataclasses.replace(GONE, reading=pinned)
    _after(held)
    held.beats(held.beat(-1.0, "cpu_time"))
    held.engine.recheck()
    assert held.written("release_rechecked")[-1]["in_place"] == []


def test_the_looks_after_a_release_are_bounded() -> None:
    held = Held()
    held.release()
    assert GONE.reading is not None
    late = dataclasses.replace(GONE, reading=dataclasses.replace(GONE.reading, resumed=False))
    for turn in range(2 * release_turn.MAX_FOLLOWS):
        held.checker.now = late if turn % 2 == 0 else GONE
        held.engine.recheck()
    assert len(held.written("release_rechecked")) == release_turn.MAX_FOLLOWS
    assert not held.engine.watching


def test_a_look_that_reads_nothing_says_nothing_until_the_end() -> None:
    held = Held()
    held.release()
    held.checker.now = ContainmentCheck(Answer("unverified", "api_unreachable"))
    held.engine.recheck()
    assert held.written("release_rechecked") == []
    _after(held, release_turn.FOLLOW_S)
    held.engine.recheck()
    (said,) = held.written("release_rechecked")
    assert (said["stopper"], said["in_place"], said["target"]) == ("unknown", None, None)


def test_a_new_action_ends_the_looks_after_a_release(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    held = Held(policy=signed_policy(tmp_path, approval_keys), keys=approval_keys)
    held.release()
    assert held.engine.watching
    record = held.engine.propose(held.rig.proposal(1))
    assert held.engine.decide(record.proposal_id).outcome.value == "propose_only"
    approval = held.rig.approval(record, "carol@security")  # after a release it needs one
    assert held.engine.execute(held.engine.decide(record.proposal_id, [approval]), [approval]).ok
    assert held.engine._after is None


def test_a_pod_that_is_gone_has_nothing_to_resume() -> None:
    held = Held()
    held.release()
    assert GONE.reading is not None
    gone = dataclasses.replace(
        GONE.reading, target="gone", resumed=False, shared=False, sensor=None, stopper="none",
        stopper_exit=None, stopper_finished=None,
    )  # fmt: skip
    held.checker.now = dataclasses.replace(GONE, reading=gone)
    held.engine.recheck()
    assert held.written("release_rechecked")[-1]["resume"] == "not_applicable"


# --- the client -----------------------------------------------------------------------------------


def test_the_releaser_waits_as_long_as_for_a_suspension(monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []

    def post(host: str, port: int, envelope: bytes, timeout_s: float) -> Any:
        waits.append(timeout_s)
        return True, "containment_released", ALL

    monkeypatch.setattr(remote, "post_action_envelope", post)
    releaser = RemoteReleaser("http://actuator:8443")
    assert releaser.release(b"order") == (True, "containment_released", ALL)
    assert waits == [remote.SUSPEND_WAIT_S] == [remote.action_wait_s("release_containment")]


@pytest.mark.parametrize(
    ("error", "detail"),
    [(NotSent("refused"), "release_not_sent"), (TimeoutError(), REMOTE_UNANSWERED)],
)
def test_the_releaser_says_whether_its_order_may_have_arrived(
    monkeypatch: pytest.MonkeyPatch, error: Exception, detail: str
) -> None:
    def post(*args: object) -> Any:
        raise error

    monkeypatch.setattr(remote, "post_action_envelope", post)
    assert RemoteReleaser("http://actuator:8443").release(b"order") == (False, detail, ())


def test_the_releaser_needs_a_plain_url() -> None:
    with pytest.raises(ValueError, match="url"):
        RemoteReleaser("https://actuator")


# --- what fails on the way ------------------------------------------------------------------------


def test_a_malformed_order_of_a_release_is_not_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    held = Held()

    def refuse(*args: object, **kwargs: object) -> Any:
        raise ValueError("malformed order")

    monkeypatch.setattr(release_turn, "OrderRelease", refuse)
    assert held.release().detail == "order_unsignable"
    assert held.releaser.orders == []


def test_a_checker_that_fails_after_a_release_says_nothing() -> None:
    held = Held()
    held.release()

    def fail(*args: object) -> Any:
        raise RuntimeError("secret")

    held.checker.look = fail
    held.engine.recheck()
    assert held.written("release_rechecked") == []
    assert held.engine.watching


def test_a_look_that_a_new_action_overtook_is_dropped() -> None:
    held = Held()
    held.release()
    look = held.checker.look

    def overtaken(*args: Any) -> Any:
        held.engine._after = None
        return look(*args)

    held.checker.now = dataclasses.replace(GONE, reading=dataclasses.replace(READING))
    held.checker.look = overtaken
    held.engine.recheck()
    assert held.written("release_rechecked") == []


def test_a_release_with_nothing_verified_has_nothing_to_disarm() -> None:
    held = Held()
    held.engine._watch = None
    assert held.release().complete
    assert held.engine._watch is None
