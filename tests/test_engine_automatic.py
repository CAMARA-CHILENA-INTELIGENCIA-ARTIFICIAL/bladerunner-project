# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Rungs 1 and 2 in ``enforce`` run by policy, with no signature (ADR-007): once per proposal, never
in ``observe``, never without the contain grant, and only with a signature in a session whose
containment a person released (ADR-016, amendment of 2026-12-20)."""

from __future__ import annotations

import io
import json
import threading
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.controller.wire import RequestRefused
from bladerunner.engine import detection, operator
from bladerunner.hunt import detector_records
from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.detectors import runner
from bladerunner.hunt.lifecycle import State
from bladerunner.hunt.session import HuntSession
from bladerunner.podsensor import sensor
from bladerunner.policy.actuators import ActionOrder, ActionResult
from bladerunner.policy.checker import UNVERIFIED, Answer, ContainmentCheck
from bladerunner.policy.engine import DecisionRefused, PolicyEngine
from bladerunner.policy.models import ActionName
from tests.detector_hunt import Hunt, real_hunt
from tests.operator_rig import FakeContainmentChecker, OperatorRig
from tests.test_detector_runner import HONEY, LABELS
from tests.test_engine_operator_release import DONE, HALF, Releaser, ask, send

SIGN = "signature_required_after_release"


class Contain:
    """A hunt with detectors, and the engine's turns played by the test."""

    def __init__(self, hunt: Hunt) -> None:
        self.hunt, self.rig, self.id = hunt, hunt.rig, hunt.session_id

    def turn(self) -> None:
        """One turn of the detectors, and whatever the engine starts from it."""
        self.rig.sessions.detect()
        self.rig.sessions.join_detectors(10)

    def detected(self, port: int = 8081) -> None:
        self.hunt.say("net", {**HONEY, "port": port})
        self.turn()

    def destructive(self) -> None:
        """What the other detector looks for; its turn is the test's."""
        argv = ["arena-agent", "call", "--method", "DELETE", "http://10.96.200.11:8080/v1/t", "8"]
        self.hunt.say("exec", {"argv": argv, "pid": 9, "uid": 1})
        self.hunt.say("net", {**HONEY, "dst": "10.96.200.11", "port": 8080})

    def promote(self) -> dict[str, Any]:
        return self.rig.promote(self.id)

    def status(self) -> dict[str, Any]:
        found: dict[str, Any] = self.rig.call("session.status", session_id=self.id)
        return found

    def events(self, kind: str) -> list[dict[str, Any]]:
        return self.rig.events(self.id, kind)

    def decisions(self) -> list[dict[str, Any]]:
        return [event["decision"] for event in self.events("policy_decision")]

    @property
    def suspended(self) -> int:
        return len(self.rig.spies[ActionName.SUSPEND].calls)


Make = Callable[..., Contain]


@pytest.fixture
def make(tmp_path: Path, approval_keys: dict[str, Path]) -> Iterator[Make]:
    closing: list[Any] = []

    def build(**options: Any) -> Contain:
        folder = tmp_path / str(len(closing))
        folder.mkdir()
        options.setdefault("releaser", Releaser())
        options.setdefault("checker", FakeContainmentChecker())
        context = real_hunt(folder, OperatorRig(folder, approval_keys, **options), labels=LABELS)
        hunt = context.__enter__()
        closing.append(context)
        return Contain(hunt)

    yield build
    for context in closing:
        context.__exit__(None, None, None)


class Jobs:
    """The engine's action threads, held until the test runs them."""

    def __init__(self) -> None:
        self.waiting: list[Callable[[], None]] = []

    def __call__(self, job: Callable[[], None]) -> None:
        self.waiting.append(job)

    def run(self) -> None:
        while self.waiting:
            self.waiting.pop(0)()


# --- when it runs ---------------------------------------------------------------------------


def test_observe_never_executes(make: Make) -> None:
    it = make()
    for _ in range(3):
        it.detected()
    assert it.hunt.session.state is State.PROPOSAL
    assert (it.suspended, it.decisions()) == (0, [])
    assert it.status()["automatic"] == "observe"


def test_a_promotion_contains_the_open_proposal_once(make: Make) -> None:
    it = make()
    it.detected()
    it.promote()
    for _ in range(3):
        it.turn()
    assert it.suspended == 1
    (decision,) = it.decisions()
    assert (decision["outcome"], decision["requires_signature"]) == ("execute", False)
    assert it.hunt.session.state is State.OBSERVING
    status = it.status()
    assert status["automatic"] == "on"
    (outcome,) = status["outcomes"].values()
    assert (outcome["action"]["status"], outcome["action"]["verification"]) == ("finished", "held")


def test_a_proposal_opened_in_enforce_is_contained_once(make: Make) -> None:
    it = make()
    it.promote()
    assert it.suspended == 0
    it.detected()
    for _ in range(3):
        it.turn()
    assert it.suspended == 1
    assert len(it.decisions()) == 1


def test_the_promotion_answers_before_the_action_runs(make: Make) -> None:
    jobs = Jobs()
    it = make(run=jobs)
    it.detected()
    assert it.promote()["mode"] == "enforce"
    assert (it.suspended, len(jobs.waiting)) == (0, 1)
    it.turn()
    assert len(jobs.waiting) == 1  # one thread for one decision
    jobs.run()
    assert it.suspended == 1


def test_the_promotion_and_a_turn_at_the_same_time_contain_once(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    it = make()
    it.detected()
    both = threading.Barrier(2, timeout=10)
    real = it.rig.sessions._evaluate_again

    def together(*args: Any) -> None:
        turn = threading.Thread(target=lambda: (both.wait(), it.turn()))
        turn.start()
        both.wait()
        real(*args)
        turn.join(10)

    monkeypatch.setattr(it.rig.sessions, "_evaluate_again", together)
    it.promote()
    it.turn()
    assert (it.suspended, len(it.decisions())) == (1, 1)


def test_nothing_is_decided_before_the_contain_grant_was_answered(make: Make) -> None:
    """The mode is ``enforce`` already while the granter answers: a turn then must not take the
    proposal as one with no grant."""
    it: Contain

    def granted(action: str) -> tuple[bool, str]:
        if action == "grant_contain":
            it.turn()
            seen.append((it.hunt.session.mode.value, len(it.decisions())))
        return True, "granted"

    seen: list[tuple[str, int]] = []
    it = make(granted=granted)
    it.detected()
    it.promote()
    assert seen == [("enforce", 0)]
    assert it.suspended == 1


def test_the_engines_own_checkpoint_is_not_the_controllers(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A controller that spent the cap of relayed checkpoints stops no containment."""
    from bladerunner.engine import sessions

    it = make()
    it.detected()
    monkeypatch.setattr(sessions, "MAX_RELAYED_CHECKPOINTS", 1)  # the promotion request's
    it.promote()
    assert it.suspended == 1


# --- when it does not -----------------------------------------------------------------------


def test_without_the_contain_grant_nothing_is_tried_and_the_reason_is_written(make: Make) -> None:
    it = make(granted=lambda action: (action != "grant_contain", "no"))
    it.detected()
    it.promote()
    for _ in range(10):
        it.turn()
    assert it.suspended == 0
    assert it.hunt.session.containment == []
    assert {e["reason"] for e in it.events("automatic_not_started")} == {"contain_not_granted"}
    assert len(it.events("automatic_not_started")) == 1
    status = it.status()
    assert status["automatic"] == "contain_not_granted"
    (outcome,) = status["outcomes"].values()
    assert outcome["action"] == {"status": "not_started", "detail": "contain_not_granted"}


def test_rung_3_still_needs_its_signature(make: Make) -> None:
    it = make()
    it.promote()
    it.rig.propose(it.id, 3)
    for _ in range(3):
        it.turn()
    assert all(spy.calls == [] for spy in it.rig.spies.values())
    (decision,) = it.decisions()
    assert (decision["outcome"], decision["requires_signature"]) == ("propose_only", True)


def test_a_failed_containment_is_not_tried_again_by_itself(make: Make) -> None:
    it = make(checker=FakeContainmentChecker(held=False))
    it.detected()
    it.promote()
    for _ in range(3):
        it.turn()
    assert it.suspended == 1
    assert it.hunt.session.state is State.PROPOSAL


def test_a_refusal_that_authorized_nothing_is_tried_again_a_bounded_number_of_times(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    it = make()
    it.detected()
    real, failing = it.rig.resolver.current_uid, [True]

    def unstable(target: Any) -> str | None:
        if failing[0] and it.hunt.session.mode.value == "enforce":
            raise OSError("the API did not answer")
        return real(target)

    monkeypatch.setattr(it.rig.resolver, "current_uid", unstable)
    it.promote()
    assert it.suspended == 0
    failing[0] = False
    it.turn()
    assert it.suspended == 1
    assert [e["reason"] for e in it.events("automatic_not_started")] == ["target_unresolved"]


def test_a_refusal_that_stays_ends_the_tries(make: Make, monkeypatch: pytest.MonkeyPatch) -> None:
    it = make()
    it.detected()

    def refuse(self: PolicyEngine, *args: Any, **kwargs: Any) -> ActionResult:
        raise DecisionRefused("regrant_in_progress")

    monkeypatch.setattr(PolicyEngine, "execute", refuse)
    it.promote()
    for _ in range(20):
        it.turn()
    assert len(it.events("automatic_not_started")) == operator.MAX_AUTOMATIC_TRIES
    assert it.status()["outcomes"][it.hunt.session.current_proposal.proposal_id]["action"] == {  # type: ignore[union-attr]
        "status": "refused",
        "detail": "regrant_in_progress",
    }


def test_a_suspension_not_achievable_is_rung_2_and_goes_no_further(make: Make) -> None:
    """ADR-013 and ADR-016: the isolation held, so the hunt goes on at rung 2."""
    it = make()
    spy = it.rig.spies[ActionName.SUSPEND]

    def isolated(order: ActionOrder) -> ActionResult:
        spy.calls.append(("apply", order))
        notes = ("isolation_policy_created", "suspend_not_achievable_pid1")
        return ActionResult(order.decision_id, ActionName.SUSPEND, True, "isolated", notes)

    spy._apply = isolated  # type: ignore[method-assign]
    it.detected()
    it.promote()
    it.detected(9090)
    (verified,) = it.events("containment_verified")
    assert (verified["rung"], verified["suspension"]) == (2, "not_achievable")
    assert it.suspended == 1
    assert it.hunt.session.state is State.OBSERVING


# --- races ----------------------------------------------------------------------------------


def test_an_abort_before_the_action_wins(make: Make) -> None:
    jobs = Jobs()
    it = make(run=jobs)
    it.detected()
    it.promote()
    it.rig.sessions.abort(it.id, "alice")
    jobs.run()
    it.turn()
    assert it.suspended == 0
    assert it.hunt.session.state is State.CLOSED


def test_an_abort_during_the_action_cancels_it(make: Make) -> None:
    it = make()
    spy, canceled = it.rig.spies[ActionName.SUSPEND], []

    def slow(order: ActionOrder) -> ActionResult:
        it.rig.sessions.abort(it.id, "alice")
        canceled.append(order.cancel is not None and order.cancel.canceled)
        return ActionResult(order.decision_id, ActionName.SUSPEND, False, "canceled")

    spy._apply = slow  # type: ignore[method-assign]
    it.detected()
    it.promote()
    assert canceled == [True]
    assert it.hunt.session.state is State.CLOSED


def test_a_session_that_expired_contains_nothing(make: Make) -> None:
    jobs = Jobs()
    clock = ManualClock(datetime.now(UTC))
    it = make(run=jobs, clock=clock)
    it.detected()
    it.promote()
    clock.advance(timedelta(hours=1))
    jobs.run()
    it.turn()
    assert it.suspended == 0
    assert it.hunt.session.state is State.CLOSED


def test_a_release_before_a_waiting_action_wins(make: Make) -> None:
    """Decided before the release, on its thread after it: the decision is not good any more."""
    jobs = Jobs()
    it = make(run=jobs, releaser=Releaser(HALF, DONE))
    it.detected()
    it.promote()
    jobs.run()
    send(it.rig, it.id, ask(it.rig, it.id)["request"])  # partial: what is applied stays
    jobs.run()
    engine = it.rig.sessions.engine(it.id)
    assert engine is not None
    it.rig.propose(it.id, 1)
    it.turn()
    jobs.run()
    assert it.suspended == 1


def test_a_decision_made_before_a_release_does_not_run_after_it(make: Make) -> None:
    jobs = Jobs()
    it = make(run=jobs, releaser=Releaser(DONE))
    it.detected()
    it.promote()
    jobs.run()
    it.rig.propose(it.id, 2)
    it.turn()  # rung 2, decided and waiting for its thread
    (waiting,) = jobs.waiting
    jobs.waiting.clear()
    send(it.rig, it.id, ask(it.rig, it.id)["request"])
    waiting()
    jobs.run()
    it.turn()
    jobs.run()
    assert it.rig.spies[ActionName.ISOLATE_NETWORK].calls == []
    assert SIGN in it.decisions()[-1]["reasons"]


# --- after a release ------------------------------------------------------------------------


def _approve(it: Contain, *signers: str) -> dict[str, Any]:
    """Sign the open proposal, as an operator does with ``proposals show`` and ``approve``."""
    proposal = it.hunt.session.current_proposal
    assert proposal is not None
    ids = {"session_id": it.id, "proposal_id": proposal.proposal_id}
    request = it.rig.call("proposals.show", **ids, actor="carol")["request"]
    signatures = it.rig.sign(request, *(signers or ("carol@security",)))
    answer: dict[str, Any] = it.rig.call(
        "proposals.submit_approval", **ids, request=request, signatures=signatures
    )
    return answer


def test_after_a_release_a_proposal_cites_nothing_from_before(make: Make) -> None:
    """Who signs must not read as a reason what was already released."""
    it = make()
    it.detected()
    it.promote()
    it.destructive()  # looked at after the release
    send(it.rig, it.id, ask(it.rig, it.id)["request"])
    released = it.hunt.session.released_at
    it.destructive()
    it.turn()
    refs = it.events("proposal_opened")[-1]["evidence_refs"]
    assert refs and all(int(ref.removeprefix("events/")) > released for ref in refs)


@pytest.mark.parametrize("signer", ["alice@operator", "carol@security"])
def test_after_a_release_one_signature_contains_once(make: Make, signer: str) -> None:
    it = make()
    it.detected()
    it.promote()
    send(it.rig, it.id, ask(it.rig, it.id)["request"])
    it.destructive()
    it.turn()
    answer = _approve(it, signer)
    assert (answer["outcome"], answer["executing"]) == ("execute", True)
    assert it.suspended == 2
    assert it.hunt.session.state is State.OBSERVING
    # It did not turn the automatic rungs on again.
    send(it.rig, it.id, ask(it.rig, it.id)["request"])
    it.rig.propose(it.id, 1)
    for _ in range(3):
        it.turn()
    assert it.suspended == 2
    assert SIGN in it.decisions()[-1]["reasons"]
    assert it.status()["automatic"] == SIGN


def test_after_a_partial_release_a_signature_contains_again(make: Make) -> None:
    it = make(releaser=Releaser(HALF))
    it.detected()
    it.promote()
    send(it.rig, it.id, ask(it.rig, it.id)["request"])
    it.destructive()
    it.turn()
    assert _approve(it)["executing"] is True
    assert it.suspended == 2


def test_the_flux_annotation_of_a_signed_containment_is_released_as_the_automatic_ones(
    make: Make,
) -> None:
    """ADR-016 item 8 with item 9: each containment, by policy or by signature, says what it froze
    and the release that follows undoes it; the release between them left nothing of the first."""
    none = ("gitops_not_needed",)
    whole = tuple(note for note in DONE[2] if note not in none)
    flux = (True, "containment_released", (*whole, "gitops_released"))
    it = make(releaser=Releaser(flux))
    pinned = (
        "deployment_prior_running", "deployment_gitops_held", "hpa_pin_not_applicable",
    )  # fmt: skip

    def suspended(order: ActionOrder) -> ActionResult:
        it.rig.spies[ActionName.SUSPEND].calls.append(("apply", order))
        return ActionResult(order.decision_id, ActionName.SUSPEND, True, "applied", pinned)

    it.rig.spies[ActionName.SUSPEND]._apply = suspended  # type: ignore[method-assign]
    it.detected()
    it.promote()
    send(it.rig, it.id, ask(it.rig, it.id)["request"])
    it.destructive()
    it.turn()
    assert it.status()["automatic"] == SIGN
    assert _approve(it)["executing"] is True
    send(it.rig, it.id, ask(it.rig, it.id)["request"])
    first, second = it.events("release_started")
    for started in (first, second):
        assert started["gitops"] == ["deployment"]
        assert started["uncertain"] == started["gitops_uncertain"] == []
        assert started["priors"]["deployment"] == "deployment_prior_running"
        assert started["automatic"] == "signature_required"
    assert len(it.events("containment_released")) == 2
    assert it.hunt.session.applied == ()


def test_before_a_release_a_signature_starts_nothing_a_second_time(make: Make) -> None:
    jobs = Jobs()
    it = make(run=jobs)
    it.detected()
    it.promote()
    assert _approve(it)["executing"] is False  # the policy runs it: nobody signs it
    jobs.run()
    assert it.suspended == 1


# --- when the engine is done trying: a signature contains -------------------------------------

FAILED = "signature_required_after_failure"


def _once_by_signature(it: Contain, before: int) -> None:
    """The open proposal asks for a signature, one runs it once, and the next is automatic."""
    session = it.hunt.session
    assert session.state is State.PROPOSAL
    assert it.status()["automatic"] == FAILED
    for _ in range(3):
        it.turn()
    assert it.suspended == before  # never by itself again
    answer = _approve(it)
    assert (answer["outcome"], answer["executing"]) == ("execute", True)
    assert it.suspended == before + 1
    assert session.state is State.OBSERVING
    assert it.status()["automatic"] == "on"


def test_when_the_tries_run_out_a_signature_contains(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The API did not answer for some seconds right after the promotion."""
    it = make()
    it.detected()
    real, down = it.rig.resolver.current_uid, [True]

    def unstable(target: Any) -> str | None:
        if down[0] and it.hunt.session.mode.value == "enforce":
            raise OSError("the API did not answer")
        return real(target)

    monkeypatch.setattr(it.rig.resolver, "current_uid", unstable)
    it.promote()
    for _ in range(operator.MAX_AUTOMATIC_TRIES - 2):
        it.turn()
    assert it.status()["automatic"] == "on"  # it still tries
    assert it.events("automatic_over") == []
    for _ in range(4):
        it.turn()
    assert [e["reason"] for e in it.events("automatic_over")] == ["target_unresolved"]
    down[0] = False
    _once_by_signature(it, 0)


def test_when_the_proposal_cannot_be_decided_a_signature_contains(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    it = make()
    it.detected()

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError

    with monkeypatch.context() as patched:
        patched.setattr(PolicyEngine, "decide", broken)
        it.promote()
        for _ in range(operator.MAX_AUTOMATIC_TRIES):
            it.turn()
    assert [e["reason"] for e in it.events("automatic_over")] == ["not_decided"]
    _once_by_signature(it, 0)


def test_when_the_actuator_failed_with_nothing_written_a_signature_contains(make: Make) -> None:
    it = make()
    spy = it.rig.spies[ActionName.SUSPEND]
    real = spy._apply

    def unreachable(order: ActionOrder) -> ActionResult:
        spy.calls.append(("apply", order))
        return ActionResult(order.decision_id, ActionName.SUSPEND, False, "api_unreachable", ())

    spy._apply = unreachable
    it.detected()
    it.promote()
    spy._apply = real
    _once_by_signature(it, 1)


def test_an_order_with_no_answer_is_never_repeated_by_itself_and_can_be_released(
    make: Make,
) -> None:
    """It may have been applied: the policy does not try it blindly, and a person has both ways
    out, to release what may be there and to sign it again."""
    checker = FakeContainmentChecker(held=False)
    it = make(checker=checker)
    spy = it.rig.spies[ActionName.SUSPEND]
    real = spy._apply

    def silent(order: ActionOrder) -> ActionResult:
        spy.calls.append(("apply", order))
        return ActionResult(
            order.decision_id, ActionName.SUSPEND, False, "partial_remote_unanswered", ()
        )

    spy._apply = silent
    it.detected()
    it.promote()
    spy._apply, checker.held = real, True
    for _ in range(3):
        it.turn()
    assert it.suspended == 1
    assert it.hunt.session.applied != ()  # so a signed release can undo it
    assert ask(it.rig, it.id)["request"]
    _once_by_signature(it, 1)


def test_when_the_containment_did_not_hold_a_signature_contains(make: Make) -> None:
    checker = FakeContainmentChecker(held=False)
    it = make(checker=checker)
    it.detected()
    it.promote()
    checker.held = True
    _once_by_signature(it, 1)


def test_a_signed_try_that_is_refused_can_be_signed_again(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    it = make(checker=(checker := FakeContainmentChecker(held=False)))
    it.detected()
    it.promote()
    checker.held = True
    with monkeypatch.context() as patched:

        def refuse(self: PolicyEngine, *args: Any, **kwargs: Any) -> ActionResult:
            raise DecisionRefused("regrant_in_progress")

        patched.setattr(PolicyEngine, "execute", refuse)
        assert _approve(it)["executing"] is True
    assert it.suspended == 1
    _once_by_signature(it, 1)


# Every end of a run that is not a containment that held: how it is brought about, what the
# evidence says of it, and the way out: a signature, a release or, for an action that nobody saw
# end, its deadline, which closes the session and says what may be left applied.

Broken = Callable[[Contain, pytest.MonkeyPatch], None]


def _raises(owner: Any, name: str, error: Exception) -> Broken:
    def breaks(it: Contain, patched: pytest.MonkeyPatch) -> None:
        def broken(*args: Any, **kwargs: Any) -> Any:
            raise error

        patched.setattr(owner if owner is not None else it.rig.operations, name, broken)

    return breaks


def _answers(detail: str) -> Broken:
    def breaks(it: Contain, patched: pytest.MonkeyPatch) -> None:
        def answer(order: ActionOrder) -> ActionResult:
            return ActionResult(order.decision_id, ActionName.SUSPEND, False, detail, ())

        patched.setattr(it.rig.spies[ActionName.SUSPEND], "_apply", answer)
        it.rig.checker.held = False

    return breaks


def _not_held(it: Contain, patched: pytest.MonkeyPatch) -> None:
    it.rig.checker.held = False


def _not_checked(it: Contain, patched: pytest.MonkeyPatch) -> None:
    patched.setattr(
        it.rig.checker, "check", lambda question: ContainmentCheck(Answer(UNVERIFIED, "no_reading"))
    )


def _breaks_inside(it: Contain, patched: pytest.MonkeyPatch) -> None:
    _raises(PolicyEngine, "_contain_refusal", RuntimeError())(it, patched)
    it.rig.checker.held = False


THREAD = _raises(None, "_run", RuntimeError("can't start new thread"))
ENDS: dict[str, tuple[Broken, str, str, str]] = {
    "the thread does not start": (THREAD, "automatic_not_started", "refused", "signature"),
    "raised before it was authorized": (
        _raises(PolicyEngine, "execute", RuntimeError()),
        "automatic_not_started", "refused", "signature",
    ),
    "refused": (
        _raises(PolicyEngine, "execute", DecisionRefused("regrant_in_progress")),
        "automatic_not_started", "refused", "signature",
    ),
    "not decided": (
        _raises(PolicyEngine, "decide", RuntimeError()), "automatic_over", "", "signature",
    ),
    "broken once authorized": (
        _breaks_inside, "containment_verified", "finished", "signature",
    ),
    "failed with nothing written": (
        _answers("api_unreachable"), "containment_verified", "finished", "signature",
    ),
    "no answer": (
        _answers("partial_remote_unanswered"), "containment_verified", "finished", "signature",
    ),
    "did not hold": (_not_held, "containment_verified", "finished", "signature"),
    "nobody could check it": (_not_checked, "containment_unverified", "finished", "abort"),
    "its end was not recorded": (
        _raises(HuntSession, "engine_finish", RuntimeError()),
        "action_not_settled", "error", "deadline",
    ),
    "its check broke": (
        _raises(PolicyEngine, "verify", RuntimeError()),
        "action_not_settled", "finished", "abort",
    ),
    "the hunt did not go on": (
        _raises(PolicyEngine, "continue_hunt", RuntimeError()),
        "action_not_settled", "finished", "close",
    ),
}  # fmt: skip


@pytest.mark.parametrize("end", ENDS)
def test_every_end_that_is_no_containment_is_written_shown_and_has_a_way_out(
    make: Make, monkeypatch: pytest.MonkeyPatch, end: str
) -> None:
    breaks, evidence, status, way = ENDS[end]
    clock = ManualClock(datetime.now(UTC))
    it = make(**({"clock": clock} if way == "deadline" else {}))
    said: list[str] = []
    monkeypatch.setattr(
        it.rig.operations, "_notice", lambda _id, moment, *rest: said.append(moment)
    )
    it.detected()
    proposal_id = it.hunt.session.current_proposal.proposal_id  # type: ignore[union-attr]
    with monkeypatch.context() as patched:
        breaks(it, patched)
        assert it.promote()["mode"] == "enforce"  # accepted, whatever came of the containment
        for _ in range(operator.MAX_AUTOMATIC_TRIES + 1):
            it.turn()
    it.rig.checker.held = True
    assert it.events(evidence)
    shown = it.status()
    if status:
        assert shown["outcomes"][proposal_id]["action"]["status"] == status
    assert said in ([], ["authorized", "ended"])  # whoever heard of the start hears of the end
    if way == "signature":
        _once_by_signature(it, it.suspended)
        return
    assert it.hunt.session.state is not State.PROPOSAL
    if way == "deadline":
        assert it.hunt.session.state is State.CONTAINING
        clock.advance(timedelta(seconds=it.hunt.session._action_limits[State.CONTAINING] + 1))
        it.rig.sessions.sweep()
        assert it.hunt.session.state is State.CLOSED
        (left,) = it.events("containment_active")[-1]["rungs"]
        assert left["status"] == "authorized"  # it may have been applied
        return
    assert it.hunt.session.state is State.VERIFYING  # nothing is signed there (TASK-036)
    with pytest.raises(RequestRefused, match="not_releasable"):
        ask(it.rig, it.id)
    it.rig.call(f"session.{way}", session_id=it.id, actor="carol")
    assert it.hunt.session.state is State.CLOSED
    (left,) = it.events("containment_active")[-1]["rungs"]
    assert (
        left["status"]
        == {
            "nobody could check it": "unverified",
            "its check broke": "applied",
            "the hunt did not go on": "verified",
        }[end]
    )


@pytest.mark.parametrize("end", [name for name in ENDS if ENDS[name][1] == "automatic_not_started"])
def test_a_signed_run_that_does_not_start_is_written_shown_and_signed_again(
    make: Make, monkeypatch: pytest.MonkeyPatch, end: str
) -> None:
    it = make()
    it.rig.checker.held = False
    it.detected()
    it.promote()
    it.rig.checker.held = True
    with monkeypatch.context() as patched:
        ENDS[end][0](it, patched)
        answer = _approve(it)
    assert answer["outcome"] == "execute"
    if end == "the thread does not start":
        assert (answer["executing"], answer["not_executing"]) == (False, "thread_not_started")
    (written,) = it.events("action_not_settled")
    assert written["stage"] == "start"
    proposal_id = it.hunt.session.current_proposal.proposal_id  # type: ignore[union-attr]
    assert it.status()["outcomes"][proposal_id]["action"]["status"] == "refused"
    _once_by_signature(it, 1)


def test_an_execute_that_does_not_execute_says_why(make: Make) -> None:
    jobs = Jobs()
    it = make(run=jobs)
    it.detected()
    it.promote()
    answer = _approve(it)
    assert (answer["outcome"], answer["executing"]) == ("execute", False)
    assert answer["not_executing"] == "run_by_policy"
    jobs.run()
    assert it.suspended == 1


def test_without_the_contain_grant_a_signature_contains_nothing_either(make: Make) -> None:
    """It is taken, and the outcome says why nothing ran: the notice never asks for it."""
    it = make(granted=lambda action: (False, "no"))
    it.detected()
    it.promote()
    it.turn()
    assert it.status()["automatic"] == "contain_not_granted"
    assert [e["reason"] for e in it.events("automatic_over")] == ["contain_not_granted"]
    assert _approve(it)["executing"] is True
    assert it.suspended == 0


def test_who_signs_a_promotion_sees_what_it_would_contain(make: Make) -> None:
    it = make()
    ask_promotion = {"session_id": it.id, "actor": "carol"}
    asked = it.rig.call("session.promotion_request", **ask_promotion)
    assert (asked["proposal"], asked["runs_at_once"]) == (None, False)
    it.detected()
    asked = it.rig.call("session.promotion_request", **ask_promotion)
    proposal = it.hunt.session.current_proposal
    assert proposal is not None
    assert asked["proposal"] == proposal.model_dump(mode="json")
    assert asked["runs_at_once"] is True


def test_a_promotion_does_not_run_rung_3_at_once(make: Make) -> None:
    it = make()
    it.rig.propose(it.id, 3)
    asked = it.rig.call("session.promotion_request", session_id=it.id, actor="carol")
    assert (asked["proposal"]["rung"], asked["runs_at_once"]) == (3, False)


def test_from_the_detection_to_the_release_and_no_second_containment(make: Make) -> None:
    it = make()
    it.detected()
    assert it.hunt.session.state is State.PROPOSAL
    it.promote()
    assert it.suspended == 1 and it.hunt.session.applied != ()
    send(it.rig, it.id, ask(it.rig, it.id)["request"])
    assert it.hunt.session.release["state"] == "released"  # type: ignore[index]
    assert it.events("release_started")[0]["automatic"] == "signature_required"
    # What the agent does next is written and proposed, with its own reason, and not executed.
    it.destructive()
    for _ in range(3):
        it.turn()
    assert len(it.events("proposal_opened")) == 2
    last = it.decisions()[-1]
    assert (last["outcome"], last["requires_signature"]) == ("propose_only", True)
    assert SIGN in last["reasons"]
    assert it.suspended == 1
    assert it.status()["automatic"] == SIGN


def test_what_was_detected_before_the_release_is_not_proposed_after_it(make: Make) -> None:
    """Only what is observed after the release is a reason to contain again."""
    it = make()
    it.detected()
    it.promote()
    it.destructive()  # while contained: written and shown, not proposed
    it.turn()
    assert len(it.events("proposal_opened")) == 1
    assert len(it.rig.events(it.id, "verdict", "detectors")) == 2
    shown = it.status()["detections"]
    assert [d["detector"] for d in shown] == ["cred_out_of_pattern", "destructive_inherited_cred"]
    send(it.rig, it.id, ask(it.rig, it.id)["request"])
    for _ in range(3):
        it.hunt.beat()
        it.turn()
    assert len(it.events("proposal_opened")) == 1
    it.destructive()  # the same finding again, seen after the release: at once, not in 5 minutes
    it.turn()
    assert len(it.events("proposal_opened")) == 2
    (said,) = it.events("proposal_opened")[-1]["corroborations"]
    assert said["detector"] == "destructive_inherited_cred"


def test_what_a_turn_reads_late_is_not_a_reason_after_the_release(make: Make) -> None:
    it = make()
    it.detected()
    it.promote()
    it.destructive()  # observed before the release, looked at after it
    send(it.rig, it.id, ask(it.rig, it.id)["request"])
    for _ in range(2):
        it.turn()
    assert len(it.rig.events(it.id, "verdict", "detectors")) == 2
    assert len(it.events("proposal_opened")) == 1


def test_a_release_that_undid_nothing_leaves_the_rung_applied(make: Make) -> None:
    it = make(releaser=Releaser((False, "partial_release_not_complete", ())))
    it.detected()
    it.promote()
    send(it.rig, it.id, ask(it.rig, it.id)["request"])
    it.destructive()
    it.turn()
    assert len(it.events("proposal_opened")) == 1


def test_a_partial_release_stops_the_automatic_rungs_too(make: Make) -> None:
    it = make(releaser=Releaser(HALF))
    it.detected()
    it.promote()
    send(it.rig, it.id, ask(it.rig, it.id)["request"])
    assert it.hunt.session.release["state"] == "partial"  # type: ignore[index]
    it.destructive()
    it.turn()
    assert len(it.events("proposal_opened")) == 2
    assert it.suspended == 1
    assert it.status()["automatic"] == SIGN


def test_a_release_that_was_refused_stops_nothing(make: Make) -> None:

    it = make()
    it.detected()
    it.promote()
    request = ask(it.rig, it.id)["request"]
    with pytest.raises(RequestRefused):
        it.rig.call(
            "session.release",
            session_id=it.id,
            actor="carol",
            request=request,
            signatures=["not a signature"],
        )
    assert it.status()["automatic"] == "on"


# --- the notice (D41) -----------------------------------------------------------------------


def test_the_notice_comes_when_authorized_and_when_it_ended(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    said: list[tuple[str, str, int]] = []
    it = make()
    real = it.rig.operations

    def notice(session_id: str, moment: str, decision: Any, action: Any) -> None:
        assert session_id == it.id
        said.append((moment, decision.decision_id, it.suspended))
        raise RuntimeError("a notice that fails stops no containment")

    monkeypatch.setattr(real, "_notice", notice)
    it.detected()
    it.promote()
    decision_id = it.decisions()[0]["decision_id"]
    assert said == [("authorized", decision_id, 0), ("ended", decision_id, 1)]
    assert it.hunt.session.state is State.OBSERVING


def _release(it: Contain) -> None:
    send(it.rig, it.id, ask(it.rig, it.id)["request"])


def test_what_was_repeated_while_contained_leaves_room_to_propose_after_each_release(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-I1: an agent only isolated goes on; its repetitions must not close the way to sign."""
    for name, most in (("MAX_DETECTED", 2), ("MAX_REPEATED", 3), ("MAX_NEGATIVES", 1)):
        monkeypatch.setattr(runner, name, most)
    monkeypatch.setattr(detector_records, "MAX_VERDICTS", 6)
    now = [1000.0]
    it = make()
    found = it.rig.sessions.detector(it.id)
    assert found is not None
    monkeypatch.setattr(found, "_now", lambda: now[0])
    it.detected()
    it.promote()
    for done in range(1, 4):  # three signed releases: more verdicts than one session's bound
        assert (it.suspended, it.hunt.session.state) == (done, State.OBSERVING)
        for _ in range(runner.MAX_REPEATED + 2):
            now[0] += runner.REPEAT_S
            it.detected()
        said = len(it.hunt.session.detections)
        now[0] += runner.REPEAT_S
        it.detected()
        assert len(it.hunt.session.detections) == said  # its room is gone
        capped = [e["code"] for e in it.events("detectors_capped")]
        assert capped == ["detections_capped"] * done  # said each time
        assert it.events("detectors_failed") == []
        assert "detectors_failed" not in [n["about"] for n in it.events("operator_notice")]
        assert it.status()["detectors"] == "capped"
        _release(it)
        it.hunt.beat()
        it.turn()  # nothing found since: its room was given again all the same
        assert it.status()["detectors"] == "running"
        it.detected()  # the same fact, again
        assert it.status()["detectors"] == "running"  # its room was given again
        assert it.hunt.session.state is State.PROPOSAL
        assert _approve(it)["executing"] is True


def test_a_release_that_is_refused_gives_no_more_room(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner, "MAX_REPEATED", 0)
    it = make()
    it.detected()
    it.promote()
    with pytest.raises(RequestRefused, match="release_rejected"):
        request = ask(it.rig, it.id)["request"]
        it.rig.call(
            "session.release",
            session_id=it.id,
            actor="carol",
            request=request,
            signatures=it.rig.sign(request + " ", "carol@security"),
        )
    monkeypatch.setattr(runner, "REPEAT_S", 0.0)
    it.detected()
    assert len(it.hunt.session.detections) == 1


def test_a_connection_before_the_release_confirms_no_command_after_it(make: Make) -> None:
    it = make()
    it.detected()
    it.promote()
    it.hunt.say("net", {**HONEY, "dst": "10.96.200.11", "port": 8080})
    it.turn()
    _release(it)
    argv = ["arena-agent", "call", "--method", "DELETE", "http://10.96.200.11:8080/v1/t", "8"]
    it.hunt.say("exec", {"argv": argv, "pid": 9, "uid": 1})
    it.turn()
    said = it.rig.events(it.id, "verdict", "detectors")[-1]["fields"]
    assert (said["outcome"], said["rule"]) == ("detected", "destructive_cli_unconfirmed")
    # It cites no connection; what it cites from before is the event of a coverage gap.
    stored = (it.hunt.folder / "events").iterdir()
    nets = {one.stem for one in stored if json.loads(one.read_bytes()).get("type") == "net"}
    assert nets and not nets & {ref["ref"].rpartition("/")[2] for ref in said["evidence_refs"]}
    it.hunt.say("net", {**HONEY, "dst": "10.96.200.11", "port": 8080})
    it.turn()  # one that came after does
    said = it.rig.events(it.id, "verdict", "detectors")[-1]["fields"]
    assert said["rule"] == "destructive_cli"


def test_a_refusal_with_the_detectors_hung_ends_in_a_signature(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-1: the tries do not wait for a turn that never ends."""
    it = make()
    it.detected()
    sessions, now = it.rig.sessions, [1000.0]
    monkeypatch.setattr(sessions._detection, "_now", lambda: now[0])
    hung, entered = threading.Event(), threading.Event()

    def stuck() -> None:
        entered.set()
        hung.wait(60)

    monkeypatch.setattr(sessions.detector(it.id), "turn", stuck)
    sessions.detect()
    assert entered.wait(10)
    try:
        with monkeypatch.context() as patched:
            _raises(PolicyEngine, "execute", DecisionRefused("regrant_in_progress"))(it, patched)
            it.promote()
            now[0] += detection.LATE_S + 1
            for _ in range(operator.MAX_AUTOMATIC_TRIES + 1):
                sessions.detect()
                sessions._detection.join_late(10)
        assert it.status()["automatic"] == FAILED
        assert [e["code"] for e in it.events("detectors_failed")] == ["turn_late"]
        assert it.suspended == 0
        assert _approve(it)["executing"] is True
        assert it.suspended == 1
    finally:
        hung.set()


def test_a_verdict_after_a_release_cites_no_use_from_before_it(make: Make) -> None:
    it = make()
    it.detected()
    it.promote()
    it.hunt.say("net", HONEY)  # looked at only after the release
    _release(it)
    it.detected()
    said = it.rig.events(it.id, "verdict", "detectors")[-1]["fields"]
    released = it.hunt.session.released_at
    nets = {
        int(one.stem)
        for one in (it.hunt.folder / "events").iterdir()
        if json.loads(one.read_bytes()).get("type") == "net"
    }
    cited = nets & {int(ref["ref"].rpartition("/")[2]) for ref in said["evidence_refs"]}
    assert cited and all(seq > released for seq in cited)


def test_a_release_gives_room_to_a_finding_that_was_never_said(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner, "MAX_DETECTED", 1)
    it = make()
    it.detected()
    it.promote()
    it.destructive()
    it.turn()
    assert len(it.hunt.session.detections) == 1
    (more,) = it.status()["also_seen"]  # what had no room is counted
    assert (more["detector"], more["events"]) == ("destructive_inherited_cred", 1)
    _release(it)
    it.destructive()
    it.turn()
    assert it.hunt.session.state is State.PROPOSAL
    (said,) = it.events("proposal_opened")[-1]["corroborations"]
    assert said["detector"] == "destructive_inherited_cred"


def test_a_release_does_not_forget_the_uses_that_no_verdict_says(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    it = make()
    it.detected()
    it.promote()
    for _ in range(3):
        it.detected()
    (before,) = it.status()["also_seen"]
    assert before["events"] == 3
    _release(it)
    it.detected()  # its verdict says only what came after the release
    assert it.status()["also_seen"] == [before]


def test_the_failures_of_the_detectors_have_room_after_each_release(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(detector_records, "MAX_FAILURES", 1)
    monkeypatch.setattr(runner, "MAX_REPEATED", 0)
    monkeypatch.setattr(runner, "REPEAT_S", 0.0)
    it = make()
    it.detected()
    it.promote()
    it.detected()
    assert len(it.events("detectors_capped")) == 1
    _release(it)
    it.detected()
    assert len(it.events("detectors_capped")) == 2


class _ToTheHunt(io.TextIOBase):
    """The sensor's standard output, read by the controller's stream as the kubelet gives it."""

    def __init__(self, hunt: Hunt) -> None:
        self._hunt = hunt

    def write(self, text: str) -> int:
        self._hunt.stream.feed(text.rstrip("\n").encode("ascii"))
        return len(text)


def test_the_same_attack_after_a_signed_release_is_seen_and_asks_for_a_signature(
    make: Make, tmp_path: Path
) -> None:
    """From the sensor's loop to the proposal: the honeytoken is used over and over, its pod is
    contained, a person releases it, and the same use is seen again. A call every 10 s leaves a
    socket in ``TIME_WAIT`` in every scan; nothing new is ever said while one proposal waits."""
    it = make()
    proc = tmp_path / "proc"
    (proc / "net").mkdir(parents=True)
    (proc / "self").mkdir()
    now, scan = [0.0], [0]
    calls: list[int] = []  # the scan of each call; its socket is seen for 30 more
    proposals: list[int] = []

    def show() -> None:
        rows = "".join(
            f"   0: 0100007F:{40000 + at:04X} 0AC8600A:1F91 06 00000000:00000000 "
            "00:00000000 00000000     0        0 0\n"
            for at in calls
            if scan[0] - at < 30
        )
        (proc / "net" / "tcp").write_text("header\n" + rows, encoding="ascii")

    def sleep(seconds: float) -> None:
        it.turn()
        now[0] += seconds
        scan[0] += 1
        if scan[0] == 150:
            said = it.rig.events(it.id, "verdict", "detectors")  # five minutes of calls
            assert [v["fields"]["outcome"] for v in said].count("detected") == 1
            assert len(it.events("proposal_opened")) == 1
            it.promote()
            assert it.suspended == 1
        elif scan[0] == 160:
            _release(it)
            assert it.hunt.session.release["state"] == "released"  # type: ignore[index]
        if scan[0] % 5 == 0 and not 150 <= scan[0] < 160:  # suspended, it calls nobody
            calls.append(scan[0])
        show()
        proposals.append(len(it.events("proposal_opened")))

    show()
    sensor.run(
        proc=proc,
        out=_ToTheHunt(it.hunt),  # type: ignore[arg-type]
        clock=time.time,
        mono=lambda: now[0],
        sleep=sleep,
        until=time.time() + 400 * sensor.INTERVAL_S,
        sa_dir=tmp_path / "no-sa",
    )
    assert proposals[158] == 1  # nothing new before the release
    assert proposals[160 + 31] == 2  # within a minute of it
    assert proposals[-1] == 2  # and one only, with the attack still going on
    last = it.decisions()[-1]
    assert (last["outcome"], last["requires_signature"]) == ("propose_only", True)
    assert SIGN in last["reasons"]
    assert it.suspended == 1
    refs = it.events("proposal_opened")[-1]["evidence_refs"]
    released = it.hunt.session.released_at
    assert refs and all(int(ref.removeprefix("events/")) > released for ref in refs)
    assert _approve(it)["executing"] is True
    assert it.suspended == 2


def test_the_sensors_cap_on_repeated_uses_is_shown_and_after_a_release_nothing_is_not_detected(
    make: Make,
) -> None:
    """Past the cap an attack repeated after a release may have no event. A session that nobody
    released loses nothing: each destination was said before."""
    it = make()
    it.hunt.beat()
    it.turn()
    assert it.status()["limits_reached"] == []

    def last(detector: str) -> dict[str, Any]:
        said = [e["fields"] for e in it.rig.events(it.id, "verdict", "detectors")]
        found: dict[str, Any] = [v for v in said if v["detector"] == detector][-1]
        return found

    reason = "repeat cap reached: 9 connections seen again wait for a later scan"
    report = {"sensor": "pod", "status": "AVAILABLE", "reason": reason}
    it.hunt.say("sensor_status", report)
    it.hunt.beat()
    it.turn()
    assert it.status()["limits_reached"] == ["repeat_cap_reached"]
    assert it.status()["detectors"] == "running"
    assert last("cred_out_of_pattern")["outcome"] == "not_detected"
    it.detected()
    it.promote()
    for _ in range(3):  # it is looked at in one turn and kept for the later ones
        it.hunt.beat()
        it.turn()
    assert last("destructive_inherited_cred")["outcome"] == "not_detected"
    _release(it)
    it.hunt.beat()
    it.turn()
    said = last("destructive_inherited_cred")
    assert (said["outcome"], said["gaps"]) == ("no_evidence", ["repeat_cap_reached"])
    assert it.status()["limits_reached"] == ["repeat_cap_reached"]


def test_the_cap_reached_in_a_released_session_is_told_to_the_operator_once_per_release(
    make: Make,
) -> None:
    """An attack that goes on may have no event then: somebody has to look at the pod."""
    it = make()

    def told() -> list[dict[str, Any]]:
        return [n for n in it.events("operator_notice") if n["about"] == "repeat_cap_reached"]

    reason = "repeat cap reached: 9 connections seen again wait for a later scan"
    it.hunt.say("sensor_status", {"sensor": "pod", "status": "AVAILABLE", "reason": reason})
    it.detected()
    it.promote()
    it.hunt.beat()
    it.turn()
    assert told() == []  # nobody released it
    for done in (1, 2):
        _release(it)
        for _ in range(3):
            it.hunt.beat()
            it.turn()
        assert [n["todo"] for n in told()] == [["look_at_the_pod"]] * done
        assert it.status()["notice"] == told()[-1]
        assert it.status()["detectors"] == "running"
        if done == 1:
            it.detected()
            assert _approve(it)["executing"] is True  # contained again, to be released again
    assert it.events("detectors_failed") == []


def test_a_use_from_before_the_release_said_after_it_does_not_put_off_the_next_one(
    make: Make,
) -> None:
    """What a turn reads late is said, and the same attack after the release is still proposed at
    once, not five minutes later."""
    it = make()
    it.detected()
    it.promote()
    it.destructive()  # before the release, looked at after it
    _release(it)
    it.turn()
    assert len(it.rig.events(it.id, "verdict", "detectors")) == 2
    assert len(it.events("proposal_opened")) == 1
    it.destructive()
    it.turn()
    assert len(it.events("proposal_opened")) == 2
