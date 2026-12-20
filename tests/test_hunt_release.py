# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What the session keeps of a release (ADR-016 item 9): what has to be undone comes from the
evidence, partial is said with its steps, and nothing undone is still said to be contained."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.release import RELEASE_STEPS, ReleasePlan
from bladerunner.hunt.session import TransitionRejected
from tests.release_bench import PINNED, Contained, done

Keys = dict[str, Path]
NETWORK = frozenset({"isolation", "suspension"})


@pytest.fixture
def bench(tmp_path: Path, approval_keys: Keys) -> Contained:
    return Contained(tmp_path, approval_keys)


def released(bench: Contained) -> ReleasePlan:
    return bench.release(bench.request())


def entry(bench: Contained) -> dict[str, Any]:
    (found,) = [e for e in bench.session.containment if e["decision_id"] == "dc-2"]
    return found


def test_the_plan_comes_from_the_first_pin_of_the_evidence(bench: Contained) -> None:
    """A second action finds our pins in place: what it says of them is what we wrote, not what
    was there before, and so is what somebody put in the object's record."""
    bench.propose("isolate_network", 2)
    bench.authorize()
    bench.finish_action(
        detail="isolated",
        notes=(
            "deployment_pin_present",
            "deployment_prior_paused",
            "hpa_pin_present",
            "hpa_prior_up_min_down_min",
        ),
        signal=None,
    )
    bench.driver.verified()
    bench.driver.continue_hunt()
    assert bench.session.applied == ("dc-2", "dc-3")
    plan = released(bench)
    assert (plan.signal, plan.deployment, plan.hpa) == (
        True,
        "deployment_prior_unpaused",
        "hpa_prior_up_max_down_min",
    )
    (started,) = bench.events("release_started")
    assert started["priors"] == {
        "deployment": "deployment_prior_unpaused",
        "hpa": "hpa_prior_up_max_down_min",
    }
    assert started["signal"] is True


def test_the_first_prior_value_is_kept_whatever_a_later_pin_records(bench: Contained) -> None:
    bench.propose("isolate_network", 2)
    bench.authorize()
    notes = ("deployment_pinned", "deployment_prior_paused")
    bench.finish_action(detail="isolated", notes=notes, signal=None)
    bench.driver.verified()
    bench.driver.continue_hunt()
    assert released(bench).deployment == "deployment_prior_unpaused"


def test_a_prior_value_nobody_recorded_is_none(tmp_path: Path, approval_keys: Keys) -> None:
    notes = ("hpa_pin_present", "hpa_prior_up_max_down_min")
    plan = released(Contained(tmp_path, approval_keys, notes=notes, signal=False))
    assert (plan.signal, plan.deployment, plan.hpa) == (False, None, None)


def test_a_complete_release_leaves_nothing_contained(bench: Contained) -> None:
    plan = released(bench)
    assert bench.session.release == {"release_id": plan.release_id, "state": "started", "steps": []}
    assert entry(bench)["release"] == "started"
    steps = done(*RELEASE_STEPS)
    assert bench.finish(plan, steps, lifted=NETWORK | {"pin"}, detail="containment_released")
    (event,) = bench.events("containment_released")
    assert (event["release_id"], event["steps"], event["known"]) == (plan.release_id, steps, True)
    assert bench.events("release_partial") == []
    assert bench.session.containment == []
    assert (bench.session.applied, bench.session.contained) == ((), None)
    assert bench.session._highest_verified == 0
    last = bench.session.release
    assert last is not None and (last["state"], last["detail"]) == (
        "released",
        "containment_released",
    )
    bench.session.apply(Event.ABORT, actor="alice")
    assert bench.events("containment_active") == []


def test_after_a_release_the_ladder_starts_again(bench: Contained) -> None:
    """Rung 0 again: a new containment is a new one, with its own pod and prior values."""
    plan = released(bench)
    bench.finish(plan, done(*RELEASE_STEPS))
    bench.propose()
    bench.authorize()
    notes = ("deployment_pinned", "deployment_prior_paused")
    bench.finish_action(detail="suspended_and_isolated", notes=notes, signal=False)
    bench.driver.verified()
    bench.driver.continue_hunt()
    again = released(bench)
    assert (again.signal, again.deployment, again.hpa) == (False, "deployment_prior_paused", None)


def test_a_partial_release_says_its_steps_and_nothing_undone_is_still_verified(
    bench: Contained,
) -> None:
    plan = released(bench)
    steps = [
        *done("resume"),
        {"step": "policy", "code": "isolation_policy_release_failed", "done": False},
    ]
    assert bench.finish(plan, steps, lifted={"suspension"}) is False
    (event,) = bench.events("release_partial")
    assert (event["steps"], event["known"]) == (steps, True)
    assert bench.events("containment_released") == []
    found = entry(bench)
    assert (found["status"], found["release"], found["lifted"]) == (
        "release_partial",
        "partial",
        ["suspension"],
    )
    assert bench.session._highest_verified == 0
    last = bench.session.release
    assert last is not None and (last["state"], last["steps"]) == ("partial", steps)


def test_a_partial_release_that_undid_nothing_leaves_the_containment_as_it_was(
    bench: Contained,
) -> None:
    plan = released(bench)
    steps = [{"step": "resume", "code": "release_cont_budget_exhausted", "done": False}]
    assert bench.finish(plan, steps) is False
    found = entry(bench)
    assert (found["status"], found["release"]) == ("verified", "partial")
    assert "lifted" not in found
    assert bench.session._highest_verified == 1


def test_a_release_with_no_answer_may_have_undone_any_of_it(bench: Contained) -> None:
    plan = released(bench)
    assert bench.finish(plan, [], detail="no_answer", known=False) is False
    (event,) = bench.events("release_partial")
    assert (event["known"], event["steps"]) == (False, [])
    found = entry(bench)
    assert (found["status"], found["release"]) == ("release_partial", "unknown")
    assert found["lifted"] == ["isolation", "pin", "suspension"]
    again = released(bench)  # and everything is still to undo
    assert (again.signal, again.deployment) == (True, "deployment_prior_unpaused")


def test_no_unanswered_release_is_complete_whatever_it_says(bench: Contained) -> None:
    plan = released(bench)
    assert bench.finish(plan, done(*RELEASE_STEPS), known=False) is False
    assert bench.events("containment_released") == []


def test_a_later_attempt_has_only_what_is_left(bench: Contained) -> None:
    """A pin released already has no prior value any more: whoever pinned it since is not us."""
    plan = released(bench)
    bench.finish(plan, done("resume", "policy", "label", "deployment"), lifted=NETWORK)
    again = released(bench)
    assert (again.signal, again.deployment, again.hpa) == (
        False,
        None,
        "hpa_prior_up_max_down_min",
    )
    bench.finish(again, done("resume"))
    assert entry(bench)["lifted"] == ["isolation", "suspension"]  # it does not come back


def test_an_abort_during_a_release_writes_that_its_end_is_unknown(bench: Contained) -> None:
    plan = released(bench)
    bench.session.apply(Event.ABORT, actor="alice")
    (active,) = bench.events("containment_active")
    # L-m2: any of it may be undone by now: nothing is still said to be verified.
    rung = active["rungs"][0]
    assert (rung["release"], rung["status"]) == ("unknown", "release_partial")
    (cut,) = bench.events("release_partial")
    assert (cut["release_id"], cut["known"], cut["detail"], cut["steps"]) == (
        plan.release_id,
        False,
        "session_closed",
        [],
    )
    with pytest.raises(TransitionRejected):
        bench.finish(plan, done(*RELEASE_STEPS))
    with pytest.raises(TransitionRejected):
        bench.session.engine_release_checked(
            bench.driver.binding, plan.release_id, actor="engine", says={}
        )


def test_only_the_release_that_runs_is_ended(bench: Contained) -> None:
    plan = released(bench)
    other = ReleasePlan("dc-9", plan.target, plan.principals, True, None, None)
    with pytest.raises(TransitionRejected):
        bench.finish(other, done(*RELEASE_STEPS))
    bench.finish(plan, done("resume"))
    with pytest.raises(TransitionRejected):
        bench.finish(plan, done(*RELEASE_STEPS))
    assert bench.session.applied == ("dc-2",)


@pytest.mark.parametrize(
    "steps",
    [
        [{"step": "open", "code": "x", "done": True}],
        [{"step": "resume", "code": "Not a code", "done": True}],
        [{"step": "resume", "code": "x", "done": 1}],
        [{"step": "resume", "code": "x"}],
        list(reversed(done("resume", "policy"))),
        done("resume") * 2,
    ],
)
def test_malformed_steps_are_refused(bench: Contained, steps: list[dict[str, object]]) -> None:
    plan = released(bench)
    with pytest.raises(ValueError, match="step"):
        bench.finish(plan, steps)
    with pytest.raises(ValueError, match="part"):
        bench.finish(plan, [], lifted={"network"})
    with pytest.raises(ValueError, match="codes"):
        bench.finish(plan, [], detail="Not a code")
    with pytest.raises(ValueError, match="codes"):
        bench.finish(plan, [], notes=["Not a code"])


def test_what_is_seen_after_a_release_is_written_and_said(bench: Contained) -> None:
    plan = released(bench)
    says = {"resume": "seen", "stopper": None}

    def check(release_id: str) -> None:
        bench.session.engine_release_checked(
            bench.driver.binding, release_id, actor="engine", says=says
        )

    with pytest.raises(TransitionRejected):
        check(plan.release_id)  # it has not ended
    bench.finish(plan, done(*RELEASE_STEPS))
    with pytest.raises(TransitionRejected):
        check("dc-9")
    check(plan.release_id)
    (event,) = bench.events("release_rechecked")
    assert event == {**says, "actor": "engine", "release_id": plan.release_id}
    last = bench.session.release
    assert last is not None and last["seen"] == says


def test_a_release_is_refused_while_an_action_is_in_course(bench: Contained) -> None:
    from bladerunner.hunt.release import ReleaseRejected

    bench.propose("isolate_network", 2)
    bench.authorize()
    for _ in range(2):  # containing, then verifying
        with pytest.raises(ReleaseRejected, match="^not_releasable$"):
            released(bench)
        if bench.session.state is State.CONTAINING:
            bench.finish_action(detail="isolated", notes=(), signal=None)
    assert bench.session.state is State.VERIFYING


def test_a_ttl_during_a_release_writes_that_its_end_is_unknown(bench: Contained) -> None:
    released(bench)
    bench.clock.advance(timedelta(days=1))
    assert bench.session.state is State.CLOSED
    (cut,) = bench.events("release_partial")
    assert (cut["known"], cut["detail"]) == (False, "session_closed")
    (active,) = bench.events("containment_active")
    assert active["rungs"][0]["status"] == "release_partial"
    assert bench.events("containment_released") == []


def test_a_close_with_no_release_in_course_writes_no_end_of_one(bench: Contained) -> None:
    bench.session.apply(Event.ABORT, actor="alice")
    assert bench.events("release_partial") == []
    (active,) = bench.events("containment_active")
    assert active["rungs"][0]["status"] == "verified"


LOST = {"ok": False, "detail": "partial_remote_unanswered", "notes": ()}


def test_a_suspension_with_no_answer_may_have_pinned(tmp_path: Path, approval_keys: Keys) -> None:
    plan = released(Contained(tmp_path, approval_keys, **LOST))  # type: ignore[arg-type]
    assert (plan.deployment, plan.hpa, plan.uncertain) == (None, None, ("deployment", "hpa"))


@pytest.mark.parametrize(
    ("notes", "uncertain"),
    [
        (PINNED, ()),
        (("deployment_pinned", "deployment_prior_unpaused"), ("hpa",)),
        (("deployment_pin_failed", "hpa_pin_refused"), ("deployment",)),  # its answer was lost
        (("deployment_pin_present", "hpa_pin_not_applicable"), ("deployment",)),
        (("deployment_pin_reverted", "hpa_pin_unreadable"), ("hpa",)),
    ],
)
def test_a_pin_is_uncertain_unless_its_answer_says_what_it_did(
    tmp_path: Path, approval_keys: Keys, notes: tuple[str, ...], uncertain: tuple[str, ...]
) -> None:
    bench = Contained(tmp_path, approval_keys, notes=notes)
    assert released(bench).uncertain == uncertain
    (started,) = bench.events("release_started")
    assert started["uncertain"] == list(uncertain)


def test_an_isolation_pins_nothing(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Contained(tmp_path, approval_keys, contained=False)
    bench.propose("isolate_network", 2)
    bench.authorize()
    bench.finish_action(detail="isolated", notes=(), signal=None)
    bench.driver.verified()
    bench.driver.continue_hunt()
    assert released(bench).uncertain == ()


@pytest.mark.parametrize(
    "hpa",
    [
        "hpa_prior_up_disabled_down_disabled",
        "hpa_prior_up_disabled_down_max",
        "hpa_prior_up_min_down_disabled",
    ],
)
def test_a_held_object_is_no_prior_value_after_a_pin_nobody_answered_for(
    tmp_path: Path, approval_keys: Keys, hpa: str
) -> None:
    """The pins were applied and their answer lost; the records were deleted and a second
    suspension pinned again: "paused before" is our own pause."""
    bench = Contained(tmp_path, approval_keys, **LOST)  # type: ignore[arg-type]
    bench.propose()
    bench.authorize()
    notes = (
        "deployment_pinned",
        "deployment_prior_paused",
        "hpa_pinned",
        hpa,
    )
    bench.finish_action(detail="suspended_and_isolated", notes=notes, signal=True)
    bench.driver.verified()
    bench.driver.continue_hunt()
    plan = released(bench)
    assert (plan.deployment, plan.hpa, plan.uncertain) == (None, None, ("deployment", "hpa"))


def test_a_later_pin_that_found_it_free_settles_the_doubt(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Contained(tmp_path, approval_keys, **LOST)  # type: ignore[arg-type]
    bench.propose()
    bench.authorize()
    bench.finish_action(detail="suspended_and_isolated", notes=PINNED, signal=True)
    bench.driver.verified()
    bench.driver.continue_hunt()
    plan = released(bench)
    assert (plan.deployment, plan.uncertain) == ("deployment_prior_unpaused", ())


def test_a_pin_that_was_released_is_not_uncertain_any_more(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Contained(tmp_path, approval_keys, **LOST)  # type: ignore[arg-type]
    steps = [*done("resume", "policy", "label", "deployment")]
    steps.append({"step": "hpa", "code": "hpa_release_prior_unknown", "done": False})
    bench.finish(released(bench), steps, lifted={"isolation", "suspension", "pin"})
    assert released(bench).uncertain == ("hpa",)


def test_the_prior_values_outlive_an_answer_that_is_not_whole(bench: Contained) -> None:
    """M-4: it says the pins were released, but nothing it says is known."""
    bench.finish(released(bench), done(*RELEASE_STEPS), known=False)
    plan = released(bench)
    assert (plan.signal, plan.deployment, plan.hpa) == (
        True,
        "deployment_prior_unpaused",
        "hpa_prior_up_max_down_min",
    )


def test_a_scale_that_changed_during_the_containment_is_said(
    tmp_path: Path, approval_keys: Keys
) -> None:
    pinned = (*PINNED, "deployment_replicas_2", "hpa_bounds_2_5")
    bench = Contained(tmp_path, approval_keys, notes=pinned)
    plan = released(bench)
    found = ("deployment_replicas_50", "hpa_bounds_2_5")
    bench.finish(plan, done(*RELEASE_STEPS), detail="containment_released", notes=found)
    (written,) = bench.events("containment_released")
    assert written["notes"] == [*found, "deployment_replicas_changed"]
    (started,) = bench.events("release_started")
    assert started["scales"] == {"deployment": "deployment_replicas_2", "hpa": "hpa_bounds_2_5"}


SCALED = (*PINNED, "deployment_replicas_2", "hpa_bounds_2_5")


@pytest.mark.parametrize("scales", [PINNED, SCALED])
def test_a_scale_nobody_read_is_not_said_to_have_changed(
    tmp_path: Path, approval_keys: Keys, scales: tuple[str, ...]
) -> None:
    """N-1: a release that stopped at the resume read no pin, and one with no HPA has no bounds."""
    bench = Contained(tmp_path, approval_keys, notes=scales)
    cut = [{"step": "resume", "code": "resume_not_done", "done": False}]
    bench.finish(released(bench), cut, detail="partial_release_not_complete")
    assert bench.events("release_partial")[-1]["notes"] == []
    found = ("deployment_replicas_2",)
    bench.finish(released(bench), done(*RELEASE_STEPS), detail="containment_released", notes=found)
    assert bench.events("containment_released")[-1]["notes"] == [*found]


def test_an_answer_that_is_not_whole_says_no_change_of_scale(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Contained(tmp_path, approval_keys, notes=SCALED)
    found = ("deployment_replicas_50", "hpa_bounds_9_99")
    bench.finish(released(bench), done(*RELEASE_STEPS), known=False, notes=found)
    assert bench.events("release_partial")[-1]["notes"] == [*found]
