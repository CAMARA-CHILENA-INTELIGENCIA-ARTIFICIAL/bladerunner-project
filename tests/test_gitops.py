# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The Flux annotation that holds the pins (ADR-016 item 8), in every layer: the granter declares it
before any action, the actuator writes it in the pin's own patch, the session keeps that it was
ours, the release removes it before the pins, and the engine looks again later."""

from __future__ import annotations

import dataclasses
import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.k8s import pins
from bladerunner.k8s.actuator import MAX_NOTES, _pins
from bladerunner.k8s.client import ApiError, KubeError
from bladerunner.k8s.contain import ScopedCluster
from bladerunner.k8s.contain_scope import resolve_scope
from bladerunner.policy import release as vocabulary
from bladerunner.policy.capability import OrderRelease
from bladerunner.policy.checker import Answer, ContainmentCheck
from bladerunner.policy.loader import PolicyError, load_policy
from bladerunner.policy.remote import REMOTE_UNANSWERED, read_grant_answer
from bladerunner.policy.watch import Cited, Watch
from tests import test_k8s_granter_contain as chain
from tests.release_bench import PINNED, Contained, done
from tests.test_hunt_release import released as start_release
from tests.test_k8s_contain import DEPLOY, DEPLOY_PATH, FULL, HPA, HPA_PATH, SESSION
from tests.test_k8s_release import PRIORS, Cluster
from tests.test_k8s_release import released as run_release
from tests.test_k8s_rung_pins import (
    KEY,
    _apply,
    _obj,
    _patches,
    _spy,
    _uid_test,
    suspend_order,
)
from tests.test_k8s_rung_pins import _cluster as _scoped
from tests.test_policy_containment_engine import READING, STOPPED, rig_at_rung_1
from tests.test_policy_loader import policy_dir  # noqa: F401 - the fixture

FLUX = "kustomize.toolkit.fluxcd.io"
RECONCILE = f"{FLUX}/reconcile"
PATH = "/metadata/annotations/kustomize.toolkit.fluxcd.io~1reconcile"
LABELS = {f"{FLUX}/name": "app", f"{FLUX}/namespace": "flux-system"}
OBJECTS = {"deployment": DEPLOY_PATH, "hpa": HPA_PATH}
PIN = {"deployment": pins.pin_deployment, "hpa": pins.pin_hpa}
BOTH = ("deployment", "hpa")
HELD = ("deployment_gitops_held", "hpa_gitops_held")
Keys = dict[str, Path]


def _labelled(spy: Any, name: str, labels: object = LABELS) -> None:
    _obj(spy, OBJECTS[name])["metadata"]["labels"] = labels


def _annotations(spy: Any, name: str) -> dict[str, Any]:
    return dict(_obj(spy, OBJECTS[name])["metadata"].get("annotations") or {})


def _annotate(spy: Any, name: str, value: str) -> None:
    _obj(spy, OBJECTS[name])["metadata"].setdefault("annotations", {})[RECONCILE] = value


def _cluster(spy: Any, declared: tuple[str, ...] = BOTH) -> ScopedCluster:
    """With the grant's word, before the action, that Flux manages ``declared``."""
    return _scoped(spy, gitops=declared)


# --- the pin ----------------------------------------------------------------------------------


@pytest.mark.parametrize("name", BOTH)
@pytest.mark.parametrize("annotated", [False, True])
def test_the_annotation_goes_in_the_same_patch_as_the_pin(name: str, annotated: bool) -> None:
    spy = _spy()
    _labelled(spy, name)
    if annotated:
        _obj(spy, OBJECTS[name])["metadata"]["annotations"] = {"team": "a"}
    result = PIN[name](_cluster(spy), SESSION)
    assert (result.pinned, result.gitops) == (True, f"{name}_gitops_held")
    (ops,) = _patches(spy, OBJECTS[name])
    assert ops[0] == _uid_test({"deployment": DEPLOY, "hpa": HPA}[name].uid)
    found = _annotations(spy, name)
    assert (found[RECONCILE], KEY in found) == ("disabled", True)
    assert found.get("team") == ("a" if annotated else None)


@pytest.mark.parametrize("name", BOTH)
@pytest.mark.parametrize(
    "labels",
    [None, {}, *({key: value} for key, value in LABELS.items()), {**LABELS, f"{FLUX}/name": ""},
     {"helm.toolkit.fluxcd.io/name": "a", "helm.toolkit.fluxcd.io/namespace": "b"},
     {"argocd.argoproj.io/instance": "a"}],
)  # fmt: skip
def test_gitops_annotation_only_on_flux_managed_objects(name: str, labels: object) -> None:
    spy = _spy()
    _labelled(spy, name, labels)
    result = PIN[name](_cluster(spy, ()), SESSION)
    assert (result.pinned, result.gitops) == (True, None)
    assert RECONCILE not in _annotations(spy, name)


@pytest.mark.parametrize("name", BOTH)
@pytest.mark.parametrize(
    ("value", "code"), [("disabled", "gitops_already_held"), ("enabled", "gitops_not_held")]
)
def test_an_annotation_that_was_there_is_kept(name: str, value: str, code: str) -> None:
    """Also one that does not stop Flux: it is not ours to change, and the record says so."""
    spy = _spy()
    _labelled(spy, name)
    _annotate(spy, name, value)
    result = PIN[name](_cluster(spy), SESSION)
    assert (result.pinned, result.gitops) == (True, f"{name}_{code}")
    assert _annotations(spy, name)[RECONCILE] == value


@pytest.mark.parametrize("name", BOTH)
def test_an_object_the_grant_did_not_declare_is_pinned_and_not_frozen(name: str) -> None:
    """Its labels came after the grant, which said there was no sign of Flux: nobody was told that
    the action freezes it, so it is not frozen, and the record says that Flux may undo the pin."""
    spy = _spy()
    _labelled(spy, name)
    result = PIN[name](_cluster(spy, ()), SESSION)
    assert (result.pinned, result.gitops) == (True, f"{name}_gitops_not_held")
    assert RECONCILE not in _annotations(spy, name)


@pytest.mark.parametrize("name", BOTH)
def test_an_object_that_lost_its_labels_after_the_grant_says_it_is_not_held(name: str) -> None:
    """G-m7: the grant said that the action would hold it, and it does not."""
    spy = _spy()
    result = PIN[name](_cluster(spy), SESSION)
    assert (result.pinned, result.gitops) == (True, f"{name}_gitops_not_held")
    assert RECONCILE not in _annotations(spy, name)


@pytest.mark.parametrize("name", BOTH)
@pytest.mark.parametrize("declared", [(), BOTH])
def test_one_beside_the_record_of_another_session_is_not_called_the_owners(
    name: str, declared: tuple[str, ...]
) -> None:
    """G-m6: a session that closed with no release left its pin and its annotation."""
    spy = _spy()
    _labelled(spy, name)
    _annotate(spy, name, "disabled")
    _obj(spy, OBJECTS[name])["metadata"]["annotations"]["bladerunner.io/pin-hs-other"] = "{}"
    result = PIN[name](_cluster(spy, declared), SESSION)
    assert (result.pinned, result.gitops) == (True, f"{name}_gitops_held_by_another_session")
    assert _annotations(spy, name)[RECONCILE] == "disabled"


def test_the_most_a_suspend_can_say_leaves_room_under_the_limit() -> None:
    """An answer over the limit would be lost after its writes: the pins here, with Flux on both
    objects, a scale and a pin not confirmed, and the rest of the action at its longest."""
    spy = _spy()
    for name in BOTH:
        _labelled(spy, name)
    _obj(spy, HPA_PATH)["spec"].update(minReplicas=1, maxReplicas=3)
    real = spy.patch

    def forgetful(path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
        answer = json.loads(json.dumps(real(path, ops)))
        if path in OBJECTS.values():
            answer["metadata"]["annotations"].pop(KEY, None)
        return answer

    spy.patch = forgetful  # type: ignore[method-assign]
    order = suspend_order(gitops=BOTH)
    cluster = ScopedCluster(spy, order, lambda _write: None, lambda: None, lambda _exc: None)
    notes = _pins(order, cluster)
    assert len(notes) == len(set(notes)) == 10, notes
    isolation, stop = 5, 3
    assert len(notes) + isolation + stop < MAX_NOTES


@pytest.mark.parametrize("annotations", [None, {"team": "a"}])
def test_an_annotation_written_between_the_read_and_the_patch_is_not_overwritten(
    annotations: dict[str, str] | None,
) -> None:
    spy = _spy()
    _labelled(spy, "deployment")
    if annotations:
        _obj(spy, DEPLOY_PATH)["metadata"]["annotations"] = annotations
    real, raced = spy.patch, []

    def patch(path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
        if not raced:
            raced.append(path)
            _annotate(spy, "deployment", "enabled")
        return real(path, ops)

    spy.patch = patch  # type: ignore[method-assign]
    result = pins.pin_deployment(_cluster(spy), SESSION)
    assert (result.pinned, result.gitops) == (True, "deployment_gitops_not_held")
    assert _annotations(spy, "deployment")[RECONCILE] == "enabled"


# --- the release of the annotation ------------------------------------------------------------


def _flux_cluster(value: str | None = "disabled") -> Cluster:
    spy = Cluster()
    for name in BOTH:
        spy.metadata(OBJECTS[name])["labels"] = dict(LABELS)
        if value is not None:
            spy.metadata(OBJECTS[name]).setdefault("annotations", {})[RECONCILE] = value
    return spy


def test_the_release_removes_it_from_both_objects_before_any_pin() -> None:
    spy = _flux_cluster()
    outcome = run_release(spy, OrderRelease(True, *PRIORS, gitops=BOTH))
    assert outcome.ok, outcome
    assert "gitops_released" in outcome.notes
    assert "gitops_fields_may_stay_owned" in outcome.notes
    ours = [(path, ops) for method, path, ops in spy.calls if method == "PATCH"]
    ours = [(path, ops) for path, ops in ours if path in OBJECTS.values()]
    assert [path for path, _ in ours] == [DEPLOY_PATH, HPA_PATH, DEPLOY_PATH, HPA_PATH]
    removal = [
        {"op": "test", "path": PATH, "value": "disabled"},
        {"op": "remove", "path": PATH},
    ]
    assert [ops[1:] for _, ops in ours[:2]] == [removal, removal]
    for name in BOTH:
        assert RECONCILE not in spy.metadata(OBJECTS[name]).get("annotations", {})


def test_one_that_was_not_ours_stays_and_the_release_is_complete() -> None:
    spy = _flux_cluster()
    outcome = run_release(spy, OrderRelease(True, *PRIORS))
    assert outcome.ok and "gitops_not_needed" in outcome.notes
    assert "gitops_fields_may_stay_owned" not in outcome.notes
    assert all(spy.metadata(p)["annotations"][RECONCILE] == "disabled" for p in OBJECTS.values())


@pytest.mark.parametrize(
    ("value", "code"), [("enabled", "gitops_changed"), (None, "gitops_absent")]
)
def test_one_that_somebody_changed_or_removed_is_left(value: str | None, code: str) -> None:
    spy = _flux_cluster(value)
    outcome = run_release(spy, OrderRelease(True, *PRIORS, gitops=BOTH))
    assert outcome.ok and code in outcome.notes
    for path in OBJECTS.values():
        assert spy.metadata(path).get("annotations", {}).get(RECONCILE) == value


DECLARED = dataclasses.replace(FULL, gitops=BOTH)


def test_a_doubt_does_not_hold_an_object_the_grant_did_not_declare() -> None:
    """N-3: no suspension of the session could have written there: it is the owner's."""
    spy = _flux_cluster()
    what = OrderRelease(True, *PRIORS, gitops_uncertain=BOTH)
    declared = dataclasses.replace(FULL, gitops=("deployment",))
    outcome = run_release(spy, what, scope=declared)
    assert "deployment_gitops_release_prior_unknown" in outcome.notes
    assert not any(note.startswith("hpa_gitops") for note in outcome.notes)
    outcome = run_release(_flux_cluster(), what, scope=FULL)
    assert outcome.ok and "gitops_not_needed" in outcome.notes, outcome


@pytest.mark.parametrize("labels", [LABELS, {f"{FLUX}/name": "app"}, {}])
@pytest.mark.parametrize("pins_undone", [False, True])
@pytest.mark.parametrize(
    "what",
    [
        OrderRelease(True, uncertain=BOTH, gitops_uncertain=BOTH),
        OrderRelease(True, *PRIORS, gitops_uncertain=BOTH),  # a later suspension knew the pins
    ],
)
def test_one_that_may_be_ours_is_not_guessed_and_the_pins_wait(
    labels: dict[str, str], pins_undone: bool, what: OrderRelease
) -> None:
    """The pin's answer was lost: the annotation may be its owner's, or ours. The labels are a
    hint to write it, never a reason to say that it is not ours (G-I1)."""
    spy = _flux_cluster()
    for path in OBJECTS.values():
        spy.metadata(path)["labels"] = dict(labels)
    if pins_undone:
        spy.spec(DEPLOY_PATH)["paused"] = False
        spy.spec(HPA_PATH).pop("behavior")
        for path in OBJECTS.values():
            spy.metadata(path)["annotations"].pop(KEY)
    outcome = run_release(spy, what, scope=DECLARED)
    assert (outcome.ok, outcome.detail) == (False, "partial_release_not_complete")
    assert "gitops_release_prior_unknown" in outcome.notes
    assert "deployment_gitops_release_prior_unknown" in outcome.notes
    assert not any(note.startswith("deployment_release") for note in outcome.notes)
    assert spy.metadata(DEPLOY_PATH)["annotations"][RECONCILE] == "disabled"


@pytest.mark.parametrize(
    ("error", "code"),
    [(ApiError(403, "PATCH"), "gitops_release_failed"), (KubeError("lost"), "gitops_release_unverified")],
)  # fmt: skip
def test_an_annotation_that_stays_stops_the_release_before_the_pins(
    error: Exception, code: str
) -> None:
    spy = _flux_cluster()
    spy.queued = {HPA_PATH: [error, error]}
    outcome = run_release(spy, OrderRelease(True, *PRIORS, gitops=BOTH))
    assert not outcome.ok and {code, f"hpa_{code}"} <= set(outcome.notes), outcome
    assert spy.spec(DEPLOY_PATH)["paused"] is True
    spy.queued = {}
    again = run_release(spy, OrderRelease(False, *PRIORS, gitops=BOTH))
    assert again.ok, again


def test_the_step_is_between_the_label_and_the_pins() -> None:
    assert vocabulary.STEPS == ("resume", "policy", "label", "gitops", "deployment", "hpa")
    for code, found in vocabulary.CODES.items():
        if found.step == "gitops":
            assert found.lifts == frozenset(), code


@pytest.mark.parametrize("gitops", [["hpa"], ("hpa", "deployment"), ("pod",), ("hpa", "hpa")])
def test_a_malformed_list_of_annotated_objects_is_refused(gitops: Any) -> None:
    with pytest.raises(ValueError, match="malformed release"):
        OrderRelease(True, gitops=gitops)


# --- what the session keeps -------------------------------------------------------------------


@pytest.mark.parametrize(("hpa", "code"), [("enabled", "gitops_changed"), (None, "gitops_absent")])
def test_what_is_left_on_one_object_is_said_beside_the_other(hpa: str | None, code: str) -> None:
    spy = _flux_cluster()
    annotations = spy.metadata(HPA_PATH)["annotations"]
    if hpa is None:
        del annotations[RECONCILE]
    else:
        annotations[RECONCILE] = hpa
    outcome = run_release(spy, OrderRelease(True, *PRIORS, gitops=BOTH))
    assert outcome.ok and {"gitops_released", f"hpa_{code}"} <= set(outcome.notes), outcome
    assert not any(note.startswith("deployment_gitops") for note in outcome.notes)


CITED = Cited("dc-1", 1, "suspend", "uid")
SECOND = ("deployment_pinned", "hpa_pinned", "deployment_prior_unpaused", "hpa_prior_no_behavior")


@pytest.mark.parametrize(
    ("second", "ours", "doubt"),
    [
        ((*SECOND, "deployment_gitops_already_held", "hpa_gitops_already_held"), (), BOTH),
        (SECOND, (), BOTH),  # the labels were taken away: nothing is said of the annotation
        ((*SECOND, *HELD), BOTH, ()),  # there was none before this one: it is ours
        ((*SECOND, HELD[0], "hpa_gitops_already_held"), ("deployment",), ("hpa",)),
    ],
)
def test_a_doubt_of_whose_it_is_outlives_a_second_suspension(
    second: tuple[str, ...],
    ours: tuple[str, ...],
    doubt: tuple[str, ...],
    tmp_path: Path,
    approval_keys: Keys,
) -> None:
    """G-I1: the first one's answer was lost; the second finds an annotation and knows the pins."""
    bench = Contained(tmp_path, approval_keys, ok=False, detail=REMOTE_UNANSWERED, notes=())
    bench.propose()
    bench.authorize()
    bench.finish_action(detail="suspended_and_isolated", notes=second, signal=True)
    bench.driver.verified()
    bench.driver.continue_hunt()
    plan = start_release(bench)
    assert (plan.uncertain, plan.gitops, plan.gitops_uncertain) == ((), ours, doubt)
    (started,) = bench.events("release_started")
    assert started["gitops_uncertain"] == list(doubt)
    bench.finish(plan, done("resume", "policy", "label", "gitops"), lifted={"isolation"})
    assert start_release(bench).gitops_uncertain == ()


def test_the_session_keeps_which_annotations_are_ours(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Contained(tmp_path, approval_keys, notes=(*PINNED, HELD[0], "hpa_gitops_already_held"))
    plan = start_release(bench)
    assert plan.gitops == ("deployment",)
    (started,) = bench.events("release_started")
    assert started["gitops"] == ["deployment"]
    bench.finish(plan, done("resume", "policy", "label", "gitops"), lifted={"isolation"})
    assert start_release(bench).gitops == ()


def test_an_answer_that_is_not_whole_keeps_them(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Contained(tmp_path, approval_keys, notes=(*PINNED, *HELD))
    steps = done("resume", "policy", "label", "gitops")
    bench.finish(start_release(bench), steps, known=False)
    assert start_release(bench).gitops == BOTH


# --- declared before any action ---------------------------------------------------------------


def _flux_chain(flux: tuple[str, ...]) -> dict[str, Any]:
    answers: dict[str, Any] = chain._chain()
    objects = {
        "deployment": answers[chain.DEPLOY_PATH],
        "hpa": answers[chain.HPAS]["items"][0],
    }
    for name in flux:
        objects[name]["metadata"]["labels"] = dict(LABELS)
    return answers


@pytest.mark.parametrize("flux", [(), ("deployment",), BOTH])
def test_the_grant_says_which_objects_an_action_would_hold(flux: tuple[str, ...]) -> None:
    """Before any action. Without the labels there is no sign of Flux: never "not managed"."""
    api = chain.SpyClient(_flux_chain(flux))
    scope = resolve_scope(api, "agents", chain.POD_NAME, chain.UID)
    answer = scope.answer(chain.SESSION)
    said = {name: "gitops_object_held" if name in flux else "no_sign_of_flux" for name in BOTH}
    assert answer["gitops"] == said
    assert dataclasses.replace(scope, gitops=()) == scope  # no part of what a regrant compares
    read = read_grant_answer({"ok": True, "detail": "granted", "scope": answer})
    assert read[2] == answer


def test_an_owner_that_is_not_there_is_not_said_anything_of() -> None:
    assert chain.ContainScope(pod=chain.FULL.pod).answer(chain.SESSION)["gitops"] == {}


def test_a_regrant_reads_the_labels_again() -> None:
    spy = chain.SpyClient({**chain._both(), **_flux_chain(BOTH)})
    outcome = chain._granter(spy).perform(chain._envelope("regrant"))
    assert outcome.ok and outcome.scope is not None, outcome
    assert outcome.scope["gitops"] == dict.fromkeys(BOTH, "gitops_object_held")


@pytest.mark.parametrize(
    "value",
    [None, "hpa", {}, {"deployment": "no_sign_of_flux"}, {"deployment": "x", "hpa": "x"},
     {"deployment": "no_sign_of_flux", "hpa": "no_sign_of_flux", "pod": "no_sign_of_flux"}],
)  # fmt: skip
def test_a_grant_that_says_it_in_another_shape_is_malformed(value: object) -> None:
    answer = {**chain.FULL.answer(SESSION), "gitops": value}
    with pytest.raises(ValueError, match="scope"):
        read_grant_answer({"ok": True, "detail": "granted", "scope": answer})


# --- looked at again --------------------------------------------------------------------------


def _pinned_check(deployment: str = "pinned", hpa: str = "pinned") -> ContainmentCheck:
    reading = dataclasses.replace(READING, deployment_pin=deployment, hpa_pin=hpa)
    return ContainmentCheck(Answer("held", "isolation_policy_in_place"), None, reading)


def _look(rig: Any, check: ContainmentCheck, after_s: float = 0.0) -> list[dict[str, Any]]:
    rig.clock.advance(timedelta(seconds=after_s))
    rig.checker.now = check
    rig.engine.recheck()
    return [e for e in rig.recorder.of_type("containment_rechecked") if "gitops" in e]


def test_the_pins_of_an_object_flux_manages_are_said_to_hold_once_its_interval_passed() -> None:
    rig = rig_at_rung_1(notes=("deployment_pinned", "hpa_pinned", *HELD, *STOPPED))
    assert _look(rig, _pinned_check(), 60) == []
    (said,) = _look(rig, _pinned_check(), 61)
    assert said["gitops"] == {
        "after_s": 121,
        "held": ["deployment", "hpa"],
        "not_held": [],
        "unverified": [],
    }
    assert len(_look(rig, _pinned_check(), 300)) == 1  # once


def test_one_held_by_another_session_is_looked_at_again_too() -> None:
    notes = ("deployment_pinned", "deployment_gitops_held_by_another_session", *STOPPED)
    assert len(_look(rig_at_rung_1(notes=notes), _pinned_check(), 121)) == 1


def test_a_pin_that_flux_reverted_is_said_not_to_hold() -> None:
    rig = rig_at_rung_1(notes=("deployment_pinned", "hpa_pinned", *HELD, *STOPPED))
    (said,) = _look(rig, _pinned_check(hpa="open"), 121)
    assert (said["gitops"]["held"], said["gitops"]["not_held"]) == (["deployment"], ["hpa"])
    assert [e["object"] for e in rig.recorder.of_type("containment_lost")] == ["hpa"]


def test_a_look_that_reads_nothing_says_so() -> None:
    rig = rig_at_rung_1(notes=("deployment_pinned", HELD[0], *STOPPED))
    blind = ContainmentCheck(Answer("unverified", "api_unreachable"))
    (said,) = _look(rig, blind, 121)
    assert said["gitops"] == {
        "after_s": 121, "held": [], "not_held": [], "unverified": ["deployment"]
    }  # fmt: skip
    assert len(_look(rig, _pinned_check(), 15)) == 1  # once


def test_one_pin_that_cannot_be_read_does_not_silence_the_other() -> None:
    rig = rig_at_rung_1(notes=("deployment_pinned", "hpa_pinned", *HELD, *STOPPED))
    (said,) = _look(rig, _pinned_check("open", "unread"), 121)
    assert (said["gitops"]["not_held"], said["gitops"]["unverified"]) == (["deployment"], ["hpa"])


@pytest.mark.parametrize(("tried", "left"), [(False, True), (True, False)])
def test_a_release_cut_before_the_annotation_leaves_the_look_for_later(
    tried: bool, left: bool
) -> None:
    check = _pinned_check()
    watch = Watch(CITED, check, ("deployment_pinned", HELD[0]), True, 0.0)
    watch.released(frozenset(), (), gitops=tried)
    assert (watch.flux(check, 121.0, timedelta(seconds=120)) is not None) is left


def test_without_a_sign_of_flux_nothing_is_said_again() -> None:
    rig = rig_at_rung_1(notes=("deployment_pinned", "hpa_pinned", *STOPPED))
    assert _look(rig, _pinned_check(), 300) == []


def test_the_policy_says_how_long_to_wait(policy_dir: Path) -> None:  # noqa: F811
    assert load_policy(policy_dir).gitops_reverify == timedelta(seconds=120)
    path = policy_dir / "policy.json"
    found = json.loads(path.read_text(encoding="utf-8"))
    for value in (0, 29, 3601, "120", None, True):
        path.write_text(json.dumps({**found, "gitops_reverify_s": value}), encoding="utf-8")
        with pytest.raises(PolicyError):
            load_policy(policy_dir)


def test_the_patch_double_applies_the_removal_as_the_api_does() -> None:
    doc = {"metadata": {"annotations": {RECONCILE: "disabled", "x": "y"}}}
    ops: list[dict[str, object]] = [{"op": "remove", "path": PATH}]
    assert _apply(doc, ops) == {"metadata": {"annotations": {"x": "y"}}}
