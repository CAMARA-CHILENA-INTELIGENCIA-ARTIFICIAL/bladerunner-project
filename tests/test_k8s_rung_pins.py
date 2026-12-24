# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The pins of rung 1 and their release (ADR-013 items 1 and 5, ADR-015 item 6 as amended on
2026-12-14, ADR-016 items 5 and 9).

Each pin records its prior value on the object, in the same JSON patch, with a test of that
value, and returns it so the engine keeps it in the session's evidence. A release takes the prior
value from its caller, never from the record: one that disagrees is only declared. A pin is said to
be in place only while the object holds the pinned value, and a release is said done only once the
object holds the prior one. No verb raises for what the API answers: each returns a code."""

from __future__ import annotations

import copy
import dataclasses
import json
import re
from collections.abc import Mapping
from typing import Any

import pytest

from bladerunner.k8s import pins
from bladerunner.k8s.client import Conflict, Forbidden, KubeError, NotFound, Unprocessable
from bladerunner.k8s.contain import ScopedCluster
from bladerunner.policy.capability import (
    DEFAULT_ORDER_TTL_S,
    KIND_ACT,
    NARROW,
    Order,
    OrderIsolation,
    new_order,
)
from tests.k8s_fakes import ContainSpy
from tests.test_k8s_contain import (
    DEPLOY,
    DEPLOY_PATH,
    FULL,
    HPA,
    HPA_PATH,
    NOW,
    POD,
    POD_PATH,
    RS_PATH,
    SESSION,
    _objects,
)

KEY = f"bladerunner.io/pin-{SESSION}"
KEY_PATH = f"/metadata/annotations/bladerunner.io~1pin-{SESSION}"
MAX = {"scaleDown": "Max", "scaleUp": "Max"}
BOTH_DISABLED = {"scaleDown": "Disabled", "scaleUp": "Disabled"}
DEEP = "[" * 5000 + "]" * 5000  # json.loads recurses once per level


# --- a spy that applies JSON patches as the API server does (evanphx/json-patch) --------------


def _walk(doc: Any, pointer: str) -> tuple[Any, str]:
    parts = [p.replace("~1", "/").replace("~0", "~") for p in pointer.split("/")[1:]]
    for part in parts[:-1]:
        if type(doc) is not dict or part not in doc:
            raise KeyError(pointer)
        doc = doc[part]
    if type(doc) is not dict:
        raise KeyError(pointer)
    return doc, parts[-1]


def _apply(doc: dict[str, Any], ops: list[dict[str, object]]) -> dict[str, Any]:
    """Apply ``ops``. A ``test`` of ``null`` passes on a missing member whose parent is there, as
    evanphx does; a missing parent fails any operation."""
    doc = copy.deepcopy(doc)
    for op in ops:
        pointer = str(op["path"])
        try:
            parent, key = _walk(doc, pointer)
        except KeyError:
            raise Unprocessable(422, "PATCH") from None
        if op["op"] == "test":
            if parent.get(key) != op.get("value"):
                raise Unprocessable(422, "PATCH")
        elif op["op"] == "add":
            parent[key] = copy.deepcopy(op["value"])
        elif op["op"] == "replace":
            if key not in parent:
                raise Unprocessable(422, "PATCH")
            parent[key] = copy.deepcopy(op["value"])
        elif op["op"] == "remove":
            if key not in parent:
                raise Unprocessable(422, "PATCH")
            del parent[key]
    return doc


class PatchingSpy(ContainSpy):
    """``ContainSpy`` that applies each patch to the object it holds. ``errors`` answers the
    first patches of a path, one each, then the patch applies."""

    def __init__(self, *, objects: Mapping[str, object], errors: Mapping[str, list[Any]]) -> None:
        super().__init__(objects=objects)
        self.queued = {path: list(answers) for path, answers in errors.items()}

    def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
        self.calls.append(("PATCH", path, ops))
        self.record("PATCH", path, ops)
        queued = self.queued.get(path)
        if queued:
            raise queued.pop(0)
        stored = self.objects[path]
        assert isinstance(stored, dict)
        self.objects[path] = _apply(stored, ops)
        return copy.deepcopy(self.objects[path])  # type: ignore[return-value]


def suspend_order(gitops: tuple[str, ...] = ()) -> Order:
    return new_order(
        kind=KIND_ACT,
        session_id=SESSION,
        decision_id="dc-1",
        action="suspend",
        target=POD,
        now=NOW,
        ttl_s=DEFAULT_ORDER_TTL_S,
        scope=dataclasses.replace(FULL, gitops=gitops),
        isolation=OrderIsolation(NARROW),
    )


def _cluster(spy: ContainSpy, gitops: tuple[str, ...] = ()) -> ScopedCluster:
    return ScopedCluster(
        spy, suspend_order(gitops), lambda _write: None, lambda: None, lambda _exc: None
    )


def _spy(
    deployment: dict[str, Any] | None = None,
    hpa: dict[str, Any] | None = None,
    pod: dict[str, Any] | None = None,
    errors: Mapping[str, list[Any]] | None = None,
) -> PatchingSpy:
    objects = _objects()
    objects[DEPLOY_PATH]["metadata"]["resourceVersion"] = "41"
    objects[DEPLOY_PATH]["spec"] = {"replicas": 1, **(deployment or {})}
    objects[HPA_PATH]["metadata"]["resourceVersion"] = "42"
    objects[HPA_PATH]["spec"].update(hpa or {})
    objects[POD_PATH].update(pod or {})
    return PatchingSpy(objects=objects, errors=errors or {})


def _annotated(spy: ContainSpy, path: str, value: str) -> None:
    metadata = spy.objects[path]["metadata"]  # type: ignore[index]
    metadata.setdefault("annotations", {})[KEY] = value


def _patches(spy: ContainSpy, path: str) -> list[list[dict[str, object]]]:
    return [ops for method, at, ops in spy.calls if method == "PATCH" and at == path]


def _obj(spy: ContainSpy, path: str) -> dict[str, Any]:
    found = spy.objects[path]
    assert isinstance(found, dict)
    return found


def _uid_test(uid: str) -> dict[str, object]:
    return {"op": "test", "path": "/metadata/uid", "value": uid}


def _behaviour(up: str = "Max", down: str = "Max") -> dict[str, Any]:
    return {
        "scaleUp": {"selectPolicy": up, "stabilizationWindowSeconds": 0},
        "scaleDown": {"selectPolicy": down},
    }


def _pinned_hpa(spy: ContainSpy) -> None:
    behaviour = _obj(spy, HPA_PATH)["spec"]["behavior"]
    behaviour["scaleUp"]["selectPolicy"] = behaviour["scaleDown"]["selectPolicy"] = "Disabled"


# --- pins ------------------------------------------------------------------------------------


def test_each_pin_records_its_prior_value_in_the_same_patch() -> None:
    """One JSON patch per object: the uid test, a test of the prior value, the pin and the
    annotation that records it. The result carries the prior value for the evidence."""
    spy = _spy(deployment={"paused": False}, hpa={"behavior": _behaviour()})
    cluster = _cluster(spy)
    assert pins.pin_deployment(cluster, SESSION) == pins.PinResult(pins.DEPLOYMENT_PINNED, False)
    assert pins.pin_hpa(cluster, SESSION) == pins.PinResult(pins.HPA_PINNED, MAX)
    [deployment] = _patches(spy, DEPLOY_PATH)
    assert deployment == [
        _uid_test(DEPLOY.uid),
        {"op": "test", "path": "/spec/paused", "value": False},
        {"op": "add", "path": "/spec/paused", "value": True},
        {"op": "test", "path": "/metadata/annotations", "value": None},
        {"op": "add", "path": "/metadata/annotations", "value": {KEY: '{"paused":false}'}},
    ]
    [hpa] = _patches(spy, HPA_PATH)
    assert hpa == [
        _uid_test(HPA.uid),
        {"op": "test", "path": "/spec/behavior/scaleUp/selectPolicy", "value": "Max"},
        {"op": "test", "path": "/spec/behavior/scaleDown/selectPolicy", "value": "Max"},
        {"op": "replace", "path": "/spec/behavior/scaleUp/selectPolicy", "value": "Disabled"},
        {"op": "replace", "path": "/spec/behavior/scaleDown/selectPolicy", "value": "Disabled"},
        {"op": "test", "path": "/metadata/annotations", "value": None},
        {
            "op": "add",
            "path": "/metadata/annotations",
            "value": {KEY: '{"scaleDown":"Max","scaleUp":"Max"}'},
        },
    ]
    assert _obj(spy, DEPLOY_PATH)["spec"]["paused"] is True


def test_a_pin_of_a_field_the_object_omits_tests_that_it_is_still_absent() -> None:
    """A Deployment that omits ``paused`` and an HPA with no behaviour: the test is of ``null``
    on the missing member (the API server's JSON patch passes it while the member is absent),
    never of the resource version, which the HPA's status changes every sync."""
    spy = _spy()
    _obj(spy, DEPLOY_PATH)["metadata"]["annotations"] = {"owner/x": "1"}
    cluster = _cluster(spy)
    assert pins.pin_deployment(cluster, SESSION) == pins.PinResult(pins.DEPLOYMENT_PINNED, False)
    assert pins.pin_hpa(cluster, SESSION) == pins.PinResult(pins.HPA_PINNED, {})
    [deployment] = _patches(spy, DEPLOY_PATH)
    assert deployment == [
        _uid_test(DEPLOY.uid),
        {"op": "test", "path": "/spec/paused", "value": None},
        {"op": "add", "path": "/spec/paused", "value": True},
        {"op": "add", "path": KEY_PATH, "value": '{"paused":false}'},
    ]
    [hpa] = _patches(spy, HPA_PATH)
    disabled = {"selectPolicy": "Disabled"}
    assert hpa == [
        _uid_test(HPA.uid),
        {"op": "test", "path": "/spec/behavior", "value": None},
        {
            "op": "add",
            "path": "/spec/behavior",
            "value": {"scaleUp": disabled, "scaleDown": disabled},
        },
        {"op": "test", "path": "/metadata/annotations", "value": None},
        {"op": "add", "path": "/metadata/annotations", "value": {KEY: '{"behavior":null}'}},
    ]
    assert not any(op["path"] == "/metadata/resourceVersion" for op in deployment + hpa)


def test_an_already_paused_deployment_stays_paused() -> None:
    """ADR-016 item 9: the prior value is paused, so the release leaves it paused."""
    spy = _spy(deployment={"paused": True})
    cluster = _cluster(spy)
    assert pins.pin_deployment(cluster, SESSION) == pins.PinResult(pins.DEPLOYMENT_PINNED, True)
    assert pins.release_deployment(cluster, SESSION, True) == pins.DEPLOYMENT_LEFT_PAUSED
    [_, release] = _patches(spy, DEPLOY_PATH)
    assert not any(op["path"] == "/spec/paused" and op["op"] != "test" for op in release)
    assert _obj(spy, DEPLOY_PATH)["spec"]["paused"] is True
    assert KEY not in _obj(spy, DEPLOY_PATH)["metadata"]["annotations"]


def test_a_pin_the_session_already_made_is_not_written_again() -> None:
    """A second pin would record the pinned value as the prior one: while the object is still
    pinned it writes nothing and says present, with no prior value: the record is not the
    session's evidence (the first ``*_pinned`` is)."""
    spy = _spy(deployment={"paused": True}, hpa={"behavior": _behaviour()})
    _pinned_hpa(spy)
    _annotated(spy, DEPLOY_PATH, '{"paused":false}')
    _annotated(spy, HPA_PATH, '{"scaleDown":"Max","scaleUp":"Max"}')
    cluster = _cluster(spy)
    assert pins.pin_deployment(cluster, SESSION) == pins.PinResult(
        pins.DEPLOYMENT_PIN_PRESENT, None
    )
    assert pins.pin_hpa(cluster, SESSION) == pins.PinResult(pins.HPA_PIN_PRESENT, None)
    assert spy.calls == []


def test_a_pin_present_never_answers_a_prior_value_read_from_the_record() -> None:
    """Security re-review N3 (scenario D): the owner paused the Deployment and disabled both
    directions of the HPA before the session, and someone wrote the session's record first. The
    objects are pinned, so the pins say present; the record's value is not the prior one the
    session read, and a release given it would resume what the owner paused."""
    disabled = _behaviour("Disabled", "Disabled")
    spy = _spy(deployment={"paused": True}, hpa={"behavior": disabled})
    _annotated(spy, DEPLOY_PATH, '{"paused":false}')
    _annotated(spy, HPA_PATH, '{"behavior":null}')
    cluster = _cluster(spy)
    deployment = pins.pin_deployment(cluster, SESSION)
    hpa = pins.pin_hpa(cluster, SESSION)
    assert deployment == pins.PinResult(pins.DEPLOYMENT_PIN_PRESENT, None)
    assert hpa == pins.PinResult(pins.HPA_PIN_PRESENT, None)
    assert deployment.pinned and hpa.pinned
    assert spy.calls == []


def test_a_record_written_before_the_pin_is_never_read_as_pinned() -> None:
    """Security I1: someone with rights on the objects writes the session's record first (the
    session id is visible in the sensor's name). The objects are not pinned: the codes say so,
    are failures, and nothing is written."""
    spy = _spy(hpa={"behavior": _behaviour()})
    _annotated(spy, DEPLOY_PATH, '{"paused":false}')
    _annotated(spy, HPA_PATH, '{"scaleDown":"Max","scaleUp":"Max"}')
    cluster = _cluster(spy)
    deployment = pins.pin_deployment(cluster, SESSION)
    hpa = pins.pin_hpa(cluster, SESSION)
    assert deployment.code == pins.DEPLOYMENT_PIN_REVERTED
    assert hpa.code == pins.HPA_PIN_REVERTED
    for result in (deployment, hpa):
        assert result.code in pins.PIN_FAILURES and result.code not in pins.PINNED
        assert not result.pinned
    assert spy.calls == []


def test_a_pin_undone_after_it_was_made_is_reverted_on_a_retry() -> None:
    """The pin is made, someone resumes the Deployment and moves the HPA's policy back, and the
    action is retried: the retry says reverted, never present."""
    spy = _spy(hpa={"behavior": _behaviour()})
    cluster = _cluster(spy)
    assert pins.pin_deployment(cluster, SESSION).pinned
    assert pins.pin_hpa(cluster, SESSION).pinned
    _obj(spy, DEPLOY_PATH)["spec"]["paused"] = False
    _obj(spy, HPA_PATH)["spec"]["behavior"]["scaleUp"]["selectPolicy"] = "Max"
    spy.calls.clear()
    assert pins.pin_deployment(cluster, SESSION).code == pins.DEPLOYMENT_PIN_REVERTED
    assert pins.pin_hpa(cluster, SESSION).code == pins.HPA_PIN_REVERTED
    assert spy.calls == []


def _ready(status: str) -> dict[str, Any]:
    return {"status": {"phase": "Running", "conditions": [{"type": "Ready", "status": status}]}}


@pytest.mark.parametrize("status", ["False", "Unknown"])
def test_pin_replicaset_is_declared_ineffective_on_a_notready_pod(status: str) -> None:
    """Deletion cost does not protect a NotReady pod (ADR-013 item 1); the code never says
    pinned, and nothing is written."""
    spy = _spy(pod=_ready(status))
    result = pins.pin_replicaset(_cluster(spy), SESSION)
    assert result.code == pins.PIN_REPLICASET_INEFFECTIVE_NOTREADY
    assert result.code == "pin_replicaset_ineffective_notready"
    assert not result.pinned and "pinned" not in result.code
    assert spy.calls == []


def test_pin_replicaset_never_writes_the_deletion_cost() -> None:
    """ADR-015 item 6, amended on 2026-12-14: the actuator may not write the pod deletion cost.
    On a Ready pod the verb declares that the ReplicaSet is not pinned, and writes nothing."""
    for pod, code in (
        (_ready("True"), pins.PIN_REPLICASET_NOT_ADMITTED),
        ({}, pins.PIN_REPLICASET_INEFFECTIVE_NOTREADY),  # no Ready condition is not Ready
    ):
        spy = _spy(pod=pod)
        result = pins.pin_replicaset(_cluster(spy), SESSION)
        assert result == pins.PinResult(code, None)
        assert not result.pinned
        assert spy.calls == []


# --- what the API answers: codes, one bounded retry ------------------------------------------


def test_a_pin_whose_test_fails_is_read_again_and_retried_once() -> None:
    """Review m4: a 409 or 422 (a value changed since the read) gets one more read and patch."""
    spy = _spy(
        errors={DEPLOY_PATH: [Unprocessable(422, "PATCH")], HPA_PATH: [Conflict(409, "PATCH")]}
    )
    cluster = _cluster(spy)
    assert pins.pin_deployment(cluster, SESSION).code == pins.DEPLOYMENT_PINNED
    assert pins.pin_hpa(cluster, SESSION).code == pins.HPA_PINNED
    assert len(_patches(spy, DEPLOY_PATH)) == len(_patches(spy, HPA_PATH)) == 2


def test_a_pin_refused_twice_is_a_failure_code_not_an_exception() -> None:
    twice = [Unprocessable(422, "PATCH"), Unprocessable(422, "PATCH")]
    spy = _spy(errors={DEPLOY_PATH: list(twice), HPA_PATH: list(twice)})
    cluster = _cluster(spy)
    for result in (pins.pin_deployment(cluster, SESSION), pins.pin_hpa(cluster, SESSION)):
        assert result.code in pins.PIN_FAILURES and not result.pinned
    assert len(_patches(spy, DEPLOY_PATH)) == len(_patches(spy, HPA_PATH)) == 2
    spy = _spy(errors={DEPLOY_PATH: [Forbidden(403, "PATCH")]})
    assert pins.pin_deployment(_cluster(spy), SESSION).code == pins.DEPLOYMENT_PIN_FAILED
    assert len(_patches(spy, DEPLOY_PATH)) == 1  # only a failed test is retried


def _gone(spy: ContainSpy, *paths: str) -> None:
    for path in paths:
        spy.objects[path] = NotFound(404, "GET")


def test_a_verb_whose_own_object_is_gone_is_not_applicable() -> None:
    """A 404 of the Deployment or the HPA the verb pins or releases, and of the pod for the
    ReplicaSet's declaration."""
    spy = _spy()
    _gone(spy, DEPLOY_PATH)
    cluster = _cluster(spy)
    assert pins.pin_deployment(cluster, SESSION).code == pins.DEPLOYMENT_PIN_NOT_APPLICABLE
    assert (
        pins.release_deployment(cluster, SESSION, False) == pins.DEPLOYMENT_RELEASE_NOT_APPLICABLE
    )
    spy = _spy()
    _gone(spy, HPA_PATH)
    cluster = _cluster(spy)
    assert pins.pin_hpa(cluster, SESSION).code == pins.HPA_PIN_NOT_APPLICABLE
    assert pins.release_hpa(cluster, SESSION, MAX) == pins.HPA_RELEASE_NOT_APPLICABLE
    spy = _spy()
    _gone(spy, POD_PATH)
    assert pins.pin_replicaset(_cluster(spy), SESSION) == pins.PinResult(
        pins.PIN_REPLICASET_NOT_APPLICABLE, None
    )
    assert spy.calls == []


def test_the_deployment_pin_and_its_release_do_not_depend_on_the_hpa() -> None:
    """Security re-review N1 (scenario F): the HPA deleted before the pin, or between the pin and
    the release (a release is another order, so another ``ScopedCluster``)."""
    spy = _spy()
    _gone(spy, HPA_PATH)
    assert pins.pin_deployment(_cluster(spy), SESSION) == pins.PinResult(
        pins.DEPLOYMENT_PINNED, False
    )
    spy = _spy()
    assert pins.pin_deployment(_cluster(spy), SESSION).code == pins.DEPLOYMENT_PINNED
    _gone(spy, HPA_PATH)
    assert pins.release_deployment(_cluster(spy), SESSION, False) == pins.DEPLOYMENT_RELEASED
    assert _obj(spy, DEPLOY_PATH)["spec"]["paused"] is False


def test_a_release_after_the_target_pod_was_replaced_is_anchored_on_each_owner_s_uid() -> None:
    """ADR-016 item 9: the release works after the pod was replaced; the steps that need the
    pod are then not applicable. Each write still starts with a test of its owner's uid."""
    spy = _spy(hpa={"behavior": _behaviour()})
    _gone(spy, POD_PATH)
    cluster = _cluster(spy)
    deployment = pins.pin_deployment(cluster, SESSION)
    hpa = pins.pin_hpa(cluster, SESSION)
    assert (deployment.code, hpa.code) == (pins.DEPLOYMENT_PINNED, pins.HPA_PINNED)
    release = _cluster(spy)
    assert pins.release_deployment(release, SESSION, False) == pins.DEPLOYMENT_RELEASED
    assert pins.release_hpa(release, SESSION, MAX) == pins.HPA_RELEASED
    assert pins.pin_replicaset(release, SESSION) == pins.PinResult(
        pins.PIN_REPLICASET_NOT_APPLICABLE, None
    )
    for path, uid in ((DEPLOY_PATH, DEPLOY.uid), (HPA_PATH, HPA.uid)):
        assert [ops[0] for ops in _patches(spy, path)] == [_uid_test(uid)] * 2


def test_a_404_of_another_object_of_the_scope_is_a_failure_code() -> None:
    """A ReplicaSet that is gone fails the check of the scope, and so does the Deployment for
    the HPA's verbs: the verb's own object may be there, so it is a failure, never
    ``not_applicable``."""
    spy = _spy(hpa={"behavior": _behaviour()})
    _gone(spy, RS_PATH)
    cluster = _cluster(spy)
    assert pins.pin_deployment(cluster, SESSION).code == pins.DEPLOYMENT_PIN_FAILED
    assert pins.release_deployment(cluster, SESSION, False) == pins.DEPLOYMENT_RELEASE_FAILED
    assert pins.pin_hpa(cluster, SESSION).code == pins.HPA_PIN_FAILED
    assert pins.release_hpa(cluster, SESSION, MAX) == pins.HPA_RELEASE_FAILED
    assert pins.pin_replicaset(cluster, SESSION).code == pins.PIN_REPLICASET_NOT_READ
    spy = _spy(hpa={"behavior": _behaviour()})
    _gone(spy, DEPLOY_PATH)
    cluster = _cluster(spy)
    assert pins.pin_hpa(cluster, SESSION).code == pins.HPA_PIN_FAILED
    assert pins.release_hpa(cluster, SESSION, MAX) == pins.HPA_RELEASE_FAILED
    assert pins.pin_replicaset(cluster, SESSION).code == pins.PIN_REPLICASET_NOT_READ
    assert spy.calls == []


def test_pin_replicaset_whose_pod_cannot_be_read_says_so() -> None:
    spy = _spy()
    spy.objects[POD_PATH] = Forbidden(403, "GET")
    assert pins.pin_replicaset(_cluster(spy), SESSION) == pins.PinResult(
        pins.PIN_REPLICASET_NOT_READ, None
    )


def test_a_pin_is_done_only_once_the_object_holds_the_pinned_value() -> None:
    """The answer to the patch is read: one that does not hold the pin is unverified."""

    class Stale(PatchingSpy):
        def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
            super().patch(path, ops)
            return copy.deepcopy(_objects()[path])

    spy = _spy(hpa={"behavior": _behaviour()})
    stale = Stale(objects=spy.objects, errors={})
    cluster = _cluster(stale)
    assert pins.pin_deployment(cluster, SESSION).code == pins.DEPLOYMENT_PIN_UNVERIFIED
    assert pins.pin_hpa(cluster, SESSION).code == pins.HPA_PIN_UNVERIFIED
    assert {pins.DEPLOYMENT_PIN_UNVERIFIED, pins.HPA_PIN_UNVERIFIED} <= pins.PIN_FAILURES


def test_a_paused_field_that_is_not_a_boolean_is_a_failure_code() -> None:
    spy = _spy(deployment={"paused": "yes"})
    assert pins.pin_deployment(_cluster(spy), SESSION) == pins.PinResult(
        pins.DEPLOYMENT_PIN_FAILED, None
    )
    assert spy.calls == []


# --- release ---------------------------------------------------------------------------------


def test_release_restores_the_prior_value_and_removes_the_record() -> None:
    spy = _spy(deployment={"paused": True}, hpa={"behavior": _behaviour()})
    _pinned_hpa(spy)
    _annotated(spy, DEPLOY_PATH, '{"paused":false}')
    _annotated(spy, HPA_PATH, '{"scaleDown":"Max","scaleUp":"Max"}')
    cluster = _cluster(spy)
    assert pins.release_deployment(cluster, SESSION, False) == pins.DEPLOYMENT_RELEASED
    assert pins.release_hpa(cluster, SESSION, MAX) == pins.HPA_RELEASED
    [deployment] = _patches(spy, DEPLOY_PATH)
    assert deployment == [
        _uid_test(DEPLOY.uid),
        {"op": "test", "path": KEY_PATH, "value": '{"paused":false}'},
        {"op": "test", "path": "/spec/paused", "value": True},
        {"op": "replace", "path": "/spec/paused", "value": False},
        {"op": "remove", "path": KEY_PATH},
    ]
    [hpa] = _patches(spy, HPA_PATH)
    assert hpa == [
        _uid_test(HPA.uid),
        {"op": "test", "path": KEY_PATH, "value": '{"scaleDown":"Max","scaleUp":"Max"}'},
        {"op": "test", "path": "/spec/behavior/scaleUp/selectPolicy", "value": "Disabled"},
        {"op": "test", "path": "/spec/behavior/scaleDown/selectPolicy", "value": "Disabled"},
        {"op": "replace", "path": "/spec/behavior/scaleUp/selectPolicy", "value": "Max"},
        {"op": "replace", "path": "/spec/behavior/scaleDown/selectPolicy", "value": "Max"},
        {"op": "remove", "path": KEY_PATH},
    ]
    assert _obj(spy, DEPLOY_PATH)["spec"]["paused"] is False


def test_the_release_of_an_hpa_that_had_no_behaviour_removes_it() -> None:
    disabled = {"selectPolicy": "Disabled"}
    spy = _spy(hpa={"behavior": {"scaleUp": dict(disabled), "scaleDown": dict(disabled)}})
    _annotated(spy, HPA_PATH, '{"behavior":null}')
    assert pins.release_hpa(_cluster(spy), SESSION, {}) == pins.HPA_RELEASED
    [hpa] = _patches(spy, HPA_PATH)
    assert hpa[1:] == [
        {"op": "test", "path": KEY_PATH, "value": '{"behavior":null}'},
        {"op": "test", "path": "/spec/behavior/scaleUp/selectPolicy", "value": "Disabled"},
        {"op": "test", "path": "/spec/behavior/scaleDown/selectPolicy", "value": "Disabled"},
        {"op": "remove", "path": "/spec/behavior"},
        {"op": "remove", "path": KEY_PATH},
    ]
    assert "behavior" not in _obj(spy, HPA_PATH)["spec"]


def test_release_is_idempotent() -> None:
    """Released once: no record, the object at the prior value. Again: nothing written, the same
    code every time."""
    spy = _spy(hpa={"behavior": _behaviour()})
    cluster = _cluster(spy)
    deployment = pins.pin_deployment(cluster, SESSION)
    hpa = pins.pin_hpa(cluster, SESSION)
    assert pins.release_deployment(cluster, SESSION, deployment.prior) == pins.DEPLOYMENT_RELEASED
    assert pins.release_hpa(cluster, SESSION, hpa.prior) == pins.HPA_RELEASED
    spy.calls.clear()
    for _ in range(2):
        assert pins.release_deployment(cluster, SESSION, False) == pins.DEPLOYMENT_PIN_ABSENT
        assert pins.release_hpa(cluster, SESSION, MAX) == pins.HPA_PIN_ABSENT
    assert spy.calls == []


def test_a_release_of_an_object_pinned_before_the_session_without_a_record_writes_nothing() -> None:
    """The prior value was the pinned one (a Deployment paused by its owner, an HPA already
    Disabled both ways): with no record, the object still pinned is the prior value, not a pin
    left in place, so nothing is written, and the answer says that it is left so."""
    spy = _spy(deployment={"paused": True}, hpa={"behavior": _behaviour("Disabled", "Disabled")})
    cluster = _cluster(spy)
    for _ in range(2):
        assert pins.release_deployment(cluster, SESSION, True) == pins.DEPLOYMENT_LEFT_PAUSED
        assert pins.release_hpa(cluster, SESSION, dict(BOTH_DISABLED)) == pins.HPA_LEFT_DISABLED
    assert spy.calls == []


def test_release_does_not_overwrite_a_value_changed_since_the_pin() -> None:
    """Someone resumed the Deployment or moved the HPA's policy: the release leaves the value as
    it is, says so, and removes only its own record, testing both the record and the value it
    read (review m1), so a second release converges."""
    spy = _spy(hpa={"behavior": _behaviour(up="Min")})
    _annotated(spy, DEPLOY_PATH, '{"paused":false}')
    _annotated(spy, HPA_PATH, '{"scaleDown":"Max","scaleUp":"Max"}')
    cluster = _cluster(spy)
    assert pins.release_deployment(cluster, SESSION, False) == pins.DEPLOYMENT_PIN_CHANGED
    assert pins.release_hpa(cluster, SESSION, MAX) == pins.HPA_PIN_CHANGED
    assert _patches(spy, DEPLOY_PATH) == [
        [
            _uid_test(DEPLOY.uid),
            {"op": "test", "path": KEY_PATH, "value": '{"paused":false}'},
            {"op": "test", "path": "/spec/paused", "value": None},
            {"op": "remove", "path": KEY_PATH},
        ]
    ]
    assert _patches(spy, HPA_PATH) == [
        [
            _uid_test(HPA.uid),
            {"op": "test", "path": KEY_PATH, "value": '{"scaleDown":"Max","scaleUp":"Max"}'},
            {"op": "test", "path": "/spec/behavior/scaleUp/selectPolicy", "value": "Min"},
            {"op": "test", "path": "/spec/behavior/scaleDown/selectPolicy", "value": "Max"},
            {"op": "remove", "path": KEY_PATH},
        ]
    ]
    assert pins.release_deployment(cluster, SESSION, False) == pins.DEPLOYMENT_PIN_ABSENT


def test_a_record_that_disagrees_with_the_evidence_is_declared_and_not_followed() -> None:
    """ADR-016 item 9: the prior value comes from the session's evidence. A forged record, or one
    missing while the object is still pinned, changes nothing of what is restored."""
    for forged in (True, False):
        spy = _spy(deployment={"paused": True}, hpa={"behavior": _behaviour()})
        _pinned_hpa(spy)
        if forged:
            _annotated(spy, DEPLOY_PATH, '{"paused":true}')
            _annotated(spy, HPA_PATH, '{"scaleDown":"Min","scaleUp":"Disabled"}')
        cluster, notes = _cluster(spy), []
        released = pins.release_deployment(cluster, SESSION, False, notes.append)
        assert released == pins.DEPLOYMENT_RELEASED
        assert pins.release_hpa(cluster, SESSION, MAX, notes.append) == pins.HPA_RELEASED
        said = [note for note in notes if "_record_" in note]
        if forged:
            assert said == [pins.DEPLOYMENT_RECORD_DIFFERS, pins.HPA_RECORD_DIFFERS]
        else:
            assert said == [pins.DEPLOYMENT_RECORD_MISSING, pins.HPA_RECORD_MISSING]
        assert _obj(spy, DEPLOY_PATH)["spec"]["paused"] is False
        assert KEY not in (_obj(spy, DEPLOY_PATH)["metadata"].get("annotations") or {})


def test_a_pin_with_no_prior_value_in_the_evidence_is_not_guessed() -> None:
    """Its answer was lost: the record on the object is hostile, so a person decides."""
    spy = _spy(deployment={"paused": True}, hpa={"behavior": _behaviour()})
    _pinned_hpa(spy)
    _annotated(spy, DEPLOY_PATH, '{"paused":false}')
    _annotated(spy, HPA_PATH, '{"scaleDown":"Max","scaleUp":"Max"}')
    cluster = _cluster(spy)
    unknown = pins.DEPLOYMENT_RELEASE_PRIOR_UNKNOWN
    assert pins.release_deployment(cluster, SESSION, None) == unknown
    assert pins.release_hpa(cluster, SESSION, None) == pins.HPA_RELEASE_PRIOR_UNKNOWN
    assert spy.calls == []


HALVES = [
    {"scaleUp": {"selectPolicy": "Disabled"}, "scaleDown": {"selectPolicy": "Max"}},
    {"scaleUp": {"selectPolicy": "Max"}, "scaleDown": {"selectPolicy": "Disabled"}},
    {"scaleUp": {"selectPolicy": "Disabled"}},
    {"scaleDown": {"selectPolicy": "Disabled"}},
]


@pytest.mark.parametrize("behaviour", HALVES)
@pytest.mark.parametrize(("record", "uncertain"), [(True, False), (True, True), (False, True)])
def test_an_hpa_with_one_direction_still_held_is_not_free(
    behaviour: dict[str, Any], record: bool, uncertain: bool
) -> None:
    """L-m4: somebody freed one direction; the other may be our pin, and nobody knows what was
    there before."""
    spy = _spy(hpa={"behavior": behaviour})
    if record:
        _annotated(spy, HPA_PATH, '{"scaleDown":"Max","scaleUp":"Max"}')
    released = pins.release_hpa(_cluster(spy), SESSION, None, uncertain=uncertain)
    assert released == pins.HPA_RELEASE_PRIOR_UNKNOWN
    assert spy.calls == []


@pytest.mark.parametrize("behaviour", HALVES)
@pytest.mark.parametrize("record", [True, False])
@pytest.mark.parametrize("prior", [MAX, {}, None])
def test_a_direction_left_held_is_said(
    behaviour: dict[str, Any], record: bool, prior: dict[str, str] | None
) -> None:
    """Changed by somebody else since the pin, or never ours: left as it is, with a note."""
    if prior is None and record:
        return  # not done: the test above
    spy, notes = _spy(hpa={"behavior": behaviour}), []
    if record:
        _annotated(spy, HPA_PATH, '{"scaleDown":"Max","scaleUp":"Max"}')
    released = pins.release_hpa(_cluster(spy), SESSION, prior, notes.append)
    assert released == (pins.HPA_PIN_CHANGED if record else pins.HPA_PIN_ABSENT)
    assert "hpa_partly_disabled" in notes
    assert _obj(spy, HPA_PATH)["spec"]["behavior"] == behaviour


@pytest.mark.parametrize(("up", "down"), [("Disabled", "Max"), ("Max", "Disabled")])
def test_a_direction_its_owner_had_disabled_needs_no_note(up: str, down: str) -> None:
    spy, notes = _spy(hpa={"behavior": _behaviour(up, down)}), []
    prior = {"scaleUp": up, "scaleDown": down}
    released = pins.release_hpa(_cluster(spy), SESSION, prior, notes.append)
    assert (released, "hpa_partly_disabled" in notes) == (pins.HPA_PIN_ABSENT, False)


def test_a_pin_never_made_has_no_prior_value_and_nothing_to_release() -> None:
    spy = _spy(deployment={"paused": True}, hpa={"behavior": _behaviour("Disabled", "Disabled")})
    cluster = _cluster(spy)
    assert pins.release_deployment(cluster, SESSION, None) == pins.DEPLOYMENT_PIN_ABSENT
    assert pins.release_hpa(cluster, SESSION, None) == pins.HPA_PIN_ABSENT
    assert spy.calls == []


def test_a_release_whose_answer_was_lost_is_read_again() -> None:
    """The first patch may have applied: the second look says, and without one it is unverified."""

    class Lost(PatchingSpy):
        lost = 1

        def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
            found = super().patch(path, ops)
            if self.lost:
                self.lost -= 1
                raise KubeError("lost")
            return found

    spy = _spy(deployment={"paused": True})
    _annotated(spy, DEPLOY_PATH, '{"paused":false}')
    lost = Lost(objects=spy.objects, errors={})
    assert pins.release_deployment(_cluster(lost), SESSION, False) == pins.DEPLOYMENT_PIN_ABSENT
    assert _obj(lost, DEPLOY_PATH)["spec"]["paused"] is False
    spy = _spy(deployment={"paused": True}, errors={DEPLOY_PATH: [KubeError("x"), KubeError("x")]})
    _annotated(spy, DEPLOY_PATH, '{"paused":false}')
    unverified = pins.DEPLOYMENT_RELEASE_UNVERIFIED
    assert pins.release_deployment(_cluster(spy), SESSION, False) == unverified
    spy = _spy(
        deployment={"paused": True}, errors={DEPLOY_PATH: [KubeError("x"), Forbidden(403, "P")]}
    )
    _annotated(spy, DEPLOY_PATH, '{"paused":false}')
    assert pins.release_deployment(_cluster(spy), SESSION, False) == unverified


def test_an_hpa_pin_the_admission_refuses_has_its_own_code() -> None:
    """The HPA changed between the grant and the pin (ADR-016 item 9): not pinned, and said."""
    spy = _spy(hpa={"behavior": _behaviour()}, errors={HPA_PATH: [Forbidden(403, "PATCH")]})
    assert pins.pin_hpa(_cluster(spy), SESSION) == pins.PinResult(pins.HPA_PIN_REFUSED, None)
    assert pins.HPA_PIN_REFUSED in pins.PIN_FAILURES


def test_a_release_is_done_only_once_the_object_holds_the_prior_value() -> None:
    """The answer to the patch is read: an object that does not hold the prior value is
    unverified, never released."""

    class Stale(PatchingSpy):
        def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
            super().patch(path, ops)
            return copy.deepcopy(_objects()[path]) | {"spec": {"paused": True}}

    spy = _spy(deployment={"paused": True})
    _annotated(spy, DEPLOY_PATH, '{"paused":false}')
    stale = Stale(objects=spy.objects, errors={})
    assert pins.release_deployment(_cluster(stale), SESSION, False) == (
        pins.DEPLOYMENT_RELEASE_UNVERIFIED
    )
    assert pins.DEPLOYMENT_RELEASE_UNVERIFIED in pins.RELEASE_FAILURES


def test_the_release_of_an_hpa_whose_behaviour_was_removed_tests_that_it_is_absent() -> None:
    spy = _spy()
    _annotated(spy, HPA_PATH, '{"scaleDown":"Max","scaleUp":"Max"}')
    assert pins.release_hpa(_cluster(spy), SESSION, MAX) == pins.HPA_PIN_CHANGED
    [hpa] = _patches(spy, HPA_PATH)
    assert hpa[2] == {"op": "test", "path": "/spec/behavior", "value": None}
    assert KEY not in _obj(spy, HPA_PATH)["metadata"]["annotations"]


def test_an_hpa_release_is_done_only_once_the_object_holds_the_prior_value() -> None:
    class Stale(PatchingSpy):
        def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
            super().patch(path, ops)
            return copy.deepcopy(_objects()[path]) | {"spec": {"behavior": _behaviour("Min")}}

    spy = _spy(hpa={"behavior": _behaviour()})
    _pinned_hpa(spy)
    _annotated(spy, HPA_PATH, '{"scaleDown":"Max","scaleUp":"Max"}')
    stale = Stale(objects=spy.objects, errors={})
    assert pins.release_hpa(_cluster(stale), SESSION, MAX) == pins.HPA_RELEASE_UNVERIFIED


def test_a_release_refused_by_the_api_is_a_failure_code() -> None:
    """A code, so the rest of a release goes on (security M1)."""
    twice = [Unprocessable(422, "PATCH"), Unprocessable(422, "PATCH")]
    spy = _spy(hpa={"behavior": _behaviour()}, errors={HPA_PATH: twice})
    _pinned_hpa(spy)
    _annotated(spy, HPA_PATH, '{"scaleDown":"Max","scaleUp":"Max"}')
    assert pins.release_hpa(_cluster(spy), SESSION, MAX) == pins.HPA_RELEASE_FAILED
    assert len(_patches(spy, HPA_PATH)) == 2


@pytest.mark.parametrize(
    "record",
    [
        "",
        "x",
        "[]",
        '{"paused":"no"}',
        '{"paused":false,"x":1}',
        json.dumps({"paused": None}),
        '{"paused":[false]}',
        DEEP,  # security re-review N2: RecursionError
        '{"paused":' + DEEP + "}",
        '{"paused":false}' + " " * 300_000,  # larger than any record the pin writes
    ],
)
def test_a_deployment_record_of_another_shape_is_not_acted_on(record: str) -> None:
    """A record anyone with rights on the object may have written: a code, never an exception."""
    spy = _spy(deployment={"paused": True})
    _annotated(spy, DEPLOY_PATH, record)
    cluster = _cluster(spy)
    assert pins.pin_deployment(cluster, SESSION).code == pins.DEPLOYMENT_PIN_UNREADABLE
    assert spy.calls == []
    unknown = pins.DEPLOYMENT_RELEASE_PRIOR_UNKNOWN
    assert pins.release_deployment(cluster, SESSION, None) == unknown
    assert spy.calls == []


@pytest.mark.parametrize(
    "record",
    [
        "",
        '{"behavior":{}}',
        '{"scaleUp":"Max"}',
        '{"scaleUp":"Max","scaleDown":"Sideways"}',
        '{"scaleUp":"Max","scaleDown":"Max","behavior":null}',
        '{"scaleDown":["Max"],"scaleUp":"Max"}',  # security re-review N2: unhashable
        '{"scaleDown":{"Max":1},"scaleUp":"Max"}',
        DEEP,
        '{"scaleDown":"Max","scaleUp":' + DEEP + "}",
        '{"scaleDown":"Max","scaleUp":"Max"}' + " " * 300_000,
    ],
)
def test_an_hpa_record_of_another_shape_is_not_acted_on(record: str) -> None:
    disabled = {"selectPolicy": "Disabled"}
    spy = _spy(hpa={"behavior": {"scaleUp": dict(disabled), "scaleDown": dict(disabled)}})
    _annotated(spy, HPA_PATH, record)
    cluster = _cluster(spy)
    assert pins.pin_hpa(cluster, SESSION).code == pins.HPA_PIN_UNREADABLE
    assert pins.release_hpa(cluster, SESSION, None) == pins.HPA_RELEASE_PRIOR_UNKNOWN
    assert spy.calls == []


@pytest.mark.parametrize("prior", ["false", 0, {"paused": False}])
def test_a_deployment_release_needs_a_boolean_prior_value(prior: object) -> None:
    with pytest.raises(ValueError, match="prior"):
        pins.release_deployment(_cluster(_spy()), SESSION, prior)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "prior",
    [
        {"scaleUp": "Max"},
        {"scaleUp": "Max", "scaleDown": "x"},
        {"scaleUp": ["Max"], "scaleDown": "Max"},
    ],
)
def test_an_hpa_release_needs_a_prior_value_of_the_pin_s_shape(prior: object) -> None:
    with pytest.raises(ValueError, match="prior"):
        pins.release_hpa(_cluster(_spy()), SESSION, prior)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "behaviour",
    [
        {"scaleDown": {"selectPolicy": "Max"}},  # the API fills in both directions
        _behaviour(up="Sideways"),  # a policy of another version
        _behaviour(up=["Max"]),  # type: ignore[arg-type]
        {"scaleUp": "Max", "scaleDown": {"selectPolicy": "Max"}},
    ],
)
def test_an_hpa_whose_behaviour_cannot_be_read_is_a_failed_pin(behaviour: dict[str, Any]) -> None:
    """Review N2: as for a Deployment whose ``paused`` is not a boolean, the pin fails (it is
    counted with the failed pins); ``not_applicable`` is for an HPA that is gone."""
    spy = _spy(hpa={"behavior": behaviour})
    result = pins.pin_hpa(_cluster(spy), SESSION)
    assert result == pins.PinResult(pins.HPA_PIN_FAILED, None)
    assert result.code in pins.PIN_FAILURES
    assert spy.calls == []


def test_the_codes_are_identifier_codes_and_each_is_classified() -> None:
    """Review N3: every code names its object and fits an outcome, and each falls in exactly
    one of the four classes or among those the module declares as neither."""
    from bladerunner.k8s.actuator import Outcome

    names = {
        "DISABLED",
        "FLUX_DISABLED",
        "PIN_ANNOTATION_PREFIX",
    }  # and the parts of the scope it imports
    codes = {
        v
        for k, v in vars(pins).items()
        if k.isupper()
        and type(v) is str
        and k not in names
        and not k.startswith(("PART_", "GITOPS_"))  # the Flux annotation's: test_gitops
        and (
            "PRIOR" not in k or k.endswith("_PRIOR_UNKNOWN")
        )  # the prior values' notes (b9): test_k8s_rung1
    }
    assert len(codes) == 42  # suspend pins the HPA (Lb9 fix round 1): nothing deferred
    for code in codes:
        assert re.fullmatch(r"(deployment|hpa|pin_replicaset)_[a-z]+(_[a-z]+)*", code), code
        assert Outcome(True, code).detail == code
    neither = {
        pins.DEPLOYMENT_PIN_NOT_APPLICABLE,
        pins.DEPLOYMENT_RELEASE_NOT_APPLICABLE,
        pins.DEPLOYMENT_PIN_ABSENT,
        pins.DEPLOYMENT_PIN_CHANGED,
        pins.HPA_PIN_NOT_APPLICABLE,
        pins.HPA_RELEASE_NOT_APPLICABLE,
        pins.HPA_PIN_ABSENT,
        pins.HPA_PIN_CHANGED,
        pins.DEPLOYMENT_RECORD_DIFFERS,
        pins.HPA_RECORD_DIFFERS,
        pins.DEPLOYMENT_RECORD_MISSING,
        pins.HPA_RECORD_MISSING,
        pins.DEPLOYMENT_STILL_PAUSED,
        pins.HPA_STILL_DISABLED,
        pins.HPA_PARTLY_DISABLED,
        pins.PIN_REPLICASET_NOT_ADMITTED,
        pins.PIN_REPLICASET_INEFFECTIVE_NOTREADY,
        pins.PIN_REPLICASET_NOT_APPLICABLE,
        pins.PIN_REPLICASET_NOT_READ,
    }
    classes = (pins.PINNED, pins.PIN_FAILURES, pins.RELEASED, pins.RELEASE_FAILURES, neither)
    assert sum(len(c) for c in classes) == len(codes) == len(set().union(*classes))
    assert set().union(*classes) == codes
    assert pins.PINNED == {c for c in codes if c.endswith(("_pinned", "_pin_present"))}
    assert not hasattr(pins, "HPA_PIN_DEFERRED")
    assert pins.PIN_FAILURES == {
        c
        for c in codes
        if re.fullmatch(r"(deployment|hpa)_pin_(reverted|unreadable|unverified|failed|refused)", c)
    }
    assert pins.RELEASED == {
        c for c in codes if c.endswith(("_released", "_left_paused", "_left_disabled"))
    }
    assert pins.RELEASE_FAILURES == {
        c
        for c in codes
        if re.fullmatch(r"(deployment|hpa)_release_(prior_unknown|unverified|failed)", c)
    }
