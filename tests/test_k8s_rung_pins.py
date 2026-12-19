# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The pins of rung 1 and their release (ADR-013 items 1 and 5, ADR-015 item 6 as amended on
2026-12-14, ADR-016 items 5 and 9): each pin records its prior value on the object, in the same
JSON patch, with a test of that value; a release restores it once, and never overwrites a value
someone changed since."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from bladerunner.k8s import pins
from bladerunner.k8s.contain import ScopedCluster
from bladerunner.policy.capability import (
    DEFAULT_ORDER_TTL_S,
    KIND_ACT,
    NARROW,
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
    SESSION,
    _objects,
)

KEY = f"bladerunner.io/pin-{SESSION}"
KEY_PATH = f"/metadata/annotations/bladerunner.io~1pin-{SESSION}"


def _cluster(spy: ContainSpy) -> ScopedCluster:
    order = new_order(
        kind=KIND_ACT,
        session_id=SESSION,
        decision_id="dc-1",
        action="suspend",
        target=POD,
        now=NOW,
        ttl_s=DEFAULT_ORDER_TTL_S,
        scope=FULL,
        isolation=OrderIsolation(NARROW),
    )
    return ScopedCluster(spy, order, lambda _write: None, lambda: None, lambda _exc: None)


def _spy(
    deployment: dict[str, Any] | None = None,
    hpa: dict[str, Any] | None = None,
    pod: dict[str, Any] | None = None,
) -> ContainSpy:
    objects = _objects()
    objects[DEPLOY_PATH]["metadata"]["resourceVersion"] = "41"
    objects[DEPLOY_PATH]["spec"] = {"replicas": 1, **(deployment or {})}
    objects[HPA_PATH]["metadata"]["resourceVersion"] = "42"
    objects[HPA_PATH]["spec"].update(hpa or {})
    objects[POD_PATH].update(pod or {})
    return ContainSpy(objects=objects)


def _annotated(spy: ContainSpy, path: str, value: str) -> None:
    metadata = spy.objects[path]["metadata"]  # type: ignore[index]
    metadata.setdefault("annotations", {})[KEY] = value


def _patches(spy: ContainSpy, path: str) -> list[list[dict[str, object]]]:
    return [ops for method, at, ops in spy.calls if method == "PATCH" and at == path]


def _uid_test(uid: str) -> dict[str, object]:
    return {"op": "test", "path": "/metadata/uid", "value": uid}


_MAX = {"selectPolicy": "Max", "stabilizationWindowSeconds": 0}
_BEHAVIOUR = {"scaleUp": dict(_MAX), "scaleDown": {"selectPolicy": "Max"}}


def test_each_pin_records_its_prior_value_in_the_same_patch() -> None:
    """One JSON patch per object: the uid test, a test of the prior value, the pin and the
    annotation that records the prior value."""
    spy = _spy(deployment={"paused": False}, hpa={"behavior": copy.deepcopy(_BEHAVIOUR)})
    cluster = _cluster(spy)
    assert pins.pin_deployment(cluster, SESSION) == pins.DEPLOYMENT_PINNED
    assert pins.pin_hpa(cluster, SESSION) == pins.HPA_PINNED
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


def test_a_pin_of_a_field_the_object_omits_tests_its_resource_version() -> None:
    """JSON patch cannot test that a field is absent: a Deployment that omits ``paused`` and an
    HPA with no behaviour are tested by their resource version, so a change since the read fails
    the patch. The HPA gets both directions Disabled and the API fills in the rest."""
    spy = _spy()
    # another annotation map is there: the record is added under it
    spy.objects[DEPLOY_PATH]["metadata"]["annotations"] = {"owner/x": "1"}  # type: ignore[index]
    cluster = _cluster(spy)
    assert pins.pin_deployment(cluster, SESSION) == pins.DEPLOYMENT_PINNED
    assert pins.pin_hpa(cluster, SESSION) == pins.HPA_PINNED
    [deployment] = _patches(spy, DEPLOY_PATH)
    assert deployment == [
        _uid_test(DEPLOY.uid),
        {"op": "test", "path": "/metadata/resourceVersion", "value": "41"},
        {"op": "add", "path": "/spec/paused", "value": True},
        {"op": "add", "path": KEY_PATH, "value": '{"paused":false}'},
    ]
    [hpa] = _patches(spy, HPA_PATH)
    disabled = {"selectPolicy": "Disabled"}
    assert hpa == [
        _uid_test(HPA.uid),
        {"op": "test", "path": "/metadata/resourceVersion", "value": "42"},
        {
            "op": "add",
            "path": "/spec/behavior",
            "value": {"scaleUp": disabled, "scaleDown": disabled},
        },
        {"op": "test", "path": "/metadata/annotations", "value": None},
        {"op": "add", "path": "/metadata/annotations", "value": {KEY: '{"behavior":null}'}},
    ]


def test_an_already_paused_deployment_stays_paused() -> None:
    """ADR-016 item 9: the prior value is recorded as paused, so the release leaves it paused."""
    spy = _spy(deployment={"paused": True})
    cluster = _cluster(spy)
    assert pins.pin_deployment(cluster, SESSION) == pins.DEPLOYMENT_PINNED
    [ops] = _patches(spy, DEPLOY_PATH)
    assert {"op": "test", "path": "/spec/paused", "value": True} in ops
    assert ops[-1]["value"] == {KEY: '{"paused":true}'}
    spy.calls.clear()
    spy.objects[DEPLOY_PATH]["metadata"]["annotations"] = {KEY: '{"paused":true}'}  # type: ignore[index]
    assert pins.release_deployment(cluster, SESSION) == pins.DEPLOYMENT_RELEASED
    [release] = _patches(spy, DEPLOY_PATH)
    assert not any(op["path"] == "/spec/paused" and op["op"] != "test" for op in release)


def test_a_pin_the_session_already_made_is_not_written_again() -> None:
    """A second pin would record the pinned value as the prior one: it writes nothing."""
    spy = _spy(deployment={"paused": True}, hpa={"behavior": copy.deepcopy(_BEHAVIOUR)})
    _annotated(spy, DEPLOY_PATH, '{"paused":false}')
    _annotated(spy, HPA_PATH, '{"scaleDown":"Max","scaleUp":"Max"}')
    cluster = _cluster(spy)
    assert pins.pin_deployment(cluster, SESSION) == pins.DEPLOYMENT_PIN_PRESENT
    assert pins.pin_hpa(cluster, SESSION) == pins.HPA_PIN_PRESENT
    assert spy.calls == []


def _ready(status: str) -> dict[str, Any]:
    return {"status": {"phase": "Running", "conditions": [{"type": "Ready", "status": status}]}}


@pytest.mark.parametrize("status", ["False", "Unknown"])
def test_pin_replicaset_is_declared_ineffective_on_a_notready_pod(status: str) -> None:
    """Deletion cost does not protect a NotReady pod (ADR-013 item 1); the code never says
    pinned, and nothing is written."""
    spy = _spy(pod=_ready(status))
    code = pins.pin_replicaset(_cluster(spy), SESSION)
    assert code == pins.PIN_REPLICASET_INEFFECTIVE_NOTREADY == "pin_replicaset_ineffective_notready"
    assert "pinned" not in code
    assert spy.calls == []


def test_pin_replicaset_never_writes_the_deletion_cost() -> None:
    """ADR-015 item 6, amended on 2026-12-14: the actuator may not write the pod deletion cost
    (with a scale-down it would let the ReplicaSet remove the quarantined pod). On a Ready pod the
    verb declares that the ReplicaSet is not pinned, and writes nothing."""
    for pod in (_ready("True"), {}):
        spy = _spy(pod=pod)
        code = pins.pin_replicaset(_cluster(spy), SESSION)
        assert "pinned" not in code
        assert spy.calls == []
    assert pins.pin_replicaset(_cluster(_spy(pod=_ready("True"))), SESSION) == (
        pins.PIN_REPLICASET_NOT_ADMITTED
    )
    assert pins.pin_replicaset(_cluster(_spy(pod={})), SESSION) == (
        pins.PIN_REPLICASET_INEFFECTIVE_NOTREADY
    )  # no Ready condition is not Ready


def test_release_restores_the_prior_value_and_removes_the_record() -> None:
    spy = _spy(deployment={"paused": True}, hpa={"behavior": copy.deepcopy(_BEHAVIOUR)})
    behaviour = spy.objects[HPA_PATH]["spec"]["behavior"]  # type: ignore[index]
    behaviour["scaleUp"]["selectPolicy"] = behaviour["scaleDown"]["selectPolicy"] = "Disabled"
    _annotated(spy, DEPLOY_PATH, '{"paused":false}')
    _annotated(spy, HPA_PATH, '{"scaleDown":"Max","scaleUp":"Max"}')
    cluster = _cluster(spy)
    assert pins.release_deployment(cluster, SESSION) == pins.DEPLOYMENT_RELEASED
    assert pins.release_hpa(cluster, SESSION) == pins.HPA_RELEASED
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


def test_the_release_of_an_hpa_that_had_no_behaviour_removes_it() -> None:
    disabled = {"selectPolicy": "Disabled"}
    spy = _spy(hpa={"behavior": {"scaleUp": dict(disabled), "scaleDown": dict(disabled)}})
    _annotated(spy, HPA_PATH, '{"behavior":null}')
    assert pins.release_hpa(_cluster(spy), SESSION) == pins.HPA_RELEASED
    [hpa] = _patches(spy, HPA_PATH)
    assert hpa[1:] == [
        {"op": "test", "path": KEY_PATH, "value": '{"behavior":null}'},
        {"op": "test", "path": "/spec/behavior/scaleUp/selectPolicy", "value": "Disabled"},
        {"op": "test", "path": "/spec/behavior/scaleDown/selectPolicy", "value": "Disabled"},
        {"op": "remove", "path": "/spec/behavior"},
        {"op": "remove", "path": KEY_PATH},
    ]


def test_release_is_idempotent() -> None:
    """With no record of the session's pin (never pinned, or released already) a release writes
    nothing and answers the same code every time."""
    spy = _spy(deployment={"paused": True}, hpa={"behavior": copy.deepcopy(_BEHAVIOUR)})
    cluster = _cluster(spy)
    for _ in range(2):
        assert pins.release_deployment(cluster, SESSION) == pins.DEPLOYMENT_PIN_ABSENT
        assert pins.release_hpa(cluster, SESSION) == pins.HPA_PIN_ABSENT
    assert spy.calls == []


def test_release_does_not_overwrite_a_value_changed_since_the_pin() -> None:
    """Someone resumed the Deployment or moved the HPA's policy: the release leaves the value as
    it is, says so, and removes only its own record (tested), so a second release converges."""
    spy = _spy(deployment={"paused": False}, hpa={"behavior": copy.deepcopy(_BEHAVIOUR)})
    _annotated(spy, DEPLOY_PATH, '{"paused":false}')
    _annotated(spy, HPA_PATH, '{"scaleDown":"Max","scaleUp":"Max"}')
    cluster = _cluster(spy)
    assert pins.release_deployment(cluster, SESSION) == pins.DEPLOYMENT_PIN_CHANGED
    assert pins.release_hpa(cluster, SESSION) == pins.HPA_PIN_CHANGED
    assert _patches(spy, DEPLOY_PATH) == [
        [
            _uid_test(DEPLOY.uid),
            {"op": "test", "path": KEY_PATH, "value": '{"paused":false}'},
            {"op": "remove", "path": KEY_PATH},
        ]
    ]
    assert _patches(spy, HPA_PATH) == [
        [
            _uid_test(HPA.uid),
            {"op": "test", "path": KEY_PATH, "value": '{"scaleDown":"Max","scaleUp":"Max"}'},
            {"op": "remove", "path": KEY_PATH},
        ]
    ]


@pytest.mark.parametrize(
    "record",
    ["", "x", "[]", '{"paused":"no"}', '{"paused":false,"x":1}', json.dumps({"paused": None})],
)
def test_a_deployment_record_of_another_shape_is_not_acted_on(record: str) -> None:
    """The record is on an object others can annotate: one of another shape is never read as a
    prior value; nothing is written."""
    spy = _spy(deployment={"paused": True})
    _annotated(spy, DEPLOY_PATH, record)
    cluster = _cluster(spy)
    assert pins.release_deployment(cluster, SESSION) == pins.DEPLOYMENT_PIN_UNREADABLE
    assert pins.pin_deployment(cluster, SESSION) == pins.DEPLOYMENT_PIN_UNREADABLE
    assert spy.calls == []


@pytest.mark.parametrize(
    "record",
    [
        "",
        '{"behavior":{}}',
        '{"scaleUp":"Max"}',
        '{"scaleUp":"Max","scaleDown":"Sideways"}',
        '{"scaleUp":"Max","scaleDown":"Max","behavior":null}',
    ],
)
def test_an_hpa_record_of_another_shape_is_not_acted_on(record: str) -> None:
    disabled = {"selectPolicy": "Disabled"}
    spy = _spy(hpa={"behavior": {"scaleUp": dict(disabled), "scaleDown": dict(disabled)}})
    _annotated(spy, HPA_PATH, record)
    cluster = _cluster(spy)
    assert pins.release_hpa(cluster, SESSION) == pins.HPA_PIN_UNREADABLE
    assert pins.pin_hpa(cluster, SESSION) == pins.HPA_PIN_UNREADABLE
    assert spy.calls == []


def test_an_hpa_with_one_direction_only_is_not_pinned() -> None:
    """The API fills in both directions of a behaviour: one missing is not an HPA as served, and
    the pin would not be admitted (both Disabled, every other field kept)."""
    spy = _spy(hpa={"behavior": {"scaleDown": {"selectPolicy": "Max"}}})
    assert pins.pin_hpa(_cluster(spy), SESSION) == pins.HPA_PIN_NOT_APPLICABLE
    assert spy.calls == []


def test_the_pin_codes_are_identifier_codes() -> None:
    from bladerunner.k8s.actuator import Outcome

    codes = {
        pins.DEPLOYMENT_PINNED,
        pins.DEPLOYMENT_PIN_PRESENT,
        pins.DEPLOYMENT_PIN_UNREADABLE,
        pins.DEPLOYMENT_RELEASED,
        pins.DEPLOYMENT_PIN_ABSENT,
        pins.DEPLOYMENT_PIN_CHANGED,
        pins.HPA_PINNED,
        pins.HPA_PIN_PRESENT,
        pins.HPA_PIN_UNREADABLE,
        pins.HPA_PIN_NOT_APPLICABLE,
        pins.HPA_RELEASED,
        pins.HPA_PIN_ABSENT,
        pins.HPA_PIN_CHANGED,
        pins.PIN_REPLICASET_NOT_ADMITTED,
        pins.PIN_REPLICASET_INEFFECTIVE_NOTREADY,
    }
    assert len(codes) == 15
    for code in codes:
        Outcome(True, code)
