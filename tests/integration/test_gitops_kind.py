# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""ADR-016 item 8 on kind-bladerunner, without Flux: what the actuator does with an object that
carries Flux's labels, and what ``bladerunner-actuator-writes`` admits of the annotation. Whether the
annotation holds Flux was measured apart, with a real one (TASK-016, b0flux).

The pins and the release are the actuator's own (``k8s.pins``), with its credentials and the
contain Role made from the granter's reads; what must be refused is a server dry-run."""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from bladerunner.k8s import pins
from bladerunner.k8s.client import ApiConfig, KubeClient
from bladerunner.k8s.contain import ScopedCluster
from bladerunner.k8s.contain_scope import resolve_scope
from bladerunner.k8s.session_rbac import CONTAIN, contain_role, session_binding
from bladerunner.policy.capability import (
    DEFAULT_ORDER_TTL_S,
    KIND_ACT,
    NARROW,
    SUSPEND_DEADLINE_S,
    SUSPEND_ORDER_TTL_S,
    OrderIsolation,
    OrderObject,
    OrderScope,
    OrderTarget,
    new_order,
)
from tests.integration.cluster import AGENTS, SYSTEM, Cluster
from tests.integration.test_actuator_writes_kind import (
    GRANTER,
    Contained,
    _as_actuator,
    _denied_by_the_policy,
    _deployment,
    _hpa,
    _pod_of,
)
from tests.integration.test_release_kind import (
    Desk,
    _as_it_was,
    _contain,
    _contained_unanswered,
    _hunted,
    _local_desk,
    _steps,
    desk,
)
from tests.integration.test_rungs_kind import Scene, _finished, scene, urls

__all__ = ["desk", "scene", "urls"]  # fixtures

pytestmark = pytest.mark.integration

FLUX = "kustomize.toolkit.fluxcd.io"
RECONCILE = f"{FLUX}/reconcile"
LABELS = {f"{FLUX}/name": "it-app", f"{FLUX}/namespace": "flux-system"}
KINDS = ("deployment", "hpa")
DISABLED = {"selectPolicy": "Disabled"}
PIN: dict[str, dict[str, Any]] = {
    "deployment": {"paused": True},
    "hpa": {"behavior": {"scaleUp": DISABLED, "scaleDown": DISABLED}},
}


@pytest.fixture
def workload(
    cluster: Cluster, request: pytest.FixtureRequest
) -> Iterator[tuple[Contained, ScopedCluster]]:
    """A Deployment and its HPA in ``agents``, with the labels the test asks for, and the
    actuator's hands on them."""
    labels: dict[str, str] = getattr(request, "param", LABELS)
    name, session_id = f"it-go-{secrets.token_hex(3)}", f"hs-{secrets.token_hex(8)}"
    objects = [_deployment(name, cluster.image()), _hpa(name)]
    try:
        for obj in objects:
            obj["metadata"]["labels"] = labels
            made = cluster.create(obj)
            assert made.returncode == 0, made.stderr
        pod = _pod_of(cluster, name)
        uid = str(cluster.get("pod", pod, "-n", AGENTS)["metadata"]["uid"])
        scope = resolve_scope(cluster.client("bladerunner-granter", SYSTEM), AGENTS, pod, uid)
        held = "gitops_object_held" if labels == LABELS else "no_sign_of_flux"
        assert scope.answer(session_id)["gitops"] == dict.fromkeys(KINDS, held)
        now = datetime.now(timezone.utc)
        expires = int((now + timedelta(hours=1)).timestamp())
        parts: dict[str, Any] = {"session_id": session_id, "namespace": AGENTS}
        role = contain_role(**parts, scope=scope, expires_at=expires)
        binding = session_binding(**parts, mode=CONTAIN, target_pod=pod, expires_at=expires)
        for obj in (role, binding):
            done = cluster.create(obj, as_user=GRANTER)
            assert done.returncode == 0, done.stderr
        owners = {
            key: OrderObject(owner.name, owner.uid)
            for key in ("pod", "replicaset", *KINDS)
            if (owner := getattr(scope, key)) is not None
        }
        order = new_order(
            kind=KIND_ACT,
            session_id=session_id,
            decision_id="dc-1",
            action="suspend",
            target=OrderTarget("Pod", AGENTS, pod, uid),
            now=now.timestamp(),
            ttl_s=DEFAULT_ORDER_TTL_S,
            scope=OrderScope(**owners, gitops=scope.gitops),
            isolation=OrderIsolation(NARROW),
        )
        client = cluster.client("bladerunner-actuator", SYSTEM)
        hands = ScopedCluster(client, order, lambda _w: None, lambda: None, lambda _e: None)
        yield Contained(session_id, name, name, pod), hands
    finally:
        for kind in ("rolebinding", "role"):
            cluster.kubectl(
                "delete", kind, f"br-{session_id}-contain", "-n", AGENTS, "--ignore-not-found"
            )
        for kind in ("hpa", "deployment"):
            cluster.kubectl("delete", kind, name, "-n", AGENTS, "--ignore-not-found")


def _found(cluster: Cluster, kind: str, name: str) -> tuple[dict[str, Any], dict[str, str]]:
    found = cluster.get(kind, name, "-n", AGENTS)
    return found["spec"], found["metadata"].get("annotations", {})


def _try(cluster: Cluster, kind: str, name: str, patch: dict[str, Any]) -> tuple[bool, str]:
    return _as_actuator(cluster, "patch", kind, name, "--type=merge", "-p", json.dumps(patch))


def _annotate(value: object, **spec: Any) -> dict[str, Any]:
    patch: dict[str, Any] = {"metadata": {"annotations": {RECONCILE: value}}}
    return {**patch, "spec": spec} if spec else patch


def _pin(hands: ScopedCluster, session_id: str) -> dict[str, pins.PinResult]:
    return {
        "deployment": pins.pin_deployment(hands, session_id),
        "hpa": pins.pin_hpa(hands, session_id),
    }


def test_the_annotation_goes_with_the_pin_and_is_released_before_it(
    cluster: Cluster, workload: tuple[Contained, ScopedCluster]
) -> None:
    contained, hands = workload
    before = {kind: _found(cluster, kind, contained.deployment)[0] for kind in KINDS}
    for kind, result in _pin(hands, contained.session_id).items():
        assert (result.code, result.gitops) == (f"{kind}_pinned", f"{kind}_gitops_held")
        assert _found(cluster, kind, contained.deployment)[1][RECONCILE] == "disabled"
    for kind in KINDS:
        assert pins.release_gitops(hands, kind, ours=True) == "gitops_released"
        spec, annotations = _found(cluster, kind, contained.deployment)
        assert RECONCILE not in annotations
        held = spec["paused"] if kind == "deployment" else spec["behavior"]["scaleUp"]
        assert held is True or held["selectPolicy"] == "Disabled"  # the pin is still there
        assert pins.release_gitops(hands, kind, ours=True) == "gitops_absent"  # and again
    session = contained.session_id
    assert pins.release_deployment(hands, session, False) == "deployment_released"
    assert pins.release_hpa(hands, session, {}) == "hpa_released"
    for kind in KINDS:
        spec, annotations = _found(cluster, kind, contained.deployment)
        assert not any(key.startswith(("bladerunner.io/", FLUX)) for key in annotations)
        spec.pop("paused", None)
        assert spec == before[kind]


@pytest.mark.parametrize(
    "workload", [{}, {f"{FLUX}/name": "it-app"}, {"app.kubernetes.io/managed-by": "Helm"}],
    indirect=True, ids=["no_label", "one_label", "helm"],
)  # fmt: skip
def test_gitops_annotation_only_on_flux_managed_objects(
    cluster: Cluster, workload: tuple[Contained, ScopedCluster]
) -> None:
    contained, hands = workload
    for kind, result in _pin(hands, contained.session_id).items():
        assert (result.code, result.gitops) == (f"{kind}_pinned", None)
        assert RECONCILE not in _found(cluster, kind, contained.deployment)[1]
        # Nor would the admission let a compromised actuator write it there.
        _denied_by_the_policy(_try(cluster, kind, contained.deployment, _annotate("disabled")))


def test_an_annotation_of_the_owners_is_kept(
    cluster: Cluster, workload: tuple[Contained, ScopedCluster]
) -> None:
    contained, hands = workload
    name, values = contained.deployment, {"deployment": "disabled", "hpa": "enabled"}
    for kind, value in values.items():
        cluster.kubectl("annotate", kind, name, "-n", AGENTS, f"{RECONCILE}={value}")
    results = _pin(hands, contained.session_id)
    assert results["deployment"].gitops == "deployment_gitops_already_held"
    assert results["hpa"].gitops == "hpa_gitops_not_held"
    for kind, value in values.items():
        assert pins.release_gitops(hands, kind, ours=False) == "gitops_not_needed"
        assert _found(cluster, kind, name)[1][RECONCILE] == value
    # Another value than ours is nobody's to take away.
    _denied_by_the_policy(_try(cluster, "hpa", name, _annotate(None)))


def test_the_admission_takes_one_key_and_one_value_with_the_pin_only(
    cluster: Cluster, workload: tuple[Contained, ScopedCluster]
) -> None:
    contained, _ = workload
    name = contained.deployment
    for kind in KINDS:
        admitted, error = _try(cluster, kind, name, _annotate("disabled", **PIN[kind]))
        assert admitted, error
        _denied_by_the_policy(_try(cluster, kind, name, _annotate("disabled")))  # with no pin
        _denied_by_the_policy(_try(cluster, kind, name, _annotate("enabled", **PIN[kind])))
        for other in (f"{FLUX}/prune", f"{FLUX}/ssa", "reconcile.fluxcd.io/requestedAt"):
            patch = {"metadata": {"annotations": {other: "disabled"}}, "spec": PIN[kind]}
            _denied_by_the_policy(_try(cluster, kind, name, patch))
        both = {"metadata": {"labels": {f"{FLUX}/name": "other"}}, "spec": PIN[kind]}
        _denied_by_the_policy(_try(cluster, kind, name, both))  # nor Flux's own labels
    _denied_by_the_policy(_try(cluster, "pod", contained.pod, _annotate("disabled")))


def test_the_admission_cannot_tell_a_frozen_object_that_a_compromised_actuator_unpinned(
    cluster: Cluster, workload: tuple[Contained, ScopedCluster]
) -> None:
    """The limit SECURITY declares: the pin is asked for when the annotation is written, and undoing
    it later with the annotation left is what a release does where it was the owner's."""
    contained, hands = workload
    _pin(hands, contained.session_id)
    assert pins.release_deployment(hands, contained.session_id, False) == "deployment_released"
    spec, annotations = _found(cluster, "deployment", contained.deployment)
    assert (spec.get("paused", False), annotations[RECONCILE]) == (False, "disabled")


# --- the whole session ------------------------------------------------------------------------


def _annotations(cluster: Cluster, name: str) -> list[str | None]:
    return [_found(cluster, kind, name)[1].get(RECONCILE) for kind in KINDS]


@pytest.mark.parametrize("path", ["label_removed", "second_suspension"])
def test_an_annotation_whose_answer_was_lost_is_never_said_to_be_nobodys(
    cluster: Cluster,
    desk: Desk,
    scene: Scene,
    monkeypatch: pytest.MonkeyPatch,
    path: str,
) -> None:
    """G-I1: the suspension is applied, its answer is lost, and whoever edits the objects undoes the
    pins and their records. With a label less, or after a second suspension that takes our
    annotation for its owner's, the release stops until a person looks."""
    session, name, pod = _hunted(cluster, desk, scene, LABELS)
    session_id = session.info.session_id
    _contained_unanswered(desk, session, pod, monkeypatch)
    assert _annotations(cluster, name) == ["disabled", "disabled"]
    cluster.kubectl("rollout", "resume", f"deployment/{name}", "-n", AGENTS)
    cluster.kubectl(
        "patch", "hpa", name, "-n", AGENTS, "--type=merge", "-p", '{"spec":{"behavior":null}}'
    )
    for kind in KINDS:
        cluster.kubectl("annotate", kind, name, "-n", AGENTS, f"bladerunner.io/pin-{session_id}-")
        if path == "label_removed":
            cluster.kubectl("label", kind, name, "-n", AGENTS, f"{FLUX}/name-")
    time.sleep(SUSPEND_ORDER_TTL_S + 5)  # the lost order keeps the session's turn until it expires
    if path == "second_suspension":
        _contain(desk, session, pod)
        notes = _finished(desk.hunt, session_id)["notes"]
        assert {"deployment_gitops_already_held", "hpa_gitops_already_held"} <= set(notes), notes
    found = desk.release(session_id, desk.request(session_id))
    assert found["state"] == "partial", found
    assert _steps(found)[3:] == [("gitops_release_prior_unknown", False)], found
    assert _annotations(cluster, name) == ["disabled", "disabled"]
    for kind in KINDS:  # the runbook: a person, who knows that it is not the owner's
        cluster.kubectl("annotate", kind, name, "-n", AGENTS, f"{RECONCILE}-")
    found = desk.release(session_id, desk.request(session_id))
    assert found["state"] == "released", found
    _as_it_was(cluster, name, session_id)


class _Late(KubeClient):
    """The actuator's client. Once ``armed``, the second object that gives back its annotation
    answers when the release has no time left."""

    armed, removed = 0.0, 0

    def patch(self, path: str, ops: Any) -> Any:
        answer = super().patch(path, ops)
        if self.armed and any(op["op"] == "remove" and "reconcile" in op["path"] for op in ops):
            self.removed += 1
            if self.removed == len(KINDS):
                time.sleep(max(0.0, self.armed + SUSPEND_DEADLINE_S + 1 - time.monotonic()))
        return answer


@pytest.fixture
def late_desk(
    cluster: Cluster,
    urls: tuple[str, str],
    tmp_path: Path,
    approval_keys: dict[str, Path],
) -> Iterator[tuple[Desk, _Late]]:
    config: ApiConfig = cluster.client("bladerunner-actuator", SYSTEM)._config
    client = _Late(config)
    with _local_desk(cluster, urls, tmp_path, approval_keys, client) as local:
        yield local, client


def test_a_release_whose_deadline_passes_after_the_annotation_leaves_the_pins(
    cluster: Cluster,
    late_desk: tuple[Desk, _Late],
    scene: Scene,
) -> None:
    """Nothing is written past the deadline: Flux may act on the objects again, the pins and their
    records are there, the evidence says the last step seen and that the end is unknown, since the
    next may have begun, and another signature ends it."""
    local, client = late_desk
    session, name, pod = _hunted(cluster, local, scene, LABELS)
    session_id = session.info.session_id
    _contain(local, session, pod)
    assert _annotations(cluster, name) == ["disabled", "disabled"]
    request = local.request(session_id)
    client.armed = time.monotonic()
    found = local.release(session_id, request)
    print(f"late release on kind: {found}")
    client.armed = 0.0
    assert (found["state"], found["detail"]) == ("unknown", "partial_deadline_exceeded"), found
    assert _steps(found)[3] == ("gitops_released", True), found
    assert not any(done for code, done in _steps(found)[4:]), found
    assert _annotations(cluster, name) == [None, None]
    key = f"bladerunner.io/pin-{session_id}"
    spec, annotations = _found(cluster, "deployment", name)
    assert spec["paused"] is True and key in annotations
    spec, annotations = _found(cluster, "hpa", name)
    assert spec["behavior"]["scaleUp"]["selectPolicy"] == "Disabled" and key in annotations
    found = local.release(session_id, local.request(session_id))
    assert found["state"] == "released", found
    _as_it_was(cluster, name, session_id)
