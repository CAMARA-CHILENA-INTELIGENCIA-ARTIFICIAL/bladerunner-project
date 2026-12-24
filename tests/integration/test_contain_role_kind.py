# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""ADR-015 items 5 and 6 on kind-bladerunner: a session's contain Role, made by the real granter
from the scope its own reads resolve, lets the actuator write the target pod, its Deployment, its
HPA and the session's isolation policy, and nothing else.

In ``agents``: a Deployment of two replicas with an HPA (the target is one of its pods; the other
replica is a pod the Role must not name) and a second Deployment with its own HPA. The grant is
asked of the granter Deployment with a signed ``K_grant`` order marked promoted, as the engine
asks it after a signed promotion. Every write the actuator should not make is made for real and
must be refused (403 from RBAC, or the admission policy); every write it may make is a server
dry-run that must be admitted, so the refusals are not the cluster refusing everything."""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from bladerunner.k8s.client import Forbidden, KubeClient
from bladerunner.k8s.session_rbac import binding_name, isolation_name, role_name
from bladerunner.policy.capability import OrderTarget
from tests.integration.cluster import AGENTS, SYSTEM, Cluster
from tests.integration.contain import (
    ACTUATOR,
    CALICO_POLICIES,
    can_i,
    create_as_actuator,
    grant_contain,
    granter_sender,
    isolation_policy,
    present,
    remove_session,
    until,
)
from tests.integration.test_actuator_writes_kind import _deployment, _hpa

pytestmark = pytest.mark.integration

ISOLATION_VAP = "bladerunner-isolation-policy"
SHAPE_VAP = "bladerunner-isolation-shape"
PODS = f"/api/v1/namespaces/{AGENTS}/pods"
DEPLOYMENTS = f"/apis/apps/v1/namespaces/{AGENTS}/deployments"
HPAS = f"/apis/autoscaling/v2/namespaces/{AGENTS}/horizontalpodautoscalers"
REAPER_PERIOD_S = 15
REAPED_IN_S = 45  # the reaped session's contain grant expires this far ahead


@dataclass
class Contained:
    session_id: str
    deployment: str
    other_deployment: str
    target: str
    target_uid: str
    other_pod: str


def _pods_of(cluster: Cluster, app: str, count: int) -> list[dict[str, Any]]:
    deadline = time.monotonic() + 90
    while True:
        found = [
            p
            for p in cluster.get("pods", "-n", AGENTS, "-l", f"app={app}")["items"]
            if not p["metadata"].get("deletionTimestamp")
        ]
        if len(found) == count:
            return sorted(found, key=lambda p: str(p["metadata"]["name"]))
        assert time.monotonic() < deadline, f"{app}: {len(found)} pods, not {count}"
        time.sleep(1)


def _expiry(seconds: int) -> int:
    return int((datetime.now(timezone.utc) + timedelta(seconds=seconds)).timestamp())


@pytest.fixture(scope="module")
def workloads(cluster: Cluster) -> Iterator[tuple[str, str]]:
    name, other = f"it-cr-{secrets.token_hex(3)}", f"it-cr2-{secrets.token_hex(3)}"
    two = _deployment(name, cluster.image())
    two["spec"]["replicas"] = 2
    try:
        for obj in (two, _hpa(name), _deployment(other, cluster.image()), _hpa(other)):
            made = cluster.create(obj)
            assert made.returncode == 0, made.stderr
        yield name, other
    finally:
        for found in (name, other):
            cluster.kubectl("delete", "hpa", found, "-n", AGENTS, "--ignore-not-found")
            cluster.kubectl("delete", "deployment", found, "-n", AGENTS, "--ignore-not-found")


@pytest.fixture  # one contain grant per namespace (ADR-016 item 3): one per test
def contained(cluster: Cluster, workloads: tuple[str, str]) -> Iterator[Contained]:
    name, other = workloads
    target, other_pod = _pods_of(cluster, name, 2)
    _pods_of(cluster, other, 1)
    session_id = f"hs-{secrets.token_hex(8)}"
    pod, uid = str(target["metadata"]["name"]), str(target["metadata"]["uid"])
    try:
        with granter_sender(cluster) as sender:
            scope = grant_contain(sender, session_id, pod, uid, _expiry(3600))
        assert scope["pod"] == {"name": pod, "uid": uid}
        assert scope["deployment"]["name"] == name  # type: ignore[index]
        assert scope["hpa"]["name"] == name  # type: ignore[index]
        assert scope["isolation_policy"] == isolation_name(session_id)
        yield Contained(session_id, name, other, pod, uid, str(other_pod["metadata"]["name"]))
    finally:
        remove_session(cluster, session_id)


def _as_actuator(cluster: Cluster, *args: str, dry_run: bool = False) -> tuple[bool, str]:
    extra = ["--dry-run=server"] if dry_run else []
    done = cluster.kubectl(*args, "-n", AGENTS, f"--as={ACTUATOR}", *extra, check=False)
    return done.returncode == 0, done.stderr


@pytest.fixture(scope="module")
def actuator(cluster: Cluster) -> KubeClient:
    """The actuator's own client (a token of its ServiceAccount): a PATCH sent as it is, with no
    GET first (``kubectl patch`` reads the object, and that read is refused before the patch)."""
    return cluster.client("bladerunner-actuator", SYSTEM)


def _patch_is_forbidden(actuator: KubeClient, path: str, patch: dict[str, Any]) -> None:
    with pytest.raises(Forbidden) as refused:
        actuator.merge_patch(path, patch)
    assert refused.value.status == 403


def test_the_contain_role_is_bound_to_the_actuator(cluster: Cluster, contained: Contained) -> None:
    binding = cluster.get(
        "rolebinding", binding_name(contained.session_id, "contain"), "-n", AGENTS
    )
    assert binding["roleRef"]["name"] == role_name(contained.session_id, "contain")
    assert binding["subjects"] == [
        {
            "kind": "ServiceAccount",
            "name": "bladerunner-actuator",
            "namespace": "bladerunner-system",
        }
    ]


def test_the_contain_role_patches_only_the_target_pod(
    cluster: Cluster, contained: Contained, actuator: KubeClient
) -> None:
    assert can_i(cluster, ACTUATOR, "patch", f"pod/{contained.target}")
    assert not can_i(cluster, ACTUATOR, "patch", f"pod/{contained.other_pod}")  # the other replica
    assert not can_i(cluster, ACTUATOR, "patch", "pod/benign-agent")
    assert not can_i(cluster, ACTUATOR, "patch", "pods")  # no unnamed right
    label = f"bladerunner.io/quarantine={contained.session_id}"
    admitted, error = _as_actuator(cluster, "label", "pod", contained.target, label, dry_run=True)
    assert admitted, error
    quarantine = {"metadata": {"labels": {"bladerunner.io/quarantine": contained.session_id}}}
    _patch_is_forbidden(actuator, f"{PODS}/{contained.other_pod}", quarantine)
    labels = cluster.get("pod", contained.other_pod, "-n", AGENTS)["metadata"].get("labels", {})
    assert "bladerunner.io/quarantine" not in labels


def test_the_contain_role_patches_only_the_owner_deployment(
    cluster: Cluster, contained: Contained, actuator: KubeClient
) -> None:
    assert can_i(cluster, ACTUATOR, "patch", f"deployment.apps/{contained.deployment}")
    assert not can_i(cluster, ACTUATOR, "patch", f"deployment.apps/{contained.other_deployment}")
    assert not can_i(cluster, ACTUATOR, "patch", "deployment.apps")
    assert not can_i(cluster, ACTUATOR, "patch", "replicaset.apps")  # get only, on its own RS
    paused = {"spec": {"paused": True}}
    admitted, error = _as_actuator(
        cluster, "patch", "deployment", contained.deployment, "--type=merge",
        "-p", json.dumps(paused), dry_run=True,
    )  # fmt: skip
    assert admitted, error
    _patch_is_forbidden(actuator, f"{DEPLOYMENTS}/{contained.other_deployment}", paused)
    other = cluster.get("deployment", contained.other_deployment, "-n", AGENTS)
    assert other["spec"].get("paused") is not True


def test_the_contain_role_patches_only_the_owner_hpa(
    cluster: Cluster, contained: Contained, actuator: KubeClient
) -> None:
    hpa = "horizontalpodautoscaler.autoscaling"
    assert can_i(cluster, ACTUATOR, "patch", f"{hpa}/{contained.deployment}")
    assert not can_i(cluster, ACTUATOR, "patch", f"{hpa}/{contained.other_deployment}")
    assert not can_i(cluster, ACTUATOR, "patch", hpa)
    disabled = {"selectPolicy": "Disabled"}
    pin = {"spec": {"behavior": {"scaleUp": disabled, "scaleDown": disabled}}}
    admitted, error = _as_actuator(
        cluster, "patch", "hpa", contained.deployment, "--type=merge",
        "-p", json.dumps(pin), dry_run=True,
    )  # fmt: skip
    assert admitted, error
    _patch_is_forbidden(actuator, f"{HPAS}/{contained.other_deployment}", pin)
    other = cluster.get("hpa", contained.other_deployment, "-n", AGENTS)
    assert (
        "behavior" not in other["spec"]
        or other["spec"]["behavior"]["scaleUp"].get("selectPolicy") != "Disabled"
    )


def test_the_actuator_cannot_create_an_isolation_policy_of_another_shape(
    cluster: Cluster, contained: Contained
) -> None:
    session_id = contained.session_id
    renamed = isolation_policy(session_id)
    renamed["metadata"]["name"] = f"it-isolate-{secrets.token_hex(4)}"
    allow = [{"action": "Allow"}]
    for shape in (
        isolation_policy(session_id, selector="all()"),  # an open selector
        isolation_policy(session_id, selector=f"bladerunner.io/quarantine == 'hs-{'0' * 16}'"),
        isolation_policy(session_id, ingress=allow, egress=allow),  # Allow
        isolation_policy(session_id, egress=[{"action": "Pass"}]),
        isolation_policy(session_id, order=1000),
        renamed,  # another name
    ):
        admitted, error = create_as_actuator(cluster, shape, dry_run=True)
        assert not admitted, json.dumps(shape)
        assert ISOLATION_VAP in error or SHAPE_VAP in error, error
    admitted, error = create_as_actuator(cluster, isolation_policy(session_id), dry_run=True)
    assert admitted, error


def test_the_isolation_policy_of_the_session_is_admitted(
    cluster: Cluster, contained: Contained
) -> None:
    session_id = contained.session_id
    name = isolation_name(session_id)
    admitted, error = create_as_actuator(cluster, isolation_policy(session_id))
    assert admitted, error
    try:
        found = cluster.get(CALICO_POLICIES, name, "-n", AGENTS)
        assert found["spec"]["selector"] == f"bladerunner.io/quarantine == '{session_id}'"
        assert can_i(cluster, ACTUATOR, "get", f"{CALICO_POLICIES}/{name}")
        assert can_i(cluster, ACTUATOR, "delete", f"{CALICO_POLICIES}/{name}")
        assert not can_i(cluster, ACTUATOR, "delete", f"{CALICO_POLICIES}/it-other")
        assert not can_i(cluster, ACTUATOR, "patch", f"{CALICO_POLICIES}/{name}")
        assert not can_i(cluster, ACTUATOR, "create", "networkpolicies.networking.k8s.io")
        deleted, error = _as_actuator(cluster, "delete", CALICO_POLICIES, name)
        assert deleted, error
        assert not present(cluster, CALICO_POLICIES, name)
    finally:
        cluster.kubectl("delete", CALICO_POLICIES, name, "-n", AGENTS, "--ignore-not-found")


def _contain_objects(cluster: Cluster, session_id: str) -> list[bool]:
    return [
        present(cluster, "role", role_name(session_id, "contain")),
        present(cluster, "rolebinding", binding_name(session_id, "contain")),
    ]


def test_revoke_and_reaper_delete_the_contain_role_but_not_the_isolation_policy(
    cluster: Cluster, contained: Contained
) -> None:
    """Two more sessions on the same target: one revoked by its signed order, one left to the
    granter's reaper at its expiry. Each had put its isolation policy in place as the actuator;
    the granter deletes the Role and the binding and never a containment object."""
    revoked, reaped = (f"hs-{secrets.token_hex(8)}" for _ in range(2))
    remove_session(cluster, contained.session_id)  # only one contain grant per namespace
    try:
        with granter_sender(cluster) as sender:
            grant_contain(sender, revoked, contained.target, contained.target_uid, _expiry(3600))
            assert _contain_objects(cluster, revoked) == [True, True]
            admitted, error = create_as_actuator(cluster, isolation_policy(revoked))
            assert admitted, error
            sender.revoke(revoked)
            until(lambda: (revoked, "revoke", "revoked") in sender.outcomes(), 30, "the revoke")
            assert _contain_objects(cluster, revoked) == [False, False]
            assert present(cluster, CALICO_POLICIES, isolation_name(revoked))
            # Taken right before its grant, with room for the reads and the create below before
            # the reaper (every REAPER_PERIOD_S) may delete it.
            reaped_at = _expiry(REAPED_IN_S)
            grant_contain(sender, reaped, contained.target, contained.target_uid, reaped_at)
            assert _contain_objects(cluster, reaped) == [True, True]
            admitted, error = create_as_actuator(cluster, isolation_policy(reaped))
            assert admitted, error
        until(
            lambda: _contain_objects(cluster, reaped) == [False, False],
            max(0.0, reaped_at - time.time()) + REAPER_PERIOD_S + 30,
            "the reaper",
        )
        assert time.time() >= reaped_at  # not before its expiry
        assert present(cluster, CALICO_POLICIES, isolation_name(reaped))
        assert not can_i(cluster, ACTUATOR, "delete", f"{CALICO_POLICIES}/{isolation_name(reaped)}")
    finally:
        for session_id in (revoked, reaped):
            remove_session(cluster, session_id)


@pytest.mark.parametrize("gone", ["role", "rolebinding"])
def test_a_regrant_with_the_contain_grant_gone_is_scope_changed_and_regrants_observe(
    cluster: Cluster, contained: Contained, gone: str
) -> None:
    """The contain Role, or its binding, deleted out of band: a signed extension's regrant
    (marked promoted) answers ``scope_changed``, never an ok without the scope, and still makes
    observe fresh until the new expiry. Nothing contain-related is made again."""
    session_id = f"hs-{secrets.token_hex(8)}"
    observe = binding_name(session_id, "observe")
    remove_session(cluster, contained.session_id)  # only one contain grant per namespace
    try:
        with granter_sender(cluster) as sender:
            sender.register(
                session_id,
                lambda: OrderTarget(
                    kind="Pod", namespace=AGENTS, name=contained.target, uid=contained.target_uid
                ),
            )
            sender.grant_observe(session_id, _expiry(600))
            until(
                lambda: (session_id, "grant_observe", "granted") in sender.outcomes(),
                30,
                "the observe grant",
            )
            answer = sender.ask_contain(session_id, _expiry(600), wait_s=30)
            assert answer == ("granted", "granted")
            before = cluster.get("rolebinding", observe, "-n", AGENTS)["metadata"]["uid"]
            cluster.kubectl("delete", gone, role_name(session_id, "contain"), "-n", AGENTS)
            regrant = sender.ask_regrant(session_id, _expiry(1200), wait_s=30)
            assert regrant == ("refused", "scope_changed"), regrant
            assert sender.contain_scope(session_id) is not None  # the scope it was granted
        after = cluster.get("rolebinding", observe, "-n", AGENTS)["metadata"]
        assert after["uid"] != before  # observe was made fresh
        assert not present(cluster, gone, role_name(session_id, "contain"))
    finally:
        remove_session(cluster, session_id)
