# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""An engine process that dies, and a controller pod made again, on kind-bladerunner (TASK-026, the
security review of D25 and D26, K6 and K7): the sessions are left revoked, contained and declared,
and where the evidence went with the pod, the granter's reaper ends the rights.

They end the engine, so they are a group of their own (``engine_death``, a row of the gate:
``scripts/verify.py``), one after the other and after every other kind test. The order in this file
matters: the kubelet makes a container that keeps dying wait longer each time (10 s, 20 s, up to 5
minutes), and only the new pod of the last test starts again from none.
"""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import Callable
from typing import Any

import pytest

from bladerunner.k8s import ephemeral
from bladerunner.k8s.session_rbac import binding_name, isolation_name, role_name
from tests.integration import test_detectors_kind as det
from tests.integration.cluster import AGENTS, SYSTEM, Cluster
from tests.integration.conftest import Pods
from tests.integration.contain import (
    ACTUATOR,
    CALICO_POLICIES,
    create_as_actuator,
    grant_contain,
    granter_sender,
    isolation_policy,
    on_node,
    present,
    remove_session,
)
from tests.integration.test_ephemeral_kind import (
    _events,
    _start,
    _until,
    ctl,
    one_session_at_a_time,
)

arena_mounted = det.arena_mounted  # a fixture: the test of the detectors' proposal needs the arena

__all__ = ["arena_mounted", "one_session_at_a_time"]  # fixtures

pytestmark = pytest.mark.engine_death

CONTROLLER_POD = ("-n", SYSTEM, "-l", "app.kubernetes.io/name=bladerunner-controller")
QUARANTINE = "bladerunner.io/quarantine"


def _bound(cluster: Cluster, session_id: str, mode: str) -> bool:
    return present(cluster, "rolebinding", binding_name(session_id, mode))


def _contained(cluster: Cluster, pods: Pods, prefix: str, ttl_s: int) -> tuple[str, str]:
    """A session of the deployed engine whose target was isolated with its contain grant."""
    name = f"{prefix}-{secrets.token_hex(3)}"
    uid = pods.run(name)
    opened = ctl(
        cluster, "hunt", "start", "--namespace", AGENTS, "--name", name,
        "--ttl", str(ttl_s), "--actor", "it-operator",
    )  # fmt: skip
    session_id = str(opened["session_id"])
    _until(lambda: _bound(cluster, session_id, "observe"), 30, "the observe binding")
    with granter_sender(cluster) as sender:
        grant_contain(sender, session_id, name, uid, int(time.time()) + ttl_s)
    admitted, error = create_as_actuator(cluster, isolation_policy(session_id))
    assert admitted, error
    cluster.kubectl(
        "label", "pod", name, "-n", AGENTS, f"{QUARANTINE}={session_id}", f"--as={ACTUATOR}"
    )
    return name, session_id


def _still_contained(cluster: Cluster, pods: Pods, name: str, session_id: str) -> bool:
    labels = pods.get(name)["metadata"].get("labels", {})
    return labels.get(QUARANTINE) == session_id and present(
        cluster, CALICO_POLICIES, isolation_name(session_id)
    )


def _engine(cluster: Cluster) -> tuple[int, bool]:
    """The engine container's restarts, and whether it is ready."""
    (pod,) = cluster.get("pods", *CONTROLLER_POD)["items"]
    (status,) = [s for s in pod["status"]["containerStatuses"] if s["name"] == "engine"]
    return int(status["restartCount"]), bool(status["ready"])


def _kill_the_engine(cluster: Cluster) -> None:
    before, _ = _engine(cluster)
    (pod,) = cluster.get("pods", *CONTROLLER_POD)["items"]
    (status,) = [s for s in pod["status"]["containerStatuses"] if s["name"] == "engine"]
    container = str(status["containerID"]).removeprefix("containerd://")
    # SIGKILL from the node: it closes nothing in order
    on_node(str(pod["spec"]["nodeName"]), "crictl", "stop", "--timeout", "0", container)
    # the kubelet's back-off grows with each one: 10 s, 20 s, up to 5 minutes
    _until(lambda: _engine(cluster) == (before + 1, True), 400, "the engine to restart")


def _orphan(cluster: Cluster, session_id: str) -> dict[str, Any]:
    """The orphan as the engine says it: empty if it knows of none, which is not what it is while
    nobody, or the controller alone, answers."""
    done = ctl(cluster, "status", check=False)
    engine = json.loads(done.stdout)["engine"] if done.returncode == 0 else "no answer"
    if not isinstance(engine, dict):  # the controller is up, and says that the engine is not yet
        return {"unanswered": engine}
    found = engine["orphans"]
    return next((dict(o) for o in found if o["session_id"] == session_id), {})


def test_the_revoke_of_an_orphan_waits_for_a_granter_that_is_down(
    cluster: Cluster, pods: Pods
) -> None:
    """First: the engine must come back while the granter is still down, and the kubelet makes it
    wait longer after each death."""
    _, session_id = _contained(cluster, pods, "it-k6-down", 3600)
    granter = "deploy/bladerunner-granter"

    def scale(replicas: int) -> None:
        cluster.kubectl("scale", granter, "-n", SYSTEM, f"--replicas={replicas}")

    try:
        scale(0)
        _kill_the_engine(cluster)
        _until(lambda: _orphan(cluster, session_id).get("revoke") == "asked", 60, "the orphan")
        assert session_id in ctl(cluster, "status")["engine"]["pending_revokes"]
        assert _bound(cluster, session_id, "observe")
        scale(1)
        cluster.kubectl("rollout", "status", granter, "-n", SYSTEM, "--timeout=170s")
        _until(
            lambda: _orphan(cluster, session_id).get("revoke") == "revoked", 90, "the late revoke"
        )
        assert session_id not in ctl(cluster, "status")["engine"]["pending_revokes"]
        assert not _bound(cluster, session_id, "observe")
    finally:
        scale(1)
        cluster.kubectl("rollout", "status", granter, "-n", SYSTEM, "--timeout=170s")
        remove_session(cluster, session_id)


def test_an_engine_that_dies_leaves_its_session_revoked_contained_and_declared(
    cluster: Cluster, pods: Pods
) -> None:
    name, session_id = _contained(cluster, pods, "it-k6", 3600)
    try:
        for _ in range(5):
            _kill_the_engine(cluster)
            _until(
                lambda: (
                    _orphan(cluster, session_id).get("revoke") in ("revoked", "nothing_granted")
                ),
                60,
                "the orphan's revoke",
            )
        assert not _bound(cluster, session_id, "observe")
        assert not _bound(cluster, session_id, "contain")
        assert _still_contained(cluster, pods, name, session_id)
        events = _events(cluster, session_id)
        restarts = [e for e in events if e["type"] == "engine_restarted"]
        assert len(restarts) == 1 and events[-1] == restarts[0]
        assert restarts[0]["payload"]["containment"] == "not_watched"
        assert _orphan(cluster, session_id)["event"].startswith("events/")
    finally:
        remove_session(cluster, session_id)


@pytest.mark.usefixtures("arena_mounted")
def test_engine_restart_revokes_orphan_session_bindings_and_roles_in_kind(
    cluster: Cluster, pods: Pods
) -> None:
    """A session with an open proposal of its detectors loses its rights with its engine, and the
    new engine proposes nothing for it."""
    name = det._run(cluster, pods, det.S1)
    session_id = _start(cluster, name)

    def none_left(kind: str, named: str) -> Callable[[], bool]:
        return lambda: not present(cluster, kind, named)

    det._go(cluster, name)
    det._only_proposes(cluster, session_id, det.CRED)
    sensor = ephemeral.sensor_name(session_id)
    assert present(cluster, "rolebinding", binding_name(session_id, "observe"))
    _kill_the_engine(cluster)
    _until(lambda: _orphan(cluster, session_id).get("revoke") == "revoked", 90, "the revoke")
    _until(none_left("rolebinding", binding_name(session_id, "observe")), 30, "the binding to go")
    _until(none_left("role", role_name(session_id)), 30, "the role to go")
    events = _events(cluster, session_id)
    (restarted,) = det._of(events, "session", "engine_restarted")
    assert events[-1] == restarted  # no verdict and no proposal after it
    assert sensor in json.dumps(pods.get(name)["spec"]["ephemeralContainers"])
    assert session_id not in {s["session_id"] for s in ctl(cluster, "status")["engine"]["sessions"]}


def test_a_controller_pod_made_again_leaves_the_containment_and_the_reaper_ends_the_rights(
    cluster: Cluster, pods: Pods
) -> None:
    """The evidence volume goes with the pod, so the new engine knows of no orphan (declared)."""
    name, session_id = _contained(cluster, pods, "it-k7", 180)
    try:
        cluster.kubectl("delete", "pod", *CONTROLLER_POD, "--wait=true")
        cluster.kubectl(
            "rollout", "status", "deploy/bladerunner-controller", "-n", SYSTEM, "--timeout=170s"
        )
        _until(lambda: "unanswered" not in _orphan(cluster, session_id), 60, "the new engine")
        assert _orphan(cluster, session_id) == {}
        _until(
            lambda: (
                not _bound(cluster, session_id, "observe")
                and not _bound(cluster, session_id, "contain")
            ),
            300,
            "the reaper to end the rights",
        )
        assert _still_contained(cluster, pods, name, session_id)
    finally:
        remove_session(cluster, session_id)
