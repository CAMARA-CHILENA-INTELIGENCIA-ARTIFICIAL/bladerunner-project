# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""A containment checked by two sources on kind-bladerunner, and looked at again (TASK-016 b11;
ADR-016 item 7). The engine runs here with the checker of the deployment: the deployed granter
reads the API with its own ServiceAccount, the pinned pod sensor is read by the controller's own
``PodSensors``, and the deployed actuator acts.

- Rung 1 is verified only with both sources; then a process that the kernel wakes when its
  parent is killed, which it asked for before the stop, is ``containment_lost``.
- A sensor that died is ``unverified``, never held and never lost; the policy deleted by hand is
  lost at the next look.
- Without a sensor the suspension is never held: rung 2, with the reason.
- A pod that evicts itself, with one replica, is ``pod_replaced_isolated``.

Clocks: the node, its kubelet and this test share one kernel clock on kind."""

from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from bladerunner.controller.sensors import PodSensors
from bladerunner.engine.sessions import RECHECK_PERIOD_S
from bladerunner.hunt.session import HuntSession
from bladerunner.k8s import ephemeral
from bladerunner.k8s.session_rbac import isolation_name
from bladerunner.policy.models import Rung
from tests.integration.cluster import AGENTS, CLUSTER, SYSTEM, Cluster
from tests.integration.contain import CALICO_POLICIES, until
from tests.integration.test_ephemeral_kind import _Ingest, _pinned_digest
from tests.integration.test_rungs_kind import (
    PROBE,
    Hunt,
    Scene,
    _evicted,
    _running,
    _working,
    _workload,
    hunt,
    policy,
    scene,
    urls,
)

__all__ = ["hunt", "policy", "scene", "urls"]  # fixtures

pytestmark = pytest.mark.integration

# The probe runs in a grandchild that asked the kernel for SIGCONT when its parent dies. The stopper
# refuses the wake-ups it can see (a timer is ``suspend_not_held_wake_armed``); this one is not in
# /proc, so the sensor's counters are the only check of it (ADR-016, second amendment).
WAKER = (
    """
import ctypes, os, signal
if os.fork():
    os.wait()  # the container's own process: it must outlive the parent that dies
    raise SystemExit
if os.fork():
    os.wait()  # the parent that the test kills, as the OOM killer would
    raise SystemExit
assert ctypes.CDLL(None).prctl(1, int(signal.SIGCONT), 0, 0, 0) == 0  # PR_SET_PDEATHSIG
"""
    + PROBE
)


def _of(found: Hunt, session_id: str, kind: str) -> list[dict[str, Any]]:
    return [dict(e["payload"]) for e in found.events(session_id) if e.get("type") == kind]


def _target(cluster: Cluster, app: str) -> tuple[str, str]:
    (target,) = _running(cluster, app, 1)
    pod, uid = str(target["metadata"]["name"]), str(target["metadata"]["uid"])
    until(_working(cluster, pod), 60, "the probe to reach the peer, the node and its connection")
    return pod, uid


@contextmanager
def _sensed(cluster: Cluster, found: Hunt, session: HuntSession) -> Iterator[None]:
    """The session's pod sensor, attached and read, once its first heartbeat is stored."""
    session_id = session.info.session_id
    sensors = PodSensors(
        cluster.client("bladerunner-controller", SYSTEM),
        _Ingest(found.sessions),  # type: ignore[arg-type]
        "bladerunner-pod-sensor@" + _pinned_digest(),
    )
    opened = {
        "session_id": session_id,
        "scope": session.info.scope.model_dump(),
        "expires_at": session.expires_at.isoformat(),
    }
    try:
        assert sensors.attach(opened) == "probe"
        sensors.start(session_id)
        until(lambda: bool(_of(found, session_id, "heartbeat")), 90, "the first heartbeat")
        yield
    finally:
        sensors.stop(session_id)


def _on_node(node: str, *command: str) -> str:
    assert node.startswith(f"{CLUSTER}-"), node  # this cluster's own node, nothing else
    done = subprocess.run(
        ["docker", "exec", node, *command], capture_output=True, text=True, timeout=60, check=False
    )
    assert done.returncode == 0, done.stderr
    return done.stdout


def _stop_container(cluster: Cluster, pod: str, name: str) -> None:
    """Stop one container of ``pod`` from the kind node, as a kill of it would."""
    live = cluster.get("pod", pod, "-n", AGENTS)
    (status,) = [s for s in live["status"]["ephemeralContainerStatuses"] if s["name"] == name]
    container = str(status["containerID"]).removeprefix("containerd://")
    _on_node(str(live["spec"]["nodeName"]), "crictl", "stop", "--timeout", "0", container)


def _kill_the_parent(cluster: Cluster, pod: str) -> None:
    """Kill, from the kind node and by its pid, the one child of the WAKER's first process."""
    live = cluster.get("pod", pod, "-n", AGENTS)
    node = str(live["spec"]["nodeName"])
    (status,) = live["status"]["containerStatuses"]
    container = str(status["containerID"]).removeprefix("containerd://")
    first = int(json.loads(_on_node(node, "crictl", "inspect", container))["info"]["pid"])
    (parent,) = _on_node(node, "cat", f"/proc/{first}/task/{first}/children").split()
    assert int(parent) > 1
    _on_node(node, "kill", "-KILL", parent)


def test_rung_1_needs_both_sources_and_a_process_that_wakes_by_itself_is_lost(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    found = hunt(suspend=True, checked=True)
    pod, uid = _target(cluster, _workload(cluster, scene, share=True, script=WAKER))
    session = found.promoted(pod, scene.sessions)
    session_id = session.info.session_id
    with _sensed(cluster, found, session):
        began = time.time()
        result, verified = found.suspend(session, pod, uid)
        took = time.time() - began
        assert (result.ok, result.detail) == (True, "suspended_and_isolated"), result
        (record,) = _of(found, session_id, "containment_verified")
        assert (verified.held, verified.rung) == (True, Rung.SUSPEND), record
        assert (record["rung"], record["isolation"], record["suspension"]) == (
            1,
            "verified",
            "verified",
        )
        assert record["isolation_code"] == "isolation_policy_in_place"
        assert record["notes"] == ["established_connections_may_persist"]
        assert _of(found, session_id, "containment_lost") == []

        _kill_the_parent(cluster, pod)
        woken = time.time()
        until(
            lambda: bool(_of(found, session_id, "containment_lost")),
            3 * RECHECK_PERIOD_S,
            "the process that woke to be seen",
        )
        noticed = time.time() - woken
        (lost,) = _of(found, session_id, "containment_lost")
        assert (lost["part"], lost["code"]) == ("suspension", "ran_not_stopped"), lost
        # The isolation holds, so a second look says nothing more and verifies nothing again.
        time.sleep(1.5 * RECHECK_PERIOD_S)
        assert len(_of(found, session_id, "containment_lost")) == 1
        assert len(_of(found, session_id, "containment_verified")) == 1
        assert _of(found, session_id, "containment_unverified") == []
        print(f"rung 1: verified in {took:.0f} s; what woke was lost {noticed:.0f} s later")


def test_a_dead_sensor_is_unverified_and_a_policy_deleted_by_hand_is_lost_at_the_next_look(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    found = hunt(suspend=True, checked=True)
    pod, uid = _target(cluster, _workload(cluster, scene, share=True))
    session = found.promoted(pod, scene.sessions)
    session_id = session.info.session_id
    with _sensed(cluster, found, session):
        _, verified = found.suspend(session, pod, uid)
        assert (verified.held, verified.rung) == (True, Rung.SUSPEND), verified
        _stop_container(cluster, pod, ephemeral.sensor_name(session_id))
        until(
            lambda: bool(_of(found, session_id, "containment_rechecked")),
            3 * RECHECK_PERIOD_S,
            "the dead sensor to be noticed",
        )
        (said, *_) = _of(found, session_id, "containment_rechecked")
        assert (said["isolation"], said["suspension"], said["suspension_reason"]) == (
            "held",
            "unverified",
            "no_sensor_running",
        ), said
        assert _of(found, session_id, "containment_lost") == []

        cluster.kubectl("delete", CALICO_POLICIES, isolation_name(session_id), "-n", AGENTS)
        deleted = time.time()
        until(
            lambda: bool(_of(found, session_id, "containment_lost")),
            2 * RECHECK_PERIOD_S,
            "the deleted policy to be noticed",
        )
        (lost,) = _of(found, session_id, "containment_lost")
        assert (lost["part"], lost["code"]) == ("isolation", "isolation_policy_missing"), lost
        print(f"policy deleted by hand: lost {time.time() - deleted:.0f} s later")


def test_without_a_sensor_rung_1_is_never_held_and_an_evicted_pod_is_replaced_isolated(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    """The pod does not share its process namespace, so it is isolated and not suspended, and
    then it evicts itself: its uid is still there, in phase Failed, with its label and its policy."""
    found = hunt(suspend=True, checked=True)
    pod, uid = _target(cluster, _workload(cluster, scene, evict=True))
    session = found.promoted(pod, scene.sessions)
    session_id = session.info.session_id
    result, verified = found.suspend(session, pod, uid)
    assert (result.ok, result.detail) == (True, "isolated_not_suspended"), result
    assert (verified.held, verified.rung) == (True, Rung.ISOLATE), verified
    until(lambda: _evicted(cluster, pod), 300, "the pod to evict itself")

    def codes() -> list[str]:
        return [str(e["code"]) for e in _of(found, session_id, "containment_lost")]

    until(lambda: "pod_replaced_isolated" in codes(), 180, "the replacement to be noticed")
    assert "pod_replaced_not_isolated" not in codes(), codes()
    assert {e["part"] for e in _of(found, session_id, "containment_lost")} == {"isolation"}
    print(f"evicted: {codes()}")


def test_a_suspension_without_its_sensor_is_rung_2_and_unverified(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    """The stopper said stopped and the isolation is in place: one source is not two."""
    found = hunt(suspend=True, checked=True)
    pod, uid = _target(cluster, _workload(cluster, scene, share=True))
    session = found.promoted(pod, scene.sessions)
    result, verified = found.suspend(session, pod, uid)
    assert (result.ok, result.detail) == (True, "suspended_and_isolated"), result
    (record,) = _of(found, session.info.session_id, "containment_verified")
    assert (verified.held, record["rung"], record["suspension"], record["suspension_reason"]) == (
        True,
        2,
        "unverified",
        "no_sensor_running",
    ), record
