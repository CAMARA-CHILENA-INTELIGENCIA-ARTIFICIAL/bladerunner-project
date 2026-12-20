# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The pod sensor's count of processes not stopped and its inventory on kind-bladerunner (TASK-016
b10; ADR-016 items 7 and 10). The pinned sensor is attached and read by the controller's own
``PodSensors``, as the controller's ServiceAccount, into an in-process engine whose rung 1 is the
deployed actuator's, so one session holds both sources.

- In a pod that shares its process namespace, not suspended, a heartbeat counts processes not
  stopped. After the real ``suspend``, the heartbeat of a whole scan that began after the stopper
  ended counts none, with the two left out named by their pid and start time, and the stillness
  holds for more than one heartbeat.
- An inventory with the agent's processes is in the evidence before ``authorize``, and
  ``pre_action_evidence``, right before it, cites it.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from typing import Any

import pytest

from bladerunner.controller.sensors import PodSensors
from bladerunner.k8s import ephemeral
from bladerunner.podsensor import sensor
from bladerunner.policy.models import Rung
from tests.integration.cluster import AGENTS, SYSTEM, Cluster
from tests.integration.contain import until
from tests.integration.test_ephemeral_kind import _Ingest, _pinned_digest
from tests.integration.test_rungs_kind import (
    Hunt,
    Scene,
    _running,
    _states,
    _working,
    _workload,
    hunt,
    policy,
    scene,
    urls,
)

__all__ = ["hunt", "policy", "scene", "urls"]  # fixtures

pytestmark = pytest.mark.integration


def _fields(event: dict[str, Any]) -> dict[str, Any]:
    return dict(event["payload"]["fields"])


def _of(events: list[dict[str, Any]], kind: str) -> list[dict[str, Any]]:
    return [_fields(e) for e in events if (e.get("source"), e.get("type")) == ("pod", kind)]


def _stopper_ended(cluster: Cluster, pod: str, name: str) -> float:
    """When the stopper's container ended, by the kubelet (whole seconds)."""
    statuses = cluster.get("pod", pod, "-n", AGENTS)["status"]["ephemeralContainerStatuses"]
    (status,) = [s for s in statuses if s["name"] == name]
    stamp = str(status["state"]["terminated"]["finishedAt"])
    return datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()


def test_a_suspended_pod_counts_zero_and_the_inventory_precedes_authorize(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    found = hunt(suspend=True)
    app = _workload(cluster, scene, share=True)
    (target,) = _running(cluster, app, 1)
    pod, uid = str(target["metadata"]["name"]), str(target["metadata"]["uid"])
    until(_working(cluster, pod), 60, "the probe to reach the peer, the node and its connection")
    session = found.promoted(pod, scene.sessions)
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

    def beats() -> list[dict[str, Any]]:
        return _of(found.events(session_id), "heartbeat")

    try:
        assert sensors.attach(opened).target_container == "probe"
        sensors.start(session_id)
        until(
            lambda: bool(beats()) and bool(_of(found.events(session_id), "inventory")),
            90,
            "the first inventory and heartbeat",
        )
        before = beats()
        assert all(b["complete"] is True and b["not_stopped"] > 0 for b in before), before
        assert all(b["still_since"] is None for b in before), before
        (first, *_) = _of(found.events(session_id), "inventory")
        assert any(p["uid"] == 10010 and p["pid"] != 1 for p in first["processes"]), first
        assert any(c["state"] == "ESTABLISHED" for c in first["connections"]), first

        result, verified = found.suspend(session, pod, uid)
        assert (result.ok, verified.rung) == (True, Rung.SUSPEND), result
        ended = _stopper_ended(cluster, pod, f"br-stop-{session_id}-1")

        def later() -> list[dict[str, Any]]:
            # finishedAt has whole seconds: a scan one second after it began after the end
            return [b for b in beats() if b["scan_start"] >= ended + 1]

        # One that says it at once, and the next regular one: still since the same scan.
        until(lambda: len(later()) >= 2, 3 * sensor.HEARTBEAT_S, "two heartbeats after the stop")
        after = later()
        assert all(b["complete"] is True and b["not_stopped"] == 0 for b in after), after
        assert all(b["stopped"] >= 1 and b["still_since"] is not None for b in after), after
        assert after[-1]["still_since"] == after[-2]["still_since"], after
        assert all(None not in (b["pid1_start"], b["sensor_start"]) for b in after), after
        states = _states(cluster, pod)
        assert states and set(states) == {"T"}, states

        events = found.events(session_id)
        kinds = [(e.get("source"), e.get("type"), e["payload"].get("event")) for e in events]
        written = kinds.index(("session", "pre_action_evidence", None))
        authorize = [i for i, k in enumerate(kinds) if k[1:] == ("transition", "authorize")][-1]
        inventory = next(i for i, k in enumerate(kinds) if k[:2] == ("pod", "inventory"))
        assert inventory < written < authorize, kinds
        held = events[written]["payload"]
        assert (held["evidence"], held["reason"], held["origin"]) == (
            "inventory", None, "controller",
        ), held  # fmt: skip
        assert held["sensor"] == ephemeral.sensor_name(session_id)
        assert held["processes_total"] >= 1 and held["age_s"] <= 2 * sensor.INVENTORY_S
        print(f"b10 on kind: before {before[-1]}, after {after[-1]}, held {held}")
    finally:
        sensors.stop(session_id)
