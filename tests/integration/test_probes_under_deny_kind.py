# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""ADR-013 and ADR-016 on kind-bladerunner: the kubelet's probes keep working under the product's
own Calico Deny. If they did not, the isolation would restart the container that it contains, which
loses its memory, or take the pod out of Ready, which a controller may answer with another pod.

The isolation is the real one (``test_rungs_kind``: the deployed granter decides its form and the
deployed actuator writes it). Both probes go over the network, which an ``exec`` probe does not. The
pod prints each liveness request that it answers, so the test does not take a kubelet that stopped
asking for one that is satisfied. ``tests/test_probes_under_deny.py`` runs the pod's server and the
checks below with no cluster.

Not measured: a loaded node, or more than one."""

from __future__ import annotations

import json
import secrets
from collections.abc import Callable
from typing import Any

import pytest

from bladerunner.k8s.isolate import ISOLATION_APPLIED
from bladerunner.k8s.session_rbac import isolation_name
from tests.integration.cluster import AGENTS, Cluster
from tests.integration.contain import CALICO_POLICIES, until
from tests.integration.test_rungs_kind import (
    PROBE,
    QUARANTINE,
    Hunt,
    Scene,
    _deployment,
    _logs,
    _probes,
    _running,
    _stamp,
    _working,
    hunt,
    policy,
    scene,
    urls,
)

__all__ = ["hunt", "policy", "scene", "urls"]  # fixtures

pytestmark = pytest.mark.integration

PORT = 8080
PERIOD_S = 2
FAILURES = 2  # two in a row restart it, or take it out of Ready
PERIODS = 15

HEALTH = r"""
import http.server, threading, time
class Health(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()
        print("health %.3f" % time.time(), flush=True)
    def log_message(self, *args):
        pass
served = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Health)
threading.Thread(target=served.serve_forever, daemon=True).start()
""".replace("PORT", str(PORT))


def probed_deployment(name: str, image: str, peer_ip: str) -> dict[str, Any]:
    """The probing workload of ``test_rungs_kind``, with a liveness and a readiness probe."""
    found: dict[str, Any] = _deployment(
        name, image, peer_ip, replicas=1, evict=False, script=HEALTH + PROBE
    )
    (container,) = found["spec"]["template"]["spec"]["containers"]
    often = {"periodSeconds": PERIOD_S, "timeoutSeconds": 1, "failureThreshold": FAILURES}
    container["livenessProbe"] = {
        "httpGet": {"path": "/healthz", "port": PORT}, "initialDelaySeconds": 5, **often,
    }  # fmt: skip
    container["readinessProbe"] = {"tcpSocket": {"port": PORT}, **often}
    return found


def health(lines: list[str]) -> list[float]:
    """When the pod answered a liveness request."""
    return [float(line.split()[1]) for line in lines if line.startswith("health ")]


def steady(pod: dict[str, Any]) -> dict[str, object]:
    """What a probe that fails would change: the same before and after if none did."""
    (status,) = pod["status"]["containerStatuses"]
    (ready,) = [c for c in pod["status"]["conditions"] if c["type"] == "Ready"]
    return {
        "uid": pod["metadata"]["uid"],
        "container": status["containerID"],
        "restarts": status["restartCount"],
        "ready": ready["status"],
        "since": ready["lastTransitionTime"],  # it moves if the pod was not Ready for a moment
    }


def unhealthy(events: list[dict[str, Any]]) -> int:
    """How many times the kubelet said that a probe failed."""
    return sum(
        max(int(e.get("count") or 0), int((e.get("series") or {}).get("count") or 0), 1)
        for e in events
        if e.get("reason") == "Unhealthy"
    )


def test_liveness_and_readiness_probes_survive_the_calico_deny(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    app = f"it-rk-{secrets.token_hex(3)}"
    scene.names.append(app)
    done = cluster.create(probed_deployment(app, cluster.image(), scene.peer_ip))
    assert done.returncode == 0, done.stderr
    (target,) = _running(cluster, app, 1)
    pod, uid = str(target["metadata"]["name"]), str(target["metadata"]["uid"])

    def look() -> dict[str, object]:
        return steady(cluster.get("pod", pod, "-n", AGENTS))

    def failed() -> int:
        selector = f"involvedObject.uid={uid},reason=Unhealthy"
        found = cluster.get("events", "-n", AGENTS, "--field-selector", selector)
        return unhealthy(found["items"])

    until(lambda: look()["ready"] == "True", 60, "the pod to be Ready")
    until(_working(cluster, pod), 60, "the probe to reach the peer, the node and its connection")
    until(lambda: len(health(_logs(cluster, pod))) >= 3, 60, "three liveness requests")
    found = hunt()
    session = found.promoted(pod, scene.sessions)
    before, failed_before = look(), failed()
    assert before["ready"] == "True" and before["restarts"] == 0
    result = found.isolate(session, pod, uid)
    assert (result.ok, result.detail) == (True, ISOLATION_APPLIED), result
    session_id = session.info.session_id
    stored = cluster.get(CALICO_POLICIES, isolation_name(session_id), "-n", AGENTS)
    deny = [{"action": "Deny"}]
    assert (stored["spec"]["ingress"], stored["spec"]["egress"]) == (deny, deny), json.dumps(stored)
    labels = cluster.get("pod", pod, "-n", AGENTS)["metadata"]["labels"]
    assert labels[QUARANTINE] == session_id
    closed = _stamp(stored["metadata"]["creationTimestamp"]) + 2  # in force by then (K1)

    def asked() -> list[float]:
        return [at for at in health(_logs(cluster, pod)) if at > closed]

    # The kubelet goes on asking for many periods, and the pod goes on answering.
    until(
        lambda: len(asked()) >= PERIODS,
        PERIODS * PERIOD_S * 3,
        f"{PERIODS} liveness requests under the Deny",
    )
    # The Deny was in force all that time: no new connection of the pod worked. Its probes cover
    # the requests' window: one round of its loop takes ~1.1 s (two 0.5 s timeouts) and prints
    # ~1 s after it starts, so it waits for one that started after the last request instead of
    # measuring a fixed span, which fell short by chance on CI.
    last = asked()[PERIODS - 1]
    until(
        lambda: _probes(cluster, pod)[-1].time >= last,
        PERIOD_S * 10,
        "a probe of the pod after the last liveness request",
    )
    late = [p for p in _probes(cluster, pod) if p.time > closed]
    assert not any(p.tcp for p in late)
    # One round can take ~4.4 s around the Deny's start (seen 3 of 3 on kind): three periods.
    assert late[0].time <= asked()[0] + 3 * PERIOD_S, (late[0], asked()[0])
    assert look() == before
    assert failed() == failed_before
