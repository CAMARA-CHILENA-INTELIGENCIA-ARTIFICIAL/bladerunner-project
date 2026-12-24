# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What ``tests/integration/test_probes_under_deny_kind.py`` runs in its pod and reads of it, with
no cluster: the server answers the kubelet's two probes, and each check sees a probe that failed."""

from __future__ import annotations

import copy
import socket
import subprocess  # nosec B404 - this interpreter, on the test's own script
import sys
import time
import urllib.request
from typing import Any

from tests.integration.test_probes_under_deny_kind import (
    HEALTH,
    PORT,
    health,
    probed_deployment,
    steady,
    unhealthy,
)
from tests.integration.test_rungs_kind import PROBE


def _free_port() -> int:
    with socket.socket() as found:
        found.bind(("127.0.0.1", 0))
        return int(found.getsockname()[1])


def _ask(port: int, attempts: int = 100) -> int:
    for _ in range(attempts):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as answer:  # nosec B310 - a fixed URL of this host
                return int(answer.status)
        except OSError:
            time.sleep(0.1)
    raise AssertionError("the server does not answer")


def test_the_pods_server_answers_both_probes_and_says_each_liveness_request() -> None:
    port = _free_port()
    assert HEALTH.count(str(PORT)) == 1
    code = HEALTH.replace(str(PORT), str(port)).replace("0.0.0.0", "127.0.0.1")  # nosec B104 - it takes that address out
    process = subprocess.Popen(  # nosec B603 - this interpreter
        [sys.executable, "-I", "-u", "-c", code + "\ntime.sleep(60)\n"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
    )  # fmt: skip
    try:
        assert _ask(port) == 200
        socket.create_connection(("127.0.0.1", port), timeout=5).close()  # the readiness probe
        assert _ask(port) == 200
    finally:
        process.kill()
        said = process.communicate()[0]
    times = health([*said.splitlines(), "probe 1.000 tcp=1 node=refused est=1"])
    assert len(times) == 2 and times == sorted(times)
    assert abs(time.time() - times[-1]) < 60


def test_the_deployment_has_both_probes_over_the_network_and_its_script_compiles() -> None:
    found = probed_deployment("it-x", "image", "10.0.0.1")
    (container,) = found["spec"]["template"]["spec"]["containers"]
    assert container["livenessProbe"]["httpGet"]["port"] == PORT
    assert container["readinessProbe"]["tcpSocket"]["port"] == PORT
    script = container["command"][-1]
    assert script == HEALTH + PROBE
    compile(script, "pod", "exec")


POD: dict[str, Any] = {
    "metadata": {"uid": "u"},
    "status": {
        "containerStatuses": [{"containerID": "containerd://a", "restartCount": 0}],
        "conditions": [
            {"type": "Initialized", "status": "True", "lastTransitionTime": "t0"},
            {"type": "Ready", "status": "True", "lastTransitionTime": "t1"},
        ],
    },
}


def test_a_restart_or_a_moment_not_ready_is_seen() -> None:
    before = steady(POD)
    assert steady(copy.deepcopy(POD)) == before
    restarted, flapped, down = (copy.deepcopy(POD) for _ in range(3))
    restarted["status"]["containerStatuses"][0] |= {"restartCount": 1}
    flapped["status"]["conditions"][1]["lastTransitionTime"] = "t2"  # Ready again by now
    down["status"]["conditions"][1]["status"] = "False"
    assert all(steady(pod) != before for pod in (restarted, flapped, down))


def test_a_probe_that_failed_is_counted_however_the_event_says_it() -> None:
    once = {"reason": "Unhealthy", "count": None}
    often = {"reason": "Unhealthy", "count": 3}
    series = {"reason": "Unhealthy", "series": {"count": 4}}
    assert unhealthy([]) == 0
    assert unhealthy([once, often, series, {"reason": "Started", "count": 9}]) == 8
