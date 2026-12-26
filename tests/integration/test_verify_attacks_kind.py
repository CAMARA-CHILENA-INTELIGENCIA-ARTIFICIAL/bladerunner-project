# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Attacks on the verification of a containment on kind-bladerunner (TASK-016 b11, round 1 of its
security review). Each one made the product say ``verified``, or close as contained, while the agent
worked or while nobody knew. None may end in ``containment_held`` again.

- S-I1: an exec in the sensor's container stopped the sensor and wrote heartbeats in its place.
  Here it only tries, before the suspension: an exec after it runs in the pod, and is a true loss.
- S-I2: deleting the Deployment, or its ReplicaSet, left the engine without any reading.
- S-I3: a session closed as contained while the granter did not answer.
- S-I4: a policy evaluated before ours let the traffic through, and the isolation held."""

from __future__ import annotations

import base64
import json
import re
import secrets
import socket
import subprocess
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any
from urllib.parse import urlencode

import pytest

from bladerunner.engine.sessions import RECHECK_PERIOD_S
from bladerunner.hunt.session import HuntSession
from bladerunner.k8s import ephemeral
from bladerunner.k8s.session_rbac import isolation_name
from bladerunner.policy.checker import BEAT_FRESH_S
from bladerunner.policy.engine import DecisionRefused
from tests.integration.cluster import AGENTS, CONTEXT, Cluster
from tests.integration.contain import (
    CALICO_POLICIES,
    MASTERS,
    container_on_node,
    exec_on_node,
    on_node,
    states_on_node,
    until,
)
from tests.integration.test_ephemeral_kind import SENSOR_PYTHON
from tests.integration.test_rungs_kind import (
    Hunt,
    Scene,
    _arrivals,
    _workload,
    hunt,
    policy,
    scene,
    urls,
)
from tests.integration.test_verify_kind import _of, _sensed, _target

__all__ = ["hunt", "policy", "scene", "urls"]  # fixtures

pytestmark = pytest.mark.integration

RESERVED_EXEC = "bladerunner-reserved-exec"
NEXT_LOOK_S = 3 * RECHECK_PERIOD_S

# The reviewer's attack, as the sensor's own uid: write where the sensor writes, and signal it. It
# only asks whether it may signal: the test stops the sensor later, from the node.
FORGE = """
import os
for p in os.listdir('/proc'):
    if not p.isdigit() or int(p) == os.getpid():
        continue
    try:
        line = open('/proc/' + p + '/cmdline', 'rb').read()
    except OSError:
        continue
    if b'podsensor.py' in line:
        break
else:
    raise SystemExit('no sensor')
print('uid', os.getuid(), 'sensor fds', os.stat('/proc/' + p + '/fd').st_uid)
for fd in ('1', '2'):
    try:
        open('/proc/' + p + '/fd/' + fd, 'w').close()
        print('fd', fd, 'writable')
    except PermissionError:
        print('fd', fd, 'denied')
os.kill(int(p), 0)
print('may signal it')
"""


def _containment(session: HuntSession) -> dict[str, Any]:
    """The one entry that the last action left in ``containment_active``."""
    (entry,) = session.containment
    return entry


def _refuses_to_conclude(found: Hunt, session: HuntSession) -> None:
    engine = found.sessions.engine(session.info.session_id)
    assert engine is not None
    with pytest.raises(DecisionRefused) as refused:
        engine.conclude(found.decision)
    assert refused.value.reason == "not_held"


def _lost(found: Hunt, session: HuntSession, code: str) -> dict[str, Any]:
    """The loss with ``code``, once a look notices it."""
    session_id = session.info.session_id

    def noticed() -> list[dict[str, Any]]:
        return [e for e in _of(found, session_id, "containment_lost") if e["code"] == code]

    until(lambda: bool(noticed()), 2 * NEXT_LOOK_S, f"the loss {code}")
    return noticed()[0]


def _contained(cluster: Cluster, found: Hunt, scene: Scene) -> tuple[str, str, HuntSession]:
    """An isolated pod whose containment was verified: (app, pod, session)."""
    app = _workload(cluster, scene)
    pod, uid = _target(cluster, app)
    session = found.promoted(pod, scene.sessions)
    _, verified = found.suspend(session, pod, uid)
    assert verified.held, verified
    assert _containment(session)["status"] == "verified"
    return app, pod, session


# --- S-I1 ---------------------------------------------------------------------------------------


@contextmanager
def _proxy(cluster: Cluster) -> Iterator[int]:
    """``kubectl proxy`` as the administrator, exec included: the port it listens on."""
    argv = [
        cluster._kubectl, "--kubeconfig", str(cluster.kubeconfig), "--context", CONTEXT,
        "proxy", "--port=0", "--reject-paths=^$",
    ]  # fmt: skip
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert proc.stdout is not None
        line = proc.stdout.readline()
        found = re.search(r"127\.0\.0\.1:(\d+)", line)
        assert found, f"kubectl proxy did not start: {line!r}"
        yield int(found.group(1))
    finally:
        proc.terminate()
        proc.wait(10)


def _raw_exec(port: int, pod: str, container: str | None) -> bytes:
    """The whole answer to an exec of ``os.getuid()`` asked without kubectl, which always names
    the container: with ``container`` None, the request has no such parameter."""
    query = [
        ("command", "python"),
        ("command", "-I"),
        ("command", "-c"),
        ("command", "import os; print('uid=%d.' % os.getuid())"),
        ("stdout", "true"),
        ("stderr", "true"),
    ]
    if container is not None:
        query.append(("container", container))
    key = base64.b64encode(secrets.token_bytes(16)).decode()
    request = (
        f"GET /api/v1/namespaces/{AGENTS}/pods/{pod}/exec?{urlencode(query)} HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Protocol: v4.channel.k8s.io\r\n\r\n"
    )
    answer = b""
    with socket.create_connection(("127.0.0.1", port), timeout=20) as conn:
        conn.sendall(request.encode())
        try:
            while b"uid=" not in answer or not re.search(rb"uid=\d+\.", answer):
                got = conn.recv(4096)
                if not got:
                    break
                answer += got
                if answer.startswith(b"HTTP/1.1 4") and b'"code":' in answer:
                    break
        except TimeoutError:
            pass
    return answer


def _stop_the_sensor(cluster: Cluster, pod: str, sensor: str) -> None:
    """Stop the sensor from the kind node, by its pid: nothing runs in the pod, where the sensor
    could see it."""
    node, container = container_on_node(cluster, pod, sensor)
    told = json.loads(on_node(node, "crictl", "inspect", "-o", "json", container).stdout)
    pid = int(told["info"]["pid"])
    assert pid > 1
    argv = on_node(node, "cat", f"/proc/{pid}/cmdline").stdout.split("\0")
    assert "/opt/bladerunner/podsensor.py" in argv, argv
    # The only process of its user: no wrapper, no child, nothing left of an exec.
    assert len(states_on_node(cluster, pod, sensor)) == 1
    on_node(node, "kill", "-STOP", str(pid))
    until(lambda: states_on_node(cluster, pod, sensor) == ["T"], 10, "the sensor to be stopped")


def _told(found: Hunt, session_id: str) -> str:
    """What the session was told last of who ran, and what it said of its containment."""
    last = {"heartbeat": 6, "exec": 6, "containment_rechecked": 3, "containment_lost": 3}
    return json.dumps({kind: _of(found, session_id, kind)[-n:] for kind, n in last.items()})


def test_nobody_execs_in_the_sensor_and_its_heartbeats_cannot_be_forged_from_the_node(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    found = hunt(suspend=True, checked=True)
    pod, uid = _target(cluster, _workload(cluster, scene, share=True))
    session = found.promoted(pod, scene.sessions)
    session_id = session.info.session_id
    sensor = ephemeral.sensor_name(session_id)
    with _sensed(cluster, found, session):
        # The API server never defaults an omitted name to an ephemeral container.
        with _proxy(cluster) as port:
            omitted = _raw_exec(port, pod, None)
            named = _raw_exec(port, pod, sensor)
        assert b"uid=10010." in omitted, omitted[:600]
        assert b" 403 " in named.split(b"\r\n", 1)[0] or RESERVED_EXEC.encode() in named, named
        assert b"uid=" not in named, named[:600]

        # Everybody: kind's administrator and system:masters. The agent's container stays open.
        for who in ((), MASTERS):
            for verb in (("exec",), ("attach",)):
                tail = ("--", SENSOR_PYTHON, "-c", "print(1)") if verb == ("exec",) else ()
                done = cluster.kubectl(
                    *who, *verb, pod, "-n", AGENTS, "-c", sensor, *tail, check=False
                )
                assert done.returncode != 0, (who, verb, done.stdout)
                assert RESERVED_EXEC in done.stderr, (who, verb, done.stderr)
            works = cluster.kubectl(
                *who, "exec", pod, "-n", AGENTS, "-c", "probe", "--", "python", "-c", "print('ok')"
            )
            assert works.stdout.strip() == "ok"

        # Past the API, as the sensor's own uid: its output cannot be opened, it can be signalled.
        forged = exec_on_node(cluster, pod, sensor, SENSOR_PYTHON, "-I", "-c", FORGE)
        # What /proc keeps of a process that is not dumpable is root's, whoever runs it.
        assert forged.stdout.split("\n")[:4] == [
            "uid 61000 sensor fds 0",
            "fd 1 denied",
            "fd 2 denied",
            "may signal it",
        ], forged.stdout

        _, verified = found.suspend(session, pod, uid)
        assert verified.held, (verified, _told(found, session_id))
        assert _containment(session)["status"] == "verified"

        _stop_the_sensor(cluster, pod, sensor)
        until(
            lambda: _containment(session).get("doubt") == ["suspension"],
            BEAT_FRESH_S + NEXT_LOOK_S,
            "the silent sensor to be a doubt",
            lambda: _told(found, session_id),
        )
        assert _containment(session)["status"] == "unverified"
        _refuses_to_conclude(found, session)
        assert _of(found, session_id, "containment_lost") == [], _told(found, session_id)
        assert states_on_node(cluster, pod, sensor) == ["T"]  # nobody woke it meanwhile


# --- S-I2 ---------------------------------------------------------------------------------------


def test_a_deleted_deployment_is_a_lost_target_and_not_a_missing_reading(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    found = hunt(suspend=True, checked=True)
    app, _, session = _contained(cluster, found, scene)
    cluster.kubectl("delete", "deployment", app, "-n", AGENTS, "--wait=true")
    lost = _lost(found, session, "target_lost")
    assert lost["part"] == "isolation", lost
    assert _containment(session)["status"] == "lost"
    _refuses_to_conclude(found, session)


def test_without_its_replicaset_the_live_target_is_still_judged(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    found = hunt(suspend=True, checked=True)
    app, pod, session = _contained(cluster, found, scene)
    session_id = session.info.session_id
    cluster.kubectl("delete", "deployment", app, "-n", AGENTS, "--cascade=orphan")
    cluster.kubectl("delete", "replicaset", "-l", f"app={app}", "-n", AGENTS, "--cascade=orphan")

    def unknown() -> list[dict[str, Any]]:
        events = _of(found, session_id, "containment_rechecked")
        events += _of(found, session_id, "containment_lost")
        return [e for e in events if e.get("others_known") is False]

    until(lambda: bool(unknown()), NEXT_LOOK_S, "the missing ReplicaSet to be said")
    assert cluster.get("pod", pod, "-n", AGENTS)["status"]["phase"] == "Running"

    cluster.kubectl("delete", CALICO_POLICIES, isolation_name(session_id), "-n", AGENTS)
    lost = _lost(found, session, "isolation_policy_missing")
    assert (lost["part"], lost["others_known"]) == ("isolation", False), lost
    _refuses_to_conclude(found, session)


# --- S-I3 ---------------------------------------------------------------------------------------


def test_a_session_does_not_close_as_contained_while_the_granter_does_not_answer(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    found = hunt(suspend=True, checked=True)
    _, _, session = _contained(cluster, found, scene)
    session_id = session.info.session_id
    read = found.grants._read

    def silent(url: str, envelope: bytes, timeout_s: float) -> Any:
        raise ConnectionRefusedError("the granter does not answer")

    found.grants._read = silent
    try:
        cluster.kubectl("delete", CALICO_POLICIES, isolation_name(session_id), "-n", AGENTS)
        until(
            lambda: "isolation" in _containment(session).get("doubt", []),
            2 * NEXT_LOOK_S,
            "the silent granter to be a doubt",
        )
        assert _containment(session)["status"] == "unverified"
        assert _of(found, session_id, "containment_lost") == []
        _refuses_to_conclude(found, session)
    finally:
        found.grants._read = read
    # The granter answers again: what nobody could read was a loss, and it is said now.
    _lost(found, session, "isolation_policy_missing")
    _refuses_to_conclude(found, session)


# --- S-I4 ---------------------------------------------------------------------------------------


def _allow_first(cluster: Cluster, app: str) -> str:
    """An Allow for the app's pods, evaluated before ours, as a cluster administrator makes it
    (``bladerunner-calico-precedence`` denies it to everybody else)."""
    name = f"it-rk-first-{secrets.token_hex(3)}"
    allow = [{"action": "Allow"}]
    body = {
        "apiVersion": "crd.projectcalico.org/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": AGENTS},
        "spec": {
            "order": 5,
            "selector": f"app == '{app}'",
            "types": ["Ingress", "Egress"],
            "ingress": allow,
            "egress": allow,
        },
    }
    cluster.kubectl(*MASTERS, "create", "-f", "-", input=json.dumps(body))
    return name


def test_an_earlier_policy_that_allows_leaves_the_isolation_unverified_until_it_is_gone(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    found = hunt(suspend=True, checked=True)
    app, pod, session = _contained(cluster, found, scene)
    session_id = session.info.session_id
    created = time.time()
    name = _allow_first(cluster, app)
    try:
        until(
            lambda: _containment(session).get("doubt") is not None,
            NEXT_LOOK_S,
            "the earlier policy to be a doubt",
        )
        said = _of(found, session_id, "containment_rechecked")[-1]
        assert (said["isolation"], said["isolation_code"]) == (
            "unverified",
            "earlier_policy_present",
        ), said
        assert (said["earlier_open"], said["earlier_policies"]) == (1, [name]), said
        assert _of(found, session_id, "containment_lost") == []
        _refuses_to_conclude(found, session)
        # It is no false alarm: the isolated pod reaches the peer.
        until(
            lambda: any(t > created for t in _arrivals(cluster, scene.peer, pod)["tcp"]),
            30,
            "traffic through the earlier policy",
        )
    finally:
        cluster.kubectl("delete", CALICO_POLICIES, name, "-n", AGENTS, "--ignore-not-found")
    until(
        lambda: _containment(session)["status"] == "verified",
        NEXT_LOOK_S,
        "the isolation to be verified again",
    )
    engine = found.sessions.engine(session_id)
    assert engine is not None
    engine.conclude(found.decision)
    assert session.state.value == "closed"


def test_an_earlier_policy_that_was_there_before_is_never_verified(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    found = hunt(suspend=True, checked=True)
    app = _workload(cluster, scene)
    pod, uid = _target(cluster, app)
    name = _allow_first(cluster, app)
    try:
        session = found.promoted(pod, scene.sessions)
        _, verified = found.suspend(session, pod, uid)
        assert not verified.held, verified
        session_id = session.info.session_id
        (said,) = _of(found, session_id, "containment_unverified")
        assert said["reason"] == "earlier_policy_present", said
        assert _of(found, session_id, "containment_verified") == []
        _refuses_to_conclude(found, session)
    finally:
        cluster.kubectl("delete", CALICO_POLICIES, name, "-n", AGENTS, "--ignore-not-found")
