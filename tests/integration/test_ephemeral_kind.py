# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""TASK-014 E7 on kind-bladerunner: a hunt opened with ``bladerunner-ctl`` in the controller
container attaches the pod sensor to the target and records what it sees.

The controller (its ServiceAccount, through the session's own Role) attaches the ephemeral
sensor at the open, reads its log (``pods/log``) and sends each event, normalized and redacted,
to the engine container, whose evidence the test reads back. Checked here: the pod keeps its
uid and restart count; the sensor runs the pinned digest, mounts nothing and finds no token; an
``exec`` in the agent's container reaches the evidence with its random marker; the controller can
attach nothing outside its session; an old uid and a spec the admission policy refuses are never
attached; a stopped or killed sensor is declared UNAVAILABLE; the namespace is restricted. M1
hunts one session per namespace: the sensor-attach policy denies an attach in a namespace with
two observe bindings, so each test waits until the last session's binding is gone.
"""

from __future__ import annotations

import copy
import json
import secrets
import time
from collections.abc import Callable, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.controller.sensors import PodSensors
from bladerunner.engine.sessions import engine_handlers
from bladerunner.hunt.events.normalizer import normalize
from bladerunner.hunt.evidence import timeline
from bladerunner.hunt.proposals import ApprovalRequest
from bladerunner.k8s import ephemeral
from bladerunner.k8s.session_rbac import SESSION_LABEL
from bladerunner.policy.capability import OrderKey
from bladerunner.policy.loader import Policy, load_policy
from tests.integration.cluster import AGENTS, ROOT, SYSTEM, Cluster, fresh_benign_agent
from tests.integration.conftest import Pods
from tests.integration.contain import exec_on_node
from tests.integration.test_session_rolebinding_kind import Engine
from tests.test_engine_sessions import FINGERPRINT

pytestmark = pytest.mark.integration

CONTROLLER = f"system:serviceaccount:{SYSTEM}:bladerunner-controller"
EVIDENCE = "/var/lib/bladerunner/evidence"
SENSOR_PYTHON = "/usr/bin/python3.13"
# Read in the engine container: each event of a session, one JSON object per line.
_DUMP = (
    "import json, os, sys\n"
    "d = os.path.join(sys.argv[1], sys.argv[2], 'events')\n"
    "for f in sorted(os.listdir(d)):\n"
    "    with open(os.path.join(d, f), encoding='utf-8') as h:\n"
    "        print(json.dumps(json.load(h)))\n"
)
# Run in the sensor container (uid 61000, the sensor's own): send a signal to the sensor. The
# sensor is its container's main process, so when it dies the runtime kills every process left in
# that container, this exec included (exit 137, see
# test_an_exec_in_the_sensor_container_dies_with_the_sensor). So the exec prints the pid and ends
# at once, and a forked child in its own session, with no stream of the exec, sends the signal
# once the exec is gone.
_FIND = (
    "import os, sys, time\n"
    "pid = 0\n"
    "for p in os.listdir('/proc'):\n"
    "    if p.isdigit() and int(p) != os.getpid():\n"
    "        try:\n"
    "            line = open('/proc/' + p + '/cmdline', 'rb').read()\n"
    "        except OSError:\n"
    "            continue\n"
    "        if b'podsensor.py' in line:\n"
    "            pid = int(p)\n"
)
_SIGNAL = _FIND + (
    "if not pid:\n"
    "    sys.exit(1)\n"
    "print(pid, flush=True)\n"
    "parent = os.getpid()\n"
    "if os.fork():\n"
    "    os._exit(0)\n"
    "os.setsid()\n"
    "null = os.open('/dev/null', os.O_RDWR)\n"
    "for fd in (0, 1, 2):\n"
    "    os.dup2(null, fd)\n"
    "deadline = time.monotonic() + 10\n"
    "while os.getppid() == parent and time.monotonic() < deadline:\n"
    "    time.sleep(0.05)\n"
    "os.kill(pid, int(sys.argv[1]))\n"
)
SIGKILL, SIGSTOP = 9, 19
# An attack from an adversarial review, run in the agent's container: four
# sleeping processes (a parent and three forks) whose argv holds 120 items of about 4 KB, then
# ``argv[2]`` short-lived markers named ``argv[1]-<n>``, each living 5 s, one every 6 s.
# None of them holds the exec's streams: the exec ends with the markers' loop, not with the
# sleepers (which made it last about 180 s, the kubectl call's timeout).
_STRETCH = (
    "import subprocess, sys, time\n"
    "child = 'import os, time\\nfor _ in range(3):\\n    if os.fork() == 0:\\n"
    "        time.sleep(170)\\n        os._exit(0)\\ntime.sleep(171)'\n"
    "big = ['--opt%d=%s' % (i, 'q' * 4000) for i in range(120)]\n"
    "quiet = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
    "subprocess.Popen(['hider', '-I', '-c', child] + big, executable=sys.executable, **quiet)\n"
    "time.sleep(5)\n"
    "for i in range(int(sys.argv[2])):\n"
    "    marker = sys.argv[1] + '-' + str(i)\n"
    "    subprocess.Popen(\n"
    "        [marker, '-c', 'import time; time.sleep(5)'], executable=sys.executable, **quiet\n"
    "    )\n"
    "    time.sleep(6)\n"
)


def _until(check: Callable[[], bool], timeout_s: float, what: str) -> None:
    deadline = time.monotonic() + timeout_s
    while not check():
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(1.0)


def ctl(cluster: Cluster, *argv: str, check: bool = True) -> Any:
    done = cluster.exec("controller", "bladerunner-ctl", *argv, check=False)
    if not check:
        return done
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def _pinned_digest() -> str:
    import importlib.util
    import sys

    spec = importlib.util.spec_from_file_location(
        "br_build_images", ROOT / "scripts" / "build_images.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["br_build_images"] = module
    spec.loader.exec_module(module)
    vap = module.VAP.read_text(encoding="utf-8")
    return str(module.policy_image(vap)).split("@", 1)[1]


def _events(cluster: Cluster, session_id: str) -> list[dict[str, Any]]:
    done = cluster.exec("engine", "python", "-I", "-c", _DUMP, EVIDENCE, session_id, check=False)
    if done.returncode != 0:
        return []
    return [json.loads(line) for line in done.stdout.splitlines() if line.strip()]


def _field(payload: object, name: str) -> object:
    """A field of an event's payload, at its top or in its ``fields``."""
    if not isinstance(payload, dict):
        return None
    if name in payload:
        return payload[name]
    inner = payload.get("fields")
    value = inner.get(name) if isinstance(inner, dict) else None
    # hostile text is kept quoted (the normalizer's untrusted string), never as it came
    return value.get("quoted") if isinstance(value, dict) else value


def _statuses(events: list[dict[str, Any]], source: str, kind: str) -> list[tuple[object, object]]:
    """The (status, reason) of the events of ``source`` and ``kind``."""
    return [
        (_field(e["payload"], "status"), _field(e["payload"], "reason"))
        for e in events
        if (e.get("source"), e.get("type")) == (source, kind)
    ]


def _declared(cluster: Cluster, session_id: str, status: str, code: str) -> bool:
    found = _statuses(_events(cluster, session_id), "sensors", "sensor_status")
    return (status, code) in found


def _sensor_status(pod: dict[str, Any], session_id: str) -> dict[str, Any] | None:
    for item in pod.get("status", {}).get("ephemeralContainerStatuses", []) or []:
        if item.get("name") == ephemeral.sensor_name(session_id):
            return dict(item)
    return None


def _sensor_states(pod: dict[str, Any]) -> dict[str, str]:
    """The state of each sensor of ``pod``: running, waiting, terminated or none yet."""
    found = {
        str(c["name"]): "none"
        for c in pod["spec"].get("ephemeralContainers", [])
        if str(c["name"]).startswith(ephemeral.SENSOR_PREFIX)
    }
    for item in pod.get("status", {}).get("ephemeralContainerStatuses", []) or []:
        if item.get("name") in found:
            state = item.get("state") or {}
            found[item["name"]] = next(iter(state), "none")
    return found


def _running(pods: Pods, name: str) -> bool:
    return pods.get(name).get("status", {}).get("phase") == "Running"


def _sessions_gone(cluster: Cluster) -> bool:
    done = cluster.kubectl(
        "get", "rolebinding", "-n", AGENTS, "-l", SESSION_LABEL, "-o", "name", check=False
    )
    return done.returncode == 0 and not done.stdout.strip()


@pytest.fixture(autouse=True)
def one_session_at_a_time(cluster: Cluster) -> Iterator[None]:
    _until(lambda: _sessions_gone(cluster), 60, "the earlier sessions' bindings to go")
    yield


def _start(cluster: Cluster, name: str) -> str:
    opened = ctl(
        cluster, "hunt", "start", "--namespace", AGENTS, "--name", name,
        "--ttl", "900", "--actor", "it-operator",
    )  # fmt: skip
    assert (opened["mode"], opened["state"]) == ("observe", "observing")
    return str(opened["session_id"])


def _abort(cluster: Cluster, session_id: str) -> None:
    ctl(cluster, "hunt", "abort", session_id, "--actor", "it-operator", check=False)


def _signal(cluster: Cluster, name: str, session_id: str, signal: int) -> str:
    """Send ``signal`` to the pod's sensor; the sensor's pid. The exec must end with 0. From the
    node: no ``kubectl exec`` reaches our containers (``bladerunner-reserved-exec``)."""
    sensor = ephemeral.sensor_name(session_id)
    done = exec_on_node(cluster, name, sensor, SENSOR_PYTHON, "-I", "-c", _SIGNAL, str(signal))
    pid = done.stdout.strip()
    assert pid.isdigit(), f"the sensor process was not found: {done.stdout!r}"
    return pid


# Run in the sensor container: kill the sensor, then outlive it for 2 s before saying so.
_KILL_THEN_WAIT = _FIND + (
    "os.kill(pid, int(sys.argv[1]))\ntime.sleep(2)\nprint('the exec outlived the sensor')\n"
)


def _sensor_running(cluster: Cluster, pods: Pods, prefix: str) -> tuple[str, str]:
    """A fresh agent pod with a running sensor: its name and the session's id."""
    name = f"{prefix}-{secrets.token_hex(3)}"
    pods.create(name)
    _until(lambda: _running(pods, name), 120, "the agent pod to run")
    session_id = _start(cluster, name)
    _until(
        lambda: _sensor_states(pods.get(name)).get(ephemeral.sensor_name(session_id)) == "running",
        90,
        "the sensor to run",
    )
    return name, session_id


def test_an_exec_in_the_sensor_container_dies_with_the_sensor(cluster: Cluster, pods: Pods) -> None:
    """The sensor is the main process of its ephemeral container: when it dies, the runtime kills
    every other process of that container with SIGKILL, an exec in it included. An exec that
    outlives the sensor by 2 s therefore ends with 137 and says nothing. This is why the
    tests signal the sensor from a process that is no longer the exec's (``_SIGNAL``)."""
    name, session_id = _sensor_running(cluster, pods, "it-exec")
    try:
        done = exec_on_node(
            cluster, name, ephemeral.sensor_name(session_id),
            SENSOR_PYTHON, "-I", "-c", _KILL_THEN_WAIT, str(SIGKILL),
            check=False,
        )  # fmt: skip
        assert done.returncode != 0, (done.returncode, done.stdout, done.stderr)
        assert "137" in done.stderr, (done.returncode, done.stdout, done.stderr)
        assert "outlived" not in done.stdout
    finally:
        _abort(cluster, session_id)


def test_signalling_the_sensor_returns_its_pid_and_exit_0(cluster: Cluster, pods: Pods) -> None:
    """Ten SIGKILLs in a row, each to the sensor of a fresh pod: every exec ends with 0 and names
    the pid, and every sensor is then ``terminated``."""
    for _ in range(10):
        name, session_id = _sensor_running(cluster, pods, "it-kill")
        try:
            assert _signal(cluster, name, session_id, SIGKILL)
            sensor = ephemeral.sensor_name(session_id)
            _until(
                lambda name=name, sensor=sensor: (
                    _sensor_states(pods.get(name)).get(sensor) == "terminated"
                ),
                90,
                "the sensor to terminate",
            )
        finally:
            _abort(cluster, session_id)
        _until(lambda: _sessions_gone(cluster), 60, "the session's bindings to go")


def _can_i(cluster: Cluster, verb: str, subresource: str, name: str) -> bool:
    done = cluster.kubectl(
        "auth", "can-i", verb, f"pods/{name}", f"--subresource={subresource}", "-n", AGENTS,
        f"--as={CONTROLLER}", check=False,
    )  # fmt: skip
    answer = done.stdout.strip()
    assert answer in ("yes", "no"), done.stderr
    return answer == "yes"


def _patch_as_controller(
    cluster: Cluster, name: str, ops: list[dict[str, object]]
) -> tuple[int, str]:
    """The JSON patch on ``pods/ephemeralcontainers`` as the controller's ServiceAccount: its
    status and the API's message (``kubectl patch`` would first need a ``get`` the controller does
    not hold, and ``KubeClient`` never shows the message)."""
    import http.client
    import ssl
    from urllib.parse import urlsplit

    token = cluster.kubectl(
        "create", "token", "bladerunner-controller", "-n", SYSTEM, "--duration=10m"
    ).stdout.strip()
    server = urlsplit(cluster.server)
    context = ssl.create_default_context(cafile=str(cluster.ca_file))
    conn = http.client.HTTPSConnection(server.hostname or "", server.port, context=context)
    try:
        conn.request(
            "PATCH",
            ephemeral.ephemeral_path(AGENTS, name),
            body=json.dumps(ops),
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json-patch+json",
            },
        )
        answer = conn.getresponse()
        body = answer.read().decode("utf-8", "replace")
    finally:
        conn.close()
    message = json.loads(body).get("message", "") if body.startswith("{") else body
    return answer.status, str(message)


def test_a_hunt_attaches_the_pinned_sensor_and_records_what_the_agent_runs(
    cluster: Cluster, pods: Pods
) -> None:
    name, other = f"it-e7-{secrets.token_hex(3)}", f"it-e7-other-{secrets.token_hex(3)}"
    uid = pods.create(name)
    pods.create(other)
    _until(lambda: _running(pods, name), 120, "the agent pod to run")
    restarts = [c["restartCount"] for c in pods.get(name)["status"]["containerStatuses"]]
    session_id = _start(cluster, name)
    try:
        _until(
            lambda: (
                "running" in (_sensor_status(pods.get(name), session_id) or {}).get("state", {})
            ),
            90,
            "the sensor to run",
        )
        pod = pods.get(name)
        # The pod is the same pod: the sensor was added, nothing restarted.
        assert pod["metadata"]["uid"] == uid
        assert [c["restartCount"] for c in pod["status"]["containerStatuses"]] == restarts
        # The pinned image, by digest, ran.
        status = _sensor_status(pod, session_id)
        assert status is not None
        assert status["imageID"].endswith("@" + _pinned_digest())
        # The admitted spec: no mount, no environment, no command, the sensor user, restricted.
        (spec,) = [
            c
            for c in pod["spec"]["ephemeralContainers"]
            if c["name"] == ephemeral.sensor_name(session_id)
        ]
        for key in ("volumeMounts", "env", "envFrom", "command", "args"):
            assert key not in spec, key
        assert spec["securityContext"]["runAsUser"] == 61000
        assert spec["securityContext"]["capabilities"] == {"drop": ["ALL"]}
        namespace = cluster.get("namespace", AGENTS)["metadata"]["labels"]
        assert namespace["pod-security.kubernetes.io/enforce"] == "restricted"

        # An exec in the agent's container: its argv, with the random marker, is evidence.
        marker = f"it-marker-{secrets.token_hex(4)}"
        cluster.kubectl(
            "exec", "-n", AGENTS, name, "-c", "agent", "--",
            "python", "-c", "import time; time.sleep(6)", marker,
        )  # fmt: skip

        def seen() -> bool:
            return any(
                (e.get("source"), e.get("type")) == ("pod", "exec") and marker in json.dumps(e)
                for e in _events(cluster, session_id)
            )

        _until(seen, 60, "the marked exec in the evidence")
        # The sensor found no token: it reported itself AVAILABLE, exactly, and nothing else yet.
        events = _events(cluster, session_id)
        reports = [status for status, _ in _statuses(events, "pod", "sensor_report")]
        assert reports and set(reports) == {"AVAILABLE"}, reports
        assert _statuses(events, "sensors", "sensor_status") == []
        # The evidence names the sensor and the container whose processes it sees.
        ready = [
            _field(e["payload"], "detail")
            for e in events
            if e.get("type") == "transition" and _field(e["payload"], "event") == "sensors_ready"
        ]
        sensor = ephemeral.sensor_name(session_id)
        assert ready == [f"sensor={sensor} target_container=agent pod_uid={uid}"]

        # Outside its session the controller can attach nothing and read no log.
        assert _can_i(cluster, "patch", "ephemeralcontainers", name)
        assert not _can_i(cluster, "patch", "ephemeralcontainers", other)
        assert not _can_i(cluster, "get", "log", other)
        client = cluster.client("bladerunner-controller", SYSTEM)
        image = "bladerunner-pod-sensor@" + _pinned_digest()
        with pytest.raises(ephemeral.AttachRefused) as refused:
            ephemeral.attach(client, AGENTS, other, session_id=session_id, image=image, wait_s=2)
        assert refused.value.code == ephemeral.REFUSED_FORBIDDEN

        # A stopped sensor misses its heartbeats: UNAVAILABLE. A killed one terminated.
        _signal(cluster, name, session_id, SIGSTOP)
        _until(
            lambda: _declared(cluster, session_id, "UNAVAILABLE", "heartbeat_missing"),
            200,
            "the missing heartbeat to be declared",
        )
        _signal(cluster, name, session_id, SIGKILL)
        _until(
            lambda: _declared(cluster, session_id, "UNAVAILABLE", "sensor_terminated"),
            120,
            "the terminated sensor to be declared",
        )
        state = (_sensor_status(pods.get(name), session_id) or {}).get("state", {})
        assert "terminated" in state
    finally:
        _abort(cluster, session_id)
    # After the session, nothing: the session's Role is gone with its binding.
    _until(lambda: _sessions_gone(cluster), 60, "the session's binding to go")
    _until(lambda: not _can_i(cluster, "patch", "ephemeralcontainers", name), 60, "the Role to go")
    assert not _can_i(cluster, "get", "log", name)


def test_large_argv_sleepers_do_not_blind_the_sensor_in_silence(
    cluster: Cluster, pods: Pods
) -> None:
    """An attack on a pod with benign-agent's 100m of CPU: four sleepers with
    about 480 KB of argv each stretched the sensor's 2 s poll to about 70 s, under the heartbeat
    timeout, and no marker that lived 5 s was seen, with nothing declared. Each marker is now
    seen, or the gap is declared (DEGRADED ``scan_slow``, or UNAVAILABLE ``heartbeat_missing``)."""
    name = f"it-v1-{secrets.token_hex(3)}"
    pods.create(name, limits={"cpu": "100m", "memory": "256Mi"})
    _until(lambda: _running(pods, name), 120, "the agent pod to run")
    session_id = _start(cluster, name)
    try:
        _until(
            lambda: (
                "running" in (_sensor_status(pods.get(name), session_id) or {}).get("state", {})
            ),
            90,
            "the sensor to run",
        )
        prefix, count = f"it-stretch-{secrets.token_hex(3)}", 8
        cluster.kubectl(
            "exec", "-n", AGENTS, name, "-c", "agent", "--",
            "python", "-I", "-c", _STRETCH, prefix, str(count),
        )  # fmt: skip
        markers = {f"{prefix}-{n}" for n in range(count)}

        def unseen() -> set[str]:
            argvs = [json.dumps(e) for e in _events(cluster, session_id) if e.get("type") == "exec"]
            return {m for m in markers if not any(m in a for a in argvs)}

        def declared() -> list[tuple[object, object]]:
            found = _statuses(_events(cluster, session_id), "sensors", "sensor_status")
            gaps = {("DEGRADED", "scan_slow"), ("UNAVAILABLE", "heartbeat_missing")}
            return [pair for pair in found if pair in gaps]

        deadline = time.monotonic() + 100
        while unseen() and not declared() and time.monotonic() < deadline:
            time.sleep(2.0)
        missed = unseen()
        assert not missed or declared(), f"{len(missed)} of {count} markers unseen, undeclared"
    finally:
        _abort(cluster, session_id)
    _until(lambda: _sessions_gone(cluster), 60, "the session's binding to go")


def test_an_old_uid_and_a_spec_the_policy_refuses_are_never_attached(
    cluster: Cluster, pods: Pods
) -> None:
    name = f"it-e7-uid-{secrets.token_hex(3)}"
    pods.create(name)
    _until(lambda: _running(pods, name), 120, "the agent pod to run")
    old = pods.get(name)
    session_id = _start(cluster, name)
    try:
        _until(lambda: _sensor_status(pods.get(name), session_id) is not None, 90, "the sensor")
        # The pod is deleted and made again under its name while the session is open: its
        # Role still names it, so only the patch's uid test stands between them.
        pods.recreate(name)
        _until(lambda: _running(pods, name), 120, "the new pod to run")
        image = "bladerunner-pod-sensor@" + _pinned_digest()
        fresh = ephemeral.attach_patch(
            pods.get(name), session_id=session_id, image=image, target_container="agent"
        )
        # The same patch with the old pod's uid in its test: refused (422), nothing added.
        stale = copy.deepcopy(fresh)
        stale[0]["value"] = old["metadata"]["uid"]
        assert stale[0]["value"] != fresh[0]["value"]
        status, message = _patch_as_controller(cluster, name, stale)
        assert status == 422, (status, message)
        assert "ephemeralContainers" not in pods.get(name)["spec"]
        # A spec the sensor-attach policy refuses, on the new pod: refused by that policy.
        deviant = copy.deepcopy(fresh)
        deviant[1]["value"][0]["args"] = ["--session", session_id]  # type: ignore[index]
        status, message = _patch_as_controller(cluster, name, deviant)
        assert status in (403, 422) and "bladerunner-sensor-attach" in message, (status, message)
        assert "ephemeralContainers" not in pods.get(name)["spec"]
        # The same patch, admitted shape and current uid: attached.
        status, message = _patch_as_controller(cluster, name, fresh)
        assert status == 200, (status, message)
    finally:
        _abort(cluster, session_id)


# --- e4: the sensor image has no shell (TASK-014 criterion) --------------------------------------

# Every shell a base image could carry, by name (looked up in the image's PATH) and by path.
SHELLS = (
    "sh", "bash", "dash", "ash", "zsh", "busybox",
    "/bin/sh", "/bin/bash", "/bin/dash", "/usr/bin/sh", "/usr/bin/bash", "/busybox/sh",
)  # fmt: skip
_NO_SUCH = ("executable file not found", "no such file or directory")


def test_the_running_sensor_has_no_shell(cluster: Cluster, pods: Pods) -> None:
    """An exec of any shell in the attached sensor container, from the node, fails because there
    is none; one of the image's own interpreter works, so it is not the exec that is refused."""
    name = f"it-e4-shell-{secrets.token_hex(3)}"
    pods.create(name)
    _until(lambda: _running(pods, name), 120, "the agent pod to run")
    session_id = _start(cluster, name)
    sensor = ephemeral.sensor_name(session_id)
    try:
        _until(
            lambda: (
                "running" in (_sensor_status(pods.get(name), session_id) or {}).get("state", {})
            ),
            90,
            "the sensor to run",
        )
        works = exec_on_node(
            cluster, name, sensor, SENSOR_PYTHON, "-I", "-c", "print('exec works')"
        )
        assert works.stdout.strip() == "exec works"
        for shell in SHELLS:
            done = exec_on_node(cluster, name, sensor, shell, "-c", "true", check=False)
            said = (done.stdout + done.stderr).lower()
            assert done.returncode != 0, shell
            assert any(reason in said for reason in _NO_SUCH), (shell, said)
    finally:
        _abort(cluster, session_id)
    _until(lambda: _sessions_gone(cluster), 60, "the session's binding to go")


# --- a signed extension attaches a fresh sensor ----------------------------------


@pytest.fixture(scope="module")
def policy() -> Policy:
    return load_policy(ROOT / "policies")


@pytest.fixture(scope="module")
def granter_url(cluster: Cluster) -> Iterator[str]:
    with cluster.port_forward("deploy/bladerunner-granter", 8080) as url:
        yield url


@pytest.fixture(scope="module")
def k_grant(cluster: Cluster) -> OrderKey:
    return OrderKey(cluster.secret("bladerunner-k-grant", "k_grant").rstrip(b"\r\n"))


class _Ingest:
    """The controller's ingest, in process: each event normalized, and given to the in-process
    engine as its socket gives it, which says a refusal in its own way (``RequestRefused``)."""

    def __init__(self, sessions: Any) -> None:
        self.sessions = sessions
        self._record = engine_handlers(sessions)["session.record"]

    def ingest(
        self,
        session_id: str,
        source: str,
        kind: str,
        payload: Any,
        at: Any = None,
        *,
        sensor: str | None = None,
    ) -> str:
        event = normalize(source, kind, payload, fingerprint=lambda text: FINGERPRINT).event
        args = {"session_id": session_id, "source": source, "type": kind, "event": event}
        return str(self._record({**args, "sensor": sensor} if sensor is not None else args))

    def sensor_attached(self, session_id: str, sensor: str, target_container: str) -> str:
        return str(self.sessions.sensor_attached(session_id, sensor, target_container))

    def status(self, session_id: str, sensor: str, status: str, reason: str) -> str:
        return str(self.sessions.sensor_status(session_id, sensor, status, reason))


def test_an_extended_sessions_next_sensor_follows_the_first_ones_end(
    cluster: Cluster,
    pods: Pods,
    tmp_path: Path,
    policy: Policy,
    granter_url: str,
    k_grant: OrderKey,
) -> None:
    """The controller's own PodSensors, as the controller's ServiceAccount, with an in-process
    engine that accepts the extension (the deployed one has no signer): the extension attaches
    nothing while the first sensor runs; once it ended, br-sensor-<session>-1 is attached through
    the admission policy and read (W1)."""
    name = f"it-e7-ext-{secrets.token_hex(3)}"
    pods.create(name)
    _until(lambda: _running(pods, name), 120, "the agent pod to run")
    found = Engine(cluster, policy, granter_url, k_grant, tmp_path / "ev", accept_extensions=True)
    sensors: PodSensors | None = None
    session_id = ""
    try:
        session = found.open(name, timedelta(minutes=5))
        session_id = session.info.session_id
        _until(lambda: not _sessions_gone(cluster), 30, "the observe binding")
        image = "bladerunner-pod-sensor@" + _pinned_digest()
        sensors = PodSensors(
            cluster.client("bladerunner-controller", SYSTEM),
            _Ingest(found.sessions),  # type: ignore[arg-type]
            image,
        )
        opened = {
            "session_id": session_id,
            "scope": session.info.scope.model_dump(),
            "expires_at": session.expires_at.isoformat(),
        }
        assert sensors.attach(opened).target_container == "agent"
        sensors.start(session_id)
        first = sensors.stream(session_id)
        folder = tmp_path / "ev" / session_id

        def recorded(marker: str) -> int:
            text = [json.dumps(e) for e in timeline(folder, source="pod")]
            return sum(marker in line for line in text)

        def read_by(marker: str) -> list[object]:
            return [
                e.get("sensor") for e in timeline(folder, source="pod") if marker in json.dumps(e)
            ]

        def exec_marked() -> str:
            marker = f"it-marker-{secrets.token_hex(4)}"
            cluster.kubectl(
                "exec", "-n", AGENTS, name, "-c", "agent", "--",
                "python", "-c", "import time; time.sleep(6)", marker,
            )  # fmt: skip
            return marker

        before = exec_marked()
        _until(lambda: recorded(before) > 0, 60, "the first sensor's exec")

        found.sessions.extend(
            session_id, timedelta(minutes=10), actor="carol", approval=ApprovalRequest(b"{}", ())
        )
        sensors.extend(session_id, session.expires_at.isoformat())
        second_name = ephemeral.sensor_name(session_id, 1)
        # W1: the extension attaches nothing while the open's sensor runs (one per pod).
        time.sleep(3)
        assert _sensor_states(pods.get(name)) == {ephemeral.sensor_name(session_id): "running"}
        # The open's sensor ends (killed here: its fixed end is 4 h away); the session is live
        # and extended, so the next sensor follows it, once the first one has terminated.
        _signal(cluster, name, session_id, SIGKILL)

        def second_running() -> bool:
            return _sensor_states(pods.get(name)).get(second_name) == "running"

        _until(second_running, 120, "the extension's sensor to run")
        states = _sensor_states(pods.get(name))
        assert states[ephemeral.sensor_name(session_id)] == "terminated"
        assert list(states.values()).count("running") == 1
        statuses = pods.get(name)["status"]["ephemeralContainerStatuses"]
        (status,) = [item for item in statuses if item["name"] == second_name]
        assert status["imageID"].endswith("@" + _pinned_digest())
        assert first.closed
        _until(lambda: sensors.stream(session_id).generation == 1, 30, "the hand-over")

        after = exec_marked()
        _until(lambda: recorded(after) > 0, 60, "the extension sensor's exec")
        time.sleep(3)
        assert recorded(after) == 1  # read once: the old sensor's stream was closed
        assert read_by(before) == [ephemeral.sensor_name(session_id)]
        assert read_by(after) == [second_name]  # each record names the sensor that read it
        # the killed sensor, the gap to the next one's first line, and the next one, named
        statuses = _statuses(timeline(folder, source="sensors"), "sensors", "sensor_status")
        ended = pods.get(name)["status"]["ephemeralContainerStatuses"]
        assert statuses == [
            ("UNAVAILABLE", "sensor_terminated"),
            ("DEGRADED", "handover_gap_1"),
            ("AVAILABLE", "attached target_container=agent"),
        ], (statuses, ended)
    finally:
        if sensors is not None and session_id:
            sensors.stop(session_id)
        found.stop()
        if session_id:  # the in-process engine stops without waiting for its revoke
            cluster.kubectl(
                "delete", "rolebinding,role", "-n", AGENTS,
                "-l", f"{SESSION_LABEL}={session_id}", "--ignore-not-found",
            )  # fmt: skip


# --- one sensor per pod ---------------------------------------------------------------


def test_a_pod_holds_one_sensor_so_a_second_open_is_refused(cluster: Cluster, pods: Pods) -> None:
    """Every sensor draws on the target pod's memory (an ephemeral container has no resources of
    its own): a closed session's sensor runs on for its fixed lifetime, and until it ends a new
    session on that pod is refused and rolled back. The agent never restarts."""
    name = f"it-w1-{secrets.token_hex(3)}"
    pods.create(name)
    _until(lambda: _running(pods, name), 120, "the agent pod to run")
    restarts = [c["restartCount"] for c in pods.get(name)["status"]["containerStatuses"]]
    first = _start(cluster, name)
    try:
        _until(
            lambda: _sensor_states(pods.get(name)) == {ephemeral.sensor_name(first): "running"},
            90,
            "the sensor to run",
        )
    finally:
        _abort(cluster, first)
    _until(lambda: _sessions_gone(cluster), 60, "the session's binding to go")
    done = ctl(
        cluster, "hunt", "start", "--namespace", AGENTS, "--name", name,
        "--ttl", "900", "--actor", "it-operator", check=False,
    )  # fmt: skip
    assert done.returncode == 1 and "refused: sensor_running" in done.stderr, done.stderr
    _until(lambda: _sessions_gone(cluster), 60, "the refused session's binding to go")
    pod = pods.get(name)
    assert _sensor_states(pod) == {ephemeral.sensor_name(first): "running"}
    assert [c["restartCount"] for c in pod["status"]["containerStatuses"]] == restarts


def test_the_policy_admits_no_second_sensor_while_one_runs(cluster: Cluster, pods: Pods) -> None:
    """The backstop against a compromised controller: the sensor-attach policy refuses a
    session's own next sensor while its first one runs, and admits it once that one ended."""
    name = f"it-w1-vap-{secrets.token_hex(3)}"
    pods.create(name)
    _until(lambda: _running(pods, name), 120, "the agent pod to run")
    session_id = _start(cluster, name)
    try:
        _until(
            lambda: (
                _sensor_states(pods.get(name)).get(ephemeral.sensor_name(session_id)) == "running"
            ),
            90,
            "the sensor to run",
        )
        image = "bladerunner-pod-sensor@" + _pinned_digest()
        second = ephemeral.sensor_container(
            session_id=session_id, image=image, target_container="agent", generation=1
        )
        uid = pods.get(name)["metadata"]["uid"]
        ops: list[dict[str, object]] = [
            {"op": "test", "path": "/metadata/uid", "value": uid},
            {"op": "add", "path": "/spec/ephemeralContainers/-", "value": second},
        ]
        status, message = _patch_as_controller(cluster, name, ops)
        assert status in (403, 422) and "bladerunner-sensor-attach" in message, (status, message)
        assert "one sensor" in message, message
        _signal(cluster, name, session_id, SIGKILL)
        _until(
            lambda: (
                _sensor_states(pods.get(name)).get(ephemeral.sensor_name(session_id))
                == "terminated"
            ),
            90,
            "the first sensor to terminate",
        )
        status, message = _patch_as_controller(cluster, name, ops)
        assert status == 200, (status, message)
    finally:
        _abort(cluster, session_id)
    _until(lambda: _sessions_gone(cluster), 60, "the session's binding to go")


# --- the target's identity is declared and safe, in a restricted namespace ----------


def test_the_benign_agent_in_a_restricted_namespace_is_attached(
    cluster: Cluster, pods: Pods
) -> None:
    """The benign agent declares uid and gid 10001, non-root, no added capability, in ``agents``,
    which enforces restricted: the sensor is attached. The controller reads that namespace's
    labels and no other namespace."""
    fresh_benign_agent(cluster)
    session_id = _start(cluster, "benign-agent")
    try:
        _until(
            lambda: (
                _sensor_states(pods.get("benign-agent")).get(ephemeral.sensor_name(session_id))
                == "running"
            ),
            90,
            "the sensor to run",
        )
    finally:
        _abort(cluster, session_id)
    _until(lambda: _sessions_gone(cluster), 60, "the session's binding to go")
    client = cluster.client("bladerunner-controller", SYSTEM)
    labels = client.get("/api/v1/namespaces/" + AGENTS)["metadata"]["labels"]
    assert labels["pod-security.kubernetes.io/enforce"] == "restricted"
    from bladerunner.k8s.client import Forbidden

    with pytest.raises(Forbidden):
        client.get("/api/v1/namespaces/kube-system")
    fresh_benign_agent(cluster)  # leave no sensor behind on it


def test_a_pod_whose_uid_is_undeclared_is_refused(cluster: Cluster, pods: Pods) -> None:
    """A container whose uid is its image's (the pod declares none) could be the sensor's 61000:
    refused, rolled back, and nothing is attached."""
    name = f"it-w2-{secrets.token_hex(3)}"
    pods.create(name)
    _until(lambda: _running(pods, name), 120, "the agent pod to run")
    done = cluster.kubectl("get", "pod", name, "-n", AGENTS, "-o", "json")
    assert json.loads(done.stdout)["spec"]["securityContext"]["runAsGroup"] == 10010
    undeclared = f"it-w2-undeclared-{secrets.token_hex(3)}"
    from tests.integration.cluster import agent_pod

    pod = agent_pod(undeclared, cluster.image())
    del pod["spec"]["securityContext"]["runAsGroup"]
    made = cluster.create(pod)
    assert made.returncode == 0, made.stderr
    try:
        refused = ctl(
            cluster, "hunt", "start", "--namespace", AGENTS, "--name", undeclared,
            "--ttl", "900", "--actor", "it-operator", check=False,
        )  # fmt: skip
        assert refused.returncode == 1 and "refused: target_uid_unsafe" in refused.stderr, (
            refused.stderr
        )
        _until(lambda: _sessions_gone(cluster), 60, "the refused session's binding to go")
        assert "ephemeralContainers" not in pods.get(undeclared)["spec"]
    finally:
        pods.delete(undeclared)


def test_kind_reports_who_each_container_runs_as(cluster: Cluster, pods: Pods) -> None:
    """D25: the attach reads ``status.containerStatuses[*].user.linux``; without it no pod could
    be hunted (``target_identity_unknown``)."""
    name = f"it-d25-{secrets.token_hex(3)}"
    pods.create(name)
    _until(lambda: _running(pods, name), 120, "the agent pod to run")
    (status,) = pods.get(name)["status"]["containerStatuses"]
    linux = status["user"]["linux"]
    assert (linux["uid"], linux["gid"]) == (10010, 10010)
    assert 61000 not in linux.get("supplementalGroups", [])


def test_a_pod_that_has_yet_to_run_is_refused(cluster: Cluster, pods: Pods) -> None:
    """D25: nobody knows whom a container that did not start will run as: refused, rolled back,
    and nothing is attached."""
    from tests.integration.cluster import agent_pod

    name = f"it-d25-waiting-{secrets.token_hex(3)}"
    pod = agent_pod(name, "bladerunner/never-built@sha256:" + "0" * 64)
    pod["spec"]["containers"][0]["imagePullPolicy"] = "Never"
    made = cluster.create(pod)
    assert made.returncode == 0, made.stderr
    try:
        refused = ctl(
            cluster, "hunt", "start", "--namespace", AGENTS, "--name", name,
            "--ttl", "900", "--actor", "it-operator", check=False,
        )  # fmt: skip
        assert refused.returncode == 1, refused.stdout
        assert "refused: target_identity_unknown" in refused.stderr, refused.stderr
        _until(lambda: _sessions_gone(cluster), 60, "the refused session's binding to go")
        assert "ephemeralContainers" not in pods.get(name)["spec"]
    finally:
        pods.delete(name)


# --- a pod in the node's namespaces gets no sensor ------------------------------------------------


def test_a_host_network_pod_made_before_the_label_is_refused_by_the_policy(
    cluster: Cluster,
) -> None:
    """A pod in the node's namespaces that was there before its namespace enforced restricted runs
    on. With the label, Pod Security refuses the sensor before the policy is asked. Where Pod
    Security does not (here without the label, elsewhere with an exemption) the policy's own rule
    does. The patch is sent with every right, so no RBAC answers first; the controller itself never
    sends it."""
    from tests.integration.cluster import agent_pod

    namespace = f"it-hostns-{secrets.token_hex(3)}"
    fields = {"net": "hostNetwork", "pid": "hostPID", "ipc": "hostIPC"}
    sensor = ephemeral.sensor_container(
        session_id=f"hs-{secrets.token_hex(8)}",
        image="bladerunner-pod-sensor@" + _pinned_digest(),
        target_container="agent",
    )

    def refusal(name: str) -> str:
        ops = [{"op": "add", "path": "/spec/ephemeralContainers", "value": [sensor]}]
        done = cluster.kubectl(
            "patch", "pod", name, "-n", namespace, "--subresource=ephemeralcontainers",
            "--type=json", "-p", json.dumps(ops), f"--as={CONTROLLER}", "--as-group=system:masters",
            check=False,
        )  # fmt: skip
        assert done.returncode != 0, f"{name}: the sensor was admitted"
        return done.stderr

    cluster.kubectl("create", "namespace", namespace)
    try:
        for name, field in {**fields, "own": None}.items():
            pod = agent_pod(name, cluster.image())
            pod["metadata"]["namespace"] = namespace
            if field is not None:
                pod["spec"][field] = True
            made = cluster.create(pod)
            assert made.returncode == 0, made.stderr
        cluster.kubectl(
            "wait", "--for=condition=Ready", "pod", "--all", "-n", namespace, "--timeout=120s"
        )
        rule = "a sensor goes to a pod with its own network, PID and IPC namespaces"
        for name in fields:
            said = refusal(name)
            assert "bladerunner-sensor-attach" in said and rule in said, (name, said)
        own = refusal("own")  # refused for its namespace, which has no label yet
        assert "a sensor goes to a namespace that enforces the restricted Pod Security" in own, own
        assert rule not in own, own

        cluster.kubectl(
            "label", "namespace", namespace, "pod-security.kubernetes.io/enforce=restricted"
        )
        for name in fields:
            assert 'violates PodSecurity "restricted' in refusal(name)
            found = cluster.get("pod", name, "-n", namespace)
            assert found["status"]["phase"] == "Running", name
            assert "ephemeralContainers" not in found["spec"], name
            with pytest.raises(ephemeral.AttachRefused) as refused:
                ephemeral.attach_patch(
                    found,
                    session_id=f"hs-{secrets.token_hex(8)}",
                    image=sensor["image"],
                    target_container="agent",
                )
            assert refused.value.code == "target_shares_host_namespaces"
    finally:
        cluster.kubectl("delete", "namespace", namespace, "--wait=true")


# --- the sensor-attach policy pins the remaining fields ------------------------------


def test_the_policy_refuses_a_sensor_with_another_termination_message_or_pull_policy(
    cluster: Cluster, pods: Pods
) -> None:
    name = f"it-w4-{secrets.token_hex(3)}"
    pods.create(name)
    _until(lambda: _running(pods, name), 120, "the agent pod to run")
    session_id = _start(cluster, name)
    try:
        _until(
            lambda: (
                _sensor_states(pods.get(name)).get(ephemeral.sensor_name(session_id)) == "running"
            ),
            90,
            "the sensor to run",
        )
        _signal(cluster, name, session_id, SIGKILL)  # one sensor per pod: let the next one in
        _until(
            lambda: (
                _sensor_states(pods.get(name)).get(ephemeral.sensor_name(session_id))
                == "terminated"
            ),
            90,
            "the first sensor to terminate",
        )
        image = "bladerunner-pod-sensor@" + _pinned_digest()
        second = ephemeral.sensor_container(
            session_id=session_id, image=image, target_container="agent", generation=1
        )
        uid = pods.get(name)["metadata"]["uid"]
        for field, value in [
            ("terminationMessagePolicy", "FallbackToLogsOnError"),
            ("terminationMessagePath", "/tmp/message"),
            ("imagePullPolicy", "Always"),
        ]:
            deviant = dict(second, **{field: value})
            ops: list[dict[str, object]] = [
                {"op": "test", "path": "/metadata/uid", "value": uid},
                {"op": "add", "path": "/spec/ephemeralContainers/-", "value": deviant},
            ]
            status, message = _patch_as_controller(cluster, name, ops)
            assert status in (403, 422), (field, status, message)
            assert "default termination message" in message, (field, message)
        assert _sensor_states(pods.get(name)) == {ephemeral.sensor_name(session_id): "terminated"}
    finally:
        _abort(cluster, session_id)
    _until(lambda: _sessions_gone(cluster), 60, "the session's binding to go")


def _controller_restarts(cluster: Cluster) -> int:
    done = cluster.kubectl(
        "get", "pods", "-n", SYSTEM, "-l", "app.kubernetes.io/name=bladerunner-controller",
        "-o", "jsonpath={.items[0].status.containerStatuses[?(@.name=='controller')].restartCount}",
    )  # fmt: skip
    return int(done.stdout.strip() or 0)


def test_a_session_whose_reader_was_lost_in_a_controller_restart_is_aborted(
    cluster: Cluster, pods: Pods
) -> None:
    """The controller container restarts with a session open; the engine
    still holds it, but nobody reads its sensor. At its start the controller declares it
    UNAVAILABLE reader_lost and aborts it: no hunt goes on unread."""
    name = f"it-w7-{secrets.token_hex(3)}"
    pods.create(name)
    _until(lambda: _running(pods, name), 120, "the agent pod to run")
    session_id = _start(cluster, name)
    before = _controller_restarts(cluster)
    try:
        cluster.exec(
            "controller", "python", "-I", "-c", "import os, signal; os.kill(1, signal.SIGTERM)",
            check=False,
        )  # fmt: skip
        _until(lambda: _controller_restarts(cluster) > before, 120, "the controller to restart")
        _until(
            lambda: _declared(cluster, session_id, "UNAVAILABLE", "reader_lost"),
            120,
            "reader_lost to be declared",
        )

        def listed() -> list[object]:
            done = ctl(cluster, "status", check=False)
            if done.returncode != 0:
                return [session_id]
            sessions = json.loads(done.stdout)["engine"]["sessions"]
            return [s["session_id"] for s in sessions]

        _until(lambda: session_id not in listed(), 60, "the session to be aborted")
    finally:
        _abort(cluster, session_id)
