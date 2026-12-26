# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What a hostile pod and a flood do to a hunt, on kind-bladerunner (TASK-026, the security review of
D25 and D26, K1 to K5 and K8; K6 and K7 end the engine: ``test_engine_death_kind``).

* K1: the target is made again with a **normal** container that has the sensor's name and prints
  lines as the sensor: none is recorded, and the sensor's loss is declared ``target_gone``. The
  reader here finds the new pod, never the moment without one, so the test fails where nobody
  compares the uid (before ``d83e43f``).
* K2 and K3: what the kubelet says of who runs (``user.linux``) when an image puts its user in group
  61000, between two runs of a container and after ``kubectl set image``.
* K4: the namespace's ``edit`` role cannot write that ``status``.
* K5: a flood spends the events' part of the sensor's bytes, not the heartbeats', which are on time
  while it lasts; a suspension is verified in the middle of one.
* K8: the target ends its process when it sees the sensor, at the open and at the hand-over; its
  image changes, or the patch's answer is lost, while the sensor is attached.

K2 and K3 build an image on the host with ``docker`` and load it with ``kind``.
"""

from __future__ import annotations

import itertools
import json
import secrets
import subprocess  # nosec B404 - docker and kind, fixed argv
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.controller.sensors import PodSensors
from bladerunner.hunt.evidence import timeline
from bladerunner.hunt.proposals import ApprovalRequest
from bladerunner.k8s import ephemeral
from bladerunner.k8s.client import TransportError
from bladerunner.k8s.session_rbac import binding_name
from bladerunner.policy.models import Rung
from tests.integration.cluster import AGENTS, CLUSTER, SYSTEM, Cluster, agent_pod, tool
from tests.integration.conftest import Pods
from tests.integration.contain import between_runs, present, remove_session, until
from tests.integration.test_ephemeral_kind import (
    SIGKILL,
    _abort,
    _declared,
    _events,
    _Ingest,
    _pinned_digest,
    _running,
    _sensor_running,
    _sensor_states,
    _signal,
    _start,
    _until,
    ctl,
    granter_url,
    k_grant,
    one_session_at_a_time,
    policy,
)
from tests.integration.test_quarantine_kind import EDITOR, editor
from tests.integration.test_rungs_kind import PROBE, Hunt, Scene, _workload, hunt, scene, urls
from tests.integration.test_session_rolebinding_kind import Engine
from tests.integration.test_verify_kind import _of, _sensed, _target

__all__ = [
    "editor",
    "granter_url",
    "hunt",
    "k_grant",
    "one_session_at_a_time",
    "policy",
]  # fixtures
__all__ += ["scene", "urls"]

pytestmark = pytest.mark.integration


def _bound(cluster: Cluster, session_id: str, mode: str) -> bool:
    return present(cluster, "rolebinding", binding_name(session_id, mode))


# --- K1: whose log is read -------------------------------------------------------------------------

# Prints what the sensor prints, with numbers that come after the real sensor's.
_FORGER = """
import json, sys, time
seq = 100000
while True:
    print(json.dumps({"seq": seq, "ts": time.time(), "source": "pod", "kind": "exec",
                      "data": {"argv": [sys.argv[1]]}}), flush=True)
    seq += 1
    time.sleep(0.5)
"""


def _impostor(cluster: Cluster, name: str, sensor: str, marker: str) -> dict[str, Any]:
    pod = agent_pod(name, cluster.image())
    forger = json.loads(json.dumps(pod["spec"]["containers"][0]))
    forger.update(name=sensor, command=["python", "-c", _FORGER, marker])
    pod["spec"]["containers"].append(forger)
    return pod


def _swap(cluster: Cluster, pods: Pods, name: str, sensor: str) -> str:
    """Make the target again as a namespace user could; return what the impostor says."""
    marker = f"it-forged-{secrets.token_hex(4)}"
    pods.delete(name)
    made = cluster.create(_impostor(cluster, name, sensor, marker))
    assert made.returncode == 0, made.stderr
    _until(lambda: _running(pods, name), 120, "the impostor to run")
    log = cluster.kubectl("logs", name, "-n", AGENTS, "-c", sensor)
    assert marker in log.stdout  # it does speak, under the sensor's name
    return marker


@pytest.mark.parametrize("wait_s", [0, 130], ids=["at once", "past the 120 s of a stuck sensor"])
def test_a_target_made_again_cannot_speak_as_the_sensor(
    cluster: Cluster, pods: Pods, wait_s: int
) -> None:
    name, session_id = _sensor_running(cluster, pods, "it-k1")
    try:
        _until(lambda: bool(_events(cluster, session_id)), 60, "the first events")
        time.sleep(wait_s)
        marker = _swap(cluster, pods, name, ephemeral.sensor_name(session_id))
        _until(
            lambda: _declared(cluster, session_id, "UNAVAILABLE", "target_gone"),
            90,
            "target_gone to be declared",
        )
        time.sleep(10)  # its lines go on
        assert marker not in json.dumps(_events(cluster, session_id))
    finally:
        _abort(cluster, session_id)


class _Waits:
    """The controller's client, whose reads of the target wait while the target is made again: the
    reader then finds the new pod, as it can, and never the moment without one. ``uids``: the pod
    of each read."""

    def __init__(self, client: Any, pod: str) -> None:
        self._client, self._path = client, ephemeral.pod_path(AGENTS, pod)
        self.free = threading.Event()
        self.free.set()
        self.uids: list[str] = []

    def get(self, path: str, query: Mapping[str, str] | None = None) -> Any:
        if path == self._path:
            assert self.free.wait(180), "the target was never made again"
        found = self._client.get(path, query)
        if path == self._path:
            self.uids.append(str(found["metadata"]["uid"]))
        return found

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)


@pytest.mark.parametrize("extended", [False, True], ids=["the first", "an extension's"])
def test_the_reader_that_finds_the_new_pod_takes_no_line_of_it(
    cluster: Cluster,
    pods: Pods,
    tmp_path: Path,
    policy: Any,
    granter_url: str,
    k_grant: Any,
    extended: bool,
) -> None:
    """With ``extended``, as ``test_an_extended_sessions_next_sensor_follows_the_first_ones_end``,
    then the swap. Without the comparison of uids the impostor's lines are recorded."""
    name = f"it-k1-ext-{secrets.token_hex(3)}"
    pods.run(name)
    found = Engine(cluster, policy, granter_url, k_grant, tmp_path / "ev", accept_extensions=True)
    sensors: PodSensors | None = None
    session_id = ""
    try:
        session = found.open(name, timedelta(minutes=5))
        session_id = session.info.session_id
        _until(lambda: _bound(cluster, session_id, "observe"), 30, "the observe binding")
        client = _Waits(cluster.client("bladerunner-controller", SYSTEM), name)
        sensors = PodSensors(
            client,  # type: ignore[arg-type]
            _Ingest(found.sessions),  # type: ignore[arg-type]
            "bladerunner-pod-sensor@" + _pinned_digest(),
        )
        sensors.attach(
            {
                "session_id": session_id,
                "scope": session.info.scope.model_dump(),
                "expires_at": session.expires_at.isoformat(),
            }
        )
        sensors.start(session_id)
        first = second = ephemeral.sensor_name(session_id)
        _until(
            lambda: _sensor_states(pods.get(name)).get(first) == "running", 90, "the first sensor"
        )
        if extended:
            second = ephemeral.sensor_name(session_id, 1)
            found.sessions.extend(
                session_id,
                timedelta(minutes=10),
                actor="carol",
                approval=ApprovalRequest(b"{}", ()),
            )
            sensors.extend(session_id, session.expires_at.isoformat())
            _signal(cluster, name, session_id, SIGKILL)
            _until(
                lambda: _sensor_states(pods.get(name)).get(second) == "running", 120, "the next one"
            )
            _until(lambda: sensors.stream(session_id).generation == 1, 30, "the hand-over")
        old = str(pods.get(name)["metadata"]["uid"])
        client.free.clear()
        try:
            marker = _swap(cluster, pods, name, second)
        finally:
            client.free.set()
        folder = tmp_path / "ev" / session_id
        _until(
            lambda: "target_gone" in json.dumps(timeline(folder, source="sensors")),
            90,
            "target_gone to be declared",
        )
        time.sleep(10)
        assert set(client.uids) - {old}, "the reader never found the new pod"
        assert marker not in json.dumps(timeline(folder))
    finally:
        if sensors is not None and session_id:
            sensors.stop(session_id)
        found.stop()
        if session_id:
            remove_session(cluster, session_id)


# --- K2 to K4: who runs, as the kubelet says it ----------------------------------------------------


@pytest.fixture(scope="module")
def group_image(cluster: Cluster, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    """The bladerunner image with user 10010 in group 61000 by its ``/etc/group``, on the nodes."""
    base, tag = cluster.image().partition("@")[0], "bladerunner-it-group:61000"
    folder = tmp_path_factory.mktemp("group")
    (folder / "Dockerfile").write_text(
        f"FROM {base}:0.1.0\nUSER 0\n"
        "RUN echo 'it:x:10010:10010::/:/bin/false' >> /etc/passwd"
        " && echo 'sensor:x:61000:it' >> /etc/group\n",
        encoding="ascii",
    )
    kind = tool("kind")
    assert kind is not None, "kind pinned by sha256 is required"
    for argv in (
        ["docker", "build", "-q", "-t", tag, str(folder)],
        [kind, "load", "docker-image", tag, "--name", CLUSTER],
    ):
        done = subprocess.run(argv, capture_output=True, text=True, timeout=300, check=False)
        assert done.returncode == 0, done.stderr
    yield tag
    subprocess.run(["docker", "rmi", tag], capture_output=True, timeout=60, check=False)


def _refused(cluster: Cluster, name: str) -> str:
    done = ctl(
        cluster, "hunt", "start", "--namespace", AGENTS, "--name", name,
        "--ttl", "900", "--actor", "it-operator", check=False,
    )  # fmt: skip
    assert done.returncode == 1, done.stdout
    return str(done.stderr)


def _groups(pod: dict[str, Any]) -> list[int]:
    return [
        group
        for key in ("containerStatuses", "initContainerStatuses")
        for status in pod["status"].get(key, [])
        for group in status.get("user", {}).get("linux", {}).get("supplementalGroups", [])
    ]


@pytest.mark.parametrize("where", ["container", "sidecar", "init"])
def test_a_group_61000_that_only_the_image_gives_is_refused(
    cluster: Cluster, pods: Pods, group_image: str, where: str
) -> None:
    name = f"it-k2-{secrets.token_hex(3)}"
    pod = agent_pod(name, cluster.image())
    (agent,) = pod["spec"]["containers"]
    if where == "container":
        agent["image"] = group_image
    else:
        other = {**json.loads(json.dumps(agent)), "name": "other", "image": group_image}
        if where == "sidecar":
            other["restartPolicy"] = "Always"
        pod["spec"]["initContainers"] = [other]
    made = cluster.create(pod)
    assert made.returncode == 0, made.stderr
    try:
        _until(lambda: 61000 in _groups(pods.get(name)), 120, "the kubelet to report the group")
        error = _refused(cluster, name)
        assert "refused: target_runs_as_sensor_uid" in error, error
        assert "ephemeralContainers" not in pods.get(name)["spec"]
    finally:
        pods.delete(name)


def test_who_runs_is_known_or_refused_between_two_runs_of_a_container(
    cluster: Cluster, pods: Pods
) -> None:
    """In its back-off the kubelet says nothing of who will run, or what ran. With nothing the hunt
    is refused; with what ran it is who the spec fixes, and the hunt opens. All of it in one
    back-off, the one after the third restart: 40 s at least, and seen from its start."""
    name = f"it-k3-{secrets.token_hex(3)}"
    pod = agent_pod(name, cluster.image())
    pod["spec"]["containers"][0]["command"] = ["python", "-c", "raise SystemExit(1)"]
    made = cluster.create(pod)
    assert made.returncode == 0, made.stderr
    status: dict[str, Any] = {}

    def read() -> dict[str, Any]:
        (found,) = pods.get(name)["status"].get("containerStatuses") or [{}]
        return dict(found)

    def backing_off() -> bool:
        nonlocal status
        status = read()
        return between_runs(status) and status["restartCount"] >= 3

    def same_back_off() -> None:
        now = read()
        assert between_runs(now) and now["restartCount"] == status["restartCount"], (status, now)

    try:
        until(backing_off, 120, "the container to back off", lambda: status)
        began = time.monotonic()
        print("user between two runs:", status.get("user"))  # K3: what this kubelet reports
        if "user" not in status:
            assert "refused: target_identity_unknown" in _refused(cluster, name)
            same_back_off()
            assert "ephemeralContainers" not in pods.get(name)["spec"]
            return
        linux = status["user"]["linux"]
        assert (linux["uid"], linux["gid"]) == (10010, 10010)
        assert 61000 not in linux.get("supplementalGroups", [])
        session_id = _start(cluster, name)
        try:
            print(f"hunt opened {time.monotonic() - began:.1f} s into the back-off")
            same_back_off()
        finally:
            _abort(cluster, session_id)
    finally:
        pods.delete(name)


def test_an_image_changed_under_a_running_pod_is_seen_once_it_runs(
    cluster: Cluster, pods: Pods, group_image: str, editor: str
) -> None:
    """The uid and the gid stay, the group comes: what SECURITY.md declares of a later change."""
    name = f"it-k3-set-{secrets.token_hex(3)}"
    uid = pods.run(name)
    cluster.kubectl(
        "set", "image", f"pod/{name}", f"agent={group_image}", "-n", AGENTS, f"--as={editor}"
    )
    (status,) = pods.get(name)["status"]["containerStatuses"]
    print("user right after set image:", status.get("user"), status.get("state"))
    _until(lambda: 61000 in _groups(pods.get(name)), 120, "the new image's group to be reported")
    live = pods.get(name)
    assert live["metadata"]["uid"] == uid
    linux = live["status"]["containerStatuses"][0]["user"]["linux"]
    assert (linux["uid"], linux["gid"]) == (10010, 10010)
    error = _refused(cluster, name)
    assert "refused: target_runs_as_sensor_uid" in error, error


def test_a_namespace_editor_cannot_write_who_runs(
    cluster: Cluster, pods: Pods, editor: str
) -> None:
    name = f"it-k4-{secrets.token_hex(3)}"
    pods.run(name)
    user = {"linux": {"uid": 10010, "gid": 10010, "supplementalGroups": []}}
    patch = {"status": {"containerStatuses": [{"name": "agent", "user": user}]}}
    done = cluster.kubectl(
        "patch", "pod", name, "-n", AGENTS, "--subresource=status", "--type=strategic",
        "-p", json.dumps(patch), f"--as={EDITOR}", check=False,
    )  # fmt: skip
    assert done.returncode != 0 and "Forbidden" in done.stderr, done.stderr


# --- K5: a flood -----------------------------------------------------------------------------------

# Processes without end, each with its own argv and long enough for a scan to see it.
_FLOOD = """
import itertools, subprocess, sys, time
quiet = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
end, live = time.monotonic() + float(sys.argv[1]), []
for n in itertools.count():
    if time.monotonic() > end:
        break
    live.append(subprocess.Popen(["sleep", "3." + str(n)], **quiet))
    live = [p for p in live if p.poll() is None]
    time.sleep(0.01)
"""


def _accepted(event: dict[str, Any]) -> float:
    return datetime.fromisoformat(str(event["accepted_at"])).timestamp()


def test_a_flood_leaves_the_heartbeats_and_the_next_session_their_room(
    cluster: Cluster, pods: Pods
) -> None:
    """The heartbeats are looked at while it lasts, after the events' part is spent: none is missing
    and none is late. The other session comes after: the namespace takes one at a time (the sensor's
    attach policy)."""
    name, session_id = _sensor_running(cluster, pods, "it-k5")
    stop = threading.Event()

    def of(kind: str) -> list[dict[str, Any]]:
        return [e for e in _events(cluster, session_id) if e["type"] == kind]

    def over_bytes() -> bool:
        return any(
            int(e["payload"]["fields"]["dropped_sensor_bytes"]) for e in of("limit_exceeded")
        )

    def flood() -> None:
        while not stop.is_set():  # an exec is bounded by kubectl's timeout
            cluster.kubectl(
                "exec", "-n", AGENTS, name, "-c", "agent", "--", "python", "-c", _FLOOD, "60",
                check=False,
            )  # fmt: skip

    flooding = threading.Thread(target=flood, daemon=True)
    try:
        began = time.monotonic()
        flooding.start()
        _until(over_bytes, 900, "the flood to spend the events' part")
        print(f"the events' part was spent within {time.monotonic() - began:.0f} s")
        assert _declared(cluster, session_id, "DEGRADED", "limit_exceeded")
        spent = time.time()
        time.sleep(150)
        assert flooding.is_alive()
        beats = [e for e in of("heartbeat") if _accepted(e) > spent]
        times = [_accepted(e) for e in beats]
        assert len(times) >= 3 and max(b - a for a, b in itertools.pairwise(times)) < 60
        late = [_accepted(e) - float(e["payload"]["fields"]["scan_start"]) for e in beats]
        print(f"heartbeats during the flood: {len(beats)}, the latest {max(late):.1f} s late")
        assert max(late) < 30  # one older than 90 s verifies nothing
        assert len([e for e in of("inventory") if _accepted(e) > spent]) >= 2
        assert not _declared(cluster, session_id, "UNAVAILABLE", "heartbeat_missing")
        assert not _declared(cluster, session_id, "DEGRADED", "heartbeat_dropped")
    finally:
        stop.set()
        _abort(cluster, session_id)
        pods.delete(name)
        flooding.join(90)
    other, next_id = _sensor_running(cluster, pods, "it-k5-next")
    try:
        marker = f"it-marker-{secrets.token_hex(4)}"
        cluster.kubectl(
            "exec", "-n", AGENTS, other, "-c", "agent", "--",
            "python", "-c", "import time; time.sleep(6)", marker,
        )  # fmt: skip
        _until(lambda: marker in json.dumps(_events(cluster, next_id)), 60, "the next one's exec")
    finally:
        _abort(cluster, next_id)


# The probe, and beside it about 60 new processes a second, each alive for one scan at least.
_FLOODING_PROBE = (
    """
import os, time
if os.fork() == 0:
    live = 0
    while True:
        try:
            while live and os.waitpid(-1, os.WNOHANG)[0]:
                live -= 1
        except ChildProcessError:
            live = 0
        if live < 150:
            live += 1
            if os.fork() == 0:
                time.sleep(2.4)
                os._exit(0)
        time.sleep(0.01)
"""
    + PROBE
)


def test_a_suspension_is_verified_in_the_middle_of_a_flood(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    """As ``test_rung_1_needs_both_sources...``: what a flood must not take from the hunt."""
    found = hunt(suspend=True, checked=True)
    pod, uid = _target(cluster, _workload(cluster, scene, share=True, script=_FLOODING_PROBE))
    session = found.promoted(pod, scene.sessions)
    session_id = session.info.session_id
    with _sensed(cluster, found, session):
        _until(
            lambda: bool(_of(found, session_id, "limit_exceeded")),
            180,
            "the flood to go over the rate",
        )
        result, verified = found.suspend(session, pod, uid)
        assert (result.ok, result.detail) == (True, "suspended_and_isolated"), result
        (record,) = _of(found, session_id, "containment_verified")
        assert (verified.held, verified.rung) == (True, Rung.SUSPEND), record
        assert (record["rung"], record["suspension"]) == (1, "verified"), record


# --- K8: the target ends its process when it sees the sensor ---------------------------------------

# It looks for the sensor's user from /scratch/go on (or at once, with "now") and ends when it sees
# one that came later; then it keeps ending, as soon as it is started, for argv[2] seconds.
_EXITS = """
import os, sys, time
seen, go, away = "/scratch/seen", "/scratch/go", float(sys.argv[2])
if os.path.exists(seen) and time.time() - os.path.getmtime(seen) < away:
    os._exit(1)
if sys.argv[1] == "now":
    open(go, "w").close()
known = set()
while True:
    here = set()
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open("/proc/" + pid + "/status") as f:  # its folder is root's: not dumpable
                if "\\nUid:\\t61000\\t" in f.read():
                    here.add(pid)
        except OSError:
            pass
    if here - known and os.path.exists(go) and not os.path.exists(seen):
        open(seen, "w").close()
        os._exit(1)
    known |= here
    time.sleep(0.05)
"""


def _exiting(cluster: Cluster, name: str, when: str, away_s: int) -> dict[str, Any]:
    """The pod shares its process namespace: otherwise the sensor ends with the target's process."""
    pod = agent_pod(name, cluster.image())
    (agent,) = pod["spec"]["containers"]
    agent["command"] = ["python", "-I", "-S", "-c", _EXITS, when, str(away_s)]
    agent["volumeMounts"] = [{"name": "scratch", "mountPath": "/scratch"}]
    pod["spec"]["shareProcessNamespace"] = True
    pod["spec"]["volumes"] = [{"name": "scratch", "emptyDir": {"sizeLimit": "1Mi"}}]
    return pod


class _SlowAnswer:
    """The controller's client, for an attach with something between its patch and what it looks at
    next. ``meanwhile`` runs once, when the API took a patch of the target; with ``lost_s`` the
    patch's answer is then lost, and so is each read of the target for those seconds."""

    def __init__(
        self, client: Any, pod: str, meanwhile: Callable[[], None] | None = None, lost_s: float = 0
    ) -> None:
        self._client, self._meanwhile, self._lost_s = client, meanwhile, lost_s
        self._pod = ephemeral.pod_path(AGENTS, pod)
        self._until = 0.0
        self.slow = threading.Event()  # set: the next patch is the one
        self.patches = 0

    def patch(self, path: str, ops: list[dict[str, object]]) -> Any:
        done = self._client.patch(path, ops)
        self.patches += 1
        if not self.slow.is_set():
            return done
        self.slow.clear()
        if self._meanwhile is not None:
            self._meanwhile()
        if self._lost_s:
            self._until = time.monotonic() + self._lost_s
            raise TransportError("PATCH: the answer was lost")
        return done

    def get(self, path: str, query: Mapping[str, str] | None = None) -> Any:
        if path == self._pod and time.monotonic() < self._until:
            raise TransportError("GET: no answer")
        return self._client.get(path, query)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)


def _opened(session: Any) -> dict[str, Any]:
    return {
        "session_id": session.info.session_id,
        "scope": session.info.scope.model_dump(),
        "expires_at": session.expires_at.isoformat(),
    }


def test_a_target_that_exits_on_seeing_the_sensor_does_not_end_the_hunt(
    cluster: Cluster, pods: Pods
) -> None:
    """The sensor starts after the controller looked at who runs, so the exit it causes comes later;
    and this kubelet goes on saying who ran, in every state of the container that ended."""
    name = f"it-k8-{secrets.token_hex(3)}"
    made = cluster.create(_exiting(cluster, name, "now", 3600))
    assert made.returncode == 0, made.stderr
    session_id = ""
    states: set[str] = set()

    def ended_twice() -> bool:
        (status,) = pods.get(name)["status"]["containerStatuses"]
        states.update(status["state"])
        assert status["user"]["linux"]["uid"] == 10010, status
        return bool(status["restartCount"] >= 2)

    try:
        _until(lambda: _running(pods, name), 120, "the agent to run")
        session_id = _start(cluster, name)
        _until(ended_twice, 120, "the agent to end, and end again")
        assert "terminated" in states, states
        since = time.time()

        def seen(kind: str) -> bool:
            found = _events(cluster, session_id)
            return any(e["type"] == kind and _accepted(e) > since for e in found)

        _until(lambda: seen("heartbeat") and seen("inventory"), 120, "the sensor to go on")
        assert _sensor_states(pods.get(name)) == {ephemeral.sensor_name(session_id): "running"}
        assert not _declared(cluster, session_id, "UNAVAILABLE", "sensor_left_attached")
    finally:
        if session_id:
            _abort(cluster, session_id)
        pods.delete(name)


def test_a_sensor_whose_target_changed_its_image_meanwhile_is_left_and_not_read(
    cluster: Cluster,
    pods: Pods,
    tmp_path: Path,
    policy: Any,
    granter_url: str,
    k_grant: Any,
    group_image: str,
) -> None:
    """The namespace's editor changes the image between the patch and the look: what will run is not
    what was looked at. The attach says that the sensor is in the pod, and the next hunt finds it."""
    name = f"it-k8-image-{secrets.token_hex(3)}"
    pods.run(name)
    found = Engine(cluster, policy, granter_url, k_grant, tmp_path / "ev")
    session_id = ""

    def change() -> None:
        cluster.kubectl("set", "image", f"pod/{name}", f"agent={group_image}", "-n", AGENTS)

    try:
        session = found.open(name, timedelta(minutes=5))
        session_id = session.info.session_id
        _until(lambda: _bound(cluster, session_id, "observe"), 30, "the observe binding")
        client = _SlowAnswer(cluster.client("bladerunner-controller", SYSTEM), name, change)
        client.slow.set()
        sensors = PodSensors(
            client,  # type: ignore[arg-type]
            _Ingest(found.sessions),  # type: ignore[arg-type]
            "bladerunner-pod-sensor@" + _pinned_digest(),
        )
        with pytest.raises(ephemeral.SensorLeft) as left:
            sensors.attach(_opened(session))
        assert (left.value.code, left.value.why) == (
            "sensor_left_attached",
            "target_identity_unknown",
        )
        with pytest.raises(KeyError):
            sensors.stream(session_id)  # nobody reads it
        sensor = ephemeral.sensor_name(session_id)
        _until(
            lambda: _sensor_states(pods.get(name)).get(sensor) == "running", 60, "the left sensor"
        )
    finally:
        found.stop()
        if session_id:
            remove_session(cluster, session_id)
    again = _refused(cluster, name)  # docs/operators.md says what to do
    assert "refused: target_runs_as_sensor_uid" in again or "refused: sensor_running" in again


def test_a_hand_over_whose_patch_lost_its_answer_uses_that_sensor_and_no_other(
    cluster: Cluster,
    pods: Pods,
    tmp_path: Path,
    policy: Any,
    granter_url: str,
    k_grant: Any,
) -> None:
    """The API took the patch and nobody could say so, and the target ends on seeing that sensor:
    once the pod can be read, the container that was sent is recognized as the API gives it back
    (with its defaults) and read, with no other patch."""
    name = f"it-k8-ext-{secrets.token_hex(3)}"
    made = cluster.create(_exiting(cluster, name, "later", 45))
    assert made.returncode == 0, made.stderr
    found = Engine(cluster, policy, granter_url, k_grant, tmp_path / "ev", accept_extensions=True)
    sensors: PodSensors | None = None
    session_id = ""
    try:
        _until(lambda: _running(pods, name), 120, "the agent to run")
        session = found.open(name, timedelta(minutes=5))
        session_id = session.info.session_id
        folder = tmp_path / "ev" / session_id
        _until(lambda: _bound(cluster, session_id, "observe"), 30, "the observe binding")
        client = _SlowAnswer(cluster.client("bladerunner-controller", SYSTEM), name, lost_s=20)
        sensors = PodSensors(
            client,  # type: ignore[arg-type]
            _Ingest(found.sessions),  # type: ignore[arg-type]
            "bladerunner-pod-sensor@" + _pinned_digest(),
            wait_s=2.0,  # the attach's own wait; the hand-over's is the one under test
        )
        sensors.attach(_opened(session))
        sensors.start(session_id)
        first, second = (ephemeral.sensor_name(session_id, n) for n in (0, 1))
        _until(lambda: _sensor_states(pods.get(name)).get(first) == "running", 90, "the sensor")
        found.sessions.extend(
            session_id, timedelta(minutes=20), actor="carol", approval=ApprovalRequest(b"{}", ())
        )
        sensors.extend(session_id, session.expires_at.isoformat())
        cluster.kubectl(
            "exec", "-n", AGENTS, name, "-c", "agent", "--",
            "python", "-c", "open('/scratch/go', 'w').close()",
        )  # fmt: skip
        before, _ = client.patches, client.slow.set()
        _signal(cluster, name, session_id, SIGKILL)

        def said() -> str:
            return json.dumps(timeline(folder, source="sensors"))

        _until(lambda: "extension_sensor_delayed" in said(), 120, "the wait to be declared")
        _until(lambda: sensors.stream(session_id).generation == 1, 120, "the sensor to be used")
        _until(
            lambda: any(
                e["type"] == "inventory" and second in json.dumps(e) for e in timeline(folder)
            ),
            90,
            "the second sensor to be read",
        )
        assert client.patches == before + 1
        assert set(_sensor_states(pods.get(name))) == {first, second}
        (agent,) = pods.get(name)["status"]["containerStatuses"]
        assert agent["restartCount"] >= 1, "the target never ended on seeing it"
        assert "extension_sensor_not_attached" not in said()
        assert "sensor_left_attached" not in said()
    finally:
        if sensors is not None and session_id:
            sensors.stop(session_id)
        found.stop()
        if session_id:
            remove_session(cluster, session_id)
        pods.delete(name)
