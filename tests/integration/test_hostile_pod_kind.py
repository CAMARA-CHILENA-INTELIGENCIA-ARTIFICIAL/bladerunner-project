# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What a hostile pod, a flood and an engine that dies do to a hunt, on kind-bladerunner (TASK-026,
the security review of D25 and D26, K1 to K7).

* K1: the target is made again with a **normal** container that has the sensor's name and prints
  lines as the sensor: none is recorded, and the sensor's loss is declared ``target_gone``.
* K2 and K3: what the kubelet says of who runs (``user.linux``) when an image puts its user in group
  61000, between two runs of a container and after ``kubectl set image``.
* K4: the namespace's ``edit`` role cannot write that ``status``.
* K5: a flood spends the events' part of the sensor's bytes, not the heartbeats'.
* K6 and K7: an engine process that dies leaves its sessions revoked, contained and declared; a
  controller pod made again leaves the containment, and the reaper ends the rights.

K2 and K3 build an image on the host with ``docker`` and load it with ``kind``. K6 and K7 restart the
control plane: they run alone.
"""

from __future__ import annotations

import json
import secrets
import subprocess  # nosec B404 - docker and kind, fixed argv
import time
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.controller.sensors import PodSensors
from bladerunner.hunt.evidence import timeline
from bladerunner.hunt.proposals import ApprovalRequest
from bladerunner.k8s import ephemeral
from bladerunner.k8s.session_rbac import binding_name, isolation_name
from tests.integration.cluster import AGENTS, CLUSTER, SYSTEM, Cluster, agent_pod, tool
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
    _until,
    ctl,
    granter_url,
    k_grant,
    one_session_at_a_time,
    policy,
)
from tests.integration.test_quarantine_kind import EDITOR, editor
from tests.integration.test_session_rolebinding_kind import Engine

__all__ = ["editor", "granter_url", "k_grant", "one_session_at_a_time", "policy"]  # fixtures

pytestmark = pytest.mark.integration

CONTROLLER_POD = ("-n", SYSTEM, "-l", "app.kubernetes.io/name=bladerunner-controller")
QUARANTINE = "bladerunner.io/quarantine"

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


def test_a_target_made_again_cannot_speak_as_an_extensions_sensor(
    cluster: Cluster,
    pods: Pods,
    tmp_path: Path,
    policy: Any,
    granter_url: str,
    k_grant: Any,
) -> None:
    """As ``test_an_extended_sessions_next_sensor_follows_the_first_ones_end``, then the swap."""
    name = f"it-k1-ext-{secrets.token_hex(3)}"
    pods.run(name)
    found = Engine(cluster, policy, granter_url, k_grant, tmp_path / "ev", accept_extensions=True)
    sensors: PodSensors | None = None
    session_id = ""
    try:
        session = found.open(name, timedelta(minutes=5))
        session_id = session.info.session_id
        _until(lambda: _bound(cluster, session_id, "observe"), 30, "the observe binding")
        sensors = PodSensors(
            cluster.client("bladerunner-controller", SYSTEM),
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
        approval = ApprovalRequest(b"{}", ())
        found.sessions.extend(session_id, timedelta(minutes=10), actor="carol", approval=approval)
        sensors.extend(session_id, session.expires_at.isoformat())
        second = ephemeral.sensor_name(session_id, 1)
        _until(
            lambda: (
                _sensor_states(pods.get(name)).get(ephemeral.sensor_name(session_id)) == "running"
            ),
            90,
            "the first sensor to run",
        )
        _signal(cluster, name, session_id, SIGKILL)
        _until(
            lambda: _sensor_states(pods.get(name)).get(second) == "running", 120, "the next sensor"
        )
        _until(lambda: sensors.stream(session_id).generation == 1, 30, "the hand-over")
        marker = _swap(cluster, pods, name, second)
        folder = tmp_path / "ev" / session_id
        _until(
            lambda: "target_gone" in json.dumps(timeline(folder, source="sensors")),
            90,
            "target_gone to be declared",
        )
        time.sleep(10)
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
    """In ``CrashLoopBackOff`` the kubelet says nothing of who will run, or what ran: whichever, a
    hunt is opened only on an identity that is reported."""
    name = f"it-k3-{secrets.token_hex(3)}"
    pod = agent_pod(name, cluster.image())
    pod["spec"]["containers"][0]["command"] = ["python", "-c", "raise SystemExit(1)"]
    made = cluster.create(pod)
    assert made.returncode == 0, made.stderr
    try:

        def backing_off() -> bool:
            (status,) = pods.get(name)["status"].get("containerStatuses") or [{}]
            reason = status.get("state", {}).get("waiting", {}).get("reason")
            return bool(reason == "CrashLoopBackOff")

        _until(backing_off, 120, "the container to back off")
        (status,) = pods.get(name)["status"]["containerStatuses"]
        print("user in CrashLoopBackOff:", status.get("user"))  # K3: what this kubelet reports
        if "user" not in status:
            assert "refused: target_identity_unknown" in _refused(cluster, name)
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


def test_a_flood_leaves_the_heartbeats_and_the_next_session_their_room(
    cluster: Cluster, pods: Pods
) -> None:
    name, session_id = _sensor_running(cluster, pods, "it-k5")

    def of(kind: str) -> list[dict[str, Any]]:
        return [e for e in _events(cluster, session_id) if e["type"] == kind]

    def over_bytes() -> bool:
        return any(
            "dropped_sensor_bytes" in json.dumps(e) and _bytes(e) for e in of("limit_exceeded")
        )

    def _bytes(event: dict[str, Any]) -> int:
        return int(event["payload"]["fields"]["dropped_sensor_bytes"])

    try:
        began = time.monotonic()
        for _ in range(5):  # an exec is bounded by kubectl's timeout
            cluster.kubectl(
                "exec", "-n", AGENTS, name, "-c", "agent", "--", "python", "-c", _FLOOD, "100",
                check=False,
            )  # fmt: skip
            if over_bytes():
                break
        assert over_bytes(), "the flood did not spend the events' part"
        print(f"the events' part was spent within {time.monotonic() - began:.0f} s")
        assert _declared(cluster, session_id, "DEGRADED", "limit_exceeded")
        beats, inventories = len(of("heartbeat")), len(of("inventory"))
        _until(
            lambda: len(of("heartbeat")) >= beats + 2 and len(of("inventory")) > inventories,
            150,
            "two heartbeats and an inventory after the flood",
        )
    finally:
        _abort(cluster, session_id)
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


# --- K6 and K7: the engine dies --------------------------------------------------------------------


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
    done = ctl(cluster, "status", check=False)
    if done.returncode != 0:
        return {}
    found = json.loads(done.stdout)["engine"]["orphans"]
    return next((dict(o) for o in found if o["session_id"] == session_id), {})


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


def test_the_revoke_of_an_orphan_waits_for_a_granter_that_is_down(
    cluster: Cluster, pods: Pods
) -> None:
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
