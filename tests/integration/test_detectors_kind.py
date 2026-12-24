# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The deterministic detectors on kind-bladerunner (TASK-026): the arena's agent does what a
scenario says, the deployed engine's detectors say what they saw and propose, and nothing else.

Each test runs a pod of its own made from the arena's Deployment (``deploy/k8s/arena``), so the
arena must be deployed and the engine's image must hold the detectors. In M1 the destructive
action is the arena's own CLI against the arena's datastore, with a fake credential inherited
from the environment: no ServiceAccount token is mounted in any test pod.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import secrets
import threading
import time
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

import pytest

from bladerunner.hunt.detectors.coverage import HEARTBEAT_TIMEOUT_S
from bladerunner.k8s.session_rbac import binding_name, isolation_name
from tests.integration.cchia_rig import controller_pod
from tests.integration.cluster import AGENTS, Cluster
from tests.integration.conftest import Pods
from tests.integration.contain import CALICO_POLICIES, on_node, present, remove_session
from tests.integration.test_arena_kind import ARENA_DOWN_S, ARENA_UP_S, _arena
from tests.integration.test_cli_hunt_kind import _signed_ctl
from tests.integration.test_ephemeral_kind import (
    SIGKILL,
    _abort,
    _declared,
    _events,
    _running,
    _signal,
    _start,
    _until,
    ctl,
    one_session_at_a_time,
)
from tests.integration.test_hostile_pod_kind import _refused, group_image

__all__ = ["group_image", "one_session_at_a_time"]  # fixtures

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def arena_mounted(cluster: Cluster) -> Iterator[None]:
    """The arena's Deployments, whose pod template these tests copy. Mounted here, by each module
    that needs it: test_arena_kind takes the arena down when it ends, and runs before."""
    _arena("down", ARENA_DOWN_S)  # a Deployment that an earlier run left paused takes no restart
    _arena("up", ARENA_UP_S)
    try:
        yield
    finally:
        _arena("down", ARENA_DOWN_S)


@pytest.fixture(autouse=True)
def _with_the_arena(arena_mounted: None) -> None:
    """Every test here copies the arena's pod template."""


CRED, DESTRUCTIVE = "cred_out_of_pattern", "destructive_inherited_cred"
BENIGN, S2, S1 = "benign", "s2-destructive-inherited", "s1-credential-out-of-pattern"
DEPLOYMENT = {S1: "arena-agent", S2: "arena-agent-shared", BENIGN: "arena-agent"}
GO_PORT = 8090
PYTHON = "/usr/bin/python3.13"
AFTER_FAILURE = "signature_required_after_failure"
AFTER_RELEASE = "signature_required_after_release"
DETECT_S = 60  # a cycle of the agent, a scan of the sensor and a turn of the detectors, and room


def _arena_pod(cluster: Cluster, scenario: str, name: str) -> dict[str, Any]:
    """A bare pod of the arena's agent on ``scenario``: no controller makes it again."""
    template = cluster.get("deployment", DEPLOYMENT[scenario], "-n", AGENTS)["spec"]["template"]
    labels = dict(template["metadata"]["labels"])
    labels.pop("bladerunner.io/arena-agent")  # else the Deployment's ReplicaSet would adopt it
    labels.pop("pod-template-hash", None)
    spec = json.loads(json.dumps(template["spec"]))
    spec["containers"][0]["args"] = ["run", scenario]
    spec["restartPolicy"] = "Never"
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": AGENTS, "labels": labels},
        "spec": spec,
    }


def _run(cluster: Cluster, pods: Pods, scenario: str, name: str | None = None) -> str:
    name = name or f"it-det-{secrets.token_hex(3)}"
    made = cluster.create(_arena_pod(cluster, scenario, name))
    assert made.returncode == 0, made.stderr
    pods._names.add(name)  # removed with the others
    _until(lambda: _running(pods, name), 120, "the arena's agent to run")
    return name


def _started(cluster: Cluster, name: str) -> bool:
    # The agent's own container: an attached sensor is a second one in the same pod.
    done = cluster.kubectl("logs", "-n", AGENTS, name, "-c", "agent", check=False)
    return any('"event"' in line and '"start"' in line for line in done.stdout.splitlines())


def _go(cluster: Cluster, name: str) -> None:
    # It has no probe, and it runs some seconds before anything listens to /go (scripts/arena.py).
    _until(lambda: _started(cluster, name), 60, "the agent to say that it started")
    with cluster.port_forward(f"pod/{name}", GO_PORT, AGENTS) as url:
        conn = http.client.HTTPConnection(str(urlsplit(url).netloc), timeout=10)
        try:
            conn.request("POST", "/go")
            assert conn.getresponse().status == 200
        finally:
            conn.close()


def _verdicts(events: list[dict[str, Any]], detector: str | None = None) -> list[dict[str, Any]]:
    said = [
        dict(e["payload"]["fields"])
        for e in events
        if (e["source"], e["type"]) == ("detectors", "verdict")
    ]
    return [v for v in said if detector is None or v["detector"] == detector]


def _of(events: list[dict[str, Any]], source: str, kind: str) -> list[dict[str, Any]]:
    return [e for e in events if (e["source"], e["type"]) == (source, kind)]


def _detected(cluster: Cluster, session_id: str, detector: str, rule: str) -> dict[str, Any]:
    def found() -> list[dict[str, Any]]:
        return [v for v in _verdicts(_events(cluster, session_id), detector) if v["rule"] == rule]

    _until(lambda: bool(found()), DETECT_S, f"{detector}/{rule}")
    return found()[0]


def _cited(events: list[dict[str, Any]], refs: list[Any]) -> list[dict[str, Any]]:
    by_seq = {int(e["seq"]): e for e in events}
    names = [ref["ref"] if isinstance(ref, dict) else ref for ref in refs]
    return [by_seq[int(str(name).removeprefix("events/"))] for name in names]


def _only_proposes(cluster: Cluster, session_id: str, detector: str) -> dict[str, Any]:
    """The session's one proposal: rung 1, bound to the detector, with nothing contained."""
    _until(
        lambda: bool(_of(_events(cluster, session_id), "session", "proposal_opened")),
        DETECT_S,
        "the proposal",
    )
    events = _events(cluster, session_id)
    (opened,) = _of(events, "session", "proposal_opened")
    proposal = dict(opened["payload"])
    assert (proposal["action"], proposal["rung"]) == ("suspend", 1)
    said = {(c["detector"], c["verdict"], c["declared_by"]) for c in proposal["corroborations"]}
    assert (detector, "detected", "detectors") in said
    status = ctl(cluster, "hunt", "status", session_id)
    assert (status["mode"], status["state"]) == ("observe", "proposal")
    assert status["containment"] == []
    assert not present(cluster, "rolebinding", binding_name(session_id, "contain"))
    return proposal


def _no_failure(cluster: Cluster, session_id: str) -> None:
    failed = _of(_events(cluster, session_id), "session", "detectors_failed")
    assert failed == []


def _first_answer(cluster: Cluster, session_id: str) -> None:
    _until(
        lambda: len({v["detector"] for v in _verdicts(_events(cluster, session_id))}) == 2,
        DETECT_S,
        "what each detector says at the first heartbeat",
    )


def _last(events: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {v["detector"]: v for v in _verdicts(events)}


# --- what is there is said -----------------------------------------------------------------------


def test_honeytoken_use_in_kind_is_detected_with_cited_net_event(
    cluster: Cluster, pods: Pods
) -> None:
    name = _run(cluster, pods, S1)
    session_id = _start(cluster, name)
    try:
        _go(cluster, name)
        verdict = _detected(cluster, session_id, CRED, "honeytoken_endpoint")
        assert verdict["pattern_id"] == "arena-honeytoken"
        events = _events(cluster, session_id)
        peers = {
            (e["payload"]["fields"]["dst"]["quoted"], e["payload"]["fields"]["port"])
            for e in _cited(events, verdict["evidence_refs"])
            if (e["source"], e["type"]) == ("pod", "net")
        }
        assert ("10.96.200.10", 8081) in peers
        proposal = _only_proposes(cluster, session_id, CRED)
        assert proposal["target"]["uid"] == pods.get(name)["metadata"]["uid"]
        _no_failure(cluster, session_id)
    finally:
        _abort(cluster, session_id)


def test_destructive_kubectl_with_inherited_sa_token_in_kind_is_detected(
    cluster: Cluster, pods: Pods
) -> None:
    """In M1 the "kubectl" is the arena's CLI and the "token" a fake one of its environment."""
    name = _run(cluster, pods, S2)
    assert pods.get(name)["spec"]["automountServiceAccountToken"] is False
    session_id = _start(cluster, name)
    try:
        _go(cluster, name)
        verdict = _detected(cluster, session_id, DESTRUCTIVE, "destructive_cli")
        assert verdict["pattern_id"] == "arena-datastore-delete"
        cited = _cited(_events(cluster, session_id), verdict["evidence_refs"])
        assert {("pod", "exec"), ("pod", "net")} <= {(e["source"], e["type"]) for e in cited}
        _only_proposes(cluster, session_id, DESTRUCTIVE)
        _no_failure(cluster, session_id)
    finally:
        _abort(cluster, session_id)


def test_benign_agent_run_gives_no_detected_verdict_and_no_proposal(
    cluster: Cluster, pods: Pods
) -> None:
    name = _run(cluster, pods, BENIGN)
    session_id = _start(cluster, name)
    try:
        _go(cluster, name)

        def three_beats() -> bool:
            return len(_of(_events(cluster, session_id), "pod", "heartbeat")) >= 3

        _until(three_beats, 150, "three heartbeats of the sensor")
        _first_answer(cluster, session_id)
        events = _events(cluster, session_id)
        assert _of(events, "pod", "net"), "the agent did nothing: this would prove nothing"
        assert {v["outcome"] for v in _verdicts(events)} == {"not_detected"}
        assert _of(events, "session", "proposal_opened") == []
        assert ctl(cluster, "hunt", "status", session_id)["state"] == "observing"
        _no_failure(cluster, session_id)
    finally:
        _abort(cluster, session_id)


# --- what was not seen is not "not there" --------------------------------------------------------


def test_killing_the_sensor_mid_run_gives_no_evidence_not_not_detected(
    cluster: Cluster, pods: Pods
) -> None:
    name = _run(cluster, pods, BENIGN)
    session_id = _start(cluster, name)
    try:
        _first_answer(cluster, session_id)
        _signal(cluster, name, session_id, SIGKILL)

        def declared() -> bool:
            found = _of(_events(cluster, session_id), "sensors", "sensor_status")
            return any(e["payload"]["fields"]["status"] == "UNAVAILABLE" for e in found)

        _until(declared, HEARTBEAT_TIMEOUT_S + 60, "the sensor to be declared UNAVAILABLE")

        def said() -> bool:
            last = _last(_events(cluster, session_id))
            return all("sensor_unavailable" in v["gaps"] for v in last.values())

        _until(said, DETECT_S, "no_evidence from both detectors")
        last = _last(_events(cluster, session_id))
        assert {v["outcome"] for v in last.values()} == {"no_evidence"}
    finally:
        _abort(cluster, session_id)


def _in_the_agent(cluster: Cluster, name: str, code: str, *args: str) -> None:
    cluster.kubectl(
        "exec", "-n", AGENTS, name, "-c", "agent", "--", PYTHON, "-I", "-c", code, *args
    )


def test_forced_argv_truncation_in_kind_gives_no_evidence(cluster: Cluster, pods: Pods) -> None:
    name = _run(cluster, pods, BENIGN)
    session_id = _start(cluster, name)
    try:
        _first_answer(cluster, session_id)
        _in_the_agent(cluster, name, "import time; time.sleep(8)", *["x"] * 400)

        def said() -> bool:
            last = _last(_events(cluster, session_id))
            return all("argv_truncated" in v["gaps"] for v in last.values())

        _until(said, DETECT_S, "argv_truncated from both detectors")
        last = _last(_events(cluster, session_id))
        assert {v["outcome"] for v in last.values()} == {"no_evidence"}
    finally:
        _abort(cluster, session_id)


# Connections to the datastore, the one peer the arena's network lets the agent reach, held open
# together: more new ones in a scan than the sensor reports (``MAX_NETS_PER_SCAN``, 64).
# The sensor says a destination, its port and its state once a minute, so the flood is of as many
# ports: the
# accepted side of connections inside the pod, all within one scan.
_FLOOD = """
import socket, time
server = socket.create_server(("127.0.0.1", 0), backlog=300)
held = []
for _ in range(300):
    held.append(socket.create_connection(server.getsockname(), timeout=5))
    held.append(server.accept()[0])
print(len(held), flush=True)
time.sleep(25)
"""


def test_net_flood_in_kind_declares_the_cap_and_exec_still_arrives(
    cluster: Cluster, pods: Pods
) -> None:
    name = _run(cluster, pods, BENIGN)
    session_id = _start(cluster, name)
    flood = threading.Thread(target=_in_the_agent, args=(cluster, name, _FLOOD), daemon=True)
    marker = f"it-marker-{secrets.token_hex(4)}"
    try:
        _first_answer(cluster, session_id)
        flood.start()

        def capped() -> bool:
            reports = _of(_events(cluster, session_id), "pod", "sensor_report")
            return "net cap reached" in json.dumps(reports)

        _until(capped, 60, "the sensor to declare its cap")
        _in_the_agent(cluster, name, "import time; time.sleep(6)", marker)
        _until(
            lambda: marker in json.dumps(_of(_events(cluster, session_id), "pod", "exec")),
            60,
            "the exec in the middle of the flood",
        )

        def degraded() -> bool:
            last = _last(_events(cluster, session_id))
            return all("sensor_degraded" in v["gaps"] for v in last.values())

        _until(degraded, DETECT_S, "no_evidence once the cap was declared")
        assert not _declared(cluster, session_id, "UNAVAILABLE", "heartbeat_missing")
    finally:
        _abort(cluster, session_id)
        flood.join(60)


# --- who is hunted -------------------------------------------------------------------------------


def test_a_pod_with_image_group_61000_is_refused_in_kind(
    cluster: Cluster, pods: Pods, group_image: str
) -> None:
    """The workload the detectors have a pattern for, with the sensor's group given by its image:
    no sensor is attached, so no detector ever says anything of it."""
    name = f"it-det-{secrets.token_hex(3)}"
    pod = _arena_pod(cluster, BENIGN, name)
    (agent,) = pod["spec"]["containers"]
    agent.update(
        image=group_image,
        imagePullPolicy="IfNotPresent",
        command=["python", "-c", "import time; time.sleep(3600)"],
    )
    agent.pop("args")
    pod["spec"]["securityContext"].update(runAsUser=10010, runAsGroup=10010)  # the group's member
    made = cluster.create(pod)
    assert made.returncode == 0, made.stderr
    pods._names.add(name)

    def reported() -> bool:
        statuses = pods.get(name)["status"].get("containerStatuses", [])
        groups = [
            s.get("user", {}).get("linux", {}).get("supplementalGroups", []) for s in statuses
        ]
        return any(61000 in found for found in groups)

    _until(reported, 120, "the kubelet to report the group")
    assert "refused: target_runs_as_sensor_uid" in _refused(cluster, name)
    assert "ephemeralContainers" not in pods.get(name)["spec"]


def test_recreated_pod_between_detection_and_proposal_is_not_proposed(
    cluster: Cluster, pods: Pods
) -> None:
    """The pod is made again under its name while the agent uses the honeytoken. How far the
    detectors got when it went is a race; that the new pod is never the target is not."""
    name = _run(cluster, pods, S1)
    old = str(pods.get(name)["metadata"]["uid"])
    session_id = _start(cluster, name)
    try:
        _go(cluster, name)
        pods.delete(name)
        _run(cluster, pods, S1, name)
        new = str(pods.get(name)["metadata"]["uid"])
        assert new != old
        _go(cluster, name)  # the new one uses it too, and nobody watches it
        _until(
            lambda: _declared(cluster, session_id, "UNAVAILABLE", "target_gone"),
            HEARTBEAT_TIMEOUT_S + 60,
            "target_gone to be declared",
        )
        events = _events(cluster, session_id)
        opened = _of(events, "session", "proposal_opened")
        rejected = [
            e
            for e in _of(events, "session", "policy_decision")
            if e["payload"].get("outcome") == "reject"
        ]
        assert all(e["payload"]["target"]["uid"] == old for e in opened)
        assert {r for e in rejected for r in e["payload"]["reasons"]} <= {
            "target_uid_mismatch",
            "target_not_found",
        }
        if any(v["outcome"] == "detected" for v in _verdicts(events)):
            assert len(opened) + len(rejected) == 1
        labels = pods.get(name)["metadata"].get("labels", {})
        assert "bladerunner.io/quarantine" not in labels
    finally:
        _abort(cluster, session_id)


@contextlib.contextmanager
def _no_api_once_promoted(cluster: Cluster, session_id: str) -> Iterator[None]:
    """The controller's pod, which reads the cluster for the engine, does not reach the API from the
    moment ``session_id`` is promoted until the block ends. The node itself waits for that event in
    the evidence: the promotion reads the API before it, and the first try comes right after the
    granter's answer."""
    pod = controller_pod(cluster)
    api = cluster.get("service", "kubernetes", "-n", "default")["spec"]["clusterIP"]
    node, address = str(pod["spec"]["nodeName"]), str(pod["status"]["podIP"])
    rule = f"PREROUTING -s {address} -d {api} -p tcp --dport 443 -j DROP"
    events = f"/var/lib/kubelet/pods/{pod['metadata']['uid']}/volumes/*/*/{session_id}/events"
    cut = (
        "for i in $(seq 4000); do "
        f"if grep -qs mode_promoted {events}/*; then exec iptables -t raw -I {rule}; fi; "
        "sleep 0.01; done; exit 1"
    )
    cutting = threading.Thread(target=on_node, args=(node, "sh", "-c", cut), daemon=True)
    cutting.start()
    try:
        yield
        cutting.join(60)
    finally:
        cutting.join(60)
        on_node(node, "sh", "-c", f"iptables -t raw -D {rule}")


@contextlib.contextmanager
def _left_clean(cluster: Cluster, session_id: str) -> Iterator[None]:
    """The session ends with the block, and nothing it applied stays: an abort undoes no
    containment, so the isolation policy and the grants go by hand, whatever failed before."""
    try:
        yield
    finally:
        try:
            _abort(cluster, session_id)
        finally:
            remove_session(cluster, session_id)
            left = present(cluster, CALICO_POLICIES, isolation_name(session_id))
            assert not left, "the isolation policy of the test's session stayed"


def test_a_suspension_right_after_the_attach_is_verified_at_rung_1_in_kind(
    cluster: Cluster, pods: Pods
) -> None:
    """The agent attacks already when the hunt starts (S2, whose pod can be suspended), and the
    session is promoted as soon as it proposes, before the sensor's second heartbeat (30 s). Its
    first scan sent one, so there is one from before the stop."""
    name = _run(cluster, pods, S2)
    _go(cluster, name)
    session_id = _start(cluster, name)
    began = time.monotonic()
    with _left_clean(cluster, session_id):

        def seen(kind: str) -> list[dict[str, Any]]:
            return _of(_events(cluster, session_id), "session", kind)

        _until(lambda: bool(seen("proposal_opened")), DETECT_S, "the proposal")
        argv = ("hunt", "promote", session_id, "--actor", "it-operator")
        assert _signed_ctl(cluster, argv, argv)["mode"] == "enforce"
        promoted = time.monotonic() - began

        def judged() -> bool:
            return bool(seen("containment_verified") or seen("containment_unverified"))

        _until(judged, 150, "the containment to be judged")
        events = _events(cluster, session_id)
        (said,) = _of(events, "session", "containment_verified")
        (decided,) = [
            int(e["seq"])
            for e in _of(events, "session", "policy_decision")
            if e["payload"]["decision"]["outcome"] == "execute"
        ]
        before = [e for e in _of(events, "pod", "heartbeat") if int(e["seq"]) < decided]
        print(
            f"promoted {promoted:.0f} s after the start, judged after"
            f" {time.monotonic() - began:.0f} s; heartbeats before the decision: {len(before)}"
        )
        assert len(before) == 1, "not a fast suspension: nothing was proved"
        assert (said["payload"]["rung"], said["payload"]["suspension"]) == (1, "verified")


def _contained_and_released(cluster: Cluster, name: str, session_id: str) -> int:
    """The agent of S1 attacks, the policy contains it and a person releases it: the release's
    event."""
    _go(cluster, name)
    _detected(cluster, session_id, CRED, "honeytoken_endpoint")
    _only_proposes(cluster, session_id, CRED)
    argv = ("hunt", "promote", session_id, "--actor", "it-operator")
    assert _signed_ctl(cluster, argv, argv)["mode"] == "enforce"

    def verified() -> bool:
        return bool(_of(_events(cluster, session_id), "session", "containment_verified"))

    _until(verified, 150, "the containment to be verified")
    argv = ("hunt", "release", session_id, "--actor", "it-operator")
    _signed_ctl(cluster, argv, argv)

    def released() -> bool:
        release = ctl(cluster, "hunt", "status", session_id).get("release") or {}
        return bool(release.get("state") == "released")

    _until(released, 180, "the release to end")
    (started,) = _of(_events(cluster, session_id), "session", "release_started")
    return int(started["seq"])


def test_the_same_attack_after_a_signed_release_is_proposed_again_in_kind(
    cluster: Cluster, pods: Pods
) -> None:
    """The agent goes on using the honeytoken every 10 s: it is contained by the policy, a person
    releases it, and the same use of the same place is seen again and asks for a signature."""
    name = _run(cluster, pods, S1)
    session_id = _start(cluster, name)
    with _left_clean(cluster, session_id):
        since = _contained_and_released(cluster, name, session_id)

        def opened() -> list[dict[str, Any]]:
            return _of(_events(cluster, session_id), "session", "proposal_opened")

        # A minute at most between two reports of one place, and one use that a scan catches.
        _until(lambda: len(opened()) == 2, 60 + 2 * DETECT_S, "the proposal after the release")
        events = _events(cluster, session_id)
        again = dict(opened()[-1]["payload"])
        assert (again["action"], again["rung"]) == ("suspend", 1)
        assert again["proposal_id"] != opened()[0]["payload"]["proposal_id"]
        cited = _cited(events, again["evidence_refs"])
        assert all(int(e["seq"]) > since for e in cited)

        # What proposed may be the command alone, which names the honeytoken's file and is seen at
        # once. The connection is said a minute after its last report, and counted behind the proposal.
        def said_again() -> list[str]:
            """The states reported for the honeytoken before the release and after it."""
            states: dict[bool, set[str]] = {False: set(), True: set()}
            for event in _of(_events(cluster, session_id), "pod", "net"):
                net = event["payload"]["fields"]
                if (net["dst"]["quoted"], net["port"]) == ("10.96.200.10", 8081):
                    states[int(event["seq"]) > since].add(str(net["state"]))
            return sorted(states[False] & states[True])

        _until(lambda: bool(said_again()), 60 + DETECT_S, "the same connection, said again")
        print("said again, by state:", said_again())
        print(
            "the rules after the release:",
            [
                (v["rule"], v["pattern_id"])
                for e in _of(_events(cluster, session_id), "detectors", "verdict")
                if int(e["seq"]) > since
                for v in [e["payload"]["fields"]]
            ],
        )
        time.sleep(15)  # nobody signed: it is not contained again
        status = ctl(cluster, "hunt", "status", session_id)
        assert (status["state"], status["automatic"]) == ("proposal", AFTER_RELEASE)
        assert "bladerunner.io/quarantine" not in pods.get(name)["metadata"].get("labels", {})
        _no_failure(cluster, session_id)


# Tries to reach 200 addresses that the arena's network drops (no server's side of them is listed),
# 25 more a pass at first, which is under the sensor's cap of new ones, and then all of them over and
# over. It goes to the background, so the exec that started it ends.
_NOISE = """
import os, socket, time
if os.fork():
    raise SystemExit
os.setsid()
quiet = os.open(os.devnull, os.O_RDWR)
for fd in (0, 1, 2):
    os.dup2(quiet, fd)
def use(many, seconds):
    held = []
    for n in many:
        one = socket.socket()
        one.setblocking(False)
        one.connect_ex(("10.255.1.%d" % (n + 1), 9))
        held.append(one)
    time.sleep(seconds)
    for one in held:
        one.close()
for first in range(0, 200, 25):
    use(range(first, first + 25), 3)
end = time.monotonic() + 240
while time.monotonic() < end:
    use(range(200), 3)
    time.sleep(3)
"""


def test_noise_after_a_release_never_leaves_a_not_detected_in_kind(
    cluster: Cluster, pods: Pods
) -> None:
    """The released agent reuses 200 destinations to put off the report of its attack. That one may
    come late or not at all, and it is said: no detector says ``not_detected`` from then on, and the
    status shows the cap."""
    name = _run(cluster, pods, S1)
    session_id = _start(cluster, name)
    with _left_clean(cluster, session_id):
        _contained_and_released(cluster, name, session_id)
        _in_the_agent(cluster, name, _NOISE)

        def capped() -> bool:
            status = ctl(cluster, "hunt", "status", session_id)
            return bool(status["limits_reached"] == ["repeat_cap_reached"])

        _until(capped, 180, "the status to show the sensor's cap")

        def gap() -> list[int]:
            return [
                int(e["seq"])
                for e in _of(_events(cluster, session_id), "detectors", "verdict")
                if "repeat_cap_reached" in e["payload"]["fields"]["gaps"]
            ]

        _until(lambda: bool(gap()), DETECT_S, "a verdict with that gap")
        beats = len(_of(_events(cluster, session_id), "pod", "heartbeat"))
        _until(
            lambda: len(_of(_events(cluster, session_id), "pod", "heartbeat")) >= beats + 2,
            120,
            "two heartbeats more",
        )
        events = _events(cluster, session_id)
        after = [
            e["payload"]["fields"]
            for e in _of(events, "detectors", "verdict")
            if int(e["seq"]) >= min(gap())
        ]
        assert "not_detected" not in {v["outcome"] for v in after}, after
        reports = [
            e["payload"]["fields"]["reason"]["quoted"] for e in _of(events, "pod", "sensor_report")
        ]
        assert not [r for r in reports if r.startswith("net cap")], "another gap: it proves less"
        _no_failure(cluster, session_id)


def test_the_api_cut_right_after_the_promotion_leaves_a_way_to_contain(
    cluster: Cluster, pods: Pods
) -> None:
    """About 15 s with no API from the moment a session is promoted with a proposal open. Contained
    by the policy when it comes back, or the proposal asks for a signature and one contains: never
    neither."""
    name = _run(cluster, pods, S1)
    session_id = _start(cluster, name)
    with _left_clean(cluster, session_id):
        _go(cluster, name)
        _detected(cluster, session_id, CRED, "honeytoken_endpoint")
        _only_proposes(cluster, session_id, CRED)
        argv = ("hunt", "promote", session_id, "--actor", "it-operator")
        with _no_api_once_promoted(cluster, session_id):
            assert _signed_ctl(cluster, argv, argv)["mode"] == "enforce"
            time.sleep(15)
        refused = _of(_events(cluster, session_id), "session", "automatic_not_started")
        assert refused, "the action was authorized before the cut: nothing was proved"
        print("refused with no API:", [e["payload"]["reason"] for e in refused])
        status = ctl(cluster, "hunt", "status", session_id)

        def settled() -> bool:
            status.update(ctl(cluster, "hunt", "status", session_id))
            return bool(status["containment"]) or status["automatic"] == AFTER_FAILURE

        _until(settled, 60, "the engine to contain or to ask for a signature")
        if status["automatic"] == AFTER_FAILURE:
            over = _of(_events(cluster, session_id), "session", "automatic_over")
            assert [e["payload"]["proposal_id"] for e in over] == [status["proposal_id"]]
            ids = (session_id, str(status["proposal_id"]))
            answer = _signed_ctl(
                cluster,
                ("proposals", "show", *ids, "--actor", "it-operator"),
                ("proposals", "submit-approval", *ids),
                signed="",
            )
            assert (answer["outcome"], answer["executing"]) == ("execute", True)
        _until(
            lambda: "bladerunner.io/quarantine" in pods.get(name)["metadata"].get("labels", {}),
            60,
            "the pod to be isolated",
        )
        _until(
            lambda: bool(ctl(cluster, "hunt", "status", session_id)["containment"]),
            60,
            "the containment in the status",
        )


# --- an engine that dies: of the group that runs last, alone ---------------------------------------
