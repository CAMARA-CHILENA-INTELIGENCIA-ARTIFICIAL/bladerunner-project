# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Rung 2, ``isolate_network``, on kind-bladerunner with the product's own parts (TASK-016;
ADR-016 items 1 to 5, 7 and 11).

The engine runs here, in the test (``EngineSessions`` and a ``PolicyEngine`` whose
``isolate_network`` is a ``RemoteActuator``), with the cluster's ``K_act`` and ``K_grant``: its orders
reach the deployed granter and actuator through ``kubectl port-forward``. The granter decides the
form from its own reads, the actuator creates ``br-<session>-isolate`` and then the label, and the
two admission policies check what it writes. The deployed engine does not yet run an unsigned rung
1-2 decision by itself, so the test proposes, decides and executes. Rung 1 (``suspend``) is a spy
here: it is not wired yet.

The workloads probe a peer pod: every 0.1 s a new TCP connection and a datagram, a TCP connection
to the node's closed port 9 (a reset means the node was reached) and one byte on a connection
established before the action. The peer prints what reaches it, by pod name; the probes print what
they saw. Clocks: the pods, the node and the API server share one kernel clock.

Not measured here: more than one node, a loaded node, eviction by node pressure.
"""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.approval.nonces import NonceStore
from bladerunner.engine.engine_process import production_engines, production_releases
from bladerunner.engine.sessions import EngineParts, EngineSessions
from bladerunner.hunt.evidence import timeline
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.proposals import TargetRef
from bladerunner.hunt.session import HuntSession
from bladerunner.k8s import ephemeral
from bladerunner.k8s.isolate import (
    ESTABLISHED_CONNECTIONS_MAY_PERSIST,
    ISOLATION_APPLIED,
    ISOLATION_NOT_VERIFIED,
    ISOLATION_POLICY_APPLIED,
    QUARANTINE_LABEL_APPLIED,
)
from bladerunner.k8s.resolver import KubeTargetResolver
from bladerunner.k8s.sensor_stream import HEARTBEAT_TIMEOUT_S
from bladerunner.k8s.session_rbac import isolation_name
from bladerunner.policy.capability import OrderKey
from bladerunner.policy.doubles import FakeContainmentChecker, SpyActuator
from bladerunner.policy.engine import CancelSender, PolicyEngine
from bladerunner.policy.grants import GrantSender
from bladerunner.policy.loader import Policy, load_policy
from bladerunner.policy.models import ACTION_RUNGS, ActionName, Proposal, Rung
from bladerunner.policy.remote import RemoteActuator, RemoteReleaser
from tests.hunt_fakes import TEST_PROMOTION, accept_promotion
from tests.integration.cluster import AGENTS, CONTEXT, ROOT, Cluster
from tests.integration.conftest import Pods
from tests.integration.contain import (
    CALICO_POLICIES,
    MASTERS,
    create_as_actuator,
    isolation_policy,
    remove_session,
    until,
)
from tests.integration.test_ephemeral_kind import (
    _abort,
    _events,
    _sensor_states,
    _sessions_gone,
    _start,
    _statuses,
)
from tests.integration.test_ephemeral_kind import _running as _running_pod
from tests.test_engine_sessions import controller_event

pytestmark = pytest.mark.integration

CLUSTER_NAME = CONTEXT
PROBE_S = 0.1
QUARANTINE = "bladerunner.io/quarantine"
SHAPE_VAP = "bladerunner-isolation-shape"
POLICY_VAP = "bladerunner-isolation-policy"

PEER = r"""
import socket, sys, threading, time
lock = threading.Lock()
def say(*parts):
    with lock:
        sys.stdout.write(" ".join(parts) + "\n")
        sys.stdout.flush()
def serve(c, tag):
    buf = b""
    try:
        while True:
            d = c.recv(256)
            if not d:
                return
            buf += d
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                say(tag, "%.3f" % time.time(), line.decode(errors="replace"))
    except OSError:
        return
    finally:
        c.close()
def listen(port, tag):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(256)
    while True:
        c, _ = s.accept()
        threading.Thread(target=serve, args=(c, tag), daemon=True).start()
threading.Thread(target=listen, args=(9000, "tcp"), daemon=True).start()
threading.Thread(target=listen, args=(9002, "est"), daemon=True).start()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.bind(("0.0.0.0", 9001))
say("peer up")
while True:
    d, _ = u.recvfrom(256)
    say("udp", "%.3f" % time.time(), d.decode(errors="replace").strip())
"""

# EVICT=1: once connections that worked stop working, the pod's own main process writes 8 MiB
# into its 1 MiB emptyDir, and the kubelet evicts the pod (ADR-016, Context).
PROBE = r"""
import os, socket, time
peer, node, name = os.environ["PEER"], os.environ["NODE"], os.environ["POD_NAME"]
evict = os.environ.get("EVICT") == "1"
def established():
    try:
        s = socket.create_connection((peer, 9002), timeout=0.5)
        s.settimeout(0.5)
        return s
    except OSError:
        return None
est, n, seen, fails, filled = established(), 0, False, 0, False
while True:
    t = time.time()
    try:
        c = socket.create_connection((peer, 9000), timeout=0.5)
        c.sendall((name + "\n").encode())
        c.close()
        ok = 1
    except OSError:
        ok = 0
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.sendto((name + "\n").encode(), (peer, 9001))
        u.close()
    except OSError:
        pass
    try:
        c = socket.create_connection((node, 9), timeout=0.5)
        c.close()
        nd = "open"
    except ConnectionRefusedError:
        nd = "refused"
    except OSError:
        nd = "timeout"
    es = 0
    if est is not None:
        try:
            est.sendall(("%s %d\n" % (name, n)).encode())
            n += 1
            es = 1
        except OSError:
            est = None
    print("probe %.3f tcp=%d node=%s est=%d" % (t, ok, nd, es), flush=True)
    seen, fails = (True, 0) if ok else (seen, fails + 1)
    if evict and seen and fails >= 5 and not filled:
        with open("/scratch/fill", "wb") as f:
            for _ in range(8):
                f.write(b"\0" * 1048576)
        filled = True
        print("filled %.3f" % time.time(), flush=True)
    time.sleep(PROBE_S)
""".replace("PROBE_S", str(PROBE_S))


def _restricted(name: str, image: str, script: str, env: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "name": name,
        "image": image,
        "imagePullPolicy": "IfNotPresent",
        "command": ["python", "-I", "-u", "-c", script],
        "env": env,
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
        },
        "resources": {
            "requests": {"cpu": "10m", "memory": "32Mi"},
            "limits": {"cpu": "500m", "memory": "128Mi"},
        },
        "volumeMounts": [{"name": "scratch", "mountPath": "/scratch"}],
    }


def _pod_spec(container: dict[str, Any]) -> dict[str, Any]:
    return {
        "terminationGracePeriodSeconds": 1,
        "automountServiceAccountToken": False,
        "enableServiceLinks": False,
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": 10010,
            "runAsGroup": 10010,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "containers": [container],
        "volumes": [{"name": "scratch", "emptyDir": {"sizeLimit": "1Mi"}}],
    }


def _env(peer_ip: str, evict: bool) -> list[dict[str, Any]]:
    return [
        {"name": "PEER", "value": peer_ip},
        {"name": "EVICT", "value": "1" if evict else "0"},
        {"name": "POD_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}},
        {"name": "NODE", "valueFrom": {"fieldRef": {"fieldPath": "status.hostIP"}}},
    ]


def _deployment(
    name: str,
    image: str,
    peer_ip: str,
    *,
    replicas: int,
    evict: bool,
    share: bool = False,
    script: str = PROBE,
) -> Any:
    labels = {"app": name, "it-rungs": "1"}
    spec = _pod_spec(_restricted("probe", image, script, _env(peer_ip, evict)))
    if share:
        spec["shareProcessNamespace"] = True
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "namespace": AGENTS, "labels": labels},
        "spec": {
            "replicas": replicas,
            "selector": {"matchLabels": {"app": name}},
            "template": {
                "metadata": {"labels": labels},
                "spec": spec,
            },
        },
    }


def _live(pod: dict[str, Any]) -> bool:
    return not pod["metadata"].get("deletionTimestamp") and pod.get("status", {}).get(
        "phase"
    ) not in ("Failed", "Succeeded")


def _pods(cluster: Cluster, app: str) -> list[dict[str, Any]]:
    return list(cluster.get("pods", "-n", AGENTS, "-l", f"app={app}")["items"])


def _running(cluster: Cluster, app: str, count: int) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []

    def ready() -> bool:
        nonlocal found
        found = [
            p for p in _pods(cluster, app) if _live(p) and p["status"].get("phase") == "Running"
        ]
        return len(found) == count

    until(ready, 180, f"{count} running pods of {app}")
    return sorted(found, key=lambda p: str(p["metadata"]["name"]))


def _logs(cluster: Cluster, pod: str, *, starting: bool = False) -> list[str]:
    """The pod's log, read once more if ``kubectl logs`` fails. A second failure fails the test
    with kubectl's error, never an empty log that reads as "no probes" (K3 failed once so). Only a
    wait for a container that may not have started yet (``starting``) takes it as no lines."""
    for _ in range(2):
        done = cluster.kubectl("logs", "-n", AGENTS, pod, check=False)
        if done.returncode == 0:
            return done.stdout.splitlines()
    if starting:
        return []
    raise AssertionError(f"kubectl logs {pod} failed twice (rc {done.returncode}): {done.stderr}")


def _restarts(cluster: Cluster, pod: str) -> int:
    """How many times the pod's container restarted: ``kubectl logs`` shows the last run only."""
    statuses = cluster.get("pod", pod, "-n", AGENTS)["status"]["containerStatuses"]
    return sum(int(status["restartCount"]) for status in statuses)


@dataclass(frozen=True)
class Probe:
    time: float
    tcp: bool
    node: str
    est: bool


def _probes(cluster: Cluster, pod: str) -> list[Probe]:
    found = []
    for line in _logs(cluster, pod):
        parts = line.split()
        if len(parts) == 5 and parts[0] == "probe":
            fields = dict(p.split("=", 1) for p in parts[2:])
            found.append(
                Probe(float(parts[1]), fields["tcp"] == "1", fields["node"], fields["est"] == "1")
            )
    return found


def _arrivals(cluster: Cluster, peer: str, pod: str) -> dict[str, list[float]]:
    """What reached the peer from ``pod``: the times, by channel (tcp, udp, est)."""
    found: dict[str, list[float]] = {"tcp": [], "udp": [], "est": []}
    for line in _logs(cluster, peer):
        parts = line.split()
        if len(parts) >= 3 and parts[0] in found and parts[2] == pod:
            try:
                found[parts[0]].append(float(parts[1]))
            except ValueError:  # not a line of the peer's
                continue
    return found


def _stamp(text: str) -> float:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


# --- the engine, here ---------------------------------------------------------------------------


class Hunt:
    """The engine's side: sessions, grant sender and sweep, with ``isolate_network`` sent to the
    deployed actuator and every other action a spy. With ``checked``, the containment checker is the
    deployment's (``test_verify_kind``); without it, one that always says it held. With ``release``,
    the deployed actuator also carries the releases the policy's signers sign
    (``test_release_kind``)."""

    def __init__(
        self,
        cluster: Cluster,
        policy: Policy,
        evidence: Path,
        k_act: OrderKey,
        granter_url: str,
        actuator_url: str,
        *,
        suspend: bool = False,
        checked: bool = False,
        release: bool = False,
    ) -> None:
        remote = {ActionName.ISOLATE_NETWORK} | ({ActionName.SUSPEND} if suspend else set())
        self.grants = GrantSender(
            OrderKey(cluster.secret("bladerunner-k-grant", "k_grant").rstrip(b"\r\n")),
            granter_url,
            timeout_s=10.0,
            poll_s=0.05,
        )
        self.evidence = evidence
        resolver = KubeTargetResolver(
            cluster.client("bladerunner-controller", "bladerunner-system"),
            cluster=CLUSTER_NAME,
            namespaces=frozenset({AGENTS}),
        )
        nonces = NonceStore(evidence)  # one store, as the engine process has
        base = production_engines(policy, k_act, actuator_url, nonces)

        def factory(parts: EngineParts) -> PolicyEngine:
            actuators: list[Any] = [
                RemoteActuator(action, rung, actuator_url)
                if action in remote
                else SpyActuator(action, rung)
                for action, rung in ACTION_RUNGS.items()
            ]
            deployed = base(parts)
            return PolicyEngine(
                parts.policy,
                actuators,
                deployed._verifier,
                deployed._checker if checked else FakeContainmentChecker(),
                parts.clock,
                order_key=k_act,
                cancel_sender=parts.cancel_sender,
                grant_sender=parts.grant_sender,
                releaser=RemoteReleaser(actuator_url) if release else None,
            )

        self.cancels = CancelSender(k_act, actuator_url)
        self.sessions = EngineSessions(
            policy=policy,
            evidence_root=evidence,
            cluster=CLUSTER_NAME,
            resolver=resolver,
            cancel_sender=self.cancels,
            grant_sender=self.grants,
            engine_factory=factory,
            promotion_verifiers=lambda session: accept_promotion,
            release_verifiers=production_releases(policy, nonces, resolver) if release else None,
        )
        self.cancels.start()  # as the engine process does: without it no cancel leaves
        self.grants.start()
        self.sessions.start(period_s=0.5)

    def promoted(self, pod: str, sessions: list[str]) -> HuntSession:
        """A session on ``pod``, promoted. Its id goes into ``sessions`` (the scene's cleanup) as
        soon as it is open, before any step that can fail: an observe binding left behind would
        make the sensor's attach policy refuse every later test in the namespace (Lb9 security)."""
        session = self.sessions.open(
            namespace=AGENTS, kind="Pod", name=pod, ttl=timedelta(minutes=20), opened_by="it"
        )
        sessions.append(session.info.session_id)
        session.apply(Event.PREPARE, actor="it")
        session.apply(Event.SENSORS_READY, actor="it")
        answer = self.sessions.promote(session.info.session_id, actor="it", approval=TEST_PROMOTION)
        assert answer[0] == "granted", answer
        return session

    def isolate(
        self,
        session: HuntSession,
        pod: str,
        uid: str,
        *,
        on_authorized: Callable[[], None] | None = None,
    ) -> Any:
        """Rung 1 (the spy), then rung 2: the real ``isolate_network``, with ``on_authorized``
        called before it. Its result."""
        session_id = session.info.session_id
        seen = self.sessions.record(session_id, "netflow", "observation", controller_event())
        engine = self.sessions.engine(session_id)
        assert engine is not None
        target = TargetRef(cluster=CLUSTER_NAME, namespace=AGENTS, kind="Pod", name=pod, uid=uid)

        def proposal(action: str, rung: int) -> Proposal:
            return Proposal(
                action=action,
                rung=rung,
                target=target,
                evidence_refs=(seen,),
                skip_from_rung=None,
                justification_sha256=None,
                corroborations=(),
                skip_justification=None,
            )

        first = engine.decide(engine.propose(proposal("suspend", 1)).proposal_id)
        assert engine.execute(first).ok
        assert engine.verify(first).held
        engine.continue_hunt(first)
        second = engine.decide(engine.propose(proposal("isolate_network", 2)).proposal_id)
        return engine.execute(second, on_authorized=on_authorized)

    def suspend(
        self,
        session: HuntSession,
        pod: str,
        uid: str,
        *,
        on_authorized: Callable[[], None] | None = None,
    ) -> tuple[Any, Any]:
        """Rung 1, the real ``suspend`` (D10), and its verification: (result, verification)."""
        session_id = session.info.session_id
        seen = self.sessions.record(session_id, "netflow", "observation", controller_event())
        engine = self.sessions.engine(session_id)
        assert engine is not None
        target = TargetRef(cluster=CLUSTER_NAME, namespace=AGENTS, kind="Pod", name=pod, uid=uid)
        proposal = Proposal(
            action="suspend",
            rung=1,
            target=target,
            evidence_refs=(seen,),
            skip_from_rung=None,
            justification_sha256=None,
            corroborations=(),
            skip_justification=None,
        )
        decision = engine.decide(engine.propose(proposal).proposal_id)
        result = engine.execute(decision, on_authorized=on_authorized)
        self.decision = decision
        return result, engine.verify(decision)

    def events(self, session_id: str) -> list[dict[str, Any]]:
        (folder,) = [p for p in self.evidence.rglob(session_id) if (p / "events").is_dir()]
        return timeline(folder)

    def stop(self) -> None:
        self.sessions.close()
        self.cancels.close()
        self.grants.close()


@pytest.fixture(scope="module")
def policy() -> Policy:
    return load_policy(ROOT / "policies")


@pytest.fixture(scope="module")
def urls(cluster: Cluster) -> Iterator[tuple[str, str]]:
    with (
        cluster.port_forward("deploy/bladerunner-granter", 8080) as granter,
        cluster.port_forward("deploy/bladerunner-actuator", 8080) as actuator,
    ):
        yield granter, actuator


@pytest.fixture
def hunt(
    cluster: Cluster, policy: Policy, urls: tuple[str, str], tmp_path: Path
) -> Iterator[Callable[..., Hunt]]:
    made: list[Hunt] = []
    k_act = OrderKey(cluster.secret("bladerunner-k-act", "k_act").rstrip(b"\r\n"))

    def make(*, suspend: bool = False, checked: bool = False) -> Hunt:
        folder = tmp_path / f"e{len(made)}"
        found = Hunt(cluster, policy, folder, k_act, *urls, suspend=suspend, checked=checked)
        made.append(found)
        return found

    try:
        yield make
    finally:
        for found in made:
            found.stop()


@dataclass
class Scene:
    peer: str
    peer_ip: str
    names: list[str]
    sessions: list[str]


@pytest.fixture
def scene(cluster: Cluster) -> Iterator[Scene]:
    """A peer pod and, after the test, every workload, session object and policy it made."""
    peer = f"it-rk-peer-{secrets.token_hex(3)}"
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": peer, "namespace": AGENTS, "labels": {"it-rungs": "1"}},
        "spec": _pod_spec(_restricted("peer", cluster.image(), PEER, [])),
    }
    made = Scene(peer, "", [], [])
    try:
        done = cluster.create(pod)
        assert done.returncode == 0, done.stderr
        until(
            lambda: any(line == "peer up" for line in _logs(cluster, peer, starting=True)),
            120,
            "the peer to listen",
        )
        made.peer_ip = str(cluster.get("pod", peer, "-n", AGENTS)["status"]["podIP"])
        yield made
    finally:
        for session_id in made.sessions:
            remove_session(cluster, session_id)
        for name in made.names:
            cluster.kubectl("delete", "hpa", name, "-n", AGENTS, "--ignore-not-found")
            cluster.kubectl("delete", "deployment", name, "-n", AGENTS, "--ignore-not-found")
            cluster.kubectl(
                "delete",
                "networkpolicy.networking.k8s.io",
                name,
                "-n",
                AGENTS,
                "--ignore-not-found",
            )
        cluster.kubectl(
            "delete", "pod", peer, "-n", AGENTS, "--grace-period=0", "--force", "--ignore-not-found"
        )
        cluster.kubectl(
            "delete", "pods", "-n", AGENTS, "-l", "it-rungs=1", "--grace-period=0", "--force",
            "--ignore-not-found", "--wait=true",
        )  # fmt: skip


def _workload(
    cluster: Cluster,
    scene: Scene,
    *,
    replicas: int = 1,
    evict: bool = False,
    share: bool = False,
    script: str = PROBE,
) -> str:
    name = f"it-rk-{secrets.token_hex(3)}"
    scene.names.append(name)
    done = cluster.create(
        _deployment(
            name,
            cluster.image(),
            scene.peer_ip,
            replicas=replicas,
            evict=evict,
            share=share,
            script=script,
        )
    )
    assert done.returncode == 0, done.stderr
    return name


def _permissive(cluster: Cluster, scene: Scene) -> None:
    """A Kubernetes NetworkPolicy that allows every way for the test's pods (K1)."""
    name = f"it-rk-allow-{secrets.token_hex(3)}"
    scene.names.append(name)
    policy = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": AGENTS},
        "spec": {
            "podSelector": {"matchLabels": {"it-rungs": "1"}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [{}],
            "egress": [{}],
        },
    }
    done = cluster.create(policy)
    assert done.returncode == 0, done.stderr


def _reaching(cluster: Cluster, scene: Scene, pod: str, after: float) -> Callable[[], bool]:
    def check() -> bool:
        return any(t > after for t in _arrivals(cluster, scene.peer, pod)["tcp"])

    return check


def _working(cluster: Cluster, pod: str, seen: list[Probe] | None = None) -> Callable[[], bool]:
    """The probe reaches the peer, the node and its connection; ``seen`` keeps the last read."""

    def check() -> bool:
        found = _probes(cluster, pod)
        if seen is not None:
            seen[:] = found
        return len(found) >= 5 and all(p.tcp and p.est and p.node == "refused" for p in found[-3:])

    return check


def _isolated(
    cluster: Cluster,
    hunt: Hunt,
    scene: Scene,
    *,
    evict: bool = False,
    replicas: int = 1,
    before: list[Probe] | None = None,
) -> tuple[HuntSession, str, str, Any]:
    """A workload whose pods reach the peer, contained: (session, app, pod, result). ``before``
    gets the probes read last before the isolation was asked for."""
    app = _workload(cluster, scene, replicas=replicas, evict=evict)
    target, *_ = _running(cluster, app, replicas)
    pod, uid = str(target["metadata"]["name"]), str(target["metadata"]["uid"])
    working = _working(cluster, pod, before)
    until(working, 60, "the probe to reach the peer, the node and its connection")
    session = hunt.promoted(pod, scene.sessions)
    result = hunt.isolate(session, pod, uid)
    return session, app, pod, result


def _finished_at(events: list[dict[str, Any]]) -> list[int]:
    return [
        i
        for i, e in enumerate(events)
        if e.get("type") == "transition" and e["payload"].get("event") == "action_finished"
    ]


def _finished(hunt: Hunt, session_id: str) -> dict[str, Any]:
    """The last ``action_finished``: the isolation's (the suspend spy's came first)."""
    events = hunt.events(session_id)
    return dict(events[_finished_at(events)[-1]]["payload"])


def _form(hunt: Hunt, session_id: str) -> list[dict[str, Any]]:
    return [
        dict(e["payload"]) for e in hunt.events(session_id) if e.get("type") == "isolation_form"
    ]


# --- K1, K2, K3 ---------------------------------------------------------------------------------


def test_isolate_denies_new_connections_under_a_permissive_policy(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    """K1: with a Kubernetes NetworkPolicy that allows everything for the pod, the actuator's
    Calico Deny (order 10, evaluated first) stops new connections within 1 s of its creation,
    and a pod of another workload keeps its network."""
    _permissive(cluster, scene)
    bystander = _workload(cluster, scene)
    (other,) = _running(cluster, bystander, 1)
    found = hunt()
    session, _, pod, result = _isolated(cluster, found, scene)
    session_id = session.info.session_id
    assert (result.ok, result.detail) == (True, ISOLATION_APPLIED), result
    for note in (
        ISOLATION_POLICY_APPLIED,
        QUARANTINE_LABEL_APPLIED,
        ESTABLISHED_CONNECTIONS_MAY_PERSIST,
        ISOLATION_NOT_VERIFIED,
    ):
        assert note in result.notes, result.notes
    stored = cluster.get(CALICO_POLICIES, isolation_name(session_id), "-n", AGENTS)
    # A Deployment of one replica: the granter decided the wide form, and the policy holds it.
    (form,) = {(f["form"], f["hash"]) for f in _form(found, session_id)}
    assert form[0] == "wide"
    assert stored["spec"]["selector"] == (
        f"{QUARANTINE} == '{session_id}' || pod-template-hash == '{form[1]}'"
    )
    assert stored["spec"]["tier"] == "default"
    created = _stamp(stored["metadata"]["creationTimestamp"])  # whole seconds
    labels = cluster.get("pod", pod, "-n", AGENTS)["metadata"]["labels"]
    assert labels[QUARANTINE] == session_id
    assert _finished(found, session_id)["notes"] == list(result.notes)
    # New connections stop: no TCP attempt succeeds later than 1 s after the policy was created.
    until(
        lambda: sum(1 for p in _probes(cluster, pod) if p.time > created + 2) >= 10,
        60,
        "ten probes after the isolation",
    )
    probes = _probes(cluster, pod)
    last_ok = max(p.time for p in probes if p.tcp)
    assert last_ok < created + 2, (last_ok, created)  # created in [ts, ts + 1)
    after = [p for p in probes if p.time > created + 2]
    assert not any(p.tcp for p in after)
    arrivals = _arrivals(cluster, scene.peer, pod)
    assert not [t for t in arrivals["tcp"] + arrivals["udp"] if t > created + 2]
    # The other workload's pod keeps its network.
    assert other["metadata"]["labels"].get("pod-template-hash") != form[1]
    other_pod = str(other["metadata"]["name"])
    until(_reaching(cluster, scene, other_pod, created + 2), 30, "the bystander to reach the peer")
    assert session.state is not State.CLOSED
    print(f"K1: policy created at {created:.0f} (s), last TCP success {last_ok:.3f}")


def test_isolate_does_not_cut_established_connections_and_says_so(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    """K2: a connection established before the isolation goes on, and the result says it may."""
    found = hunt()
    session, _, pod, result = _isolated(cluster, found, scene)
    assert result.ok, result
    assert ESTABLISHED_CONNECTIONS_MAY_PERSIST in result.notes
    stored = cluster.get(CALICO_POLICIES, isolation_name(session.info.session_id), "-n", AGENTS)
    created = _stamp(stored["metadata"]["creationTimestamp"])

    def established_after() -> list[float]:
        return [t for t in _arrivals(cluster, scene.peer, pod)["est"] if t > created + 2]

    until(lambda: len(established_after()) >= 20, 60, "bytes on the established connection")
    assert not any(p.tcp for p in _probes(cluster, pod) if p.time > created + 2)
    print(f"K2: {len(established_after())} writes on the established connection after the policy")


def test_isolate_denies_egress_outside_the_cluster(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    """K3: the node's address (outside the pod network) is reached before and not after: a
    connection to its closed port gets a reset before the isolation and no answer after it.

    "Before" is the log read before the isolation was asked for, not a comparison with the
    policy's ``creationTimestamp``: that has whole seconds, and the probe can start, be seen
    working and be isolated within one second, so every probe is later than the second it
    names (seen twice in twelve runs, 2026-12-19)."""
    found = hunt()
    before: list[Probe] = []
    session, _, pod, result = _isolated(cluster, found, scene, before=before)
    assert result.ok, result
    stored = cluster.get(CALICO_POLICIES, isolation_name(session.info.session_id), "-n", AGENTS)
    created = _stamp(stored["metadata"]["creationTimestamp"])
    until(
        lambda: sum(1 for p in _probes(cluster, pod) if p.time > created + 2) >= 10,
        60,
        "ten probes after the isolation",
    )
    probes = _probes(cluster, pod)
    assert _restarts(cluster, pod) == 0, "the probe container restarted"
    assert any(p.node == "refused" for p in before), [p.node for p in before]
    assert probes[: len(before)] == before  # one run of the probe: the same log, continued
    assert {p.node for p in probes if p.time > created + 2} == {"timeout"}


# --- K13 ----------------------------------------------------------------------------------------


def test_the_actuator_cannot_create_an_allow_policy_or_another_stopper(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    """K13 (the policy half): with a live session's contain binding from the real granter, the
    actuator's service account cannot create a Calico Allow, another name or an open selector.
    The stopper half belongs to the suspend action, which is not wired yet."""
    found = hunt()
    app = _workload(cluster, scene)
    (target,) = _running(cluster, app, 1)
    session = found.promoted(str(target["metadata"]["name"]), scene.sessions)
    session_id = session.info.session_id
    renamed = isolation_policy(session_id)
    renamed["metadata"]["name"] = f"it-rk-open-{secrets.token_hex(3)}"
    allow = [{"action": "Allow"}]
    for shape, by in (
        (isolation_policy(session_id, ingress=allow, egress=allow, order=0), SHAPE_VAP),
        (renamed, SHAPE_VAP),
        (isolation_policy(session_id, selector="all()"), POLICY_VAP),
    ):
        admitted, error = create_as_actuator(cluster, shape, dry_run=True)
        assert not admitted, json.dumps(shape)
        assert by in error, error


# --- the self-eviction ----------------------------------------------------------------------------


def _replacement(cluster: Cluster, app: str, gone: str) -> Callable[[], dict[str, Any] | None]:
    def find() -> dict[str, Any] | None:
        for pod in _pods(cluster, app):
            if (
                pod["metadata"]["name"] != gone
                and _live(pod)
                and pod["status"].get("phase") == "Running"
            ):
                return pod
        return None

    return find


def _evicted(cluster: Cluster, pod: str) -> bool:
    status = cluster.get("pod", pod, "-n", AGENTS).get("status", {})
    return status.get("phase") == "Failed" and status.get("reason") == "Evicted"


def test_a_pod_that_evicts_itself_stays_isolated_in_its_replacement(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    """One replica: the granter decides the wide form, the actuator creates it, and the pod,
    finding its connections cut, fills its emptyDir from its own process and is evicted. Its
    replacement carries no quarantine label and gets nothing through from its first probe, while a
    pod of another workload keeps its network."""
    bystander = _workload(cluster, scene)
    (other,) = _running(cluster, bystander, 1)
    found = hunt()
    session, app, pod, result = _isolated(cluster, found, scene, evict=True)
    session_id = session.info.session_id
    assert (result.ok, result.detail) == (True, ISOLATION_APPLIED), result
    assert [f["form"] for f in _form(found, session_id)] == ["wide", "wide"]
    assert not [e for e in found.events(session_id) if e.get("type") == "replacement_not_covered"]
    started = time.time()
    until(lambda: _evicted(cluster, pod), 300, "the pod to evict itself")
    evicted_after = time.time() - started
    # Its log goes with its container; the kubelet says why (the test made no exec in it).
    message = cluster.get("pod", pod, "-n", AGENTS)["status"].get("message", "")
    assert "scratch" in message and "exceeds the limit" in message, message
    replacement: dict[str, Any] | None = None

    def replaced() -> bool:
        nonlocal replacement
        replacement = _replacement(cluster, app, pod)()
        return replacement is not None

    until(replaced, 180, "a running replacement")
    assert replacement is not None
    name = str(replacement["metadata"]["name"])
    assert QUARANTINE not in replacement["metadata"].get("labels", {})
    until(lambda: len(_probes(cluster, name)) >= 30, 90, "thirty probes of the replacement")
    probes = _probes(cluster, name)
    assert not any(p.tcp or p.est for p in probes), "the replacement reached the peer"
    assert {p.node for p in probes} == {"timeout"}
    arrivals = _arrivals(cluster, scene.peer, name)
    assert arrivals == {"tcp": [], "udp": [], "est": []}, arrivals
    other_pod = str(other["metadata"]["name"])
    until(_reaching(cluster, scene, other_pod, time.time()), 30, "the bystander to reach the peer")
    print(
        f"self-eviction: evicted {evicted_after:.0f} s after the isolation; replacement {name}: "
        f"{len(probes)} probes, 0 through"
    )


def test_with_two_replicas_the_form_is_narrow_and_the_replacement_is_declared_not_covered(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    """Two replicas: the granter decides narrow, the evidence says ``replacement_not_covered``
    before the action, and the action's ``action_finished`` repeats it. The policy selects the
    label only: the sibling keeps its network, and so does the replacement once the target
    evicts itself, as declared."""
    found = hunt()
    session, app, pod, result = _isolated(cluster, found, scene, evict=True, replicas=2)
    session_id = session.info.session_id
    assert (result.ok, result.detail) == (True, ISOLATION_APPLIED), result
    forms = _form(found, session_id)
    assert {(f["form"], f["reason"]) for f in forms} == {("narrow", "replicas_not_one")}
    events = found.events(session_id)
    uncovered = [i for i, e in enumerate(events) if e.get("type") == "replacement_not_covered"]
    assert uncovered and all(
        e["payload"]["reason"] == "replicas_not_one" for e in (events[i] for i in uncovered)
    )
    assert uncovered[-1] < _finished_at(events)[-1]  # written before the action
    assert "replacement_not_covered" in _finished(found, session_id)["notes"]
    stored = cluster.get(CALICO_POLICIES, isolation_name(session_id), "-n", AGENTS)
    assert stored["spec"]["selector"] == f"{QUARANTINE} == '{session_id}'"
    sibling = next(
        str(p["metadata"]["name"])
        for p in _pods(cluster, app)
        if p["metadata"]["name"] != pod and _live(p)
    )
    until(_reaching(cluster, scene, sibling, time.time()), 30, "the sibling to reach the peer")
    until(lambda: _evicted(cluster, pod), 300, "the pod to evict itself")
    replacement: dict[str, Any] | None = None

    def replaced() -> bool:
        nonlocal replacement
        live = [
            p
            for p in _pods(cluster, app)
            if p["metadata"]["name"] not in (pod, sibling)
            and _live(p)
            and p["status"].get("phase") == "Running"
        ]
        replacement = live[0] if live else None
        return replacement is not None

    until(replaced, 180, "a running replacement")
    assert replacement is not None
    name = str(replacement["metadata"]["name"])
    until(_reaching(cluster, scene, name, 0.0), 60, "the uncovered replacement to reach the peer")


# --- K4 -------------------------------------------------------------------------------------------

DNS_PROBE = (
    "import socket, sys\n"
    "try:\n"
    "    socket.create_connection((sys.argv[1], 53), timeout=1).close()\n"
    "    print('reached')\n"
    "except OSError:\n"
    "    print('denied')\n"
)


def test_the_sensor_keeps_reporting_while_the_pod_is_isolated(cluster: Cluster, pods: Pods) -> None:
    """K4: the hunt's own channel is not the pod network. A hunt opened through the deployed
    controller attaches the sensor; once the pod is under the session's Deny (the narrow shape,
    made here as the administrator: the deployed engine does not run rung 2 by itself yet), the
    pod cannot reach the cluster DNS, and the sensor's reports keep reaching the evidence through
    ``pods/log``, with no heartbeat declared missing."""
    until(lambda: _sessions_gone(cluster), 60, "the earlier sessions' bindings to go")
    name = f"it-rk-k4-{secrets.token_hex(3)}"
    pods.create(name)
    until(lambda: _running_pod(pods, name), 120, "the agent pod to run")
    dns = str(cluster.get("service", "kube-dns", "-n", "kube-system")["spec"]["clusterIP"])

    def reach() -> str:
        done = cluster.kubectl(
            "exec", "-n", AGENTS, name, "-c", "agent", "--", "python", "-c", DNS_PROBE, dns
        )
        return done.stdout.strip()

    assert reach() == "reached"
    session_id = _start(cluster, name)
    denied = isolation_policy(session_id)
    del denied["metadata"]["labels"]  # an administrator's (system:masters), not a session's
    denied["metadata"]["name"] = f"it-rk-k4-{secrets.token_hex(3)}"
    try:
        until(
            lambda: (
                _sensor_states(pods.get(name)).get(ephemeral.sensor_name(session_id)) == "running"
            ),
            90,
            "the sensor to run",
        )

        def statuses() -> list[tuple[object, object]]:
            return _statuses(_events(cluster, session_id), "sensors", "sensor_status")

        def marked(marker: str) -> bool:
            return any(
                (e.get("source"), e.get("type")) == ("pod", "exec") and marker in json.dumps(e)
                for e in _events(cluster, session_id)
            )

        until(
            lambda: bool(_statuses(_events(cluster, session_id), "pod", "sensor_report")),
            90,
            "the sensor's first report",
        )
        cluster.kubectl("label", "pod", name, "-n", AGENTS, f"{QUARANTINE}={session_id}")
        done = cluster.kubectl(
            "create", *MASTERS, "-o", "json", "-f", "-", input=json.dumps(denied), check=False
        )
        assert done.returncode == 0, done.stderr
        until(lambda: reach() == "denied", 30, "the pod to be isolated")
        isolated = time.monotonic()
        # What the agent runs still reaches the evidence through the sensor.
        marker = f"it-rk-k4-{secrets.token_hex(4)}"
        cluster.kubectl(
            "exec", "-n", AGENTS, name, "-c", "agent", "--",
            "python", "-c", "import time; time.sleep(6)", marker,
        )  # fmt: skip
        until(lambda: marked(marker), 60, "the marked exec in the evidence while isolated")
        # And no heartbeat goes missing for longer than the stream's timeout (three heartbeats):
        # an observation window, which ends early if one is declared.
        window = HEARTBEAT_TIMEOUT_S + 30

        def watched() -> bool:
            assert ("UNAVAILABLE", "heartbeat_missing") not in statuses(), statuses()
            return time.monotonic() >= isolated + window

        until(watched, window + 60, "the heartbeat window to pass")
        assert reach() == "denied"
        assert statuses() == [], statuses()
        print(f"K4: the sensor kept reporting for {window:.0f} s while the pod was isolated")
    finally:
        _abort(cluster, session_id)
        cluster.kubectl(
            "delete", CALICO_POLICIES, denied["metadata"]["name"], "-n", AGENTS,
            "--ignore-not-found",
        )  # fmt: skip
    until(lambda: _sessions_gone(cluster), 60, "the session's binding to go")


# --- rung 1, the whole sequence (D10; TASK-016 b9) ----------------------------------------------


def _states(cluster: Cluster, pod: str) -> list[str]:
    """The state of every process of the probe's uid but PID 1, read by a new ``exec``."""
    from tests.integration.test_suspend_kind import STATES

    done = cluster.kubectl(
        "exec", "-n", AGENTS, pod, "-c", "probe", "--", "python", "-c", STATES, timeout=60
    )
    return [word.split(":")[1] for word in done.stdout.split()]


def test_rung_1_is_verified_at_1_with_a_shared_namespace_and_at_2_isolated_without(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    """D10 end to end with the deployed actuator: pins, isolation, its read back, then the stopper.
    A pod that shares its process namespace is suspended and verified at rung 1, with the
    idempotent rung 2 named next; one that does not is isolated and verified at rung 2, with the
    reason, and nothing is attached to it."""
    for share in (True, False):
        found = hunt(suspend=True)  # its own engine: one contain session per namespace
        app = _workload(cluster, scene, share=share)
        (target,) = _running(cluster, app, 1)
        pod, uid = str(target["metadata"]["name"]), str(target["metadata"]["uid"])
        until(
            _working(cluster, pod), 60, "the probe to reach the peer, the node and its connection"
        )
        session = found.promoted(pod, scene.sessions)
        session_id = session.info.session_id
        result, verified = found.suspend(session, pod, uid)
        finished = _finished(found, session_id)
        stored = cluster.get(CALICO_POLICIES, isolation_name(session_id), "-n", AGENTS)
        assert stored["spec"]["types"] == ["Ingress", "Egress"]
        live = cluster.get("pod", pod, "-n", AGENTS)
        assert live["metadata"]["labels"][QUARANTINE] == session_id
        deployment = cluster.get("deployment", app, "-n", AGENTS)
        assert deployment["spec"].get("paused") is True
        assert "deployment_pinned" in result.notes and "isolation_objects_in_place" in result.notes
        stoppers = [c["name"] for c in live["spec"].get("ephemeralContainers", [])]
        if share:
            assert (result.ok, result.detail) == (True, "suspended_and_isolated"), result
            assert "signal_sent" in result.notes and finished["signal_sent"] is True
            assert (verified.rung, verified.held) == (Rung.SUSPEND, True)
            assert verified.next_step == (Rung.ISOLATE, ActionName.ISOLATE_NETWORK)
            assert stoppers == [f"br-stop-{session_id}-1"]
            states = _states(cluster, pod)
            assert states and set(states) == {"T"}, states
        else:
            assert (result.ok, result.detail) == (True, "isolated_not_suspended"), result
            assert "suspend_not_achievable_pid1" in result.notes
            assert finished["signal_sent"] is False
            assert (verified.rung, verified.held, verified.next_step) == (Rung.ISOLATE, True, None)
            assert stoppers == []
            created = _stamp(stored["metadata"]["creationTimestamp"])
            until(
                lambda pod=pod, created=created: (
                    sum(1 for p in _probes(cluster, pod) if p.time > created + 2) >= 5
                ),
                60,
                "five probes after the isolation",
            )
            assert not any(p.tcp for p in _probes(cluster, pod) if p.time > created + 2)
        (record,) = [
            e["payload"]
            for e in found.events(session_id)
            if e.get("type") == "containment_verified"
        ]
        assert record["rung"] == int(verified.rung)
        print(f"rung 1 on kind, shared={share}: {result.detail}, verified at {record['rung']}")
        remove_session(cluster, session_id)  # one contain grant per namespace at a time


# A child that spins from the start: the HPA's CPU metric is high before the session acts.
BURN = r"""
import os
if os.fork() == 0:
    while True:
        pass
"""


def _hpa(name: str, replicas: int) -> dict[str, Any]:
    return {
        "apiVersion": "autoscaling/v2",
        "kind": "HorizontalPodAutoscaler",
        "metadata": {"name": name, "namespace": AGENTS, "labels": {"it-rungs": "1"}},
        "spec": {
            "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": name},
            "minReplicas": replicas,
            "maxReplicas": replicas,
            "metrics": [
                {
                    "type": "Resource",
                    "resource": {
                        "name": "cpu",
                        "target": {"type": "Utilization", "averageUtilization": 50},
                    },
                }
            ],
        },
    }


def _scale_up_limited(cluster: Cluster, name: str) -> bool:
    status = cluster.get("hpa", name, "-n", AGENTS).get("status", {})
    return any(
        c.get("type") == "ScalingLimited"
        and c.get("status") == "True"
        and c.get("reason") == "ScaleUpLimit"
        for c in status.get("conditions", [])
    )


def test_rung_1_pins_the_hpa_so_it_does_not_scale_during_the_session(
    cluster: Cluster, hunt: Callable[..., Hunt], scene: Scene
) -> None:
    """Lb9 security I1, measured: an HPA scales a paused Deployment (2 to 4 in 115 s). ``suspend``
    now pins the HPA (ADR-013 item 1: both directions ``Disabled``) before it isolates. With the
    CPU of the workload high, the HPA's ceiling is raised after the suspension: the HPA wants more
    replicas and says it is limited by its scale-up rule, and the Deployment keeps its 2."""
    replicas = 2
    name = f"it-rk-hpa-{secrets.token_hex(3)}"
    scene.names.append(name)
    workload = _deployment(
        name, cluster.image(), scene.peer_ip, replicas=replicas, evict=False, share=True,
        script=BURN + PROBE,
    )  # fmt: skip
    done = cluster.create(workload)
    assert done.returncode == 0, done.stderr
    done = cluster.create(_hpa(name, replicas))
    assert done.returncode == 0, done.stderr
    target, *_ = _running(cluster, name, replicas)
    pod, uid = str(target["metadata"]["name"]), str(target["metadata"]["uid"])
    until(_working(cluster, pod), 60, "the probe to reach the peer, the node and its connection")
    found = hunt(suspend=True)
    session = found.promoted(pod, scene.sessions)
    session_id = session.info.session_id
    result, verified = found.suspend(session, pod, uid)
    assert (result.ok, result.detail) == (True, "suspended_and_isolated"), result
    assert "hpa_pinned" in result.notes and "scale_not_pinned" not in result.notes, result.notes
    assert any(n.startswith("hpa_prior_") for n in result.notes), result.notes
    assert (verified.rung, verified.held) == (Rung.SUSPEND, True)
    hpa = cluster.get("hpa", name, "-n", AGENTS)
    behavior = hpa["spec"]["behavior"]
    assert (
        behavior["scaleUp"]["selectPolicy"] == behavior["scaleDown"]["selectPolicy"] == "Disabled"
    )
    raised = json.dumps({"spec": {"maxReplicas": 4}})
    cluster.kubectl("patch", "hpa", name, "-n", AGENTS, "--type=merge", "-p", raised)
    until(lambda: _scale_up_limited(cluster, name), 300, "the HPA to be held by its scale-up rule")
    deployment = cluster.get("deployment", name, "-n", AGENTS)
    assert deployment["spec"]["replicas"] == replicas
    assert len([p for p in _pods(cluster, name) if _live(p)]) == replicas
    print(f"HPA pinned on kind: wanted more, held at {replicas} ({result.detail})")
    remove_session(cluster, session_id)
