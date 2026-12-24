# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""C17 on kind-bladerunner: the session RoleBindings that the real granter creates and deletes
on the engine's orders, and that its reaper deletes when nobody else does.

The engine runs here, in the test: its sessions (``EngineSessions``), its ``GrantSender`` with the
cluster's ``K_grant`` (read from the Secret ``deploy/kind/up.sh`` made) and its sweep. No session
opener exists in the controller yet (the CLI is C18), so the test opens the sessions through the
engine API. The orders reach the granter Deployment through ``kubectl port-forward``, which goes
past its NetworkPolicy (it only admits the controller pod). The bindings are made by the granter's
ServiceAccount in the cluster, checked by the ``bladerunner-session-rolebinding`` admission
policy, and read back with ``kubectl`` and ``auth can-i``.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import secrets
import time
from collections.abc import Callable, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.approval.nonces import NonceStore
from bladerunner.engine.engine_process import production_engines
from bladerunner.engine.sessions import EngineParts, EngineSessions
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.proposals import ApprovalRequest, TargetRef
from bladerunner.hunt.session import HuntSession
from bladerunner.k8s.client import ApiError
from bladerunner.k8s.reaper import Reaper
from bladerunner.k8s.resolver import KubeTargetResolver
from bladerunner.k8s.session_rbac import (
    EXPIRES_AT_ANNOTATION,
    MODE_LABEL,
    SESSION_LABEL,
    TARGET_POD_ANNOTATION,
    binding_name,
    parse_stamp,
    session_binding,
    stamp,
)
from bladerunner.policy.capability import OrderKey, OrderTarget
from bladerunner.policy.doubles import FakeContainmentChecker
from bladerunner.policy.engine import CancelSender, PolicyEngine
from bladerunner.policy.grants import GrantSender
from bladerunner.policy.loader import Policy, load_policy
from bladerunner.policy.models import Proposal
from tests.hunt_fakes import TEST_PROMOTION, accept_promotion
from tests.integration.cluster import AGENTS, CONTEXT, ROOT, SYSTEM, Cluster
from tests.integration.conftest import Pods
from tests.integration.contain import remove_session
from tests.test_engine_sessions import controller_event
from tests.test_policy_engine import make_spies

pytestmark = pytest.mark.integration

CLUSTER_NAME = CONTEXT  # the cluster name the controller config gives the resolver
CONTROLLER = f"system:serviceaccount:{SYSTEM}:bladerunner-controller"
ACTUATOR = f"system:serviceaccount:{SYSTEM}:bladerunner-actuator"
GRANTER = f"system:serviceaccount:{SYSTEM}:bladerunner-granter"
K_ACT = OrderKey(secrets.token_bytes(32))  # no actuator order reaches the cluster here
NOWHERE = "http://127.0.0.1:9"
REAPER_PERIOD_S = 15


def _until(check: Callable[[], bool], timeout_s: float, what: str) -> None:
    deadline = time.monotonic() + timeout_s
    while not check():
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(0.5)


def _binding(cluster: Cluster, session_id: str, mode: str = "observe") -> dict[str, Any] | None:
    done = cluster.kubectl(
        "get",
        "rolebinding",
        binding_name(session_id, mode),
        "-n",
        AGENTS,
        "-o",
        "json",
        "--ignore-not-found",
        check=False,
    )
    assert done.returncode == 0, done.stderr
    if not done.stdout.strip():
        return None
    import json

    value = json.loads(done.stdout)
    assert type(value) is dict
    return value


def _can_i(
    cluster: Cluster, user: str, verb: str, resource: str, namespace: str, name: str = ""
) -> bool:
    """``kubectl auth can-i``; ``pods/log`` is the resource ``pods``, subresource ``log``, and
    ``name`` the object asked about (the session Role names its target pod only, E5)."""
    kind, _, sub = resource.partition("/")
    extra = [f"--subresource={sub}"] if sub else []
    target = f"{kind}/{name}" if name else kind
    done = cluster.kubectl(
        "auth", "can-i", verb, target, *extra, "-n", namespace, f"--as={user}", check=False
    )
    answer = done.stdout.strip()
    assert answer in ("yes", "no"), done.stderr
    return answer == "yes"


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


@pytest.fixture(autouse=True)
def no_session_bindings_left(cluster: Cluster) -> Iterator[None]:
    yield
    cluster.kubectl(
        "delete", "rolebinding", "-n", AGENTS, "-l", SESSION_LABEL, "--ignore-not-found"
    )
    cluster.kubectl("delete", "role", "-n", AGENTS, "-l", SESSION_LABEL, "--ignore-not-found")


def _role(cluster: Cluster, session_id: str, mode: str = "observe") -> dict[str, Any] | None:
    """The session's Role of ``mode`` (E5, ADR-015), or None."""
    done = cluster.kubectl(
        "get",
        "role",
        f"br-{session_id}-{mode}",
        "-n",
        AGENTS,
        "-o",
        "json",
        "--ignore-not-found",
        check=False,
    )
    assert done.returncode == 0, done.stderr
    if not done.stdout.strip():
        return None
    import json

    value = json.loads(done.stdout)
    assert type(value) is dict
    return value


def _gone(cluster: Cluster, session_id: str) -> bool:
    return _binding(cluster, session_id) is None and _role(cluster, session_id) is None


class Engine:
    """The engine's side of the sessions: registry, grant sender and sweep, started."""

    def __init__(
        self,
        cluster: Cluster,
        policy: Policy,
        granter_url: str,
        k_grant: OrderKey,
        evidence: Path,
        *,
        factory: Callable[[EngineParts], PolicyEngine] | None = None,
        accept_extensions: bool = False,
    ) -> None:
        self.opened: list[str] = []  # every session opened, for the fixture's cleanup
        self.grants = GrantSender(k_grant, granter_url, timeout_s=5.0, poll_s=0.05)
        resolver = KubeTargetResolver(
            cluster.client("bladerunner-controller", SYSTEM),
            cluster=CLUSTER_NAME,
            namespaces=frozenset({AGENTS}),
        )

        def accept(session: HuntSession) -> Any:
            return lambda info, expires_at, actor, request: True

        self.sessions = EngineSessions(
            policy=policy,
            evidence_root=evidence,
            cluster=CLUSTER_NAME,
            resolver=resolver,
            cancel_sender=CancelSender(K_ACT, NOWHERE),
            grant_sender=self.grants,
            engine_factory=factory
            or production_engines(policy, K_ACT, NOWHERE, NonceStore(evidence)),
            extension_verifiers=accept if accept_extensions else None,
            promotion_verifiers=lambda session: accept_promotion,
        )
        self.grants.start()
        self.sessions.start(period_s=0.5)

    def open(self, pod: str, ttl: timedelta) -> HuntSession:
        """Every open is observe (ADR-015). The id is registered for the cleanup as soon as the
        session is open, before any step that can fail: an observe binding left behind would make
        the sensor's attach policy refuse every later test in the namespace (Lb9 security)."""
        session = self.sessions.open(
            namespace=AGENTS, kind="Pod", name=pod, ttl=ttl, opened_by="it"
        )
        self.opened.append(session.info.session_id)
        return session

    def promote(self, session: HuntSession) -> None:
        """Observe to enforce with the injected promotion verifier; the signed path itself is
        tested on kind with the kind test signer."""
        self.sessions.promote(session.info.session_id, actor="it", approval=TEST_PROMOTION)

    def stop(self) -> None:
        """What the engine's death looks like from the granter: no order ever again."""
        self.sessions.close()
        self.grants.close()


@pytest.fixture
def engine(
    cluster: Cluster, policy: Policy, granter_url: str, k_grant: OrderKey, tmp_path: Path
) -> Iterator[Callable[..., Engine]]:
    made: list[Engine] = []

    def make(**options: Any) -> Engine:
        found = Engine(cluster, policy, granter_url, k_grant, tmp_path / f"e{len(made)}", **options)
        made.append(found)
        return found

    try:
        yield make
    finally:
        for found in made:
            try:
                found.stop()
            finally:
                for session_id in found.opened:
                    remove_session(cluster, session_id)


def _granted(cluster: Cluster, found: Engine, session: HuntSession, pod: str) -> dict[str, Any]:
    session_id = session.info.session_id

    def answered() -> list[str]:
        return [o for s, a, o in found.grants.outcomes() if (s, a) == (session_id, "grant_observe")]

    _until(lambda: bool(answered()), 30, "the granter's answer")
    assert answered() == ["granted"]
    _until(lambda: _binding(cluster, session_id) is not None, 30, "the observe binding")
    binding = _binding(cluster, session_id)
    assert binding is not None
    assert binding["metadata"]["labels"][SESSION_LABEL] == session_id
    assert binding["metadata"]["labels"][MODE_LABEL] == "observe"
    annotations = binding["metadata"]["annotations"]
    assert annotations[TARGET_POD_ANNOTATION] == pod
    assert annotations[EXPIRES_AT_ANNOTATION] == stamp(int(session.expires_at.timestamp()))
    return binding


def test_the_binding_is_present_while_open_and_absent_after_an_abort(
    cluster: Cluster, pods: Pods, engine: Callable[..., Engine]
) -> None:
    pod = f"it-{secrets.token_hex(4)}"
    pods.create(pod)
    found = engine()
    session = found.open(pod, timedelta(minutes=10))
    session_id = session.info.session_id
    other = f"it-{secrets.token_hex(4)}"
    pods.create(other)
    _granted(cluster, found, session, pod)
    # Limited to the target pod (E5), its namespace and the mode.
    role = _role(cluster, session_id)
    assert role is not None
    assert role["rules"] == [
        {
            "apiGroups": [""],
            "resources": ["pods/ephemeralcontainers"],
            "verbs": ["patch"],
            "resourceNames": [pod],
        },
        {"apiGroups": [""], "resources": ["pods/log"], "verbs": ["get"], "resourceNames": [pod]},
    ]
    assert _can_i(cluster, CONTROLLER, "patch", "pods/ephemeralcontainers", AGENTS, pod)
    assert _can_i(cluster, CONTROLLER, "get", "pods/log", AGENTS, pod)
    assert not _can_i(cluster, CONTROLLER, "get", "pods/log", AGENTS, other)
    assert not _can_i(cluster, CONTROLLER, "patch", "pods/ephemeralcontainers", AGENTS, other)
    assert not _can_i(cluster, CONTROLLER, "get", "pods/log", AGENTS)  # not every pod
    assert not _can_i(cluster, CONTROLLER, "patch", "pods/ephemeralcontainers", "default", pod)
    assert not _can_i(cluster, CONTROLLER, "get", "pods/log", "default", pod)
    assert not _can_i(cluster, ACTUATOR, "patch", "pods", AGENTS, pod)  # observe binds no actuator
    started = time.monotonic()
    assert found.sessions.abort(session_id, "it") is State.CLOSED
    assert time.monotonic() - started < 1  # the abort does not wait for the granter
    _until(lambda: _gone(cluster, session_id), 30, "the revoke after the abort")
    assert not _can_i(cluster, CONTROLLER, "patch", "pods/ephemeralcontainers", AGENTS, pod)
    assert not _can_i(cluster, CONTROLLER, "get", "pods/log", AGENTS, pod)


def test_a_retried_observe_grant_with_another_role_is_refused_on_kind(
    cluster: Cluster, pods: Pods, engine: Callable[..., Engine]
) -> None:
    """A retried ``grant_observe`` meets the session's Role already there (409 from the API
    server). The same order again is ``already_granted``; one whose Role would differ (another
    expiry) is ``role_mismatch``, and the Role and binding stay as they were."""
    pod = f"it-{secrets.token_hex(4)}"
    pods.create(pod)
    found = engine()
    session = found.open(pod, timedelta(minutes=10))
    session_id = session.info.session_id
    binding = _granted(cluster, found, session, pod)
    role = _role(cluster, session_id)
    assert role is not None
    expires_at = int(session.expires_at.timestamp())

    def answers() -> list[str]:
        return [o for s, a, o in found.grants.outcomes() if (s, a) == (session_id, "grant_observe")]

    found.grants.grant_observe(session_id, expires_at)
    _until(lambda: len(answers()) >= 2, 30, "the answer to the same order")
    assert answers()[1] == "already_granted"
    found.grants.grant_observe(session_id, expires_at - 60)
    _until(lambda: len(answers()) >= 3, 30, "the answer to another Role")
    assert answers()[2] == "role_mismatch"
    after = _role(cluster, session_id)
    assert after is not None
    assert after["metadata"]["uid"] == role["metadata"]["uid"]
    assert after["metadata"]["annotations"] == role["metadata"]["annotations"]
    now = _binding(cluster, session_id)
    assert now is not None and now["metadata"]["uid"] == binding["metadata"]["uid"]
    assert found.sessions.abort(session_id, "it") is State.CLOSED
    _until(lambda: _gone(cluster, session_id), 30, "the revoke after the abort")


def _pinned_sensor_image() -> str:
    """The sensor image the ``bladerunner-sensor-attach`` admission policy admits."""
    import yaml

    path = ROOT / "deploy" / "k8s" / "bladerunner-system" / "vap-sensor-attach.yaml"
    (policy, _) = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
    (variable,) = [v for v in policy["spec"]["variables"] if v["name"] == "sensorImage"]
    expression = str(variable["expression"])
    assert expression[0] == expression[-1] == "'"
    return expression[1:-1]


SENSOR_UID = 61000  # the sensor-attach policy's sensorUid and sensorGid


def _sensor(session_id: str, image: str) -> dict[str, Any]:
    """The pinned sensor shape, as TASK-014 builds it (bladerunner.k8s.ephemeral): the image's own
    entrypoint, no environment, no volume, the sensor user, restricted, sharing the agent
    container's process namespace."""
    from bladerunner.k8s.ephemeral import SENSOR_UID as built_uid
    from bladerunner.k8s.ephemeral import sensor_container

    assert built_uid == SENSOR_UID
    built = sensor_container(
        session_id=session_id, image=_pinned_sensor_image(), target_container="agent"
    )
    built["image"] = image  # the denial cases swap in an unpinned or shell-capable image
    return built


def _attach(
    client: Any, pod: str, session_id: str, image: str, container: dict[str, Any] | None = None
) -> object:
    """What a compromised controller would send with its observe binding: one ephemeral container
    on the target, as the controller's ServiceAccount (a JSON patch, as its client sends). The
    API's status code, or None if admitted."""
    container = container or _sensor(session_id, image)
    path = f"/api/v1/namespaces/{AGENTS}/pods/{pod}/ephemeralcontainers"
    try:
        client.patch(
            path, [{"op": "add", "path": "/spec/ephemeralContainers", "value": [container]}]
        )
    except ApiError as exc:
        return exc.status
    return None


def _changed(base: dict[str, Any], change: dict[str, Any]) -> dict[str, Any]:
    """``base`` with ``change`` merged one level into ``securityContext`` (key ``context``)."""
    found = {**base, **{k: v for k, v in change.items() if k != "context"}}
    if "context" in change:
        context = {**base["securityContext"], **change["context"]}
        found["securityContext"] = {k: v for k, v in context.items() if v is not None}
    return found


# What a compromised controller would change in the pinned shape to turn the sensor into an exec
# (final review SR I2): each one is refused by the admission policy.
OFF_SHAPE: dict[str, dict[str, Any]] = {
    "command": {"command": ["/bin/sh", "-c", "cat /proc/1/environ"]},
    "args": {"args": ["--exfiltrate"]},
    "working_dir": {"workingDir": "/proc/1/root"},
    "env": {"env": [{"name": "LD_PRELOAD", "value": "/proc/1/root/tmp/x.so"}]},
    "stdin": {"stdin": True},
    "tty": {"tty": True},
    "agent_uid": {"context": {"runAsUser": 1000}},
    "agent_gid": {"context": {"runAsGroup": 1000}},
    "no_seccomp": {"context": {"seccompProfile": None}},
    "unconfined": {"context": {"seccompProfile": {"type": "Unconfined"}}},
    "proc_unmasked": {"context": {"procMount": "Unmasked"}},
    "capability_added": {"context": {"capabilities": {"drop": ["ALL"], "add": ["SYS_PTRACE"]}}},
    "escalation": {"context": {"allowPrivilegeEscalation": True}},
    "writable_root": {"context": {"readOnlyRootFilesystem": False}},
    "apparmor_unconfined": {"context": {"appArmorProfile": {"type": "Unconfined"}}},
}


def _attach_answer(client: Any, pod: str, container: dict[str, Any]) -> tuple[int, str]:
    """The same JSON patch as ``_attach``, sent as the controller's ServiceAccount with its
    client's connection, but reading the API's answer: its status and message, which say which
    admission check refused it. The client itself never reads an error body."""
    ops = [{"op": "add", "path": "/spec/ephemeralContainers", "value": [container]}]
    connection = http.client.HTTPSConnection(
        client._host, client._port, context=client._context, timeout=30
    )
    try:
        connection.request(
            "PATCH",
            f"/api/v1/namespaces/{AGENTS}/pods/{pod}/ephemeralcontainers",
            body=json.dumps(ops).encode(),
            headers={
                "Authorization": f"Bearer {client._token()}",
                "Content-Type": "application/json-patch+json",
                "Accept": "application/json",
            },
        )
        response = connection.getresponse()
        body = json.loads(response.read() or b"{}")
    finally:
        connection.close()
    return response.status, str(body.get("message", ""))


@contextlib.contextmanager
def _pod_security_off(cluster: Cluster) -> Iterator[None]:
    """The huntable namespace without the restricted Pod Security Standard, so that the
    sensor-attach policy is what refuses (PodSecurity runs before it and would refuse first):
    the policy must hold in a huntable namespace that does not enforce restricted."""
    label = "pod-security.kubernetes.io/enforce"
    cluster.kubectl("label", "namespace", AGENTS, f"{label}=privileged", "--overwrite")
    try:
        yield
    finally:
        cluster.kubectl("label", "namespace", AGENTS, f"{label}=restricted", "--overwrite")


def test_the_observe_binding_admits_only_the_pinned_sensor(
    cluster: Cluster, pods: Pods, engine: Callable[..., Engine]
) -> None:
    """ADR-014, amendment of 2026-12-11, and final review SR I2: with its observe binding in
    place, the controller's ServiceAccount may add an ephemeral container to the target only in
    the pinned sensor's shape. A shell-capable image and every change to that shape are refused
    by the sensor-attach admission policy (422), not by RBAC (403), even where the namespace does
    not enforce the restricted Pod Security Standard."""
    pod = f"it-{secrets.token_hex(4)}"
    pods.create(pod)
    found = engine()
    session = found.open(pod, timedelta(minutes=10))
    session_id = session.info.session_id
    _granted(cluster, found, session, pod)
    assert _can_i(cluster, CONTROLLER, "patch", "pods/ephemeralcontainers", AGENTS, pod)
    controller = cluster.client("bladerunner-controller", SYSTEM)
    for image in (cluster.image(), "busybox:1.36", "bladerunner-pod-sensor:latest"):
        assert _attach(controller, pod, session_id, image) == 422, image
    pinned = _sensor(session_id, _pinned_sensor_image())
    refused: dict[str, object] = {}
    with _pod_security_off(cluster):
        for name, change in OFF_SHAPE.items():
            status, message = _attach_answer(controller, pod, _changed(pinned, change))
            refused[name] = (
                "policy" if status == 422 and "bladerunner-sensor-attach" in message else status
            )
            if status == 200:
                break  # the pod now has the sensor: nothing after this one would be checked
    # procMount Unmasked is refused by the API's own validation first (it needs a user
    # namespace, hostUsers: false); the policy refuses it too where the API admits it.
    expected = {**dict.fromkeys(OFF_SHAPE, "policy"), "proc_unmasked": refused["proc_unmasked"]}
    assert refused["proc_unmasked"] in ("policy", 422)
    assert refused == expected
    assert "ephemeralContainers" not in cluster.get("pod", pod, "-n", AGENTS)["spec"]
    assert _attach(controller, pod, session_id, _pinned_sensor_image()) is None
    containers = cluster.get("pod", pod, "-n", AGENTS)["spec"]["ephemeralContainers"]
    assert [(c["name"], c["image"], c.get("targetContainerName")) for c in containers] == [
        (f"br-sensor-{session_id}", _pinned_sensor_image(), "agent")
    ]


def test_the_bindings_are_absent_after_a_close(
    cluster: Cluster, pods: Pods, engine: Callable[..., Engine], policy: Policy, tmp_path: Path
) -> None:
    """A session that closes with its containment held (``conclude``): the engine had granted
    the contain binding to the actuator before calling it, and revokes both."""
    pod = f"it-{secrets.token_hex(4)}"
    uid = pods.create(pod)
    spies = make_spies()

    def factory(parts: EngineParts) -> PolicyEngine:
        base = production_engines(policy, K_ACT, NOWHERE, NonceStore(tmp_path / "nonces"))(parts)
        return PolicyEngine(
            parts.policy,
            list(spies.values()),
            base._verifier,
            FakeContainmentChecker(),
            parts.clock,
            order_key=K_ACT,
            cancel_sender=parts.cancel_sender,
            grant_sender=parts.grant_sender,
        )

    found = engine(factory=factory)
    session = found.open(pod, timedelta(minutes=10))
    session_id = session.info.session_id
    _granted(cluster, found, session, pod)
    session.apply(Event.PREPARE, actor="it")
    session.apply(Event.SENSORS_READY, actor="it")
    found.promote(session)
    seen = found.sessions.record(session_id, "netflow", "observation", controller_event())
    policy_engine = found.sessions.engine(session_id)
    assert policy_engine is not None
    target = TargetRef(cluster=CLUSTER_NAME, namespace=AGENTS, kind="Pod", name=pod, uid=uid)
    record = policy_engine.propose(
        Proposal(
            action="suspend",
            rung=1,
            target=target,
            evidence_refs=(seen,),
            skip_from_rung=None,
            justification_sha256=None,
            corroborations=(),
            skip_justification=None,
        )
    )
    decision = policy_engine.decide(record.proposal_id)
    result = policy_engine.execute(decision)
    assert result.ok, result
    contain = _binding(cluster, session_id, "contain")
    assert contain is not None  # granted before the actuator was called
    assert contain["subjects"][0]["name"] == "bladerunner-actuator"
    assert contain["roleRef"] == {
        "apiGroup": "rbac.authorization.k8s.io",
        "kind": "Role",
        "name": f"br-{session_id}-contain",
    }
    contain_role = _role(cluster, session_id, "contain")
    assert contain_role is not None
    assert contain_role["rules"][0]["resourceNames"] == [pod]  # a bare pod: pod and isolation
    assert [r["resources"][0] for r in contain_role["rules"]] == [
        "pods",
        "pods/ephemeralcontainers",  # the suspend container, ADR-016 item 6
        "networkpolicies",
        "networkpolicies",
    ]
    assert contain_role["rules"][1]["resourceNames"] == [pod]
    # ADR-015 item 5: the session's contain Role names the target pod, not every pod.
    assert _can_i(cluster, ACTUATOR, "patch", "pods", AGENTS, pod)
    assert not _can_i(cluster, ACTUATOR, "patch", "pods", AGENTS)
    assert not _can_i(cluster, ACTUATOR, "patch", "pods", AGENTS, "benign-agent")
    assert not _can_i(cluster, ACTUATOR, "patch", "pods", "default", pod)
    assert policy_engine.verify(decision).held
    # ADR-015: the contain binding is asked for once, at the promotion; the next rung of the same
    # session asks for no other grant.
    policy_engine.continue_hunt(decision)
    second = policy_engine.decide(
        policy_engine.propose(
            Proposal(
                action="isolate_network",
                rung=2,
                target=target,
                evidence_refs=(seen,),
                skip_from_rung=None,
                justification_sha256=None,
                corroborations=(),
                skip_justification=None,
            )
        ).proposal_id
    )
    again = policy_engine.execute(second)
    assert again.ok, again
    contains = [o for s, a, o in found.grants.outcomes() if a == "grant_contain"]
    assert contains == ["granted"]
    still = _binding(cluster, session_id, "contain")
    assert still is not None
    assert still["metadata"]["uid"] == contain["metadata"]["uid"]  # left as it was
    decision = second
    assert policy_engine.verify(decision).held
    assert policy_engine.conclude(decision) is State.CLOSED
    _until(
        lambda: (
            _gone(cluster, session_id)
            and _binding(cluster, session_id, "contain") is None
            and _role(cluster, session_id, "contain") is None
        ),
        30,
        "the revoke after the close",
    )
    assert not _can_i(cluster, ACTUATOR, "patch", "pods", AGENTS, pod)


def test_the_binding_is_absent_after_the_ttl(
    cluster: Cluster, pods: Pods, engine: Callable[..., Engine]
) -> None:
    pod = f"it-{secrets.token_hex(4)}"
    pods.create(pod)
    found = engine()
    session = found.open(pod, timedelta(seconds=20))
    session_id = session.info.session_id
    _granted(cluster, found, session, pod)
    _until(lambda: _gone(cluster, session_id), 20 + 30, "the revoke after the TTL")


def test_with_the_controller_dead_the_granters_reaper_deletes_the_binding_after_the_ttl(
    cluster: Cluster, pods: Pods, engine: Callable[..., Engine]
) -> None:
    pod = f"it-{secrets.token_hex(4)}"
    pods.create(pod)
    found = engine()
    session = found.open(pod, timedelta(seconds=25))
    session_id = session.info.session_id
    _granted(cluster, found, session, pod)
    found.stop()  # the engine sends nothing more: no revoke will come
    cluster.kubectl("scale", "deployment/bladerunner-controller", "-n", SYSTEM, "--replicas=0")
    try:
        cluster.kubectl(
            "wait",
            "--for=delete",
            "pod",
            "-l",
            "app.kubernetes.io/name=bladerunner-controller",
            "-n",
            SYSTEM,
            "--timeout=120s",
        )
        expires = parse_stamp(
            (_binding(cluster, session_id) or {})["metadata"]["annotations"][EXPIRES_AT_ANNOTATION]
        )
        assert expires is not None
        _until(
            lambda: _gone(cluster, session_id),  # the binding and the session Role (E5)
            max(0.0, expires - time.time()) + REAPER_PERIOD_S + 30,
            "the reaper",
        )
        assert time.time() >= expires  # not before its expiry
    finally:
        cluster.kubectl("scale", "deployment/bladerunner-controller", "-n", SYSTEM, "--replicas=1")
        cluster.kubectl(
            "rollout", "status", "deployment/bladerunner-controller", "-n", SYSTEM, "--timeout=300s"
        )


def test_a_signed_extension_deletes_and_creates_the_binding_until_the_new_expiry(
    cluster: Cluster, pods: Pods, engine: Callable[..., Engine]
) -> None:
    pod = f"it-{secrets.token_hex(4)}"
    pods.create(pod)
    found = engine(accept_extensions=True)
    session = found.open(pod, timedelta(minutes=5))
    session_id = session.info.session_id
    before = _granted(cluster, found, session, pod)
    old_until = parse_stamp(before["metadata"]["annotations"][EXPIRES_AT_ANNOTATION])
    assert old_until is not None
    found.sessions.extend(
        session_id, timedelta(minutes=10), actor="carol", approval=ApprovalRequest(b"{}", ())
    )

    def regranted() -> bool:
        now = _binding(cluster, session_id)
        return now is not None and now["metadata"]["uid"] != before["metadata"]["uid"]

    _until(regranted, 30, "the regrant")
    after = _binding(cluster, session_id)
    assert after is not None
    assert after["metadata"]["annotations"][EXPIRES_AT_ANNOTATION] == stamp(old_until + 600)
    assert int(session.expires_at.timestamp()) == old_until + 600


def test_a_binding_whose_expiry_reaches_eight_hours_ahead_is_still_reaped_at_the_lifetime(
    cluster: Cluster, pods: Pods, k_grant: OrderKey, granter_url: str
) -> None:
    """The granter's lifetime cap over its creation: with the cap lowered (only in a test, never
    through an order) the reaper deletes a binding whose ``expires-at`` is 7 h 59 min ahead. Nobody
    else can push that annotation: the admission policy refuses any update not made by the
    granter, and the granter has no update or patch."""
    pod = f"it-{secrets.token_hex(4)}"
    uid = pods.create(pod)
    session_id = f"hs-{secrets.token_hex(8)}"
    grants = GrantSender(k_grant, granter_url, timeout_s=5.0)
    grants.register(
        session_id, lambda: OrderTarget(kind="Pod", namespace=AGENTS, name=pod, uid=uid)
    )
    far = int(time.time()) + 8 * 3600 - 60
    grants.grant_observe(session_id, far)
    grants.send_pending()
    assert grants.outcomes() == [(session_id, "grant_observe", "granted")]
    binding = _binding(cluster, session_id)
    assert binding is not None
    assert binding["metadata"]["annotations"][EXPIRES_AT_ANNOTATION] == stamp(far)
    pushed = cluster.kubectl(
        "annotate",
        "--overwrite",
        "rolebinding",
        binding_name(session_id, "observe"),
        "-n",
        AGENTS,
        f"{EXPIRES_AT_ANNOTATION}={stamp(far + 30)}",
        check=False,
    )
    assert pushed.returncode != 0
    assert "only the granter creates session bindings" in pushed.stderr
    reaper = Reaper(
        cluster.client("bladerunner-granter", SYSTEM),
        frozenset({AGENTS}),
        max_lifetime=timedelta(seconds=3),
    )
    time.sleep(4)
    assert f"{AGENTS}/{binding_name(session_id, 'observe')}" in reaper.sweep()
    assert _binding(cluster, session_id) is None


def test_a_contain_binding_to_a_cluster_role_is_denied(cluster: Cluster) -> None:
    """ADR-015 item 5: a contain binding refers to its session's Role ``br-<session>-contain``,
    never to a ClusterRole. The ClusterRole here grants nothing, so RBAC lets the granter bind it
    and the admission policy alone refuses it; the same binding to its own Role is admitted."""
    session_id = f"hs-{secrets.token_hex(8)}"
    expires = int(time.time()) + 3600
    good = session_binding(
        session_id=session_id, mode="contain", namespace=AGENTS, target_pod="agent-0",
        expires_at=expires,
    )  # fmt: skip
    done = cluster.create(good, as_user=GRANTER)
    assert done.returncode == 0, done.stderr
    cluster.kubectl("delete", "rolebinding", good["metadata"]["name"], "-n", AGENTS)
    empty = f"it-empty-{secrets.token_hex(4)}"
    made = cluster.create(
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": empty},
            "rules": [],
        }
    )
    assert made.returncode == 0, made.stderr
    try:
        binding = json.loads(json.dumps(good))
        binding["roleRef"] = {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "ClusterRole",
            "name": empty,
        }
        done = cluster.create(binding, as_user=GRANTER)
        if done.returncode == 0:
            cluster.kubectl("delete", "rolebinding", binding["metadata"]["name"], "-n", AGENTS)
        assert done.returncode != 0, f"admitted: {json.dumps(binding)}"
        assert "bladerunner-session-rolebinding" in done.stderr, done.stderr
    finally:
        cluster.kubectl("delete", "clusterrole", empty, "--ignore-not-found")
