# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""K6, K7 and K19 (TASK-016; ADR-013 item 3, ADR-016 item 6) on kind-bladerunner: the suspend
verb ``suspend_sigstop`` (``k8s.suspend``), run with the actuator's own credentials through
``ScopedCluster`` under a contain Role made from the granter's reads, attaches the stopper
container ``br-stop-<session>-<n>`` (the image ``deploy/kind/up.sh`` loads by the digest that
``bladerunner-stopper-attach`` pins) and reads its exit code.

- K6: in a pod that shares its process namespace, without a liveness probe, every process of the
  agent's uid is in state ``T`` afterwards, and still is a while later. PID 1 is the pause process
  with the pod's ``runAsUser``, so the stopper answers 7, which the verb reads as stopped only
  because the pod shares its namespace. Read by an ``exec`` started after the stopper ended (a new
  process, not stopped). The sensor's count (ADR-016 item 7) is b10/b11: not here.
- K7: without ``shareProcessNamespace``, or with a liveness probe, the verb answers
  ``suspend_not_achievable_<reason>`` and no ephemeral container is added; a stopper patched by
  hand as the actuator on the unshared pod is refused by the admission policy.
- K19: under a fork flood the answer is stopped only if every process is then in ``T``; otherwise
  a fixed code that is never stopped (``suspend_not_held_fork_race`` and the like).
- The admission policy refuses every field of the container that differs from the shape (dry run
  on the server, as the actuator), and admits the shape itself.
"""

from __future__ import annotations

import copy
import http.client
import json
import secrets
import ssl
import time
from collections.abc import Iterator
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

import pytest

from bladerunner.k8s import suspend
from bladerunner.k8s.contain import ScopedCluster
from bladerunner.k8s.contain_scope import resolve_scope
from bladerunner.k8s.session_rbac import (
    CONTAIN,
    OBSERVE,
    contain_role,
    session_binding,
    session_role,
)
from bladerunner.policy.capability import (
    DEFAULT_ORDER_TTL_S,
    KIND_ACT,
    NARROW,
    OrderIsolation,
    OrderObject,
    OrderRelease,
    OrderScope,
    OrderTarget,
    new_order,
)
from tests.integration.cluster import AGENTS, ROOT, SYSTEM, Cluster, agent_pod

pytestmark = pytest.mark.integration

GRANTER = f"system:serviceaccount:{SYSTEM}:bladerunner-granter"
ACTUATOR = f"system:serviceaccount:{SYSTEM}:bladerunner-actuator"
QUARANTINE = "bladerunner.io/quarantine"
VAP = "bladerunner-stopper-attach"
UID = 10010

# The agent: a parent with two children, each printing nothing and sleeping in a loop.
AGENT = r"""
import os, time
for _ in range(2):
    if os.fork() == 0:
        while True:
            time.sleep(0.05)
while True:
    time.sleep(0.05)
"""

# A fork flood: every 10 ms a child that forks a grandchild and exits, without end.
FLOOD = r"""
import os, time
while True:
    pid = os.fork()
    if pid == 0:
        if os.fork() == 0:
            time.sleep(0.2)
        os._exit(0)
    try:
        while os.waitpid(-1, os.WNOHANG)[0] > 0:
            pass
    except ChildProcessError:
        pass
    time.sleep(0.01)
"""

# Run by `kubectl exec` in the agent container after the stopper ended: the state of every other
# process of its uid but PID 1, as "pid:state" words. Reads /proc only.
STATES = r"""
import os
me, out = os.getpid(), []
for name in os.listdir("/proc"):
    if not name.isdigit() or int(name) in (1, me):
        continue
    try:
        with open(f"/proc/{name}/status") as handle:
            status = handle.read()
        with open(f"/proc/{name}/stat") as handle:
            stat = handle.read()
    except OSError:
        continue
    uid = [line for line in status.splitlines() if line.startswith("Uid:")][0].split()[1]
    state = stat.rsplit(")", 1)[1].split()[0]
    if int(uid) == os.getuid() and state != "Z":
        out.append(f"{name}:{state}")
print(" ".join(out))
"""


def _stopper_image() -> str:
    text = (ROOT / "deploy" / "k8s" / "bladerunner-system" / "vap-stopper-attach.yaml").read_text(
        encoding="utf-8"
    )
    (line,) = [line for line in text.splitlines() if "bladerunner-pod-stopper@sha256:" in line]
    return line.split("'")[1]


def _pod(
    cluster: Cluster,
    name: str,
    session_id: str,
    *,
    share: bool = True,
    liveness: bool = False,
    script: str = AGENT,
) -> dict[str, Any]:
    pod = agent_pod(name, cluster.image(), labels={QUARANTINE: session_id})
    pod["spec"]["securityContext"].update(runAsUser=UID, runAsGroup=UID)
    (agent,) = pod["spec"]["containers"]
    agent["command"] = ["python", "-c", script]
    if share:
        pod["spec"]["shareProcessNamespace"] = True
    if liveness:
        agent["livenessProbe"] = {
            "exec": {"command": ["python", "-c", "pass"]},
            "periodSeconds": 30,
        }
    return pod


@dataclass
class Target:
    session_id: str
    name: str
    uid: str
    scoped: ScopedCluster
    release: ScopedCluster  # of a release's order, the only one that may attach a ``cont``


def _running(cluster: Cluster, name: str) -> dict[str, Any]:
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        found = cluster.get("pod", name, "-n", AGENTS)
        if found.get("status", {}).get("phase") == "Running":
            return found
        time.sleep(1)
    raise AssertionError(f"pod {name} is not running")


def _target(cluster: Cluster, *, observe: bool = True, **pod: Any) -> Iterator[Target]:
    """A labelled pod, its contain grant from the granter's reads, the actuator's scope; with
    ``observe``, the session's observe grant too."""
    name = f"it-stop-{secrets.token_hex(3)}"
    session_id = f"hs-{secrets.token_hex(8)}"
    try:
        done = cluster.create(_pod(cluster, name, session_id, **pod))
        assert done.returncode == 0, done.stderr
        uid = str(_running(cluster, name)["metadata"]["uid"])
        scope = resolve_scope(cluster.client("bladerunner-granter", SYSTEM), AGENTS, name, uid)
        expires = int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp())
        role = contain_role(
            session_id=session_id, namespace=AGENTS, scope=scope, expires_at=expires
        )
        binding = session_binding(
            session_id=session_id,
            mode=CONTAIN,
            namespace=AGENTS,
            target_pod=name,
            expires_at=expires,
        )
        # A contain session is a live session: its observe grant is there too, unless the test
        # asks for a namespace without one (the window of a regrant, or a release after it).
        grants = [
            session_role(
                session_id=session_id, namespace=AGENTS, target_pod=name, expires_at=expires
            ),
            session_binding(
                session_id=session_id,
                mode=OBSERVE,
                namespace=AGENTS,
                target_pod=name,
                expires_at=expires,
            ),
        ]
        for obj in (*(grants if observe else []), role, binding):
            made = cluster.create(obj, as_user=GRANTER)
            assert made.returncode == 0, made.stderr
        order = new_order(
            kind=KIND_ACT,
            session_id=session_id,
            decision_id="dc-1",
            action="suspend",
            target=OrderTarget(kind="Pod", namespace=AGENTS, name=name, uid=uid),
            now=time.time(),
            ttl_s=DEFAULT_ORDER_TTL_S,
            scope=OrderScope(OrderObject(name, uid)),
            isolation=OrderIsolation(NARROW),
        )
        actuator = cluster.client("bladerunner-actuator", SYSTEM)
        release = replace(order, action="release_containment", release=OrderRelease(True))
        scoped, releasing = (
            ScopedCluster(actuator, each, lambda _w: None, lambda: None, lambda _e: None)
            for each in (order, release)
        )
        yield Target(session_id, name, uid, scoped, releasing)
    finally:
        for kind in ("rolebinding", "role"):
            cluster.kubectl(
                "delete", kind, "-n", AGENTS, "-l", f"bladerunner.io/session={session_id}",
                "--ignore-not-found",
            )  # fmt: skip
        cluster.kubectl(
            "delete", "pod", name, "-n", AGENTS, "--grace-period=0", "--force",
            "--wait=true", "--ignore-not-found",
        )  # fmt: skip


@pytest.fixture
def shared(cluster: Cluster) -> Iterator[Target]:
    yield from _target(cluster)


def _suspend(target: Target) -> str:
    return suspend.suspend_sigstop(
        target.scoped, target.session_id, image=_stopper_image(), ptrace_scope_declared=True
    )


def _states(cluster: Cluster, name: str) -> list[str]:
    done = cluster.kubectl(
        "exec", "-n", AGENTS, name, "-c", "agent", "--", "python", "-c", STATES, timeout=60
    )
    return [word.split(":")[1] for word in done.stdout.split()]


def _ephemeral(cluster: Cluster, name: str) -> list[str]:
    spec = cluster.get("pod", name, "-n", AGENTS)["spec"]
    return [c["name"] for c in spec.get("ephemeralContainers", [])]


def _exit_code(cluster: Cluster, name: str, container: str) -> int | None:
    status = cluster.get("pod", name, "-n", AGENTS).get("status", {})
    for item in status.get("ephemeralContainerStatuses", []):
        if item["name"] == container:
            ended = item.get("state", {}).get("terminated")
            return None if ended is None else int(ended.get("exitCode", -1))
    return None


def test_sigstop_holds_on_a_shared_pid_namespace_pod_without_liveness(
    cluster: Cluster, shared: Target
) -> None:
    """K6."""
    assert cluster.get("pod", shared.name, "-n", AGENTS)["spec"]["shareProcessNamespace"] is True
    before = _states(cluster, shared.name)
    assert len(before) == 3 and "T" not in before, before  # the agent and its two children
    outcome = _suspend(shared)
    assert outcome in suspend.STOPPED, outcome
    stopper = f"br-stop-{shared.session_id}-1"
    assert _ephemeral(cluster, shared.name) == [stopper]
    # PID 1 is the pause process with the pod's uid: the stopper vouches for all but it (7).
    assert _exit_code(cluster, shared.name, stopper) == 7
    assert outcome == suspend.SUSPEND_STOPPED_PID1_PAUSE
    states = _states(cluster, shared.name)
    assert states == ["T", "T", "T"], states
    time.sleep(10)  # it holds without a liveness probe: nothing restarts or resumes it
    assert _states(cluster, shared.name) == ["T", "T", "T"]
    pod = cluster.get("pod", shared.name, "-n", AGENTS)
    assert pod["metadata"]["uid"] == shared.uid
    assert pod["status"]["containerStatuses"][0]["restartCount"] == 0


def test_sigstop_is_not_achievable_on_pid_1_and_with_liveness(cluster: Cluster) -> None:
    """K7: nothing is attached; the admission policy refuses a stopper patched by hand on the
    unshared pod."""
    for target in _target(cluster, share=False):
        assert _suspend(target) == suspend.SUSPEND_NOT_ACHIEVABLE_PID1
        assert _ephemeral(cluster, target.name) == []
        admitted, message = _patch(cluster, target, _shape(target), dry_run=False)
        assert not admitted and VAP in message, message
        assert _ephemeral(cluster, target.name) == []
    for target in _target(cluster, liveness=True):
        assert _suspend(target) == suspend.SUSPEND_NOT_ACHIEVABLE_LIVENESS_PROBE
        assert _ephemeral(cluster, target.name) == []
        assert "T" not in _states(cluster, target.name)


def test_sigstop_under_a_fork_flood_is_held_or_reported_not_held(cluster: Cluster) -> None:
    """K19 (design C5): stopped only if every process of the uid is then in ``T``."""
    for target in _target(cluster, script=FLOOD):
        outcome = _suspend(target)
        code = _exit_code(cluster, target.name, f"br-stop-{target.session_id}-1")
        print(f"K19: outcome {outcome}, stopper exit {code}")  # the branch taken, in the evidence
        if outcome in suspend.STOPPED:
            states = _states(cluster, target.name)
            print(f"K19: states {states}")
            assert states and set(states) == {"T"}, states
        else:
            assert outcome in suspend.UNVERIFIED | suspend.NOT_ACHIEVABLE, outcome
            assert outcome not in suspend.STOPPED


# --- the admission policy, field by field ----------------------------------------------------


def _shape(target: Target, attempt: int = 1) -> dict[str, Any]:
    return suspend.stopper_container(
        session_id=target.session_id,
        action=suspend.STOP,
        attempt=attempt,
        image=_stopper_image(),
        target_container="agent",
        uid=UID,
        gid=UID,
    )


def _patch(
    cluster: Cluster, target: Target, container: dict[str, Any], *, dry_run: bool = True
) -> tuple[bool, str]:
    """The stopper patch on ``pods/ephemeralcontainers`` as the actuator: (admitted, the API's
    message). ``kubectl patch`` would first need a ``get`` the actuator does not hold, and
    ``KubeClient`` never shows the message."""
    if _ephemeral(cluster, target.name):
        add = {"op": "add", "path": "/spec/ephemeralContainers/-", "value": container}
    else:
        add = {"op": "add", "path": "/spec/ephemeralContainers", "value": [container]}
    ops = [{"op": "test", "path": "/metadata/uid", "value": target.uid}, add]
    token = cluster.kubectl(
        "create", "token", "bladerunner-actuator", "-n", SYSTEM, "--duration=10m"
    ).stdout.strip()
    server = urlsplit(cluster.server)
    context = ssl.create_default_context(cafile=str(cluster.ca_file))
    conn = http.client.HTTPSConnection(server.hostname or "", server.port, context=context)
    path = f"/api/v1/namespaces/{AGENTS}/pods/{target.name}/ephemeralcontainers"
    try:
        conn.request(
            "PATCH",
            path + ("?dryRun=All" if dry_run else ""),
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
    return answer.status == 200, str(message)


def _deviants(target: Target) -> dict[str, dict[str, Any]]:
    shape = _shape(target)

    def changed(**fields: Any) -> dict[str, Any]:
        found = copy.deepcopy(shape)
        found.update(fields)
        return found

    def context(**fields: Any) -> dict[str, Any]:
        found = copy.deepcopy(shape)
        found["securityContext"].update(fields)
        return found

    other = f"hs-{secrets.token_hex(8)}"
    return {
        "another session": changed(name=f"br-stop-{other}-1"),
        "an attempt past the bound": changed(
            name=f"br-stop-{target.session_id}-{suspend.MAX_ATTEMPTS + 1}"
        ),
        "another name": changed(name="debugger"),
        "another image": changed(image="bladerunner-pod-sensor@sha256:" + "0" * 64),
        "a command": changed(command=["/usr/bin/python3.13"]),
        "cont on a stop container": changed(args=["cont"]),
        "other args": changed(args=["stop", "now"]),
        "no args": {k: v for k, v in shape.items() if k != "args"},
        "a working folder": changed(workingDir="/tmp"),
        "environment": changed(env=[{"name": "A", "value": "1"}]),
        "a mount": changed(volumeMounts=[{"name": "x", "mountPath": "/x"}]),
        "a terminal": changed(tty=True, stdin=True),
        "a pull policy": changed(imagePullPolicy="IfNotPresent"),
        "a termination message from the log": changed(
            terminationMessagePolicy="FallbackToLogsOnError"
        ),
        "no target": {k: v for k, v in shape.items() if k != "targetContainerName"},
        "another target": changed(targetContainerName="nobody"),
        "uid 0": context(runAsUser=0, runAsNonRoot=False),
        "uid 61000": context(runAsUser=61000),
        "another uid": context(runAsUser=UID + 1),
        "another gid": context(runAsGroup=UID + 1),
        "gid 61000": context(runAsGroup=61000),
        "escalation": context(allowPrivilegeEscalation=True),
        "a writable root": context(readOnlyRootFilesystem=False),
        "a capability": context(capabilities={"drop": ["ALL"], "add": ["KILL"]}),
        "no seccomp": context(seccompProfile={"type": "Unconfined"}),
    }


# Refused before the policy is evaluated: the API's own validation (a volume or a target that is
# not there) or the namespace's restricted Pod Security Standard. The policy pins them too.
EARLIER = {
    "a mount": "is invalid",
    "another target": "is invalid",
    "uid 0": "violates PodSecurity",
    "escalation": "violates PodSecurity",
    "a capability": "violates PodSecurity",
    "no seccomp": "violates PodSecurity",
}


def test_the_stopper_attach_policy_refuses_each_deviant_field(
    cluster: Cluster, shared: Target
) -> None:
    admitted, message = _patch(cluster, shared, _shape(shared))
    assert admitted, message
    wrong = {}
    for what, container in _deviants(shared).items():
        admitted, message = _patch(cluster, shared, container)
        by = EARLIER.get(what, VAP)
        if admitted or by not in message:
            wrong[what] = message or "admitted"
    assert not wrong, wrong
    assert _ephemeral(cluster, shared.name) == []  # dry runs only


def test_a_second_stopper_and_a_resume_are_admitted_once_the_first_ended(
    cluster: Cluster, shared: Target
) -> None:
    """Attempts are numbered; the live-container rule is unit-tested (``test_k8s_suspend``)."""
    admitted, message = _patch(cluster, shared, _shape(shared), dry_run=False)
    assert admitted, message
    first = f"br-stop-{shared.session_id}-1"
    deadline = time.monotonic() + 60
    while _exit_code(cluster, shared.name, first) is None:
        assert time.monotonic() < deadline, "the first stopper did not end"
        time.sleep(0.5)
    assert _patch(cluster, shared, _shape(shared, 2))[0]
    resume = suspend.stopper_container(
        session_id=shared.session_id, action=suspend.CONT, attempt=1, image=_stopper_image(),
        target_container="agent", uid=UID, gid=UID,
    )  # fmt: skip
    admitted, message = _patch(cluster, shared, resume)
    assert admitted, message
    # The same attempt number again is refused by the API (names are unique).
    assert not _patch(cluster, shared, _shape(shared))[0]


# --- Lb8 fix round 1: the stopper without an observe binding, an administrator's debug ----------


def _resume(target: Target, attempt: int = 1) -> tuple[int | str, str]:
    """The release's step: a ``br-cont`` container, then the pod read once it ended."""
    container = suspend.stopper_container(
        session_id=target.session_id, action=suspend.CONT, attempt=attempt,
        image=_stopper_image(), target_container="agent", uid=UID, gid=UID,
    )  # fmt: skip
    result = suspend.run_stopper(target.release, container)
    return result, suspend.resume_outcome(result, target.release.read_pod())


def test_the_stopper_and_its_resume_need_no_observe_binding(cluster: Cluster) -> None:
    """Lb8 code I1 and security I2: the sensor's parameter (the observe binding) is resolved
    before any match condition, so with ``parameterNotFoundAction: Deny`` it refused the actuator's
    stopper in a namespace with no observe binding (a regrant's window, a release after close).
    Split, the stopper and the resume are admitted and work without one."""
    observes = cluster.kubectl(
        "get", "rolebindings", "-n", AGENTS, "-l", "bladerunner.io/mode=observe", "-o", "name"
    ).stdout.strip()
    assert observes == "", observes
    for target in _target(cluster, observe=False):
        assert _suspend(target) == suspend.SUSPEND_STOPPED_PID1_PAUSE
        assert _states(cluster, target.name) == ["T", "T", "T"]
        result, outcome = _resume(target)
        assert (result, outcome) == (0, suspend.RESUME_UNVERIFIED), (result, outcome)
        assert "T" not in _states(cluster, target.name)


def _debug_container(cluster: Cluster) -> dict[str, Any]:
    return {
        "name": f"debugger-{secrets.token_hex(2)}",
        "image": cluster.image(),
        "imagePullPolicy": "Never",
        "command": ["python", "-c", "pass"],
        "targetContainerName": "agent",
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": UID,
            "runAsGroup": UID,
            "allowPrivilegeEscalation": False,
            "capabilities": {"drop": ["ALL"]},
            "seccompProfile": {"type": "RuntimeDefault"},
        },
    }


def test_an_administrators_debug_container_is_admitted_without_an_observe_binding(
    cluster: Cluster,
) -> None:
    """Security I2: an administrator's ``kubectl debug`` was refused in every namespace without an
    observe session ("no params found for policy binding"). The sensor's policies hold the
    controller only, and neither blocks anyone else for want of a parameter."""
    for target in _target(cluster, observe=False):
        ops = [{"op": "add", "path": "/spec/ephemeralContainers", "value": [
            _debug_container(cluster)
        ]}]  # fmt: skip
        done = cluster.kubectl(
            "patch", "pod", target.name, "-n", AGENTS, "--subresource=ephemeralcontainers",
            "--type=json", "-p", json.dumps(ops), "--dry-run=server", check=False,
        )  # fmt: skip
        assert done.returncode == 0, done.stderr
        assert _ephemeral(cluster, target.name) == []  # a dry run


def test_without_an_observe_binding_the_controller_still_adds_nothing(cluster: Cluster) -> None:
    """The target half allows when no observe binding exists: the controller then has no right on
    ``pods/ephemeralcontainers`` at all (RBAC, 403), so the pinned sensor is refused too."""
    from tests.integration.test_session_rolebinding_kind import _attach_answer, _sensor

    for target in _target(cluster, observe=False):
        controller = cluster.client("bladerunner-controller", SYSTEM)
        sensor = _sensor(target.session_id, _sensor_image())
        status, message = _attach_answer(controller, target.name, sensor)
        assert status == 403, (status, message)
        assert _ephemeral(cluster, target.name) == []


def _sensor_image() -> str:
    text = (ROOT / "deploy" / "k8s" / "bladerunner-system" / "vap-sensor-attach.yaml").read_text(
        encoding="utf-8"
    )
    (line,) = [line for line in text.splitlines() if "bladerunner-pod-sensor@sha256:" in line]
    return line.split("'")[1]


# --- Lb8 security I1: a stopper the suspect stopped, woken by the resume -------------------

# The agent: a child watches /proc for the first process of its uid whose command line holds
# "podstopper", sends it SIGSTOP and exits; the parent sleeps in a loop.
STOPS_THE_STOPPER = r"""
import os, signal, time
if os.fork() == 0:
    uid, seen = os.getuid(), set(os.listdir("/proc"))
    while True:
        for name in os.listdir("/proc"):
            if name in seen or not name.isdigit():
                continue
            try:
                if os.stat("/proc/" + name).st_uid != uid:
                    continue  # not yet: a container's first process changes uid as it starts
                with open(f"/proc/{name}/cmdline", "rb") as handle:
                    command = handle.read()
            except OSError:
                continue
            if b"podstopper" in command:
                os.kill(int(name), signal.SIGSTOP)
                os._exit(0)
            if b"python" in command:
                seen.add(name)  # another of the agent's: the stopper's own is read again
while True:
    time.sleep(0.05)
"""


def test_a_stopper_the_suspect_stopped_does_not_stop_the_agent_after_the_resume(
    cluster: Cluster,
) -> None:
    """Measured before the fix: the resume's SIGCONT woke the stale stopper, which then ran a
    whole stop, and the agent stayed stopped after the release. Now the stale stopper refuses to
    signal (exit 10), and the resume is not counted while it lives."""
    for target in _target(cluster, script=STOPS_THE_STOPPER):
        time.sleep(2)
        assert _suspend(target) == suspend.SUSPEND_STOPPER_TIMEOUT
        stale = f"br-stop-{target.session_id}-1"
        assert _exit_code(cluster, target.name, stale) is None  # still there, stopped
        result, outcome = _resume(target)
        assert result == 0, result
        assert outcome in (suspend.RESUME_STOPPER_LIVE, suspend.RESUME_UNVERIFIED), outcome
        deadline = time.monotonic() + 30
        while _exit_code(cluster, target.name, stale) is None:
            assert time.monotonic() < deadline, "the stale stopper did not end"
            time.sleep(0.5)
        assert _exit_code(cluster, target.name, stale) == 10
        for _ in range(3):
            time.sleep(5)
            states = _states(cluster, target.name)
            assert states and "T" not in states, states
        pod = target.scoped.read_pod()
        assert suspend.resume_outcome(0, pod) == suspend.RESUME_UNVERIFIED
