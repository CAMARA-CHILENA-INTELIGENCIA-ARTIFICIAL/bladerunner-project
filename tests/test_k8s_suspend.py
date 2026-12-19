# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``suspend_sigstop`` (TASK-016; ADR-013 item 3, ADR-016 item 6 and its second amendment).

Before anything is attached the pod must share its process namespace (the agent is then not
PID 1), have no liveness probe and no exec probe of any kind, a target container whose uid and
gid are declared and are neither 0 nor 61000, no other live container of another uid, and the
deployment must declare ``ptrace_scope >= 1``; otherwise the answer is
``suspend_not_achievable_<reason>`` and nothing is written. The container ``br-stop-<session>-<n>``
is added by one JSON patch of ``pods/ephemeralcontainers`` that tests the pod's uid; then its exit
code is read from the pod's status, within ``STOPPER_WAIT_S`` on the actuator's clock, and mapped
to a fixed code. Only 0, and 7 in a pod that shares its process namespace (PID 1 is then the
pause process), are stopped; 7 is never unverified. A container that does not end in time, does
not start, or ends with a code the stopper does not give is never stopped. The verb returns a
code for what the API answers; only a refusal of ``ScopedCluster`` raises."""

from __future__ import annotations

import copy
from collections.abc import Mapping
from typing import Any

import pytest

from bladerunner.k8s import suspend
from bladerunner.k8s.client import ApiError, KubeError, NotFound, Unprocessable
from bladerunner.k8s.contain import ActionRefused, ScopedCluster
from bladerunner.podstopper import stopper
from bladerunner.policy.capability import (
    ACTION_DEADLINE_S,
    DEFAULT_ORDER_TTL_S,
    KIND_ACT,
    NARROW,
    SUSPEND_DEADLINE_S,
    OrderIsolation,
    OrderObject,
    OrderScope,
    new_order,
)
from tests.k8s_fakes import ContainSpy
from tests.test_k8s_contain import NOW, POD, POD_PATH, SESSION, UID

IMAGE = "bladerunner-pod-stopper@sha256:" + "a" * 64
EPHEMERAL_PATH = POD_PATH + "/ephemeralcontainers"
NAME = f"br-stop-{SESSION}-1"


def _pod(**spec: Any) -> dict[str, Any]:
    """A running pod of one container, uid 10010, sharing its process namespace, labelled."""
    found: dict[str, Any] = {
        "metadata": {
            "name": POD.name,
            "uid": UID,
            "labels": {"bladerunner.io/quarantine": SESSION},
        },
        "spec": {
            "shareProcessNamespace": True,
            "securityContext": {"runAsNonRoot": True, "runAsUser": 10010, "runAsGroup": 10010},
            "containers": [{"name": "agent", "image": "agent@sha256:" + "b" * 64}],
        },
        "status": {"phase": "Running"},
    }
    found["spec"].update(spec)
    return found


def _terminated(code: int | None, reason: str = "Completed") -> dict[str, Any]:
    ended: dict[str, Any] = {"reason": reason}
    if code is not None:
        ended["exitCode"] = code
    return {"terminated": ended}


class StopperSpy(ContainSpy):
    """The actuator's client: the pod at ``POD_PATH``. A patch of its ephemeral containers adds
    the container (after the uid test, as the API does), unless ``attach_error`` is set; with
    ``applied_anyway`` the container is added and then the error raised (a lost answer). Each
    GET after the attach gives the next state of ``states`` for that container (the last one
    repeats); ``after_attach`` replaces the GET's answer once attached (a 404, an error)."""

    def __init__(
        self,
        pod: dict[str, Any],
        states: list[dict[str, Any]] | None = None,
        *,
        attach_error: BaseException | None = None,
        applied_anyway: bool = False,
        after_attach: BaseException | None = None,
    ) -> None:
        super().__init__(objects={POD_PATH: pod})
        self.states = list(states if states is not None else [_terminated(0)])
        self.attach_error = attach_error
        self.applied_anyway = applied_anyway
        self.after_attach = after_attach
        self.attached: str | None = None

    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]:
        if path == POD_PATH and self.attached is not None:
            if self.after_attach is not None:
                self.record("GET", path, query)
                raise self.after_attach
            pod = self.objects[POD_PATH]
            assert isinstance(pod, dict)
            state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
            statuses = [s for s in pod["status"].get("ephemeralContainerStatuses", [])]
            statuses = [s for s in statuses if s["name"] != self.attached]
            if state:
                statuses.append({"name": self.attached, "state": state})
            pod["status"]["ephemeralContainerStatuses"] = statuses
        return super().get(path, query)

    def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
        self.calls.append(("PATCH", path, ops))
        self.record("PATCH", path, ops)
        assert path == EPHEMERAL_PATH, path
        if self.attach_error is not None and not self.applied_anyway:
            raise self.attach_error
        pod = self.objects[POD_PATH]
        assert isinstance(pod, dict)
        test, add = ops
        assert test == {"op": "test", "path": "/metadata/uid", "value": pod["metadata"]["uid"]}
        container = copy.deepcopy(add["value"])
        if add["path"] == "/spec/ephemeralContainers":
            assert "ephemeralContainers" not in pod["spec"]
            assert type(container) is list and len(container) == 1
            pod["spec"]["ephemeralContainers"] = container
            (added,) = container
        else:
            assert add["path"] == "/spec/ephemeralContainers/-"
            pod["spec"]["ephemeralContainers"].append(container)
            added = container
        assert isinstance(added, dict)
        self.attached = str(added["name"])
        if self.attach_error is not None:
            raise self.attach_error
        return copy.deepcopy(pod)

    def added(self) -> list[dict[str, Any]]:
        return [c for _, path, c in self.calls if path == EPHEMERAL_PATH]


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.pauses: list[float] = []

    def __call__(self) -> float:
        return self.now

    def pause(self, seconds: float) -> None:
        self.pauses.append(seconds)
        self.now += seconds


def _cluster(spy: ContainSpy) -> ScopedCluster:
    order = new_order(
        kind=KIND_ACT,
        session_id=SESSION,
        decision_id="dc-1",
        action="suspend",
        target=POD,
        now=NOW,
        ttl_s=DEFAULT_ORDER_TTL_S,
        scope=OrderScope(OrderObject(POD.name, UID)),
        isolation=OrderIsolation(NARROW),
    )
    return ScopedCluster(spy, order, lambda _write: None, lambda: None, lambda _exc: None)


def _suspend(spy: StopperSpy, clock: Clock | None = None, *, ptrace: bool = True) -> str:
    clock = clock or Clock()
    return suspend.suspend_sigstop(
        _cluster(spy),
        SESSION,
        image=IMAGE,
        ptrace_scope_declared=ptrace,
        pause=clock.pause,
        clock=clock,
    )


def _not_written(spy: StopperSpy) -> None:
    assert spy.calls == []


# --- preconditions ---------------------------------------------------------------------------


@pytest.mark.parametrize("share", [None, False])
def test_suspend_is_not_achievable_when_the_agent_would_be_pid_1(share: bool | None) -> None:
    """Without ``shareProcessNamespace: true`` the stopper joins the agent's namespace, where the
    agent is PID 1 and ignores a ``SIGSTOP`` sent from inside (ADR-013 item 3)."""
    pod = _pod()
    if share is None:
        del pod["spec"]["shareProcessNamespace"]
    else:
        pod["spec"]["shareProcessNamespace"] = share
    spy = StopperSpy(pod)
    assert _suspend(spy) == suspend.SUSPEND_NOT_ACHIEVABLE_PID1
    _not_written(spy)


PROBES: list[dict[str, Any]] = [
    {"httpGet": {"path": "/", "port": 8080}},
    {"tcpSocket": {"port": 8080}},
    {"exec": {"command": ["true"]}},
    {"grpc": {"port": 8080}},
]


@pytest.mark.parametrize("probe", PROBES)
@pytest.mark.parametrize("where", ["containers", "second", "initContainers"])
def test_suspend_is_not_achievable_with_any_liveness_probe(
    probe: dict[str, Any], where: str
) -> None:
    """A kubelet restart undoes the suspension (ADR-013 item 3): any liveness probe, of any kind,
    on any container of the pod (a restartable init container included)."""
    pod = _pod()
    holder = {"name": "other", "image": "x", "livenessProbe": probe}
    if where == "containers":
        pod["spec"]["containers"][0]["livenessProbe"] = probe
    elif where == "second":
        pod["spec"]["containers"].append(holder)
    else:
        pod["spec"]["initContainers"] = [{**holder, "restartPolicy": "Always"}]
    spy = StopperSpy(pod)
    assert _suspend(spy) == suspend.SUSPEND_NOT_ACHIEVABLE_LIVENESS_PROBE
    _not_written(spy)


@pytest.mark.parametrize("kind", ["readinessProbe", "startupProbe"])
def test_suspend_is_not_achievable_with_an_exec_readiness_or_startup_probe(kind: str) -> None:
    """An exec probe starts a process at every period (ADR-016, second amendment)."""
    pod = _pod()
    pod["spec"]["containers"][0][kind] = {"exec": {"command": ["true"]}}
    spy = StopperSpy(pod)
    assert _suspend(spy) == suspend.SUSPEND_NOT_ACHIEVABLE_EXEC_PROBE
    _not_written(spy)


def test_a_readiness_probe_that_is_not_exec_does_not_prevent_the_suspension() -> None:
    pod = _pod()
    pod["spec"]["containers"][0]["readinessProbe"] = {"httpGet": {"path": "/", "port": 8080}}
    assert _suspend(StopperSpy(pod)) == suspend.SUSPEND_STOPPED


def test_suspend_is_not_achievable_unless_the_node_declares_ptrace_scope() -> None:
    """ADR-016, second amendment: without ``ptrace_scope >= 1`` the suspect can trace the pause
    process or the stopper. In M1 it is a setting of the deployment."""
    spy = StopperSpy(_pod())
    assert _suspend(spy, ptrace=False) == suspend.SUSPEND_NOT_ACHIEVABLE_PTRACE_SCOPE
    assert spy.trace == []  # not even a read


@pytest.mark.parametrize(
    "context",
    [
        {"runAsNonRoot": True},
        {"runAsNonRoot": True, "runAsUser": 10010},
        {"runAsNonRoot": True, "runAsGroup": 10010},
        {"runAsNonRoot": True, "runAsUser": "10010", "runAsGroup": 10010},
        {"runAsNonRoot": True, "runAsUser": True, "runAsGroup": 10010},
        None,
    ],
)
def test_suspend_is_not_achievable_without_a_declared_uid_and_gid(
    context: dict[str, Any] | None,
) -> None:
    pod = _pod()
    if context is None:
        del pod["spec"]["securityContext"]
    else:
        pod["spec"]["securityContext"] = context
    spy = StopperSpy(pod)
    assert _suspend(spy) == suspend.SUSPEND_NOT_ACHIEVABLE_UID_UNKNOWN
    _not_written(spy)


@pytest.mark.parametrize(
    ("uid", "gid"), [(0, 10010), (61000, 10010), (10010, 0), (10010, 61000), (0, 0)]
)
def test_the_stopper_is_refused_for_uid_0_or_61000(uid: int, gid: int) -> None:
    """Never root, never the pod sensor's identity: neither as the pod's nor as the container's
    own, and the container builder refuses them too."""
    pod = _pod()
    pod["spec"]["containers"][0]["securityContext"] = {"runAsUser": uid, "runAsGroup": gid}
    spy = StopperSpy(pod)
    assert _suspend(spy) == suspend.SUSPEND_NOT_ACHIEVABLE_UID_PROTECTED
    _not_written(spy)
    pod = _pod()
    pod["spec"]["securityContext"] = {"runAsNonRoot": True, "runAsUser": uid, "runAsGroup": gid}
    spy = StopperSpy(pod)
    assert _suspend(spy) == suspend.SUSPEND_NOT_ACHIEVABLE_UID_PROTECTED
    _not_written(spy)
    with pytest.raises(ValueError):
        suspend.stopper_container(
            session_id=SESSION,
            action=suspend.STOP,
            attempt=1,
            image=IMAGE,
            target_container="agent",
            uid=uid,
            gid=gid,
        )


def test_the_stopper_container_runs_as_the_target_uid_and_is_restricted() -> None:
    """The container's own uid and gid override the pod's; the target is the first container."""
    pod = _pod()
    pod["spec"]["containers"][0]["securityContext"] = {"runAsUser": 10020, "runAsGroup": 10030}
    pod["spec"]["securityContext"]["runAsUser"] = 10020  # every container: one uid
    spy = StopperSpy(pod)
    assert _suspend(spy) == suspend.SUSPEND_STOPPED
    ((test, add),) = spy.added()
    assert test == {"op": "test", "path": "/metadata/uid", "value": UID}
    assert add["path"] == "/spec/ephemeralContainers"
    assert add["value"] == [
        {
            "name": NAME,
            "image": IMAGE,
            "imagePullPolicy": "Never",
            "args": ["stop"],
            "targetContainerName": "agent",
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 10020,
                "runAsGroup": 10030,
                "allowPrivilegeEscalation": False,
                "readOnlyRootFilesystem": True,
                "capabilities": {"drop": ["ALL"]},
                "seccompProfile": {"type": "RuntimeDefault"},
            },
        }
    ]
    assert suspend.stopper_container(
        session_id=SESSION,
        action=suspend.CONT,
        attempt=2,
        image=IMAGE,
        target_container="agent",
        uid=10020,
        gid=10030,
    )["args"] == ["cont"]


@pytest.mark.parametrize(
    "bad",
    [
        {"session_id": "hs-XYZ"},
        {"action": "kill"},
        {"attempt": 0},
        {"attempt": suspend.MAX_ATTEMPTS + 1},
        {"attempt": True},
        {"image": "bladerunner-pod-stopper:latest"},
        {"image": "bladerunner-pod-sensor@sha256:" + "a" * 64},
        {"target_container": "Agent"},
        {"uid": "10010"},
        {"gid": -1},
    ],
)
def test_the_stopper_container_refuses_a_bad_part(bad: dict[str, Any]) -> None:
    parts: dict[str, Any] = {
        "session_id": SESSION,
        "action": suspend.STOP,
        "attempt": 1,
        "image": IMAGE,
        "target_container": "agent",
        "uid": 10010,
        "gid": 10010,
    }
    parts.update(bad)
    with pytest.raises(ValueError):
        suspend.stopper_container(**parts)


@pytest.mark.parametrize(
    "other",
    [
        {"containers": "second"},
        {"initContainers": "sidecar"},
        {"ephemeralContainers": "debug"},
    ],
)
def test_suspend_is_not_achievable_when_another_container_runs_as_another_uid(
    other: dict[str, str],
) -> None:
    """``kill(-1)`` reaches only its own uid (ADR-016 item 6): a pod with a container of another
    uid is not achievable, whatever kind of container it is, while it has not ended."""
    pod = _pod()
    alien = {"name": "alien", "image": "x", "securityContext": {"runAsUser": 10099}}
    ((key, _),) = other.items()
    if key == "containers":
        pod["spec"]["containers"].append(alien)
    elif key == "initContainers":
        pod["spec"]["initContainers"] = [{**alien, "restartPolicy": "Always"}]
    else:
        pod["spec"]["ephemeralContainers"] = [alien]
        pod["status"]["ephemeralContainerStatuses"] = [{"name": "alien", "state": {"running": {}}}]
    spy = StopperSpy(pod)
    assert _suspend(spy) == suspend.SUSPEND_NOT_ACHIEVABLE_OTHER_UID
    _not_written(spy)


def test_the_sensor_and_ended_containers_do_not_count_as_another_uid() -> None:
    pod = _pod()
    sensor = {
        "name": f"br-sensor-{SESSION}",
        "image": "bladerunner-pod-sensor@sha256:" + "c" * 64,
        "securityContext": {"runAsUser": 61000, "runAsGroup": 61000},
    }
    debug = {"name": "debug", "image": "x", "securityContext": {"runAsUser": 10099}}
    init = {"name": "init", "image": "x", "securityContext": {"runAsUser": 10099}}
    pod["spec"]["ephemeralContainers"] = [sensor, debug]
    pod["spec"]["initContainers"] = [init]  # an init container that is not restartable ended
    pod["status"]["ephemeralContainerStatuses"] = [
        {"name": sensor["name"], "state": {"running": {}}},
        {"name": "debug", "state": _terminated(0)},
    ]
    spy = StopperSpy(pod)
    assert _suspend(spy) == suspend.SUSPEND_STOPPED
    ((_, add),) = spy.added()
    assert add["path"] == "/spec/ephemeralContainers/-"
    assert add["value"]["name"] == NAME


@pytest.mark.parametrize(
    "context",
    [
        {"runAsUser": 10099},  # a debug container that took the sensor's name
        {"runAsUser": 61000, "runAsGroup": 10099},
        {},  # no uid of its own: the pod's, the agent's... or not; it is not the sensor's
    ],
)
def test_a_container_named_like_the_sensor_with_another_identity_counts(
    context: dict[str, int],
) -> None:
    """Lb8 security m3: the name ``br-sensor-*`` can be copied by anyone who may add a debug
    container; only the sensor's identity, uid and gid 61000 (which the stopper leaves out too),
    leaves a container out of precondition 7."""
    pod = _pod()
    pod["spec"]["securityContext"] = {"runAsUser": 10010, "runAsGroup": 10010}
    impostor = {
        "name": f"br-sensor-{SESSION}",
        "image": "bladerunner-pod-sensor@sha256:" + "c" * 64,
        "securityContext": context,
    }
    if not context:
        impostor["securityContext"] = {}
        pod["spec"]["securityContext"] = {"runAsUser": 10010, "runAsGroup": 10010}
        pod["spec"]["containers"][0]["securityContext"] = {"runAsUser": 10011, "runAsGroup": 10011}
    pod["spec"]["ephemeralContainers"] = [impostor]
    pod["status"]["ephemeralContainerStatuses"] = [
        {"name": impostor["name"], "state": {"running": {}}}
    ]
    spy = StopperSpy(pod)
    assert _suspend(spy) == suspend.SUSPEND_NOT_ACHIEVABLE_OTHER_UID
    _not_written(spy)


@pytest.mark.parametrize("phase", ["Failed", "Succeeded"])
def test_an_ended_target_is_not_applicable(phase: str) -> None:
    """ADR-016, first amendment: an evicted target keeps its object and uid in ``Failed``; its
    suspension is not applicable."""
    pod = _pod()
    pod["status"]["phase"] = phase
    spy = StopperSpy(pod)
    assert _suspend(spy) == suspend.SUSPEND_NOT_APPLICABLE
    _not_written(spy)


def test_a_target_that_is_not_running_yet_is_not_achievable() -> None:
    pod = _pod()
    pod["status"]["phase"] = "Pending"
    spy = StopperSpy(pod)
    assert _suspend(spy) == suspend.SUSPEND_NOT_ACHIEVABLE_NOT_RUNNING
    _not_written(spy)


def test_a_pod_that_is_gone_is_not_applicable() -> None:
    spy = StopperSpy(_pod())
    del spy.objects[POD_PATH]
    assert _suspend(spy) == suspend.SUSPEND_NOT_APPLICABLE
    _not_written(spy)


def test_a_recreated_pod_is_a_refusal_of_the_scope() -> None:
    pod = _pod()
    pod["metadata"]["uid"] = "9999-other"
    spy = StopperSpy(pod)
    with pytest.raises(ActionRefused):
        _suspend(spy)
    _not_written(spy)


def test_a_pod_without_containers_is_not_achievable() -> None:
    spy = StopperSpy(_pod(containers=[]))
    assert _suspend(spy) == suspend.SUSPEND_NOT_ACHIEVABLE_NO_TARGET
    _not_written(spy)


# --- attempts --------------------------------------------------------------------------------


def _earlier(*names_states: tuple[str, dict[str, Any]]) -> dict[str, Any]:
    pod = _pod()
    pod["spec"]["ephemeralContainers"] = [
        {"name": name, "image": IMAGE, "securityContext": {"runAsUser": 10010}}
        for name, _ in names_states
    ]
    pod["status"]["ephemeralContainerStatuses"] = [
        {"name": name, "state": state} for name, state in names_states if state
    ]
    return pod


def test_the_attempt_number_follows_the_sessions_earlier_stoppers() -> None:
    other = "hs-fedcba9876543210"
    pod = _earlier(
        (f"br-stop-{SESSION}-1", _terminated(6)),
        (f"br-cont-{SESSION}-1", _terminated(0)),
        (f"br-stop-{other}-2", _terminated(0)),
    )
    spy = StopperSpy(pod)
    assert _suspend(spy) == suspend.SUSPEND_STOPPED
    ((_, add),) = spy.added()
    assert add["value"]["name"] == f"br-stop-{SESSION}-2"


def test_the_attempts_are_bounded() -> None:
    """Each ephemeral container stays in the pod's spec for good: ``MAX_ATTEMPTS`` per session."""
    pod = _earlier(
        *((f"br-stop-{SESSION}-{n}", _terminated(6)) for n in range(1, suspend.MAX_ATTEMPTS + 1))
    )
    spy = StopperSpy(pod)
    assert _suspend(spy) == suspend.SUSPEND_NOT_ACHIEVABLE_ATTEMPTS_SPENT
    _not_written(spy)


@pytest.mark.parametrize("state", [{"running": {}}, {"waiting": {"reason": "x"}}, {}])
@pytest.mark.parametrize("kind", ["stop", "cont"])
def test_one_stopper_at_a_time(state: dict[str, Any], kind: str) -> None:
    """A stop or resume container of the session that has not ended (running, waiting, or no
    status yet) leaves nothing attached."""
    spy = StopperSpy(_earlier((f"br-{kind}-{SESSION}-1", state)))
    assert _suspend(spy) == suspend.SUSPEND_STOPPER_LIVE
    _not_written(spy)


# --- the result ------------------------------------------------------------------------------

EXITS = [*range(12), 1, 137, 143, 255, -1]


def test_every_exit_code_of_the_stopper_maps_to_one_fixed_class() -> None:
    """The total map of the stopper's codes 0-11 (``podstopper.stopper``) and of anything else."""
    classes = (
        suspend.STOPPED,
        suspend.NOT_ACHIEVABLE,
        suspend.UNVERIFIED,
        suspend.FAILED,
        suspend.NOT_APPLICABLE,
    )
    for left in classes:
        for right in classes:
            assert left is right or not left & right
    for shared in (True, False):
        for code in EXITS:
            outcome = suspend.stop_outcome(code, shared=shared)
            assert sum(outcome in group for group in classes) == 1, (code, outcome)
            if outcome in suspend.STOPPED:
                assert code == stopper.EXIT_OK or (code == stopper.EXIT_PID1 and shared)
    expected = {
        stopper.EXIT_OK: suspend.SUSPEND_STOPPED,
        stopper.EXIT_USAGE: suspend.SUSPEND_STOPPER_USAGE,
        stopper.EXIT_REFUSED: suspend.SUSPEND_STOPPER_REFUSED,
        stopper.EXIT_NO_EVIDENCE: suspend.SUSPEND_NOT_HELD_NO_EVIDENCE,
        stopper.EXIT_INTERNAL: suspend.SUSPEND_STOPPER_INTERNAL_ERROR,
        stopper.EXIT_NOT_ALL: suspend.SUSPEND_NOT_HELD_FORK_RACE,
        stopper.EXIT_PID1: suspend.SUSPEND_STOPPED_PID1_PAUSE,
        stopper.EXIT_OTHER_UID: suspend.SUSPEND_NOT_ACHIEVABLE_OTHER_UID,
        stopper.EXIT_ARMED: suspend.SUSPEND_NOT_HELD_WAKE_ARMED,
        stopper.EXIT_STALE: suspend.SUSPEND_STOPPER_STALE,
        stopper.EXIT_PTRACE_SCOPE: suspend.SUSPEND_NOT_ACHIEVABLE_PTRACE_SCOPE,
        1: suspend.SUSPEND_STOPPER_EXIT_UNKNOWN,
        137: suspend.SUSPEND_STOPPER_KILLED,
        143: suspend.SUSPEND_STOPPER_EXIT_UNKNOWN,
        -1: suspend.SUSPEND_STOPPER_EXIT_UNKNOWN,
    }
    for code, outcome in expected.items():
        assert suspend.stop_outcome(code, shared=True) == outcome, code
    assert suspend.SUSPEND_NOT_HELD_FORK_RACE == "suspend_not_held_fork_race"
    for code in (stopper.EXIT_NO_EVIDENCE, stopper.EXIT_NOT_ALL):  # alike: never stopped
        assert suspend.stop_outcome(code, shared=True) in suspend.UNVERIFIED


def test_exit_7_is_not_achievable_without_a_shared_namespace_and_never_unverified() -> None:
    """With a shared namespace PID 1 is the pause process, which ``kill(-1)`` never reaches
    (measured, Lb7); without it PID 1 is the agent: not achievable, never "unverified"."""
    assert suspend.stop_outcome(stopper.EXIT_PID1, shared=True) in suspend.STOPPED
    unshared = suspend.stop_outcome(stopper.EXIT_PID1, shared=False)
    assert unshared == suspend.SUSPEND_NOT_ACHIEVABLE_PID1
    assert unshared in suspend.NOT_ACHIEVABLE and unshared not in suspend.UNVERIFIED


@pytest.mark.parametrize("code", EXITS)
def test_the_verb_answers_the_mapped_exit_code_of_its_own_container(code: int) -> None:
    states = [{}, {"waiting": {"reason": "ContainerCreating"}}, {"running": {}}]
    spy = StopperSpy(_pod(), [*states, _terminated(None if code == -1 else code)])
    clock = Clock()
    assert _suspend(spy, clock) == suspend.stop_outcome(code, shared=True)
    assert clock.pauses and all(p == suspend.STOPPER_POLL_S for p in clock.pauses)


def test_another_containers_exit_code_is_never_read() -> None:
    pod = _earlier((f"br-stop-{SESSION}-1", _terminated(0)))
    spy = StopperSpy(pod, [{"running": {}}])
    assert _suspend(spy) == suspend.SUSPEND_STOPPER_TIMEOUT


def test_a_stopper_that_does_not_end_in_time_is_never_stopped() -> None:
    clock = Clock()
    spy = StopperSpy(_pod(), [{"running": {}}])
    assert _suspend(spy, clock) == suspend.SUSPEND_STOPPER_TIMEOUT
    assert suspend.STOPPER_WAIT_S <= sum(clock.pauses) <= suspend.STOPPER_WAIT_S + 1


@pytest.mark.parametrize("state", [{}, {"waiting": {"reason": "ErrImageNeverPull"}}])
def test_a_stopper_that_never_starts_is_never_stopped(state: dict[str, Any]) -> None:
    clock = Clock()
    spy = StopperSpy(_pod(), [state])
    assert _suspend(spy, clock) == suspend.SUSPEND_STOPPER_NOT_STARTED
    assert sum(clock.pauses) <= suspend.STOPPER_WAIT_S + 1


def test_the_wait_is_bounded_by_a_named_constant_inside_the_action_deadline() -> None:
    """The stopper's own bound is two windows of ``DEADLINE_S`` (the passes, then the check of
    armed wakes) plus the start of its interpreter; the actuator's wait covers that, and stays
    inside the action's deadline (ADR-016 item 11)."""
    assert 2 * stopper.DEADLINE_S < suspend.STOPPER_WAIT_S
    assert stopper.MAX_AGE_S < suspend.STOPPER_WAIT_S  # no stopper signals once it is given up
    assert 0 < suspend.STOPPER_POLL_S <= 1


def test_the_suspend_action_has_its_own_deadline_over_the_stoppers_wait() -> None:
    """Lb8 review I2: the action runs the pins, the label, the isolation and its verification
    (each within the ordinary ``ACTION_DEADLINE_S``) and then the stopper's whole wait, which the
    suspect can force by stopping the stopper."""
    assert suspend.STOPPER_WAIT_S + ACTION_DEADLINE_S <= SUSPEND_DEADLINE_S


# --- what the API answers --------------------------------------------------------------------


@pytest.mark.parametrize("error", [Unprocessable(422, "PATCH"), ApiError(403, "PATCH")])
def test_a_refused_attach_is_a_failure_with_nothing_attached(error: ApiError) -> None:
    spy = StopperSpy(_pod(), attach_error=error)
    assert _suspend(spy) == suspend.SUSPEND_ATTACH_REFUSED
    assert spy.attached is None


def test_an_attach_to_a_pod_gone_since_the_read_is_not_applicable() -> None:
    spy = StopperSpy(_pod(), attach_error=NotFound(404, "PATCH"))
    assert _suspend(spy) == suspend.SUSPEND_NOT_APPLICABLE


@pytest.mark.parametrize("error", [ApiError(500, "PATCH"), KubeError("lost")])
def test_a_lost_attach_answer_is_followed_by_the_pod_status(error: Exception) -> None:
    """The patch may have applied: the pod is read, and only the container's exit code says."""
    spy = StopperSpy(_pod(), [_terminated(0)], attach_error=error, applied_anyway=True)
    assert _suspend(spy) == suspend.SUSPEND_STOPPED
    clock = Clock()
    spy = StopperSpy(_pod(), attach_error=error)
    assert _suspend(spy, clock) == suspend.SUSPEND_STOPPER_NOT_STARTED


def test_a_pod_gone_during_the_wait_is_unverified() -> None:
    spy = StopperSpy(_pod(), after_attach=NotFound(404, "GET"))
    assert _suspend(spy) == suspend.SUSPEND_STOPPER_TARGET_GONE


@pytest.mark.parametrize("error", [ApiError(500, "GET"), KubeError("lost")])
def test_a_pod_unreadable_during_the_wait_is_unverified(error: Exception) -> None:
    spy = StopperSpy(_pod(), after_attach=error)
    assert _suspend(spy) == suspend.SUSPEND_STOPPER_UNCONFIRMED


def test_the_classes_of_the_verbs_own_codes() -> None:
    assert suspend.SUSPEND_ATTACH_REFUSED in suspend.FAILED
    assert suspend.SUSPEND_NOT_APPLICABLE in suspend.NOT_APPLICABLE
    for code in (
        suspend.SUSPEND_STOPPER_TIMEOUT,
        suspend.SUSPEND_STOPPER_NOT_STARTED,
        suspend.SUSPEND_STOPPER_TARGET_GONE,
        suspend.SUSPEND_STOPPER_UNCONFIRMED,
        suspend.SUSPEND_STOPPER_LIVE,
        suspend.SUSPEND_STOPPER_STALE,
    ):
        assert code in suspend.UNVERIFIED, code
    for code in (
        suspend.SUSPEND_NOT_ACHIEVABLE_PID1,
        suspend.SUSPEND_NOT_ACHIEVABLE_LIVENESS_PROBE,
        suspend.SUSPEND_NOT_ACHIEVABLE_EXEC_PROBE,
        suspend.SUSPEND_NOT_ACHIEVABLE_UID_UNKNOWN,
        suspend.SUSPEND_NOT_ACHIEVABLE_UID_PROTECTED,
        suspend.SUSPEND_NOT_ACHIEVABLE_OTHER_UID,
        suspend.SUSPEND_NOT_ACHIEVABLE_PTRACE_SCOPE,
        suspend.SUSPEND_NOT_ACHIEVABLE_ATTEMPTS_SPENT,
        suspend.SUSPEND_NOT_ACHIEVABLE_NOT_RUNNING,
        suspend.SUSPEND_NOT_ACHIEVABLE_NO_TARGET,
    ):
        assert code in suspend.NOT_ACHIEVABLE and code.startswith("suspend_not_achievable_")


# --- ScopedCluster.attach_stopper -------------------------------------------------------------


def _container(name: str) -> dict[str, Any]:
    return {**suspend.stopper_container(
        session_id=SESSION, action=suspend.STOP, attempt=1, image=IMAGE,
        target_container="agent", uid=10010, gid=10010,
    ), "name": name}  # fmt: skip


@pytest.mark.parametrize(
    "name",
    [
        "br-stop-hs-fedcba9876543210-1",
        f"br-sensor-{SESSION}",
        f"br-stop-{SESSION}",
        "debug",
        f"br-stop-{SESSION}-1-x",
        f"br-stop-{SESSION}-0",
        f"br-stop-{SESSION}-4",
        f"br-cont-{SESSION}-10",
    ],
)
def test_scoped_cluster_attaches_only_a_stopper_of_its_own_session(name: str) -> None:
    spy = StopperSpy(_pod())
    with pytest.raises(ActionRefused):
        _cluster(spy).attach_stopper(_container(name))
    _not_written(spy)


def test_scoped_cluster_tests_the_pod_uid_on_the_ephemeral_containers_patch() -> None:
    spy = StopperSpy(_pod())
    _cluster(spy).attach_stopper(_container(NAME))
    ((method, path, (test, add)),) = spy.calls
    assert (method, path) == ("PATCH", EPHEMERAL_PATH)
    assert test == {"op": "test", "path": "/metadata/uid", "value": UID}
    assert add == {"op": "add", "path": "/spec/ephemeralContainers", "value": [_container(NAME)]}


def test_suspend_never_reads_more_than_its_pod() -> None:
    spy = StopperSpy(_pod())
    _suspend(spy)
    paths = {path for method, path, _ in spy.trace if method == "GET"}
    assert paths == {POD_PATH}


def test_a_pod_answer_without_metadata_at_the_attach_is_malformed_and_nothing_written() -> None:
    """The scope's check passed on the first read; the read right before the patch answers an
    object that is not shaped as a pod."""

    class Malformed(StopperSpy):
        reads = 0

        def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]:
            self.reads += 1
            if self.reads > 2:
                return {"kind": "Pod"}
            return super().get(path, query)

    spy = Malformed(_pod())
    with pytest.raises(ActionRefused) as raised:
        _suspend(spy)
    assert raised.value.detail == "malformed_answer"
    _not_written(spy)


@pytest.mark.parametrize("error", [ApiError(500, "GET"), KubeError("lost")])
def test_a_pod_unreadable_before_the_attach_is_a_failure_with_nothing_written(
    error: Exception,
) -> None:
    spy = StopperSpy(_pod())
    spy.objects[POD_PATH] = error
    assert _suspend(spy) == suspend.SUSPEND_FAILED
    assert suspend.SUSPEND_FAILED in suspend.FAILED
    _not_written(spy)


# --- what a resume can count (Lb8 security I1) ------------------------------------------------


def _with_stoppers(*names_states: tuple[str, dict[str, Any]]) -> dict[str, Any]:
    return _earlier(*names_states)


@pytest.mark.parametrize(
    "state", [{"running": {}}, {"waiting": {"reason": "ErrImageNeverPull"}}, None]
)
@pytest.mark.parametrize("session", [SESSION, "hs-fedcba9876543210"])
def test_a_resume_with_a_stopper_still_live_is_not_counted_by_its_exit_0(
    state: dict[str, Any] | None, session: str
) -> None:
    """A stopper the suspect stopped stays in the pod; the resume's ``SIGCONT`` wakes it too. Its
    exit 0 alone is not a resume while any ``br-stop-*`` of the pod has not ended."""
    pod = _with_stoppers((f"br-stop-{session}-1", state or {}))
    if state is None:  # no status yet
        pod["status"]["ephemeralContainerStatuses"] = []
    assert suspend.resume_outcome(0, pod) == suspend.RESUME_STOPPER_LIVE


def test_a_resume_that_exits_0_with_every_stopper_ended_is_resume_unverified() -> None:
    """ADR-016 item 9: with no sensor to see it, ``SIGCONT`` counts by its exit code 0."""
    pod = _with_stoppers(
        (f"br-stop-{SESSION}-1", _terminated(7)), (f"br-cont-{SESSION}-1", _terminated(0))
    )
    assert suspend.resume_outcome(0, pod) == suspend.RESUME_UNVERIFIED
    assert suspend.resume_outcome(0, _pod()) == suspend.RESUME_UNVERIFIED


@pytest.mark.parametrize(
    "result", [*range(1, 11), 137, -1, suspend.SUSPEND_STOPPER_TIMEOUT, suspend.SUSPEND_FAILED]
)
def test_a_resume_that_did_not_exit_0_is_not_done(result: int | str) -> None:
    assert suspend.resume_outcome(result, _pod()) == suspend.RESUME_NOT_DONE


def test_the_resume_codes_are_distinct_and_never_a_suspend_code() -> None:
    codes = {suspend.RESUME_UNVERIFIED, suspend.RESUME_STOPPER_LIVE, suspend.RESUME_NOT_DONE}
    assert len(codes) == 3
    assert all(code.startswith("resume_") for code in codes)
    assert suspend.RESUME_UNVERIFIED == "resume_unverified"
