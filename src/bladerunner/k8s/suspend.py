# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``suspend_sigstop``, the suspension of rung 1 (ADR-013 item 3, ADR-016 item 6 and its second
amendment).

The verb reads the target pod through ``ScopedCluster`` (the order's scope, by name and uid) and
adds one ephemeral container, the stopper ``br-stop-<session>-<n>`` (``podstopper.stopper``), with
one JSON patch of ``pods/ephemeralcontainers`` that ``ScopedCluster.attach_stopper`` starts with a
test of the pod's uid. The container is exactly what ``bladerunner-stopper-attach`` admits
(``deploy/k8s/bladerunner-system/vap-stopper-attach.yaml``): the stopper image by digest with
``imagePullPolicy: Never``, the image's own entrypoint with the argument ``stop`` (``cont`` for
``br-cont-<session>-<n>``, which resumes), ``targetContainerName`` the pod's first container, no
environment, mount or terminal, the uid and gid of that container (its own or the pod's), never
0 or 61000, non-root, restricted.

**Before anything is attached** (in this order, each a ``suspend_not_achievable_<reason>`` with
nothing written):

1. the deployment declares ``kernel.yama.ptrace_scope >= 1`` on its nodes (``ptrace_scope``: in
   M1 a setting of the deployment, not something the actuator can read; no read is made). The
   stopper reads the node's own from inside the pod and, under 1 or unreadable, signals nothing
   (exit 11, ``suspend_not_achievable_ptrace_scope`` as well: Lb9 security m1);
2. the pod is ``Running`` (an ended one, ``Failed`` or ``Succeeded``, or one the API no longer
   has, is ``suspend_not_applicable``: ADR-016, first amendment);
3. ``shareProcessNamespace: true``: otherwise the stopper joins the agent's own namespace, where
   the agent is PID 1 and ignores a ``SIGSTOP`` sent from inside (``pid1``);
4. no liveness probe of any kind on any container, init containers included: a kubelet restart
   undoes the suspension (``liveness_probe``);
5. no exec probe of any kind (readiness, startup): it starts a process at every period
   (``exec_probe``);
6. the target container (the first) exists (``no_target``) and its uid and gid are declared
   integers (``uid_unknown``) that are neither 0 nor 61000, the pod sensor's (``uid_protected``);
7. no other container of another uid that has not ended: containers, restartable init
   containers and ephemeral containers (a ``kubectl debug``) alike; the pod sensor's own
   ``br-sensor-*`` is left out only when it runs as the sensor's uid and gid, 61000, which the
   stopper leaves out too: its name alone can be copied by anyone who may add a debug container
   (``other_uid``);
8. fewer than ``MAX_ATTEMPTS`` earlier stoppers of the session (``attempts_spent``): an
   ephemeral container stays in the pod's spec for good, and each draws on the pod's memory
   while it runs.

One more check comes before the attach and is **not** a ``not_achievable``: a stopper or resume
container of the session that has not ended (running, waiting, or no status yet) answers
``suspend_stopper_live``, which is ``UNVERIFIED``. One live at a time; and that earlier stopper
may be one the suspect stopped, whose processes may or may not be stopped: nothing can be said
of them, so the answer is unverified, never "not achievable" (which says nothing was signalled).

**The result** is the stopper's exit code in the pod's status, never its log (the contain Role
has no ``pods/log``). The verb reads the pod every ``STOPPER_POLL_S`` for at most
``STOPPER_WAIT_S`` on its own clock (ADR-016, second amendment: a container the suspect stopped
never ends); each read also passes ``ScopedCluster``'s check of the action's deadline. The map
(``stop_outcome``) is total: 0 is stopped; 7 is stopped only in a pod that shares its process
namespace, where PID 1 is the pause process (measured with the pod's ``runAsUser``: the stopper
cannot vouch for it, the kernel never delivers ``kill(-1)`` to it), and otherwise not achievable,
never unverified; 8 (live processes of another uid) is not achievable; 4, 6 and 9 are not held
(the suspect chooses between 4 and 6, so they are treated alike); 2, 3 and 5 are the stopper's
own refusals; 10 is a stopper that got too old to signal (``suspend_stopper_stale``); 137 is a
kill from outside (the pod's memory limit); any other code, a container
that has not ended within the wait, one that never started, a pod gone or unreadable during the
wait: each its own code, none of them stopped. The codes fall in ``STOPPED``, ``NOT_ACHIEVABLE``,
``UNVERIFIED``, ``FAILED`` (the attach was refused, or the pod could not be read first: nothing
was added) and ``NOT_APPLICABLE``.

"Stopped" is what the stopper saw when it ended, not that it lasts: a stopped process can have the
kernel wake it later. Held needs the sensor's count and counters (ADR-016 item 7, second
amendment), which ``verify_containment`` reads; and inside the action ``suspend`` this verb runs
after the pins, the label and the isolation (ADR-016 item 5), which it does not do itself. A patch whose answer was lost may have
applied, so the pod's status is read for that container anyway.

**What the API answers is a code**, never an exception; a refusal of ``ScopedCluster`` itself (a
pod of another uid, a scope that does not match) and the action's deadline still raise. The
resume ``br-cont-<session>-<n>`` is built here (``stopper_container``) and admitted by the policy;
the verb that sends it is the release's (``release_containment``, ADR-016 item 9), which reuses
``run_stopper`` and reads its result with ``resume_outcome``: an exit 0 counts
(``resume_unverified``) only when no ``br-stop-*`` of the pod is left that has not ended. A
stopper the suspect stopped stays in the pod and the resume's ``SIGCONT`` wakes it too; it then
refuses to signal (exit 10), but until it has ended the resume is ``resume_stopper_live``, which
the release records as not done.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final

from bladerunner.k8s.client import ApiError, KubeError, NotFound
from bladerunner.k8s.contain import ObjectGone, ScopedCluster

STOP: Final = "stop"
CONT: Final = "cont"
ACTIONS: Final = (STOP, CONT)
MAX_ATTEMPTS: Final = 3  # stoppers (and, apart, resumes) per session: names br-<kind>-<sid>-1..3
STOPPER_WAIT_S: Final = 15.0  # the stopper's two 5 s windows, its start, and margin (item 11)
STOPPER_POLL_S: Final = 0.25
SENSOR_ID: Final = 61000
PROTECTED_IDS: Final = frozenset({0, SENSOR_ID})
SENSOR_PREFIX: Final = "br-sensor-"
STOP_PREFIX: Final = "br-stop-"
ENDED_PHASES: Final = frozenset({"Failed", "Succeeded"})

# The stopper's exit codes (podstopper.stopper, which this package does not import: the image
# copies that file alone).
EXIT_OK: Final = 0
EXIT_USAGE: Final = 2
EXIT_REFUSED: Final = 3
EXIT_NO_EVIDENCE: Final = 4
EXIT_INTERNAL: Final = 5
EXIT_NOT_ALL: Final = 6
EXIT_PID1: Final = 7
EXIT_OTHER_UID: Final = 8
EXIT_ARMED: Final = 9
EXIT_STALE: Final = 10
EXIT_PTRACE_SCOPE: Final = 11  # the node's ptrace_scope under 1 or unknown: nothing signalled
EXIT_KILLED: Final = 137

SUSPEND_STOPPED: Final = "suspend_stopped"
SUSPEND_STOPPED_PID1_PAUSE: Final = "suspend_stopped_pid1_pause"
SUSPEND_NOT_ACHIEVABLE_PID1: Final = "suspend_not_achievable_pid1"
SUSPEND_NOT_ACHIEVABLE_LIVENESS_PROBE: Final = "suspend_not_achievable_liveness_probe"
SUSPEND_NOT_ACHIEVABLE_EXEC_PROBE: Final = "suspend_not_achievable_exec_probe"
SUSPEND_NOT_ACHIEVABLE_UID_UNKNOWN: Final = "suspend_not_achievable_uid_unknown"
SUSPEND_NOT_ACHIEVABLE_UID_PROTECTED: Final = "suspend_not_achievable_uid_protected"
SUSPEND_NOT_ACHIEVABLE_OTHER_UID: Final = "suspend_not_achievable_other_uid"
SUSPEND_NOT_ACHIEVABLE_PTRACE_SCOPE: Final = "suspend_not_achievable_ptrace_scope"
SUSPEND_NOT_ACHIEVABLE_ATTEMPTS_SPENT: Final = "suspend_not_achievable_attempts_spent"
SUSPEND_NOT_ACHIEVABLE_NOT_RUNNING: Final = "suspend_not_achievable_not_running"
SUSPEND_NOT_ACHIEVABLE_NO_TARGET: Final = "suspend_not_achievable_no_target"
SUSPEND_NOT_HELD_NO_EVIDENCE: Final = "suspend_not_held_no_evidence"
SUSPEND_NOT_HELD_FORK_RACE: Final = "suspend_not_held_fork_race"
SUSPEND_NOT_HELD_WAKE_ARMED: Final = "suspend_not_held_wake_armed"
SUSPEND_STOPPER_USAGE: Final = "suspend_stopper_usage"
SUSPEND_STOPPER_REFUSED: Final = "suspend_stopper_refused"
SUSPEND_STOPPER_INTERNAL_ERROR: Final = "suspend_stopper_internal_error"
SUSPEND_STOPPER_KILLED: Final = "suspend_stopper_killed"
SUSPEND_STOPPER_EXIT_UNKNOWN: Final = "suspend_stopper_exit_unknown"
SUSPEND_STOPPER_TIMEOUT: Final = "suspend_stopper_timeout"
SUSPEND_STOPPER_NOT_STARTED: Final = "suspend_stopper_not_started"
SUSPEND_STOPPER_TARGET_GONE: Final = "suspend_stopper_target_gone"
SUSPEND_STOPPER_UNCONFIRMED: Final = "suspend_stopper_unconfirmed"
SUSPEND_STOPPER_LIVE: Final = "suspend_stopper_live"
SUSPEND_STOPPER_STALE: Final = "suspend_stopper_stale"
SUSPEND_ATTACH_REFUSED: Final = "suspend_attach_refused"
SUSPEND_FAILED: Final = "suspend_failed"  # the pod could not be read: nothing was attached
SUSPEND_NOT_APPLICABLE: Final = "suspend_not_applicable"

STOPPED: Final = frozenset({SUSPEND_STOPPED, SUSPEND_STOPPED_PID1_PAUSE})
NOT_ACHIEVABLE: Final = frozenset(
    {
        SUSPEND_NOT_ACHIEVABLE_PID1,
        SUSPEND_NOT_ACHIEVABLE_LIVENESS_PROBE,
        SUSPEND_NOT_ACHIEVABLE_EXEC_PROBE,
        SUSPEND_NOT_ACHIEVABLE_UID_UNKNOWN,
        SUSPEND_NOT_ACHIEVABLE_UID_PROTECTED,
        SUSPEND_NOT_ACHIEVABLE_OTHER_UID,
        SUSPEND_NOT_ACHIEVABLE_PTRACE_SCOPE,
        SUSPEND_NOT_ACHIEVABLE_ATTEMPTS_SPENT,
        SUSPEND_NOT_ACHIEVABLE_NOT_RUNNING,
        SUSPEND_NOT_ACHIEVABLE_NO_TARGET,
    }
)
UNVERIFIED: Final = frozenset(
    {
        SUSPEND_NOT_HELD_NO_EVIDENCE,
        SUSPEND_NOT_HELD_FORK_RACE,
        SUSPEND_NOT_HELD_WAKE_ARMED,
        SUSPEND_STOPPER_USAGE,
        SUSPEND_STOPPER_REFUSED,
        SUSPEND_STOPPER_INTERNAL_ERROR,
        SUSPEND_STOPPER_KILLED,
        SUSPEND_STOPPER_EXIT_UNKNOWN,
        SUSPEND_STOPPER_TIMEOUT,
        SUSPEND_STOPPER_NOT_STARTED,
        SUSPEND_STOPPER_TARGET_GONE,
        SUSPEND_STOPPER_UNCONFIRMED,
        SUSPEND_STOPPER_LIVE,
        SUSPEND_STOPPER_STALE,
    }
)
FAILED: Final = frozenset({SUSPEND_ATTACH_REFUSED, SUSPEND_FAILED})
NOT_APPLICABLE: Final = frozenset({SUSPEND_NOT_APPLICABLE})

_STOP_CODES: Final = {
    EXIT_OK: SUSPEND_STOPPED,
    EXIT_USAGE: SUSPEND_STOPPER_USAGE,
    EXIT_REFUSED: SUSPEND_STOPPER_REFUSED,
    EXIT_NO_EVIDENCE: SUSPEND_NOT_HELD_NO_EVIDENCE,
    EXIT_INTERNAL: SUSPEND_STOPPER_INTERNAL_ERROR,
    EXIT_NOT_ALL: SUSPEND_NOT_HELD_FORK_RACE,
    EXIT_OTHER_UID: SUSPEND_NOT_ACHIEVABLE_OTHER_UID,
    EXIT_ARMED: SUSPEND_NOT_HELD_WAKE_ARMED,
    EXIT_STALE: SUSPEND_STOPPER_STALE,
    EXIT_PTRACE_SCOPE: SUSPEND_NOT_ACHIEVABLE_PTRACE_SCOPE,
    EXIT_KILLED: SUSPEND_STOPPER_KILLED,
}

RESUME_UNVERIFIED: Final = "resume_unverified"  # exit 0, every stopper ended (ADR-016 item 9)
RESUME_STOPPER_LIVE: Final = "resume_stopper_live"  # exit 0, but a stopper has not ended
RESUME_NOT_DONE: Final = "resume_not_done"  # any other result

_SESSION_ID: Final = re.compile(r"^hs-[0-9a-f]{16}$")
_LABEL: Final = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_STOPPER_IMAGE: Final = re.compile(r"^bladerunner-pod-stopper@sha256:[0-9a-f]{64}$")
_PROBES: Final = ("livenessProbe", "readinessProbe", "startupProbe")


class NotAchievable(Exception):
    """A precondition failed before anything was written: ``code`` is the answer."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def stopper_name(session_id: str, action: str, attempt: int) -> str:
    """``br-stop-<session>-<n>`` or ``br-cont-<session>-<n>``, or ``ValueError``."""
    if (
        type(session_id) is not str
        or not _SESSION_ID.fullmatch(session_id)
        or action not in ACTIONS
        or type(attempt) is not int
        or not 1 <= attempt <= MAX_ATTEMPTS
    ):
        raise ValueError("bad parts for a stopper name")
    return f"br-{action}-{session_id}-{attempt}"


def stopper_container(
    *,
    session_id: str,
    action: str,
    attempt: int,
    image: str,
    target_container: str,
    uid: int,
    gid: int,
) -> dict[str, Any]:
    """The stopper's ephemeral container (see the module), or ``ValueError`` for a bad part."""
    name = stopper_name(session_id, action, attempt)
    if (
        type(image) is not str
        or not _STOPPER_IMAGE.fullmatch(image)
        or type(target_container) is not str
        or not _LABEL.fullmatch(target_container)
        or type(uid) is not int
        or type(gid) is not int
        or uid <= 0
        or gid <= 0
        or uid in PROTECTED_IDS
        or gid in PROTECTED_IDS
    ):
        raise ValueError("bad parts for a stopper container")
    return {
        "name": name,
        "image": image,
        "imagePullPolicy": "Never",
        "args": [action],
        "targetContainerName": target_container,
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": uid,
            "runAsGroup": gid,
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
            "seccompProfile": {"type": "RuntimeDefault"},
        },
    }


def stop_outcome(exit_code: int, *, shared: bool) -> str:
    """The code of a ``stop`` container that ended with ``exit_code`` (-1 when the status gives
    none), in a pod whose spec does or does not share its process namespace. Total; see the
    module."""
    if exit_code == EXIT_PID1:
        return SUSPEND_STOPPED_PID1_PAUSE if shared is True else SUSPEND_NOT_ACHIEVABLE_PID1
    return _STOP_CODES.get(exit_code, SUSPEND_STOPPER_EXIT_UNKNOWN)


def resume_outcome(result: int | str, pod: Mapping[str, Any]) -> str:
    """What a resume container's ``result`` (``run_stopper``) counts for, with ``pod`` as read
    after it: ``resume_unverified`` for an exit 0 when no ``br-stop-*`` of the pod is left that has
    not ended (running, waiting, or no status yet), ``resume_stopper_live`` for an exit 0 while
    one is, and ``resume_not_done`` for anything else."""
    if type(result) is not int or result != EXIT_OK:
        return RESUME_NOT_DONE
    states = _states(pod)
    names = [c.get("name") for c in _list(_dict(pod.get("spec")).get("ephemeralContainers"))]
    if any(
        type(n) is str and n.startswith(STOP_PREFIX) and not _ended(states.get(n, {}))
        for n in names
    ):
        return RESUME_STOPPER_LIVE
    return RESUME_UNVERIFIED


# --- reading the pod -------------------------------------------------------------------------


def _dict(value: object) -> dict[str, Any]:
    return value if type(value) is dict else {}


def _list(value: object) -> list[dict[str, Any]]:
    return [item for item in value if type(item) is dict] if type(value) is list else []


def _states(pod: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """The state of each ephemeral container the pod's status names."""
    found = _dict(pod.get("status")).get("ephemeralContainerStatuses")
    return {
        item["name"]: _dict(item.get("state"))
        for item in _list(found)
        if type(item.get("name")) is str
    }


def _ended(state: Mapping[str, Any]) -> bool:
    return "terminated" in state


def _identity(container: Mapping[str, Any], pod_context: Mapping[str, Any]) -> tuple[Any, Any]:
    own = _dict(container.get("securityContext"))

    def value(key: str) -> Any:
        return own[key] if key in own else pod_context.get(key)

    return value("runAsUser"), value("runAsGroup")


def _sensor(container: Mapping[str, Any], pod_context: Mapping[str, Any]) -> bool:
    """The pod sensor: its name, and the sensor's uid and gid, which the stopper leaves out."""
    name = container.get("name")
    identity = _identity(container, pod_context)
    return type(name) is str and name.startswith(SENSOR_PREFIX) and identity == (SENSOR_ID,) * 2


# --- what the release reads (``k8s.release``) -------------------------------------------------


def has_ended(state: Mapping[str, Any]) -> bool:
    """Whether a container with that state ended; one with no status yet did not."""
    return _ended(state)


def signalled_nothing(state: Mapping[str, Any]) -> bool:
    """Whether a stopper that ended says that it was too old to signal (exit 10)."""
    return _dict(state.get("terminated")).get("exitCode") == EXIT_STALE


def ephemeral_states(pod: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """The state of each ephemeral container the pod's spec names, ``{}`` with no status yet."""
    states = _states(pod)
    named = _list(_dict(pod.get("spec")).get("ephemeralContainers"))
    return {c["name"]: states.get(c["name"], {}) for c in named if type(c.get("name")) is str}


def resume_target(pod: Mapping[str, Any]) -> tuple[str, int, int] | None:
    """The container a ``cont`` joins, with the uid and gid it runs as (the agent's, as the
    ``stop``), or None if the pod gives none a stopper may run as."""
    spec = _dict(pod.get("spec"))
    containers = _list(spec.get("containers"))
    name = containers[0].get("name") if containers else None
    if type(name) is not str or not _LABEL.fullmatch(name):
        return None
    uid, gid = _identity(containers[0], _dict(spec.get("securityContext")))
    if any(type(i) is not int or i <= 0 or i in PROTECTED_IDS for i in (uid, gid)):
        return None
    return name, uid, gid


@dataclass(frozen=True)
class _Target:
    container: str
    uid: int
    gid: int
    shared: bool
    attempt: int


def _check(pod: Mapping[str, Any], session_id: str) -> _Target:
    """Preconditions 2 to 8 of the module on the pod as read, or ``NotAchievable``."""
    phase = _dict(pod.get("status")).get("phase")
    if phase in ENDED_PHASES:
        raise NotAchievable(SUSPEND_NOT_APPLICABLE)
    if phase != "Running":
        raise NotAchievable(SUSPEND_NOT_ACHIEVABLE_NOT_RUNNING)
    spec = _dict(pod.get("spec"))
    if spec.get("shareProcessNamespace") is not True:
        raise NotAchievable(SUSPEND_NOT_ACHIEVABLE_PID1)
    containers = _list(spec.get("containers"))
    inits = _list(spec.get("initContainers"))
    probed = containers + inits
    if any(c.get("livenessProbe") is not None for c in probed):
        raise NotAchievable(SUSPEND_NOT_ACHIEVABLE_LIVENESS_PROBE)
    if any("exec" in _dict(c.get(kind)) for c in probed for kind in _PROBES):
        raise NotAchievable(SUSPEND_NOT_ACHIEVABLE_EXEC_PROBE)
    if not containers or type(containers[0].get("name")) is not str:
        raise NotAchievable(SUSPEND_NOT_ACHIEVABLE_NO_TARGET)
    target = containers[0]
    pod_context = _dict(spec.get("securityContext"))
    uid, gid = _identity(target, pod_context)
    if type(uid) is not int or type(gid) is not int:
        raise NotAchievable(SUSPEND_NOT_ACHIEVABLE_UID_UNKNOWN)
    if uid <= 0 or gid <= 0 or uid in PROTECTED_IDS or gid in PROTECTED_IDS:
        raise NotAchievable(SUSPEND_NOT_ACHIEVABLE_UID_PROTECTED)
    states = _states(pod)
    ephemeral = _list(spec.get("ephemeralContainers"))
    live = containers[1:]
    live += [c for c in inits if c.get("restartPolicy") == "Always"]
    live += [
        c
        for c in ephemeral
        if not _ended(states.get(str(c.get("name")), {})) and not _sensor(c, pod_context)
    ]
    if any(_identity(c, pod_context)[0] != uid for c in live):
        raise NotAchievable(SUSPEND_NOT_ACHIEVABLE_OTHER_UID)
    attempt = _attempt(ephemeral, states, session_id)
    return _Target(target["name"], uid, gid, True, attempt)


def _attempt(
    ephemeral: list[dict[str, Any]], states: dict[str, dict[str, Any]], session_id: str
) -> int:
    """The number of the session's next stopper, or ``NotAchievable``."""
    names = [str(c.get("name")) for c in ephemeral]
    ours = {action: f"br-{action}-{session_id}-" for action in ACTIONS}
    if any(n.startswith(tuple(ours.values())) and not _ended(states.get(n, {})) for n in names):
        raise NotAchievable(SUSPEND_STOPPER_LIVE)
    taken = [
        int(n[len(ours[STOP]) :])
        for n in names
        if n.startswith(ours[STOP]) and n[len(ours[STOP]) :].isdigit()
    ]
    attempt = max(taken, default=0) + 1
    if attempt > MAX_ATTEMPTS:
        raise NotAchievable(SUSPEND_NOT_ACHIEVABLE_ATTEMPTS_SPENT)
    return attempt


# --- the verb --------------------------------------------------------------------------------


def run_stopper(
    cluster: ScopedCluster,
    container: dict[str, Any],
    *,
    wait_s: float = STOPPER_WAIT_S,
    pause: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> int | str:
    """Attach ``container`` (a stopper of the order's session) and wait for it: its exit code
    (-1 when the status gives none), or a fixed code (``FAILED``, ``NOT_APPLICABLE`` or one of
    ``UNVERIFIED``). The release uses it for ``cont``."""
    name = str(container["name"])
    try:
        cluster.attach_stopper(container)
    except ObjectGone:
        return SUSPEND_NOT_APPLICABLE
    except ApiError as exc:
        if 400 <= exc.status < 500 and exc.status != 408:
            return SUSPEND_ATTACH_REFUSED  # the API refused it: nothing was added
    except KubeError:
        pass  # the answer was lost: the patch may have applied, the status says
    deadline = clock() + wait_s
    while True:
        try:
            pod = cluster.read_pod()
        except NotFound:
            return SUSPEND_STOPPER_TARGET_GONE
        except KubeError:
            return SUSPEND_STOPPER_UNCONFIRMED
        state = _states(pod).get(name, {})
        ended = state.get("terminated")
        if ended is not None:
            code = _dict(ended).get("exitCode")
            return code if type(code) is int else -1
        left = deadline - clock()
        if left <= 0:
            return SUSPEND_STOPPER_TIMEOUT if "running" in state else SUSPEND_STOPPER_NOT_STARTED
        pause(min(STOPPER_POLL_S, left))


@dataclass(frozen=True)
class SuspendSettings:
    """What the deployment declares for ``suspend`` (the actuator's configuration): the stopper
    image by digest, the one ``bladerunner-stopper-attach`` admits, and the nodes'
    ``kernel.yama.ptrace_scope`` (0 to 3), which the actuator cannot read (the stopper checks the
    node's own: exit 11); from 1 the stopper's ``PTRACE_SEIZE`` is confined to its own
    descendants (ADR-016, second amendment). A test keeps its image check equal to the
    actuator's config's (``controller.settings``).
    ``ValueError`` for anything else: the actuator does not start without them."""

    stopper_image: str
    ptrace_scope: int

    def __post_init__(self) -> None:
        if type(self.stopper_image) is not str or not _STOPPER_IMAGE.fullmatch(self.stopper_image):
            raise ValueError("stopper_image must be bladerunner-pod-stopper@sha256:<digest>")
        if type(self.ptrace_scope) is not int or not 0 <= self.ptrace_scope <= 3:
            raise ValueError("ptrace_scope must be an integer from 0 to 3")

    @property
    def ptrace_scope_declared(self) -> bool:
        return self.ptrace_scope >= 1


@dataclass(frozen=True)
class SuspendResult:
    """The suspension's ``code``, and whether a stopper may have signalled (``signal_sent``):
    True once a stopper may have been attached or one of an earlier attempt is still alive,
    whatever its exit (an exit 8 has stopped the agent's uid before it saw another); False when
    nothing was attached (a precondition, a refused attach, a pod gone). The release sends
    ``cont`` when it is True (ADR-016 item 9)."""

    code: str
    signal_sent: bool


_NOT_ATTACHED: Final = frozenset({SUSPEND_ATTACH_REFUSED, SUSPEND_NOT_APPLICABLE})


def suspend_sigstop_result(
    cluster: ScopedCluster,
    session_id: str,
    *,
    image: str,
    ptrace_scope_declared: bool,
    wait_s: float = STOPPER_WAIT_S,
    pause: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> SuspendResult:
    """Suspend the order's target pod with a stopper container: its code and whether a signal
    may have been sent. See the module."""
    if ptrace_scope_declared is not True:
        return SuspendResult(SUSPEND_NOT_ACHIEVABLE_PTRACE_SCOPE, False)
    try:
        pod = cluster.read_pod()
    except ObjectGone:
        return SuspendResult(SUSPEND_NOT_APPLICABLE, False)
    except KubeError:
        return SuspendResult(SUSPEND_FAILED, False)
    try:
        target = _check(pod, session_id)
    except NotAchievable as exc:
        return SuspendResult(exc.code, exc.code == SUSPEND_STOPPER_LIVE)
    container = stopper_container(
        session_id=session_id,
        action=STOP,
        attempt=target.attempt,
        image=image,
        target_container=target.container,
        uid=target.uid,
        gid=target.gid,
    )
    result = run_stopper(cluster, container, wait_s=wait_s, pause=pause, clock=clock)
    if isinstance(result, str):
        return SuspendResult(result, result not in _NOT_ATTACHED)
    return SuspendResult(stop_outcome(result, shared=target.shared), True)


def suspend_sigstop(
    cluster: ScopedCluster,
    session_id: str,
    *,
    image: str,
    ptrace_scope_declared: bool,
    wait_s: float = STOPPER_WAIT_S,
    pause: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> str:
    """Suspend the order's target pod with a stopper container; a fixed code. See the module."""
    return suspend_sigstop_result(
        cluster,
        session_id,
        image=image,
        ptrace_scope_declared=ptrace_scope_declared,
        wait_s=wait_s,
        pause=pause,
        clock=clock,
    ).code
