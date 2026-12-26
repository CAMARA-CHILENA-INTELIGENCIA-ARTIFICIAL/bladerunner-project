# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The ephemeral sensor container and the patch that attaches it (TASK-014, ADR-014 5).

The container is exactly what the ``bladerunner-sensor-attach`` admission policy admits
(``deploy/k8s/bladerunner-system/vap-sensor-attach.yaml``): named ``br-sensor-<session>`` at the
session's open and ``br-sensor-<session>-<n>`` for the sensor of its n-th signed extension (``n``
from 1 to ``hunt.session.MAX_EXTENSIONS``, as ``hunt.sensor_names`` names them; the next one is attached only when the one before it
terminated, one sensor per pod, W1), the
sensor image by digest with ``imagePullPolicy: Never``, the image's own entrypoint (no command,
no args, no working folder), no environment, no mount, no terminal, the sensor user 61000:61000,
non-root and restricted. It shares the target container's process namespace
(``targetContainerName``). The sensor learns nothing from the spec: it runs for its fixed
lifetime and the controller knows the session from the container's name.

The patch is a JSON patch on ``pods/ephemeralcontainers`` that starts with a ``test`` on
``/metadata/uid``: a pod deleted and recreated under the same name fails it. A pod that runs any
container as uid or gid 61000 is refused (``REFUSED_SENSOR_UID``): such a workload would share the
sensor's identity, and with it ``/proc/<pid>/environ`` and ptrace (SECURITY.md). An earlier hunt's
sensor (``br-sensor-<session>`` running ``bladerunner-pod-sensor@sha256:...``) is exempt, since an
ephemeral container is never removed; the already-attached check runs first. What the pod declares
is checked first (W2): every container and init container needs a ``runAsUser`` and a
``runAsGroup`` (its own or the pod's) that are not 61000 nor root, ``runAsNonRoot``, and no added
capability nor ``privileged``, and the pod's namespace must enforce the restricted Pod Security
Standard (``pod-security.kubernetes.io/enforce=restricted``, read by ``attach``), or the attach is
refused (``REFUSED_UID_UNSAFE``). An agent sharing the sensor's uid and gid could stop it and
write forged lines to its stdout (SECURITY.md).

A pod in the node's network, PID or IPC namespace is refused too (``REFUSED_HOST_NAMESPACES``):
the node's connections and processes would be read as the agent's. Pod Security checks a pod when
it is created or changed, so one older than its namespace's label can still run that way.

Then **who runs** (D25), as the kubelet reports it in each container status (``user.linux``): an
image's ``/etc/group`` can put the agent's user in group 61000, which no spec shows. A uid, gid or
supplementary group 61000 is ``target_runs_as_sensor_uid``. A container whose identity is not
reported, whole and well formed, is ``target_identity_unknown``, and so is one that has yet to run
or can run again: it would join the sensor later, as nobody knows whom. Only an init or debug
container that ended for good needs none. Only an ephemeral sensor is exempt.

It is who each first process ran as when the pod was read. The spec fixes the uid and the gid, not
the groups: whoever can edit the pod can give a running container another image, whose
``/etc/group`` may add 61000. So ``attach`` looks again after the patch: an image that changed
meanwhile, or a container that does not say who it runs as within the wait, is refused. A change
made later is not seen (SECURITY.md, C-m2).

That refusal comes **after the patch**, and an ephemeral container is never removed: the sensor
stays in the pod. It is ``SensorLeft``, never the code of an attach that did nothing: its code is
``sensor_left_attached`` (or ``attach_unconfirmed``, when not even the patch's answer is known) and
``why`` is what was not confirmed. Where it can change (``later``), ``confirm`` looks once more, at
the same pod, the same sensor and the same images, with no other patch (security review C-I2: the
suspect chooses when its process ends).

**One sensor per pod** (W1): an ephemeral container takes no resources of its own, so every
sensor draws on the target pod's memory, and sensors left running would get the agent
OOM-killed. A pod with a ``br-sensor-*`` that has not terminated (running, waiting, or with no
status yet) is refused with a code that names its state (``sensor_running``, ``sensor_waiting``,
``sensor_starting``); the sensor-attach admission policy refuses the same patch, for a
compromised controller. A sensor that stays waiting (its image never pulled) ends only with the
pod: an administrator must restart the pod before it can be hunted again (re-review M4).

``attach`` is what the controller does when a session opens (E7): it reads the target pod, takes
its first container as the target of ``targetContainerName``, and sends the patch. The session's
observe Role is created by the granter from the engine's sender thread, so a refusal (403) is
tried again every ``ATTACH_RETRY_S`` for ``ATTACH_WAIT_S`` at most; every other failure is a
fixed code (``AttachRefused``). A patch whose answer was lost (a transport or server error) may
have been applied: the pod is read again, and the container that was sent, whole and not only its
name, is attached (another of that name is ``attach_failed``); one the pod cannot be read to confirm is ``attach_unconfirmed``. ``sensor_terminated`` reads the sensor's own
state from the pod's ``ephemeralContainerStatuses``.
"""

from __future__ import annotations

import copy
import re
import time
from collections.abc import Callable, Mapping
from typing import Any, Final, NamedTuple, Protocol

from bladerunner.hunt import sensor_names
from bladerunner.hunt.sensor_names import parse_sensor_name, sensor_name
from bladerunner.k8s.client import Forbidden, KubeError, NotFound, Unprocessable

SENSOR_UID: Final = 61000
SENSOR_GID: Final = 61000
# The names live in ``hunt.sensor_names`` (the engine checks them, and imports no k8s code).
SENSOR_PREFIX: Final = sensor_names.SENSOR_PREFIX
MAX_GENERATION: Final = sensor_names.MAX_GENERATION
_generation = sensor_names.check_generation

REFUSED_SENSOR_UID: Final = "target_runs_as_sensor_uid"
REFUSED_NO_UID: Final = "target_has_no_uid"
REFUSED_NO_TARGET: Final = "target_container_missing"
REFUSED_ALREADY_ATTACHED: Final = "sensor_already_attached"
REFUSED_SENSOR_RUNNING: Final = "sensor_running"  # an earlier sensor of the pod has not ended
REFUSED_SENSOR_WAITING: Final = "sensor_waiting"  # ... and waits (an image never pulled: restart)
REFUSED_SENSOR_STARTING: Final = "sensor_starting"  # ... and has no state yet
REFUSED_SENSOR_LIVE: Final = (
    REFUSED_SENSOR_RUNNING,
    REFUSED_SENSOR_WAITING,
    REFUSED_SENSOR_STARTING,
)
REFUSED_HOST_NAMESPACES: Final = "target_shares_host_namespaces"  # the node's net, PID or IPC
REFUSED_UID_UNSAFE: Final = "target_uid_unsafe"  # an identity undeclared, root or capable
REFUSED_IDENTITY_UNKNOWN: Final = "target_identity_unknown"  # who runs is not reported
PSA_ENFORCE: Final = "pod-security.kubernetes.io/enforce"
REFUSED_NOT_FOUND: Final = "target_not_found"
REFUSED_FORBIDDEN: Final = "attach_forbidden"  # no rights (yet) after the wait
REFUSED_INVALID: Final = "attach_invalid"  # the uid test failed, or the admission refused it
REFUSED_FAILED: Final = "attach_failed"
REFUSED_UNCONFIRMED: Final = "attach_unconfirmed"  # its answer was lost and the pod is unreadable
REFUSED_LEFT: Final = (
    "sensor_left_attached"  # it is in the pod, and who runs beside it is not known
)

# How long a refusal is tried again: the grant is on its way, and a lost one is sent again with a
# backoff from 0.5 s (policy.grants, W5): this covers its first five tries.
MAX_LABELS = 64  # of a pod, sent to the engine
ATTACH_WAIT_S: Final = 30.0
ATTACH_RETRY_S: Final = 0.5

_SESSION_ID: Final = re.compile(r"^hs-[0-9a-f]{16}$")
_LABEL: Final = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_NAME: Final = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_SENSOR_IMAGE: Final = re.compile(r"^bladerunner-pod-sensor@sha256:[0-9a-f]{64}$")
_IMAGE: Final = re.compile(
    r"^[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]+)?(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
    r"@sha256:[0-9a-f]{64}$"
)


# What the API adds to a container that does not say them.
_API_DEFAULTS: Final[Mapping[str, Any]] = {
    "resources": {},
    "terminationMessagePath": "/dev/termination-log",
    "terminationMessagePolicy": "File",
}


class AttachRefused(Exception):
    """The sensor is not attached to this pod; ``code`` says why."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class SensorLeft(AttachRefused):
    """Refused after the patch: the sensor is in the pod (``sensor_left_attached``), or may be
    (``attach_unconfirmed``). ``why`` is what was not confirmed, ``attached`` what the patch names,
    ``before`` the images it was built from, ``sent`` its container, and ``later`` whether ``confirm`` can still do it."""

    def __init__(
        self,
        code: str,
        why: str,
        attached: Attached,
        before: list[tuple[object, object]],
        sent: Mapping[str, Any],
        later: bool,
    ) -> None:
        super().__init__(code)
        self.why, self.attached, self.before = why, attached, before
        self.sent, self.later = sent, later


def pod_path(namespace: str, pod: str) -> str:
    if not _LABEL.fullmatch(namespace) or not _NAME.fullmatch(pod):
        raise ValueError("bad namespace or pod name")
    return f"/api/v1/namespaces/{namespace}/pods/{pod}"


def ephemeral_path(namespace: str, pod: str) -> str:
    return f"{pod_path(namespace, pod)}/ephemeralcontainers"


def namespace_path(namespace: str) -> str:
    if not _LABEL.fullmatch(namespace):
        raise ValueError("bad namespace name")
    return f"/api/v1/namespaces/{namespace}"


def _restricted(client: _PodApi, namespace: str) -> None:
    """Refuse unless the namespace enforces the restricted Pod Security Standard (W2): there no
    container runs as root or adds a capability, so none can change to the sensor's uid. A namespace
    the controller cannot read is not known to be restricted."""
    try:
        found = client.get(namespace_path(namespace))
    except (Forbidden, NotFound):
        raise AttachRefused(REFUSED_UID_UNSAFE) from None
    except KubeError:
        raise AttachRefused(REFUSED_FAILED) from None
    metadata = found.get("metadata")
    labels = metadata.get("labels") if isinstance(metadata, Mapping) else None
    if not isinstance(labels, Mapping) or labels.get(PSA_ENFORCE) != "restricted":
        raise AttachRefused(REFUSED_UID_UNSAFE)


def sensor_container(
    *, session_id: str, image: str, target_container: str, generation: int = 0
) -> dict[str, Any]:
    """The sensor's ephemeral container, or ``ValueError`` for a bad part."""
    _generation(generation)
    if (
        type(session_id) is not str
        or not _SESSION_ID.fullmatch(session_id)
        or type(image) is not str
        or not _IMAGE.fullmatch(image)
        or type(target_container) is not str
        or not _LABEL.fullmatch(target_container)
    ):
        raise ValueError("bad parts for a sensor container")
    return {
        "name": sensor_name(session_id, generation),
        "image": image,
        "imagePullPolicy": "Never",
        "targetContainerName": target_container,
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": SENSOR_UID,
            "runAsGroup": SENSOR_GID,
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
            "seccompProfile": {"type": "RuntimeDefault"},
        },
    }


def _runs_as_sensor(context: object) -> bool:
    if not isinstance(context, Mapping):
        return False
    return context.get("runAsUser") == SENSOR_UID or context.get("runAsGroup") == SENSOR_GID


def _shares_host_namespaces(spec: Mapping[str, Any]) -> bool:
    """Whether the pod is in the node's network, PID or IPC namespace. Any value but ``False``
    counts."""
    return any(
        key in spec and spec[key] is not False for key in ("hostNetwork", "hostPID", "hostIPC")
    )


def _identity_unsafe(spec: Mapping[str, Any]) -> bool:
    """Whether a container, init container or non-sensor ephemeral container (``kubectl debug``)
    of the pod could share or take the sensor's identity: its uid or gid undeclared (the image's
    own ``USER``, unseen here), root, not ``runAsNonRoot``, privileged or with an added
    capability; or the pod's ``supplementalGroups`` or ``fsGroup`` hold the sensor's gid. Its own
    context overrides the pod's (W2; re-review M2)."""
    pod_context = spec.get("securityContext")
    pod_ctx: Mapping[str, Any] = pod_context if isinstance(pod_context, Mapping) else {}
    groups = pod_ctx.get("supplementalGroups")
    if pod_ctx.get("fsGroup") == SENSOR_GID or (isinstance(groups, list) and SENSOR_GID in groups):
        return True
    debuggers = [c for c in _containers(spec, "ephemeralContainers") if not _is_sensor(c)]
    every = _containers(spec, "containers") + _containers(spec, "initContainers") + debuggers
    for container in every:
        own = container.get("securityContext")
        ctx: Mapping[str, Any] = own if isinstance(own, Mapping) else {}

        def value(key: str, ctx: Mapping[str, Any] = ctx) -> object:
            return ctx[key] if key in ctx else pod_ctx.get(key)

        uid, gid = value("runAsUser"), value("runAsGroup")
        capabilities = ctx.get("capabilities")
        added = capabilities.get("add") if isinstance(capabilities, Mapping) else None
        if (
            type(uid) is not int
            or type(gid) is not int
            or uid in (0, SENSOR_UID)
            or gid == SENSOR_GID
            or value("runAsNonRoot") is not True
            or ctx.get("privileged") is True
            or added not in (None, [])
        ):
            return True
    return False


def _runtime_ids(status: Mapping[str, Any]) -> list[int] | None:
    """The uid, gid and supplementary groups a container status reports, or None if it does not
    report them whole. The API omits an empty list of groups, never the uid or the gid."""
    user = status.get("user")
    linux = user.get("linux") if isinstance(user, Mapping) else None
    if not isinstance(linux, Mapping):
        return None
    groups = linux.get("supplementalGroups")
    if groups is not None and not isinstance(groups, list):
        return None
    ids = [linux.get("uid"), linux.get("gid"), *(groups or [])]
    known = [value for value in ids if type(value) is int]
    return known if len(known) == len(ids) else None


def _check_runtime_identity(pod: Mapping[str, Any], spec: Mapping[str, Any]) -> None:
    """Refuse a pod that runs a container with the sensor's uid, gid or group, or one whose
    identity nobody reports (D25). See the module."""
    status = pod.get("status")
    reported: Mapping[str, Any] = status if isinstance(status, Mapping) else {}
    unknown = False
    for kind, key in (
        ("containers", "containerStatuses"),
        ("initContainers", "initContainerStatuses"),
        ("ephemeralContainers", "ephemeralContainerStatuses"),
    ):
        by_name = {item.get("name"): item for item in _containers(reported, key)}
        for container in _containers(spec, kind):
            if kind == "ephemeralContainers" and _is_sensor(container):
                continue  # only these: a normal or init container with its name is the workload's
            found = by_name.get(container.get("name"), {})
            ids = _runtime_ids(found)
            if ids is not None:
                if SENSOR_UID in ids or SENSOR_GID in ids:
                    raise AttachRefused(REFUSED_SENSOR_UID)
                continue
            state = found.get("state")
            ended = isinstance(state, Mapping) and "terminated" in state
            again = kind == "containers" or container.get("restartPolicy") == "Always"
            unknown = unknown or again or not ended
    if unknown:
        raise AttachRefused(REFUSED_IDENTITY_UNKNOWN)


def _is_sensor(container: Mapping[str, Any]) -> bool:
    """An earlier sensor, of this hunt or another: named ``br-sensor-<session>[-<n>]`` and
    running the sensor image."""
    image = container.get("image")
    return (
        parse_sensor_name(container.get("name")) is not None
        and isinstance(image, str)
        and _SENSOR_IMAGE.fullmatch(image) is not None
    )


def _containers(spec: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
    items = spec.get(key)
    if not isinstance(items, list):
        return []
    return [item for item in items if isinstance(item, Mapping)]


def attach_patch(
    pod: Mapping[str, Any],
    *,
    session_id: str,
    image: str,
    target_container: str,
    generation: int = 0,
) -> list[dict[str, object]]:
    """The JSON patch that attaches the sensor to ``pod``, or ``AttachRefused``."""
    container = sensor_container(
        session_id=session_id,
        image=image,
        target_container=target_container,
        generation=generation,
    )
    uid = pod_uid(pod)
    if uid is None:
        raise AttachRefused(REFUSED_NO_UID)
    spec = pod.get("spec")
    if not isinstance(spec, Mapping):
        raise AttachRefused(REFUSED_NO_TARGET)
    containers = _containers(spec, "containers")
    if target_container not in [c.get("name") for c in containers]:
        raise AttachRefused(REFUSED_NO_TARGET)
    earlier = _containers(spec, "ephemeralContainers")
    if any(c.get("name") == container["name"] for c in earlier):
        raise AttachRefused(REFUSED_ALREADY_ATTACHED)
    others = [c for c in earlier if not _is_sensor(c)]  # earlier hunts' sensors run as 61000
    every = containers + _containers(spec, "initContainers") + others
    if _runs_as_sensor(spec.get("securityContext")) or any(
        _runs_as_sensor(c.get("securityContext")) for c in every
    ):
        raise AttachRefused(REFUSED_SENSOR_UID)
    if _shares_host_namespaces(spec):
        raise AttachRefused(REFUSED_HOST_NAMESPACES)
    if _identity_unsafe(spec):
        raise AttachRefused(REFUSED_UID_UNSAFE)
    _check_runtime_identity(pod, spec)
    live = live_sensors(pod)
    if live:
        raise AttachRefused(_live_code(pod, live))
    existing = spec.get("ephemeralContainers")
    test: dict[str, object] = {"op": "test", "path": "/metadata/uid", "value": uid}
    if isinstance(existing, list):
        add: dict[str, object] = {
            "op": "add",
            "path": "/spec/ephemeralContainers/-",
            "value": copy.deepcopy(container),
        }
    else:
        add = {"op": "add", "path": "/spec/ephemeralContainers", "value": [container]}
    return [test, add]


class Attached(NamedTuple):
    """Where a sensor was attached: the container whose process namespace it shares, and the uid
    of its pod, the one the patch tested. ``labels``: the pod's then, which choose the detectors'
    pattern (TASK-026); None if they cannot be read or are over ``MAX_LABELS``."""

    target_container: str
    pod_uid: str
    labels: dict[str, str] | None = None


class _PodApi(Protocol):
    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]: ...

    def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]: ...


def target_container(pod: Mapping[str, Any]) -> str | None:
    """The container whose process namespace the sensor shares: the pod's first one."""
    spec = pod.get("spec")
    containers = _containers(spec, "containers") if isinstance(spec, Mapping) else []
    name = containers[0].get("name") if containers else None
    return name if isinstance(name, str) else None


def attach(
    client: _PodApi,
    namespace: str,
    pod: str,
    *,
    session_id: str,
    image: str,
    wait_s: float = ATTACH_WAIT_S,
    pause: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    generation: int = 0,
    expected_uid: str | None = None,
) -> Attached:
    """Attach the session's sensor to ``pod`` and return the target container's name and the uid
    the patch tested (the API attaches to that pod or to none), or ``AttachRefused`` with a fixed
    code (``SensorLeft`` once the patch was sent). A pod that is not ``expected_uid`` (the one the
    hunt began with) is not the target (``target_not_found``). See the module."""
    if not wait_s > 0:
        raise ValueError("wait_s must be positive")
    try:
        found = client.get(pod_path(namespace, pod))
    except NotFound:
        raise AttachRefused(REFUSED_NOT_FOUND) from None
    except KubeError:
        raise AttachRefused(REFUSED_FAILED) from None
    if expected_uid is not None and pod_uid(found) != expected_uid:
        raise AttachRefused(REFUSED_NOT_FOUND)  # made again under the same name
    target = target_container(found)
    if target is None:
        raise AttachRefused(REFUSED_NO_TARGET)
    ops = attach_patch(
        found,
        session_id=session_id,
        image=image,
        target_container=target,
        generation=generation,
    )
    attached = Attached(target, str(ops[0]["value"]), pod_labels(found))
    before = _images(found)
    sent = sensor_container(
        session_id=session_id, image=image, target_container=target, generation=generation
    )
    _restricted(client, namespace)
    deadline = clock() + wait_s
    while True:
        try:
            client.patch(ephemeral_path(namespace, pod), ops)
        except Forbidden:
            left = deadline - clock()
            if left <= 0:
                raise AttachRefused(REFUSED_FORBIDDEN) from None
            pause(min(ATTACH_RETRY_S, left))
            continue
        except Unprocessable:
            raise AttachRefused(REFUSED_INVALID) from None
        except NotFound:
            raise AttachRefused(REFUSED_NOT_FOUND) from None
        except KubeError:
            # The answer may be lost and the patch applied: what does the pod say?
            try:
                applied = _was_applied(client, namespace, pod, sent, attached.pod_uid)
            except KubeError:
                code = REFUSED_UNCONFIRMED
                raise SensorLeft(code, code, attached, before, sent, True) from None
            if not applied:
                raise AttachRefused(REFUSED_FAILED) from None
        break
    while True:
        try:
            _confirm_identity(client, namespace, pod, attached, before, sent)
            return attached
        except SensorLeft as left_there:
            left = deadline - clock()
            if not left_there.later or left <= 0:
                raise
        pause(min(ATTACH_RETRY_S, left))


def confirm(
    client: _PodApi,
    namespace: str,
    pod: str,
    left: SensorLeft,
) -> Attached:
    """Look once more at the pod that ``left``'s sensor was left in, and patch nothing.
    ``SensorLeft`` again while it is not confirmed; ``attach_failed`` if the pod does not hold the
    container that was sent."""
    _confirm_identity(
        client, namespace, pod, left.attached, left.before, left.sent, unread=left.code, held=True
    )
    return left.attached


def _images(pod: Mapping[str, Any]) -> list[tuple[object, object]]:
    spec = pod.get("spec")
    if not isinstance(spec, Mapping):
        return []
    every = _containers(spec, "containers") + _containers(spec, "initContainers")
    return [(container.get("name"), container.get("image")) for container in every]


def _confirm_identity(
    client: _PodApi,
    namespace: str,
    pod: str,
    attached: Attached,
    before: list[tuple[object, object]],
    sent: Mapping[str, Any],
    *,
    unread: str = REFUSED_LEFT,
    held: bool = False,
) -> None:
    """Look, once the patch was sent, at who runs in the pod it was built from (``before``, its
    images); see the module. With ``held``, the pod must also hold ``sent``. ``unread`` is the
    code when the pod cannot be read: what was known of the patch before."""
    try:
        now = client.get(pod_path(namespace, pod))
    except NotFound:
        raise AttachRefused(REFUSED_NOT_FOUND) from None
    except KubeError:
        raise SensorLeft(unread, REFUSED_UNCONFIRMED, attached, before, sent, True) from None
    if pod_uid(now) != attached.pod_uid:
        raise AttachRefused(REFUSED_NOT_FOUND)
    if held and not _holds_sent(now, sent):
        raise AttachRefused(REFUSED_FAILED)  # a patch whose answer was lost was never applied
    if _images(now) != before:
        raise SensorLeft(REFUSED_LEFT, REFUSED_IDENTITY_UNKNOWN, attached, before, sent, False)
    spec = now.get("spec")
    try:
        _check_runtime_identity(now, spec if isinstance(spec, Mapping) else {})
    except AttachRefused as refused:
        later = refused.code == REFUSED_IDENTITY_UNKNOWN
        raise SensorLeft(REFUSED_LEFT, refused.code, attached, before, sent, later) from None


def _was_applied(
    client: _PodApi, namespace: str, pod: str, sent: Mapping[str, Any], uid: str
) -> bool:
    """Whether the pod is still ``uid`` and holds the container that was ``sent``."""
    found = client.get(pod_path(namespace, pod))
    return pod_uid(found) == uid and _holds_sent(found, sent)


def pod_uid(pod: Mapping[str, Any]) -> str | None:
    """The uid the API gives the pod, or None. A pod made again under the same name has another."""
    metadata = pod.get("metadata")
    uid = metadata.get("uid") if isinstance(metadata, Mapping) else None
    return uid if isinstance(uid, str) and uid else None


def pod_labels(pod: Mapping[str, Any]) -> dict[str, str] | None:
    """The pod's labels, or None if they cannot be read or are over ``MAX_LABELS``: the detectors
    then have no pattern for it, and say so."""
    metadata = pod.get("metadata")
    labels = metadata.get("labels", {}) if isinstance(metadata, Mapping) else None
    if not isinstance(labels, dict) or len(labels) > MAX_LABELS:
        return None
    if not all(type(k) is str and type(v) is str for k, v in labels.items()):
        return None
    return dict(labels)


def _holds(pod: Mapping[str, Any], name: str) -> bool:
    spec = pod.get("spec")
    earlier = _containers(spec, "ephemeralContainers") if isinstance(spec, Mapping) else []
    return any(c.get("name") == name for c in earlier)


def _holds_sent(pod: Mapping[str, Any], sent: Mapping[str, Any]) -> bool:
    """Whether the pod holds the ephemeral container that was ``sent``, with nothing in it but what
    the API adds: another one with its name is somebody else's (security review C-m4). An ephemeral
    container never changes, so what is seen once is so for the pod's life."""
    spec = pod.get("spec")
    every = _containers(spec, "ephemeralContainers") if isinstance(spec, Mapping) else []
    return any({**_API_DEFAULTS, **c} == {**_API_DEFAULTS, **sent} for c in every)


def holds_sensor(
    pod: Mapping[str, Any], uid: str | None, session_id: str, generation: int = 0
) -> bool:
    """Whether ``pod`` is the one the attach patch tested (``uid``) and holds the session's sensor
    as an **ephemeral** container: a normal one with its name is the workload's. ``ValueError``
    when either uid is not known."""
    found = pod_uid(pod)
    if found is None or uid is None:
        raise ValueError("the pod's uid is not known")
    return found == uid and _holds(pod, sensor_name(session_id, generation))


def _states(pod: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    """The state of each ephemeral container the pod's status names."""
    status = pod.get("status")
    found = status.get("ephemeralContainerStatuses") if isinstance(status, Mapping) else None
    states: dict[str, Mapping[str, Any]] = {}
    for item in found if isinstance(found, list) else []:
        if isinstance(item, Mapping) and isinstance(item.get("name"), str):
            state = item.get("state")
            states[item["name"]] = state if isinstance(state, Mapping) else {}
    return states


def live_sensors(pod: Mapping[str, Any]) -> list[str]:
    """The pod's ``br-sensor-*`` containers that have not terminated: running, waiting, or with
    no status yet. Each one runs in the pod's cgroup (an ephemeral container takes no resources
    of its own), so a pod holds at most one (W1, ADR-014 amendment of 2026-12-13)."""
    spec = pod.get("spec")
    earlier = _containers(spec, "ephemeralContainers") if isinstance(spec, Mapping) else []
    states = _states(pod)
    return [
        name
        for name in (c.get("name") for c in earlier)
        if isinstance(name, str)
        and name.startswith(SENSOR_PREFIX)
        and "terminated" not in states.get(name, {})
    ]


def _live_code(pod: Mapping[str, Any], live: list[str]) -> str:
    """The refusal that names the earlier sensor's state (re-review M4)."""
    state = _states(pod).get(live[0], {})
    if "running" in state:
        return REFUSED_SENSOR_RUNNING
    if "waiting" in state:
        return REFUSED_SENSOR_WAITING
    return REFUSED_SENSOR_STARTING


def sensor_started(pod: Mapping[str, Any], session_id: str, generation: int = 0) -> bool:
    """Whether the pod's status says the session's sensor ran (running, or terminated)."""
    state = _states(pod).get(sensor_name(session_id, generation), {})
    return "running" in state or "terminated" in state


def sensor_exit_code(pod: Mapping[str, Any], session_id: str, generation: int = 0) -> int | None:
    """The exit code of the session's sensor container once the pod's status says it
    terminated (-1 when it gives none), or None while it has not."""
    state = _states(pod).get(sensor_name(session_id, generation), {})
    ended = state.get("terminated")
    if ended is None:
        return None
    code = ended.get("exitCode") if isinstance(ended, Mapping) else None
    return code if type(code) is int else -1


def sensor_terminated(pod: Mapping[str, Any], session_id: str, generation: int = 0) -> bool:
    """Whether the pod's status says the session's sensor container terminated."""
    return sensor_exit_code(pod, session_id, generation) is not None
