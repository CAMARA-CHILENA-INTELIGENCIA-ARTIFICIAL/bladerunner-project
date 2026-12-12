# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The ephemeral sensor container and the patch that attaches it (TASK-014, ADR-014 5).

The container is exactly what the ``bladerunner-sensor-attach`` admission policy admits
(``deploy/k8s/bladerunner-system/vap-sensor-attach.yaml``): named ``br-sensor-<session>``, the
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
ephemeral container is never removed; the already-attached check runs first. Only what the pod
declares is checked; a container image whose own ``USER`` is 61000 is not visible here.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Mapping
from typing import Any, Final

SENSOR_UID: Final = 61000
SENSOR_GID: Final = 61000
SENSOR_PREFIX: Final = "br-sensor-"

REFUSED_SENSOR_UID: Final = "target_runs_as_sensor_uid"
REFUSED_NO_UID: Final = "target_has_no_uid"
REFUSED_NO_TARGET: Final = "target_container_missing"
REFUSED_ALREADY_ATTACHED: Final = "sensor_already_attached"

_SESSION_ID: Final = re.compile(r"^hs-[0-9a-f]{16}$")
_LABEL: Final = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_NAME: Final = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_SENSOR_IMAGE: Final = re.compile(r"^bladerunner-pod-sensor@sha256:[0-9a-f]{64}$")
_IMAGE: Final = re.compile(
    r"^[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]+)?(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
    r"@sha256:[0-9a-f]{64}$"
)


class AttachRefused(Exception):
    """The sensor is not attached to this pod; ``code`` says why."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def sensor_name(session_id: str) -> str:
    return SENSOR_PREFIX + session_id


def ephemeral_path(namespace: str, pod: str) -> str:
    if not _LABEL.fullmatch(namespace) or not _NAME.fullmatch(pod):
        raise ValueError("bad namespace or pod name")
    return f"/api/v1/namespaces/{namespace}/pods/{pod}/ephemeralcontainers"


def sensor_container(*, session_id: str, image: str, target_container: str) -> dict[str, Any]:
    """The sensor's ephemeral container, or ``ValueError`` for a bad part."""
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
        "name": sensor_name(session_id),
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


def _is_sensor(container: Mapping[str, Any]) -> bool:
    """An earlier hunt's sensor: named ``br-sensor-<session>`` and running the sensor image."""
    name, image = container.get("name"), container.get("image")
    return (
        isinstance(name, str)
        and name.startswith(SENSOR_PREFIX)
        and _SESSION_ID.fullmatch(name[len(SENSOR_PREFIX) :]) is not None
        and isinstance(image, str)
        and _SENSOR_IMAGE.fullmatch(image) is not None
    )


def _containers(spec: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
    items = spec.get(key)
    if not isinstance(items, list):
        return []
    return [item for item in items if isinstance(item, Mapping)]


def attach_patch(
    pod: Mapping[str, Any], *, session_id: str, image: str, target_container: str
) -> list[dict[str, object]]:
    """The JSON patch that attaches the sensor to ``pod``, or ``AttachRefused``."""
    container = sensor_container(
        session_id=session_id, image=image, target_container=target_container
    )
    metadata = pod.get("metadata")
    uid = metadata.get("uid") if isinstance(metadata, Mapping) else None
    if not isinstance(uid, str) or not uid:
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
