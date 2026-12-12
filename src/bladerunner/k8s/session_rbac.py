# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The session RoleBinding (C17; ADR-014 4; diseño §4 item 5).

The granter creates one RoleBinding per session and mode in the target's namespace, named
``br-<session>-<mode>``:

* ``observe`` binds the session's own Role ``br-<session>-observe`` (``session_role``, E5) to
  the controller's ServiceAccount, ``contain`` binds the cluster role
  ``bladerunner-session-contain`` to the actuator's;
* the labels ``bladerunner.io/session`` and ``bladerunner.io/mode``;
* the annotations ``bladerunner.io/target-pod`` (the session's pod) and
  ``bladerunner.io/expires-at`` (RFC 3339, UTC, to the second), which the granter copies from
  the order.

The session Role (TASK-014, E5; diseño D6) is created by the granter in the target's namespace
before the observe binding. Its two rules name the target pod only: ``patch`` on
``pods/ephemeralcontainers`` and ``get`` on ``pods/log``, each with ``resourceNames: [<pod>]``. It
carries the same labels and annotations as the binding, so revoke, regrant and the reaper treat
it the same way.

The admission policies ``bladerunner-session-rolebinding`` and ``bladerunner-session-role``
refuse any other shape, and any ``expires-at`` more than 8 hours after the object's
``creationTimestamp``. This module only builds and reads the objects; it does no I/O.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Final

OBSERVE: Final = "observe"
CONTAIN: Final = "contain"
MODES: Final = (OBSERVE, CONTAIN)
SESSION_LABEL: Final = "bladerunner.io/session"
MODE_LABEL: Final = "bladerunner.io/mode"
TARGET_POD_ANNOTATION: Final = "bladerunner.io/target-pod"
EXPIRES_AT_ANNOTATION: Final = "bladerunner.io/expires-at"
SESSION_ROLE_PREFIX: Final = "bladerunner-session-"
SYSTEM_NAMESPACE: Final = "bladerunner-system"
SUBJECTS: Final = {OBSERVE: "bladerunner-controller", CONTAIN: "bladerunner-actuator"}
RBAC_GROUP: Final = "rbac.authorization.k8s.io"
RBAC_BASE: Final = f"/apis/{RBAC_GROUP}/v1"

_STAMP: Final = "%Y-%m-%dT%H:%M:%SZ"
_STAMP_SHAPE: Final = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_SESSION_ID: Final = re.compile(r"^hs-[0-9a-f]{16}$")
_LABEL: Final = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_NAME: Final = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_UID: Final = re.compile(r"^[0-9a-f-]{1,64}$")
_SESSION_ROLE: Final = re.compile(r"^br-hs-[0-9a-f]{16}-observe$")


def role_name(session_id: str) -> str:
    """The name of the session's observe Role (the same as its observe binding's)."""
    return f"br-{session_id}-{OBSERVE}"


def is_session_role(name: object) -> bool:
    """Whether ``name`` is the name of a session's observe Role."""
    return type(name) is str and _SESSION_ROLE.fullmatch(name) is not None


def roles_path(namespace: str) -> str:
    return f"{RBAC_BASE}/namespaces/{namespace}/roles"


def role_of(mode: str) -> str:
    return SESSION_ROLE_PREFIX + mode


def mode_of(role: str) -> str | None:
    """The mode of a session role (a session cluster role or a session's observe Role), or None
    for any other role."""
    if is_session_role(role):
        return OBSERVE
    for mode in MODES:
        if role == role_of(mode):
            return mode
    return None


def bindings_path(namespace: str) -> str:
    return f"{RBAC_BASE}/namespaces/{namespace}/rolebindings"


def binding_name(session_id: str, mode: str) -> str:
    return f"br-{session_id}-{mode}"


def stamp(seconds: int) -> str:
    """``seconds`` since the epoch as RFC 3339 in UTC, to the second."""
    return datetime.fromtimestamp(seconds, timezone.utc).strftime(_STAMP)


def parse_stamp(text: object) -> int | None:
    """The seconds since the epoch of a ``stamp``, or None for anything else."""
    if type(text) is not str or not _STAMP_SHAPE.fullmatch(text):
        return None
    try:
        moment = datetime.strptime(text, _STAMP).replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return int(moment.timestamp())


def is_session_ref(role: str) -> bool:
    """Whether a binding's ``roleRef`` name is a session role (a legacy one included)."""
    return role.startswith(SESSION_ROLE_PREFIX) or is_session_role(role)


def _check_parts(session_id: str, namespace: str, target_pod: str, expires_at: int) -> None:
    if (
        type(session_id) is not str
        or not _SESSION_ID.fullmatch(session_id)
        or type(namespace) is not str
        or not _LABEL.fullmatch(namespace)
        or type(target_pod) is not str
        or not _NAME.fullmatch(target_pod)
        or type(expires_at) is not int
        or not 0 < expires_at < 2**53
    ):
        raise ValueError("bad parts for a session object")


def _metadata(
    name: str, session_id: str, mode: str, namespace: str, target_pod: str, expires_at: int
) -> dict[str, Any]:
    return {
        "name": name,
        "namespace": namespace,
        "labels": {
            "app.kubernetes.io/part-of": "bladerunner",
            SESSION_LABEL: session_id,
            MODE_LABEL: mode,
        },
        "annotations": {
            TARGET_POD_ANNOTATION: target_pod,
            EXPIRES_AT_ANNOTATION: stamp(expires_at),
        },
    }


def session_role(
    *, session_id: str, namespace: str, target_pod: str, expires_at: int
) -> dict[str, Any]:
    """The observe Role of ``session_id``: its two rules name ``target_pod`` only."""
    _check_parts(session_id, namespace, target_pod, expires_at)
    return {
        "apiVersion": f"{RBAC_GROUP}/v1",
        "kind": "Role",
        "metadata": _metadata(
            role_name(session_id), session_id, OBSERVE, namespace, target_pod, expires_at
        ),
        "rules": [
            {
                "apiGroups": [""],
                "resources": [resource],
                "verbs": [verb],
                "resourceNames": [target_pod],
            }
            for resource, verb in (("pods/ephemeralcontainers", "patch"), ("pods/log", "get"))
        ],
    }


def session_binding(
    *, session_id: str, mode: str, namespace: str, target_pod: str, expires_at: int
) -> dict[str, Any]:
    """The RoleBinding of ``session_id`` in ``mode``, or ``ValueError`` for a bad part."""
    if mode not in MODES:
        raise ValueError("bad parts for a session object")
    _check_parts(session_id, namespace, target_pod, expires_at)
    if mode == OBSERVE:
        role_ref = {"apiGroup": RBAC_GROUP, "kind": "Role", "name": role_name(session_id)}
    else:
        role_ref = {"apiGroup": RBAC_GROUP, "kind": "ClusterRole", "name": role_of(mode)}
    return {
        "apiVersion": f"{RBAC_GROUP}/v1",
        "kind": "RoleBinding",
        "metadata": _metadata(
            binding_name(session_id, mode), session_id, mode, namespace, target_pod, expires_at
        ),
        "roleRef": role_ref,
        "subjects": [
            {"kind": "ServiceAccount", "name": SUBJECTS[mode], "namespace": SYSTEM_NAMESPACE}
        ],
    }


@dataclass(frozen=True)
class ListedBinding:
    """What the granter reads of one listed rolebinding. A time it cannot read is None."""

    name: str
    uid: str
    role: str
    created_at: int | None
    expires_at: int | None


def read_binding(item: object) -> ListedBinding:
    """One item of a rolebinding list, or ``ValueError`` if it is not shaped like one."""
    if type(item) is not dict or type(item.get("roleRef")) is not dict:
        raise ValueError("not an object with a roleRef")
    return _read(item, item["roleRef"].get("name"))


def read_role(item: object) -> ListedBinding:
    """One item of a role list (``role`` is its own name), or ``ValueError``."""
    if type(item) is not dict or type(item.get("metadata")) is not dict:
        raise ValueError("not an object with metadata")
    return _read(item, item["metadata"].get("name"))


def _read(item: dict[str, Any], role: object) -> ListedBinding:
    metadata = item.get("metadata")
    if type(metadata) is not dict:
        raise ValueError("no metadata")
    name, uid = metadata.get("name"), metadata.get("uid")
    annotations = metadata.get("annotations", {})
    if (
        type(name) is not str
        or not _NAME.fullmatch(name)
        or type(uid) is not str
        or not _UID.fullmatch(uid)
        or type(role) is not str
        or type(annotations) is not dict
    ):
        raise ValueError("malformed rolebinding")
    return ListedBinding(
        name=name,
        uid=uid,
        role=role,
        created_at=parse_stamp(metadata.get("creationTimestamp")),
        expires_at=parse_stamp(annotations.get(EXPIRES_AT_ANNOTATION)),
    )
