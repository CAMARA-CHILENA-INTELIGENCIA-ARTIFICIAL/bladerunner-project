# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The session RoleBinding (C17; ADR-014 4; diseño §4 item 5).

The granter creates one RoleBinding per session and mode in the target's namespace, named
``br-<session>-<mode>``:

* ``observe`` binds the session's own Role ``br-<session>-observe`` (``session_role``, E5) to
  the controller's ServiceAccount, ``contain`` binds the session's own Role
  ``br-<session>-contain`` (``contain_role``, ADR-015 item 5) to the actuator's, ``cchia`` binds
  ``br-<session>-cchia`` (``cchia_role``, ADR-017 item 2) to ``bladerunner-cchia``'s;
* the labels ``bladerunner.io/session`` and ``bladerunner.io/mode``;
* the annotations ``bladerunner.io/target-pod`` (the session's pod) and
  ``bladerunner.io/expires-at`` (RFC 3339, UTC, to the second), which the granter copies from
  the order.

The session Role (TASK-014, E5; diseño D6) is created by the granter in the target's namespace
before the observe binding. Its two rules name the target pod only: ``patch`` on
``pods/ephemeralcontainers`` and ``get`` on ``pods/log``, each with ``resourceNames: [<pod>]``. It
carries the same labels and annotations as the binding, so revoke, regrant and the reaper treat
it the same way.

The contain Role (ADR-015 items 5 and 8) is created by the granter for a promoted session, from the
owners it resolved with its own reads (``ContainScope``). Each rule has one API group, one
resource, fixed verbs, no wildcard and, but for ``create``, one ``resourceName``: ``get`` and
``patch`` on the target pod, ``patch`` on its ``pods/ephemeralcontainers`` (the suspend container,
ADR-016 item 6, whose shape the ``bladerunner-stopper-attach`` admission policy pins; no
``pods/log``: its result is the exit code in the pod's status), ``get`` on its ReplicaSet, ``get`` and ``patch`` on its Deployment and
on the HPA that scales it, ``get`` and ``delete`` on the session's isolation policy
``br-<session>-isolate`` and ``create`` on ``crd.projectcalico.org`` network policies (RBAC cannot
name a ``create``; the ``bladerunner-isolation-policy`` admission policy pins it). An owner that
does not exist has no rule. The names and uids are annotations of the Role, and so is the
``pod-template-hash`` of the wide isolation form when the granter decided it
(``bladerunner.io/pod-template-hash``, ADR-016 item 2): with it admission accepts the wide
selector for that session, without it only the narrow one.

The cchia Role (ADR-017 item 2) is created with the observe one at each open and has its expiry:
``get`` and ``list``, in the target's namespace, on what CCHIA's collectors read (``CCHIA_RULES``).
``list`` takes no ``resourceNames``, so it names no object; never ``secrets``, ``configmaps``, logs,
exec, ``watch`` or a verb that writes. Its account has no right outside a session.

The admission policies ``bladerunner-session-rolebinding`` and ``bladerunner-session-role``
refuse any other shape, and any ``expires-at`` more than 8 hours after the object's
``creationTimestamp``. This module only builds and reads the objects; it does no I/O.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Final

from bladerunner.k8s.gitops import NO_SIGN, OBJECT_HELD

OBSERVE: Final = "observe"
CONTAIN: Final = "contain"
CCHIA: Final = "cchia"
MODES: Final = (OBSERVE, CONTAIN, CCHIA)
_CLUSTER_ROLE_MODES: Final = (OBSERVE, CONTAIN)  # the modes that once had a cluster role
SESSION_LABEL: Final = "bladerunner.io/session"
MODE_LABEL: Final = "bladerunner.io/mode"
TARGET_POD_ANNOTATION: Final = "bladerunner.io/target-pod"
EXPIRES_AT_ANNOTATION: Final = "bladerunner.io/expires-at"
TARGET_POD_UID_ANNOTATION: Final = "bladerunner.io/target-pod-uid"
ISOLATION_ANNOTATION: Final = "bladerunner.io/isolation-policy"
OWNER_REPLICASET_ANNOTATION: Final = "bladerunner.io/owner-replicaset"
OWNER_DEPLOYMENT_ANNOTATION: Final = "bladerunner.io/owner-deployment"
HPA_ANNOTATION: Final = "bladerunner.io/hpa"
HPA_PRIOR_ANNOTATION: Final = "bladerunner.io/hpa-prior"
TEMPLATE_HASH_ANNOTATION: Final = "bladerunner.io/pod-template-hash"
CALICO_GROUP: Final = "crd.projectcalico.org"
SESSION_ROLE_PREFIX: Final = "bladerunner-session-"
SYSTEM_NAMESPACE: Final = "bladerunner-system"
SUBJECTS: Final = {
    OBSERVE: "bladerunner-controller",
    CONTAIN: "bladerunner-actuator",
    CCHIA: "bladerunner-cchia",
}
# What the collectors kubectl-workloads and kubectl-rbac (its namespaced part) read: each rule's API
# group and its resources, in the order the ``bladerunner-session-role`` policy compares them.
CCHIA_RULES: Final = (
    ("", ("pods",)),
    ("apps", ("deployments", "statefulsets", "daemonsets", "replicasets")),
    ("batch", ("cronjobs", "jobs")),
    ("rbac.authorization.k8s.io", ("roles", "rolebindings")),
)
RBAC_GROUP: Final = "rbac.authorization.k8s.io"
RBAC_BASE: Final = f"/apis/{RBAC_GROUP}/v1"

_STAMP: Final = "%Y-%m-%dT%H:%M:%SZ"
_STAMP_SHAPE: Final = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_SESSION_ID: Final = re.compile(r"^hs-[0-9a-f]{16}$")
_LABEL: Final = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_NAME: Final = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_UID: Final = re.compile(r"^[0-9a-f-]{1,64}$")
_SESSION_ROLE: Final = re.compile(r"^br-hs-[0-9a-f]{16}-(observe|contain|cchia)$")
_TEMPLATE_HASH: Final = re.compile(r"^[a-z0-9]{1,63}$")
_HPA_PRIOR: Final = re.compile(r"^(none|(Max|Min|Disabled)/(Max|Min|Disabled))$")


def role_name(session_id: str, mode: str = OBSERVE) -> str:
    """The name of the session's Role of ``mode`` (the same as its binding's of that mode)."""
    return f"br-{session_id}-{mode}"


def isolation_name(session_id: str) -> str:
    """The name of the session's Calico isolation policy (rung 2)."""
    return f"br-{session_id}-isolate"


def is_session_role(name: object) -> bool:
    """Whether ``name`` is the name of a session's Role: ``br-<session>-(observe|contain|cchia)``."""
    return type(name) is str and _SESSION_ROLE.fullmatch(name) is not None


def role_mode(name: object) -> str | None:
    """The mode of a session's Role, by its name, or None for any other name."""
    if type(name) is not str:
        return None
    match = _SESSION_ROLE.fullmatch(name)
    return match.group(1) if match else None


def roles_path(namespace: str) -> str:
    return f"{RBAC_BASE}/namespaces/{namespace}/roles"


def role_of(mode: str) -> str:
    return SESSION_ROLE_PREFIX + mode


def mode_of(role: str) -> str | None:
    """The mode of a session role (a session's Role, or a legacy session cluster role), or None
    for any other role."""
    found = role_mode(role)
    if found is not None:
        return found
    for mode in _CLUSTER_ROLE_MODES:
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


def cchia_role(
    *, session_id: str, namespace: str, target_pod: str, expires_at: int
) -> dict[str, Any]:
    """The cchia Role of ``session_id`` (ADR-017 item 2): ``get`` and ``list`` on ``CCHIA_RULES``."""
    _check_parts(session_id, namespace, target_pod, expires_at)
    return {
        "apiVersion": f"{RBAC_GROUP}/v1",
        "kind": "Role",
        "metadata": _metadata(
            role_name(session_id, CCHIA), session_id, CCHIA, namespace, target_pod, expires_at
        ),
        "rules": [
            {"apiGroups": [group], "resources": list(resources), "verbs": ["get", "list"]}
            for group, resources in CCHIA_RULES
        ],
    }


def session_binding(
    *, session_id: str, mode: str, namespace: str, target_pod: str, expires_at: int
) -> dict[str, Any]:
    """The RoleBinding of ``session_id`` in ``mode``, or ``ValueError`` for a bad part."""
    if mode not in MODES:
        raise ValueError("bad parts for a session object")
    _check_parts(session_id, namespace, target_pod, expires_at)
    role_ref = {"apiGroup": RBAC_GROUP, "kind": "Role", "name": role_name(session_id, mode)}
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
class Owner:
    """An object the contain Role names: its name and its uid."""

    name: str
    uid: str

    def __post_init__(self) -> None:
        if (
            type(self.name) is not str
            or not _NAME.fullmatch(self.name)
            or type(self.uid) is not str
            or not _UID.fullmatch(self.uid)
        ):
            raise ValueError("an owner is a DNS name and a uid")

    def answer(self) -> dict[str, str]:
        return {"name": self.name, "uid": self.uid}


@dataclass(frozen=True)
class ContainScope:
    """What a contain grant names, resolved by the granter with its own reads: the target pod,
    its controlling ReplicaSet, that ReplicaSet's Deployment and the HPA that scales it. An owner
    is present only if its parent is.

    ``hpa_prior`` is what the HPA's behaviour was at the grant (``none``, or the ``selectPolicy`` of
    scaleUp and scaleDown as ``<up>/<down>``): ``bladerunner-hpa-pin`` admits the pin only from it
    and the release only back to it (ADR-016 item 9). It is None if it could not be read (the pin
    is then refused), and no part of what is compared: the pin itself changes the HPA.

    ``gitops`` are those of ``deployment`` and ``hpa`` that carried Flux's labels when they were
    read: a suspension freezes them whole (``k8s.gitops``). The Role does not hold it, and it is
    no part of what is compared either."""

    pod: Owner
    replicaset: Owner | None = None
    deployment: Owner | None = None
    hpa: Owner | None = None
    hpa_prior: str | None = field(default=None, compare=False)
    gitops: tuple[str, ...] = field(default=(), compare=False)

    def __post_init__(self) -> None:
        owners = (self.pod, self.replicaset, self.deployment, self.hpa)
        if type(self.pod) is not Owner or any(
            o is not None and type(o) is not Owner for o in owners
        ):
            raise ValueError("the scope's parts are owners")
        if (self.deployment is not None and self.replicaset is None) or (
            self.hpa is not None and self.deployment is None
        ):
            raise ValueError("an owner without its parent")
        if self.hpa_prior is not None and (
            self.hpa is None
            or type(self.hpa_prior) is not str
            or not _HPA_PRIOR.fullmatch(self.hpa_prior)
        ):
            raise ValueError("an HPA prior of another shape, or without its HPA")
        if not set(self.gitops) <= set(self._pinnable()):
            raise ValueError("a sign of Flux on an object that is not of the scope")

    def _pinnable(self) -> tuple[str, ...]:
        pinnable = (("deployment", self.deployment), ("hpa", self.hpa))
        return tuple(name for name, owner in pinnable if owner is not None)

    def answer(self, session_id: str) -> dict[str, object]:
        """The scope as the granter answers it, and the engine records it."""

        def part(owner: Owner | None) -> dict[str, str] | None:
            return None if owner is None else owner.answer()

        return {
            "pod": self.pod.answer(),
            "replicaset": part(self.replicaset),
            "deployment": part(self.deployment),
            "hpa": part(self.hpa),
            "isolation_policy": isolation_name(session_id),
            "gitops": {
                name: OBJECT_HELD if name in self.gitops else NO_SIGN for name in self._pinnable()
            },
        }


def contain_role(
    *,
    session_id: str,
    namespace: str,
    scope: ContainScope,
    expires_at: int,
    template_hash: str | None = None,
) -> dict[str, Any]:
    """The contain Role of ``session_id`` (ADR-015 item 5): its rules name ``scope`` only. With
    ``template_hash`` (the wide isolation form, ADR-016 item 2) it carries it as an annotation."""
    if type(scope) is not ContainScope:
        raise ValueError("bad parts for a session object")
    if template_hash is not None and (
        type(template_hash) is not str
        or not _TEMPLATE_HASH.fullmatch(template_hash)
        or scope.deployment is None
    ):
        raise ValueError("bad parts for a session object")
    _check_parts(session_id, namespace, scope.pod.name, expires_at)
    metadata = _metadata(
        role_name(session_id, CONTAIN), session_id, CONTAIN, namespace, scope.pod.name, expires_at
    )
    isolate = isolation_name(session_id)
    annotations = metadata["annotations"]
    annotations[TARGET_POD_UID_ANNOTATION] = scope.pod.uid
    annotations[ISOLATION_ANNOTATION] = isolate

    def rule(group: str, resource: str, verbs: list[str], name: str | None) -> dict[str, Any]:
        found: dict[str, Any] = {"apiGroups": [group], "resources": [resource], "verbs": verbs}
        if name is not None:
            found["resourceNames"] = [name]
        return found

    rules = [
        rule("", "pods", ["get", "patch"], scope.pod.name),
        rule("", "pods/ephemeralcontainers", ["patch"], scope.pod.name),
    ]
    for owner, key, group, resource, verbs in (
        (scope.replicaset, OWNER_REPLICASET_ANNOTATION, "apps", "replicasets", ["get"]),
        (scope.deployment, OWNER_DEPLOYMENT_ANNOTATION, "apps", "deployments", ["get", "patch"]),
        (scope.hpa, HPA_ANNOTATION, "autoscaling", "horizontalpodautoscalers", ["get", "patch"]),
    ):
        if owner is None:
            continue
        annotations[key] = owner.name
        annotations[f"{key}-uid"] = owner.uid
        rules.append(rule(group, resource, verbs, owner.name))
    if template_hash is not None:
        annotations[TEMPLATE_HASH_ANNOTATION] = template_hash
    if scope.hpa_prior is not None:
        annotations[HPA_PRIOR_ANNOTATION] = scope.hpa_prior
    rules.append(rule(CALICO_GROUP, "networkpolicies", ["get", "delete"], isolate))
    rules.append(rule(CALICO_GROUP, "networkpolicies", ["create"], None))
    return {
        "apiVersion": f"{RBAC_GROUP}/v1",
        "kind": "Role",
        "metadata": metadata,
        "rules": rules,
    }


def granted_scope(role: object) -> ContainScope:
    """The scope a contain Role was granted on, read from its annotations (``contain_role``), or
    ``ValueError``. The regrant checks it again and never moves it."""
    metadata = role.get("metadata") if type(role) is dict else None
    annotations = metadata.get("annotations") if type(metadata) is dict else None
    if type(annotations) is not dict:
        raise ValueError("not a contain Role")

    def owner(key: str, uid_key: str) -> Owner | None:
        name, uid = annotations.get(key), annotations.get(uid_key)
        if name is None and uid is None:
            return None
        if type(name) is not str or type(uid) is not str:
            raise ValueError("an owner annotation without its uid")
        return Owner(name, uid)

    pod = owner(TARGET_POD_ANNOTATION, TARGET_POD_UID_ANNOTATION)
    if pod is None:
        raise ValueError("a contain Role names its target pod")
    return ContainScope(
        pod=pod,
        replicaset=owner(OWNER_REPLICASET_ANNOTATION, f"{OWNER_REPLICASET_ANNOTATION}-uid"),
        deployment=owner(OWNER_DEPLOYMENT_ANNOTATION, f"{OWNER_DEPLOYMENT_ANNOTATION}-uid"),
        hpa=owner(HPA_ANNOTATION, f"{HPA_ANNOTATION}-uid"),
        hpa_prior=annotations.get(HPA_PRIOR_ANNOTATION),
    )


def granted_hash(role: object) -> str | None:
    """The ``pod-template-hash`` a contain Role holds (the wide form), None if it holds none (the
    narrow form), or ``ValueError`` for a value of another shape. A regrant keeps it as it is."""
    metadata = role.get("metadata") if type(role) is dict else None
    annotations = metadata.get("annotations") if type(metadata) is dict else None
    if type(annotations) is not dict:
        raise ValueError("not a contain Role")
    found = annotations.get(TEMPLATE_HASH_ANNOTATION)
    if found is None:
        return None
    if type(found) is not str or not _TEMPLATE_HASH.fullmatch(found):
        raise ValueError("a pod-template-hash of another shape")
    return found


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
