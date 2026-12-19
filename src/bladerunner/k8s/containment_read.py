# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The granter's second reading of a containment (ADR-016 item 7, ``check_containment``).

``read_containment`` only reads, with the granter's own rights, starting from the scope the
session's contain Role was granted on and the form the order carries:

* the target pod, by name and uid: its phase, the session's quarantine label,
  ``shareProcessNamespace``, its containers' starts and restarts, and the state of the session's
  stoppers, resumes and sensor. Nothing here is the suspect's word: the kubelet writes the status,
  and every value is taken only in its known shape, never quoted;
* the session's Calico policy, compared with the one the actuator would write in the order's form
  (``k8s.isolate.same_policy``), not with the Role's hash (ADR-016 item 2);
* the other live pods of the target's ReplicaSet, by owner uid, and which of them that policy
  covers: by the session's label, or by the template hash in the wide form. A pod recreated under
  the target's name counts as one of them;
* the Calico policies of the namespace evaluated before ours: a lower order, the same order and an
  earlier name, or any tier that is not the default one;
* whether the Deployment and the HPA of the scope still hold their pins.

Whatever cannot be read whole raises: an API error, an answer of another shape (``ValueError`` or
``ScopeRefused``), a list that does not fit (``ListTooLong``), a ReplicaSet that is gone
(``ScopeRefused``, ``scope_changed``). The granter answers the code and no reading, and the engine
holds the containment unverified."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, Final

from bladerunner.hunt.sensor_names import parse_sensor_name
from bladerunner.k8s.client import NotFound
from bladerunner.k8s.contain_scope import (
    ReadClient,
    ScopeRefused,
    apps_path,
    controller_of,
    hpas_path,
    metadata_of,
    pod_path,
)
from bladerunner.k8s.isolate import (
    DEFAULT_TIER,
    ENDED_PHASES,
    POLICY_ORDER,
    QUARANTINE_LABEL,
    TEMPLATE_HASH_LABEL,
    isolation_policy,
    policies_path,
    policy_name,
    same_policy,
)
from bladerunner.k8s.isolation_form import LIST_LIMIT, LIVE_ONLY
from bladerunner.k8s.session_rbac import ContainScope, Owner, parse_stamp
from bladerunner.policy.capability import WIDE, OrderIsolation
from bladerunner.policy.containment import (
    DIFFERS,
    ENDED,
    GONE,
    IN_PLACE,
    LIVE,
    MAX_NAMES,
    MISSING,
    NO_STOPPER,
    NOT_RUNNING,
    OPEN,
    PINNED,
    RECREATED,
    RUNNING,
    Reading,
)
from bladerunner.policy.isolation import LIST_TOO_LONG

SCOPE_CHANGED: Final = "scope_changed"
SENSOR_ID: Final = 61000  # k8s.suspend's, which a test keeps equal
_DISABLED: Final = "Disabled"
_MAX_RESTARTS: Final = 10_000
_STOP: Final = "br-stop-"
_CONT: Final = "br-cont-"


class ListTooLong(Exception):
    """A list that does not fit says nothing whole."""

    reason = LIST_TOO_LONG


def read_containment(
    client: ReadClient,
    namespace: str,
    session_id: str,
    scope: ContainScope,
    isolation: OrderIsolation,
) -> Reading:
    """The containment of ``session_id`` as the API has it now. See the module."""
    pod = _found(client, pod_path(namespace, scope.pod.name))
    target = _target(pod, scope.pod)
    ours = pod if target in (RUNNING, ENDED, NOT_RUNNING) else None
    policy = _policy(client, namespace, session_id, isolation)
    others = _others(client, namespace, scope)
    if target == RECREATED and pod is not None and _phase(pod) not in ENDED_PHASES:
        uid = metadata_of(pod).get("uid")
        others = [pod, *(p for p in others if metadata_of(p).get("uid") != uid)]
    open_ones = [p for p in others if policy != IN_PLACE or not _covers(p, session_id, isolation)]
    earlier = _earlier(client, namespace, session_id)
    return Reading(
        target=target,
        labelled=ours is not None and _labels(ours).get(QUARANTINE_LABEL) == session_id,
        policy=policy,
        others=len(others),
        others_open=len(open_ones),
        other_pods=tuple(_name(p) for p in others[:MAX_NAMES]),
        earlier=len(earlier),
        earlier_policies=tuple(earlier[:MAX_NAMES]),
        shared=_dict((ours or {}).get("spec")).get("shareProcessNamespace") is True,
        deployment_pin=_deployment_pin(client, namespace, scope.deployment),
        hpa_pin=_hpa_pin(client, namespace, scope.hpa),
        **_suspension(ours or {}, session_id),
    )


def _dict(value: object) -> dict[str, Any]:
    return value if type(value) is dict else {}


def _items(value: object) -> list[dict[str, Any]]:
    return [item for item in value if type(item) is dict] if type(value) is list else []


def _found(client: ReadClient, path: str) -> dict[str, Any] | None:
    try:
        return client.get(path)
    except NotFound:
        return None


def _list(
    client: ReadClient, path: str, query: Mapping[str, str] | None = None
) -> list[dict[str, Any]]:
    """Every item of a list, or ``ListTooLong``; ``ValueError`` for another shape."""
    found = client.get(path, {**(query or {}), "limit": str(LIST_LIMIT)})
    items, metadata = found.get("items"), found.get("metadata", {})
    if type(items) is not list or type(metadata) is not dict:
        raise ValueError("a list")
    if any(type(item) is not dict for item in items):
        raise ValueError("an item of a list")
    if metadata.get("continue") or metadata.get("remainingItemCount") or len(items) > LIST_LIMIT:
        raise ListTooLong
    return items


def _name(found: object) -> str:
    name = metadata_of(found).get("name")
    if type(name) is not str:
        raise ValueError("a name")
    return name


def _labels(found: object) -> dict[str, Any]:
    return _dict(metadata_of(found).get("labels"))


def _phase(pod: Mapping[str, Any]) -> object:
    return _dict(pod.get("status")).get("phase")


def _target(pod: dict[str, Any] | None, named: Owner) -> str:
    if pod is None:
        return GONE
    metadata = metadata_of(pod)
    if metadata.get("name") != named.name or type(metadata.get("uid")) is not str:
        raise ValueError("a pod")
    if metadata["uid"] != named.uid:
        return RECREATED
    phase = _phase(pod)
    if phase in ENDED_PHASES:
        return ENDED
    return RUNNING if phase == "Running" else NOT_RUNNING


def _policy(client: ReadClient, namespace: str, session_id: str, isolation: OrderIsolation) -> str:
    found = _found(client, f"{policies_path(namespace)}/{policy_name(session_id)}")
    if found is None:
        return MISSING
    wanted = isolation_policy(session_id, namespace, isolation)
    return IN_PLACE if same_policy(found, wanted) else DIFFERS


def _others(client: ReadClient, namespace: str, scope: ContainScope) -> list[dict[str, Any]]:
    """The live pods, but for the target, that the target's ReplicaSet owns."""
    owner = scope.replicaset
    if owner is None:
        return []
    replicaset = _found(client, apps_path(namespace, "replicasets", owner.name))
    if replicaset is None:
        raise ScopeRefused(SCOPE_CHANGED)
    uid = metadata_of(replicaset).get("uid")
    if type(uid) is not str:
        raise ValueError("a ReplicaSet")
    if uid != owner.uid:
        raise ScopeRefused(SCOPE_CHANGED)
    labels = _dict(_dict(replicaset.get("spec")).get("selector")).get("matchLabels")
    if type(labels) is not dict or not labels:
        raise ValueError("a selector")
    if not all(type(k) is str and type(v) is str for k, v in labels.items()):
        raise ValueError("a selector")
    query = {
        "labelSelector": ",".join(f"{k}={v}" for k, v in labels.items()),
        "fieldSelector": LIVE_ONLY,
    }
    found = []
    for pod in _list(client, f"/api/v1/namespaces/{namespace}/pods", query):
        controller = controller_of(pod)
        if controller is None or controller[1] != "ReplicaSet" or controller[3] != owner.uid:
            continue
        if metadata_of(pod).get("uid") == scope.pod.uid or _phase(pod) in ENDED_PHASES:
            continue
        found.append(pod)
    return found


def _covers(pod: dict[str, Any], session_id: str, isolation: OrderIsolation) -> bool:
    labels = _labels(pod)
    if labels.get(QUARANTINE_LABEL) == session_id:
        return True
    return isolation.form == WIDE and labels.get(TEMPLATE_HASH_LABEL) == isolation.hash


def _earlier(client: ReadClient, namespace: str, session_id: str) -> list[str]:
    """The names of the Calico policies of the namespace evaluated before the session's."""
    ours = policy_name(session_id)
    found = []
    for item in _list(client, policies_path(namespace)):
        name, spec = _name(item), _dict(item.get("spec"))
        if name == ours:
            continue
        order = spec.get("order")  # none: the last of its tier
        if order is not None and type(order) not in (int, float):
            raise ValueError("an order")
        before = order is not None and (order, name) < (POLICY_ORDER, ours)
        if before or spec.get("tier", DEFAULT_TIER) != DEFAULT_TIER:
            found.append(name)
    return sorted(found)


# --- the suspension ------------------------------------------------------------------------------


def _states(pod: Mapping[str, Any], key: str) -> dict[str, dict[str, Any]]:
    return {
        item["name"]: _dict(item.get("state"))
        for item in _items(_dict(pod.get("status")).get(key))
        if type(item.get("name")) is str
    }


def _suspension(pod: Mapping[str, Any], session_id: str) -> dict[str, Any]:
    """The fields of the reading about the stop: the session's stoppers, resumes and sensor, and
    the pod's own containers since."""
    spec = _dict(pod.get("spec"))
    states = _states(pod, "ephemeralContainerStatuses")
    containers = {
        c["name"]: c for c in _items(spec.get("ephemeralContainers")) if type(c.get("name")) is str
    }
    stops, conts = (
        {
            name: _dict(states.get(name, {}).get("terminated"))
            for name in containers
            if re.fullmatch(re.escape(f"{prefix}{session_id}-") + "[1-9]", name)
        }
        for prefix in (_STOP, _CONT)
    )
    stopper, exit_code, finished, started = NO_STOPPER, None, None, None
    if stops:
        last = stops[max(stops, key=lambda name: int(name[-1]))]
        started = parse_stamp(last.get("startedAt"))
        stopper = ENDED if all(stops.values()) else LIVE
    if stopper == ENDED:
        exit_code = _exit_code(last.get("exitCode"))
        # The latest end of any of them: a scan is after the stop only after them all.
        ends = [parse_stamp(end.get("finishedAt")) for end in stops.values()]
        known = [end for end in ends if end is not None]
        finished = max(known) if len(known) == len(ends) else None
    return {
        "sensor": _sensor(spec, containers, states, session_id),
        "stopper": stopper,
        "stopper_exit": exit_code,
        "stopper_finished": finished,
        "resumed": bool(stops) and any(_after(end, started) for end in conts.values()),
        "restarts": _restarts(pod),
        "restarted": bool(stops) and _restarted(pod, started),
    }


def _exit_code(value: object) -> int | None:
    return value if type(value) is int and 0 <= value <= 255 else None


def _after(end: Mapping[str, Any], started: int | None) -> bool:
    """Whether a resume container may have run after the last stopper started: it has not ended,
    or it ended then or later, or nobody can say when."""
    ended = parse_stamp(end.get("finishedAt"))
    return ended is None or started is None or ended >= started


def _restarts(pod: Mapping[str, Any]) -> int:
    total = 0
    for status in _items(_dict(pod.get("status")).get("containerStatuses")):
        count = status.get("restartCount")
        if type(count) is not int or not 0 <= count <= _MAX_RESTARTS:
            raise ValueError("a restart count")
        total += count
    return min(total, _MAX_RESTARTS)


def _restarted(pod: Mapping[str, Any], stopper_started: int | None) -> bool:
    """Whether a container of the pod is not known to have run since before the stopper started:
    both times are whole seconds, so the same second is a doubt, and a doubt is a restart."""
    states = _states(pod, "containerStatuses")
    names = {c.get("name") for c in _items(_dict(pod.get("spec")).get("containers"))}
    if stopper_started is None or not names or set(states) != names:
        return True
    starts = [parse_stamp(_dict(s.get("running")).get("startedAt")) for s in states.values()]
    return any(start is None or start >= stopper_started for start in starts)


def _sensor(
    spec: Mapping[str, Any],
    containers: Mapping[str, dict[str, Any]],
    states: Mapping[str, dict[str, Any]],
    session_id: str,
) -> str | None:
    """The session's sensor of the last generation that runs, by name and by the sensor's uid and
    gid: the name alone can be copied."""
    pod_context = _dict(spec.get("securityContext"))
    best: tuple[int, str] | None = None
    for name, container in containers.items():
        parsed = parse_sensor_name(name)
        if parsed is None or parsed[0] != session_id or "running" not in states.get(name, {}):
            continue
        identity = {**pod_context, **_dict(container.get("securityContext"))}
        if (identity.get("runAsUser"), identity.get("runAsGroup")) != (SENSOR_ID, SENSOR_ID):
            continue
        if best is None or parsed[1] > best[0]:
            best = (parsed[1], name)
    return None if best is None else best[1]


# --- the pins ------------------------------------------------------------------------------------


def _deployment_pin(client: ReadClient, namespace: str, owner: Owner | None) -> str | None:
    if owner is None:
        return None
    found = _found(client, apps_path(namespace, "deployments", owner.name))
    if found is None or metadata_of(found).get("uid") != owner.uid:
        return GONE
    return PINNED if _dict(found.get("spec")).get("paused") is True else OPEN


def _hpa_pin(client: ReadClient, namespace: str, owner: Owner | None) -> str | None:
    if owner is None:
        return None
    for item in _list(client, hpas_path(namespace)):
        metadata = metadata_of(item)
        if (metadata.get("name"), metadata.get("uid")) == (owner.name, owner.uid):
            behavior = _dict(_dict(item.get("spec")).get("behavior"))
            held = all(
                _dict(behavior.get(d)).get("selectPolicy") == _DISABLED
                for d in ("scaleUp", "scaleDown")
            )
            return PINNED if held else OPEN
    return GONE
