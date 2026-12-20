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
* the Calico policies of the namespace evaluated before ours (a lower order, the same order and an
  earlier name, an order that cannot be read, or any tier that is not the default one), and which of
  them may let traffic through (ADR-016, amendment of 2026-12-19): one with any rule that is not
  plainly ``Deny`` or ``Log``, unless its selector asks, with an equality, for another value of a
  label that the target and its replicas have. Anything else about a selector counts as applying;
* whether the Deployment and the HPA of the scope still hold their pins.

A ReplicaSet that is gone or selects by expressions alone, and a list that does not fit, leave
their own fact unknown
(``others_known``, ``earlier_known``, ``unread``) and the others stand: whoever deletes a ReplicaSet
or fills a list does not hide what the pod, its label and the policy say. An API error or an answer
of another shape (``ValueError``) raises: the granter answers the code and no reading, and the
engine holds the containment unverified."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any, Final

from bladerunner.hunt.sensor_names import parse_sensor_name
from bladerunner.k8s.client import NotFound
from bladerunner.k8s.contain_scope import (
    ReadClient,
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
    UNREAD,
    Reading,
)

SENSOR_ID: Final = 61000  # k8s.suspend's, which a test keeps equal
_DISABLED: Final = "Disabled"
_CLOSES: Final = frozenset({"Deny", "Log"})  # the rule actions that let nothing through
# One clause of a Calico selector: a label equal to a quoted value.
_EQUALS: Final = re.compile(r"""^\s*([A-Za-z0-9._/-]+)\s*==\s*(?:'([^'"&|]*)'|"([^'"&|]*)")\s*$""")
_STOP: Final = "br-stop-"
_CONT: Final = "br-cont-"


class ListTooLong(Exception):
    """A list that does not fit says nothing whole."""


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
    others, others_known = _others(client, namespace, scope)
    if target == RECREATED and pod is not None and _phase(pod) not in ENDED_PHASES:
        uid = metadata_of(pod).get("uid")
        others = [pod, *(p for p in others if metadata_of(p).get("uid") != uid)]
    open_ones = [p for p in others if policy != IN_PLACE or not _covers(p, session_id, isolation)]
    labels = [_labels(p) for p in ([] if ours is None else [ours]) + others]
    earlier, earlier_open, earlier_known = _earlier(client, namespace, session_id, labels)
    return Reading(
        target=target,
        labelled=ours is not None and _labels(ours).get(QUARANTINE_LABEL) == session_id,
        policy=policy,
        others=len(others),
        others_open=len(open_ones),
        other_pods=tuple(_name(p) for p in others[:MAX_NAMES]),
        others_known=others_known,
        earlier=len(earlier),
        earlier_policies=tuple(earlier[:MAX_NAMES]),
        earlier_open=earlier_open,
        earlier_known=earlier_known,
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


def _others(
    client: ReadClient, namespace: str, scope: ContainScope
) -> tuple[list[dict[str, Any]], bool]:
    """The live pods, but for the target, that the target's ReplicaSet owns, and whether they are
    known: without its ReplicaSet, with a selector that has no ``matchLabels``, or in a list that does
    not fit, they are not."""
    owner = scope.replicaset
    if owner is None:
        return [], True
    replicaset = _found(client, apps_path(namespace, "replicasets", owner.name))
    if replicaset is None:
        return [], False
    uid = metadata_of(replicaset).get("uid")
    if type(uid) is not str:
        raise ValueError("a ReplicaSet")
    if uid != owner.uid:
        return [], False
    labels = _dict(_dict(replicaset.get("spec")).get("selector")).get("matchLabels")
    if type(labels) is not dict or not labels:
        return [], False  # only expressions, say: anyone who may write one chooses its selector
    if not all(type(k) is str and type(v) is str for k, v in labels.items()):
        raise ValueError("a selector")
    query = {
        "labelSelector": ",".join(f"{k}={v}" for k, v in labels.items()),
        "fieldSelector": LIVE_ONLY,
    }
    try:
        pods = _list(client, f"/api/v1/namespaces/{namespace}/pods", query)
    except ListTooLong:
        return [], False
    found = []
    for pod in pods:
        controller = controller_of(pod)
        if controller is None or controller[1] != "ReplicaSet" or controller[3] != owner.uid:
            continue
        if metadata_of(pod).get("uid") == scope.pod.uid or _phase(pod) in ENDED_PHASES:
            continue
        found.append(pod)
    return found, True


def _covers(pod: dict[str, Any], session_id: str, isolation: OrderIsolation) -> bool:
    labels = _labels(pod)
    if labels.get(QUARANTINE_LABEL) == session_id:
        return True
    return isolation.form == WIDE and labels.get(TEMPLATE_HASH_LABEL) == isolation.hash


def _earlier(
    client: ReadClient, namespace: str, session_id: str, pods: Sequence[Mapping[str, Any]]
) -> tuple[list[str], int, bool]:
    """The names of the Calico policies of the namespace evaluated before the session's, first
    those that may let traffic of ``pods`` (their labels) through; how many those are; and whether
    the list fitted."""
    ours = policy_name(session_id)
    try:
        items = _list(client, policies_path(namespace))
    except ListTooLong:
        return [], 0, False
    opens: list[str] = []
    closes: list[str] = []
    for item in items:
        name, spec = _name(item), _dict(item.get("spec"))
        if name == ours or not _before(spec, name, ours):
            continue
        (opens if _permits(spec) and _may_apply(spec, pods) else closes).append(name)
    return [*sorted(opens), *sorted(closes)], len(opens), True


def _before(spec: Mapping[str, Any], name: str, ours: str) -> bool:
    if spec.get("tier", DEFAULT_TIER) != DEFAULT_TIER:
        return True
    order = spec.get("order")  # none: the last of its tier
    if order is None:
        return False
    return type(order) not in (int, float) or (order, name) < (POLICY_ORDER, ours)


def _permits(spec: Mapping[str, Any]) -> bool:
    """Whether a rule of a policy may let something through: any that is not plainly a ``Deny``
    or a ``Log``."""
    for direction in ("ingress", "egress"):
        rules = spec.get(direction)
        if rules is None:
            continue
        if type(rules) is not list:
            return True
        if any(type(rule) is not dict or rule.get("action") not in _CLOSES for rule in rules):
            return True
    return False


def _may_apply(spec: Mapping[str, Any], pods: Sequence[Mapping[str, Any]]) -> bool:
    """False only when the selector, a conjunction of equalities, asks for another value of a
    label that each of ``pods`` has. A label a pod lacks proves nothing: Calico adds its own."""
    selector = spec.get("selector")
    if type(selector) is not str:
        return True
    clauses = [_EQUALS.match(part) for part in selector.split("&&")]
    wanted = [(c.group(1), c.group(2) or c.group(3) or "") for c in clauses if c is not None]
    if len(wanted) != len(clauses):
        return True
    return not pods or any(all(p.get(k, v) == v for k, v in wanted) for p in pods)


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
        **_restarts(pod, started if stops else None, bool(stops)),
    }


def _exit_code(value: object) -> int | None:
    return value if type(value) is int and 0 <= value <= 255 else None


def _after(end: Mapping[str, Any], started: int | None) -> bool:
    """Whether a resume container may have run after the last stopper started: it has not ended,
    or it ended then or later, or nobody can say when."""
    ended = parse_stamp(end.get("finishedAt"))
    return ended is None or started is None or ended >= started


def _restarts(pod: Mapping[str, Any], stopper_started: int | None, asked: bool) -> dict[str, bool]:
    """Whether a container of the pod, or one of its init containers (a native sidecar goes on
    running), started after the stopper did; and whether one is not known to have run, or to have
    ended, before it. The times are whole seconds, so the same second is a doubt. A doubt is not a
    restart: nothing is said to be lost on it."""
    restarted = unknown = False
    for spec, status in (
        ("containers", "containerStatuses"),
        ("initContainers", "initContainerStatuses"),
    ):
        states = _states(pod, status)
        for container in _items(_dict(pod.get("spec")).get(spec)) if asked else []:
            name = container.get("name")
            state = states.get(name, {}) if type(name) is str else {}
            started = parse_stamp(_dict(state.get("running")).get("startedAt"))
            ended = parse_stamp(_dict(state.get("terminated")).get("finishedAt"))
            last = started if "running" in state else ended
            if stopper_started is None or last is None:
                unknown = True
            elif started is not None and started > stopper_started:
                restarted = True
            elif last >= stopper_started:
                unknown = True
    return {"restarted": restarted, "restart_unknown": unknown}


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
    try:
        hpas = _list(client, hpas_path(namespace))
    except ListTooLong:
        return UNREAD
    for item in hpas:
        metadata = metadata_of(item)
        if (metadata.get("name"), metadata.get("uid")) == (owner.name, owner.uid):
            behavior = _dict(_dict(item.get("spec")).get("behavior"))
            held = all(
                _dict(behavior.get(d)).get("selectPolicy") == _DISABLED
                for d in ("scaleUp", "scaleDown")
            )
            return PINNED if held else OPEN
    return GONE
