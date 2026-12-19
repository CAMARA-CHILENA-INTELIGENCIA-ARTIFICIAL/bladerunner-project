# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The pins of rung 1 and their release (ADR-013 items 1 and 5, ADR-016 items 5 and 9).

Each verb reads its object through ``ScopedCluster`` (the order's scope, by name and uid) and
writes it with one JSON patch, which ``ScopedCluster`` starts with a test of the object's uid:

* ``pin_deployment``: ``spec.paused: true``, which holds template rollouts only (ADR-013 item 1);
* ``pin_hpa``: ``selectPolicy: Disabled`` in both directions of the HPA's behaviour, every other
  field as it was (ADR-015 item 6 as amended on 2026-12-14: the actuator never moves
  ``minReplicas`` or ``maxReplicas``). An HPA with no behaviour gets both directions with
  ``Disabled`` only, and the API fills in the rest;
* ``pin_replicaset`` writes nothing. The pod deletion cost is not admitted (same amendment: with a
  scale-down it would let the ReplicaSet remove the quarantined pod), so the verb only declares
  that the ReplicaSet is not pinned, and why: ``pin_replicaset_ineffective_notready`` for a pod
  that is not Ready (deletion cost would not protect it either), ``pin_replicaset_not_admitted``
  otherwise. It never says pinned.

The pin records the prior value on the object itself, in the same patch: the annotation
``bladerunner.io/pin-<session>`` holds canonical JSON (``{"paused":false}``;
``{"scaleDown":"Max","scaleUp":"Max"}`` or ``{"behavior":null}``). The patch tests the prior
value it read; a field the object omits cannot be tested in a JSON patch, so then it tests the
object's ``resourceVersion``. A record already there is never overwritten: a second pin would
record the pinned value as the prior one (``*_pin_present``), and a record of another shape is
not read as a prior value (``*_pin_unreadable``): nothing is written.

A release tests the record and that the pinned value is still the one the pin wrote, restores
the prior value and removes the record, in one patch. Without a record it writes nothing
(``*_pin_absent``: never pinned, or released already), so it can be repeated. If the value is no
longer the pinned one, someone changed it since: the release leaves it as it is, removes its own
record and says so (``*_pin_changed``). A Deployment that was paused before the pin stays paused.

The record sits on an object that others with rights on it may annotate: it bounds a release to
the shape of a prior value, not to the value the pin read. ADR-016 item 9 asks the granter to
keep the HPA's prior behaviour in the contain Role for the admission of its release; until then
the release of the HPA pin is refused by ``bladerunner-actuator-writes``, which admits only the
pin (``SECURITY.md``).
"""

from __future__ import annotations

import json
from typing import Any, Final

from bladerunner.k8s.contain import Ops, ScopedCluster

PIN_ANNOTATION_PREFIX: Final = "bladerunner.io/pin-"

DEPLOYMENT_PINNED: Final = "deployment_pinned"
DEPLOYMENT_PIN_PRESENT: Final = "deployment_pin_present"
DEPLOYMENT_PIN_UNREADABLE: Final = "deployment_pin_unreadable"
DEPLOYMENT_RELEASED: Final = "deployment_released"
DEPLOYMENT_PIN_ABSENT: Final = "deployment_pin_absent"
DEPLOYMENT_PIN_CHANGED: Final = "deployment_pin_changed"
HPA_PINNED: Final = "hpa_pinned"
HPA_PIN_PRESENT: Final = "hpa_pin_present"
HPA_PIN_UNREADABLE: Final = "hpa_pin_unreadable"
HPA_PIN_NOT_APPLICABLE: Final = "hpa_pin_not_applicable"
HPA_RELEASED: Final = "hpa_released"
HPA_PIN_ABSENT: Final = "hpa_pin_absent"
HPA_PIN_CHANGED: Final = "hpa_pin_changed"
PIN_REPLICASET_NOT_ADMITTED: Final = "pin_replicaset_not_admitted"
PIN_REPLICASET_INEFFECTIVE_NOTREADY: Final = "pin_replicaset_ineffective_notready"

DISABLED: Final = "Disabled"
_DIRECTIONS: Final = ("scaleUp", "scaleDown")
_SELECT_POLICIES: Final = frozenset({"Max", "Min", DISABLED})
_ANNOTATIONS: Final = "/metadata/annotations"


def pin_key(session_id: str) -> str:
    """The annotation that records the prior value of the session's pin."""
    return f"{PIN_ANNOTATION_PREFIX}{session_id}"


def _pointer(key: str) -> str:
    return f"{_ANNOTATIONS}/{key.replace('~', '~0').replace('/', '~1')}"


def _canonical(value: dict[str, object]) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _dict(value: object) -> dict[str, Any]:
    return value if type(value) is dict else {}


def _record(found: dict[str, Any], key: str) -> str | None:
    """The session's record on ``found``: its text, or None when there is none."""
    annotations = _dict(found.get("metadata")).get("annotations")
    if type(annotations) is not dict or key not in annotations:
        return None
    value = annotations[key]
    return value if type(value) is str else ""


def _record_ops(found: dict[str, Any], key: str, value: str) -> Ops:
    """Add the record: under the annotations map, or the map itself while there is none."""
    if type(_dict(found.get("metadata")).get("annotations")) is dict:
        return [{"op": "add", "path": _pointer(key), "value": value}]
    return [
        {"op": "test", "path": _ANNOTATIONS, "value": None},
        {"op": "add", "path": _ANNOTATIONS, "value": {key: value}},
    ]


def _version_test(found: dict[str, Any]) -> Ops:
    version = _dict(found.get("metadata")).get("resourceVersion")
    if type(version) is not str or not version:
        raise ValueError("the object has no resourceVersion")
    return [{"op": "test", "path": "/metadata/resourceVersion", "value": version}]


def _parse(text: str) -> dict[str, Any] | None:
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return value if type(value) is dict else None


# --- Deployment ------------------------------------------------------------------------------


def _deployment_prior(text: str) -> bool | None:
    value = _parse(text)
    if value is None or set(value) != {"paused"} or type(value["paused"]) is not bool:
        return None
    return bool(value["paused"])


def pin_deployment(cluster: ScopedCluster, session_id: str) -> str:
    """``spec.paused: true`` with the prior value recorded in the same patch. See the module."""
    found = cluster.read_deployment()
    key = pin_key(session_id)
    record = _record(found, key)
    if record is not None:
        if _deployment_prior(record) is None:
            return DEPLOYMENT_PIN_UNREADABLE
        return DEPLOYMENT_PIN_PRESENT
    spec = _dict(found.get("spec"))
    if "paused" in spec:
        prior = spec["paused"]
        if type(prior) is not bool:
            raise ValueError("spec.paused is not a boolean")
        tested: Ops = [{"op": "test", "path": "/spec/paused", "value": prior}]
    else:
        prior, tested = False, _version_test(found)
    ops: Ops = [
        *tested,
        {"op": "add", "path": "/spec/paused", "value": True},
        *_record_ops(found, key, _canonical({"paused": prior})),
    ]
    cluster.patch_deployment(ops)
    return DEPLOYMENT_PINNED


def release_deployment(cluster: ScopedCluster, session_id: str) -> str:
    """Restore the Deployment's prior ``paused`` and remove the record. See the module."""
    found = cluster.read_deployment()
    key = pin_key(session_id)
    record = _record(found, key)
    if record is None:
        return DEPLOYMENT_PIN_ABSENT
    prior = _deployment_prior(record)
    if prior is None:
        return DEPLOYMENT_PIN_UNREADABLE
    own: Ops = [{"op": "test", "path": _pointer(key), "value": record}]
    drop: Ops = [{"op": "remove", "path": _pointer(key)}]
    if _dict(found.get("spec")).get("paused") is not True:
        cluster.patch_deployment([*own, *drop])
        return DEPLOYMENT_PIN_CHANGED
    restore: Ops = []
    if prior is not True:
        restore = [
            {"op": "test", "path": "/spec/paused", "value": True},
            {"op": "replace", "path": "/spec/paused", "value": prior},
        ]
    cluster.patch_deployment([*own, *restore, *drop])
    return DEPLOYMENT_RELEASED


# --- HPA -------------------------------------------------------------------------------------


def _hpa_prior(text: str) -> dict[str, str] | None:
    """The prior selectPolicy of each direction, or ``{}`` for an HPA that had no behaviour."""
    value = _parse(text)
    if value == {"behavior": None}:
        return {}
    if (
        value is None
        or set(value) != set(_DIRECTIONS)
        or any(value[d] not in _SELECT_POLICIES for d in _DIRECTIONS)
    ):
        return None
    return {d: str(value[d]) for d in _DIRECTIONS}


def _select(direction: str) -> str:
    return f"/spec/behavior/{direction}/selectPolicy"


def _policies(behavior: dict[str, Any]) -> dict[str, object] | None:
    """The selectPolicy of each direction, or None unless both directions are there."""
    if any(type(behavior.get(d)) is not dict for d in _DIRECTIONS):
        return None
    return {d: behavior[d].get("selectPolicy") for d in _DIRECTIONS}


def pin_hpa(cluster: ScopedCluster, session_id: str) -> str:
    """Both directions ``Disabled``, with the prior policies recorded in the same patch."""
    found = cluster.read_hpa()
    key = pin_key(session_id)
    record = _record(found, key)
    if record is not None:
        return HPA_PIN_UNREADABLE if _hpa_prior(record) is None else HPA_PIN_PRESENT
    spec = _dict(found.get("spec"))
    if "behavior" not in spec:
        disabled = {"selectPolicy": DISABLED}
        ops: Ops = [
            *_version_test(found),
            {
                "op": "add",
                "path": "/spec/behavior",
                "value": {d: dict(disabled) for d in _DIRECTIONS},
            },
            *_record_ops(found, key, _canonical({"behavior": None})),
        ]
        cluster.patch_hpa(ops)
        return HPA_PINNED
    policies = _policies(_dict(spec["behavior"]))
    if policies is None or any(p not in _SELECT_POLICIES for p in policies.values()):
        return HPA_PIN_NOT_APPLICABLE
    tests: Ops = [{"op": "test", "path": _select(d), "value": policies[d]} for d in _DIRECTIONS]
    pins: Ops = [{"op": "replace", "path": _select(d), "value": DISABLED} for d in _DIRECTIONS]
    ops = [*tests, *pins, *_record_ops(found, key, _canonical(policies))]
    cluster.patch_hpa(ops)
    return HPA_PINNED


def release_hpa(cluster: ScopedCluster, session_id: str) -> str:
    """Restore the HPA's prior policies (or remove the behaviour it did not have) and remove the
    record. See the module: the admission of this write is not there yet."""
    found = cluster.read_hpa()
    key = pin_key(session_id)
    record = _record(found, key)
    if record is None:
        return HPA_PIN_ABSENT
    prior = _hpa_prior(record)
    if prior is None:
        return HPA_PIN_UNREADABLE
    own: Ops = [{"op": "test", "path": _pointer(key), "value": record}]
    drop: Ops = [{"op": "remove", "path": _pointer(key)}]
    policies = _policies(_dict(_dict(found.get("spec")).get("behavior")))
    if policies != {d: DISABLED for d in _DIRECTIONS}:
        cluster.patch_hpa([*own, *drop])
        return HPA_PIN_CHANGED
    pinned: Ops = [{"op": "test", "path": _select(d), "value": DISABLED} for d in _DIRECTIONS]
    if prior:
        restore: Ops = [
            {"op": "replace", "path": _select(d), "value": prior[d]} for d in _DIRECTIONS
        ]
    else:
        restore = [{"op": "remove", "path": "/spec/behavior"}]
    cluster.patch_hpa([*own, *pinned, *restore, *drop])
    return HPA_RELEASED


# --- ReplicaSet ------------------------------------------------------------------------------


def _ready(pod: dict[str, Any]) -> bool:
    conditions = _dict(pod.get("status")).get("conditions")
    if type(conditions) is not list:
        return False
    return any(
        type(c) is dict and c.get("type") == "Ready" and c.get("status") == "True"
        for c in conditions
    )


def pin_replicaset(cluster: ScopedCluster, session_id: str) -> str:
    """Declare why the ReplicaSet is not pinned; never write. See the module."""
    del session_id  # nothing is recorded: nothing is written
    if not _ready(cluster.read_pod()):
        return PIN_REPLICASET_INEFFECTIVE_NOTREADY
    return PIN_REPLICASET_NOT_ADMITTED
