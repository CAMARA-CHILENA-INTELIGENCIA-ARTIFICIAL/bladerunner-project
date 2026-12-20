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

**The pin.** It records the prior value on the object itself, in the same patch: the annotation
``bladerunner.io/pin-<session>`` holds canonical JSON (``{"paused":false}``;
``{"scaleDown":"Max","scaleUp":"Max"}`` or ``{"behavior":null}``), and the patch tests the value
it read. A field the object omits is tested against ``null``: RFC 6902 makes a test of a missing
member an error, but the API server's JSON patch (``evanphx/json-patch``) passes a test of
``null`` while the member is absent, and fails it once the member is there. The resource version
is never tested: the HPA controller writes the status at every sync, and that would refuse a pin
for nothing. Each pin answers a ``PinResult``: its code and the prior value, for the session's
evidence (the engine's wiring comes with ``suspend``), from which the release takes it.

A pin is said to be in place (``PINNED``) only while the object holds the pinned value: after a
patch, the answer is read (``*_pin_unverified`` otherwise); with the session's record already
there, nothing is written and the verb answers ``*_pin_present`` only if the object is still
pinned, else ``*_pin_reverted`` (someone undid the pin since, or wrote the record before it: the
session id is visible in the sensor's name). ``*_pin_present`` answers no prior value: the record
is not a value the session read, so the session's evidence keeps the prior value of its first
``*_pinned``. A record of another shape, or longer than any record a pin writes, is
``*_pin_unreadable``; an HPA whose behaviour cannot be read is ``hpa_pin_failed``, as a
Deployment whose ``paused`` is not a boolean is ``deployment_pin_failed``.

**The release** takes the prior value from its caller (the session's evidence), never from the
record. The record is on an object that others with rights on it may annotate, so it is only
compared: one that disagrees (``*_record_differs``), or none while the object is still pinned
(``*_record_missing``: whoever holds it now may be its owner), is declared and the evidence rules. One patch tests the record and the pinned value,
restores the prior value and removes the record; the release is ``*_released`` only once the answer
holds the prior value (``*_release_unverified`` otherwise). A Deployment paused before the pin
stays paused (``deployment_left_paused``), and an HPA whose scaling was disabled before it stays so
(``hpa_left_disabled``), with or without the record. With no record and the object not pinned nothing is written
(``*_pin_absent``: never pinned, or released already), so it can be repeated. If the value is no
longer the pinned one, someone changed it since: the release leaves it as it is, removes its own
record after a test of the value it read, and says so (``*_pin_changed``). With no prior value in
the evidence (``None``) nothing is written to a pinned object. If it has the session's record, or
the caller says the pin may have been applied with no answer (``uncertain``: the record may have been
deleted since), it is ``*_release_prior_unknown``, not done, and a person decides. Otherwise the
session never pinned it: ``*_pin_absent``, with a note that it is held by someone else
(``deployment_still_paused``, ``hpa_still_disabled``).

An HPA with one direction ``Disabled`` is not free either: with no prior value it is as one held in
both, and otherwise it is left as it is, with the note ``hpa_partly_disabled`` unless the prior value
had that direction so.

**The scale** (``spec.replicas``; the HPA's bounds) is never written. The pin answers what it read
(``PinResult.scale``) and the release tells ``note`` what it finds, so the evidence says if someone
changed it meanwhile.

**The Flux annotation** (``k8s.gitops``, ADR-016 item 8) goes in the pin's own patch, on an object
with Flux's labels that has none: ``PinResult.gitops`` says whether it is ours. ``release_gitops``
removes it from both objects before any pin is undone, only where the evidence says it is ours and
it still has our value. One that may be ours or its owner's (``uncertain``) is
``gitops_release_prior_unknown``, not done, whatever the object's labels say now. Flux is not
waited for.

**What the API answers is a code**, never an exception: a 404 of the verb's own object (the
Deployment or the HPA it pins or releases; the pod, for the ReplicaSet's declaration) is
``*_not_applicable``, and a 404 of any other object of the scope, which the check of
``ScopedCluster`` reads, is ``*_failed``: the verb's object may well be there. ``ScopedCluster``
does not fail its check for a pod or an HPA that is gone, so the Deployment is pinned without
its HPA and released after its pod was replaced, anchored on its uid (ADR-016 item 9). A 409 or
422 (a tested value changed since the read) gets one more read and patch and then ``*_failed``,
any other refusal is ``*_failed`` at once, but for a 403 of the HPA's pin, ``hpa_pin_refused``: the
admission admits it only from the value the granter read into the contain Role. A release whose
answer was lost is looked at once more, and is ``*_release_unverified`` if that does not say. A refusal of ``ScopedCluster`` itself (an object of
another uid, a scope that does not match) still raises ``ActionRefused``. The codes
fall in ``PINNED``, ``PIN_FAILURES``, ``RELEASED`` and ``RELEASE_FAILURES``; the rest
(``not_applicable``, ``pin_absent``, ``pin_changed`` and the ReplicaSet's declarations) are
neither.

The admission of the HPA's writes is ``bladerunner-hpa-pin`` (which values, by the contain Role the
granter wrote) with ``bladerunner-actuator-writes`` (which fields).
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Final, TypeGuard, TypeVar

from bladerunner.k8s.client import ApiError, Conflict, Forbidden, KubeError, Unprocessable
from bladerunner.k8s.contain import (
    PART_DEPLOYMENT,
    PART_HPA,
    PART_POD,
    ObjectGone,
    Ops,
    ScopedCluster,
    refused_by_api,
)
from bladerunner.k8s.gitops import DISABLED as FLUX_DISABLED
from bladerunner.k8s.gitops import annotation, held_code, hold_ops, release_ops

PIN_ANNOTATION_PREFIX: Final = "bladerunner.io/pin-"

DEPLOYMENT_PINNED: Final = "deployment_pinned"
DEPLOYMENT_PIN_PRESENT: Final = "deployment_pin_present"
DEPLOYMENT_PIN_REVERTED: Final = "deployment_pin_reverted"
DEPLOYMENT_PIN_UNREADABLE: Final = "deployment_pin_unreadable"
DEPLOYMENT_PIN_UNVERIFIED: Final = "deployment_pin_unverified"
DEPLOYMENT_PIN_FAILED: Final = "deployment_pin_failed"
DEPLOYMENT_PIN_NOT_APPLICABLE: Final = "deployment_pin_not_applicable"
DEPLOYMENT_RELEASED: Final = "deployment_released"
DEPLOYMENT_PIN_ABSENT: Final = "deployment_pin_absent"
DEPLOYMENT_PIN_CHANGED: Final = "deployment_pin_changed"
DEPLOYMENT_LEFT_PAUSED: Final = "deployment_left_paused"
DEPLOYMENT_RECORD_DIFFERS: Final = "deployment_record_differs"
DEPLOYMENT_RECORD_MISSING: Final = "deployment_record_missing"
DEPLOYMENT_STILL_PAUSED: Final = "deployment_still_paused"  # not by this session
DEPLOYMENT_RELEASE_PRIOR_UNKNOWN: Final = "deployment_release_prior_unknown"
DEPLOYMENT_RELEASE_UNVERIFIED: Final = "deployment_release_unverified"
DEPLOYMENT_RELEASE_FAILED: Final = "deployment_release_failed"
DEPLOYMENT_RELEASE_NOT_APPLICABLE: Final = "deployment_release_not_applicable"
HPA_PINNED: Final = "hpa_pinned"
HPA_PIN_PRESENT: Final = "hpa_pin_present"
HPA_PIN_REVERTED: Final = "hpa_pin_reverted"
HPA_PIN_UNREADABLE: Final = "hpa_pin_unreadable"
HPA_PIN_UNVERIFIED: Final = "hpa_pin_unverified"
HPA_PIN_FAILED: Final = "hpa_pin_failed"
HPA_PIN_REFUSED: Final = "hpa_pin_refused"  # by the admission: not the value that was granted
HPA_PIN_NOT_APPLICABLE: Final = "hpa_pin_not_applicable"
HPA_RELEASED: Final = "hpa_released"
HPA_PIN_ABSENT: Final = "hpa_pin_absent"
HPA_PIN_CHANGED: Final = "hpa_pin_changed"
HPA_LEFT_DISABLED: Final = "hpa_left_disabled"
HPA_RECORD_DIFFERS: Final = "hpa_record_differs"
HPA_RECORD_MISSING: Final = "hpa_record_missing"
HPA_STILL_DISABLED: Final = "hpa_still_disabled"  # not by this session
HPA_PARTLY_DISABLED: Final = "hpa_partly_disabled"  # one direction, and not by its prior value
HPA_RELEASE_PRIOR_UNKNOWN: Final = "hpa_release_prior_unknown"
HPA_RELEASE_UNVERIFIED: Final = "hpa_release_unverified"
HPA_RELEASE_FAILED: Final = "hpa_release_failed"
HPA_RELEASE_NOT_APPLICABLE: Final = "hpa_release_not_applicable"
PIN_REPLICASET_NOT_ADMITTED: Final = "pin_replicaset_not_admitted"
PIN_REPLICASET_INEFFECTIVE_NOTREADY: Final = "pin_replicaset_ineffective_notready"
PIN_REPLICASET_NOT_APPLICABLE: Final = "pin_replicaset_not_applicable"
PIN_REPLICASET_NOT_READ: Final = "pin_replicaset_not_read"

PINNED: Final = frozenset({DEPLOYMENT_PINNED, DEPLOYMENT_PIN_PRESENT, HPA_PINNED, HPA_PIN_PRESENT})
PIN_FAILURES: Final = frozenset(
    {
        DEPLOYMENT_PIN_REVERTED,
        DEPLOYMENT_PIN_UNREADABLE,
        DEPLOYMENT_PIN_UNVERIFIED,
        DEPLOYMENT_PIN_FAILED,
        HPA_PIN_REVERTED,
        HPA_PIN_UNREADABLE,
        HPA_PIN_UNVERIFIED,
        HPA_PIN_FAILED,
        HPA_PIN_REFUSED,
    }
)
RELEASED: Final = frozenset(
    {DEPLOYMENT_RELEASED, DEPLOYMENT_LEFT_PAUSED, HPA_RELEASED, HPA_LEFT_DISABLED}
)
RELEASE_FAILURES: Final = frozenset(
    {
        DEPLOYMENT_RELEASE_PRIOR_UNKNOWN,
        DEPLOYMENT_RELEASE_UNVERIFIED,
        DEPLOYMENT_RELEASE_FAILED,
        HPA_RELEASE_PRIOR_UNKNOWN,
        HPA_RELEASE_UNVERIFIED,
        HPA_RELEASE_FAILED,
    }
)

DISABLED: Final = "Disabled"
_DIRECTIONS: Final = ("scaleUp", "scaleDown")
_SELECT_POLICIES: Final = frozenset({"Max", "Min", DISABLED})
_BOTH_DISABLED: Final = {d: DISABLED for d in _DIRECTIONS}
# Longer than any record a pin writes ({"scaleDown":"Disabled","scaleUp":"Disabled"} is 46), and
# short enough that no nesting it can hold reaches the parser's recursion limit.
_RECORD_MAX: Final = 128

Prior = bool | dict[str, str] | None
_T = TypeVar("_T")


@dataclass(frozen=True)
class PinResult:
    """A pin's code and the prior value it recorded: a boolean for the Deployment, the
    ``selectPolicy`` of each direction for the HPA (``{}`` when it had no behaviour), ``None``
    when no prior value is known. ``scale`` is the code of the replicas or bounds a pin that wrote
    found, for the evidence; ``gitops``, what it says of the Flux annotation, on an object with the
    labels of Flux."""

    code: str
    prior: Prior
    scale: str | None = field(default=None, compare=False)
    gitops: str | None = field(default=None, compare=False)

    @property
    def pinned(self) -> bool:
        return self.code in PINNED


def pin_key(session_id: str) -> str:
    """The annotation that records the prior value of the session's pin."""
    return f"{PIN_ANNOTATION_PREFIX}{session_id}"


def _annotations() -> str:
    return "/metadata/annotations"


def _pointer(key: str) -> str:
    return f"{_annotations()}/{key.replace('~', '~0').replace('/', '~1')}"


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
        {"op": "test", "path": _annotations(), "value": None},
        {"op": "add", "path": _annotations(), "value": {key: value}},
    ]


def _parse(text: str) -> dict[str, Any] | None:
    """A record as an object, or None: one that anyone with rights on the object may have
    written, so its size is bounded before it is parsed."""
    if len(text) > _RECORD_MAX:
        return None
    try:
        value = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return value if type(value) is dict else None


def _answered(
    once: Callable[[], _T], own: str, gone: _T, failed: _T, forbidden: _T | None = None
) -> _T:
    """``once``, again after a 409 or 422; what the API answers is a code (see the module)."""
    for retry in (False, True):
        try:
            return once()
        except ObjectGone as exc:  # any other 404 names no object of the verb: an ApiError
            return gone if exc.part == own else failed
        except (Conflict, Unprocessable):
            if retry:
                return failed
        except Forbidden:
            return failed if forbidden is None else forbidden
        except ApiError:
            return failed
    raise AssertionError("unreachable")  # pragma: no cover


def _undone(
    once: Callable[[Callable[[], None]], str],
    own: str,
    gone: str,
    failed: str,
    unverified: str,
) -> str:
    """``once`` of a release, told to call its argument right before it writes; again after a
    409, a 422 or an answer that was lost. A write that may have applied is never ``failed``."""
    sent = maybe = False

    def sending() -> None:
        nonlocal sent
        sent = True

    for _ in range(2):
        sent = False
        try:
            return once(sending)
        except ObjectGone as exc:
            return gone if exc.part == own else failed
        except (Conflict, Unprocessable):
            pass
        except KubeError as exc:
            if refused_by_api(exc):
                break
            maybe = maybe or sent
    return unverified if maybe else failed


def _gitops(
    cluster: ScopedCluster, pin: str, key: str, before: dict[str, Any], after: dict[str, Any]
) -> str | None:
    there = _dict(_dict(before.get("metadata")).get("annotations"))
    records = [k for k in there if k.startswith(PIN_ANNOTATION_PREFIX) and k != key]
    code = held_code(before, after, declared=cluster.declared_flux(pin), another=bool(records))
    return None if code is None else f"{pin}_{code}"


def _unnoted(code: str) -> None:
    del code


# --- the prior value as a note ---------------------------------------------------------------

DEPLOYMENT_PRIOR_PAUSED: Final = "deployment_prior_paused"
DEPLOYMENT_PRIOR_UNPAUSED: Final = "deployment_prior_unpaused"
HPA_PRIOR_NO_BEHAVIOR: Final = "hpa_prior_no_behavior"
_HPA_PRIOR_PREFIX: Final = "hpa_prior_up_"


def prior_note(result: PinResult) -> str | None:
    """The prior value of ``result`` as an identifier code, for the session's evidence (the
    action's notes; ``prior_of`` reads it back for the release): ``deployment_prior_paused`` or
    ``deployment_prior_unpaused``, ``hpa_prior_no_behavior`` or
    ``hpa_prior_up_<policy>_down_<policy>`` (lower case); None when no prior value is known."""
    prior = result.prior
    if type(prior) is bool:
        return DEPLOYMENT_PRIOR_PAUSED if prior else DEPLOYMENT_PRIOR_UNPAUSED
    if prior == {}:
        return HPA_PRIOR_NO_BEHAVIOR
    if _is_policies(prior):
        return f"{_HPA_PRIOR_PREFIX}{prior['scaleUp'].lower()}_down_{prior['scaleDown'].lower()}"
    return None


def prior_of(note: str) -> Prior:
    """The prior value a ``prior_note`` code names, or None for any other text."""
    if note == DEPLOYMENT_PRIOR_PAUSED:
        return True
    if note == DEPLOYMENT_PRIOR_UNPAUSED:
        return False
    if note == HPA_PRIOR_NO_BEHAVIOR:
        return {}
    names = {policy.lower(): policy for policy in _SELECT_POLICIES}
    up, sep, down = note.removeprefix(_HPA_PRIOR_PREFIX).partition("_down_")
    if not note.startswith(_HPA_PRIOR_PREFIX) or not sep or up not in names or down not in names:
        return None
    return {"scaleUp": names[up], "scaleDown": names[down]}


# --- Deployment ------------------------------------------------------------------------------


def _deployment_prior(text: str) -> bool | None:
    value = _parse(text)
    if value is None or set(value) != {"paused"} or type(value["paused"]) is not bool:
        return None
    return bool(value["paused"])


def _paused(found: dict[str, Any]) -> bool | None:
    """``spec.paused`` as served (absent is false), or None when it is not a boolean."""
    value = _dict(found.get("spec")).get("paused", False)
    return value if type(value) is bool else None


def pin_deployment(cluster: ScopedCluster, session_id: str) -> PinResult:
    """``spec.paused: true`` with the prior value recorded in the same patch. See the module."""
    key = pin_key(session_id)

    def once() -> PinResult:
        found = cluster.read_deployment()
        record = _record(found, key)
        if record is not None:
            if _deployment_prior(record) is None:
                return PinResult(DEPLOYMENT_PIN_UNREADABLE, None)
            if _paused(found) is True:
                return PinResult(DEPLOYMENT_PIN_PRESENT, None)
            return PinResult(DEPLOYMENT_PIN_REVERTED, None)
        current = _paused(found)
        if current is None:
            return PinResult(DEPLOYMENT_PIN_FAILED, None)
        value = _canonical({"paused": current})
        answer = cluster.patch_deployment(
            [
                {
                    "op": "test",
                    "path": "/spec/paused",
                    "value": _dict(found.get("spec")).get("paused"),
                },
                {"op": "add", "path": "/spec/paused", "value": True},
                *_record_ops(found, key, value),
                *hold_ops(found, declared=cluster.declared_flux("deployment")),
            ]
        )
        held = _paused(answer) is True and _record(answer, key) == value
        code = DEPLOYMENT_PINNED if held else DEPLOYMENT_PIN_UNVERIFIED
        return PinResult(
            code, current, _replicas(found), _gitops(cluster, "deployment", key, found, answer)
        )

    return _answered(
        once,
        PART_DEPLOYMENT,
        PinResult(DEPLOYMENT_PIN_NOT_APPLICABLE, None),
        PinResult(DEPLOYMENT_PIN_FAILED, None),
    )


def release_deployment(
    cluster: ScopedCluster,
    session_id: str,
    prior: bool | None,
    note: Callable[[str], None] = _unnoted,
    *,
    uncertain: bool = False,
) -> str:
    """Restore ``prior`` (the value the pin answered, from the session's evidence, or None if it
    has none) and remove the record; ``note`` is told if the record differed or was missing, and
    the replicas found. ``uncertain``: the pin may have been applied with no answer. See the
    module."""
    if prior is not None and type(prior) is not bool:
        raise ValueError("the prior value of a Deployment pin is a boolean, or None")
    key = pin_key(session_id)

    def once(sending: Callable[[], None]) -> str:
        found = cluster.read_deployment()
        record = _record(found, key)
        pinned = _paused(found) is True
        _noted(note, _replicas(found))
        if record is None and not pinned:
            return DEPLOYMENT_PIN_ABSENT
        if prior is None and pinned:
            if record is not None or uncertain:
                return DEPLOYMENT_RELEASE_PRIOR_UNKNOWN
            note(DEPLOYMENT_STILL_PAUSED)
            return DEPLOYMENT_PIN_ABSENT
        if record is None:
            note(DEPLOYMENT_RECORD_MISSING)
            if prior:
                return DEPLOYMENT_LEFT_PAUSED
        elif prior is not None and _deployment_prior(record) is not prior:
            note(DEPLOYMENT_RECORD_DIFFERS)
        own, drop = _dropped(key, record)
        if not pinned:
            held = _dict(found.get("spec")).get("paused")
            sending()
            cluster.patch_deployment(
                [*own, {"op": "test", "path": "/spec/paused", "value": held}, *drop]
            )
            return DEPLOYMENT_PIN_CHANGED
        restore: Ops = [{"op": "test", "path": "/spec/paused", "value": True}]
        if not prior:
            restore.append({"op": "replace", "path": "/spec/paused", "value": False})
        sending()
        answer = cluster.patch_deployment([*own, *restore, *drop])
        if _paused(answer) is not prior or _record(answer, key) is not None:
            return DEPLOYMENT_RELEASE_UNVERIFIED
        return DEPLOYMENT_LEFT_PAUSED if prior else DEPLOYMENT_RELEASED

    return _undone(
        once,
        PART_DEPLOYMENT,
        DEPLOYMENT_RELEASE_NOT_APPLICABLE,
        DEPLOYMENT_RELEASE_FAILED,
        DEPLOYMENT_RELEASE_UNVERIFIED,
    )


def _count(value: object) -> int | None:
    return value if type(value) is int and 0 <= value < 10**9 else None


def _replicas(found: dict[str, Any]) -> str | None:
    """``spec.replicas`` as a code, or None when it cannot be read."""
    count = _count(_dict(found.get("spec")).get("replicas"))
    return None if count is None else f"deployment_replicas_{count}"


def _bounds(found: dict[str, Any]) -> str | None:
    """The HPA's ``minReplicas`` (1 when omitted) and ``maxReplicas`` as a code, or None."""
    spec = _dict(found.get("spec"))
    low, high = _count(spec.get("minReplicas", 1)), _count(spec.get("maxReplicas"))
    return None if low is None or high is None else f"hpa_bounds_{low}_{high}"


def _noted(note: Callable[[str], None], code: str | None) -> None:
    if code is not None:
        note(code)


def _dropped(key: str, record: str | None) -> tuple[Ops, Ops]:
    """The test of the session's record as read, and its removal: nothing when there is none."""
    if record is None:
        return [], []
    return (
        [{"op": "test", "path": _pointer(key), "value": record}],
        [{"op": "remove", "path": _pointer(key)}],
    )


# --- HPA -------------------------------------------------------------------------------------


def _hpa_prior(text: str) -> dict[str, str] | None:
    """The prior selectPolicy of each direction, or ``{}`` for an HPA that had no behaviour."""
    value = _parse(text)
    if value == {"behavior": None}:
        return {}
    if not _is_policies(value):
        return None
    return {d: str(value[d]) for d in _DIRECTIONS}


def _is_policies(value: object) -> TypeGuard[dict[str, Any]]:
    return (
        type(value) is dict
        and set(value) == set(_DIRECTIONS)
        and all(type(value[d]) is str and value[d] in _SELECT_POLICIES for d in _DIRECTIONS)
    )


def _select(direction: str) -> str:
    return f"/spec/behavior/{direction}/selectPolicy"


def _policies(behavior: dict[str, Any]) -> dict[str, object] | None:
    """The selectPolicy of each direction, or None unless both directions are there."""
    if any(type(behavior.get(d)) is not dict for d in _DIRECTIONS):
        return None
    return {d: behavior[d].get("selectPolicy") for d in _DIRECTIONS}


def _hpa_pinned(found: dict[str, Any]) -> bool:
    return _policies(_dict(_dict(found.get("spec")).get("behavior"))) == _BOTH_DISABLED


def _still_disabled(found: dict[str, Any]) -> set[str]:
    """The directions ``Disabled``, also of an HPA that has only one of them."""
    behavior = _dict(_dict(found.get("spec")).get("behavior"))
    return {d for d in _DIRECTIONS if _dict(behavior.get(d)).get("selectPolicy") == DISABLED}


def _held(spec: dict[str, Any]) -> Ops:
    """Tests of the behaviour as read, so a release that changes nothing says so exactly."""
    if "behavior" not in spec or type(spec["behavior"]) is not dict:
        return [{"op": "test", "path": "/spec/behavior", "value": spec.get("behavior")}]
    behavior = spec["behavior"]
    return [
        {"op": "test", "path": _select(d), "value": behavior[d].get("selectPolicy")}
        if type(behavior.get(d)) is dict
        else {"op": "test", "path": f"/spec/behavior/{d}", "value": behavior.get(d)}
        for d in _DIRECTIONS
    ]


def pin_hpa(cluster: ScopedCluster, session_id: str) -> PinResult:
    """Both directions ``Disabled``, with the prior policies recorded in the same patch."""
    key = pin_key(session_id)

    def once() -> PinResult:
        found = cluster.read_hpa()
        record = _record(found, key)
        if record is not None:
            if _hpa_prior(record) is None:
                return PinResult(HPA_PIN_UNREADABLE, None)
            if _hpa_pinned(found):
                return PinResult(HPA_PIN_PRESENT, None)
            return PinResult(HPA_PIN_REVERTED, None)
        spec = _dict(found.get("spec"))
        recorded: dict[str, str]
        if "behavior" not in spec:
            recorded, value = {}, _canonical({"behavior": None})
            ops: Ops = [
                {"op": "test", "path": "/spec/behavior", "value": None},
                {
                    "op": "add",
                    "path": "/spec/behavior",
                    "value": {d: {"selectPolicy": DISABLED} for d in _DIRECTIONS},
                },
            ]
        else:
            policies = _policies(_dict(spec["behavior"]))
            if not _is_policies(policies):
                return PinResult(HPA_PIN_FAILED, None)
            recorded = {d: str(policies[d]) for d in _DIRECTIONS}
            value = _canonical(dict(recorded))
            tests: Ops = [
                {"op": "test", "path": _select(d), "value": recorded[d]} for d in _DIRECTIONS
            ]
            pins: Ops = [
                {"op": "replace", "path": _select(d), "value": DISABLED} for d in _DIRECTIONS
            ]
            ops = [*tests, *pins]
        hold = hold_ops(found, declared=cluster.declared_flux("hpa"))
        answer = cluster.patch_hpa([*ops, *_record_ops(found, key, value), *hold])
        held = _hpa_pinned(answer) and _record(answer, key) == value
        code = HPA_PINNED if held else HPA_PIN_UNVERIFIED
        return PinResult(
            code, recorded, _bounds(found), _gitops(cluster, "hpa", key, found, answer)
        )

    return _answered(
        once,
        PART_HPA,
        PinResult(HPA_PIN_NOT_APPLICABLE, None),
        PinResult(HPA_PIN_FAILED, None),
        PinResult(HPA_PIN_REFUSED, None),
    )


def release_hpa(
    cluster: ScopedCluster,
    session_id: str,
    prior: dict[str, str] | None,
    note: Callable[[str], None] = _unnoted,
    *,
    uncertain: bool = False,
) -> str:
    """Restore ``prior`` (the policies the pin answered, from the session's evidence; ``{}``
    removes the behaviour the HPA did not have; None if the evidence has none) and remove the
    record; ``note`` and ``uncertain`` as for the Deployment. See the module."""
    if prior is not None and prior != {} and not _is_policies(prior):
        raise ValueError(
            "the prior value of an HPA pin is {}, a selectPolicy per direction or None"
        )
    key = pin_key(session_id)

    def once(sending: Callable[[], None]) -> str:
        found = cluster.read_hpa()
        record = _record(found, key)
        pinned = _hpa_pinned(found)
        _noted(note, _bounds(found))
        disabled = _still_disabled(found)
        if prior is None and disabled and (record is not None or uncertain):
            return HPA_RELEASE_PRIOR_UNKNOWN
        if not pinned and any((prior or {}).get(d) != DISABLED for d in disabled):
            note(HPA_PARTLY_DISABLED)
        if record is None and not pinned:
            return HPA_PIN_ABSENT
        if prior is None and pinned:
            note(HPA_STILL_DISABLED)
            return HPA_PIN_ABSENT
        if record is None:
            note(HPA_RECORD_MISSING)
            if prior == _BOTH_DISABLED:
                return HPA_LEFT_DISABLED
        elif prior is not None and _hpa_prior(record) != prior:
            note(HPA_RECORD_DIFFERS)
        own, drop = _dropped(key, record)
        if not pinned:
            sending()
            cluster.patch_hpa([*own, *_held(_dict(found.get("spec"))), *drop])
            return HPA_PIN_CHANGED
        tested: Ops = [{"op": "test", "path": _select(d), "value": DISABLED} for d in _DIRECTIONS]
        if prior:
            restore: Ops = [
                {"op": "replace", "path": _select(d), "value": prior[d]} for d in _DIRECTIONS
            ]
        else:
            restore = [{"op": "remove", "path": "/spec/behavior"}]
        sending()
        answer = cluster.patch_hpa([*own, *tested, *restore, *drop])
        spec = _dict(answer.get("spec"))
        restored = (
            _policies(_dict(spec.get("behavior"))) == prior if prior else "behavior" not in spec
        )
        if not restored or _record(answer, key) is not None:
            return HPA_RELEASE_UNVERIFIED
        return HPA_LEFT_DISABLED if prior == _BOTH_DISABLED else HPA_RELEASED

    return _undone(
        once, PART_HPA, HPA_RELEASE_NOT_APPLICABLE, HPA_RELEASE_FAILED, HPA_RELEASE_UNVERIFIED
    )


# --- the Flux annotation ---------------------------------------------------------------------

GITOPS_RELEASED: Final = "gitops_released"
GITOPS_ABSENT: Final = "gitops_absent"
GITOPS_CHANGED: Final = "gitops_changed"  # another value than ours, left as it is
GITOPS_NOT_NEEDED: Final = "gitops_not_needed"  # none of ours
GITOPS_NOT_APPLICABLE: Final = "gitops_release_not_applicable"  # the object is gone
GITOPS_PRIOR_UNKNOWN: Final = "gitops_release_prior_unknown"
GITOPS_UNVERIFIED: Final = "gitops_release_unverified"
GITOPS_FAILED: Final = "gitops_release_failed"


def release_gitops(cluster: ScopedCluster, pin: str, *, ours: bool, uncertain: bool = False) -> str:
    """Remove the Flux annotation from the object of ``pin`` (``deployment`` or ``hpa``) if it is
    ``ours`` by the evidence; ``uncertain``: a pin whose answer was lost may have written it. See the
    module."""
    if not ours and not uncertain:
        return GITOPS_NOT_NEEDED
    of_deployment = pin == "deployment"
    read = cluster.read_deployment if of_deployment else cluster.read_hpa
    patch = cluster.patch_deployment if of_deployment else cluster.patch_hpa

    def once(sending: Callable[[], None]) -> str:
        found = read()
        value = annotation(found)
        if value is None:
            return GITOPS_ABSENT
        if value != FLUX_DISABLED:
            return GITOPS_CHANGED
        if not ours:  # whatever its labels say now: they are a hint to write it, not to rule it out
            return GITOPS_PRIOR_UNKNOWN
        sending()
        answer = patch(release_ops())
        return GITOPS_RELEASED if annotation(answer) is None else GITOPS_UNVERIFIED

    return _undone(
        once,
        PART_DEPLOYMENT if of_deployment else PART_HPA,
        GITOPS_NOT_APPLICABLE,
        GITOPS_FAILED,
        GITOPS_UNVERIFIED,
    )


# --- ReplicaSet ------------------------------------------------------------------------------


def _ready(pod: dict[str, Any]) -> bool:
    conditions = _dict(pod.get("status")).get("conditions")
    if type(conditions) is not list:
        return False
    return any(
        type(c) is dict and c.get("type") == "Ready" and c.get("status") == "True"
        for c in conditions
    )


def pin_replicaset(cluster: ScopedCluster, session_id: str) -> PinResult:
    """Declare why the ReplicaSet is not pinned; never write. See the module."""
    del session_id  # nothing is recorded: nothing is written

    def once() -> PinResult:
        if not _ready(cluster.read_pod()):
            return PinResult(PIN_REPLICASET_INEFFECTIVE_NOTREADY, None)
        return PinResult(PIN_REPLICASET_NOT_ADMITTED, None)

    gone = PinResult(PIN_REPLICASET_NOT_APPLICABLE, None)
    return _answered(once, PART_POD, gone, PinResult(PIN_REPLICASET_NOT_READ, None))
