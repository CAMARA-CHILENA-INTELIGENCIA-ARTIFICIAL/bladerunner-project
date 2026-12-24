# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What the pod held right before an action: ``pre_action_evidence`` (ADR-016 item 10, D17).

The session keeps the last ``(pod, inventory)`` it stored (``read_inventory``). The bound policy
engine's ``authorize`` writes ``pre_action_evidence`` right before the transition
(``pre_action_payload``): the citation of that inventory, its age and its totals, or
``no_evidence`` with the reason, and the action goes on. Containing blind at a reversible rung is
the smaller harm; what is never done is to leave it unsaid.

* ``no_inventory``: none reached the session.
* ``inventory_dropped``: the last one did and was not stored (the session's limits), and there is
  no fresh one from before. One over the engine's size or quota never reaches the session: the
  controller declares it (``inventory_dropped``, ``evidence_quota``).
* ``inventory_unreadable``: the last one has no list of processes (its redaction was refused or
  lost).
* ``inventory_undated``: it carries a time of the sensor that is not one.
* ``inventory_stale``: it is older than ``INVENTORY_FRESH_S``.

* ``inventory_pod_unknown``: it does not name its pod.
* ``inventory_other_pod``: it names another one than the target, by uid (``pod_uid``): a pod made
  again under the same name. The uid is the controller's, of the pod it attached the sensor to.

It is cited only if it is the target's. Its age is the largest of three readings: the session's monotonic
clock since it was stored, the wall clock since it was accepted, and the wall clock since the
sensor's own stamp. So a log read late, a slow store or a clock that stepped can only make it
older. ``origin`` is ``controller``: the inventory reaches the engine through the controller, and
a compromised one can forge it.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Final

PRE_ACTION_EVIDENCE: Final = "pre_action_evidence"
INVENTORY: Final = ("pod", "inventory")
INVENTORY_INTERVAL_S: Final = 60.0  # podsensor.sensor.INVENTORY_S
# Two intervals (ADR-016 item 10): one inventory may be lost or late, and the next one still
# answers; with two missing nobody knows what the pod holds now.
INVENTORY_FRESH_S: Final = 2 * INVENTORY_INTERVAL_S
ORIGIN: Final = "controller"


@dataclass(frozen=True)
class Inventory:
    """The last inventory stored: where it is, when it is from and what it counts."""

    citation: str
    stored_mono: float
    accepted_at: float | None  # epoch seconds; None if the session did not say
    stamped: bool  # whether it carries a time of the sensor
    stamp: float | None  # that time in epoch seconds, or None if it is not one
    sensor: str | None
    readable: bool
    processes_total: int | None
    connections_total: int | None
    truncated: bool | None
    pod_uid: str | None


def _count(value: object) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _text(value: object) -> str | None:
    """What a normalized text quotes, if it is whole and not empty."""
    if not isinstance(value, Mapping) or value.get("truncated") is not False:
        return None
    quoted = value.get("quoted")
    return quoted if type(quoted) is str and quoted else None


def _stamp(value: object) -> float | None:
    """The sensor's time out of its untrusted text, if it is a finite number."""
    quoted = value.get("quoted") if isinstance(value, Mapping) else None
    try:
        stamp = float(quoted) if type(quoted) is str else math.nan
    except ValueError:
        return None
    return stamp if math.isfinite(stamp) else None


def read_inventory(
    citation: str, stored: object, accepted: Mapping[str, object], now_mono: float
) -> Inventory:
    """What the session keeps of an inventory it stored: ``stored`` is the event as the evidence
    holds it (or its ``Redacted``) and ``accepted`` the session's own words about it."""
    event = getattr(stored, "content", stored)
    event = event if isinstance(event, Mapping) else {}
    fields = event.get("fields")
    fields = fields if isinstance(fields, Mapping) else {}
    at, sensor = accepted.get("accepted_at"), accepted.get("sensor")
    truncated = fields.get("truncated")
    return Inventory(
        citation=citation,
        stored_mono=now_mono,
        accepted_at=datetime.fromisoformat(at).timestamp() if type(at) is str else None,
        stamped="observed_at" in event,
        stamp=_stamp(event.get("observed_at")),
        sensor=sensor if type(sensor) is str else None,
        readable=type(fields.get("processes")) is list,
        processes_total=_count(fields.get("processes_total")),
        connections_total=_count(fields.get("connections_total")),
        truncated=truncated if type(truncated) is bool else None,
        pod_uid=_text(fields.get("pod_uid")),
    )


def _age(found: Inventory, now_wall: datetime, now_mono: float) -> float:
    wall = now_wall.timestamp()
    ages = [now_mono - found.stored_mono]
    ages += [wall - at for at in (found.accepted_at, found.stamp) if at is not None]
    return round(max(ages), 3)


def _reason(
    found: Inventory | None, target_uid: str, age: float | None, dropped: bool
) -> str | None:
    """Why ``found`` is no evidence of what the target holds now, if it is not."""
    if found is None:
        return "inventory_dropped" if dropped else "no_inventory"
    if not found.readable:
        return "inventory_unreadable"
    if found.pod_uid is None:
        return "inventory_pod_unknown"
    if found.pod_uid != target_uid:
        return "inventory_other_pod"
    if age is None:
        return "inventory_undated"
    if age > INVENTORY_FRESH_S:
        return "inventory_dropped" if dropped else "inventory_stale"
    return None


def pre_action_payload(
    decision_id: str,
    target_uid: str,
    found: Inventory | None,
    now_wall: datetime,
    now_mono: float,
    *,
    dropped: bool = False,
) -> dict[str, object]:
    """The payload of ``pre_action_evidence`` for ``decision_id`` on the pod ``target_uid``;
    ``dropped``: an inventory came after ``found`` and was not stored. See the module."""
    undated = found is None or (found.stamped and found.stamp is None)
    age = None if found is None or undated else _age(found, now_wall, now_mono)
    reason = _reason(found, target_uid, age, dropped)
    cited = found if found is not None and found.pod_uid == target_uid else None
    return {
        "decision_id": decision_id,
        "evidence": "inventory" if reason is None else "no_evidence",
        "reason": reason,
        "inventory": cited.citation if cited else None,
        "age_s": age if cited else None,
        "sensor": cited.sensor if cited else None,
        "pod_uid": found.pod_uid if found is not None else None,
        "origin": ORIGIN,
        "processes_total": cited.processes_total if cited else None,
        "connections_total": cited.connections_total if cited else None,
        "truncated": cited.truncated if cited else None,
    }
