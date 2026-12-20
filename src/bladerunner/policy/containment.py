# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What the granter reads again of a containment (ADR-016 item 7).

``Reading`` is the granter's answer to ``check_containment``: facts of its own reads of the API,
none of them a judgement and none of them the suspect's word. It goes from one process to the
other as ``answer()`` and comes back through ``Reading.read``, which takes exactly its fields and
shapes, or nothing: a reading of another shape is no reading."""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

# The target pod, by the name and uid of the contain Role.
RUNNING: Final = "running"
ENDED: Final = "ended"  # Failed or Succeeded: an evicted pod keeps its uid
NOT_RUNNING: Final = "not_running"  # any other phase
RECREATED: Final = "recreated"  # another uid under the name
GONE: Final = "gone"
# The session's isolation policy, against the form of the order.
IN_PLACE: Final = "in_place"
MISSING: Final = "missing"
DIFFERS: Final = "differs"
# The session's stoppers.
NO_STOPPER: Final = "none"
LIVE: Final = "live"
# A pin of an object of the scope (GONE if it is no longer there under its uid).
PINNED: Final = "pinned"
OPEN: Final = "open"
UNREAD: Final = "unread"  # the list that would say it did not fit

# The granter's code for a reading it has no place for now (``k8s.granter.MAX_READINGS``).
READINGS_BUSY: Final = "readings_busy"
MAX_NAMES: Final = 5  # names answered of each list; the counts are whole
_MAX_COUNT: Final = 10_000
_MAX_SECONDS: Final = 10**11
_MAX_EXIT: Final = 255
_NAME: Final = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_SENSOR: Final = re.compile(r"^br-sensor-hs-[0-9a-f]{16}(-[1-9])?$")
_TARGETS: Final = frozenset({RUNNING, ENDED, NOT_RUNNING, RECREATED, GONE})
_POLICIES: Final = frozenset({IN_PLACE, MISSING, DIFFERS})
_STOPPERS: Final = frozenset({NO_STOPPER, LIVE, ENDED})
_PINS: Final = frozenset({PINNED, OPEN, GONE, UNREAD})


def _whole(value: object, most: int) -> bool:
    return type(value) is int and 0 <= value <= most


def _names(value: object, total: int) -> bool:
    return (
        type(value) is tuple
        and len(value) == min(total, MAX_NAMES)
        and all(type(name) is str and _NAME.fullmatch(name) is not None for name in value)
    )


def _known(value: object, values: frozenset[str]) -> bool:
    return type(value) is str and value in values


@dataclass(frozen=True)
class Reading:
    """What one ``check_containment`` found. ``ValueError`` for a field of another shape. A fact
    that could not be known does not take the others away: it has its own flag."""

    target: str
    labelled: bool  # the pod carries this session's quarantine label
    policy: str
    others: int  # the other live pods of the target's ReplicaSet (and one recreated under its name)
    others_open: int  # those the session's policy does not cover
    other_pods: tuple[str, ...]
    others_known: bool  # False: the ReplicaSet is gone or its pods do not fit in a list
    earlier: int  # Calico policies of the namespace evaluated before ours
    earlier_policies: tuple[str, ...]  # those that may let traffic through first
    earlier_open: int  # those that may apply to the pod and have a rule that does not only deny
    earlier_known: bool  # False: the policies do not fit in a list, and none is counted
    shared: bool  # shareProcessNamespace: without it the sensor's count says nothing
    sensor: str | None  # the session's last running sensor container in that pod
    stopper: str
    stopper_exit: int | None  # None: no exit code could be read
    stopper_finished: int | None  # the kubelet's whole seconds, rounded down; None: not read
    resumed: bool  # a resume container may have run after the last stopper started
    restarted: bool  # a container of the pod started after the stopper did
    restart_unknown: bool  # one is not known to have run, or to have ended, before it
    deployment_pin: str | None  # None: no such object in the scope
    hpa_pin: str | None

    def __post_init__(self) -> None:
        flags = (
            *(self.labelled, self.shared, self.resumed, self.restarted, self.restart_unknown),
            *(self.others_known, self.earlier_known),
        )
        ended = self.stopper == ENDED
        ok = (
            _known(self.target, _TARGETS)
            and _known(self.policy, _POLICIES)
            and _known(self.stopper, _STOPPERS)
            and (self.deployment_pin is None or _known(self.deployment_pin, _PINS))
            and (self.hpa_pin is None or _known(self.hpa_pin, _PINS))
            and all(type(flag) is bool for flag in flags)
            and _whole(self.others, _MAX_COUNT)
            and _whole(self.others_open, self.others)
            and _names(self.other_pods, self.others)
            and _whole(self.earlier, _MAX_COUNT)
            and _names(self.earlier_policies, self.earlier)
            and _whole(self.earlier_open, self.earlier)
            and (self.earlier_known or self.earlier == 0)
            and (
                self.sensor is None
                or (type(self.sensor) is str and _SENSOR.fullmatch(self.sensor) is not None)
            )
            and (self.stopper_exit is None or (ended and _whole(self.stopper_exit, _MAX_EXIT)))
            and (
                self.stopper_finished is None
                or (ended and _whole(self.stopper_finished, _MAX_SECONDS))
            )
        )
        if not ok:
            raise ValueError("malformed reading of a containment")

    def answer(self) -> dict[str, object]:
        """The reading as plain JSON values."""
        fields = {field.name: getattr(self, field.name) for field in dataclasses.fields(self)}
        return {k: list(v) if type(v) is tuple else v for k, v in fields.items()}

    @classmethod
    def read(cls, value: object) -> Reading:
        """The reading in an answer, exactly its fields, or ``ValueError``."""
        if not isinstance(value, Mapping) or set(value) != _FIELDS:
            raise ValueError("the fields of a reading")
        fields: dict[str, Any] = {k: tuple(v) if type(v) is list else v for k, v in value.items()}
        return cls(**fields)


_FIELDS: Final = frozenset(field.name for field in dataclasses.fields(Reading))
