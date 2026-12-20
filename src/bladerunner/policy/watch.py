# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What the engine watches of a containment that held, while its session lives (ADR-016 item 7).

``verify`` answers once for each decision. From then on ``PolicyEngine.recheck`` asks the checker
again (``look``: one reading, judged now) and this module says what has to be written:

* a ``Loss``, once per cause (its part, code and object): the isolation, the suspension, or a pin of
  the action that someone undid (``pin_reverted``) or whose object is gone
  (``pinned_object_gone``). A part that is seen to hold again may be lost again, which is another
  cause;
* a change of what can be said, besides what the losses of that look say: a source that went silent
  (``unverified``) or came back, other pods outside the isolation, or another list of the policies
  evaluated before ours. At most ``MAX_CHANGES`` of them, so that nothing that flaps fills the
  evidence, and the last one says it is the last; losses do not count. What a look could not
  verify (``doubts``) reaches the session all the same: it cannot close as contained on it.

Once more besides: whether the pins of the objects that Flux manages still hold, at the first
reading after the policy's ``gitops_reverify_s``, when Flux has usually reconciled them
(ADR-016 item 8).

A suspension that was lost is never held again by a later look: its baseline is gone. Only another
action that is verified is. What a signed release undid (``released``) is not watched any more, and
neither its loss nor its return is news; what a partial one left in place still is. The parts are cited by the decision that verified each."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import timedelta
from typing import Final

from bladerunner.policy.checker import (
    HELD,
    NOT_HELD,
    RAN,
    UNVERIFIED,
    Answer,
    Baseline,
    ContainmentCheck,
)
from bladerunner.policy.containment import GONE, OPEN, PINNED

ISOLATION: Final = "isolation"
SUSPENSION: Final = "suspension"
PIN: Final = "pin"
RELEASED: Final = "released"  # of the isolation, once a person released it
PIN_REVERTED: Final = "pin_reverted"
PINNED_OBJECT_GONE: Final = "pinned_object_gone"
MAX_CHANGES: Final = 200
# k8s.pins.PINNED, the notes of a pin in place; a test keeps both equal.
_PIN_NOTE: Final = re.compile(r"^(deployment|hpa)_(pinned|pin_present)\Z")

# What a pin says of the Flux annotation (k8s.gitops): whichever it is, Flux manages the object.
_FLUX_NOTE: Final = re.compile(
    r"^(deployment|hpa)_gitops_(held|already_held|held_by_another_session|not_held)\Z"
)


@dataclass(frozen=True)
class Cited:
    """The decision whose action a part of the containment comes from."""

    decision_id: str
    rung: int
    action: str
    target_uid: str


@dataclass(frozen=True)
class Loss:
    """Something that held and does not any more."""

    part: str
    code: str
    cited: Cited
    object: str | None = None  # the pinned object


def pins_of(notes: Sequence[str]) -> frozenset[str]:
    """The objects the actuator said it left pinned."""
    return _named(_PIN_NOTE, notes)


def _named(pattern: re.Pattern[str], notes: Sequence[str]) -> frozenset[str]:
    found = (pattern.match(note) for note in notes if type(note) is str)
    return frozenset(match.group(1) for match in found if match is not None)


@dataclass(frozen=True)
class _Said:
    """What a check says that is worth writing when it changes."""

    isolation: Answer
    suspension: Answer | None
    facts: tuple[object, ...]  # of the reading: the other pods and the earlier policies


def _said(check: ContainmentCheck, suspended: bool) -> _Said:
    found = check.reading
    facts: tuple[object, ...] = ()
    if found is not None:
        facts = (found.others_open, found.others_known, found.earlier, found.earlier_policies)
    return _Said(check.isolation, check.suspension if suspended else None, facts)


class Watch:
    """What is watched, and what was already written. One thread at a time uses it."""

    def __init__(
        self,
        cited: Cited,
        check: ContainmentCheck,
        notes: Sequence[str],
        suspended: bool,
        now: float = 0.0,
    ) -> None:
        self.isolation = cited
        self.isolated = True  # until a release undid the isolation
        self.suspension: Cited | None = cited if suspended else None
        self.baseline: Baseline | None = check.baseline if suspended else None
        self.pins: dict[str, Cited] = dict.fromkeys(pins_of(notes), cited)
        # The pins of what Flux manages, and since when: looked at once more, later.
        self._flux = dict.fromkeys(pins_of(notes) & _named(_FLUX_NOTE, notes), now)
        self._written: set[tuple[str, str, str | None]] = set()
        self._said = _said(check, suspended)
        self._changes = 0
        self.doubted: frozenset[str] | None = None  # what the session was last told; None: nothing
        self.silent_anew = False  # it follows one with no room left: that is to be said again
        self.doubts_told: dict[str, str] = {}  # why, by part, as the operator was last told

    def follow(self, earlier: Watch) -> None:
        """Go on from the watch of an earlier action of the session: what this one did not
        verify anew (the suspension under a rung 2, the pins) is still watched."""
        if self.suspension is None and earlier.suspension is not None:
            self.suspension, self.baseline = earlier.suspension, earlier.baseline
            self._written |= {cause for cause in earlier._written if cause[0] == SUSPENSION}
            self._said = replace(self._said, suspension=earlier._said.suspension)
        self._written |= {
            cause for cause in earlier._written if cause[0] == PIN and cause[2] not in self.pins
        }
        self.pins = {**earlier.pins, **self.pins}
        self._flux = {**earlier._flux, **self._flux}
        self._changes = earlier._changes
        self.silent_anew = self._changes >= MAX_CHANGES

    def released(self, lifted: frozenset[str], pins: Sequence[str], *, gitops: bool) -> None:
        """Stop watching the parts that a release undid, or may have: ``lifted``, and ``pins``.
        ``gitops``: it came to the Flux annotation, so what Flux does next is no loss."""
        if ISOLATION in lifted:
            self.isolated = False
        if SUSPENSION in lifted:
            self.suspension = self.baseline = None
            self._said = replace(self._said, suspension=None)
        self.pins = {name: cited for name, cited in self.pins.items() if name not in pins}
        if gitops:
            self._flux = {}

    @property
    def anything(self) -> bool:
        """Whether something is left to watch."""
        return self.isolated or self.suspension is not None or bool(self.pins)

    def losses(self, check: ContainmentCheck) -> list[Loss]:
        """What ``check`` shows lost that was not written yet."""
        found = []
        if self.isolated and check.isolation.state == NOT_HELD:
            found.append(Loss(ISOLATION, check.isolation.code, self.isolation))
        suspension = check.suspension
        if self.suspension is not None and suspension is not None and suspension.state == NOT_HELD:
            found.append(Loss(SUSPENSION, suspension.code, self.suspension))
        if check.reading is not None:
            states = {"deployment": check.reading.deployment_pin, "hpa": check.reading.hpa_pin}
            for name, cited in sorted(self.pins.items()):
                if states[name] == OPEN:
                    found.append(Loss(PIN, PIN_REVERTED, cited, name))
                elif states[name] == GONE:
                    found.append(Loss(PIN, PINNED_OBJECT_GONE, cited, name))
        return [loss for loss in found if _cause(loss) not in self._written]

    def wrote(self, loss: Loss) -> None:
        """``loss`` is in the evidence: it is not written again."""
        self._written.add(_cause(loss))

    @property
    def lost(self) -> list[str]:
        """The parts with a loss written that were not seen to hold since."""
        return sorted({part for part, _, _ in self._written})

    def doubts(self, check: ContainmentCheck) -> frozenset[str]:
        """The parts watched that ``check`` could not verify."""
        return frozenset(self.doubt_codes(check))

    def doubt_codes(self, check: ContainmentCheck) -> dict[str, str]:
        """Why ``check`` could not verify each of those parts."""
        parts = {ISOLATION: check.isolation} if self.isolated else {}
        if self.suspension is not None and check.suspension is not None:
            parts[SUSPENSION] = check.suspension
        return {part: answer.code for part, answer in parts.items() if answer.state == UNVERIFIED}

    def changed(self, check: ContainmentCheck, losses: Sequence[Loss] = ()) -> bool:
        """Whether ``check`` says something else than what was last written, with room to write
        it, besides ``losses``, which were just written with the reading's facts. An isolation
        that holds again may be lost again, but not once there is no room: nothing would bound
        how often that is written, so it stays lost."""
        if self._changes >= MAX_CHANGES:
            return False
        if check.isolation.state == HELD:
            self._written = {cause for cause in self._written if cause[0] != ISOLATION}
        now, told = _said(check, self.suspension is not None), {loss.part for loss in losses}
        return (
            (self.isolated and now.isolation != self._said.isolation and ISOLATION not in told)
            or (now.suspension != self._said.suspension and SUSPENSION not in told)
            or (self.isolated and now.facts != self._said.facts and not losses)
        )

    def flux(
        self, check: ContainmentCheck, now: float, after: timedelta
    ) -> dict[str, object] | None:
        """Whether the pins of what Flux manages hold, once ``after`` passed since the last of
        them; None before that, or with nothing to say. A pin that could not be read then is
        ``unverified``: no look is no answer, and it is said."""
        if not self._flux:
            return None
        waited = now - max(self._flux.values())
        if waited < after.total_seconds():
            return None
        found = check.reading
        read = {} if found is None else {"deployment": found.deployment_pin, "hpa": found.hpa_pin}
        states = {name: read.get(name) for name in sorted(self._flux)}
        return {
            "after_s": int(waited),
            "held": [name for name, state in states.items() if state == PINNED],
            "not_held": [name for name, state in states.items() if state in (OPEN, GONE)],
            "unverified": [n for n, state in states.items() if state not in (PINNED, OPEN, GONE)],
        }

    def flux_said(self) -> None:
        """What ``flux`` answered is in the evidence: it is not said again."""
        self._flux = {}

    @property
    def last_change(self) -> bool:
        """Whether the next change written is the last one there is room for."""
        return self._changes == MAX_CHANGES - 1

    def said(self, check: ContainmentCheck, *, counted: bool) -> None:
        """What ``check`` says is in the evidence: as a change (``counted``) or as a loss."""
        self._said = _said(check, self.suspension is not None)
        self._changes += counted


def _cause(loss: Loss) -> tuple[str, str, str | None]:
    """What ran is one cause whatever the sensor's code: when the heartbeat that showed it is out
    of those kept, only the counter still tells it (Lb11 review M-2)."""
    ran = loss.part == SUSPENSION and loss.code.startswith(RAN)
    return loss.part, RAN if ran else loss.code, loss.object
