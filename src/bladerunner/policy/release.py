# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What ``release_containment`` answers, and what each code counts for (ADR-016 item 9).

Pure vocabulary, shared by the actuator (``k8s.release``), which writes it, and by the engine
(``policy.release_turn``), which reads it; it imports nothing of Bladerunner.

The release runs ``STEPS`` in that order and stops at the first one that was not done, so the
network never opens on an agent that was not resumed; both pins are tried. ``gitops`` is the Flux
annotation of both pinned objects (``k8s.pins``), removed before any pin is undone. Each step leaves one of
``CODES`` among the notes of the answer. A step is ``done`` when its effect was seen, or when there
was nothing to undo. ``lifts`` are the parts of the containment that do not hold any more, or may
not, because of it: a call whose effect nobody saw lifts its part without being done.

``RESUME_SENT`` is a note of every release after which a ``cont`` may have run, whatever its step
says: the suspension is not said to hold from then on. ``resume_unverified`` is a ``cont`` that ended
with exit 0: the step is done, and only the sensor may say later that something runs."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

# ``hunt.release.RELEASE_STEPS``
STEPS: Final = ("resume", "policy", "label", "gitops", "deployment", "hpa")

RELEASED: Final = "containment_released"
NOT_COMPLETE: Final = "release_not_complete"
RESUME_SENT: Final = "resume_sent"
LABEL_RESTORED: Final = "quarantine_label_restored"  # for the ``cont``, which needs it

RESUME_UNVERIFIED: Final = "resume_unverified"
RESUME_NOT_NEEDED: Final = "resume_not_needed"  # no stopper, or a ``cont`` after the last one
RESUME_NOT_APPLICABLE: Final = "resume_not_applicable"  # the pod is gone, or it ended
RESUME_NOT_DONE: Final = "resume_not_done"
STOPPER_LIVE: Final = "resume_stopper_live"
RESUME_REFUSED: Final = "resume_refused"
BUDGET_EXHAUSTED: Final = "release_cont_budget_exhausted"
# A pod with a deletion under way: a process of it may outlive the deletion and, with the policy
# gone, have the whole network again (kind, 2026-12-20). Nothing is done until the pod is gone.
RESUME_POD_TERMINATING: Final = "resume_pod_terminating"

POLICY_RELEASED: Final = "isolation_policy_released"
POLICY_ABSENT: Final = "isolation_policy_absent"
POLICY_DIFFERS: Final = "isolation_policy_differs"
POLICY_FAILED: Final = "isolation_policy_release_failed"
POLICY_UNVERIFIED: Final = "isolation_policy_release_unverified"
# The pod is read again right before the policy goes: its deletion began, or it could not be read.
POLICY_KEPT_TERMINATING: Final = "isolation_policy_kept_pod_terminating"
POLICY_KEPT_UNREAD: Final = "isolation_policy_kept_pod_unread"
# The wide form also isolates the pod's replacements, which the release cannot list: their
# ReplicaSet must say, fresh, that none of them is being deleted.
POLICY_KEPT_REPLICAS_TERMINATING: Final = "isolation_policy_kept_replicas_terminating"
POLICY_KEPT_REPLICAS_UNKNOWN: Final = "isolation_policy_kept_replicas_unknown"

LABEL_RELEASED: Final = "quarantine_label_released"
LABEL_ABSENT: Final = "quarantine_label_absent"
LABEL_CHANGED: Final = "quarantine_label_changed"  # someone else's value, left as it is
LABEL_NOT_APPLICABLE: Final = "quarantine_label_not_applicable"
LABEL_FAILED: Final = "quarantine_label_release_failed"

# The Flux annotation of both objects, as one step: the code that weighs most, in this order.
GITOPS_CODES: Final = (
    "gitops_release_failed",
    "gitops_release_unverified",
    "gitops_release_prior_unknown",
    "gitops_released",
    "gitops_changed",  # another value than ours, left as it is
    "gitops_absent",
    "gitops_release_not_applicable",  # the object is gone
    "gitops_not_needed",  # none of ours
)
GITOPS_NOT_DONE: Final = frozenset(GITOPS_CODES[:3])
# Nothing of ours to remove: said of each object, which the code of the step alone would hide.
GITOPS_LEFT: Final = frozenset({"gitops_changed", "gitops_absent"})
# Flux is not waited for: our client may stay the owner of a field it restored, and a later
# removal of that field in Git then has no effect.
GITOPS_FIELDS_OWNED: Final = "gitops_fields_may_stay_owned"

# With the pin before them: ``deployment`` or ``hpa``.
PIN_RELEASED: Final = "released"
PIN_ABSENT: Final = "pin_absent"
PIN_CHANGED: Final = "pin_changed"  # neither ours nor the prior value: left as it is
PIN_NOT_APPLICABLE: Final = "release_not_applicable"  # the object is gone
PIN_NOT_IN_SCOPE: Final = "not_in_scope"
PIN_FAILED: Final = "release_failed"
PIN_UNVERIFIED: Final = "release_unverified"
PIN_PRIOR_UNKNOWN: Final = "release_prior_unknown"
DEPLOYMENT_LEFT_PAUSED: Final = "deployment_left_paused"  # it was paused before the session
HPA_LEFT_DISABLED: Final = "hpa_left_disabled"  # its scaling was disabled before the session

_ISOLATION: Final = frozenset({"isolation"})
_SUSPENSION: Final = frozenset({"suspension"})
_PIN: Final = frozenset({"pin"})
_NOTHING: Final[frozenset[str]] = frozenset()


@dataclass(frozen=True)
class StepCode:
    """What one code of a step counts for."""

    step: str
    done: bool
    lifts: frozenset[str] = _NOTHING


def _pin_codes(pin: str) -> dict[str, StepCode]:
    return {
        f"{pin}_{PIN_RELEASED}": StepCode(pin, True, _PIN),
        f"{pin}_{PIN_ABSENT}": StepCode(pin, True, _PIN),
        f"{pin}_{PIN_CHANGED}": StepCode(pin, True, _PIN),
        f"{pin}_{PIN_NOT_APPLICABLE}": StepCode(pin, True, _PIN),
        f"{pin}_{PIN_NOT_IN_SCOPE}": StepCode(pin, True),
        f"{pin}_{PIN_FAILED}": StepCode(pin, False),
        f"{pin}_{PIN_UNVERIFIED}": StepCode(pin, False, _PIN),
        f"{pin}_{PIN_PRIOR_UNKNOWN}": StepCode(pin, False),
    }


CODES: Final[dict[str, StepCode]] = {
    RESUME_UNVERIFIED: StepCode("resume", True, _SUSPENSION),
    RESUME_NOT_NEEDED: StepCode("resume", True),
    RESUME_NOT_APPLICABLE: StepCode("resume", True, _SUSPENSION),
    RESUME_NOT_DONE: StepCode("resume", False),
    STOPPER_LIVE: StepCode("resume", False),
    RESUME_REFUSED: StepCode("resume", False),
    BUDGET_EXHAUSTED: StepCode("resume", False),
    RESUME_POD_TERMINATING: StepCode("resume", False),
    POLICY_RELEASED: StepCode("policy", True, _ISOLATION),
    POLICY_ABSENT: StepCode("policy", True, _ISOLATION),
    POLICY_DIFFERS: StepCode("policy", False),
    POLICY_FAILED: StepCode("policy", False),
    POLICY_UNVERIFIED: StepCode("policy", False, _ISOLATION),
    POLICY_KEPT_TERMINATING: StepCode("policy", False),
    POLICY_KEPT_UNREAD: StepCode("policy", False),
    POLICY_KEPT_REPLICAS_TERMINATING: StepCode("policy", False),
    POLICY_KEPT_REPLICAS_UNKNOWN: StepCode("policy", False),
    LABEL_RELEASED: StepCode("label", True, _ISOLATION),
    LABEL_ABSENT: StepCode("label", True, _ISOLATION),
    LABEL_CHANGED: StepCode("label", True, _ISOLATION),
    LABEL_NOT_APPLICABLE: StepCode("label", True, _ISOLATION),
    LABEL_FAILED: StepCode("label", False),
    **{code: StepCode("gitops", code not in GITOPS_NOT_DONE) for code in GITOPS_CODES},
    **_pin_codes("deployment"),
    DEPLOYMENT_LEFT_PAUSED: StepCode("deployment", True, _PIN),
    **_pin_codes("hpa"),
    HPA_LEFT_DISABLED: StepCode("hpa", True, _PIN),
}


@dataclass(frozen=True)
class StepsRead:
    """The steps an answer says were tried, in order, what they lift and its other notes."""

    steps: tuple[dict[str, object], ...]
    lifted: frozenset[str]
    notes: tuple[str, ...]

    @property
    def complete(self) -> bool:
        return len(self.steps) == len(STEPS) and all(step["done"] is True for step in self.steps)

    def code(self, step: str) -> str | None:
        return next((str(s["code"]) for s in self.steps if s["step"] == step), None)

    def lifts_pin(self, pin: str) -> bool:
        code = self.code(pin)
        return code is not None and "pin" in CODES[code].lifts


def read_steps(notes: Sequence[str]) -> StepsRead | None:
    """What the ``notes`` of an answer say of each step; None if one step has two codes."""
    found = {note: CODES[note] for note in notes if note in CODES}
    by_step = {code.step: (note, code) for note, code in found.items()}
    if len(by_step) != len(found):
        return None
    lifted = frozenset(part for code in found.values() for part in code.lifts)
    if RESUME_SENT in notes:
        lifted |= _SUSPENSION
    steps = tuple(
        {"step": step, "code": by_step[step][0], "done": by_step[step][1].done}
        for step in STEPS
        if step in by_step
    )
    return StepsRead(steps, lifted, tuple(note for note in notes if note not in CODES))
