# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What the action ``suspend`` of rung 1 answers, and what it counts for (ADR-016 item 5, D10).

Pure vocabulary, shared by the actuator (``k8s.actuator``), which writes it, and by the engine
(``policy.engine``), which reads it; it imports nothing of Bladerunner. The suspension's codes are
``k8s.suspend``'s (a test keeps both lists equal).

The actuator runs, in this order: the pins of the controllers the order names, the isolation
(the session's policy and the quarantine label), the isolation read back, and only then the
stopper. Its answer is

* ``suspended_and_isolated``: the isolation is in place and the stopper said stopped. The only
  answer that may count for rung 1, and only when the containment checker says it held and no
  ``scale_not_pinned`` is among its notes (an HPA of the scope that was not pinned);
* ``isolated_not_suspended``: the isolation is in place; the suspension's code says why it is
  not (not achievable, unverified, refused). Rung 2 at most;
* ``partial_isolation_not_in_place``: the isolation did not read back; no stopper was attached
  (``suspend_not_attempted``).

``signal_sent`` is a note on every answer after which a stopper may have run, whatever the
rung, so that the release sends ``cont`` (ADR-016 item 9, b12): a stop that held, and also an
exit 8 (the stopper stopped the agent's uid before it saw another), a timeout, a stopper that
could not be confirmed, or one of an earlier attempt still alive."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Final

SUSPENDED_AND_ISOLATED: Final = "suspended_and_isolated"
ISOLATED_NOT_SUSPENDED: Final = "isolated_not_suspended"
ISOLATION_NOT_IN_PLACE: Final = "isolation_not_in_place"

SIGNAL_SENT: Final = "signal_sent"
# The isolation's API objects read back (the session's policy as the order's form builds it, the
# pod's quarantine label): not that the dataplane enforces it, which the checker says (Lb9 m3).
ISOLATION_OBJECTS_IN_PLACE: Final = "isolation_objects_in_place"
SUSPEND_NOT_ATTEMPTED: Final = "suspend_not_attempted"
# An HPA in the order's scope that the action could not pin: it can scale the paused Deployment
# during the session (a pause does not stop that), so the stop is never rung 1 (Lb9 security I1).
SCALE_NOT_PINNED: Final = "scale_not_pinned"

# The suspension's codes that are a stop (``k8s.suspend.STOPPED``) or a refusal (``FAILED``).
STOPPED_CODES: Final = frozenset({"suspend_stopped", "suspend_stopped_pid1_pause"})
FAILED_CODES: Final = frozenset({"suspend_attach_refused", "suspend_failed"})
NOT_APPLICABLE_CODE: Final = "suspend_not_applicable"
_NOT_ACHIEVABLE_PREFIX: Final = "suspend_not_achievable_"

# What a suspension counts for, as ``containment_verified`` records it.
VERIFIED: Final = "verified"  # stopped, and the containment checker said it held
STOPPED: Final = "stopped"  # the actuator said stopped; the check is still to come
NOT_ACHIEVABLE: Final = "not_achievable"
NOT_APPLICABLE: Final = "not_applicable"
FAILED: Final = "failed"
NOT_ATTEMPTED: Final = "not_attempted"
UNVERIFIED: Final = "unverified"
RECORDED: Final = frozenset(
    {VERIFIED, NOT_ACHIEVABLE, NOT_APPLICABLE, FAILED, NOT_ATTEMPTED, UNVERIFIED}
)

_SUSPEND_CODE: Final = re.compile(r"^suspend_[a-z0-9_]{1,56}$")


def classify(code: str | None) -> str:
    """What the suspension's ``code`` says: ``stopped``, ``not_achievable``, ``not_applicable``,
    ``failed``, ``not_attempted``, or ``unverified`` for anything else (no code included)."""
    if code in STOPPED_CODES:
        return STOPPED
    if code in FAILED_CODES:
        return FAILED
    if code == NOT_APPLICABLE_CODE:
        return NOT_APPLICABLE
    if code == SUSPEND_NOT_ATTEMPTED:
        return NOT_ATTEMPTED
    if type(code) is str and code.startswith(_NOT_ACHIEVABLE_PREFIX):
        return NOT_ACHIEVABLE
    return UNVERIFIED


def suspension_code(notes: Sequence[str]) -> str | None:
    """The suspension's code among an answer's ``notes``: the last ``suspend_*`` one, or None."""
    found = [n for n in notes if type(n) is str and _SUSPEND_CODE.fullmatch(n)]
    return found[-1] if found else None


def reached_rung_1(ok: bool, detail: str, notes: Sequence[str]) -> bool:
    """Whether an answer of ``suspend`` may count for rung 1: ``suspended_and_isolated`` with a
    stop among its notes and no ``scale_not_pinned``. The containment checker decides whether it
    held."""
    return (
        ok is True
        and detail == SUSPENDED_AND_ISOLATED
        and classify(suspension_code(notes)) == STOPPED
        and SCALE_NOT_PINNED not in notes
    )


def signal_may_have_been_sent(
    ok: bool, detail: str, notes: Sequence[str], *, unknown: bool
) -> bool:
    """Whether a stopper may have signalled, for the release: ``signal_sent`` among the notes, or
    a stop; otherwise False when the actuator gave the suspension's code (it said what
    happened); otherwise True when the call may have applied without a full answer (``unknown``:
    a lost answer, a cut call) or when an answer said ok with no code (a double, an old
    actuator): the release then sends ``cont``, which is harmless on a running process."""
    if SIGNAL_SENT in notes or detail == SUSPENDED_AND_ISOLATED:
        return True
    if suspension_code(notes) is not None:
        return False
    return ok is True or unknown


def next_step(rung: int, held: bool) -> tuple[int, str] | None:
    """What D10 proposes after a verified rung: after a suspension that held (rung 1), the
    idempotent rung 2, ``isolate_network``, with the same authority; nothing otherwise."""
    return (2, "isolate_network") if held and rung == 1 else None
