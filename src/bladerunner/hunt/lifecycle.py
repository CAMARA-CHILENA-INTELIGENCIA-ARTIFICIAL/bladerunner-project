# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Hunt session lifecycle: states, events and the transition table.

The table is the single source of truth. The session logic and the diagram in
``docs/architecture.md`` are both derived from it.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType


class State(str, Enum):
    TRIGGERED = "triggered"
    PREPARING = "preparing"
    OBSERVING = "observing"
    PROPOSAL = "proposal"
    CONTAINING = "containing"
    VERIFYING = "verifying"
    CLOSED = "closed"


class Event(str, Enum):
    PREPARE = "prepare"
    SENSORS_READY = "sensors_ready"
    PROPOSE = "propose"
    PROMOTE = "promote"
    RELEASE = "release"
    REJECT = "reject"
    AUTHORIZE = "authorize"
    ACTION_FINISHED = "action_finished"
    CONTAINMENT_HELD = "containment_held"
    CONTAINMENT_FAILED = "containment_failed"
    CONTINUE_HUNT = "continue_hunt"
    TTL_EXPIRED = "ttl_expired"
    ABORT = "abort"
    CLOSE = "close"


@dataclass(frozen=True)
class Transition:
    target: State
    enforce_only: bool = False


_RAW: dict[tuple[State, Event], Transition] = {
    (State.TRIGGERED, Event.PREPARE): Transition(State.PREPARING),
    (State.PREPARING, Event.SENSORS_READY): Transition(State.OBSERVING),
    (State.OBSERVING, Event.PROPOSE): Transition(State.PROPOSAL),
    (State.PROPOSAL, Event.REJECT): Transition(State.OBSERVING),
    # A normal close for observe (ADR-017): from observing only, and it runs the after-pass.
    (State.OBSERVING, Event.CLOSE): Transition(State.CLOSED),
    # A signed promotion to enforce (ADR-015): the mode changes, never the state.
    (State.OBSERVING, Event.PROMOTE): Transition(State.OBSERVING),
    (State.PROPOSAL, Event.PROMOTE): Transition(State.PROPOSAL),
    # A signed release of the containment (ADR-016 item 9): never through verifying.
    (State.OBSERVING, Event.RELEASE): Transition(State.OBSERVING, enforce_only=True),
    (State.PROPOSAL, Event.RELEASE): Transition(State.PROPOSAL, enforce_only=True),
    (State.PROPOSAL, Event.AUTHORIZE): Transition(State.CONTAINING, enforce_only=True),
    (State.CONTAINING, Event.ACTION_FINISHED): Transition(State.VERIFYING),
    (State.VERIFYING, Event.CONTAINMENT_HELD): Transition(State.CLOSED),
    (State.VERIFYING, Event.CONTAINMENT_FAILED): Transition(State.PROPOSAL),
    (State.VERIFYING, Event.CONTINUE_HUNT): Transition(State.OBSERVING, enforce_only=True),
}
# The clock closes any session that is still waiting; every open state can be aborted.
for _state in (State.TRIGGERED, State.PREPARING, State.OBSERVING, State.PROPOSAL):
    _RAW[(_state, Event.TTL_EXPIRED)] = Transition(State.CLOSED)
for _state in State:
    if _state is not State.CLOSED:
        _RAW[(_state, Event.ABORT)] = Transition(State.CLOSED)

TRANSITIONS: Mapping[tuple[State, Event], Transition] = MappingProxyType(_RAW)
del _RAW  # the read-only view is the only way in


def to_mermaid() -> str:
    """Render the transition table as a Mermaid ``stateDiagram-v2``."""
    lines = ["stateDiagram-v2", f"    [*] --> {State.TRIGGERED.value}"]
    for (state, event), transition in TRANSITIONS.items():
        label = event.value + (" (enforce only)" if transition.enforce_only else "")
        lines.append(f"    {state.value} --> {transition.target.value}: {label}")
    lines.append(f"    {State.CLOSED.value} --> [*]")
    return "\n".join(lines)
