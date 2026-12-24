# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
from __future__ import annotations

from pathlib import Path

import pytest

from bladerunner.hunt.lifecycle import TRANSITIONS, Event, State, Transition, to_mermaid

S, E = State, Event

NON_FINAL = [s for s in State if s is not State.CLOSED]

# Hand-written copy of the design table: the table in the code must equal it exactly.
EXPECTED: dict[tuple[State, Event], Transition] = {
    (S.TRIGGERED, E.PREPARE): Transition(S.PREPARING),
    (S.PREPARING, E.SENSORS_READY): Transition(S.OBSERVING),
    (S.OBSERVING, E.PROPOSE): Transition(S.PROPOSAL),
    (S.PROPOSAL, E.REJECT): Transition(S.OBSERVING),
    (S.OBSERVING, E.CLOSE): Transition(S.CLOSED),
    (S.OBSERVING, E.PROMOTE): Transition(S.OBSERVING),
    (S.PROPOSAL, E.PROMOTE): Transition(S.PROPOSAL),
    (S.OBSERVING, E.RELEASE): Transition(S.OBSERVING, enforce_only=True),
    (S.PROPOSAL, E.RELEASE): Transition(S.PROPOSAL, enforce_only=True),
    (S.PROPOSAL, E.AUTHORIZE): Transition(S.CONTAINING, enforce_only=True),
    (S.CONTAINING, E.ACTION_FINISHED): Transition(S.VERIFYING),
    (S.VERIFYING, E.CONTAINMENT_HELD): Transition(S.CLOSED),
    (S.VERIFYING, E.CONTAINMENT_FAILED): Transition(S.PROPOSAL),
    (S.VERIFYING, E.CONTINUE_HUNT): Transition(S.OBSERVING, enforce_only=True),
    (S.TRIGGERED, E.TTL_EXPIRED): Transition(S.CLOSED),
    (S.PREPARING, E.TTL_EXPIRED): Transition(S.CLOSED),
    (S.OBSERVING, E.TTL_EXPIRED): Transition(S.CLOSED),
    (S.PROPOSAL, E.TTL_EXPIRED): Transition(S.CLOSED),
    (S.TRIGGERED, E.ABORT): Transition(S.CLOSED),
    (S.PREPARING, E.ABORT): Transition(S.CLOSED),
    (S.OBSERVING, E.ABORT): Transition(S.CLOSED),
    (S.PROPOSAL, E.ABORT): Transition(S.CLOSED),
    (S.CONTAINING, E.ABORT): Transition(S.CLOSED),
    (S.VERIFYING, E.ABORT): Transition(S.CLOSED),
}


def test_table_matches_the_design() -> None:
    assert len(EXPECTED) == 24
    assert dict(TRANSITIONS) == EXPECTED


def test_nothing_leaves_closed() -> None:
    assert not [key for key in TRANSITIONS if key[0] is State.CLOSED]


@pytest.mark.parametrize("state", NON_FINAL)
def test_every_non_final_state_can_abort(state: State) -> None:
    assert TRANSITIONS[(state, Event.ABORT)].target is State.CLOSED


def test_only_the_action_events_are_enforce_only() -> None:
    flagged = {key[1] for key, t in TRANSITIONS.items() if t.enforce_only}
    assert flagged == {Event.AUTHORIZE, Event.CONTINUE_HUNT, Event.RELEASE}


def test_promote_is_a_self_loop_from_observing_and_proposal_only() -> None:
    # ADR-015: a promotion changes the mode, never the state, and only while hunting.
    found = {key[0]: t.target for key, t in TRANSITIONS.items() if key[1] is Event.PROMOTE}
    assert found == {State.OBSERVING: State.OBSERVING, State.PROPOSAL: State.PROPOSAL}
    assert not [t for key, t in TRANSITIONS.items() if key[1] is Event.PROMOTE and t.enforce_only]


def test_promote_is_gated() -> None:
    from datetime import timedelta

    from bladerunner.hunt.session import GATED_EVENTS, HuntSession, Scope, TransitionRejected
    from tests.hunt_fakes import TEST_POLICY, FakeRecorder

    recorder = FakeRecorder()
    session = HuntSession(
        Scope(namespace="agents", kind="Pod", name="suspect-0"),
        timedelta(minutes=30),
        opened_by="alice",
        open_recorder=lambda info: recorder,
        policy=TEST_POLICY,
    )
    session.apply(Event.PREPARE, actor="alice")
    session.apply(Event.SENSORS_READY, actor="alice")
    assert Event.PROMOTE in GATED_EVENTS
    with pytest.raises(TransitionRejected):
        session.apply(Event.PROMOTE, actor="alice")
    assert session.state is State.OBSERVING
    assert [p["reason"] for p in recorder.of_type("transition_rejected")] == [
        "promote only goes through a signed promotion"
    ]


def _observing(recorder: object) -> object:
    from datetime import timedelta

    from bladerunner.hunt.session import HuntSession, Scope
    from tests.hunt_fakes import TEST_POLICY

    session = HuntSession(
        Scope(namespace="agents", kind="Pod", name="suspect-0"),
        timedelta(minutes=30),
        opened_by="alice",
        open_recorder=lambda info: recorder,
        policy=TEST_POLICY,
    )
    session.apply(Event.PREPARE, actor="alice")
    session.apply(Event.SENSORS_READY, actor="alice")
    return session


def test_an_observing_session_can_be_closed() -> None:
    # ADR-017 item 3: a normal close for observe, from observing only.
    from tests.hunt_fakes import FakeRecorder

    found = {key[0]: t.target for key, t in TRANSITIONS.items() if key[1] is Event.CLOSE}
    assert found == {State.OBSERVING: State.CLOSED}
    recorder = FakeRecorder()
    session = _observing(recorder)
    assert session.close(actor="alice") is State.CLOSED  # type: ignore[attr-defined]
    assert session.state is State.CLOSED  # type: ignore[attr-defined]
    (last,) = recorder.of_type("transition")[-1:]
    assert (last["from"], last["event"], last["to"], last["actor"]) == (
        "observing",
        "close",
        "closed",
        "alice",
    )
    assert session.manifest_sha256 is not None  # type: ignore[attr-defined]


def test_a_close_is_refused_outside_observing() -> None:
    from bladerunner.hunt.session import TransitionRejected
    from tests.hunt_fakes import EngineDriver, FakeRecorder

    recorder = FakeRecorder()
    session = _observing(recorder)
    EngineDriver(session, actor="alice").apply(Event.PROPOSE, actor="alice")  # type: ignore[arg-type]
    with pytest.raises(TransitionRejected):
        session.close(actor="alice")  # type: ignore[attr-defined]
    assert session.state is State.PROPOSAL  # type: ignore[attr-defined]
    assert [p["reason"] for p in recorder.of_type("transition_rejected")] == [
        "close is not allowed in proposal"
    ]


def test_table_is_read_only() -> None:
    with pytest.raises(TypeError):
        TRANSITIONS[(State.CLOSED, Event.ABORT)] = Transition(State.CLOSED)  # type: ignore[index]
    with pytest.raises(TypeError):
        del TRANSITIONS[(State.TRIGGERED, Event.PREPARE)]  # type: ignore[attr-defined]


def test_mermaid_covers_every_transition() -> None:
    text = to_mermaid()
    assert text.startswith("stateDiagram-v2")
    assert "[*] --> triggered" in text
    assert "closed --> [*]" in text
    for (state, event), transition in TRANSITIONS.items():
        assert f"{state.value} --> {transition.target.value}: {event.value}" in text


BEGIN = "<!-- BEGIN GENERATED: hunt-lifecycle -->"
END = "<!-- END GENERATED: hunt-lifecycle -->"


def test_architecture_diagram_is_in_sync() -> None:
    doc = Path(__file__).resolve().parents[1] / "docs" / "architecture.md"
    text = doc.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert BEGIN in text and END in text, "generated markers missing from docs/architecture.md"
    between = text.split(BEGIN, 1)[1].split(END, 1)[0].strip()
    expected = f"```mermaid\n{to_mermaid().strip()}\n```"
    assert between == expected, (
        "docs/architecture.md is out of date. Regenerate the block between the "
        'hunt-lifecycle markers with: python -c "from bladerunner.hunt.lifecycle import '
        'to_mermaid; print(to_mermaid())" and paste it inside a ```mermaid fence.'
    )
