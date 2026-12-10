# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What hostile calls to the session's gate can write: ``transition_rejected`` is capped."""

from __future__ import annotations

import pytest

from bladerunner.hunt import session as session_module
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.session import TransitionRejected
from tests.test_hunt_session import Hunt


def test_hostile_gated_transitions_write_at_most_the_cap() -> None:
    hunt = Hunt(State.OBSERVING)
    cap = session_module.MAX_REJECTIONS_PER_PROPOSAL
    for _ in range(cap + 1000):
        with pytest.raises(TransitionRejected):
            hunt.session.apply(Event.AUTHORIZE, actor="mallory")
    assert len(hunt.recorder.of_type("transition_rejected")) <= cap
    [notice] = hunt.recorder.of_type("approval_rejections_suppressed")
    assert notice["final"] is False
    assert hunt.session.state is State.OBSERVING


def test_the_final_count_includes_the_transitions_left_out() -> None:
    hunt = Hunt(State.OBSERVING)
    cap = session_module.MAX_REJECTIONS_PER_PROPOSAL
    for _ in range(cap + 5):
        with pytest.raises(TransitionRejected):
            hunt.session.apply(Event.PROPOSE, actor="mallory")
    assert len(hunt.recorder.of_type("transition_rejected")) == cap
    hunt.apply(Event.ABORT)
    final = hunt.recorder.of_type("approval_rejections_suppressed")[-1]
    assert final["final"] is True and final["suppressed"] == 5


def test_transition_rejections_cannot_drown_the_rejections_of_a_proposal() -> None:
    hunt = Hunt(State.OBSERVING)
    cap = session_module.MAX_REJECTIONS_PER_PROPOSAL
    for _ in range(cap + 10):
        with pytest.raises(TransitionRejected):
            hunt.session.apply(Event.AUTHORIZE, actor="mallory")
    for _ in range(3):
        hunt.session.settle_approval(
            lambda context: "bad_signature",
            nonce="ab" * 16,
            nonces=None,  # type: ignore[arg-type]
            summary={},
        )
    assert len(hunt.recorder.of_type("approval_rejected")) == 3
