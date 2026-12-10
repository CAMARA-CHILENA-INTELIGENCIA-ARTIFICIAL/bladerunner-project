# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""An abort between ``authorize`` and the actuator cancels the order (D7, TASK-024)."""

from __future__ import annotations

from typing import Any

import pytest

from bladerunner.hunt.lifecycle import Event, State
from bladerunner.policy import engine as engine_module
from tests.test_policy_engine import Rig


def test_an_abort_after_the_capability_and_before_apply_cancels_the_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    real = engine_module._issue_capability

    def issue_then_abort(*args: Any) -> Any:
        capability = real(*args)
        rig.session.apply(Event.ABORT, actor="alice", detail="operator")
        return capability

    monkeypatch.setattr(engine_module, "_issue_capability", issue_then_abort)
    result = rig.engine.execute(decision)
    assert rig.calls() == []
    assert (result.ok, result.detail) == (False, "canceled")
    assert rig.session.state is State.CLOSED
    (listed,) = rig.recorder.of_type("containment_active")
    assert [rung["status"] for rung in listed["rungs"]] == ["canceled"]
