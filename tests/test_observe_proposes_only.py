# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""A session in ``observe`` records rungs 1 and 2 as proposals and nothing else (TASK-016), from what
the sensor saw to the operator's commands: nothing asks for contain, no actuator is called, and a
signature given all the same changes nothing. On the cluster: K15,
``tests/integration/test_observe_kind.py``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from bladerunner.hunt.lifecycle import State
from bladerunner.hunt.release import RELEASE_TYPES
from tests.test_engine_automatic import Contain, Make, _approve, make

__all__ = ["make"]  # the fixture

# What the evidence of a session that only proposed never holds.
ACTED = {
    "pre_action_evidence", "approval_accepted", "contain_grant", "isolation_form",
    "replacement_not_covered", "containment_verified", "containment_unverified",
    "containment_lost", "containment_rechecked", "automatic_not_started", "automatic_over",
    "action_not_settled", "operator_notice", *RELEASE_TYPES,
}  # fmt: skip


def _types(it: Contain) -> set[str]:
    folder: Path = it.rig.root / it.id / "events"
    return {str(json.loads(p.read_bytes()).get("type")) for p in folder.iterdir()}


def _nothing_done(it: Contain, asked: list[str]) -> None:
    assert "grant_contain" not in asked
    assert all(spy.calls == [] for spy in it.rig.spies.values())
    assert it.status()["containment"] == []
    assert _types(it) & ACTED == set()
    states = {e["to"] for e in it.events("transition") if "to" in e}
    assert not states & {"containing", "verifying"}


@pytest.mark.parametrize("rung, action", [(1, "suspend"), (2, "isolate_network")])
def test_observe_records_rung_1_and_2_as_proposals_only(make: Make, rung: int, action: str) -> None:
    asked: list[str] = []

    def granted(kind: str) -> tuple[bool, str]:
        asked.append(kind)
        return True, "granted"

    it = make(granted=granted)
    if rung == 1:
        it.detected()  # from what the sensor saw, through the engine's detectors
    else:
        it.rig.propose(it.id, rung=2)  # no detector proposes it in M1: the test plays the proposer
    for _ in range(3):
        it.turn()
    (opened,) = it.events("proposal_opened")
    assert (opened["action"], opened["rung"]) == (action, rung)
    (listed,) = it.rig.call("proposals.list", session_id=it.id)["proposals"]
    assert (listed["open"], listed["rung"]) == (True, rung)
    assert it.status()["automatic"] == "observe"
    _nothing_done(it, asked)
    answer = _approve(it)  # a signature that is good, on the bytes that were shown
    assert (answer["outcome"], answer["executing"]) == ("propose_only", False)
    (decided,) = it.decisions()
    assert "observe_mode" in decided["reasons"]
    assert it.hunt.session.state is State.PROPOSAL
    _nothing_done(it, asked)
    closed: Any = it.rig.call("session.close", session_id=it.id, actor="alice")
    assert closed["containment"] == []
