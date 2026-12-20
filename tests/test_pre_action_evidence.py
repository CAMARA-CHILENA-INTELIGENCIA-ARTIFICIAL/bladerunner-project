# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``pre_action_evidence`` (TASK-016 b10; ADR-016 item 10, D17): before ``authorize`` the engine
writes what the last inventory of the pod sensor says the pod held. With none, or one older than
two intervals, the event says ``no_evidence`` and the action goes on: containing blind at a
reversible rung is the smaller harm, and it is declared, never left out."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from bladerunner.hunt.pre_action import INVENTORY_FRESH_S, INVENTORY_INTERVAL_S, read_inventory
from bladerunner.hunt.redaction import Redacted, redact
from bladerunner.hunt.session import LimitExceeded
from bladerunner.podsensor import sensor
from bladerunner.policy.engine import DecisionRefused
from tests.test_policy_engine import UID, Rig

INVENTORY: dict[str, Any] = {
    "processes": [{"pid": 7, "uid": 1000, "state": "S", "start": 111, "threads": 1}],
    "processes_total": 1,
    "connections": [{"dst": "10.0.0.2", "port": 443, "proto": "tcp", "state": "ESTABLISHED"}],
    "connections_total": 4,
    "truncated": False,
    "pod_uid": UID,  # the controller's: the pod it attached the sensor to
}
STAMP = "pre_action_evidence"
SLOT = {"untrusted": True, "quoted": UID, "truncated": False, "length": 36, "fingerprint": "x"}
STORED = {**INVENTORY, "pod_uid": SLOT}  # as the normalizer leaves it


def _act(rig: Rig) -> dict[str, Any]:
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    assert rig.engine.execute(decision).ok
    (found,) = rig.recorder.of_type(STAMP)
    return dict(found)


def _position(rig: Rig, kind: str, event: str | None = None) -> int:
    (found,) = [
        i
        for i, (_, t, p) in enumerate(rig.recorder.events)
        if t == kind and (event is None or p.get("event") == event)
    ]
    return found


def _stamped(rig: Rig, payload: dict[str, Any], ago_s: float, key: str = "observed_at") -> str:
    """Record an inventory as the deployed engine does: normalized already, with the sensor's
    own time of ``ago_s`` seconds before now."""
    session = rig.session
    normal = session._normalize

    def stamped(source: str, kind: str, body: object) -> dict[str, object]:
        event = dict(normal(source, kind, body))
        quoted = repr(rig.clock.now().timestamp() - ago_s)
        event[key] = {"untrusted": True, "quoted": quoted, "truncated": False,
                      "length": len(quoted), "fingerprint": "x"}  # fmt: skip
        return event

    session._normalize = stamped  # type: ignore[method-assign]
    try:
        return session.record("pod", "inventory", payload)
    finally:
        del session._normalize  # type: ignore[method-assign]


def test_pre_action_evidence_is_written_before_authorize() -> None:
    rig = Rig()
    cited = rig.session.record("pod", "inventory", INVENTORY, sensor="br-sensor-x")
    rig.clock.advance(timedelta(seconds=30))
    found = _act(rig)
    assert found == {
        "decision_id": "dc-1",
        "evidence": "inventory",
        "reason": None,
        "inventory": cited,
        "age_s": 30.0,
        "sensor": "br-sensor-x",
        "pod_uid": UID,
        "origin": "controller",
        "processes_total": 1,
        "connections_total": 4,
        "truncated": False,
    }
    written = _position(rig, STAMP)
    assert _position(rig, "policy_decision") < written
    assert written < _position(rig, "transition", "authorize")
    assert rig.recorder.events[written][0] == "session"


def test_pre_action_evidence_without_a_fresh_inventory_says_no_evidence() -> None:
    rig = Rig()
    found = _act(rig)  # the action ran: D17
    assert found == {
        "decision_id": "dc-1",
        "evidence": "no_evidence",
        "reason": "no_inventory",
        "inventory": None,
        "age_s": None,
        "sensor": None,
        "pod_uid": None,
        "origin": "controller",
        "processes_total": None,
        "connections_total": None,
        "truncated": None,
    }
    assert _position(rig, STAMP) < _position(rig, "transition", "authorize")
    assert len(rig.calls()) == 1


@pytest.mark.parametrize(("age", "evidence"), [(0.0, "inventory"), (1.0, "no_evidence")])
def test_an_inventory_is_fresh_for_two_intervals_and_no_more(age: float, evidence: str) -> None:
    rig = Rig()
    cited = rig.session.record("pod", "inventory", INVENTORY)
    rig.clock.advance(timedelta(seconds=INVENTORY_FRESH_S + age))
    found = _act(rig)
    assert (found["evidence"], found["inventory"]) == (evidence, cited)  # a stale one is cited too
    assert found["age_s"] == INVENTORY_FRESH_S + age
    assert found["reason"] == (None if age == 0 else "inventory_stale")


def test_the_interval_is_the_sensors() -> None:
    assert INVENTORY_INTERVAL_S == sensor.INVENTORY_S
    assert INVENTORY_FRESH_S == 2 * INVENTORY_INTERVAL_S


def test_the_newest_inventory_is_the_one_cited() -> None:
    rig = Rig()
    rig.session.record("pod", "inventory", INVENTORY)
    rig.clock.advance(timedelta(seconds=60))
    newest = rig.session.record("pod", "inventory", {**INVENTORY, "truncated": True})
    rig.session.record("falco", "inventory", INVENTORY)  # another source is not the pod sensor
    rig.session.record("pod", "heartbeat", {"not_stopped": 1})
    found = _act(rig)
    assert (found["inventory"], found["age_s"], found["truncated"]) == (newest, 0.0, True)


@pytest.mark.parametrize("ago", [INVENTORY_FRESH_S + 5.0, 10.0])
def test_the_sensors_own_time_can_only_make_it_older(ago: float) -> None:
    """A log read late: the engine took the line just now, the scan is from ``ago`` before."""
    rig = Rig()
    _stamped(rig, INVENTORY, ago)
    found = _act(rig)
    assert found["age_s"] == pytest.approx(ago)
    assert found["evidence"] == ("inventory" if ago < INVENTORY_FRESH_S else "no_evidence")


def test_a_time_of_the_sensor_in_the_future_does_not_make_it_newer() -> None:
    rig = Rig()
    _stamped(rig, INVENTORY, -10_000.0)
    rig.clock.advance(timedelta(seconds=INVENTORY_FRESH_S + 1))
    assert _act(rig)["reason"] == "inventory_stale"


def test_a_wall_clock_set_back_does_not_make_it_newer() -> None:
    """The session's monotonic clock keeps counting."""
    rig = Rig()
    rig.session.record("pod", "inventory", INVENTORY)
    rig.clock.mono += INVENTORY_FRESH_S + 5
    found = _act(rig)
    assert (found["reason"], found["age_s"]) == ("inventory_stale", INVENTORY_FRESH_S + 5)


def test_the_age_counts_from_the_acceptance_not_from_the_store() -> None:
    """A redaction that took long: the event is stored late, and says what was then."""
    rig = Rig()
    now = rig.clock.now()
    accepted = (now - timedelta(seconds=INVENTORY_FRESH_S + 5)).isoformat()
    event = {"fields": dict(STORED)}
    rig.session._inventory = read_inventory(
        "events/000001", event, {"accepted_at": accepted}, rig.clock.monotonic()
    )
    found = _act(rig)
    assert (found["reason"], found["age_s"]) == ("inventory_stale", INVENTORY_FRESH_S + 5)


@pytest.mark.parametrize("quoted", ["nan", "inf", "-inf", "soon", "1" * 5000])
def test_a_time_of_the_sensor_that_is_not_one_gives_no_evidence(quoted: str) -> None:
    rig = Rig()
    session = rig.session
    event = {
        "v": 1, "source": "pod", "type": "inventory", "fields": dict(STORED), "signals": [],
        "limits_hit": [],
        "observed_at": {"untrusted": True, "quoted": quoted, "truncated": False,
                        "length": len(quoted), "fingerprint": "x"},
    }  # fmt: skip
    session._normalize = lambda *args: event  # type: ignore[method-assign]
    cited = session.record("pod", "inventory", INVENTORY)
    found = _act(rig)
    assert (found["evidence"], found["reason"]) == ("no_evidence", "inventory_undated")
    assert found["inventory"] == cited and found["age_s"] is None


def test_an_inventory_whose_content_was_lost_is_not_one() -> None:
    """A redaction refused or lost leaves an event with no fields: it says nothing of the pod."""
    rig = Rig()
    redact = rig.recorder.redact_observation
    rig.recorder.redact_observation = lambda payload, stop=None: Redacted(  # type: ignore[method-assign]
        {**payload, "fields": {}, "limits_hit": ["redaction_refused"]}
    )
    cited = rig.session.record("pod", "inventory", INVENTORY)
    rig.recorder.redact_observation = redact  # type: ignore[method-assign]
    found = _act(rig)
    assert (found["evidence"], found["reason"]) == ("no_evidence", "inventory_unreadable")
    assert cited and found["inventory"] is None  # nor is its pod known


def test_a_refused_redaction_is_not_an_inventory_either() -> None:
    found = read_inventory("events/000003.json", Redacted(None, refused=True), {}, 1.0)
    assert found.readable is False


def test_totals_that_are_not_counts_are_null() -> None:
    rig = Rig()
    rig.session.record(
        "pod", "inventory", {**INVENTORY, "processes_total": "9", "connections_total": True}
    )
    found = _act(rig)
    assert (found["processes_total"], found["connections_total"]) == (None, None)


def test_a_refused_decision_writes_no_pre_action_evidence() -> None:
    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    rig.clock.advance(timedelta(seconds=61))  # past an unsigned decision's validity
    with pytest.raises(DecisionRefused):
        rig.engine.execute(decision)
    assert rig.recorder.of_type(STAMP) == []


def test_pre_action_evidence_that_cannot_be_written_runs_no_action() -> None:
    rig = Rig()
    record = rig.engine.propose(rig.proposal())
    decision = rig.engine.decide(record.proposal_id)
    append = rig.recorder.append

    def failing(source: str, kind: str, *args: Any, **kwargs: Any) -> str:
        if kind == STAMP:
            raise OSError("disk full")
        return append(source, kind, *args, **kwargs)

    rig.recorder.append = failing  # type: ignore[method-assign]
    with pytest.raises(DecisionRefused, match="session_closed"):
        rig.engine.execute(decision)
    assert rig.calls() == []


def test_a_sensor_cannot_write_pre_action_evidence() -> None:
    with pytest.raises(ValueError, match="session's"):
        Rig().session.record("pod", STAMP, {})


# --- whose inventory it is, and one that was dropped (b10, security review 2 and 3) ----------------


@pytest.mark.parametrize(
    ("uid", "reason", "shown"),
    [
        ("6f0c0000-0000-4000-8000-000000000009", "inventory_other_pod", True),
        (None, "inventory_pod_unknown", False),
        (7, "inventory_pod_unknown", False),
        ("", "inventory_pod_unknown", False),
    ],
)
def test_the_inventory_of_another_pod_is_never_cited(uid: Any, reason: str, shown: bool) -> None:
    """A pod made again under the same name: what the earlier one held says nothing of it."""
    rig = Rig()
    payload = {**INVENTORY, "pod_uid": uid}
    if uid is None:
        del payload["pod_uid"]
    rig.session.record("pod", "inventory", payload)
    found = _act(rig)
    assert (found["evidence"], found["reason"]) == ("no_evidence", reason)
    assert found["pod_uid"] == (uid if shown else None)
    left = ("inventory", "age_s", "processes_total", "connections_total", "truncated", "sensor")
    assert [found[name] for name in left] == [None] * len(left)


def test_the_pod_uid_survives_the_redaction() -> None:
    rig = Rig()
    event = rig.session._normalize("pod", "inventory", INVENTORY)
    stored = redact(event)
    assert read_inventory("events/000001", stored, {}, 1.0).pod_uid == UID


def _flood(rig: Rig) -> None:
    """Spend the rate kept for heartbeats and inventories, as only a forged stream can, then send an
    inventory that the limit drops."""
    with pytest.raises(LimitExceeded):
        for _ in range(10_000):
            rig.session.record("pod", "heartbeat", {})
    with pytest.raises(LimitExceeded):
        rig.session.record("pod", "inventory", INVENTORY)


def test_an_inventory_dropped_by_the_limit_is_not_one_that_never_came() -> None:
    rig = Rig()
    _flood(rig)
    assert _act(rig)["reason"] == "inventory_dropped"


def test_a_flood_of_execs_does_not_drop_the_inventory() -> None:
    """Security review C-m3: the suspect's own activity does not take the inventory's room."""
    rig = Rig()
    with pytest.raises(LimitExceeded):
        for _ in range(10_000):
            rig.session.record("pod", "exec", {"pid": 1})
    rig.session.record("pod", "inventory", INVENTORY)
    assert _act(rig)["reason"] is None


def test_a_dropped_exec_says_nothing_of_the_inventory() -> None:
    rig = Rig()
    with pytest.raises(LimitExceeded):
        for _ in range(10_000):
            rig.session.record("pod", "exec", {"pid": 1})
    assert _act(rig)["reason"] == "no_inventory"


@pytest.mark.parametrize("age", [10.0, INVENTORY_FRESH_S + 1])
def test_a_drop_after_an_inventory_matters_once_it_is_stale(age: float) -> None:
    rig = Rig()
    cited = rig.session.record("pod", "inventory", INVENTORY)
    _flood(rig)
    rig.clock.advance(timedelta(seconds=age))
    found = _act(rig)
    assert found["inventory"] == cited
    assert found["reason"] == (None if age == 10.0 else "inventory_dropped")


def test_an_inventory_stored_after_a_drop_clears_it() -> None:
    rig = Rig()
    _flood(rig)
    rig.clock.advance(timedelta(seconds=30))
    rig.session.record("pod", "inventory", INVENTORY)
    assert _act(rig)["reason"] is None
