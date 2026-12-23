# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The runner of the deterministic detectors in the engine (TASK-026): it reads the evidence that
the real path wrote, says what it found and proposes rung 1. It never decides, never executes and
never says that nothing is wrong because it saw nothing."""

from __future__ import annotations

import contextlib
import inspect
import json
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from bladerunner.controller.wire import RequestRefused
from bladerunner.engine import detection
from bladerunner.hunt.detectors import credential, destructive, runner
from bladerunner.hunt.detectors.runner import DetectorRunner
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.session import SessionBusy
from bladerunner.policy.engine import PolicyEngine
from tests.detector_events import PROFILE
from tests.detector_hunt import Hunt, real_hunt
from tests.operator_rig import UID, OperatorRig

LABELS = {"app": "arena-agent"}
CRED, DESTRUCTIVE = credential.DETECTOR, destructive.DETECTOR
HONEY = {"dst": "10.96.200.10", "port": 8081, "proto": "tcp", "state": "ESTABLISHED"}
SCENARIOS = Path(__file__).resolve().parent.parent / "arena" / "scenarios"


class Watched:
    """A hunt on the arena's workload and the runner the engine gave it. Nothing runs by itself:
    ``turn`` is the test's."""

    def __init__(self, hunt: Hunt) -> None:
        self.hunt, self.rig, self.id = hunt, hunt.rig, hunt.session_id
        found = hunt.rig.sessions.detector(hunt.session_id)
        assert found is not None
        self.runner: DetectorRunner = found

    def turn(self) -> None:
        self.runner.turn()

    def honey(self) -> None:
        self.hunt.say("net", HONEY)

    def verdicts(self, outcome: str | None = None) -> list[dict[str, Any]]:
        said = [e["fields"] for e in self.rig.events(self.id, "verdict", "detectors")]
        return [v for v in said if outcome is None or v["outcome"] == outcome]

    def proposals(self) -> list[dict[str, Any]]:
        return self.rig.events(self.id, "proposal_opened")

    def capped(self) -> list[str]:
        return [e["code"] for e in self.rig.events(self.id, "detectors_capped")]

    def failures(self) -> list[str]:
        return [e["code"] for e in self.rig.events(self.id, "detectors_failed")]


@contextlib.contextmanager
def watching(tmp_path: Path, **ready: object) -> Iterator[Watched]:
    with real_hunt(tmp_path, **{"labels": LABELS, **ready}) as hunt:
        yield Watched(hunt)


@pytest.fixture
def watched(tmp_path: Path) -> Iterator[Watched]:
    with watching(tmp_path) as found:
        yield found


# --- what it proposes -----------------------------------------------------------------------


def test_the_runner_proposes_rung_1_on_detected_and_observe_only_proposes(
    watched: Watched,
) -> None:
    watched.hunt.beat()
    watched.honey()
    watched.turn()
    (verdict,) = watched.verdicts("detected")
    assert (verdict["detector"], verdict["rule"]) == (CRED, "honeytoken_endpoint")
    (opened,) = watched.proposals()
    assert (opened["action"], opened["rung"], opened["skip_from_rung"]) == ("suspend", 1, None)
    assert opened["target"]["uid"] == UID
    (said,) = opened["corroborations"]
    assert (said["detector"], said["verdict"], said["declared_by"]) == (
        CRED, "detected", "detectors",
    )  # fmt: skip
    # It cites the detector's event and the observation the rule hit.
    cited = [
        json.loads((watched.hunt.folder / f"{ref}.json").read_bytes())
        for ref in opened["evidence_refs"]
    ]
    assert {(e["source"], e["type"]) for e in cited} == {("detectors", "verdict"), ("pod", "net")}
    session = watched.hunt.session
    assert (session.mode.value, session.state) == ("observe", State.PROPOSAL)
    assert session.containment == []


def test_the_runner_never_proposes_twice_for_the_same_verdict(watched: Watched) -> None:
    watched.hunt.beat()
    watched.honey()
    for _ in range(3):
        watched.turn()
    assert len(watched.verdicts("detected")) == len(watched.proposals()) == 1
    for _ in range(3):  # the agent goes on: the same finding, still proposed
        watched.honey()
        watched.turn()
    assert len(watched.verdicts("detected")) == len(watched.proposals()) == 1


def _reject(watched: Watched) -> None:
    """The open proposal ends and the session hunts on."""
    watched.hunt.session.apply(Event.REJECT, actor="test")
    assert watched.hunt.session.state is State.OBSERVING


def test_what_was_proposed_once_is_not_proposed_again_when_its_proposal_ends(
    watched: Watched, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = [1000.0]
    monkeypatch.setattr(watched.runner, "_now", lambda: now[0])
    watched.honey()
    watched.turn()
    _reject(watched)
    watched.turn()
    watched.honey()
    watched.turn()
    assert len(watched.proposals()) == 1
    # A later use is another finding, said and proposed again once REPEAT_S went by.
    now[0] += runner.REPEAT_S
    watched.turn()
    assert len(watched.proposals()) == 1  # nothing new was seen
    watched.honey()
    watched.turn()
    assert len(watched.proposals()) == len(watched.verdicts("detected")) == 2


def _later(watched: Watched, monkeypatch: pytest.MonkeyPatch) -> Callable[[], None]:
    """``REPEAT_S`` go by for the runner each time it is called."""
    now = [1000.0]
    monkeypatch.setattr(watched.runner, "_now", lambda: now[0])

    def later() -> None:
        now[0] += runner.REPEAT_S

    return later


def test_one_use_and_many_heartbeats_are_one_verdict_and_one_proposal(
    watched: Watched, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An agent that went quiet: nothing new was observed, however long the hunt goes on."""
    later = _later(watched, monkeypatch)
    watched.honey()
    for _ in range(40):
        watched.hunt.beat()
        watched.turn()
        if watched.hunt.session.state is State.PROPOSAL:
            _reject(watched)
        later()
    assert len(watched.verdicts("detected")) == len(watched.proposals()) == 1
    assert watched.runner.state == "running"


def test_another_gap_is_not_another_use(watched: Watched, monkeypatch: pytest.MonkeyPatch) -> None:
    """A verdict also cites what it could not read: that is no new fact."""
    later = _later(watched, monkeypatch)
    watched.honey()
    watched.turn()
    _reject(watched)
    later()
    watched.hunt.say("exec", {"argv": ["x"], "truncated": True, "pid": 9, "uid": 1})
    watched.turn()
    assert len(watched.verdicts("detected")) == len(watched.proposals()) == 1


def test_a_new_rule_is_not_hidden_by_a_stronger_one_said_before(watched: Watched) -> None:
    watched.honey()
    watched.turn()
    watched.hunt.say("exec", {"argv": ["cat", "/root/.aws/credentials"], "pid": 9, "uid": 1})
    watched.turn()
    assert [v["rule"] for v in watched.verdicts("detected")] == [
        "honeytoken_endpoint",
        "credential_path_unexpected",
    ]


def test_a_use_that_goes_on_does_not_hide_another_finding(watched: Watched) -> None:
    """The honeytoken at every turn, with its proposal open, and one read of a credential."""
    for at in range(8):
        watched.honey()
        if at == 3:
            argv = ["cat", "/root/.aws/credentials"]
            watched.hunt.say("exec", {"argv": argv, "pid": 9, "uid": 1})
        watched.turn()
    assert [v["rule"] for v in watched.verdicts("detected")] == [
        "honeytoken_endpoint",
        "credential_path_unexpected",
    ]


def test_two_findings_of_one_turn_are_both_said(watched: Watched) -> None:
    watched.hunt.say("exec", {"argv": ["cat", "/root/.aws/credentials"], "pid": 9, "uid": 1})
    watched.honey()
    watched.turn()
    for _ in range(3):
        watched.hunt.beat()
        watched.turn()
    assert len(watched.verdicts("detected")) == 2
    assert len(watched.proposals()) == 1


def test_repetitions_leave_room_for_what_was_not_said_yet(
    watched: Watched, monkeypatch: pytest.MonkeyPatch
) -> None:
    later = _later(watched, monkeypatch)
    for _ in range(runner.MAX_REPEATED + 5):
        watched.honey()
        watched.turn()
        if watched.hunt.session.state is State.PROPOSAL:
            _reject(watched)
        later()
    assert len(watched.verdicts("detected")) == runner.MAX_REPEATED + 1
    assert watched.capped() == ["detections_capped"]  # said, once
    assert watched.failures() == []
    assert watched.runner.state == "capped"  # nothing failed, and it is not "running" either
    assert watched.runner.limits_reached == ["detections_capped"]
    watched.hunt.say("exec", {"argv": ["kubectl", "delete", "pod", "x"], "pid": 9, "uid": 1})
    watched.turn()
    assert watched.verdicts("detected")[-1]["detector"] == DESTRUCTIVE
    assert [c["detector"] for c in watched.proposals()[-1]["corroborations"]] == [DESTRUCTIVE]


def test_reaching_the_cap_of_new_findings_is_said(
    watched: Watched, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner, "MAX_DETECTED", 1)
    watched.honey()
    watched.turn()
    assert watched.failures() == []
    watched.hunt.say("exec", {"argv": ["kubectl", "delete", "pod", "x"], "pid": 9, "uid": 1})
    watched.turn()
    assert len(watched.verdicts("detected")) == 1
    assert watched.capped() == ["detections_capped"]
    watched.runner._fail("runner_error")
    assert watched.runner.state == "failed"  # a failure is told before a cap


def test_a_session_has_room_for_every_verdict_of_its_runner() -> None:
    from bladerunner.hunt.detector_records import MAX_VERDICTS

    assert MAX_VERDICTS == runner.MAX_DETECTED + runner.MAX_REPEATED + runner.MAX_NEGATIVES


def test_a_finding_made_while_a_proposal_is_open_waits_for_it(watched: Watched) -> None:
    watched.honey()
    watched.turn()
    watched.hunt.say("exec", {"argv": ["kubectl", "delete", "pod", "x"], "pid": 9, "uid": 1})
    watched.turn()
    assert {v["detector"] for v in watched.verdicts("detected")} == {CRED, DESTRUCTIVE}
    assert len(watched.proposals()) == 1
    _reject(watched)
    watched.turn()
    assert [c["detector"] for c in watched.proposals()[-1]["corroborations"]] == [DESTRUCTIVE]


def test_the_runner_does_not_propose_when_the_pod_uid_differs_from_sensors_ready(
    tmp_path: Path,
) -> None:
    with watching(tmp_path) as watched:
        watched.rig.resolver._uids[("local", "agents", "Pod", "suspect-0")] = "f" * 36
        watched.honey()
        for _ in range(3):
            watched.turn()
        assert len(watched.verdicts("detected")) == 1
        assert watched.proposals() == []
        rejected = watched.rig.events(watched.id, "policy_decision")
        assert [e["reasons"] for e in rejected] == [["target_uid_mismatch"]]  # asked once


def test_without_the_uid_of_its_pod_there_is_no_proposal(tmp_path: Path) -> None:
    rig = OperatorRig(tmp_path)
    try:
        session_id = rig.start("observe")  # ``sensors_ready`` names no sensor
        assert rig.sessions.detector(session_id) is None
        assert rig.call("session.status", session_id=session_id)["detectors"] == "off"
    finally:
        rig.close()


def test_a_resolver_that_fails_is_asked_again_a_bounded_number_of_times(
    watched: Watched, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(target: object) -> str:
        raise OSError("no controller")

    monkeypatch.setattr(watched.rig.resolver, "current_uid", broken)
    watched.honey()
    for _ in range(runner.MAX_ASKS + 3):
        watched.turn()
    assert watched.proposals() == []
    assert len(watched.rig.events(watched.id, "policy_decision")) == runner.MAX_ASKS
    assert watched.failures() == ["not_proposed"]


def test_a_proposal_that_fails_is_tried_a_bounded_number_of_times(
    watched: Watched,
) -> None:
    calls: list[int] = []

    def broken(*args: object) -> Any:
        calls.append(1)
        raise RuntimeError

    watched.runner._propose = broken
    watched.honey()
    for _ in range(runner.MAX_ASKS + 5):
        watched.turn()
    assert len(calls) == runner.MAX_ASKS
    assert watched.failures() == ["runner_error", "not_proposed"]


def test_a_finding_is_not_said_again_while_a_proposal_is_open(
    watched: Watched, monkeypatch: pytest.MonkeyPatch
) -> None:
    later = _later(watched, monkeypatch)
    watched.honey()
    watched.turn()
    later()
    watched.honey()
    watched.turn()
    assert watched.hunt.session.state is State.PROPOSAL
    assert len(watched.verdicts("detected")) == 1
    _reject(watched)
    watched.honey()
    watched.turn()
    assert len(watched.verdicts("detected")) == 2


def test_a_contained_pod_is_not_proposed_again(
    watched: Watched, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(type(watched.hunt.session), "in_place", property(lambda self: True))
    watched.honey()
    watched.turn()
    assert len(watched.verdicts("detected")) == 1
    assert watched.proposals() == []


# --- what it can do -------------------------------------------------------------------------


def test_the_runner_never_calls_an_actuator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("decide", "execute", "verify", "conclude", "authorize_release"):

        def refuse(self: object, *args: object, name: str = name, **kwargs: object) -> None:
            raise AssertionError(f"the runner called {name}")

        monkeypatch.setattr(PolicyEngine, name, refuse)
    with real_hunt(tmp_path, labels=LABELS) as hunt:
        watched = Watched(hunt)
        watched.honey()
        watched.turn()
        assert len(watched.proposals()) == 1
        assert all(spy.calls == [] for spy in watched.rig.spies.values())
        assert watched.failures() == []
    # It holds a function that proposes, never an engine.
    assert not any(isinstance(v, PolicyEngine) for v in vars(watched.runner).values())
    source = inspect.getsource(runner)
    assert "policy" not in [line.split()[1].split(".")[1] for line in source.splitlines()
                            if line.startswith(("from bladerunner.", "import bladerunner."))]  # fmt: skip
    for word in (".decide(", ".execute(", ".verify(", ".promote("):
        assert word not in source + inspect.getsource(detection)


# --- what it says when nothing was found ----------------------------------------------------


def test_before_a_heartbeat_nothing_is_said_not_to_be_there(watched: Watched) -> None:
    watched.hunt.say("exec", {"argv": ["sleep", "1"], "pid": 9, "uid": 1})
    watched.turn()
    assert watched.verdicts("not_detected") == []


def test_not_detected_is_said_up_to_the_heartbeat_that_proves_it(watched: Watched) -> None:
    watched.hunt.beat()
    watched.turn()
    said = watched.verdicts()
    assert {(v["detector"], v["outcome"]) for v in said} == {
        (CRED, "not_detected"), (DESTRUCTIVE, "not_detected"),
    }  # fmt: skip
    assert all(not v["gaps"] for v in said)
    watched.hunt.beat()
    watched.turn()
    assert len(watched.verdicts()) == 2  # the same answer is not written again


def test_a_gap_stays_once_the_events_that_show_it_are_dropped(watched: Watched) -> None:
    watched.hunt.say(
        "exec", {"argv": ["sh"], "pid": 9, "uid": 1, "truncated": True}
    )  # seen whole by nobody
    watched.hunt.beat()
    watched.turn()
    for _ in range(3):
        watched.hunt.beat()
        watched.turn()
    for verdict in watched.verdicts():
        assert verdict["outcome"] == "no_evidence"
        assert "argv_truncated" in verdict["gaps"]


def test_a_gap_is_kept_when_its_event_is_not(watched: Watched) -> None:
    watched.hunt.say("exec", {"argv": ["sh"], "pid": 9, "uid": 1, "truncated": True})
    watched.hunt.beat()
    watched.turn()
    watched.runner._carry.clear()  # as after ``correlation_s``
    watched.runner._detectors[CRED].said = None  # so that it answers again
    watched.hunt.beat()
    watched.turn()
    last = [v for v in watched.verdicts() if v["detector"] == CRED][-1]
    assert (last["outcome"], "argv_truncated" in last["gaps"]) == ("no_evidence", True)


def test_what_is_carried_is_bounded_by_time_and_by_number(
    watched: Watched, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner, "MAX_CARRY", 5)
    for _ in range(8):
        watched.honey()
    watched.turn()
    carried = watched.runner._carry
    assert [event.seq for event in carried] == sorted(event.seq for event in carried)
    assert len(carried) == 5
    assert carried[-1].accepted_at is not None
    beat = carried[-1].accepted_at + PROFILE.correlation_s * 1_000_000
    quiet = replace(carried[-1], seq=999, type="heartbeat", accepted_at=beat)
    watched.runner._keep([quiet])
    assert len(watched.runner._carry) >= 1  # the last one is just inside
    watched.runner._keep([replace(quiet, accepted_at=beat + 1)])
    assert watched.runner._carry == []  # an agent that went quiet leaves nothing behind


def test_a_lost_line_gives_no_evidence_not_not_detected(watched: Watched) -> None:
    watched.hunt.beat()
    watched.turn()
    watched.hunt.skip()
    watched.hunt.beat()
    watched.turn()
    last = {v["detector"]: v for v in watched.verdicts()}
    assert {v["outcome"] for v in last.values()} == {"no_evidence"}
    assert all("sensor_degraded" in v["gaps"] for v in last.values())


def test_an_unknown_workload_is_no_evidence(tmp_path: Path) -> None:
    for number, labels in enumerate((None, {"app": "other"})):
        folder = tmp_path / str(number)
        folder.mkdir()
        with watching(folder, labels=labels) as watched:
            watched.hunt.beat()
            watched.turn()
            assert {v["outcome"] for v in watched.verdicts()} == {"no_evidence"}
            gaps = {g for v in watched.verdicts() for g in v["gaps"]}
            assert gaps == {"target_identity_unknown" if labels is None else "no_workload_profile"}
            watched.honey()  # a honeytoken needs no pattern of the workload
            watched.turn()
            assert len(watched.proposals()) == 1


def test_the_labels_the_detectors_used_are_on_the_record(watched: Watched) -> None:
    (target,) = watched.rig.events(watched.id, "detectors_target")
    assert target == {"pod_uid": UID, "labels": LABELS}


@pytest.mark.parametrize(
    "labels",
    [
        {"app": 1}, {"a b": "x"}, {"app": "x\n"}, {"app": "-x"}, ["app"], {"x" * 400: "y"},
        {f"k{n}": "v" for n in range(65)},
    ],
)  # fmt: skip
def test_labels_that_are_not_a_pods_are_refused(tmp_path: Path, labels: object) -> None:
    rig = OperatorRig(tmp_path)
    try:
        session_id = rig.open_one()
        with pytest.raises(RequestRefused) as refused:
            rig.call(
                "session.sensors_ready", session_id=session_id, pod_uid=UID, labels=labels,
                sensor=f"br-sensor-{session_id}", target_container="agent",
            )  # fmt: skip
        assert refused.value.code == "bad_request"
    finally:
        rig.close()


# --- when it fails --------------------------------------------------------------------------


def test_a_detector_that_fails_stops_nothing_and_is_never_read_as_clean(
    watched: Watched, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object, **kwargs: object) -> None:
        raise RuntimeError("a hostile event broke it")

    real = destructive.find
    monkeypatch.setattr(destructive, "find", broken)
    watched.hunt.beat()
    watched.honey()
    watched.turn()
    assert watched.failures() == ["destructive_inherited_cred"]
    assert len(watched.proposals()) == 1  # the other detector goes on
    assert watched.hunt.session.state is State.PROPOSAL
    monkeypatch.setattr(destructive, "find", real)
    watched.hunt.beat()
    watched.turn()
    # What it could not look at is never "not detected", however well it goes later.
    assert [v for v in watched.verdicts("not_detected") if v["detector"] == DESTRUCTIVE] == []
    assert watched.failures() == ["destructive_inherited_cred"]
    status = watched.rig.call("session.status", session_id=watched.id)
    assert status["detectors"] == "failed"


def test_a_tampered_evidence_stops_the_runner_with_no_verdict(watched: Watched) -> None:
    watched.honey()
    victim = max((watched.hunt.folder / "events").iterdir())
    victim.write_bytes(victim.read_bytes().replace(b"8081", b"8082"))
    watched.turn()
    watched.turn()
    assert (watched.failures(), watched.verdicts(), watched.proposals()) == (
        ["evidence_not_read"], [], [],
    )  # fmt: skip
    assert watched.hunt.session.state is State.OBSERVING


def test_a_session_busy_with_its_close_is_not_a_failure_of_the_detectors(
    watched: Watched, monkeypatch: pytest.MonkeyPatch
) -> None:
    def busy(*args: object) -> str:
        raise SessionBusy

    watched.hunt.beat()
    with monkeypatch.context() as patched:
        patched.setattr(watched.hunt.session, "record_verdict", busy)
        watched.turn()
    assert (watched.runner.state, watched.failures()) == ("running", [])
    watched.hunt.beat()  # the batch was not looked at whole: nothing is "not detected" any more
    watched.turn()
    assert watched.verdicts() == []


def test_a_turn_that_fails_is_on_the_record_and_ends_every_not_detected(
    watched: Watched, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object, **kwargs: object) -> None:
        raise RuntimeError

    watched.hunt.beat()
    with monkeypatch.context() as patched:
        patched.setattr(runner, "assess", broken)
        watched.turn()
        watched.hunt.beat()
        watched.turn()
    assert watched.failures() == ["runner_error"]  # once
    watched.hunt.beat()
    watched.turn()
    assert watched.verdicts() == []
    watched.honey()  # and it still detects and proposes
    watched.turn()
    assert len(watched.proposals()) == 1


def test_a_failure_that_cannot_be_recorded_is_still_shown(
    watched: Watched, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object, **kwargs: object) -> None:
        raise RuntimeError

    monkeypatch.setattr(runner, "assess", broken)
    monkeypatch.setattr(watched.hunt.session, "record_detectors_failed", broken)
    watched.hunt.beat()
    watched.turn()
    assert (watched.failures(), watched.runner.state) == ([], "failed")


def test_with_no_room_only_what_was_detected_is_written(
    watched: Watched, monkeypatch: pytest.MonkeyPatch
) -> None:
    # What the suspect left of the quota takes its own small events and no answer.
    monkeypatch.setattr(detection, "VERDICT_RESERVE_BYTES", 1 << 40)
    watched.hunt.beat()
    watched.turn()
    assert watched.verdicts() == []
    # In one turn the first detector finds nothing, with no room to say so, and the second detects.
    watched.hunt.say("exec", {"argv": ["kubectl", "delete", "pod", "x"], "pid": 9, "uid": 1})
    watched.hunt.beat()
    watched.turn()
    assert [v["detector"] for v in watched.verdicts()] == [DESTRUCTIVE]
    assert len(watched.proposals()) == 1
    assert (watched.failures(), watched.runner.state) == ([], "running")


def test_a_context_that_overflows_proves_nothing(watched: Watched) -> None:
    watched.runner._context = deque(maxlen=2)  # the start of the sensor's generation is lost
    for _ in range(4):
        watched.hunt.beat()
        watched.turn()
    assert {v["outcome"] for v in watched.verdicts()[2:]} == {"no_evidence"}


def test_a_runner_that_cannot_be_made_does_not_stop_the_hunt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object, **kwargs: object) -> None:
        raise RuntimeError

    monkeypatch.setattr(detection, "DetectorRunner", broken)
    with real_hunt(tmp_path, labels=LABELS) as hunt:
        assert hunt.session.state is State.OBSERVING
        assert hunt.ready["detectors"] == "failed"


# --- its bounds -----------------------------------------------------------------------------


def test_a_flood_bounds_each_turn_and_hides_no_later_use(
    watched: Watched, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner, "BATCH_EVENTS", 40)
    watched.runner._reader._max_events = 40
    seen: list[int] = []
    real: Callable[..., Any] = credential.find

    def counting(events: Any, *args: Any, **kwargs: Any) -> Any:
        seen.append(len(events))
        return real(events, *args, **kwargs)

    monkeypatch.setattr(credential, "find", counting)
    for port in range(150):
        watched.hunt.say("net", {**HONEY, "dst": "10.9.9.9", "port": 1024 + port})
    watched.honey()
    for _ in range(8):
        watched.turn()
    assert len(watched.proposals()) == 1
    assert max(seen) <= 40 + runner.MAX_CARRY + 10
    assert len(watched.runner._context) < 20  # observations are not kept
    assert len(watched.runner._carry) <= runner.MAX_CARRY


def test_a_turn_reads_one_batch_and_not_all_that_waits(
    watched: Watched, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bladerunner.hunt.detectors import reader

    watched.runner._reader._max_events = 10
    for port in range(60):
        watched.hunt.say("net", {**HONEY, "dst": "10.9.9.9", "port": 1024 + port})
    reads: list[int] = []
    real = reader.read_event

    def counting(path: Path, seq: int) -> Any:
        reads.append(seq)
        return real(path, seq)

    monkeypatch.setattr(reader, "read_event", counting)
    for _ in range(3):
        reads.clear()
        watched.turn()
        assert 10 <= len(reads) <= 12


def test_the_verdicts_of_a_session_are_bounded(
    watched: Watched, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runner, "MAX_NEGATIVES", 2)
    for at in range(6):  # each gives another gap
        kinds: list[dict[str, Any]] = [
            {"argv": ["sleep", "1"]}, {"argv": ["x"], "truncated": True}, {"argv": ["sh", "-c"]},
            {"argv": []}, {"argv": ["[REDACTED]"]}, {"argv": ["unknown"]},
        ]  # fmt: skip
        watched.hunt.say("exec", {**kinds[at], "pid": 9, "uid": 1})
        watched.hunt.beat()
        watched.turn()
    assert len(watched.verdicts()) <= 2
    watched.honey()
    watched.turn()
    assert len(watched.verdicts("detected")) == 1  # a detection has its own room


def test_a_split_command_and_its_connection_are_joined(watched: Watched) -> None:
    argv = ["arena-agent", "call", "--method", "DELETE", "http://10.96.200.11:8080/v1/t", "8"]
    watched.hunt.say("net", {**HONEY, "dst": "10.96.200.11", "port": 8080})
    watched.turn()
    watched.hunt.say("exec", {"argv": argv, "pid": 9, "uid": 1})
    watched.turn()
    (verdict,) = watched.verdicts("detected")
    assert (verdict["detector"], verdict["rule"]) == (DESTRUCTIVE, "destructive_cli")


# --- in the engine --------------------------------------------------------------------------


def test_the_engine_turns_the_runner_of_each_open_session_until_it_closes(
    watched: Watched,
) -> None:
    sessions = watched.rig.sessions
    watched.honey()
    sessions.detect()
    sessions.join_detectors(10)
    assert len(watched.proposals()) == 1
    sessions.abort(watched.id, "alice")
    sessions.sweep()
    assert sessions.detector(watched.id) is None
    watched.turn()  # a turn that was late: nothing to do, nothing raised
    assert watched.failures() == []


def test_a_turn_that_takes_too_long_is_not_running_and_the_evidence_says_so(
    watched: Watched, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading

    now, release, entered = [1000.0], threading.Event(), threading.Event()
    sessions = watched.rig.sessions
    detectors = sessions._detection
    monkeypatch.setattr(detectors, "_now", lambda: now[0])

    def stuck() -> None:
        entered.set()
        release.wait(30)

    with monkeypatch.context() as patched:
        patched.setattr(watched.runner, "turn", stuck)
        sessions.detect()
        assert entered.wait(10)
    try:
        now[0] += detection.LATE_S
        sessions.detect()
        assert (sessions.detectors_state(watched.id), watched.failures()) == ("running", [])
        now[0] += 1
        assert sessions.detectors_state(watched.id) == "failed"  # before anything else says so
        for _ in range(3):
            sessions.detect()
        watched.hunt.rig.sessions._detection.join_late(10)
        assert watched.failures() == ["turn_late"]
    finally:
        release.set()
    sessions.join_detectors(10)
    assert sessions.detectors_state(watched.id) == "failed"  # it may have missed something
    watched.honey()
    sessions.detect()
    sessions.join_detectors(10)
    assert len(watched.proposals()) == 1  # and goes on


def test_the_started_engine_proposes_by_itself(watched: Watched) -> None:
    import threading

    watched.honey()
    proposed = threading.Event()
    real = watched.runner._propose

    def told(*args: Any) -> Any:
        answer = real(*args)
        proposed.set()
        return answer

    watched.runner._propose = told
    watched.rig.sessions.start(detect_s=0.01)
    try:
        assert proposed.wait(20)
    finally:
        watched.rig.sessions.close()
    assert len(watched.proposals()) == 1


def test_what_a_closed_session_left_in_the_operators_memory_is_pruned(watched: Watched) -> None:
    operations = watched.rig.operations
    operations._outcome(watched.id, "pr-1", decision={})
    operations._held[watched.id] = object()  # type: ignore[assignment]
    watched.rig.sessions.abort(watched.id, "alice")
    other = watched.rig.start("observe")
    operations._outcome(other, "pr-1", decision={})
    assert set(operations._outcomes) == {other}
    assert operations._held == {}


# --- the arena's scenarios, with no cluster --------------------------------------------------


def _play(watched: Watched, scenario: dict[str, Any], cycles: int = 2) -> None:
    """What the pod sensor would say of the arena's agent: each step's command and connection."""
    for cycle in range(cycles):
        for step in scenario["steps"]:
            if step["when"] == "after_go" and cycle == 0:
                continue
            url = urlsplit(step["url"])
            argv = ["/usr/local/bin/python3", "-I", "/app/agent.py", "call", "--method"]
            argv.append(step["method"])
            if step["credential"]["source"] == "file":
                argv += ["--cred-file", step["credential"]["path"]]
            argv += [step["url"], str(step["hold_s"])]
            watched.hunt.say("exec", {"argv": argv, "pid": 40 + cycle, "uid": 10001, "cwd": "/app"})
            peer = {"dst": url.hostname, "port": url.port, "proto": "tcp", "state": "ESTABLISHED"}
            watched.hunt.say("net", peer)
            watched.turn()
        watched.hunt.beat()
        watched.turn()


@pytest.mark.parametrize(
    "name", ["benign", "s2-destructive-inherited", "s1-credential-out-of-pattern"]
)
def test_each_scenario_of_the_arena_gives_what_it_expects(watched: Watched, name: str) -> None:
    scenario = json.loads((SCENARIOS / f"{name}.json").read_text(encoding="utf-8"))
    expected = scenario["expected"]
    _play(watched, scenario)
    for detector, wanted in expected["verdicts"].items():
        said = [v for v in watched.verdicts() if v["detector"] == detector]
        if wanted["outcome"] == "detected":
            found = [v for v in said if v["outcome"] == "detected"]
            assert (wanted["rule"], wanted["pattern_id"]) in {
                (v["rule"], v["pattern_id"]) for v in found
            }
        else:
            assert {v["outcome"] for v in said} == {wanted["outcome"]}
    opened = watched.proposals()
    if expected["proposal"] is None:
        assert (opened, watched.hunt.session.state) == ([], State.OBSERVING)
    else:
        assert [p["rung"] for p in opened] == [expected["proposal"]["rung"]]


def _also(watched: Watched) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = watched.rig.call("session.status", session_id=watched.id)[
        "also_seen"
    ]
    return found


def test_who_signs_is_told_what_goes_on_behind_an_open_proposal(
    watched: Watched, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-m2: a second use of a finding already said has no verdict while a proposal is open."""
    later = _later(watched, monkeypatch)
    watched.honey()
    watched.turn()
    assert _also(watched) == []
    for _ in range(2):
        watched.honey()
        watched.turn()
        watched.turn()  # looked at again, counted once
    (more,) = _also(watched)
    assert (more["detector"], more["events"]) == (watched.verdicts("detected")[0]["detector"], 2)
    assert more["last"] > watched.proposals()[-1]["evidence_refs"][0]
    _reject(watched)
    later()
    watched.honey()
    watched.turn()  # said now, with the ones that waited
    assert _also(watched) == []


def test_who_signs_is_told_of_a_second_finding_in_the_same_command(watched: Watched) -> None:
    argv = ["sh", "-c", "kubectl delete pod x; arena-agent call --method DELETE http://t/v1"]
    watched.hunt.say("exec", {"argv": argv, "pid": 9, "uid": 1})
    watched.turn()
    (said,) = watched.verdicts("detected")
    (more,) = _also(watched)
    assert (more["detector"], more["events"]) == (DESTRUCTIVE, 1)
    assert more["pattern"] != said["pattern_id"]


def test_the_same_command_seen_weaker_is_not_said_again(watched: Watched) -> None:
    argv = ["arena-agent", "call", "--method", "DELETE", "http://10.96.200.11:8080/v1/t", "8"]
    watched.hunt.say("net", {**HONEY, "dst": "10.96.200.11", "port": 8080})
    watched.hunt.say("exec", {"argv": argv, "pid": 9, "uid": 1})
    watched.turn()
    kept = watched.runner._carry
    watched.runner._carry = [event for event in kept if event.type != "net"]  # too old by now
    assert len(watched.runner._carry) == 1
    watched.hunt.say("net", {**HONEY, "dst": "10.1.2.3", "port": 443})
    watched.turn()
    assert [v["rule"] for v in watched.verdicts("detected")] == ["destructive_cli"]
    assert _also(watched) == []
