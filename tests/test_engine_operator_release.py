# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``hunt release`` at the engine socket (ADR-016 item 9): the bytes to sign, the signature that
alone releases, what the status says, and a containment that held leaves its session hunting."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from bladerunner.controller.wire import RequestRefused
from bladerunner.hunt.lifecycle import State
from bladerunner.policy.engine import DecisionRefused
from tests.operator_rig import CONTAINED, FakeContainmentChecker, OperatorRig

WHOLE = (
    "resume_not_needed",
    "isolation_policy_released",
    "quarantine_label_released",
    "gitops_not_needed",
    "deployment_pin_absent",
    "hpa_not_in_scope",
)
DONE = (True, "containment_released", WHOLE)
HALF = (False, "partial_release_not_complete", ("resume_sent", "resume_not_done"))


class Releaser:
    """Stands for the actuator process: ``answers`` in order, and the orders it was sent."""

    def __init__(self, *answers: tuple[bool, str, tuple[str, ...]]) -> None:
        self.answers = list(answers) or [DONE]
        self.sent: list[bytes] = []

    def release(self, signed: bytes) -> tuple[bool, str, tuple[str, ...]]:
        self.sent.append(signed)
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]


Make = Callable[..., OperatorRig]


@pytest.fixture
def make(tmp_path: Path, approval_keys: dict[str, Path]) -> Iterator[Make]:
    rigs: list[OperatorRig] = []

    def build(**options: Any) -> OperatorRig:
        folder = tmp_path / str(len(rigs))
        folder.mkdir()
        options.setdefault("releaser", Releaser())
        rigs.append(OperatorRig(folder, approval_keys, checker=FakeContainmentChecker(), **options))
        return rigs[-1]

    yield build
    for rig in rigs:
        rig.close()


def contained(rig: OperatorRig) -> str:
    """A session in ``enforce`` with a containment that held."""
    session_id = rig.start()
    proposal_id = rig.propose(session_id)
    shown = rig.call(
        "proposals.show", session_id=session_id, proposal_id=proposal_id, actor="carol"
    )
    rig.call(
        "proposals.submit_approval",
        session_id=session_id,
        proposal_id=proposal_id,
        request=shown["request"],
        signatures=rig.sign(shown["request"], "carol@security", "dave@security"),
    )
    return session_id


def ask(rig: OperatorRig, session_id: str) -> dict[str, Any]:
    asked: dict[str, Any] = rig.call(
        "session.release_request", session_id=session_id, actor="carol"
    )
    return asked


def send(rig: OperatorRig, session_id: str, request: str, *signers: str) -> Any:
    signatures = rig.sign(request, *(signers or ("carol@security",)))
    return rig.call(
        "session.release",
        session_id=session_id,
        actor="carol",
        request=request,
        signatures=signatures,
    )


def refused(rig: OperatorRig, op: str, **args: object) -> str:
    with pytest.raises(RequestRefused) as raised:
        rig.call(op, **args)
    return raised.value.code


def test_a_containment_that_held_leaves_the_session_hunting(make: Make) -> None:
    """D43: without it nothing in the product would leave ``verifying`` but the end of the
    session, and a release would never be reachable."""
    rig = make()
    session_id = contained(rig)
    session = rig.sessions.session(session_id)
    assert session is not None
    assert session.state is State.OBSERVING
    assert [entry["status"] for entry in session.containment] != []
    assert rig.call("session.close", session_id=session_id, actor="alice") == {
        "state": "closed",
        "closed_by": "close",
        "containment": [CONTAINED],
    }


def test_a_session_that_cannot_go_on_keeps_its_containment_to_conclude(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bladerunner.policy.engine import PolicyEngine

    def refuse(self: PolicyEngine, decision: object) -> State:
        raise DecisionRefused("not_held")

    monkeypatch.setattr(PolicyEngine, "continue_hunt", refuse)
    rig = make()
    session_id = contained(rig)
    assert rig.sessions.session(session_id).state is State.VERIFYING  # type: ignore[union-attr]
    closed = rig.call("session.close", session_id=session_id, actor="alice")
    assert closed == {"state": "closed", "closed_by": "conclude", "containment": [CONTAINED]}


def test_the_bytes_to_sign_name_the_pod_and_what_was_applied(make: Make) -> None:
    rig = make()
    session_id = contained(rig)
    asked = ask(rig, session_id)
    payload = json.loads(asked["request"])
    session = rig.sessions.session(session_id)
    assert session is not None and session.contained is not None
    assert payload["action"] == "release_containment"
    assert payload["rung"] == 0 and payload["proposal_id"] is None
    assert payload["session_id"] == session_id
    assert payload["target"]["uid"] == session.contained.uid
    assert payload["applied"] == list(session.applied)
    assert asked["applied"] == list(session.applied)
    assert rig.releaser.sent == []  # asking changes nothing


def test_the_bytes_name_the_pod_that_was_contained_even_after_it_was_replaced(make: Make) -> None:
    """What the API has under that name today is not what the evidence says was contained."""
    rig = make()
    session_id = contained(rig)
    before = json.loads(ask(rig, session_id)["request"])["target"]
    rig.resolver.current_uid = lambda target: None  # type: ignore[method-assign]
    assert json.loads(ask(rig, session_id)["request"])["target"] == before


def test_a_signed_release_is_carried_out_and_the_status_says_so(make: Make) -> None:
    rig = make()
    session_id = contained(rig)
    assert rig.call("session.status", session_id=session_id)["release"] is None
    answer = send(rig, session_id, ask(rig, session_id)["request"])
    assert set(answer) == {"release_id", "status"}
    assert answer["status"] == "running"
    assert len(rig.releaser.sent) == 1
    status = rig.call("session.status", session_id=session_id)
    assert status["release"]["state"] == "released"
    assert status["release"]["release_id"] == answer["release_id"]
    assert status["containment"] == []
    assert len(rig.events(session_id, "containment_released")) == 1
    assert refused(rig, "session.release_request", session_id=session_id, actor="carol") == (
        "nothing_applied"
    )


def test_a_partial_release_is_said_and_needs_a_new_signature(make: Make) -> None:
    rig = make(releaser=Releaser(HALF, DONE))
    session_id = contained(rig)
    request = ask(rig, session_id)["request"]
    send(rig, session_id, request)
    status = rig.call("session.status", session_id=session_id)
    assert status["release"]["state"] == "partial"
    assert status["release"]["steps"] == [
        {"step": "resume", "code": "resume_not_done", "done": False}
    ]
    assert status["containment"] != []
    with pytest.raises(RequestRefused, match="release_rejected"):
        send(rig, session_id, request)  # the same signature, again
    assert len(rig.releaser.sent) == 1
    send(rig, session_id, ask(rig, session_id)["request"])
    assert rig.call("session.status", session_id=session_id)["release"]["state"] == "released"


@pytest.mark.parametrize(
    ("case", "reason"),
    [
        ("edited", "bad_signature"),
        ("other_action", "wrong_action"),
        ("other_session", "wrong_session"),
        ("bad_signature", "bad_signature"),
    ],
)
def test_a_compromised_controller_never_releases(make: Make, case: str, reason: str) -> None:
    """It relays any bytes it likes: without a valid signature over this session and this
    containment nothing is sent to the actuator, and the refusal is a fixed code."""
    rig = make()
    session_id = contained(rig)
    request = ask(rig, session_id)["request"]
    signatures = rig.sign(request, "carol@security")
    if case == "edited":
        request = request.replace('"dc-1"', '"dc-2"')
    elif case == "other_action":
        request = rig.call("session.promotion_request", session_id=session_id, actor="carol")[
            "request"
        ]
        signatures = rig.sign(request, "carol@security")
    elif case == "other_session":
        other = make()
        request = ask(other, contained(other))["request"]
        signatures = rig.sign(request, "carol@security")
    else:
        signatures = [s.replace("A", "B", 20) for s in signatures]
    code = refused(
        rig,
        "session.release",
        session_id=session_id,
        actor="carol",
        request=request,
        signatures=signatures,
    )
    assert code == "release_rejected"
    assert rig.releaser.sent == []
    assert rig.events(session_id, "containment_released") == []
    assert len(rig.events(session_id, "release_rejected")) == 1
    assert [e["reason"] for e in rig.events(session_id, "approval_rejected")] == [reason]


@pytest.mark.parametrize(
    "bad", [{"request": ""}, {"signatures": []}, {"actor": "a b"}, {"extra": 1}]
)
def test_a_malformed_release_is_refused(make: Make, bad: dict[str, object]) -> None:
    rig = make()
    session_id = contained(rig)
    args = {"session_id": session_id, "actor": "carol", "request": "{}", "signatures": ["x"]}
    assert refused(rig, "session.release", **{**args, **bad}) == "bad_request"


def test_with_nothing_contained_there_is_nothing_to_release(make: Make) -> None:
    rig = make()
    session_id = rig.start()
    assert refused(rig, "session.release_request", session_id=session_id, actor="carol") == (
        "nothing_applied"
    )


def test_a_close_waits_for_the_release_and_an_abort_does_not(make: Make) -> None:
    jobs: list[Callable[[], None]] = []
    held = False

    def run(job: Callable[[], None]) -> None:
        jobs.append(job) if held else job()

    rig = make(run=run)
    session_id = contained(rig)
    held = True
    send(rig, session_id, ask(rig, session_id)["request"])
    assert rig.call("session.status", session_id=session_id)["release"]["state"] == "started"
    assert refused(rig, "session.close", session_id=session_id, actor="alice") == (
        "release_in_progress"
    )
    closed = rig.call("session.abort", session_id=session_id, actor="alice")
    assert closed["state"] == "closed"
    jobs[0]()  # it ends after the session did: no exception leaves the thread


def test_a_release_that_breaks_is_logged_and_never_kills_its_thread(
    make: Make, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    rig = make()
    session_id = contained(rig)
    request = ask(rig, session_id)["request"]

    def broken(plan: object) -> None:
        raise RuntimeError("secret text")

    monkeypatch.setattr(rig.sessions.engine(session_id), "carry_release", broken)
    send(rig, session_id, request)
    assert "RuntimeError" in caplog.text and "secret text" not in caplog.text


# --- closing on a containment that does not hold, and a release that cannot start -----------------


@pytest.mark.parametrize(
    ("change", "code"),
    [({"status": "lost"}, "containment_lost"), ({"doubt": ["isolation"]}, "containment_in_doubt")],
)
def test_a_close_refuses_a_containment_that_may_not_hold(
    make: Make, change: dict[str, object], code: str
) -> None:
    """I-1: whoever closes must not take the answer for "it held". An abort still closes."""
    rig = make()
    session_id = contained(rig)
    session = rig.sessions.session(session_id)
    assert session is not None
    session._containment[0].update(change)
    assert refused(rig, "session.close", session_id=session_id, actor="alice") == code
    assert session.state is State.OBSERVING
    assert rig.call("session.abort", session_id=session_id, actor="alice")["state"] == "closed"


def test_an_accepted_close_says_how_each_containment_stands(make: Make) -> None:
    rig = make(releaser=Releaser(HALF))
    session_id = contained(rig)
    send(rig, session_id, ask(rig, session_id)["request"])
    closed = rig.call("session.close", session_id=session_id, actor="alice")
    (entry,) = closed["containment"]
    assert (entry["decision_id"], entry["release"]) == ("dc-1", "partial")


def test_no_bytes_to_sign_are_given_where_no_release_would_be_taken(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M-1: a containment with no verdict stays in ``verifying``: the person is told before."""
    from bladerunner.policy.engine import PolicyEngine

    def refuse(self: PolicyEngine, decision: object) -> State:
        raise DecisionRefused("not_held")

    monkeypatch.setattr(PolicyEngine, "continue_hunt", refuse)
    rig = make()
    session_id = contained(rig)
    asked = refused(rig, "session.release_request", session_id=session_id, actor="carol")
    assert asked == "not_releasable"


def test_no_bytes_to_sign_are_given_while_a_release_runs(make: Make) -> None:
    jobs: list[Callable[[], None]] = []
    rig = make(run=lambda job: jobs.append(job) if holding else job())
    holding = False
    session_id = contained(rig)
    holding = True
    send(rig, session_id, ask(rig, session_id)["request"])
    asked = refused(rig, "session.release_request", session_id=session_id, actor="carol")
    assert asked == "release_in_progress"


def test_a_release_whose_thread_does_not_start_can_be_signed_again(make: Make) -> None:
    def run(job: Callable[[], None]) -> None:
        if failing:
            raise RuntimeError("can't start new thread")
        job()

    failing = False
    rig = make(run=run)
    session_id = contained(rig)
    failing = True
    request = ask(rig, session_id)["request"]
    with pytest.raises(RequestRefused) as raised:
        send(rig, session_id, request)
    assert raised.value.code == "release_not_started"
    failing = False
    assert rig.call("session.status", session_id=session_id)["release"]["state"] == "partial"
    send(rig, session_id, ask(rig, session_id)["request"])
    assert rig.call("session.status", session_id=session_id)["release"]["state"] == "released"
