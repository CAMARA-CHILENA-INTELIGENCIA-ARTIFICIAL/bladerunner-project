# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The operator's commands on the engine socket (C18): every argument is hostile, every signature
is verified by the engine, and nothing the controller relays makes the engine act unsigned."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any, NoReturn

import pytest

from bladerunner.controller.wire import RequestRefused
from bladerunner.engine.operator import CLOSE_DETAIL
from bladerunner.hunt.lifecycle import State
from bladerunner.log_lines import LINES
from tests.operator_rig import (
    CONTAINED,
    UID,
    FakeContainmentChecker,
    OperatorRig,
    actions_accepted,
)


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[OperatorRig]:
    made = OperatorRig(tmp_path)
    yield made
    made.close()


@pytest.fixture
def signed(tmp_path: Path, approval_keys: dict[str, Path]) -> Iterator[OperatorRig]:
    made = OperatorRig(tmp_path, approval_keys)
    yield made
    made.close()


def refused(rig: OperatorRig, op: str, /, **args: object) -> str:
    with pytest.raises(RequestRefused) as caught:
        rig.call(op, **args)
    return caught.value.code


EMPTY_STATUS = {
    "sessions": [],
    "pending_revokes": [],
    "orphans": [],
    "orphans_total": 0,
    "cchia": "off",
}


def _empty() -> dict[str, object]:
    """The lines dropped are the process's, whoever wrote them."""
    return {**EMPTY_STATUS, "log_lines_dropped": LINES.dropped}


OPEN = {
    "namespace": "agents",
    "kind": "Pod",
    "name": "suspect-0",
    "ttl_s": 1800,
    "actor": "alice",
}


# --- hunt start ---------------------------------------------------------------------------


def test_a_session_opens_in_observe_and_prepares(rig: OperatorRig) -> None:
    opened = rig.call("session.open", **OPEN, mode="observe", policy=None)
    assert (opened["mode"], opened["state"], opened["opened_by"]) == (
        "observe",
        "preparing",
        "alice",
    )
    ready = rig.call("session.sensors_ready", session_id=opened["session_id"])
    assert ready["state"] == "observing"
    assert rig.call("session.status", session_id=opened["session_id"])["mode"] == "observe"


@pytest.mark.parametrize("policy", [None, "loaded", "1999.1.0"])
@pytest.mark.parametrize("changes", [{}, {"kind": "Deployment"}, {"ttl_s": 0}])
def test_an_enforce_open_is_refused_with_a_fixed_code(
    rig: OperatorRig, policy: str | None, changes: dict[str, object]
) -> None:
    # ADR-015 item 1: every session opens in observe, whatever else the open carries.
    named = rig.policy.version if policy == "loaded" else policy
    args = {**OPEN, **changes, "mode": "enforce", "policy": named}
    assert refused(rig, "session.open", **args) == "open_is_observe_only"
    assert rig.call("status") == _empty()
    assert not rig.root.exists() or not list(rig.root.iterdir())
    assert rig.grants.outcomes() == []  # no grant_observe either


def test_a_signed_promotion_through_the_socket(signed: OperatorRig) -> None:
    session_id = signed.start("observe")
    asked = signed.call("session.promotion_request", session_id=session_id, actor="carol")
    request = asked["request"]
    assert '"action":"promote_enforce"' in request and '"rung":0' in request
    status = signed.call("session.status", session_id=session_id)
    assert asked["session_expires_at"] == status["expires_at"]
    forged = ["-----BEGIN SSH SIGNATURE-----\nforged\n-----END SSH SIGNATURE-----\n"]
    args = {"session_id": session_id, "actor": "carol", "request": request}
    assert refused(signed, "session.promote", **args, signatures=forged) == "promotion_rejected"
    assert signed.call("session.status", session_id=session_id)["mode"] == "observe"
    promoted = signed.call(
        "session.promote", **args, signatures=signed.sign(request, "carol@security")
    )
    assert (promoted["mode"], promoted["state"]) == ("enforce", "observing")
    assert signed.call("session.status", session_id=session_id)["mode"] == "enforce"
    assert len(signed.events(session_id, "mode_promoted")) == 1
    # One signature, one use.
    again = {**args, "signatures": signed.sign(request, "carol@security")}
    assert refused(signed, "session.promote", **again) == "promotion_rejected"


def test_a_promotion_request_needs_its_fields(signed: OperatorRig) -> None:
    session_id = signed.start("observe")
    assert refused(signed, "session.promotion_request", session_id=session_id) == "bad_request"
    assert (
        refused(signed, "session.promote", session_id=session_id, actor="carol", request="{}")
        == "bad_request"
    )


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"namespace": "kube-system"}, "not_huntable"),
        ({"mode": "monitor"}, "bad_request"),
        ({"ttl_s": 0}, "bad_request"),
        ({"ttl_s": 4 * 3600 + 1}, "bad_request"),
        ({"ttl_s": "60"}, "bad_request"),
        ({"ttl_s": True}, "bad_request"),
        ({"actor": "al ice"}, "bad_request"),
        ({"actor": ""}, "bad_request"),
        ({"name": "Not_A_Name"}, "bad_request"),
        ({"name": 7}, "bad_request"),
        ({"policy": 7}, "bad_request"),
    ],
)
def test_a_malformed_open_is_refused(rig: OperatorRig, changes: dict[str, Any], code: str) -> None:
    args = {**OPEN, "mode": "observe", "policy": None, **changes}
    assert refused(rig, "session.open", **args) == code


def test_an_open_with_a_missing_or_extra_field_is_refused(rig: OperatorRig) -> None:
    assert refused(rig, "session.open", **OPEN, mode="observe") == "bad_request"
    extra = {**OPEN, "mode": "observe", "policy": None, "trigger": "tripwire"}
    assert refused(rig, "session.open", **extra) == "bad_request"


def test_opening_grants_observe_on_the_target(rig: OperatorRig) -> None:
    session_id = rig.start("observe")
    assert rig.sessions.session(session_id) is not None
    rig.grants.send_pending()
    assert session_id not in rig.grants.pending_revokes()


# --- hunt status, abort and close ---------------------------------------------------------


def test_close_before_observing_is_still_an_abort(rig: OperatorRig) -> None:
    opened = rig.call("session.open", **OPEN, mode="observe", policy=None)
    session_id = opened["session_id"]
    assert rig.call("session.close", session_id=session_id, actor="alice") == {
        "state": "closed",
        "closed_by": "close",
        "containment": [],
    }
    (closed,) = [t for t in rig.events(session_id, "transition") if t["event"] == "abort"]
    assert (closed["from"], closed["actor"], closed["detail"]) == (
        "preparing",
        "alice",
        CLOSE_DETAIL,
    )


@pytest.mark.parametrize("kind", ["session.status", "proposals.list", "session.sensors_ready"])
def test_an_unknown_or_malformed_session_is_refused(rig: OperatorRig, kind: str) -> None:
    assert refused(rig, kind, session_id="hs-0000000000000000") == "no_session"
    assert refused(rig, kind, session_id="../etc") == "bad_request"
    assert refused(rig, kind, session_id=1) == "bad_request"


def test_close_of_an_observing_session_is_a_close_not_an_abort(rig: OperatorRig) -> None:
    # ADR-017 item 3: the lifecycle's close, so the after-pass runs; the answer is unchanged.
    session_id = rig.start("observe")
    assert rig.call("session.close", session_id=session_id, actor="alice") == {
        "state": "closed",
        "closed_by": "close",
        "containment": [],
    }
    assert rig.sessions.session(session_id) is None
    transitions = rig.events(session_id, "transition")
    assert not [t for t in transitions if t["event"] == "abort"]
    closed = transitions[-1]
    assert (closed["from"], closed["event"], closed["actor"]) == ("observing", "close", "alice")
    assert session_id in rig.grants.pending_revokes() or rig.grants.pending_revokes() == []
    assert refused(rig, "session.close", session_id=session_id, actor="alice") == "no_session"


def test_close_refuses_a_containment_not_verified_and_abort_still_stops_it(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    rig = OperatorRig(tmp_path, approval_keys)
    try:
        session_id = rig.start()
        proposal_id = rig.propose(session_id)
        request = rig.call(
            "proposals.show", session_id=session_id, proposal_id=proposal_id, actor="carol"
        )["request"]
        rig.call(
            "proposals.submit_approval",
            session_id=session_id,
            proposal_id=proposal_id,
            request=request,
            signatures=rig.sign(request, "carol@security", "dave@security"),
        )
        assert rig.sessions.session(session_id).state is State.VERIFYING  # type: ignore[union-attr]
        assert refused(rig, "session.close", session_id=session_id, actor="alice") == (
            "not_closable"
        )
        assert rig.call("session.abort", session_id=session_id, actor="alice") == {
            "state": "closed"
        }
    finally:
        rig.close()


def _stays_in_verifying(monkeypatch: pytest.MonkeyPatch) -> None:
    """The session cannot go on hunting after its containment held (D43): it is concluded."""
    from bladerunner.policy.engine import DecisionRefused, PolicyEngine

    monkeypatch.setattr(PolicyEngine, "continue_hunt", _boom(DecisionRefused("not_held")))


def test_close_concludes_a_containment_that_held(
    tmp_path: Path, approval_keys: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    _stays_in_verifying(monkeypatch)
    rig = OperatorRig(tmp_path, approval_keys, checker=FakeContainmentChecker())
    try:
        session_id = rig.start()
        proposal_id = rig.propose(session_id)
        request = rig.call(
            "proposals.show", session_id=session_id, proposal_id=proposal_id, actor="carol"
        )["request"]
        rig.call(
            "proposals.submit_approval",
            session_id=session_id,
            proposal_id=proposal_id,
            request=request,
            signatures=rig.sign(request, "carol@security", "dave@security"),
        )
        assert rig.call("session.close", session_id=session_id, actor="alice") == {
            "state": "closed",
            "closed_by": "conclude",
            "containment": [CONTAINED],
        }
        held = [t for t in rig.events(session_id, "transition") if t["event"] == "containment_held"]
        assert len(held) == 1
    finally:
        rig.close()


# --- proposals ----------------------------------------------------------------------------


def test_list_and_show_the_open_proposal_with_the_bytes_to_sign(signed: OperatorRig) -> None:
    session_id = signed.start()
    assert signed.call("proposals.list", session_id=session_id) == {"proposals": []}
    proposal_id = signed.propose(session_id)
    (listed,) = signed.call("proposals.list", session_id=session_id)["proposals"]
    assert (listed["proposal_id"], listed["open"], listed["rung"]) == (proposal_id, True, 4)
    shown = signed.call(
        "proposals.show", session_id=session_id, proposal_id=proposal_id, actor="carol"
    )
    assert shown["proposal"]["action"] == "terminate"
    request = shown["request"]
    assert f'"proposal_id":"{proposal_id}"' in request and '"rung":4' in request
    (checkpoint,) = [c for c in signed.events(session_id, "checkpoint") if c["proposal_id"]]
    assert checkpoint["proposal_id"] == proposal_id
    assert (
        refused(signed, "proposals.show", session_id=session_id, proposal_id="pr-9", actor="carol")
        == "no_proposal"
    )


def test_whoever_signs_the_next_rung_is_shown_what_the_containment_lost(
    signed: OperatorRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lb11 round 1: a loss does not lower the ladder, so the person who signs must see it."""
    session_id = signed.start()
    proposal_id = signed.propose(session_id)
    ask = {"session_id": session_id, "proposal_id": proposal_id, "actor": "alice"}
    assert signed.call("proposals.show", **ask)["containment"] == []
    entry = {
        "decision_id": "dc-1",
        "rung": 2,
        "action": "isolate_network",
        "target_uid": "u",
        "status": "lost",
        "lost": ["isolation_policy_missing"],
    }
    session = signed.sessions.session(session_id)
    monkeypatch.setattr(session, "_containment", [entry])
    assert signed.call("proposals.show", **ask)["containment"] == [entry]
    assert signed.call("session.status", session_id=session_id)["containment"] == [entry]


def test_submit_with_two_rung_four_signatures_executes_with_two_person_satisfied(
    signed: OperatorRig,
) -> None:
    session_id = signed.start()
    proposal_id = signed.propose(session_id)
    request = signed.call(
        "proposals.show", session_id=session_id, proposal_id=proposal_id, actor="carol"
    )["request"]
    answer = signed.call(
        "proposals.submit_approval",
        session_id=session_id,
        proposal_id=proposal_id,
        request=request,
        signatures=signed.sign(request, "carol@security", "dave@security"),
    )
    assert (answer["outcome"], answer["executing"]) == ("execute", True)
    (accepted,) = actions_accepted(signed, session_id)
    assert accepted["two_person"] == "satisfied"
    assert sorted(accepted["principals"]) == ["carol@security", "dave@security"]
    (call,) = [c for spy in signed.spies.values() for c in spy.calls]
    assert call[0] == "apply"
    outcome = signed.call("session.status", session_id=session_id)["outcomes"][proposal_id]
    assert outcome["action"]["status"] == "finished"
    assert outcome["action"]["verification"] == "unverified"


def test_one_rung_four_signature_decides_without_acting(signed: OperatorRig) -> None:
    session_id = signed.start()
    proposal_id = signed.propose(session_id)
    request = signed.call(
        "proposals.show", session_id=session_id, proposal_id=proposal_id, actor="carol"
    )["request"]
    answer = signed.call(
        "proposals.submit_approval",
        session_id=session_id,
        proposal_id=proposal_id,
        request=request,
        signatures=signed.sign(request, "carol@security"),
    )
    assert (answer["outcome"], answer["executing"]) == ("propose_only", False)
    assert actions_accepted(signed, session_id) == []
    assert not [c for spy in signed.spies.values() for c in spy.calls]


def test_a_bad_signature_never_runs_an_unsigned_rung(signed: OperatorRig) -> None:
    """Rung 1 needs no signature by policy: a relayed approval, even a junk one, never makes the
    engine act on the controller's word."""
    session_id = signed.start()
    proposal_id = signed.propose(session_id, rung=1)
    request = signed.call(
        "proposals.show", session_id=session_id, proposal_id=proposal_id, actor="carol"
    )["request"]
    answer = signed.call(
        "proposals.submit_approval",
        session_id=session_id,
        proposal_id=proposal_id,
        request=request,
        signatures=["-----BEGIN SSH SIGNATURE-----\nnot one\n-----END SSH SIGNATURE-----\n"],
    )
    assert answer["executing"] is False
    assert not [c for spy in signed.spies.values() for c in spy.calls]


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"signatures": []}, "bad_request"),
        ({"signatures": ["x"] * 5}, "bad_request"),
        ({"signatures": "sig"}, "bad_request"),
        ({"signatures": [7]}, "bad_request"),
        ({"request": ""}, "bad_request"),
        ({"request": "x" * (8 * 1024 + 1)}, "bad_request"),
        ({"request": "café"}, "bad_request"),
        ({"proposal_id": "pr-x"}, "bad_request"),
        ({"proposal_id": "pr-7"}, "no_proposal"),
    ],
)
def test_a_malformed_submission_is_refused(
    signed: OperatorRig, changes: dict[str, Any], code: str
) -> None:
    session_id = signed.start()
    proposal_id = signed.propose(session_id)
    args: dict[str, Any] = {
        "session_id": session_id,
        "proposal_id": proposal_id,
        "request": "{}",
        "signatures": ["sig"],
        **changes,
    }
    assert refused(signed, "proposals.submit_approval", **args) == code


# --- hunt extend --------------------------------------------------------------------------


def test_an_extension_needs_its_signature(tmp_path: Path, approval_keys: dict[str, Path]) -> None:
    from bladerunner.approval.doubles import StaticTargetResolver
    from bladerunner.approval.verifier import ApprovalVerifier
    from tests.test_policy_engine import MemoryNonces, signed_policy

    policy = signed_policy(tmp_path / "p", approval_keys)
    resolver = StaticTargetResolver(
        {("local", "agents", "Pod", "suspect-0"): "0f6c2b1e-1111-4a2b-9c3d-0123456789ab"}
    )

    def verifiers(session: Any) -> Any:
        verifier = ApprovalVerifier(
            policy.signers_path,
            policy.signers,
            policy.signer_roles,
            MemoryNonces(),
            resolver,
            max_validity=policy.approval_validity,
            two_person_rungs=policy.two_person_rungs,
        )
        return verifier.extension_verifier(session)

    rig = OperatorRig(tmp_path, approval_keys, extension_verifiers=verifiers)
    try:
        session_id = rig.start("observe")
        before = rig.call("session.status", session_id=session_id)["expires_at"]
        asked = rig.call(
            "session.extension_request", session_id=session_id, actor="carol", extra_s=600
        )
        request = asked["request"]
        assert '"action":"extend_ttl"' in request and '"rung":0' in request
        assert (
            refused(
                rig,
                "session.extend",
                session_id=session_id,
                actor="carol",
                extra_s=600,
                request=request,
                signatures=["-----BEGIN SSH SIGNATURE-----\nforged\n-----END SSH SIGNATURE-----\n"],
            )
            == "extension_rejected"
        )
        assert rig.call("session.status", session_id=session_id)["expires_at"] == before
        extended = rig.call(
            "session.extend",
            session_id=session_id,
            actor="carol",
            extra_s=600,
            request=request,
            signatures=rig.sign(request, "carol@security"),
        )
        assert extended["expires_at"] == asked["session_expires_at"]
        assert len(rig.events(session_id, "ttl_extended")) == 1
    finally:
        rig.close()


@pytest.mark.parametrize("extra", [0, 3601, "600", None])
def test_a_malformed_extension_is_refused(rig: OperatorRig, extra: object) -> None:
    session_id = rig.start("observe")
    assert (
        refused(
            rig, "session.extension_request", session_id=session_id, actor="carol", extra_s=extra
        )
        == "bad_request"
    )


def test_an_extension_of_a_gone_target_is_refused(rig: OperatorRig) -> None:
    session_id = rig.start("observe")
    rig.resolver._uids.clear()  # type: ignore[attr-defined]
    assert (
        refused(rig, "session.extension_request", session_id=session_id, actor="carol", extra_s=600)
        == "target_not_found"
    )


def test_decide_and_execute_are_not_commands(rig: OperatorRig) -> None:
    names = set(rig.handlers)
    assert not {n for n in names if "decide" in n or "execute" in n}
    assert {
        "session.open",
        "session.close",
        "session.extend",
        "proposals.list",
        "proposals.show",
        "proposals.submit_approval",
    } <= names


# --- races and failures the operator sees as codes -----------------------------------------


def test_sensors_ready_twice_is_refused(rig: OperatorRig) -> None:
    session_id = rig.start("observe")
    assert refused(rig, "session.sensors_ready", session_id=session_id) == "bad_state"


def test_an_open_past_the_cap_is_refused(tmp_path: Path) -> None:
    rig = OperatorRig(tmp_path, max_sessions=1)
    try:
        rig.start("observe")
        args = {**OPEN, "mode": "observe", "policy": None}
        assert refused(rig, "session.open", **args) == "too_many_sessions"
    finally:
        rig.close()


def test_the_default_runner_acts_on_its_own_thread(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    import time

    from bladerunner.engine.operator import Operations, operator_handlers

    rig = OperatorRig(tmp_path, approval_keys)
    try:
        rig.handlers.update(operator_handlers(Operations(rig.sessions)))
        session_id = rig.start()
        proposal_id = rig.propose(session_id)
        request = rig.call(
            "proposals.show", session_id=session_id, proposal_id=proposal_id, actor="carol"
        )["request"]
        rig.call(
            "proposals.submit_approval",
            session_id=session_id,
            proposal_id=proposal_id,
            request=request,
            signatures=rig.sign(request, "carol@security", "dave@security"),
        )
        deadline = time.monotonic() + 10
        while True:
            outcome = rig.call("session.status", session_id=session_id)["outcomes"][proposal_id]
            if outcome["action"]["status"] == "finished":
                break
            assert time.monotonic() < deadline
            time.sleep(0.05)
        assert outcome["action"]["verification"] == "unverified"
    finally:
        rig.close()


def test_a_close_during_the_action_is_refused(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    from bladerunner.policy.doubles import SpyActuator
    from bladerunner.policy.models import ActionName

    rig = OperatorRig(tmp_path, approval_keys)
    seen: list[str] = []
    spy = rig.spies[ActionName.TERMINATE]

    def during(order: Any) -> Any:
        seen.append(refused(rig, "session.close", session_id=session_id, actor="alice"))
        return SpyActuator._apply(spy, order)

    spy._apply = during  # type: ignore[method-assign]
    try:
        session_id = rig.start()
        proposal_id = rig.propose(session_id)
        request = rig.call(
            "proposals.show", session_id=session_id, proposal_id=proposal_id, actor="carol"
        )["request"]
        rig.call(
            "proposals.submit_approval",
            session_id=session_id,
            proposal_id=proposal_id,
            request=request,
            signatures=rig.sign(request, "carol@security", "dave@security"),
        )
        assert seen == ["not_closable"]
    finally:
        rig.close()


def _boom(error: BaseException) -> Any:
    def fail(*args: object, **kwargs: object) -> Any:
        raise error

    return fail


def test_a_session_that_vanishes_mid_command_is_no_session(
    rig: OperatorRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    session_id = rig.start("observe")
    # A close in preparing is still an abort (ADR-017 item 3), the call that can find it gone.
    preparing = rig.call("session.open", **OPEN, mode="observe", policy=None)["session_id"]
    monkeypatch.setattr(rig.sessions, "abort", _boom(KeyError(session_id)))
    monkeypatch.setattr(rig.sessions, "extend", _boom(KeyError(session_id)))
    assert refused(rig, "session.close", session_id=preparing, actor="alice") == "no_session"
    assert (
        refused(
            rig,
            "session.extend",
            session_id=session_id,
            actor="carol",
            extra_s=60,
            request="{}",
            signatures=["sig"],
        )
        == "no_session"
    )


def test_a_checkpoint_refused_mid_command_is_a_code(
    signed: OperatorRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bladerunner.hunt.session import TransitionRejected

    session_id = signed.start()
    proposal_id = signed.propose(session_id)
    session = signed.sessions.session(session_id)
    monkeypatch.setattr(session, "checkpoint", _boom(TransitionRejected("closed meanwhile")))
    assert (
        refused(
            signed, "proposals.show", session_id=session_id, proposal_id=proposal_id, actor="carol"
        )
        == "no_proposal"
    )
    assert (
        refused(
            signed, "session.extension_request", session_id=session_id, actor="carol", extra_s=60
        )
        == "bad_state"
    )


def test_a_failing_resolver_is_unresolved(
    rig: OperatorRig, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    session_id = rig.start("observe")
    monkeypatch.setattr(rig.resolver, "current_uid", _boom(RuntimeError("secret text")))
    assert (
        refused(rig, "session.extension_request", session_id=session_id, actor="carol", extra_s=60)
        == "unresolved"
    )
    assert "RuntimeError" in caplog.text and "secret text" not in caplog.text


def test_a_conclude_refused_mid_close_is_not_closable(
    tmp_path: Path, approval_keys: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    from bladerunner.policy.engine import DecisionRefused

    _stays_in_verifying(monkeypatch)
    rig = OperatorRig(tmp_path, approval_keys, checker=FakeContainmentChecker())
    try:
        session_id = rig.start()
        proposal_id = rig.propose(session_id)
        request = rig.call(
            "proposals.show", session_id=session_id, proposal_id=proposal_id, actor="carol"
        )["request"]
        rig.call(
            "proposals.submit_approval",
            session_id=session_id,
            proposal_id=proposal_id,
            request=request,
            signatures=rig.sign(request, "carol@security", "dave@security"),
        )
        engine = rig.sessions.engine(session_id)
        monkeypatch.setattr(engine, "conclude", _boom(DecisionRefused("not_held")))
        assert refused(rig, "session.close", session_id=session_id, actor="alice") == (
            "not_closable"
        )
    finally:
        rig.close()


@pytest.mark.parametrize(
    ("step", "error", "expected"),
    [
        ("decide", "refused", None),
        ("execute", "refused", {"status": "refused", "detail": "bad_mac"}),
        ("execute", "error", {"status": "refused", "detail": "action_error"}),
        ("verify", "refused", "bad_mac"),
        ("verify", "error", "error"),
    ],
)
def test_a_step_that_fails_is_reported_never_raised_from_the_actions_thread(
    signed: OperatorRig,
    monkeypatch: pytest.MonkeyPatch,
    step: str,
    error: str,
    expected: object,
) -> None:
    from bladerunner.policy.engine import DecisionRefused

    session_id = signed.start()
    proposal_id = signed.propose(session_id)
    request = signed.call(
        "proposals.show", session_id=session_id, proposal_id=proposal_id, actor="carol"
    )["request"]
    engine = signed.sessions.engine(session_id)
    raised = DecisionRefused("bad_mac") if error == "refused" else RuntimeError("boom")
    monkeypatch.setattr(engine, step, _boom(raised))
    args = {
        "session_id": session_id,
        "proposal_id": proposal_id,
        "request": request,
        "signatures": signed.sign(request, "carol@security", "dave@security"),
    }
    if step == "decide":
        assert refused(signed, "proposals.submit_approval", **args) == "bad_mac"
        return
    signed.call("proposals.submit_approval", **args)
    action = signed.call("session.status", session_id=session_id)["outcomes"][proposal_id]["action"]
    if step == "execute":
        assert action == expected
    else:
        assert action["verification"] == expected


# --- what the controller alone can reach (ADR-014, amendment of 2026-12-11) -----------------


def _grant_actions(rig: OperatorRig) -> set[str]:
    rig.grants.send_pending()
    return {action for _, action, _ in rig.grants.outcomes()}


def test_what_the_controller_relays_unsigned_only_ever_grants_observe(signed: OperatorRig) -> None:
    """Every command the controller can relay without a human signature the engine verifies:
    the only grant it leads to is observe, never contain, and never a regrant. The session stays
    in observe: a promotion needs a signature (ADR-015)."""
    session_id = signed.start("observe")
    proposal_id = signed.propose(session_id)
    signed.call("session.status", session_id=session_id)
    signed.call("proposals.list", session_id=session_id)
    request = signed.call(
        "proposals.show", session_id=session_id, proposal_id=proposal_id, actor="mallory"
    )["request"]
    junk = ["-----BEGIN SSH SIGNATURE-----\nnot one\n-----END SSH SIGNATURE-----\n"]
    signed.call(
        "proposals.submit_approval",
        session_id=session_id,
        proposal_id=proposal_id,
        request=request,
        signatures=junk,
    )
    extension = signed.call(
        "session.extension_request", session_id=session_id, extra_s=600, actor="mallory"
    )["request"]
    refused(
        signed,
        "session.extend",
        session_id=session_id,
        extra_s=600,
        request=extension,
        signatures=junk,
        actor="mallory",
    )
    promotion = signed.call("session.promotion_request", session_id=session_id, actor="mallory")
    args = {"session_id": session_id, "actor": "mallory", "request": promotion["request"]}
    assert refused(signed, "session.promote", **args, signatures=junk) == "promotion_rejected"
    signed.call("session.close", session_id=session_id, actor="mallory")
    assert _grant_actions(signed) == {"grant_observe", "revoke"}
    assert not [c for spy in signed.spies.values() for c in spy.calls]


@pytest.mark.parametrize("kind", ["Deployment", "Namespace", "pod", "Node"])
def test_an_open_on_anything_but_a_pod_is_refused(rig: OperatorRig, kind: str) -> None:
    args = {**OPEN, "kind": kind, "mode": "observe", "policy": None}
    assert refused(rig, "session.open", **args) == "not_a_pod"
    assert rig.call("status") == _empty()
    assert _grant_actions(rig) == set()


def test_open_sessions_are_capped_at_a_small_constant(tmp_path: Path) -> None:
    from bladerunner.engine.sessions import MAX_SESSIONS

    assert MAX_SESSIONS == 8
    rig = OperatorRig(tmp_path)
    try:
        for _ in range(MAX_SESSIONS):
            rig.start("observe")
        args = {**OPEN, "mode": "observe", "policy": None}
        assert refused(rig, "session.open", **args) == "too_many_sessions"
        assert len(rig.call("status")["sessions"]) == MAX_SESSIONS
    finally:
        rig.close()


def test_every_open_is_recorded_with_its_actor_and_channel(rig: OperatorRig) -> None:
    session_id = rig.start("observe", actor="alice")
    prepare = [e for e in rig.events(session_id, "transition") if e["event"] == "prepare"]
    assert [(e["actor"], e["detail"]) for e in prepare] == [("alice", "operator_socket")]


# --- the sensor and its target container are in the evidence ----------------------


def test_sensors_ready_records_the_pod_uid_of_the_attach(rig: OperatorRig) -> None:
    opened = rig.call("session.open", **OPEN, mode="observe", policy=None)
    session_id = opened["session_id"]
    rig.call(
        "session.sensors_ready",
        session_id=session_id,
        sensor=f"br-sensor-{session_id}",
        target_container="agent",
        pod_uid=UID,
    )
    ready = [e for e in rig.events(session_id, "transition") if e["event"] == "sensors_ready"]
    assert [(e["actor"], e["detail"]) for e in ready] == [
        ("controller", f"sensor=br-sensor-{session_id} target_container=agent pod_uid={UID}")
    ]


READY = {"sensor": "{own}", "target_container": "agent", "pod_uid": UID}


@pytest.mark.parametrize(
    "extra",
    [
        {**READY, "sensor": "br-sensor-hs-ffffffffffffffff"},  # another's
        {**READY, "sensor": "{own}-1"},  # the open's sensor has no number
        {**READY, "target_container": "Agent!"},
        {**READY, "target_container": 7},
        {**READY, "pod_uid": ""},
        {**READY, "pod_uid": f"{UID} target_container=other"},
        {**READY, "pod_uid": UID + "\n"},
        {**READY, "pod_uid": UID.upper()},
        {**READY, "pod_uid": "a" * 65},
        {**READY, "pod_uid": None},
        {"sensor": "{own}", "target_container": "agent"},  # whose pod: unknown, never assumed
        {"sensor": "{own}"},
        {"target_container": "agent"},
        {"pod_uid": UID},
    ],
)
def test_sensors_ready_refuses_any_other_sensor_container_or_uid(
    rig: OperatorRig, extra: dict[str, object]
) -> None:
    opened = rig.call("session.open", **OPEN, mode="observe", policy=None)
    session_id = opened["session_id"]
    own = f"br-sensor-{session_id}"
    args = {k: (v.replace("{own}", own) if isinstance(v, str) else v) for k, v in extra.items()}
    assert refused(rig, "session.sensors_ready", session_id=session_id, **args) == "bad_request"
    assert rig.call("session.status", session_id=session_id)["state"] == "preparing"


# --- the operator sees the granter's answer to the contain grant -------------------------------


def test_the_promote_reply_carries_the_contain_answer(
    rig: OperatorRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    promoted = rig.promote(rig.start("observe"))
    assert promoted["contain"] == {"answer": "granted", "outcome": "granted"}
    monkeypatch.setattr(
        rig.grants, "ask_contain", lambda *args, **kwargs: ("refused", "target_recreated")
    )
    # The first session holds contain in the same namespace, which refuses a second promotion
    # there (ADR-016 item 3, tests/test_policy_isolation_engine.py): set aside for this answer.
    monkeypatch.setattr(rig.grants, "contain_live_in", lambda *args, **kwargs: False)
    promoted = rig.promote(rig.start("observe"))
    assert promoted["mode"] == "enforce"
    assert promoted["contain"] == {"answer": "refused", "outcome": "target_recreated"}


@pytest.mark.parametrize(
    ("regrant", "reply"),
    [
        (None, {}),
        (("granted", "granted"), {"contain_regrant": {"answer": "granted", "outcome": "granted"}}),
        # Held behind an action of the session: answered later, recorded as contain_regrant.
        (
            ("queued", "regrant_queued"),
            {"contain_regrant": {"answer": "queued", "outcome": "regrant_queued"}},
        ),
    ],
)
def test_the_extend_reply_says_what_the_contain_regrant_answered(
    rig: OperatorRig,
    monkeypatch: pytest.MonkeyPatch,
    regrant: tuple[str, str] | None,
    reply: dict[str, object],
) -> None:
    session_id = rig.start("observe")
    monkeypatch.setattr(rig.sessions, "extend", lambda *args, **kwargs: regrant)
    answer = rig.call(
        "session.extend",
        session_id=session_id,
        actor="carol",
        extra_s=600,
        request="{}",
        signatures=["-----BEGIN SSH SIGNATURE-----\nx\n-----END SSH SIGNATURE-----\n"],
    )
    assert {k: v for k, v in answer.items() if k != "expires_at"} == reply


# --- Fix round (Le-A reviews I1/I-1, M8): session_busy, and the read-state/close race ---


def test_calls_on_a_session_being_assessed_answer_session_busy_at_once(tmp_path: Path) -> None:
    import threading
    import time

    from tests.test_cchia_session import BlockingAssessor

    assessor = BlockingAssessor()
    rig = OperatorRig(tmp_path, assessor=assessor)
    try:
        session_id = rig.start("observe")
        closing = threading.Thread(
            target=lambda: rig.call("session.close", session_id=session_id, actor="alice"),
            daemon=True,
        )
        closing.start()
        assert assessor.started.wait(5)
        calls: dict[str, dict[str, object]] = {
            "session.record": {
                "session_id": session_id,
                "source": "process",
                "type": "log",
                "event": {"n": 1},
            },
            "session.sensor_status": {
                "session_id": session_id,
                "sensor": f"br-sensor-{session_id}",
                "status": "DEGRADED",
                "reason": "sequence_gap",
            },
            "session.close": {"session_id": session_id, "actor": "bob"},
            "session.extension_request": {"session_id": session_id, "actor": "bob", "extra_s": 60},
            "session.promotion_request": {"session_id": session_id, "actor": "bob"},
        }
        for op, args in calls.items():
            began = time.monotonic()
            assert refused(rig, op, **args) == "session_busy", op
            assert time.monotonic() - began < 0.5, op
        rig.call("session.abort", session_id=session_id, actor="bob")
        closing.join(5)
        assert not closing.is_alive()
    finally:
        rig.close()


def test_a_close_that_loses_the_race_with_a_proposal_falls_back_to_the_abort(
    rig: OperatorRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bladerunner.hunt.session import TransitionRejected

    session_id = rig.start("observe")
    session = rig.sessions.session(session_id)
    assert session is not None

    def moved_on(**_: object) -> NoReturn:
        raise TransitionRejected("close is not allowed in proposal")

    monkeypatch.setattr(session, "close", moved_on)
    assert rig.call("session.close", session_id=session_id, actor="alice") == {
        "state": "closed",
        "closed_by": "close",
        "containment": [],
    }
    last = rig.events(session_id, "transition")[-1]
    assert (last["event"], last["actor"]) == ("abort", "alice")


# --- Fix round 2 (Le-A re-review R-I1): a close past its wait answers close_deadline ---


def test_a_close_past_its_wait_answers_close_deadline(
    rig: OperatorRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bladerunner.hunt.session import CloseDeadline

    session_id = rig.start("observe")
    session = rig.sessions.session(session_id)
    assert session is not None

    def late(**_: object) -> NoReturn:
        raise CloseDeadline("the observations in progress did not end in time")

    monkeypatch.setattr(session, "close", late)
    assert refused(rig, "session.close", session_id=session_id, actor="alice") == "close_deadline"


# --- Fix round 3 (Le-A re-review 3: R3-m1, R3-m4) ---


def test_a_conclude_past_its_wait_answers_close_deadline(
    tmp_path: Path, approval_keys: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """R3-m4: the conclude branch of ``hunt close`` maps ``CloseDeadline`` too."""
    from bladerunner.hunt.session import CloseDeadline

    _stays_in_verifying(monkeypatch)
    rig = OperatorRig(tmp_path, approval_keys, checker=FakeContainmentChecker())
    try:
        session_id = rig.start()
        proposal_id = rig.propose(session_id)
        request = rig.call(
            "proposals.show", session_id=session_id, proposal_id=proposal_id, actor="carol"
        )["request"]
        rig.call(
            "proposals.submit_approval",
            session_id=session_id,
            proposal_id=proposal_id,
            request=request,
            signatures=rig.sign(request, "carol@security", "dave@security"),
        )
        engine = rig.sessions.engine(session_id)
        monkeypatch.setattr(engine, "conclude", _boom(CloseDeadline("observations in progress")))
        assert refused(rig, "session.close", session_id=session_id, actor="alice") == (
            "close_deadline"
        )
    finally:
        rig.close()


def test_a_second_close_while_the_first_waits_is_busy_and_never_cancels_its_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R3-m1: a close queued behind an observation keeps its after-pass; a second ``hunt close``
    meanwhile answers ``session_busy``, as it does during a direct close's pass, and is never
    turned into an abort that cancels that pass."""
    import threading
    import time

    from tests.test_cchia_session import SpyAssessor

    assessor = SpyAssessor()
    rig = OperatorRig(tmp_path, assessor=assessor)
    try:
        session_id = rig.start("observe")
        session = rig.sessions.session(session_id)
        assert session is not None
        gate, reached = threading.Event(), threading.Event()
        real = session._recorder.redact_observation

        def held(payload: object, stop: Any = None) -> object:
            reached.set()
            gate.wait(10)
            return real(payload, stop=stop)

        monkeypatch.setattr(session._recorder, "redact_observation", held)
        observer = threading.Thread(
            target=lambda: session.record("process", "log", {}), daemon=True
        )
        observer.start()
        assert reached.wait(5)
        first: list[object] = []
        closing = threading.Thread(
            target=lambda: first.append(
                rig.call("session.close", session_id=session_id, actor="alice")
            ),
            daemon=True,
        )
        closing.start()
        deadline = time.monotonic() + 5
        while not session.after_pass_pending and time.monotonic() < deadline:
            time.sleep(0.01)
        assert session.after_pass_pending
        assert refused(rig, "session.close", session_id=session_id, actor="bob") == "session_busy"
        assert not session._assess_cancel.is_set()
        gate.set()
        closing.join(10)
        observer.join(5)
        assert first == [{"state": "closed", "closed_by": "close", "containment": []}]
        assert assessor.phases == ["before", "after"]
        assert assessor.limits[-1]["cancel"].is_set() is False
    finally:
        rig.close()
