# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The operator's commands on the engine socket (C18): every argument is hostile, every signature
is verified by the engine, and nothing the controller relays makes the engine act unsigned."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from bladerunner.controller.wire import RequestRefused
from bladerunner.engine.operator import CLOSE_DETAIL
from bladerunner.hunt.lifecycle import State
from tests.operator_rig import FakeContainmentChecker, OperatorRig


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


def test_enforce_without_the_policy_is_refused_and_nothing_opens(rig: OperatorRig) -> None:
    assert refused(rig, "session.open", **OPEN, mode="enforce", policy=None) == (
        "enforce_needs_policy"
    )
    assert refused(rig, "session.open", **OPEN, mode="enforce", policy="1999.1.0") == (
        "policy_mismatch"
    )
    assert rig.call("status") == {"sessions": [], "pending_revokes": []}
    assert not rig.root.exists() or not list(rig.root.iterdir())


def test_enforce_names_the_policy_the_engine_runs(rig: OperatorRig) -> None:
    opened = rig.call("session.open", **OPEN, mode="enforce", policy=rig.policy.version)
    assert (opened["mode"], opened["policy_version"]) == ("enforce", rig.policy.version)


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


@pytest.mark.parametrize("kind", ["session.status", "proposals.list", "session.sensors_ready"])
def test_an_unknown_or_malformed_session_is_refused(rig: OperatorRig, kind: str) -> None:
    assert refused(rig, kind, session_id="hs-0000000000000000") == "no_session"
    assert refused(rig, kind, session_id="../etc") == "bad_request"
    assert refused(rig, kind, session_id=1) == "bad_request"


def test_close_closes_an_idle_session_and_revokes(rig: OperatorRig) -> None:
    session_id = rig.start("observe")
    assert rig.call("session.close", session_id=session_id, actor="alice") == {
        "state": "closed",
        "closed_by": "close",
    }
    assert rig.sessions.session(session_id) is None
    (closed,) = [t for t in rig.events(session_id, "transition") if t["event"] == "abort"]
    assert (closed["actor"], closed["detail"]) == ("alice", CLOSE_DETAIL)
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


def test_close_concludes_a_containment_that_held(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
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
    (checkpoint,) = signed.events(session_id, "checkpoint")
    assert checkpoint["proposal_id"] == proposal_id
    assert (
        refused(signed, "proposals.show", session_id=session_id, proposal_id="pr-9", actor="carol")
        == "no_proposal"
    )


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
    (accepted,) = signed.events(session_id, "approval_accepted")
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
    assert signed.events(session_id, "approval_accepted") == []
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
