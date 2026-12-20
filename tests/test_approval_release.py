# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The signature of a release (ADR-016 item 9, D14): only a person with that right, for this
session and this containment, once. Real evidence on disk and real ``ssh-keygen`` signatures."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.approval import sshsig
from bladerunner.approval.canonical import canonical
from bladerunner.approval.reasons import ReasonCode
from bladerunner.approval.verifier import ApprovalRequest
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.release import RELEASE_STEPS, ReleaseRejected
from bladerunner.hunt.session import MAX_REJECTIONS_PER_PROPOSAL, Mode, TransitionRejected
from tests.approval_bench import OTHER_UID, TTL, UID, VALIDITY, target
from tests.release_bench import ROLES, Contained, done

Keys = dict[str, Path]


@pytest.fixture
def bench(tmp_path: Path, approval_keys: Keys) -> Contained:
    return Contained(tmp_path, approval_keys)


def refused(bench: Contained, request: ApprovalRequest, reason: ReasonCode) -> None:
    """The release is refused with ``reason`` and nothing moved."""
    before = bench.session.containment
    with pytest.raises(ReleaseRejected):
        bench.release(request)
    assert bench.rejections()[-1] == reason.value
    assert bench.events("release_started") == []
    assert bench.session.containment == before


def test_release_needs_a_signature(bench: Contained) -> None:
    request = bench.request()
    refused(bench, ApprovalRequest(request.payload, ()), ReasonCode.BAD_SIGNATURE)
    plan = bench.release(request)
    assert plan.release_id == "dc-3"  # an id of its own, after the action's
    assert plan.principals == ("carol@security",)
    (started,) = bench.events("release_started")
    assert started["applied"] == ["dc-2"]
    assert started["target_uid"] == UID
    assert started["principals"] == ["carol@security"]
    assert started["actor"] == "carol"
    (transition,) = [t for t in bench.events("transition") if t["event"] == "release"]
    assert transition["from"] == transition["to"] == "observing"
    assert bench.session.state is State.OBSERVING


def test_both_roles_may_release_and_a_role_without_the_right_may_not(
    tmp_path: Path, approval_keys: Keys
) -> None:
    both = Contained(tmp_path / "a", approval_keys)
    assert both.release(both.request("alice@operator")).principals == ("alice@operator",)
    roles = {**ROLES, "operator": ROLES["operator"] - {"release_containment"}}
    bench = Contained(tmp_path / "b", approval_keys, roles=roles)
    refused(bench, bench.request("alice@operator"), ReasonCode.ROLE_NOT_ALLOWED)


def test_a_release_for_another_session_is_refused(bench: Contained) -> None:
    refused(bench, bench.request(session_id="hs-0123456789abcdef"), ReasonCode.WRONG_SESSION)


def test_an_expired_release_is_refused(bench: Contained) -> None:
    request = bench.request()
    bench.clock.advance(timedelta(minutes=6))
    refused(bench, request, ReasonCode.EXPIRED_WALL)


def test_a_repeated_release_is_refused(bench: Contained) -> None:
    request = bench.request()
    plan = bench.release(request)
    bench.finish(plan, done("resume"))  # it stopped half way: a new attempt needs a new signature
    with pytest.raises(ReleaseRejected):
        bench.release(request)
    assert bench.rejections()[-1] == ReasonCode.TRANSITIONS_SINCE.value
    assert len(bench.events("release_started")) == 1
    assert bench.release(bench.request()).release_id == "dc-4"


def test_a_spent_nonce_never_releases(bench: Contained) -> None:
    request = bench.request()
    nonce = json.loads(request.payload)["nonce"]
    assert bench.nonces.consume(bench.session.info.session_id, nonce)
    refused(bench, request, ReasonCode.NONCE_REUSED)


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"applied": ["dc-9"]}, ReasonCode.WRONG_CONTAINMENT),
        ({"applied": ["dc-2", "dc-3"]}, ReasonCode.WRONG_CONTAINMENT),
        ({"target": {**dict(target()), "uid": OTHER_UID}}, ReasonCode.TARGET_RECREATED),
        ({"target": {**dict(target()), "name": "other"}}, ReasonCode.WRONG_TARGET),
        ({"session_expires_at": "2026-01-01T13:30:45Z"}, ReasonCode.WRONG_SESSION_EXPIRY),
    ],
)
def test_a_release_of_another_containment_is_refused(
    bench: Contained, changes: dict[str, Any], reason: ReasonCode
) -> None:
    refused(bench, bench.request(**changes), reason)


def test_a_release_is_good_after_the_pod_was_replaced(bench: Contained) -> None:
    """It names what was applied, not what runs now: the resolver is not even asked."""
    request = bench.request()
    bench.resolver.recreate(target())
    assert bench.release(request).target.uid == UID


@pytest.mark.parametrize("action", ["extend_ttl", "promote_enforce"])
def test_no_other_right_releases(bench: Contained, action: str) -> None:
    refused(bench, bench.request(action=action), ReasonCode.WRONG_ACTION)


def test_a_release_is_no_other_approval(bench: Contained) -> None:
    request = bench.request()
    assert bench.verifier.precheck(request, bench.session) is ReasonCode.WRONG_ACTION
    with pytest.raises(Exception, match="signature"):
        bench.session.extend_ttl(TTL, actor="carol", approval=request)
    assert bench.rejections()[-1] == ReasonCode.WRONG_ACTION.value


def test_a_release_validity_over_the_policy_is_refused(bench: Contained) -> None:
    request = bench.request(valid_for=VALIDITY + timedelta(minutes=1))
    refused(bench, request, ReasonCode.VALIDITY_TOO_LONG)


def test_with_nothing_applied_there_is_nothing_to_release(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Contained(tmp_path, approval_keys, contained=False)
    assert bench.session.applied == ()
    with pytest.raises(ReleaseRejected, match="^nothing_applied$"):
        bench.release(bench.request(applied=["dc-2"]))
    assert bench.events("release_rejected")[-1]["reason"] == "nothing_applied"


def test_an_action_that_applied_nothing_is_not_released(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Contained(tmp_path, approval_keys, ok=False, detail="contain_not_bound", held=False)
    assert bench.session.state is State.PROPOSAL
    assert bench.session.applied == ()


def test_what_may_have_been_applied_is_released(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Contained(
        tmp_path, approval_keys, ok=False, detail="partial_remote_unanswered", held=False
    )
    assert bench.session.state is State.PROPOSAL
    assert bench.session.applied == ("dc-2",)
    assert bench.release(bench.request()).release_id == "dc-3"
    (transition,) = [t for t in bench.events("transition") if t["event"] == "release"]
    assert transition["from"] == transition["to"] == "proposal"


def test_only_the_bound_engine_releases(bench: Contained) -> None:
    request = bench.request()
    with pytest.raises(TransitionRejected):
        bench.session.engine_release(None, actor="carol", approval=request)  # type: ignore[arg-type]
    with pytest.raises(TransitionRejected):
        bench.session.apply(Event.RELEASE, actor="controller")
    assert bench.events("release_started") == []
    assert bench.events("approval_accepted") == []


def test_a_session_without_a_release_verifier_never_releases(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Contained(tmp_path, approval_keys, verifier=False)
    with pytest.raises(ReleaseRejected, match="^no_release_verifier$"):
        bench.release(bench.request())
    bench.session.bind_release_verifier(lambda info, actor, approval: None)
    with pytest.raises(RuntimeError):
        bench.session.bind_release_verifier(lambda info, actor, approval: None)
    with pytest.raises(TypeError):
        bench.session.bind_release_verifier(None)  # type: ignore[arg-type]


def test_a_verifier_that_fails_releases_nothing(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Contained(tmp_path, approval_keys, verifier=False)

    def broken(info: object, actor: str, approval: object) -> None:
        raise OSError("secret text")

    bench.session.bind_release_verifier(broken)
    with pytest.raises(ReleaseRejected, match="^signature_rejected$"):
        bench.release(bench.request())
    assert "secret text" not in json.dumps(bench.events("release_rejected"))


def _interleaved(bench: Contained, step: Callable[[], object]) -> None:
    real = bench.session._verify_release
    assert real is not None

    def verify(info: Any, actor: str, approval: ApprovalRequest) -> Any:
        principals = real(info, actor, approval)
        step()
        return principals

    bench.session._verify_release = verify


def test_a_transition_between_the_signature_and_the_release_is_refused(bench: Contained) -> None:
    request = bench.request()
    _interleaved(bench, bench.propose)
    with pytest.raises(ReleaseRejected, match="^transitions_since$"):
        bench.release(request)
    assert bench.events("release_started") == []


def test_an_abort_during_the_signature_stops_the_release(bench: Contained) -> None:
    request = bench.request()
    _interleaved(bench, lambda: bench.session.apply(Event.ABORT, actor="alice"))
    with pytest.raises(ReleaseRejected, match="^session_closed$"):
        bench.release(request)
    (active,) = bench.events("containment_active")
    assert "release" not in active["rungs"][0]


def test_one_release_at_a_time_and_no_action_meanwhile(bench: Contained) -> None:
    bench.release(bench.request())
    with pytest.raises(ReleaseRejected, match="^release_in_progress$"):
        bench.release(bench.request())
    bench.propose()
    with pytest.raises(TransitionRejected):
        bench.authorize()
    assert bench.session.state is State.PROPOSAL


def test_refused_releases_are_capped(bench: Contained) -> None:
    request = ApprovalRequest(bench.request().payload, ())
    for _ in range(MAX_REJECTIONS_PER_PROPOSAL + 4):
        with pytest.raises(ReleaseRejected):
            bench.release(request)
    written = len(bench.events("release_rejected")) + len(bench.events("approval_rejected"))
    assert written == MAX_REJECTIONS_PER_PROPOSAL
    assert len(bench.events("approval_rejections_suppressed")) == 1


def test_a_release_refused_by_the_engine_is_recorded_with_its_code(bench: Contained) -> None:
    with pytest.raises(ReleaseRejected, match="^contain_not_granted$"):
        bench.session.refuse_release("contain_not_granted", "carol")
    assert bench.events("release_rejected")[-1]["reason"] == "contain_not_granted"
    with pytest.raises(ValueError, match="identifier"):
        bench.session.refuse_release("Not a code", "carol")


def test_a_non_canonical_release_is_refused(bench: Contained) -> None:
    request = bench.request()
    data = json.loads(request.payload)
    data["applied"] = None  # what every other payload leaves out
    for payload in (json.dumps(data).encode(), canonical(data)):
        signed = ApprovalRequest(payload, (sshsig.sign(payload, bench.keys["carol@security"]),))
        with pytest.raises(ReleaseRejected):
            bench.release(signed)
    assert bench.rejections()[-2:] == ["not_canonical", "bad_payload"]


def test_the_session_stays_in_enforce(bench: Contained) -> None:
    plan = bench.release(bench.request())
    assert bench.finish(plan, done(*RELEASE_STEPS)) is True
    assert bench.session.mode is Mode.ENFORCE
