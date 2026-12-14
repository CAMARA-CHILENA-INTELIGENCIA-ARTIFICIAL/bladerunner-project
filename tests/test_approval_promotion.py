# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""A signed promotion from ``observe`` to ``enforce`` (ADR-015, items 2 and 3).

Real evidence on disk and real ``ssh-keygen`` signatures over the test principals; the session is
opened in ``observe``, as every deployed session is.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.approval import sshsig
from bladerunner.approval.nonces import NonceStore
from bladerunner.approval.reasons import ReasonCode
from bladerunner.approval.signers import load_allowed_signers
from bladerunner.approval.verifier import ApprovalRequest, ApprovalVerifier
from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.evidence import EvidenceStore
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.promotion import PromotionRejected
from bladerunner.hunt.session import ExtensionRejected, HuntSession, Mode
from tests.approval_bench import (
    SCOPE,
    SIGNERS,
    START,
    TTL,
    UID,
    VALIDITY,
    draft,
    target,
)
from tests.hunt_fakes import TEST_POLICY, FakeTargetResolver, open_proposal

Keys = dict[str, Path]

# ``operator`` (alice) may not promote here; ``security`` (carol, dave) may.
ROLES: Mapping[str, frozenset[int | str]] = {
    "operator": frozenset({1, 2, 3, "extend_ttl"}),
    "security": frozenset({1, 2, 3, 4, "extend_ttl", "promote_enforce"}),
}


class Promotion:
    """An ``observe`` session in ``observing`` with the verifier's promotion and extension paths."""

    def __init__(self, tmp_path: Path, keys: Keys, *, nonces: Any = None) -> None:
        self.keys = keys
        self.clock = ManualClock(START, 1000.25)
        self.root = tmp_path / "evidence"
        self.root.mkdir(parents=True, exist_ok=True)
        self.resolver = FakeTargetResolver({("local", "agents", "Pod", "suspect-0"): UID})
        signers = tmp_path / "allowed_signers"
        lines = []
        for principal in SIGNERS:
            pub = keys[principal].with_name(keys[principal].name + ".pub").read_text().split()
            lines.append(f'{principal} namespaces="{sshsig.NAMESPACE}" {pub[0]} {pub[1]}\n')
        signers.write_text("".join(lines), encoding="utf-8")
        self.nonces = nonces if nonces is not None else NonceStore(self.root)
        self.verifier = ApprovalVerifier(
            signers,
            load_allowed_signers(signers),
            ROLES,
            self.nonces,
            self.resolver,
            max_validity=VALIDITY,
            two_person_rungs=frozenset({4}),
        )
        self.session = HuntSession(
            SCOPE,
            TTL,
            opened_by="alice",
            open_recorder=lambda info: EvidenceStore(self.root, info, clock=self.clock),
            clock=self.clock,
            policy=TEST_POLICY,
            extension_verifier_factory=self.verifier.extension_verifier,
        )
        self.session.bind_promotion_verifier(self.verifier.promotion_verifier(self.session))
        self.folder = self.root / self.session.info.session_id
        self.session.apply(Event.PREPARE, actor="alice")
        self.session.apply(Event.SENSORS_READY, actor="alice")

    def request(
        self,
        *principals: str,
        action: str = "promote_enforce",
        valid_for: timedelta = timedelta(minutes=5),
        expires: Any = None,
        session_id: str | None = None,
        name: str = "suspect-0",
    ) -> ApprovalRequest:
        checkpoint = self.session.checkpoint(actor="carol")
        data = self.session.approval_request(
            None,
            checkpoint,
            action=action,
            rung=0,
            target=target(name),
            valid_for=valid_for,
            session_expires_at=self.session.expires_at if expires is None else expires,
        )
        if session_id is not None:
            fields = json.loads(data)
            fields["session_id"] = session_id
            from bladerunner.approval.canonical import canonical

            data = canonical(fields)
        signers = principals or ("carol@security",)
        return ApprovalRequest(data, tuple(sshsig.sign(data, self.keys[p]) for p in signers))

    def promote(self, request: ApprovalRequest) -> None:
        self.session.promote(actor="carol", approval=request)

    def events(self, type: str) -> list[dict[str, Any]]:
        found = []
        for name in sorted((self.folder / "events").iterdir()):
            event = json.loads(name.read_bytes())
            if event.get("source") == "session" and event.get("type") == type:
                found.append(event["payload"])
        return found

    def rejections(self) -> list[str]:
        return [str(event["reason"]) for event in self.events("approval_rejected")]

    def refused(self, request: ApprovalRequest, reason: ReasonCode) -> None:
        with pytest.raises(PromotionRejected):
            self.promote(request)
        assert self.session.mode is Mode.OBSERVE
        assert self.rejections()[-1] == reason.value
        assert self.events("mode_promoted") == []


@pytest.fixture
def bench(tmp_path: Path, approval_keys: Keys) -> Promotion:
    return Promotion(tmp_path, approval_keys)


def test_a_valid_promotion_sets_enforce_and_records_it(bench: Promotion) -> None:
    request = bench.request()
    bench.promote(request)
    assert bench.session.mode is Mode.ENFORCE
    assert bench.session.info.mode is Mode.OBSERVE  # the opening mode stays as it was
    assert bench.session.state is State.OBSERVING
    [promoted] = bench.events("mode_promoted")
    assert promoted["actor"] == "carol"
    assert promoted["principals"] == ["carol@security"]
    import hashlib

    assert promoted["payload_sha256"] == hashlib.sha256(request.payload).hexdigest()
    signed = json.loads(request.payload)["evidence"]
    assert promoted["signed_head"] == {"seq": signed["seq"], "sha256": signed["sha256"]}
    [transition] = [t for t in bench.events("transition") if t["event"] == "promote"]
    assert (transition["from"], transition["to"]) == ("observing", "observing")


def test_promotion_without_signature_is_rejected(bench: Promotion) -> None:
    request = bench.request()
    bench.refused(ApprovalRequest(request.payload, ()), ReasonCode.BAD_SIGNATURE)


def test_promotion_signed_for_another_session_is_rejected(bench: Promotion) -> None:
    request = bench.request(session_id="hs-0123456789abcdef")
    bench.refused(request, ReasonCode.WRONG_SESSION)


def test_expired_promotion_is_rejected(bench: Promotion) -> None:
    request = bench.request()
    bench.clock.advance(timedelta(minutes=6))
    bench.refused(request, ReasonCode.EXPIRED_WALL)
    # The monotonic clock alone: the wall clock was set back.
    request = bench.request()
    bench.clock.mono += 6 * 60
    bench.refused(request, ReasonCode.EXPIRED_MONOTONIC)


def test_replayed_promotion_is_rejected(bench: Promotion) -> None:
    request = bench.request()
    nonce = json.loads(request.payload)["nonce"]
    assert bench.nonces.consume(bench.session.info.session_id, nonce)  # used once already
    bench.refused(request, ReasonCode.NONCE_REUSED)


def test_an_extend_ttl_approval_cannot_promote(bench: Promotion) -> None:
    request = bench.request(action="extend_ttl", expires=bench.session.expires_at + TTL)
    bench.refused(request, ReasonCode.WRONG_ACTION)


def test_a_promotion_approval_cannot_extend(bench: Promotion) -> None:
    request = bench.request(expires=bench.session.expires_at + TTL)
    with pytest.raises(ExtensionRejected):
        bench.session.extend_ttl(TTL, actor="carol", approval=request)
    assert bench.rejections()[-1] == ReasonCode.WRONG_ACTION.value


def test_a_signer_whose_role_lacks_promote_enforce_is_rejected(bench: Promotion) -> None:
    bench.refused(bench.request("alice@operator"), ReasonCode.ROLE_NOT_ALLOWED)


def test_a_promotion_after_an_extension_is_rejected(bench: Promotion) -> None:
    request = bench.request()
    extension = bench.request(action="extend_ttl", expires=bench.session.expires_at + TTL)
    bench.session.extend_ttl(TTL, actor="carol", approval=extension)
    bench.refused(request, ReasonCode.WRONG_SESSION_EXPIRY)


def test_a_second_promotion_is_rejected(bench: Promotion) -> None:
    bench.promote(bench.request())
    with pytest.raises(PromotionRejected):
        bench.promote(bench.request())
    assert bench.rejections()[-1] == ReasonCode.ALREADY_PROMOTED.value
    assert len(bench.events("mode_promoted")) == 1
    assert bench.session.mode is Mode.ENFORCE  # no demotion either


def test_a_promotion_on_a_recreated_pod_is_rejected(bench: Promotion) -> None:
    request = bench.request()
    bench.resolver.recreate(target())
    bench.refused(request, ReasonCode.TARGET_RECREATED)


def test_promotion_validity_over_the_policy_is_rejected(bench: Promotion) -> None:
    request = bench.request(valid_for=VALIDITY + timedelta(minutes=1))
    bench.refused(request, ReasonCode.VALIDITY_TOO_LONG)


def test_an_approval_signed_in_observe_is_stale_after_promotion(
    tmp_path: Path, approval_keys: Keys
) -> None:
    # Nothing signed in observe is reused in enforce: the promotion is a transition.
    bench = Promotion(tmp_path, approval_keys)
    proposal = open_proposal(bench.session, draft(3), actor="eng")
    checkpoint = bench.session.checkpoint(actor="carol", proposal_id=proposal.proposal_id)
    data = bench.session.approval_request(
        proposal.proposal_id,
        checkpoint,
        action=proposal.action,
        rung=proposal.rung,
        target=proposal.target,
        valid_for=timedelta(minutes=5),
    )
    signed = ApprovalRequest(data, (sshsig.sign(data, approval_keys["carol@security"]),))
    bench.promote(bench.request())
    assert bench.session.state is State.PROPOSAL
    assert bench.verifier.precheck(signed, bench.session) is ReasonCode.TRANSITIONS_SINCE


def test_a_promotion_outside_observing_and_proposal_is_refused(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Promotion(tmp_path, approval_keys)
    request = bench.request()
    bench.session.apply(Event.ABORT, actor="alice")
    with pytest.raises(PromotionRejected):
        bench.promote(request)
    assert bench.session.mode is Mode.OBSERVE


def test_a_session_without_a_promotion_verifier_never_promotes(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Promotion(tmp_path, approval_keys)
    session = HuntSession(
        SCOPE,
        TTL,
        opened_by="alice",
        open_recorder=lambda info: EvidenceStore(tmp_path / "other", info, clock=bench.clock),
        clock=bench.clock,
        policy=TEST_POLICY,
    )
    session.apply(Event.PREPARE, actor="alice")
    session.apply(Event.SENSORS_READY, actor="alice")
    with pytest.raises(PromotionRejected):
        session.promote(actor="carol", approval=ApprovalRequest(b"{}", (b"sig",)))
    assert session.mode is Mode.OBSERVE
    with pytest.raises(RuntimeError):
        bench.session.bind_promotion_verifier(bench.verifier.promotion_verifier(bench.session))


def test_a_promotion_on_a_superseded_checkpoint_is_rejected(bench: Promotion) -> None:
    request = bench.request()
    bench.session.checkpoint(actor="carol")  # a later checkpoint supersedes the signed one
    bench.refused(request, ReasonCode.CHECKPOINT_SUPERSEDED)


def test_a_promotion_for_another_target_is_rejected(bench: Promotion) -> None:
    bench.resolver._uids[("local", "agents", "Pod", "other")] = UID
    bench.refused(bench.request(name="other"), ReasonCode.WRONG_TARGET)


def test_replaying_the_accepted_signed_bytes_is_rejected(bench: Promotion) -> None:
    request = bench.request()
    bench.promote(request)
    with pytest.raises(PromotionRejected):
        bench.promote(request)  # the exact bytes and signatures that were accepted
    assert bench.rejections()[-1] == ReasonCode.ALREADY_PROMOTED.value
    assert len(bench.events("mode_promoted")) == 1


def _interleaved(bench: Promotion, step: Any) -> None:
    """Run ``step`` after the verifier settled the promotion and before the session takes it,
    as another thread could."""
    real = bench.session._verify_promotion
    assert real is not None

    def verify(info: Any, actor: str, approval: ApprovalRequest) -> Any:
        principals = real(info, actor, approval)
        step()
        return principals

    bench.session._verify_promotion = verify


def test_an_extension_between_the_settlement_and_the_promotion_is_refused(
    bench: Promotion,
) -> None:
    # The signer saw one expiry; a signed extension that lands in between changes it.
    request = bench.request()
    signed_expiry = bench.session.expires_at
    extension = bench.request(action="extend_ttl", expires=signed_expiry + TTL)
    _interleaved(bench, lambda: bench.session.extend_ttl(TTL, actor="carol", approval=extension))
    with pytest.raises(PromotionRejected):
        bench.promote(request)
    assert bench.session.expires_at == signed_expiry + TTL  # the extension itself stands
    assert bench.session.mode is Mode.OBSERVE
    assert bench.events("mode_promoted") == []
    assert bench.events("promotion_rejected")[-1]["reason"] == "wrong_session_expiry"


def test_a_transition_between_the_settlement_and_the_promotion_is_refused(
    bench: Promotion,
) -> None:
    # A proposal opened in between: the signer signed a head without it.
    request = bench.request()
    _interleaved(bench, lambda: open_proposal(bench.session, draft(3), actor="eng"))
    with pytest.raises(PromotionRejected):
        bench.promote(request)
    assert bench.session.state is State.PROPOSAL
    assert bench.session.mode is Mode.OBSERVE
    assert bench.events("promotion_rejected")[-1]["reason"] == "transitions_since"


# --- a promotion's refusal reason is a fixed code; anything more goes in its detail ----------


def test_promotion_rejections_are_fixed_codes(tmp_path: Path, approval_keys: Keys) -> None:
    import re

    bench = Promotion(tmp_path, approval_keys)
    request = bench.request()
    with pytest.raises(PromotionRejected, match="^signature_rejected$"):
        bench.promote(ApprovalRequest(request.payload, ()))
    bench.promote(bench.request())
    with pytest.raises(PromotionRejected, match="^already_promoted$"):
        bench.promote(bench.request())
    reasons = [event["reason"] for event in bench.events("promotion_rejected")]
    assert reasons == ["signature_rejected", "already_promoted"]

    def unpromotable(folder: str, verifier: bool) -> HuntSession:
        session = HuntSession(
            SCOPE,
            TTL,
            opened_by="alice",
            open_recorder=lambda info: EvidenceStore(tmp_path / folder, info, clock=bench.clock),
            clock=bench.clock,
            policy=TEST_POLICY,
        )
        session.apply(Event.PREPARE, actor="alice")  # preparing: not promotable
        if verifier:
            session.bind_promotion_verifier(lambda info, actor, approval: ("carol@security",))
        else:  # observing, but nothing checks a promotion
            session.apply(Event.SENSORS_READY, actor="alice")
        return session

    for folder, verifier, code, detail in (
        ("a", True, "not_promotable", "preparing"),
        ("b", False, "no_promotion_verifier", ""),
    ):
        session = unpromotable(folder, verifier)
        with pytest.raises(PromotionRejected, match=f"^{code}$"):
            session.promote(actor="carol", approval=ApprovalRequest(b"{}", (b"sig",)))
        events = sorted((tmp_path / folder / session.info.session_id / "events").iterdir())
        payloads = [json.loads(e.read_bytes()) for e in events]
        (rejected,) = [p["payload"] for p in payloads if p.get("type") == "promotion_rejected"]
        assert (rejected["reason"], rejected["detail"]) == (code, detail)
        assert re.fullmatch(r"[a-z][a-z0-9_]{0,63}", rejected["reason"])
