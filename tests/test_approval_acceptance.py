# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Acceptance tests of the signed approval, checked just before acting.

Each one uses a session in ``enforce``, real evidence on disk, real ``ssh-keygen``, a ManualClock
and a static resolver, and ends with the action not approved and the reason in the evidence.
"""

from __future__ import annotations

import json
import threading
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.approval import sshsig
from bladerunner.approval.payload import ApprovalPayload, payload_bytes
from bladerunner.approval.reasons import ReasonCode
from bladerunner.approval.verifier import ApprovalRejected, ApprovalRequest, VerifiedApproval
from bladerunner.hunt import session as session_module
from bladerunner.hunt.evidence import EvidenceStore
from bladerunner.hunt.session import ExtensionRejected
from tests.approval_bench import ROLES, TTL, Bench, stamp
from tests.hunt_fakes import verify_approval

Keys = dict[str, Path]


def rejected(bench: Bench, request: ApprovalRequest, reason: ReasonCode) -> None:
    with pytest.raises(ApprovalRejected) as caught:
        verify_approval(bench.verifier, request, bench.session)
    assert caught.value.reason is reason
    assert bench.rejections()[-1] == reason.value
    assert bench.events("approval_accepted") == []


def test_a_valid_approval_is_accepted(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    verified = verify_approval(bench.verifier, bench.request(), bench.session)
    assert isinstance(verified, VerifiedApproval)
    assert verified.principals == ("alice@operator",)
    assert bench.cp is not None and verified.checkpoint_seq == bench.cp.seq
    [accepted] = bench.events("approval_accepted")
    assert accepted["principals"] == ["alice@operator"]
    assert bench.rejections() == []


def test_replay_is_rejected(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = bench.request()
    verify_approval(bench.verifier, request, bench.session)
    with pytest.raises(ApprovalRejected) as caught:
        verify_approval(bench.verifier, request, bench.session)
    assert caught.value.reason is ReasonCode.NONCE_REUSED
    assert bench.rejections() == ["nonce_reused"]
    assert len(bench.events("approval_accepted")) == 1


def test_expired_by_wall_clock(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = bench.request()
    bench.clock.wall += timedelta(minutes=5)  # expires_at is issued + 5 min: not before it
    rejected(bench, request, ReasonCode.EXPIRED_WALL)


def test_expired_by_monotonic_clock_only(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = bench.request()
    bench.clock.mono += 5 * 60
    rejected(bench, request, ReasonCode.EXPIRED_MONOTONIC)


def test_wall_clock_set_back_is_rejected(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = bench.request()
    # Six minutes pass, but someone sets the wall clock back by an hour.
    bench.clock.advance(timedelta(minutes=6))
    bench.clock.wall -= timedelta(hours=1)
    rejected(bench, request, ReasonCode.EXPIRED_MONOTONIC)


def test_recreated_pod_is_rejected(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = bench.request()
    bench.resolver.recreate(bench.proposal.target)
    rejected(bench, request, ReasonCode.TARGET_RECREATED)


def test_unknown_signer_is_rejected(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    rejected(bench, bench.request(None, "mallory@operator"), ReasonCode.UNKNOWN_SIGNER)


def test_signer_without_role_is_rejected(tmp_path: Path, approval_keys: Keys) -> None:
    roles = {"security": ROLES["security"]}  # operators may sign nothing
    bench = Bench(tmp_path, approval_keys, roles=roles)
    rejected(bench, bench.request(), ReasonCode.ROLE_NOT_ALLOWED)


def test_operator_cannot_sign_rung_four(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys, rung=4)
    rejected(bench, bench.request(None, "alice@operator"), ReasonCode.ROLE_NOT_ALLOWED)


def test_one_byte_changed_is_rejected(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    data = payload_bytes(bench.payload())
    signatures = bench.sign(data)
    nonce = bench.payload().nonce
    changed = data.replace(nonce.encode(), (("0" if nonce[0] != "0" else "1") + nonce[1:]).encode())
    assert len(changed) == len(data) and changed != data
    rejected(bench, ApprovalRequest(changed, signatures), ReasonCode.BAD_SIGNATURE)


def test_valid_json_not_canonical_is_rejected(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    data = json.dumps(bench.fields(), indent=1).encode()  # same JSON, other spelling
    rejected(bench, ApprovalRequest(data, bench.sign(data)), ReasonCode.NOT_CANONICAL)


def test_parallel_reuse_has_one_winner(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = bench.request()
    threads = 6
    barrier = threading.Barrier(threads)
    results: list[object] = []

    def attempt() -> None:
        barrier.wait()
        try:
            results.append(verify_approval(bench.verifier, request, bench.session))
        except ApprovalRejected as exc:
            results.append(exc.reason)

    workers = [threading.Thread(target=attempt) for _ in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    assert sum(isinstance(result, VerifiedApproval) for result in results) == 1
    assert results.count(ReasonCode.NONCE_REUSED) == threads - 1
    assert bench.rejections() == ["nonce_reused"] * (threads - 1)
    assert len(bench.events("approval_accepted")) == 1


def test_edit_before_checkpoint_is_rejected(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = bench.request()
    first = bench.folder / "events" / "000001.json"
    first.write_bytes(first.read_bytes().replace(b'"alice"', b'"alicf"'))
    rejected(bench, request, ReasonCode.EVIDENCE_CHANGED)


def test_event_after_checkpoint_is_accepted(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = bench.request()
    bench.session.record("ebpf", "exec", {"argv": ["sh"]})
    assert isinstance(verify_approval(bench.verifier, request, bench.session), VerifiedApproval)
    assert bench.rejections() == []


class SlowStore(EvidenceStore):
    """Redaction waits until the test lets it go, so an observation can be stored late."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.started = threading.Event()
        self.release = threading.Event()
        self.hold = False

    def redact(self, payload: object) -> object:
        if self.hold:
            self.started.set()
            self.release.wait()
        return super().redact(payload)


def test_observation_accepted_before_checkpoint_stored_after_is_rejected(
    tmp_path: Path, approval_keys: Keys
) -> None:
    stores: list[SlowStore] = []

    def make(root: Path, info: Any, clock: Any) -> SlowStore:
        stores.append(SlowStore(root, info, clock=clock))
        return stores[-1]

    bench = Bench(tmp_path, approval_keys, store=make, checkpoint=False)
    store = stores[0]
    store.hold = True
    observer = threading.Thread(target=bench.session.record, args=("ebpf", "exec", {"a": 1}))
    observer.start()
    assert store.started.wait(10)
    store.hold = False
    checkpoint = bench.take_checkpoint()  # while the observation is still being redacted
    store.release.set()
    observer.join()
    late = [event for event in bench.timeline() if event.get("type") == "exec"]
    assert late[0]["seq"] > checkpoint.seq and late[0]["accepted_seq"] == checkpoint.seq
    rejected(bench, bench.request(), ReasonCode.LATE_OBSERVATION)


def test_older_checkpoint_of_same_proposal_is_rejected(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = bench.request()  # signs the first checkpoint
    bench.take_checkpoint()
    rejected(bench, request, ReasonCode.CHECKPOINT_SUPERSEDED)


# --- Signed extension of the TTL --------------------------------------------------------
EXTRA = timedelta(minutes=10)


def extension_bench(tmp_path: Path, keys: Keys) -> Bench:
    """A bench whose session checks extensions with its own approval verifier."""
    holder: list[Any] = []
    bench = Bench(tmp_path, keys, verify_extension=lambda *args: holder[0](*args))
    holder.append(bench.verifier.extension_verifier(bench.session))
    return bench


def extension(bench: Bench, extra: timedelta = EXTRA, **changes: Any) -> ApprovalRequest:
    """An extension signed by security, on a checkpoint without proposal."""
    cp = bench.session.checkpoint(actor="alice")
    assert cp.proposal_id is None
    fields: dict[str, Any] = {
        "v": 2,
        "session_id": bench.session.info.session_id,
        "proposal_id": None,
        "corroborations_sha256": None,
        "action": "extend_ttl",
        "rung": 0,
        "target": bench.proposal.target.model_dump(),
        "evidence": {"seq": cp.seq, "sha256": cp.sha256},
        "skip_from_rung": None,
        "justification_sha256": None,
        "nonce": cp.nonce,
        "issued_at": stamp(cp.issued_wall),
        "expires_at": stamp(cp.issued_wall + timedelta(minutes=5)),
        "session_expires_at": stamp(bench.session.expires_at + extra),
    }
    fields.update(changes)
    data = payload_bytes(ApprovalPayload.model_validate(fields))
    return ApprovalRequest(data, bench.sign(data, "carol@security"))


def test_a_signed_extension_is_accepted(tmp_path: Path, approval_keys: Keys) -> None:
    bench = extension_bench(tmp_path, approval_keys)
    before = bench.session.expires_at
    bench.session.extend_ttl(EXTRA, actor="carol", approval=extension(bench))
    assert bench.session.expires_at == before + EXTRA
    [accepted] = bench.events("approval_accepted")
    assert accepted["action"] == "extend_ttl" and accepted["proposal_id"] is None
    assert accepted["principals"] == ["carol@security"]
    [extended] = bench.events("ttl_extended")
    assert extended["expires_at"] == (before + EXTRA).isoformat()
    assert bench.rejections() == []


def test_a_late_bound_extension_verifier_accepts_a_signed_extension(
    tmp_path: Path, approval_keys: Keys
) -> None:
    """The session is built with ``extension_verifier_factory``: no holder, no late assignment."""
    bench = Bench(tmp_path, approval_keys, late_extension=True)
    before = bench.session.expires_at
    bench.session.extend_ttl(EXTRA, actor="carol", approval=extension(bench))
    assert bench.session.expires_at == before + EXTRA
    [accepted] = bench.events("approval_accepted")
    assert accepted["action"] == "extend_ttl"
    assert accepted["principals"] == ["carol@security"]
    assert len(bench.events("ttl_extended")) == 1


def test_an_extension_to_another_expiry_is_rejected(tmp_path: Path, approval_keys: Keys) -> None:
    bench = extension_bench(tmp_path, approval_keys)
    before = bench.session.expires_at
    request = extension(bench, EXTRA + timedelta(minutes=1))
    with pytest.raises(ExtensionRejected):
        bench.session.extend_ttl(EXTRA, actor="carol", approval=request)
    assert bench.rejections() == ["wrong_session_expiry"]
    assert len(bench.events("extension_rejected")) == 1
    assert bench.events("ttl_extended") == []
    assert bench.session.expires_at == before


def test_a_replayed_extension_is_rejected(tmp_path: Path, approval_keys: Keys) -> None:
    bench = extension_bench(tmp_path, approval_keys)
    request = extension(bench)
    bench.session.extend_ttl(EXTRA, actor="carol", approval=request)
    extended = bench.session.expires_at
    with pytest.raises(ExtensionRejected):
        bench.session.extend_ttl(EXTRA, actor="carol", approval=request)
    # The signed expiry was reached already: the replay names an expiry that is not the next one.
    assert bench.rejections() == ["wrong_session_expiry"]
    assert len(bench.events("ttl_extended")) == 1
    assert bench.session.expires_at == extended


def test_a_replayed_extension_to_the_same_signed_second_is_rejected_by_its_nonce(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = extension_bench(tmp_path, approval_keys)
    request = extension(bench)
    bench.session.extend_ttl(EXTRA, actor="carol", approval=request)
    extended = bench.session.expires_at
    tick = timedelta(microseconds=1)
    assert stamp(extended + tick) == stamp(extended)  # the signed stamp names this expiry too
    with pytest.raises(ExtensionRejected):
        bench.session.extend_ttl(tick, actor="carol", approval=request)
    assert bench.rejections() == ["nonce_reused"]
    assert len(bench.events("ttl_extended")) == 1
    assert bench.session.expires_at == extended


def test_an_approval_of_an_action_does_not_extend(tmp_path: Path, approval_keys: Keys) -> None:
    bench = extension_bench(tmp_path, approval_keys)
    action = bench.request()
    with pytest.raises(ExtensionRejected):
        bench.session.extend_ttl(EXTRA, actor="alice", approval=action)
    assert bench.rejections() == ["wrong_action"]
    # Its nonce was not spent: the action can still be approved.
    assert isinstance(verify_approval(bench.verifier, action, bench.session), VerifiedApproval)


def test_an_operator_cannot_sign_an_extension(tmp_path: Path, approval_keys: Keys) -> None:
    bench = extension_bench(tmp_path, approval_keys)
    request = extension(bench)
    data = request.payload
    request = ApprovalRequest(data, bench.sign(data, "alice@operator"))
    with pytest.raises(ExtensionRejected):
        bench.session.extend_ttl(EXTRA, actor="alice", approval=request)
    assert bench.rejections() == ["role_not_allowed"]


def test_a_fifth_signed_extension_is_rejected_before_its_signature(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    bench = extension_bench(tmp_path, approval_keys)
    for _ in range(4):
        bench.session.extend_ttl(EXTRA, actor="carol", approval=extension(bench))
    request = extension(bench)
    checked: list[object] = []
    monkeypatch.setattr(sshsig, "verify", lambda *args: checked.append(args) or True)
    with pytest.raises(ExtensionRejected, match="too many extensions"):
        bench.session.extend_ttl(EXTRA, actor="carol", approval=request)
    assert checked == []
    assert len(bench.events("approval_accepted")) == 4
    assert bench.rejections() == []
    [rejected] = bench.events("extension_rejected")
    assert "too many extensions" in str(rejected["reason"])


def test_a_signed_extension_past_eight_hours_is_rejected(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "MAX_LIFETIME", TTL + EXTRA)
    bench = extension_bench(tmp_path, approval_keys)
    bench.session.extend_ttl(EXTRA, actor="carol", approval=extension(bench))
    request = extension(bench, timedelta(minutes=1))
    with pytest.raises(ExtensionRejected, match="more than"):
        bench.session.extend_ttl(timedelta(minutes=1), actor="carol", approval=request)
    assert len(bench.events("approval_accepted")) == 1
    assert bench.rejections() == []
    assert len(bench.events("extension_rejected")) == 1


def test_an_extension_verifier_ignores_another_session(tmp_path: Path, approval_keys: Keys) -> None:
    bench = extension_bench(tmp_path, approval_keys)
    request = extension(bench)
    verify = bench.verifier.extension_verifier(bench.session)
    other = bench.session.info.model_copy(update={"session_id": "hs-0000000000000000"})
    assert verify(other, bench.session.expires_at + EXTRA, "carol", request) is False
    assert bench.rejections() == []
    assert bench.events("approval_accepted") == []
    # Nothing was spent: the request still extends its own session.
    bench.session.extend_ttl(EXTRA, actor="carol", approval=request)
    assert len(bench.events("ttl_extended")) == 1


def test_an_extension_for_another_object_is_rejected(tmp_path: Path, approval_keys: Keys) -> None:
    bench = extension_bench(tmp_path, approval_keys)
    other = bench.proposal.target.model_copy(update={"name": "other"}).model_dump()
    with pytest.raises(ExtensionRejected):
        bench.session.extend_ttl(EXTRA, actor="carol", approval=extension(bench, target=other))
    assert bench.rejections() == ["wrong_target"]
    assert bench.events("ttl_extended") == []
