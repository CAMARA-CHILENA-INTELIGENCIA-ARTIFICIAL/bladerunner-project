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
from bladerunner.approval.reasons import ReasonCode
from bladerunner.approval.verifier import ApprovalRejected, ApprovalRequest, VerifiedApproval

from bladerunner.approval.payload import payload_bytes
from bladerunner.hunt.evidence import EvidenceStore
from tests.approval_bench import ROLES, Bench

Keys = dict[str, Path]


def rejected(bench: Bench, request: ApprovalRequest, reason: ReasonCode) -> None:
    with pytest.raises(ApprovalRejected) as caught:
        bench.verifier.verify(request, bench.session)
    assert caught.value.reason is reason
    assert bench.rejections()[-1] == reason.value
    assert bench.events("approval_accepted") == []


def test_a_valid_approval_is_accepted(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    verified = bench.verifier.verify(bench.request(), bench.session)
    assert isinstance(verified, VerifiedApproval)
    assert verified.principals == ("alice@operator",)
    assert bench.cp is not None and verified.checkpoint_seq == bench.cp.seq
    [accepted] = bench.events("approval_accepted")
    assert accepted["principals"] == ["alice@operator"]
    assert bench.rejections() == []


def test_replay_is_rejected(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = bench.request()
    bench.verifier.verify(request, bench.session)
    with pytest.raises(ApprovalRejected) as caught:
        bench.verifier.verify(request, bench.session)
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
            results.append(bench.verifier.verify(request, bench.session))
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
    assert isinstance(bench.verifier.verify(request, bench.session), VerifiedApproval)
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
