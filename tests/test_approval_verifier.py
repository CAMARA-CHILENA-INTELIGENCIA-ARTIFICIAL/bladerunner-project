# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The approval verifier: one test per reason, in the order in which they are checked."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import subprocess
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.approval import sshsig
from bladerunner.approval import verifier as verifier_module
from bladerunner.approval.canonical import canonical
from bladerunner.approval.nonces import NonceStore
from bladerunner.approval.payload import payload_bytes
from bladerunner.approval.reasons import ReasonCode
from bladerunner.approval.verifier import (
    MAX_PAYLOAD_BYTES,
    MAX_SIGNATURES,
    ApprovalRejected,
    ApprovalRequest,
    ApprovalVerifier,
    VerifiedApproval,
)
from bladerunner.hunt import session as session_module
from bladerunner.hunt.corroborations import corroborations_sha256
from bladerunner.hunt.evidence import EvidenceStore
from bladerunner.hunt.lifecycle import Event, State
from tests.approval_bench import OTHER_UID, ROLES, TWO_PERSON, VALIDITY, Bench, stamp, target
from tests.hunt_fakes import EngineDriver, binding_of, verify_approval
from tests.sshsig_fakes import plant_fake_ssh_keygen

Keys = dict[str, Path]

ORDER = [
    "not_canonical",
    "bad_payload",
    "bad_signature",
    "signer_tool_untrusted",
    "signer_busy",
    "unknown_signer",
    "role_not_allowed",
    "two_person_missing",
    "wrong_session",
    "wrong_proposal",
    "wrong_action",
    "wrong_rung",
    "wrong_target",
    "wrong_session_expiry",
    "already_promoted",
    "wrong_containment",
    "corroborations_mismatch",
    "target_unresolved",
    "target_recreated",
    "checkpoint_not_found",
    "checkpoint_superseded",
    "evidence_unreadable",
    "evidence_changed",
    "nonce_mismatch",
    "transitions_since",
    "late_observation",
    "expired_wall",
    "expired_monotonic",
    "issued_too_early",
    "validity_too_long",
    "session_closed",
    "session_expired",
    "out_of_scope",
    "nonce_reused",
]


class SpyNonces:
    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.calls: list[tuple[str, str]] = []

    def consume(self, session_id: str, nonce: str) -> bool:
        self.calls.append((session_id, nonce))
        return bool(self.inner.consume(session_id, nonce))


def reject(bench: Bench, request: ApprovalRequest, reason: ReasonCode) -> None:
    with pytest.raises(ApprovalRejected) as caught:
        verify_approval(bench.verifier, request, bench.session)
    assert caught.value.reason is reason
    assert bench.rejections()[-1] == reason.value
    assert bench.events("approval_accepted") == []


def signed(bench: Bench, *principals: str, **changes: Any) -> ApprovalRequest:
    return bench.request(bench.payload(**changes), *principals)


# --- The reasons -------------------------------------------------------------------------


def test_the_reasons_are_the_documented_ones_in_order() -> None:
    assert [reason.value for reason in ReasonCode] == ORDER
    assert all(isinstance(reason, str) for reason in ReasonCode)
    assert ReasonCode.NONCE_REUSED.value == session_module.NONCE_REUSED
    assert ReasonCode.SESSION_CLOSED.value == session_module.SESSION_CLOSED


def test_not_canonical(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    data = payload_bytes(bench.payload()) + b"\n"
    reject(bench, ApprovalRequest(data, bench.sign(data)), ReasonCode.NOT_CANONICAL)


@pytest.mark.parametrize(
    "data",
    [
        canonical({"v": 1}),
        b"\xff\xfe",
        b"[1.5]",
        b"not json",
        b'{"v":1}' + b" " * MAX_PAYLOAD_BYTES,
    ],
)
def test_bad_payload(tmp_path: Path, approval_keys: Keys, data: bytes) -> None:
    bench = Bench(tmp_path, approval_keys)
    reject(bench, ApprovalRequest(data, (b"sig",)), ReasonCode.BAD_PAYLOAD)


def test_bad_payload_when_the_request_is_not_bytes(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    data = payload_bytes(bench.payload())
    reject(bench, ApprovalRequest(bytearray(data), bench.sign(data)), ReasonCode.BAD_PAYLOAD)  # type: ignore[arg-type]
    reject(bench, ApprovalRequest(data, [bench.sign(data)[0]]), ReasonCode.BAD_PAYLOAD)  # type: ignore[arg-type]
    reject(bench, ApprovalRequest(data, ("text",)), ReasonCode.BAD_PAYLOAD)  # type: ignore[arg-type]


def test_too_many_signatures_is_a_bad_payload_before_any_work(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    bench = Bench(tmp_path, approval_keys)
    calls: list[object] = []
    monkeypatch.setattr(verifier_module.sshsig, "verify", lambda *a, **k: calls.append(a))
    data = payload_bytes(bench.payload())
    signature = bench.sign(data)[0]
    request = ApprovalRequest(data, (signature,) * (MAX_SIGNATURES + 1))
    reject(bench, request, ReasonCode.BAD_PAYLOAD)
    assert calls == []


@pytest.mark.parametrize(
    "signatures",
    [(), (b"",), (b"garbage",), (b"x" * (sshsig.MAX_SIGNATURE_BYTES + 1),)],
)
def test_bad_signature_without_a_usable_signature(
    tmp_path: Path, approval_keys: Keys, signatures: tuple[bytes, ...]
) -> None:
    bench = Bench(tmp_path, approval_keys)
    reject(
        bench, ApprovalRequest(payload_bytes(bench.payload()), signatures), ReasonCode.BAD_SIGNATURE
    )


def test_bad_signature_from_a_known_key_over_other_bytes(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Bench(tmp_path, approval_keys)
    data = payload_bytes(bench.payload())
    other = payload_bytes(bench.payload(expires_at=stamp(after(bench, 4))))
    reject(bench, ApprovalRequest(data, bench.sign(other)), ReasonCode.BAD_SIGNATURE)


GARBAGE = b"-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"


def test_signer_tool_untrusted_is_recorded_and_spends_no_nonce(
    tmp_path: Path, approval_keys: Keys
) -> None:
    (tmp_path / "evidence").mkdir()
    spy = SpyNonces(NonceStore(tmp_path / "evidence"))
    bench = Bench(tmp_path, approval_keys, nonces=spy)
    request = signed(bench)  # signed while the default ssh-keygen is configured
    sshsig.configure(plant_fake_ssh_keygen(tmp_path / "untrusted-bin"))
    try:
        reject(bench, request, ReasonCode.SIGNER_TOOL_UNTRUSTED)
        assert bench.verifier.precheck(request, bench.session) is ReasonCode.SIGNER_TOOL_UNTRUSTED
        garbage = ApprovalRequest(request.payload, (GARBAGE,))
        reject(bench, garbage, ReasonCode.SIGNER_TOOL_UNTRUSTED)
        assert spy.calls == []
    finally:
        sshsig._forget_binary()
    # The nonce was not spent: with the trusted tool the same request is accepted.
    verify_approval(bench.verifier, request, bench.session)
    assert len(spy.calls) == 1
    assert len(bench.events("approval_accepted")) == 1


def test_a_tool_untrusted_between_two_signatures_is_signer_tool_untrusted(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "evidence").mkdir()
    spy = SpyNonces(NonceStore(tmp_path / "evidence"))
    bench = Bench(tmp_path, approval_keys, nonces=spy)
    request = signed(bench, "alice@operator", "carol@security")
    assert sshsig.tool_trusted()
    real = sshsig._trusted
    checks: list[str] = []

    def moved_after_the_first_signature(path: str, windows: bool = os.name == "nt") -> str | None:
        checks.append(path)
        # find-principals and verify of the first signature: trusted; then the binary is gone.
        return real(path, windows) if len(checks) <= 2 else None

    monkeypatch.setattr(sshsig, "_trusted", moved_after_the_first_signature)
    reject(bench, request, ReasonCode.SIGNER_TOOL_UNTRUSTED)
    assert len(checks) == 3
    assert spy.calls == []
    monkeypatch.setattr(sshsig, "_trusted", real)
    # The nonce was not spent: once the tool is trusted again the same request is accepted.
    verify_approval(bench.verifier, request, bench.session)
    assert len(spy.calls) == 1


def test_a_fake_ssh_keygen_first_on_path_accepts_nothing(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    bench = Bench(tmp_path, approval_keys)
    data = payload_bytes(bench.payload())
    fake = plant_fake_ssh_keygen(tmp_path / "evil", "alice@operator")
    monkeypatch.setenv("PATH", os.pathsep.join([str(fake.parent), os.environ.get("PATH", "")]))
    sshsig._forget_binary()
    started: list[str] = []
    real_popen = subprocess.Popen

    def spy(argv: Any, *args: Any, **kwargs: Any) -> Any:
        started.append(str(argv[0]))
        return real_popen(argv, *args, **kwargs)

    # On POSIX the fake would accept the garbage; on Windows it cannot start, so what proves that
    # PATH is not consulted there is that it is never even tried.
    monkeypatch.setattr(subprocess, "Popen", spy)
    try:
        reject(bench, ApprovalRequest(data, (GARBAGE,)), ReasonCode.UNKNOWN_SIGNER)
    finally:
        sshsig._forget_binary()
    assert started and str(fake) not in started


def after(bench: Bench, minutes: int = 0, seconds: int = 0) -> datetime:
    assert bench.cp is not None
    return bench.cp.issued_wall + timedelta(minutes=minutes, seconds=seconds)


def test_unknown_signer(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    reject(bench, signed(bench, "mallory@operator"), ReasonCode.UNKNOWN_SIGNER)


def test_one_bad_signature_among_good_ones_rejects(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    data = payload_bytes(bench.payload())
    request = ApprovalRequest(data, (*bench.sign(data), *bench.sign(data, "mallory@operator")))
    reject(bench, request, ReasonCode.UNKNOWN_SIGNER)


def test_role_not_allowed(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys, rung=3)
    reject(bench, signed(bench, "alice@operator"), ReasonCode.ROLE_NOT_ALLOWED)


def test_two_person_missing_with_two_security_principals(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Bench(tmp_path, approval_keys, rung=3)
    reject(bench, signed(bench, "carol@security"), ReasonCode.TWO_PERSON_MISSING)
    data = payload_bytes(bench.payload())
    twice = ApprovalRequest(data, bench.sign(data, "carol@security", "carol@security"))
    reject(bench, twice, ReasonCode.TWO_PERSON_MISSING)


def test_two_people_sign_a_two_person_rung(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys, rung=3)
    verified = verify_approval(
        bench.verifier, signed(bench, "dave@security", "carol@security"), bench.session
    )
    assert verified.principals == ("carol@security", "dave@security")
    [accepted] = bench.events("approval_accepted")
    assert accepted["two_person"] == "satisfied"
    assert accepted["principals"] == ["carol@security", "dave@security"]


def test_one_signature_is_refused_even_when_only_one_principal_can_sign(
    tmp_path: Path, approval_keys: Keys
) -> None:
    """A two-person rung always needs two distinct principals (ruling of 2026-12-08)."""
    bench = Bench(tmp_path, approval_keys, rung=3, signers=("alice@operator", "carol@security"))
    reject(bench, signed(bench, "carol@security"), ReasonCode.TWO_PERSON_MISSING)


def test_rung_four_is_always_two_person_whatever_the_verifier_is_given(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Bench(tmp_path, approval_keys, rung=4)
    bench.verifier = ApprovalVerifier(
        bench.signers_path,
        bench.allowed,
        ROLES,
        bench.nonces,
        bench.resolver,
        max_validity=VALIDITY,
        two_person_rungs=frozenset(),
    )
    assert bench.verifier.two_person_rungs == frozenset({4})
    assert verifier_module.MUST_BE_TWO_PERSON == frozenset({4})
    reject(bench, signed(bench, "carol@security"), ReasonCode.TWO_PERSON_MISSING)
    verified = verify_approval(
        bench.verifier, signed(bench, "carol@security", "dave@security"), bench.session
    )
    assert verified.principals == ("carol@security", "dave@security")


def test_a_rung_without_two_person_rule(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    verify_approval(bench.verifier, signed(bench), bench.session)
    assert bench.events("approval_accepted")[0]["two_person"] == "not_required"


def test_wrong_session_never_touches_the_nonce_store(tmp_path: Path, approval_keys: Keys) -> None:
    spy = SpyNonces(NonceStore(tmp_path / "evidence"))
    (tmp_path / "evidence").mkdir()
    bench = Bench(tmp_path, approval_keys, nonces=spy)
    reject(bench, signed(bench, session_id="hs-0000000000000000"), ReasonCode.WRONG_SESSION)
    assert spy.calls == []


def test_wrong_proposal(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    reject(bench, signed(bench, proposal_id="pr-2"), ReasonCode.WRONG_PROPOSAL)


def test_wrong_proposal_when_the_proposal_was_rejected(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(bench)
    bench.session.apply(Event.REJECT, actor="alice")
    assert bench.session.current_proposal is None
    reject(bench, request, ReasonCode.WRONG_PROPOSAL)


def test_wrong_action(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    reject(bench, signed(bench, action="delete_pod"), ReasonCode.WRONG_ACTION)


def test_an_extension_is_not_an_approval_of_an_action(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(
        bench,
        "carol@security",
        action="extend_ttl",
        rung=0,
        proposal_id=None,
        corroborations_sha256=None,
        session_expires_at=stamp(bench.session.expires_at + timedelta(minutes=30)),
    )
    reject(bench, request, ReasonCode.WRONG_ACTION)


@pytest.mark.parametrize(
    "changes",
    [
        {"rung": 2},
        {"skip_from_rung": 0, "justification_sha256": "a" * 64},
    ],
)
def test_wrong_rung(tmp_path: Path, approval_keys: Keys, changes: dict[str, Any]) -> None:
    bench = Bench(tmp_path, approval_keys)
    reject(bench, signed(bench, **changes), ReasonCode.WRONG_RUNG)


def test_wrong_target(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    other = target(uid=OTHER_UID).model_dump()
    reject(bench, signed(bench, target=other), ReasonCode.WRONG_TARGET)


VERDICTS = [
    {"detector": "egress_burst", "verdict": "suspicious", "evidence_refs": ["events/000001"]},
    {"detector": "credential_use", "verdict": "malicious", "evidence_refs": []},
]


def proposal_opened(bench: Bench) -> tuple[Path, dict[str, Any]]:
    for name in sorted((bench.folder / "events").iterdir()):
        event = json.loads(name.read_bytes())
        if event["source"] == "session" and event["type"] == "proposal_opened":
            return name, event
    raise AssertionError("no proposal_opened")


def test_corroborations_mismatch_when_the_payload_signs_other_verdicts(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Bench(tmp_path, approval_keys, verdicts=VERDICTS)
    for others in ([], VERDICTS[:1], VERDICTS[::-1], [{**VERDICTS[0], "verdict": "benign"}]):
        request = signed(bench, corroborations_sha256=corroborations_sha256(others))
        reject(bench, request, ReasonCode.CORROBORATIONS_MISMATCH)
    # The nonce was not spent: the approval of the verdicts that were recorded still goes through.
    assert (
        verify_approval(bench.verifier, signed(bench), bench.session).payload.nonce
        == bench.cp.nonce
    )


@pytest.mark.parametrize(
    "change",
    [
        lambda event: event["payload"]["corroborations"][0].update(verdict="benign"),
        lambda event: event["payload"]["corroborations"].pop(),
        lambda event: event["payload"]["corroborations"].reverse(),
        lambda event: event["payload"].update(corroborations="none"),
        lambda event: event["payload"].update(proposal_id="pr-9"),
        lambda event: event.update(type="checkpoint"),
        lambda event: event.update(source="netflow"),
        lambda event: event.update(payload=[]),
    ],
    ids=["verdict", "dropped", "reordered", "not-a-list", "other-proposal", "type", "source",
         "payload"],
)  # fmt: skip
def test_corroborations_mismatch_when_the_recorded_verdicts_changed_after_signing(
    tmp_path: Path, approval_keys: Keys, change: Any
) -> None:
    bench = Bench(tmp_path, approval_keys, verdicts=VERDICTS)
    request = signed(bench)
    name, event = proposal_opened(bench)
    change(event)
    name.write_bytes(json.dumps(event).encode("utf-8"))
    reject(bench, request, ReasonCode.CORROBORATIONS_MISMATCH)
    assert bench.rejections() == ["corroborations_mismatch"]


def test_corroborations_mismatch_comes_after_the_target_and_before_the_object(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Bench(tmp_path, approval_keys, verdicts=VERDICTS)
    bench.resolver.recreate(bench.proposal.target)
    other = corroborations_sha256([])
    request = signed(bench, corroborations_sha256=other, target=target(uid=OTHER_UID).model_dump())
    reject(bench, request, ReasonCode.WRONG_TARGET)
    reject(bench, signed(bench, corroborations_sha256=other), ReasonCode.CORROBORATIONS_MISMATCH)


# A failing resolver is ``target_unresolved``, not ``target_recreated`` (see the end of this file).
@pytest.mark.parametrize("how", ["recreated", "deleted", "failing"])
def test_target_recreated(tmp_path: Path, approval_keys: Keys, how: str) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(bench)
    if how == "recreated":
        bench.resolver.recreate(bench.proposal.target)
    elif how == "deleted":
        bench.resolver._uids.clear()
    else:

        def fail(target: object) -> str:
            raise RuntimeError("api down")

        bench.resolver.current_uid = fail  # type: ignore[method-assign]
    failed = how == "failing"
    reject(bench, request, ReasonCode.TARGET_UNRESOLVED if failed else ReasonCode.TARGET_RECREATED)


def test_checkpoint_not_found_for_an_event_that_is_not_a_checkpoint(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Bench(tmp_path, approval_keys)
    assert bench.cp is not None
    seq = bench.cp.seq - 1  # the transition to proposal
    digest = hashlib.sha256((bench.folder / f"events/{seq:06d}.json").read_bytes()).hexdigest()
    reject(
        bench,
        signed(bench, evidence={"seq": seq, "sha256": digest}),
        ReasonCode.CHECKPOINT_NOT_FOUND,
    )


@pytest.mark.parametrize("seq", [0, 99])
def test_checkpoint_not_found_outside_the_evidence(
    tmp_path: Path, approval_keys: Keys, seq: int
) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(bench, evidence={"seq": seq, "sha256": "a" * 64})
    reject(bench, request, ReasonCode.CHECKPOINT_NOT_FOUND)


def test_checkpoint_not_found_for_a_checkpoint_without_the_proposal(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Bench(tmp_path, approval_keys, checkpoint=False)
    plain = bench.session.checkpoint(actor="alice")  # names no proposal
    bench.cp = plain
    reject(bench, signed(bench), ReasonCode.CHECKPOINT_NOT_FOUND)


def test_checkpoint_superseded(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(bench)
    bench.take_checkpoint()
    reject(bench, request, ReasonCode.CHECKPOINT_SUPERSEDED)


def test_a_checkpoint_written_while_ssh_keygen_runs_supersedes_the_signed_one(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(bench)
    real = sshsig.verify
    taken: list[object] = []

    def spy(*args: Any, **kwargs: Any) -> bool:
        good = real(*args, **kwargs)  # the signature checks out, outside the lock
        if not taken:
            taken.append(bench.take_checkpoint())  # and then a newer checkpoint is written
        return good

    monkeypatch.setattr(verifier_module.sshsig, "verify", spy)
    reject(bench, request, ReasonCode.CHECKPOINT_SUPERSEDED)
    assert len(taken) == 1


def test_evidence_unreadable_when_the_session_folder_is_deleted(
    tmp_path: Path, approval_keys: Keys, caplog: pytest.LogCaptureFixture
) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(bench)
    shutil.rmtree(bench.folder)
    with pytest.raises(ApprovalRejected) as caught:
        verify_approval(bench.verifier, request, bench.session)
    # The rejection cannot be written either, so the session closes; the caller gets the reason.
    assert caught.value.reason is ReasonCode.EVIDENCE_UNREADABLE
    assert bench.session.state is State.CLOSED


def test_evidence_unreadable_when_a_read_fails(tmp_path: Path, approval_keys: Keys) -> None:
    broken = {"read": False}

    class Unreadable(EvidenceStore):
        def read_event(self, seq: int) -> Any:
            if broken["read"]:
                raise PermissionError("denied")
            return super().read_event(seq)

    bench = Bench(
        tmp_path, approval_keys, store=lambda root, info, clock: Unreadable(root, info, clock=clock)
    )
    request = signed(bench)
    broken["read"] = True
    reject(bench, request, ReasonCode.EVIDENCE_UNREADABLE)


def test_evidence_unreadable_after_the_checkpoint(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(bench)
    bench.session.record("ebpf", "exec", {"a": 1})
    assert bench.cp is not None
    (bench.folder / f"events/{bench.cp.seq + 1:06d}.json").unlink()
    reject(bench, request, ReasonCode.EVIDENCE_UNREADABLE)


def test_evidence_changed_when_the_signed_hash_differs(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    assert bench.cp is not None
    request = signed(bench, evidence={"seq": bench.cp.seq, "sha256": "b" * 64})
    reject(bench, request, ReasonCode.EVIDENCE_CHANGED)


def test_evidence_changed_when_an_earlier_event_was_edited(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(bench)
    first = bench.folder / "events" / "000001.json"
    first.write_bytes(first.read_bytes().replace(b'"alice"', b'"alicf"'))
    reject(bench, request, ReasonCode.EVIDENCE_CHANGED)


def test_evidence_changed_when_a_later_event_is_not_valid(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(bench)
    bench.session.record("ebpf", "exec", {"a": 1})
    assert bench.cp is not None
    (bench.folder / f"events/{bench.cp.seq + 1:06d}.json").write_bytes(b"{}")
    reject(bench, request, ReasonCode.EVIDENCE_CHANGED)


def test_nonce_mismatch(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    reject(bench, signed(bench, nonce="0" * 32), ReasonCode.NONCE_MISMATCH)


def test_transitions_since(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(bench)
    EngineDriver(bench.session, actor="alice").apply(Event.AUTHORIZE)
    reject(bench, request, ReasonCode.TRANSITIONS_SINCE)


def test_late_observation_still_being_stored(tmp_path: Path, approval_keys: Keys) -> None:
    stores: list[EvidenceStore] = []
    gate = {"hold": False}
    started, release = threading.Event(), threading.Event()

    def make(root: Path, info: Any, clock: Any) -> EvidenceStore:
        store = EvidenceStore(root, info, clock=clock)
        original = store.redact

        def redact(payload: object) -> object:
            if gate["hold"]:
                started.set()
                release.wait()
            return original(payload)

        store.redact = redact  # type: ignore[method-assign]
        stores.append(store)
        return store

    bench = Bench(tmp_path, approval_keys, store=make, checkpoint=False)
    gate["hold"] = True
    observer = threading.Thread(target=bench.session.record, args=("ebpf", "exec", {"a": 1}))
    observer.start()
    try:
        assert started.wait(10)
        gate["hold"] = False
        bench.take_checkpoint()
        reject(bench, signed(bench), ReasonCode.LATE_OBSERVATION)
    finally:
        release.set()
        observer.join()


def test_expired_wall(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(bench)
    bench.clock.wall += timedelta(minutes=5)
    reject(bench, request, ReasonCode.EXPIRED_WALL)


def test_expired_monotonic(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(bench)
    bench.clock.mono += 300
    reject(bench, request, ReasonCode.EXPIRED_MONOTONIC)


def test_issued_too_early(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    early = stamp(after(bench) - timedelta(seconds=61))
    reject(bench, signed(bench, issued_at=early), ReasonCode.ISSUED_TOO_EARLY)
    within = stamp(after(bench) - timedelta(seconds=60))
    verify_approval(bench.verifier, signed(bench, issued_at=within), bench.session)


@pytest.mark.parametrize(
    ("issued", "expires"),
    [
        (0, 601),  # longer than the policy allows
        (120, 120),  # an empty window
        (180, 120),  # a negative window
        (540, 661),  # issued after the checkpoint: it would live too long after it
    ],
)
def test_validity_too_long(tmp_path: Path, approval_keys: Keys, issued: int, expires: int) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(
        bench,
        issued_at=stamp(after(bench, seconds=issued)),
        expires_at=stamp(after(bench, seconds=expires)),
    )
    reject(bench, request, ReasonCode.VALIDITY_TOO_LONG)


def test_the_longest_validity_is_accepted(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(
        bench,
        issued_at=stamp(after(bench, seconds=60)),
        expires_at=stamp(after(bench, seconds=660)),
    )
    verify_approval(bench.verifier, request, bench.session)


def test_session_closed_while_a_close_waits_for_an_observation(
    tmp_path: Path, approval_keys: Keys, caplog: pytest.LogCaptureFixture
) -> None:
    gate = {"hold": False}
    started, release = threading.Event(), threading.Event()

    def make(root: Path, info: Any, clock: Any) -> EvidenceStore:
        store = EvidenceStore(root, info, clock=clock)
        original = store.redact

        def redact(payload: object) -> object:
            if gate["hold"]:
                started.set()
                release.wait()
            return original(payload)

        store.redact = redact  # type: ignore[method-assign]
        return store

    bench = Bench(tmp_path, approval_keys, store=make)
    request = signed(bench)
    gate["hold"] = True
    observer = threading.Thread(target=bench.session.record, args=("ebpf", "exec", {"a": 1}))
    observer.start()
    try:
        assert started.wait(10)
        bench.session.apply(Event.ABORT, actor="alice")  # waits for the observation
        with caplog.at_level(logging.WARNING), pytest.raises(ApprovalRejected) as caught:
            verify_approval(bench.verifier, request, bench.session)
        assert caught.value.reason is ReasonCode.SESSION_CLOSED
        # A closed session takes no more evidence: the rejection is only logged.
        assert bench.rejections() == []
        assert "approval rejected once closed" in caplog.text
    finally:
        release.set()
        observer.join()
    assert bench.session.state is State.CLOSED


def test_session_expired(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys, ttl=timedelta(minutes=4))
    request = signed(bench, expires_at=stamp(after(bench, 9)))
    bench.clock.advance(timedelta(minutes=5))
    reject(bench, request, ReasonCode.SESSION_EXPIRED)
    assert bench.session.state is State.CLOSED  # the next use applies the TTL


def test_out_of_scope(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys, name="other")
    reject(bench, signed(bench), ReasonCode.OUT_OF_SCOPE)


def test_nonce_reused(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(bench)
    verify_approval(bench.verifier, request, bench.session)
    with pytest.raises(ApprovalRejected) as caught:
        verify_approval(bench.verifier, request, bench.session)
    assert caught.value.reason is ReasonCode.NONCE_REUSED
    assert bench.rejections() == ["nonce_reused"]
    assert len(bench.events("approval_accepted")) == 1


def test_a_failing_nonce_store_rejects(tmp_path: Path, approval_keys: Keys) -> None:
    class Broken:
        def consume(self, session_id: str, nonce: str) -> bool:
            raise OSError("disk")

    (tmp_path / "evidence").mkdir()
    bench = Bench(tmp_path, approval_keys, nonces=Broken())
    reject(bench, signed(bench), ReasonCode.NONCE_REUSED)


# --- Order: the first failure wins -------------------------------------------------------


def test_the_first_failure_wins(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    # Wrong session, wrong action and an expired approval: the session is checked first.
    request = signed(bench, session_id="hs-0000000000000000", action="delete_pod")
    bench.clock.wall += timedelta(minutes=6)
    reject(bench, request, ReasonCode.WRONG_SESSION)
    # An unknown signer is found before anything about the session.
    reject(bench, signed(bench, "mallory@operator", nonce="0" * 32), ReasonCode.UNKNOWN_SIGNER)
    # A changed checkpoint is found before its nonce is compared.
    assert bench.cp is not None
    changed = {"seq": bench.cp.seq, "sha256": "c" * 64}
    reject(bench, signed(bench, evidence=changed, nonce="0" * 32), ReasonCode.EVIDENCE_CHANGED)


# --- Where and how ssh-keygen runs -------------------------------------------------------


def test_ssh_keygen_runs_outside_the_session_lock(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    bench = Bench(tmp_path, approval_keys)
    free: list[bool] = []
    real = sshsig.verify

    def spy(*args: Any, **kwargs: Any) -> bool:
        def probe() -> None:
            got = bench.session._lock.acquire(timeout=5)
            free.append(got)
            if got:
                bench.session._lock.release()

        thread = threading.Thread(target=probe)
        thread.start()
        thread.join()
        return real(*args, **kwargs)

    monkeypatch.setattr(verifier_module.sshsig, "verify", spy)
    verify_approval(bench.verifier, signed(bench), bench.session)
    assert free and all(free)


def test_ssh_keygen_gets_a_temporary_lf_copy_and_exact_principals(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    bench = Bench(tmp_path, approval_keys)
    # The policies file on disk uses CRLF; ssh-keygen must never read it.
    bench.signers_path.write_bytes(bench.signers_path.read_bytes().replace(b"\n", b"\r\n"))
    seen: list[tuple[Path, bytes, str]] = []
    real = sshsig.verify

    def spy(payload: bytes, signature: bytes, signers: Path, principal: str, **kw: Any) -> bool:
        seen.append((Path(signers), Path(signers).read_bytes(), principal))
        return real(payload, signature, signers, principal, **kw)

    monkeypatch.setattr(verifier_module.sshsig, "verify", spy)
    with pytest.raises(ApprovalRejected):
        verify_approval(bench.verifier, signed(bench, "mallory@operator"), bench.session)
    verify_approval(bench.verifier, signed(bench), bench.session)
    principals = {s.principal for s in bench.allowed.signers}
    assert seen
    for path, content, principal in seen:
        assert path != bench.signers_path
        assert content == bench.allowed.text.encode("utf-8")
        assert b"\r" not in content
        assert principal in principals
        assert not path.exists()  # deleted once used


def test_find_principals_output_is_never_passed_to_verify(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    bench = Bench(tmp_path, approval_keys)
    principals: list[str] = []
    real = sshsig.verify
    monkeypatch.setattr(
        verifier_module.sshsig, "find_principals", lambda signature, signers: ("*", "alice@*")
    )

    def spy(payload: bytes, signature: bytes, signers: Path, principal: str, **kw: Any) -> bool:
        principals.append(principal)
        return real(payload, signature, signers, principal, **kw)

    monkeypatch.setattr(verifier_module.sshsig, "verify", spy)
    # It ran and named no principal of the parsed file: nobody known signed, so nothing is tried.
    reject(bench, signed(bench), ReasonCode.UNKNOWN_SIGNER)
    assert principals == []


@pytest.mark.parametrize(
    "found",
    [
        ("*", "alice@*", "eve@operator", "alice@operator"),
        ("alice@operator,eve@operator", "eve@operator", "alice@operator"),
        ("alice@operator", "-I", "eve@security"),
    ],
)
def test_only_parsed_principals_named_by_find_principals_reach_verify(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch, found: tuple[str, ...]
) -> None:
    """Raw output mixed with a known principal: only the known one is ever passed to ``-I``."""
    bench = Bench(tmp_path, approval_keys)
    monkeypatch.setattr(verifier_module.sshsig, "find_principals", lambda signature, signers: found)
    tried = _count_verify(monkeypatch)
    verified = verify_approval(bench.verifier, signed(bench), bench.session)
    assert verified.principals == ("alice@operator",)
    assert tried == ["alice@operator"]
    assert set(tried) <= {s.principal for s in bench.allowed.signers}


def _count_verify(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    tried: list[str] = []
    real = sshsig.verify

    def spy(payload: bytes, signature: bytes, signers: Path, principal: str, **kw: Any) -> bool:
        tried.append(principal)
        return real(payload, signature, signers, principal, **kw)

    monkeypatch.setattr(verifier_module.sshsig, "verify", spy)
    return tried


def test_an_unknown_signer_costs_no_verify_once_find_principals_ran(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    bench = Bench(tmp_path, approval_keys)
    tried = _count_verify(monkeypatch)
    reject(bench, signed(bench, "mallory@operator"), ReasonCode.UNKNOWN_SIGNER)
    assert tried == []


def test_an_unknown_signer_tries_the_covering_principals_when_find_principals_failed(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    bench = Bench(tmp_path, approval_keys)
    monkeypatch.setattr(verifier_module.sshsig, "find_principals", lambda signature, signers: None)
    tried = _count_verify(monkeypatch)
    reject(bench, signed(bench, "mallory@operator"), ReasonCode.UNKNOWN_SIGNER)
    covering = bench.allowed.principals_for(frozenset({"operator", "security"}))
    assert tried == list(covering)


def test_a_known_signer_is_found_when_find_principals_failed(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    bench = Bench(tmp_path, approval_keys)
    monkeypatch.setattr(verifier_module.sshsig, "find_principals", lambda signature, signers: None)
    tried = _count_verify(monkeypatch)
    verified = verify_approval(bench.verifier, signed(bench), bench.session)
    assert verified.principals == ("alice@operator",)
    assert tried == ["alice@operator"]


def test_a_rejection_records_signature_hashes_never_signatures(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(bench, "mallory@operator")
    reject(bench, request, ReasonCode.UNKNOWN_SIGNER)
    [record] = bench.events("approval_rejected")
    assert record["signatures_sha256"] == [
        hashlib.sha256(s).hexdigest() for s in request.signatures
    ]
    assert record["payload_sha256"] == hashlib.sha256(request.payload).hexdigest()
    for name in (bench.folder / "events").iterdir():
        assert b"SSH SIGNATURE" not in name.read_bytes()


# --- The nonce is burned before the acceptance is written --------------------------------


def test_a_failed_acceptance_write_leaves_the_nonce_burned(
    tmp_path: Path, approval_keys: Keys
) -> None:
    class FailingStore(EvidenceStore):
        def append(self, source: str, type: str, payload: object, observed: Any = None) -> str:
            if type == "approval_accepted":
                raise OSError("disk full")
            return super().append(source, type, payload, observed)

    bench = Bench(
        tmp_path,
        approval_keys,
        store=lambda root, info, clock: FailingStore(root, info, clock=clock),
    )
    request = signed(bench)
    with pytest.raises(ApprovalRejected) as caught:
        verify_approval(bench.verifier, request, bench.session)
    assert caught.value.reason is ReasonCode.SESSION_CLOSED
    assert bench.session.state is State.CLOSED
    payload = bench.payload()
    assert bench.nonces.consume(bench.session.info.session_id, payload.nonce) is False


# --- Two sessions on the same evidence root ----------------------------------------------


def test_two_sessions_with_the_same_nonce_text_each_consume_their_own(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = session_module.secrets.token_hex

    class FixedNonces:
        token_bytes = staticmethod(session_module.secrets.token_bytes)  # the engine key: random

        @staticmethod
        def token_hex(size: int) -> str:
            return "5" * 32 if size == 16 else real(size)

    monkeypatch.setattr(session_module, "secrets", FixedNonces)
    root = tmp_path / "shared"
    spy = SpyNonces(NonceStore(root.parent / "shared"))
    root.mkdir()
    first = Bench(tmp_path / "a", approval_keys, root=root, nonces=spy)
    second = Bench(tmp_path / "b", approval_keys, root=root, nonces=spy)
    assert first.cp is not None and second.cp is not None
    assert first.cp.nonce == second.cp.nonce
    # A signature for the first session, shown to the second: refused before the nonce store.
    reject(second, signed(first), ReasonCode.WRONG_SESSION)
    assert spy.calls == []
    verify_approval(first.verifier, signed(first), first.session)
    verify_approval(second.verifier, signed(second), second.session)
    assert spy.calls == [
        (first.session.info.session_id, "5" * 32),
        (second.session.info.session_id, "5" * 32),
    ]


# --- precheck ----------------------------------------------------------------------------


def test_precheck_consumes_nothing_and_writes_nothing(tmp_path: Path, approval_keys: Keys) -> None:
    (tmp_path / "evidence").mkdir()
    spy = SpyNonces(NonceStore(tmp_path / "evidence"))
    bench = Bench(tmp_path, approval_keys, nonces=spy)
    before = sorted((bench.folder / "events").iterdir())
    assert bench.verifier.precheck(signed(bench), bench.session) is None
    assert (
        bench.verifier.precheck(signed(bench, action="x"), bench.session) is ReasonCode.WRONG_ACTION
    )
    data = payload_bytes(bench.payload()) + b" "
    assert (
        bench.verifier.precheck(ApprovalRequest(data, ()), bench.session)
        is ReasonCode.NOT_CANONICAL
    )
    assert sorted((bench.folder / "events").iterdir()) == before
    assert spy.calls == []
    verify_approval(bench.verifier, signed(bench), bench.session)


def test_precheck_sees_an_expired_session(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys, ttl=timedelta(minutes=4))
    request = signed(bench, expires_at=stamp(after(bench, 9)))
    bench.clock.advance(timedelta(minutes=5))
    assert bench.verifier.precheck(request, bench.session) is ReasonCode.SESSION_EXPIRED


# --- The verified approval and the constructor -------------------------------------------


def test_a_verified_approval_cannot_be_made_outside_the_verifier(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Bench(tmp_path, approval_keys)
    with pytest.raises(TypeError):
        VerifiedApproval(object(), bench.payload(), ("alice@operator",), 1)  # type: ignore[arg-type]
    verified = verify_approval(bench.verifier, signed(bench), bench.session)
    assert verified.payload == bench.payload()
    with pytest.raises(AttributeError):
        verified.principals = ()  # type: ignore[misc]


def test_an_accepted_approval_records_the_signed_and_current_heads(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(bench)
    bench.session.record("ebpf", "exec", {"a": 1})
    verify_approval(bench.verifier, request, bench.session)
    [accepted] = bench.events("approval_accepted")
    assert bench.cp is not None
    assert accepted["signed_head"] == {"seq": bench.cp.seq, "sha256": bench.cp.sha256}
    seq = bench.cp.seq + 1
    digest = hashlib.sha256((bench.folder / f"events/{seq:06d}.json").read_bytes()).hexdigest()
    assert accepted["current_head"] == {"seq": seq, "sha256": digest}
    assert accepted["payload_sha256"] == hashlib.sha256(request.payload).hexdigest()


@pytest.mark.parametrize(
    "changes",
    [
        {"max_validity": timedelta(minutes=16)},
        {"max_validity": timedelta(0)},
        {"max_validity": 600},
        {"skew": timedelta(seconds=-1)},
        {"skew": timedelta(minutes=6)},
        {"two_person_rungs": {3}},
    ],
)
def test_the_verifier_refuses_bad_limits(
    tmp_path: Path, approval_keys: Keys, changes: dict[str, Any]
) -> None:
    bench = Bench(tmp_path, approval_keys)
    arguments: dict[str, Any] = {
        "max_validity": VALIDITY,
        "two_person_rungs": TWO_PERSON,
        **changes,
    }
    with pytest.raises(ValueError):
        ApprovalVerifier(
            bench.signers_path, bench.allowed, ROLES, bench.nonces, bench.resolver, **arguments
        )


@pytest.mark.parametrize("allowed", [{True}, {False}, {1.0}, {"x"}, {"extend_ttl2"}, {None}])
def test_roles_must_hold_rungs_or_extend_ttl(
    tmp_path: Path, approval_keys: Keys, allowed: set[Any]
) -> None:
    bench = Bench(tmp_path, approval_keys)
    with pytest.raises(ValueError, match="roles"):
        ApprovalVerifier(
            bench.signers_path,
            bench.allowed,
            {"operator": frozenset(allowed)},
            bench.nonces,
            bench.resolver,
            max_validity=VALIDITY,
            two_person_rungs=TWO_PERSON,
        )


def test_roles_may_hold_rungs_and_extend_ttl(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    ApprovalVerifier(
        bench.signers_path,
        bench.allowed,
        {"operator": frozenset({0, 4, "extend_ttl"})},
        bench.nonces,
        bench.resolver,
        max_validity=VALIDITY,
        two_person_rungs=TWO_PERSON,
    )


def test_an_approval_rejected_carries_its_reason() -> None:
    error = ApprovalRejected(ReasonCode.WRONG_RUNG)
    assert error.reason is ReasonCode.WRONG_RUNG
    assert "wrong_rung" in str(error)


# --- Defence in depth: a checkpoint read from the evidence is checked once more ----------


class Lying:
    """A recorder whose events have the signed hash but not the content of a checkpoint."""

    def __init__(self, event: dict[str, Any]) -> None:
        self.event = event

    def read_event(self, seq: int) -> tuple[str, dict[str, Any]]:
        return "a" * 64, {**self.event, "seq": seq} if seq == self.event["seq"] else {"seq": seq}

    def verify_prefix(self, upto: int) -> str:
        return "a" * 64


def context_of(bench: Bench) -> Any:
    seen: list[Any] = []
    bench.session.inspect_approval(lambda context: seen.append(context))  # type: ignore[func-returns-value]
    return seen[0]


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"type": "transition"}, ReasonCode.CHECKPOINT_NOT_FOUND),
        ({"payload": "not a table"}, ReasonCode.CHECKPOINT_NOT_FOUND),
        ({"payload": {"proposal_id": "pr-1", "issued_wall": 5}}, ReasonCode.CHECKPOINT_NOT_FOUND),
        (
            {"payload": {"proposal_id": "pr-1", "issued_wall": "x", "issued_mono": 1.0}},
            ReasonCode.CHECKPOINT_NOT_FOUND,
        ),
        (
            {
                "payload": {
                    "proposal_id": "pr-1",
                    "issued_wall": "2026-01-01T12:30:45Z",
                    "issued_mono": True,
                }
            },
            ReasonCode.CHECKPOINT_NOT_FOUND,
        ),
    ],
)
def test_a_checkpoint_is_checked_again_from_the_evidence(
    tmp_path: Path, approval_keys: Keys, changes: dict[str, Any], reason: ReasonCode
) -> None:
    import dataclasses

    bench = Bench(tmp_path, approval_keys)
    assert bench.cp is not None
    event = {"seq": bench.cp.seq, "source": "session", "type": "checkpoint", **changes}
    context = dataclasses.replace(context_of(bench), recorder=Lying(event))
    payload = bench.payload(evidence={"seq": bench.cp.seq, "sha256": "a" * 64})
    assert verifier_module._checkpoint(payload, context) is reason


def test_a_signers_copy_that_cannot_be_opened_is_cleaned_up(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    bench = Bench(tmp_path, approval_keys)
    opened: list[tuple[int, str, int]] = []
    closed: list[int] = []
    real_mkstemp = verifier_module.tempfile.mkstemp
    real_close = verifier_module.os.close

    def mkstemp(*args: Any, **kwargs: Any) -> tuple[int, str]:
        fd, name = real_mkstemp(*args, **kwargs)
        opened.append((fd, name, len(closed)))
        return fd, name

    def no_fdopen(fd: int, mode: str) -> Any:
        raise OSError("no handle")

    def close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    monkeypatch.setattr(verifier_module.tempfile, "mkstemp", mkstemp)
    monkeypatch.setattr(verifier_module.os, "fdopen", no_fdopen)
    monkeypatch.setattr(verifier_module.os, "close", close)
    reject(bench, signed(bench), ReasonCode.BAD_SIGNATURE)
    # Other code closes descriptors too (directory syncs on POSIX): count only ours.
    # Earlier closes (a subprocess pipe) and later ones (a directory sync that reuses the
    # number) share the descriptor number: the first close after the copy is ours.
    [(fd, name, mark)] = opened
    assert len(closed) > mark and closed[mark] == fd
    assert not Path(name).exists()


def test_a_signers_copy_that_cannot_be_created_is_a_recorded_rejection(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    bench = Bench(tmp_path, approval_keys)

    def no_temp(*args: Any, **kwargs: Any) -> Any:
        raise OSError("disk full")

    monkeypatch.setattr(verifier_module.tempfile, "mkstemp", no_temp)
    reject(bench, signed(bench), ReasonCode.BAD_SIGNATURE)
    assert bench.verifier.precheck(signed(bench), bench.session) is ReasonCode.BAD_SIGNATURE


def test_oversized_inputs_are_not_hashed_into_the_rejection(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    bench = Bench(tmp_path, approval_keys)
    big_payload = b'{"v":1}' + b" " * MAX_PAYLOAD_BYTES
    big_signature = b"x" * (sshsig.MAX_SIGNATURE_BYTES + 1)
    small = b"sig"
    hashed: list[int] = []
    real = hashlib.sha256

    def spy(data: bytes = b"", **kwargs: Any) -> Any:
        hashed.append(len(data))
        return real(data, **kwargs)

    monkeypatch.setattr(verifier_module.hashlib, "sha256", spy)
    reject(
        bench,
        ApprovalRequest(big_payload, (big_signature, small)),
        ReasonCode.BAD_PAYLOAD,
    )
    [record] = bench.events("approval_rejected")
    assert record["payload_sha256"] is None
    assert record["signatures_sha256"] == [None, real(small).hexdigest()]
    assert len(big_payload) not in hashed
    assert len(big_signature) not in hashed
    assert record["payload_len"] == len(big_payload)
    assert record["signatures_len"] == [len(big_signature), len(small)]


def test_a_signature_that_is_not_bytes_keeps_its_position_in_the_summary(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Bench(tmp_path, approval_keys)
    request = signed(bench, "alice@operator")
    odd = ApprovalRequest(request.payload, (b"sig", "text", request.signatures[0]))  # type: ignore[arg-type]
    reject(bench, odd, ReasonCode.BAD_PAYLOAD)
    [record] = bench.events("approval_rejected")
    assert record["signatures_sha256"] == [
        hashlib.sha256(b"sig").hexdigest(),
        None,
        hashlib.sha256(request.signatures[0]).hexdigest(),
    ]
    assert record["signatures_len"] == [3, None, len(request.signatures[0])]
    assert record["payload_len"] == len(request.payload)


def test_a_signers_copy_that_cannot_be_created_logs_only_the_error_type(
    tmp_path: Path,
    approval_keys: Keys,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    bench = Bench(tmp_path, approval_keys)
    secret = str(tmp_path / "private-temp-dir")

    def no_temp(*args: Any, **kwargs: Any) -> Any:
        raise PermissionError(13, "denied", secret)

    monkeypatch.setattr(verifier_module.tempfile, "mkstemp", no_temp)
    with caplog.at_level(logging.WARNING, logger=verifier_module.__name__):
        reject(bench, signed(bench), ReasonCode.BAD_SIGNATURE)
    [record] = [r for r in caplog.records if r.name == verifier_module.__name__]
    assert record.levelno == logging.WARNING
    assert "PermissionError" in record.getMessage()
    assert "signers" in record.getMessage()
    assert secret not in caplog.text and "denied" not in caplog.text
    assert record.exc_info is None


def test_bad_signature_is_documented_as_covering_unprepared_signers() -> None:
    from bladerunner.approval import reasons

    doc = " ".join((reasons.__doc__ or "").split())
    assert "the signers could not be prepared" in doc


def test_hostile_requests_past_the_cap_are_still_refused_but_not_recorded(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Bench(tmp_path, approval_keys)
    cap = session_module.MAX_REJECTIONS_PER_PROPOSAL
    for _ in range(cap + 4):
        with pytest.raises(ApprovalRejected) as caught:
            verify_approval(bench.verifier, ApprovalRequest(b"not json", (b"sig",)), bench.session)
        assert caught.value.reason is ReasonCode.BAD_PAYLOAD
    assert len(bench.rejections()) == cap
    [notice] = bench.events("approval_rejections_suppressed")
    assert notice["suppressed"] == 1


def test_the_verifier_says_that_the_caps_are_its_rate_limit() -> None:
    doc = " ".join((ApprovalVerifier._verify.__doc__ or "").split())
    assert "no caller identity" in doc


def test_the_verifier_shows_its_resolver_and_it_cannot_be_replaced(
    tmp_path: Path, approval_keys: Keys
) -> None:
    bench = Bench(tmp_path, approval_keys)
    assert bench.verifier.resolver is bench.resolver
    with pytest.raises(AttributeError):
        bench.verifier.resolver = bench.resolver  # type: ignore[misc]


def test_the_verifier_shows_what_it_enforces_read_only(tmp_path: Path, approval_keys: Keys) -> None:
    bench = Bench(tmp_path, approval_keys)
    verifier = bench.verifier
    assert verifier.signers_text == bench.allowed.text
    assert dict(verifier.roles) == dict(ROLES)
    with pytest.raises(TypeError):
        verifier.roles["operator"] = frozenset({4})  # type: ignore[index]
    assert verifier.two_person_rungs == TWO_PERSON
    assert verifier.max_validity == VALIDITY
    for name in ("signers_text", "roles", "two_person_rungs", "max_validity"):
        with pytest.raises(AttributeError):
            setattr(verifier, name, None)


# --- Only the engine settles an approval through the verifier (ADR-014, decision D) --------


def test_verify_is_private_and_needs_the_engine_binding(
    tmp_path: Path, approval_keys: Keys
) -> None:
    from bladerunner.hunt.gate import EngineBinding

    (tmp_path / "evidence").mkdir()
    spy = SpyNonces(NonceStore(tmp_path / "evidence"))
    bench = Bench(tmp_path, approval_keys, nonces=spy)
    other = Bench(tmp_path / "other", approval_keys)
    request = signed(bench)
    assert not hasattr(ApprovalVerifier, "verify")
    foreign = binding_of(other.session)
    for binding in (None, object(), foreign):
        with pytest.raises(TypeError):
            bench.verifier._verify(request, bench.session, binding)  # type: ignore[arg-type]
    assert isinstance(foreign, EngineBinding)
    assert spy.calls == []
    assert bench.events("approval_accepted") == []
    assert bench.events("approval_rejected") == []
    # The nonce was kept: with the session's own binding the same request is accepted once.
    verified = bench.verifier._verify(request, bench.session, binding_of(bench.session))
    assert verified.payload.nonce == bench.cp.nonce
    assert len(bench.events("approval_accepted")) == 1


class _FailingResolver:
    """A resolver that cannot answer: the target's UID is unknown, not another one."""

    def current_uid(self, ref: Any) -> str | None:
        raise OSError("the controller did not answer")


def test_a_resolver_failure_is_not_target_recreated(
    tmp_path: Path, approval_keys: dict[str, Path]
) -> None:
    # A resolver that fails says nothing about the object; the evidence must not claim it
    # was recreated. The approval is still refused (fail closed), with its own code.
    bench = Bench(tmp_path, approval_keys, resolver=_FailingResolver())
    prepared = bench.verifier.prepare(bench.request())
    assert bench.session.inspect_approval(prepared.settlement.check) == "target_unresolved"
    with pytest.raises(ApprovalRejected) as caught:
        verify_approval(bench.verifier, bench.request(), bench.session)
    assert caught.value.reason is ReasonCode.TARGET_UNRESOLVED
    assert bench.rejections() == ["target_unresolved"]
