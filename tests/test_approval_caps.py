# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What hostile approval requests can cost: ssh-keygen processes are capped, globally and per
request, and a request that finds no free slot is refused (fail closed)."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import struct
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from bladerunner.approval import sshsig
from bladerunner.approval import verifier as verifier_module
from bladerunner.approval.nonces import NonceStore
from bladerunner.approval.reasons import ReasonCode
from bladerunner.approval.signers import load_allowed_signers
from bladerunner.approval.verifier import ApprovalRequest, ApprovalVerifier
from tests.approval_bench import ROLES, TWO_PERSON, VALIDITY, Bench
from tests.hunt_fakes import verify_approval

Keys = dict[str, Path]
PAYLOAD = b'{"v":1,"action":"isolate"}'
GARBAGE = b"-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"


@pytest.fixture(autouse=True)
def _fresh_binary_cache() -> Iterator[None]:
    sshsig._forget_binary()
    yield
    sshsig._forget_binary()


@contextlib.contextmanager
def _as_is(binary: str) -> Iterator[tuple[str, tuple[int, ...]]]:
    yield binary, ()


def _fake_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every ssh-keygen run goes to ``fake-ssh-keygen``, trusted without a check."""
    monkeypatch.setattr(sshsig, "_binary", lambda: "fake-ssh-keygen")
    monkeypatch.setattr(sshsig, "_launch", _as_is, raising=False)


class _Processes:
    """A fake ``Popen`` that counts the processes alive at once. No process is started."""

    def __init__(self, seconds: float = 0.02) -> None:
        self.lock = threading.Lock()
        self.live = 0
        self.peak = 0
        self.started = 0
        self.seconds = seconds

    def popen(self, argv: Any, **_: Any) -> Any:
        owner = self
        with owner.lock:
            owner.live += 1
            owner.started += 1
            owner.peak = max(owner.peak, owner.live)

        class Proc:
            returncode = 1

            def communicate(self, input: Any = None, timeout: Any = None) -> tuple[bytes, bytes]:
                time.sleep(owner.seconds)
                with owner.lock:
                    owner.live -= 1
                return b"", b""

        return Proc()


def test_the_limits_are_named_constants() -> None:
    assert getattr(sshsig, "MAX_CONCURRENT_SSH_KEYGEN", None) == 4
    assert getattr(sshsig, "SSH_KEYGEN_SLOT_WAIT_S", None) == 5
    assert getattr(verifier_module, "MAX_FALLBACK_PRINCIPALS", None) == 8


def test_hostile_requests_from_32_threads_never_exceed_the_process_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_tool(monkeypatch)
    processes = _Processes()
    monkeypatch.setattr(sshsig.subprocess, "Popen", processes.popen)
    signers = tmp_path / "signers"
    signers.write_text("", encoding="utf-8")
    errors: list[BaseException] = []

    def hostile() -> None:
        try:
            assert sshsig.verify(PAYLOAD, GARBAGE, signers, "alice@operator") is False
            assert sshsig.find_principals(GARBAGE, signers) == ()
        except BaseException as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    threads = [threading.Thread(target=hostile) for _ in range(32)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert errors == []
    assert processes.started == 64
    assert processes.peak <= 4


def _hold_every_slot() -> list[None]:
    slots = getattr(sshsig, "_slots", None)
    assert slots is not None, "sshsig has no process slots"
    held = []
    for _ in range(4):
        assert slots.acquire(timeout=1)
        held.append(None)
    return held


def _release(count: int) -> None:
    for _ in range(count):
        sshsig._slots.release()


def test_no_free_slot_within_the_wait_rejects_and_starts_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    busy = getattr(sshsig, "SshKeygenBusy", None)
    assert busy is not None, "sshsig has no SshKeygenBusy"
    assert issubclass(busy, sshsig.SshKeygenFailed)
    _fake_tool(monkeypatch)
    processes = _Processes()
    monkeypatch.setattr(sshsig.subprocess, "Popen", processes.popen)
    monkeypatch.setattr(sshsig, "SSH_KEYGEN_SLOT_WAIT_S", 0.05)
    signers = tmp_path / "signers"
    signers.write_text("", encoding="utf-8")
    held = _hold_every_slot()
    try:
        started = time.monotonic()
        with pytest.raises(busy):
            sshsig.verify(PAYLOAD, GARBAGE, signers, "alice@operator")
        with pytest.raises(busy):
            sshsig.find_principals(GARBAGE, signers)
        with pytest.raises(busy):
            sshsig.sign(PAYLOAD, tmp_path / "id")
        assert time.monotonic() - started < 2
    finally:
        _release(len(held))
    assert processes.started == 0


def test_a_probe_without_a_slot_is_not_cached(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    busy = getattr(sshsig, "SshKeygenBusy", None)
    assert busy is not None, "sshsig has no SshKeygenBusy"
    monkeypatch.setattr(sshsig, "_trusted", lambda path, windows=False: "resolved")
    monkeypatch.setattr(sshsig, "SSH_KEYGEN_SLOT_WAIT_S", 0.05)
    sshsig.configure(tmp_path / "ssh-keygen")
    held = _hold_every_slot()
    try:
        with pytest.raises(busy):
            sshsig.tool_trusted()
    finally:
        _release(len(held))
    assert sshsig._probed is None  # a probe that never ran says nothing about the binary


def test_a_request_without_a_free_slot_is_signer_busy_and_spends_no_nonce(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert "signer_busy" in [reason.value for reason in ReasonCode]
    (tmp_path / "evidence").mkdir()
    spent: list[str] = []
    store = NonceStore(tmp_path / "evidence")

    class Spy:
        def consume(self, session_id: str, nonce: str) -> bool:
            spent.append(nonce)
            return store.consume(session_id, nonce)

    bench = Bench(tmp_path, approval_keys, nonces=Spy())
    data = bench.request().payload
    request = ApprovalRequest(data, bench.sign(data))
    assert sshsig.tool_trusted()
    monkeypatch.setattr(sshsig, "SSH_KEYGEN_SLOT_WAIT_S", 0.05)
    held = _hold_every_slot()
    try:
        with pytest.raises(verifier_module.ApprovalRejected) as caught:
            verify_approval(bench.verifier, request, bench.session)
    finally:
        _release(len(held))
    assert caught.value.reason.value == "signer_busy"
    assert bench.rejections()[-1] == "signer_busy"
    assert spent == []
    # With free slots the same request is accepted: its nonce was not spent.
    verify_approval(bench.verifier, request, bench.session)
    assert len(spent) == 1


def _ed25519(number: int) -> str:
    """A well-formed ed25519 public key that nobody holds."""
    body = hashlib.sha256(str(number).encode("ascii")).digest()
    blob = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + body
    return base64.b64encode(blob).decode("ascii")


def _many_signers(bench: Bench, tmp_path: Path, count: int) -> ApprovalVerifier:
    path = tmp_path / "many_signers"
    lines = [
        f'op{n:03d}@operator namespaces="{sshsig.NAMESPACE}" ssh-ed25519 {_ed25519(n)}\n'
        for n in range(count)
    ]
    path.write_text("".join(lines), encoding="utf-8")
    return ApprovalVerifier(
        path,
        load_allowed_signers(path),
        ROLES,
        bench.nonces,
        bench.resolver,
        max_validity=VALIDITY,
        two_person_rungs=TWO_PERSON,
    )


def _count_verify(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    tried: list[str] = []

    def spy(payload: bytes, signature: bytes, signers: Path, principal: str, **_: Any) -> bool:
        tried.append(principal)
        return False

    monkeypatch.setattr(verifier_module.sshsig, "verify", spy)
    return tried


def test_200_principals_and_no_find_principals_cost_at_most_the_cap(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    bench = Bench(tmp_path, approval_keys)
    verifier = _many_signers(bench, tmp_path, 200)
    monkeypatch.setattr(verifier_module.sshsig, "find_principals", lambda signature, path: None)
    tried = _count_verify(monkeypatch)
    request = bench.request()
    assert verifier.precheck(request, bench.session) is ReasonCode.UNKNOWN_SIGNER
    assert 0 < len(tried) <= 8


def test_find_principals_naming_200_principals_costs_at_most_the_cap(
    tmp_path: Path, approval_keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    bench = Bench(tmp_path, approval_keys)
    verifier = _many_signers(bench, tmp_path, 200)
    everyone = tuple(f"op{n:03d}@operator" for n in range(200))
    monkeypatch.setattr(verifier_module.sshsig, "find_principals", lambda signature, path: everyone)
    tried = _count_verify(monkeypatch)
    assert verifier.precheck(bench.request(), bench.session) is ReasonCode.BAD_SIGNATURE
    assert 0 < len(tried) <= 8
