# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors

import os
import shutil
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from bladerunner.approval import sshsig

KeyFactory = Callable[[Path, str], Path]
PAYLOAD = b'{"v":1,"action":"isolate"}'


@pytest.fixture(autouse=True)
def _fresh_binary_cache() -> Iterator[None]:
    sshsig._binary.cache_clear()
    yield
    sshsig._binary.cache_clear()


def _signers(path: Path, key: Path, principal: str = "alice@operator") -> Path:
    pub = key.with_name(key.name + ".pub").read_text(encoding="utf-8").split()
    path.write_text(
        f'{principal} namespaces="{sshsig.NAMESPACE}" {pub[0]} {pub[1]}\n', encoding="utf-8"
    )
    return path


@pytest.fixture
def signed(tmp_path: Path, ed25519_key: KeyFactory) -> tuple[Path, bytes]:
    key = ed25519_key(tmp_path, "id")
    return _signers(tmp_path / "signers", key), sshsig.sign(PAYLOAD, key)


def test_sign_and_verify_roundtrip(signed: tuple[Path, bytes]) -> None:
    signers, signature = signed
    assert signature.startswith(b"-----BEGIN SSH SIGNATURE-----")
    assert sshsig.verify(PAYLOAD, signature, signers, "alice@operator") is True


def test_other_namespace_rejected(signed: tuple[Path, bytes]) -> None:
    signers, signature = signed
    assert sshsig.verify(PAYLOAD, signature, signers, "alice@operator", "other-ns") is False


def test_other_principal_rejected(signed: tuple[Path, bytes]) -> None:
    signers, signature = signed
    assert sshsig.verify(PAYLOAD, signature, signers, "bob@operator") is False


def test_changed_byte_rejected(signed: tuple[Path, bytes]) -> None:
    signers, signature = signed
    assert sshsig.verify(PAYLOAD + b" ", signature, signers, "alice@operator") is False


def test_garbage_signature_rejected(signed: tuple[Path, bytes]) -> None:
    signers, _ = signed
    assert sshsig.verify(PAYLOAD, b"not a signature", signers, "alice@operator") is False
    assert sshsig.find_principals(b"not a signature", signers) == ()


def test_find_principals_is_not_a_decision(signed: tuple[Path, bytes]) -> None:
    signers, signature = signed
    assert sshsig.find_principals(signature, signers) == ("alice@operator",)
    assert sshsig.verify(PAYLOAD, signature, signers, "alice@operator", "wrong-ns") is False


def test_paths_with_spaces_and_non_ascii(
    tmp_path: Path, ed25519_key: KeyFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "Juan Pérez"
    tmpdir = folder / "tmp dir"
    tmpdir.mkdir(parents=True)
    for var in ("TMP", "TEMP", "TMPDIR"):
        monkeypatch.setenv(var, str(tmpdir))
    monkeypatch.setattr("tempfile.tempdir", str(tmpdir))
    key = ed25519_key(folder, "clave id")
    signers = _signers(folder / "firmantes", key)
    signature = sshsig.sign(PAYLOAD, key)
    assert sshsig.verify(PAYLOAD, signature, signers, "alice@operator") is True
    assert sshsig.find_principals(signature, signers) == ("alice@operator",)
    assert list(tmpdir.iterdir()) == []


def test_temp_signature_file_removed(
    signed: tuple[Path, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    signers, signature = signed
    tmpdir = tmp_path / "scratch"
    tmpdir.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(tmpdir))
    assert sshsig.verify(PAYLOAD, signature, signers, "alice@operator") is True
    assert list(tmpdir.iterdir()) == []


def _fake_sleeper(folder: Path) -> Path:
    if os.name == "nt":
        fake = folder / "ssh-keygen.cmd"
        fake.write_text("@echo off\r\nping -n 4 127.0.0.1 >nul\r\n", encoding="ascii")
    else:
        fake = folder / "ssh-keygen"
        fake.write_text("#!/bin/sh\nexec sleep 30\n", encoding="ascii")
        fake.chmod(0o755)
    return fake


def test_timeout_rejects(
    signed: tuple[Path, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    signers, signature = signed
    fake = _fake_sleeper(tmp_path)
    monkeypatch.setattr(sshsig, "_binary", lambda: str(fake))
    monkeypatch.setattr(sshsig, "TIMEOUT_S", 0.5)
    assert sshsig.verify(PAYLOAD, signature, signers, "alice@operator") is False
    assert sshsig.find_principals(signature, signers) == ()
    with pytest.raises(sshsig.SshKeygenFailed):
        sshsig.sign(PAYLOAD, tmp_path / "id")


def test_oserror_rejects(
    signed: tuple[Path, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    signers, signature = signed
    monkeypatch.setattr(sshsig, "_binary", lambda: str(tmp_path / "does-not-exist"))
    assert sshsig.verify(PAYLOAD, signature, signers, "alice@operator") is False


def test_sign_fails_on_nonzero_rc(tmp_path: Path) -> None:
    with pytest.raises(sshsig.SshKeygenFailed):
        sshsig.sign(PAYLOAD, tmp_path / "no-such-key")


def test_temp_file_failure_rejects(
    signed: tuple[Path, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    signers, signature = signed

    def boom(**_: Any) -> tuple[int, str]:
        raise OSError("disk full")

    monkeypatch.setattr("tempfile.mkstemp", boom)
    assert sshsig.verify(PAYLOAD, signature, signers, "alice@operator") is False
    assert sshsig.find_principals(signature, signers) == ()


def test_argv_without_shell(signed: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch) -> None:
    signers, signature = signed
    calls: list[tuple[Any, dict[str, Any]]] = []
    real = subprocess.run

    def spy(*args: Any, **kwargs: Any) -> Any:
        calls.append((args[0], kwargs))
        return real(*args, **kwargs)

    monkeypatch.setattr(sshsig.subprocess, "run", spy)
    assert sshsig.verify(PAYLOAD, signature, signers, "alice@operator") is True
    assert len(calls) == 1
    argv, kwargs = calls[0]
    assert isinstance(argv, list)
    assert kwargs["shell"] is False
    assert kwargs["input"] == PAYLOAD
    assert kwargs["timeout"] == sshsig.TIMEOUT_S


def test_missing_binary_rejects(
    signed: tuple[Path, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    signers, signature = signed
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    sshsig._binary.cache_clear()
    assert sshsig.verify(PAYLOAD, signature, signers, "alice@operator") is False
    assert sshsig.find_principals(signature, signers) == ()
    with pytest.raises(sshsig.SshKeygenMissing):
        sshsig.sign(PAYLOAD, tmp_path / "id")


def test_fixture_fails_without_binary(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    with pytest.raises(pytest.fail.Exception):
        request.getfixturevalue("ssh_keygen")


