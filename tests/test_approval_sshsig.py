# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors

import os
import shutil
import subprocess
import time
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
        fake.write_text("@echo off\r\nping -n 5 127.0.0.1 >nul\r\n", encoding="ascii")
    else:
        fake = folder / "ssh-keygen"
        fake.write_text("#!/bin/sh\nsleep 4\n", encoding="ascii")
        fake.chmod(0o755)
    return fake


def test_timeout_rejects(
    signed: tuple[Path, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    signers, signature = signed
    fake = _fake_sleeper(tmp_path)
    monkeypatch.setattr(sshsig, "_binary", lambda: str(fake))
    monkeypatch.setattr(sshsig, "TIMEOUT_S", 0.5)
    bound = sshsig.TIMEOUT_S + 1.5
    started = time.monotonic()
    assert sshsig.verify(PAYLOAD, signature, signers, "alice@operator") is False
    assert time.monotonic() - started < bound
    started = time.monotonic()
    assert sshsig.find_principals(signature, signers) == ()
    assert time.monotonic() - started < bound
    started = time.monotonic()
    with pytest.raises(sshsig.SshKeygenFailed):
        sshsig.sign(PAYLOAD, tmp_path / "id")
    assert time.monotonic() - started < bound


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
    seen: list[dict[str, Any]] = []

    class Spy(subprocess.Popen):  # type: ignore[type-arg]
        def __init__(self, argv: Any, **kwargs: Any) -> None:
            seen.append({"argv": argv, "shell": kwargs.get("shell")})
            super().__init__(argv, **kwargs)

        def communicate(self, input: Any = None, timeout: Any = None) -> Any:
            seen.append({"input": input, "timeout": timeout})
            return super().communicate(input, timeout)

    monkeypatch.setattr(sshsig.subprocess, "Popen", Spy)
    assert sshsig.verify(PAYLOAD, signature, signers, "alice@operator") is True
    assert isinstance(seen[0]["argv"], list)
    assert seen[0]["shell"] is False
    assert seen[1]["input"] == PAYLOAD
    assert seen[1]["timeout"] == sshsig.TIMEOUT_S


def test_missing_binary_rejects(
    signed: tuple[Path, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    signers, signature = signed
    monkeypatch.setattr(shutil, "which", lambda _name, path=None: None)
    sshsig._binary.cache_clear()
    assert sshsig.verify(PAYLOAD, signature, signers, "alice@operator") is False
    assert sshsig.find_principals(signature, signers) == ()
    with pytest.raises(sshsig.SshKeygenMissing):
        sshsig.sign(PAYLOAD, tmp_path / "id")


def test_fixture_fails_without_binary(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name, path=None: None)
    with pytest.raises(pytest.fail.Exception):
        request.getfixturevalue("ssh_keygen")


def test_nul_in_arguments_never_raises(signed: tuple[Path, bytes]) -> None:
    signers, signature = signed
    assert sshsig.verify(PAYLOAD, signature, signers, "alice" + chr(0) + "@operator") is False
    assert (
        sshsig.verify(PAYLOAD, signature, signers, "alice@operator", "ns" + chr(0) + "x") is False
    )
    assert sshsig.verify(PAYLOAD, signature, Path("a" + chr(0) + "b"), "alice@operator") is False
    assert sshsig.find_principals(signature, Path("a" + chr(0) + "b")) == ()
    with pytest.raises(sshsig.SshKeygenFailed):
        sshsig.sign(PAYLOAD, Path("a" + chr(0) + "b"))


def test_lone_surrogate_never_raises(signed: tuple[Path, bytes]) -> None:
    signers, signature = signed
    bad = "alice" + chr(0xDC80) + "@operator"
    assert sshsig.verify(PAYLOAD, signature, signers, bad) is False


def test_oversized_signature_rejected(signed: tuple[Path, bytes]) -> None:
    signers, signature = signed
    big = signature + b"x" * sshsig.MAX_SIGNATURE_BYTES
    assert sshsig.verify(PAYLOAD, big, signers, "alice@operator") is False
    assert sshsig.find_principals(big, signers) == ()


def test_windows_refuses_non_exe(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(sshsig, "_IS_WINDOWS", True)
    monkeypatch.setenv("PATH", str(tmp_path))
    cmd = str(tmp_path / "ssh-keygen.CMD")
    monkeypatch.setattr(shutil, "which", lambda _name, path=None: cmd)
    assert sshsig._binary() is None
    sshsig._binary.cache_clear()
    exe = str(tmp_path / "ssh-keygen.EXE")
    monkeypatch.setattr(shutil, "which", lambda _name, path=None: exe)
    assert sshsig._binary() == exe


@pytest.mark.parametrize(
    "found", ["ssh-keygen", "./ssh-keygen", r".\ssh-keygen.EXE", "bin/ssh-keygen"]
)
def test_a_relative_result_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, found: str
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(shutil, "which", lambda _name, path=None: found)
    assert sshsig._binary() is None


def test_only_absolute_path_entries_are_searched(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    searched: list[str | None] = []

    def which(_name: str, path: str | None = None) -> str | None:
        searched.append(path)
        return None

    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", "bin", str(tmp_path)]))
    monkeypatch.setattr(shutil, "which", which)
    assert sshsig._binary() is None
    assert searched == [str(tmp_path)]


def test_an_empty_path_finds_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", "")
    assert sshsig._binary() is None
    sshsig._binary.cache_clear()
    monkeypatch.delenv("PATH")
    assert sshsig._binary() is None


@pytest.mark.skipif(
    os.name != "nt", reason="the current directory is searched first only on Windows"
)
def test_a_binary_planted_in_the_current_directory_is_not_used(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    planted = tmp_path / "ssh-keygen.exe"
    planted.write_bytes(b"MZ planted")
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    monkeypatch.chdir(tmp_path)
    found = sshsig._binary()
    assert found is None or not Path(found).resolve().is_relative_to(tmp_path.resolve())
    assert found is None or os.path.isabs(found)


def test_fdopen_failure_closes_descriptor(
    signed: tuple[Path, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    signers, signature = signed
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(scratch))
    closed: list[int] = []
    real_close = os.close

    def spy_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    def boom(*_: Any, **__: Any) -> Any:
        raise OSError("no fdopen")

    monkeypatch.setattr(os, "fdopen", boom)
    monkeypatch.setattr(os, "close", spy_close)
    assert sshsig.verify(PAYLOAD, signature, signers, "alice@operator") is False
    assert len(closed) == 1
    assert list(scratch.iterdir()) == []


def _count_spawns(monkeypatch: pytest.MonkeyPatch) -> list[object]:
    spawned: list[object] = []
    real = subprocess.Popen

    def spy(*args: Any, **kwargs: Any) -> Any:
        spawned.append(args)
        return real(*args, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", spy)
    return spawned


def test_oversized_payload_never_reaches_ssh_keygen(
    signed: tuple[Path, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    signers, signature = signed
    spawned = _count_spawns(monkeypatch)
    big = b"x" * (sshsig.MAX_PAYLOAD_BYTES + 1)
    assert sshsig.verify(big, signature, signers, "alice@operator") is False
    with pytest.raises(sshsig.SshKeygenFailed):
        sshsig.sign(big, tmp_path / "id")
    assert spawned == []


def test_payload_at_the_cap_is_still_passed_on(
    signed: tuple[Path, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    signers, signature = signed
    spawned = _count_spawns(monkeypatch)
    edge = b"x" * sshsig.MAX_PAYLOAD_BYTES
    assert sshsig.verify(edge, signature, signers, "alice@operator") is False
    assert len(spawned) == 1
    with pytest.raises(sshsig.SshKeygenFailed):  # no such key: it ran and failed
        sshsig.sign(edge, tmp_path / "no-such-key")
    assert len(spawned) == 2
