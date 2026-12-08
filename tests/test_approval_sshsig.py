# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors

import logging
import ntpath
import os
import posixpath
import shutil
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from bladerunner.approval import sshsig

KeyFactory = Callable[[Path, str], Path]
PAYLOAD = b'{"v":1,"action":"isolate"}'


@pytest.fixture(autouse=True)
def _fresh_binary_cache(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    sshsig._forget_binary()
    monkeypatch.setattr(sshsig, "_warned_find_principals", False, raising=False)
    yield
    sshsig._forget_binary()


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
    assert sshsig.find_principals(signature, signers) is None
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
    assert sshsig.find_principals(signature, signers) is None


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
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    sshsig._forget_binary()
    assert sshsig.verify(PAYLOAD, signature, signers, "alice@operator") is False
    assert sshsig.find_principals(signature, signers) is None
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
    assert sshsig.find_principals(signature, Path("a" + chr(0) + "b")) is None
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
    assert sshsig.find_principals(big, signers) is None


NAME = "ssh-keygen.exe" if os.name == "nt" else "ssh-keygen"


def _plant(folder: Path, name: str = NAME) -> Path:
    """A file that looks like the binary. It is never run: only its path is looked at."""
    folder.mkdir(parents=True, exist_ok=True)
    planted = folder / name
    planted.write_bytes(b"MZ not a real binary")
    planted.chmod(0o755)
    return planted


def test_the_binary_is_taken_from_an_absolute_path_entry(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    found = _plant(tmp_path / "bin")
    monkeypatch.setenv("PATH", os.pathsep.join([str(tmp_path / "none"), str(tmp_path / "bin")]))
    assert sshsig._binary() == str(found)


@pytest.mark.parametrize("entry", ["", ".", "bin"])
def test_a_binary_planted_in_the_current_directory_is_never_chosen(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, entry: str
) -> None:
    cwd = tmp_path / "cwd"
    _plant(cwd)
    _plant(cwd / "bin")
    real = _plant(tmp_path / "real")
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    monkeypatch.chdir(cwd)
    monkeypatch.setenv("PATH", os.pathsep.join([entry, str(tmp_path / "real")]))
    assert sshsig._binary() == str(real)


def test_a_binary_planted_in_the_current_directory_does_not_stop_discovery(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cwd = tmp_path / "cwd"
    _plant(cwd, "ssh-keygen.exe")
    _plant(cwd, "ssh-keygen")
    real = _plant(tmp_path / "real")
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    monkeypatch.chdir(cwd)
    monkeypatch.setenv("PATH", str(tmp_path / "real"))
    assert sshsig._binary() == str(real)


def test_nothing_found_is_not_remembered(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    assert sshsig._binary() is None
    real = _plant(tmp_path / "real")
    monkeypatch.setenv("PATH", str(tmp_path / "real"))
    assert sshsig._binary() == str(real)


def test_a_found_binary_is_remembered(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    real = _plant(tmp_path / "real")
    monkeypatch.setenv("PATH", str(tmp_path / "real"))
    assert sshsig._binary() == str(real)
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    assert sshsig._binary() == str(real)


def test_only_the_exact_name_is_accepted(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """On Windows a ``.cmd`` or ``.bat`` would run through cmd.exe; no PATHEXT search is made."""
    folder = tmp_path / "bin"
    for name in ("ssh-keygen.cmd", "ssh-keygen.bat", "ssh-keygen.com", "ssh-keygen.ps1"):
        _plant(folder, name)
    if os.name == "nt":
        _plant(folder, "ssh-keygen")
    monkeypatch.setenv("PATH", str(folder))
    assert sshsig._binary() is None


def test_a_directory_with_the_name_is_not_the_binary(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "bin" / NAME).mkdir(parents=True)
    real = _plant(tmp_path / "real")
    monkeypatch.setenv("PATH", os.pathsep.join([str(tmp_path / "bin"), str(tmp_path / "real")]))
    assert sshsig._binary() == str(real)


def test_a_file_that_cannot_be_executed_is_skipped(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    first = _plant(tmp_path / "first")
    real = _plant(tmp_path / "real")
    monkeypatch.setattr(sshsig.os, "access", lambda path, mode: path != str(first))
    monkeypatch.setenv("PATH", os.pathsep.join([str(tmp_path / "first"), str(tmp_path / "real")]))
    assert sshsig._binary() == str(real)


def test_an_empty_path_finds_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", "")
    assert sshsig._binary() is None
    monkeypatch.delenv("PATH")
    assert sshsig._binary() is None


@pytest.mark.parametrize(
    ("entry", "searched"),
    [
        (r"C:\tools\bin", True),
        ("C:/tools/bin", True),
        (r"\\server\share\bin", True),
        (r"\tools\bin", False),
        ("/tools/bin", False),
        (r"C:tools\bin", False),
        (r"tools\bin", False),
        (".", False),
        ("", False),
    ],
)
def test_a_windows_entry_needs_a_drive_or_a_share(entry: str, searched: bool) -> None:
    assert sshsig._searchable(entry, ntpath) is searched


@pytest.mark.parametrize(
    ("entry", "searched"),
    [("/usr/bin", True), ("//usr/bin", True), ("usr/bin", False), (".", False), ("", False)],
)
def test_a_posix_entry_must_be_absolute(entry: str, searched: bool) -> None:
    assert sshsig._searchable(entry, posixpath) is searched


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


def test_find_principals_ran_and_found_nothing(
    tmp_path: Path, ed25519_key: KeyFactory, signed: tuple[Path, bytes]
) -> None:
    """A clean run that matches no key is an empty tuple, not a failure to run."""
    _, signature = signed
    other = _signers(tmp_path / "other-signers", ed25519_key(tmp_path, "other"))
    assert sshsig.find_principals(signature, other) == ()


@pytest.mark.parametrize("returncode", [-9, -1])
def test_find_principals_killed_did_not_run(
    signed: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch, returncode: int
) -> None:
    signers, signature = signed
    monkeypatch.setattr(sshsig, "_run", lambda args, payload: (returncode, b"alice@operator\n"))
    assert sshsig.find_principals(signature, signers) is None


def test_find_principals_that_could_not_run_is_none(
    signed: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch
) -> None:
    signers, signature = signed
    monkeypatch.setattr(sshsig, "_run", lambda args, payload: None)
    assert sshsig.find_principals(signature, signers) is None


def _find_principals_warnings(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [
        r
        for r in caplog.records
        if r.name == sshsig.__name__ and "find-principals" in r.getMessage()
    ]


def test_a_non_zero_find_principals_logs_a_fixed_warning(
    tmp_path: Path,
    ed25519_key: KeyFactory,
    signed: tuple[Path, bytes],
    caplog: pytest.LogCaptureFixture,
) -> None:
    _, signature = signed
    other = _signers(tmp_path / "other-signers", ed25519_key(tmp_path, "other"))
    with caplog.at_level(logging.WARNING, logger=sshsig.__name__):
        assert sshsig.find_principals(signature, other) == ()
    [record] = _find_principals_warnings(caplog)
    assert record.levelno == logging.WARNING
    message = record.getMessage()
    assert "OpenSSH >= 8.2" in message
    assert str(other) not in caplog.text and str(tmp_path) not in caplog.text
    assert "No principal matched" not in caplog.text
    assert record.exc_info is None


def test_the_find_principals_warning_shows_only_the_exit_code(
    signed: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    signers, signature = signed
    monkeypatch.setattr(sshsig, "_run", lambda args, payload: (3, b"hostile output"))
    with caplog.at_level(logging.WARNING, logger=sshsig.__name__):
        assert sshsig.find_principals(signature, signers) == ()
    [record] = _find_principals_warnings(caplog)
    assert "exited 3" in record.getMessage()
    assert "hostile" not in caplog.text and str(signers) not in caplog.text


def test_the_find_principals_warning_is_logged_once_per_process(
    signed: tuple[Path, bytes], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    signers, signature = signed
    monkeypatch.setattr(sshsig, "_run", lambda args, payload: (1, b""))
    with caplog.at_level(logging.WARNING, logger=sshsig.__name__):
        for _ in range(50):
            assert sshsig.find_principals(signature, signers) == ()
    assert len(_find_principals_warnings(caplog)) == 1


def test_a_clean_find_principals_logs_nothing(
    signed: tuple[Path, bytes], caplog: pytest.LogCaptureFixture
) -> None:
    signers, signature = signed
    with caplog.at_level(logging.WARNING, logger=sshsig.__name__):
        assert sshsig.find_principals(signature, signers) == ("alice@operator",)
    assert _find_principals_warnings(caplog) == []


def test_the_minimum_openssh_is_documented() -> None:
    doc = " ".join((sshsig.__doc__ or "").split())
    assert "requires OpenSSH >= 8.2 (-Y find-principals)" in doc


def test_the_find_principals_warning_is_logged_once_across_threads(
    caplog: pytest.LogCaptureFixture,
) -> None:
    barrier = threading.Barrier(8)

    def race() -> None:
        barrier.wait()
        sshsig._warn_find_principals(1)

    with caplog.at_level(logging.WARNING, logger=sshsig.__name__):
        threads = [threading.Thread(target=race) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    assert len(_find_principals_warnings(caplog)) == 1


def test_the_find_principals_warning_flag_is_guarded_by_a_lock() -> None:
    assert isinstance(sshsig._warn_lock, type(threading.Lock()))
