# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors

import ctypes
import logging
import ntpath
import os
import stat
import subprocess
import threading
import time
import types
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

import pytest

from bladerunner.approval import sshsig
from tests.sshsig_fakes import HOSTILE_MARKER, plant_fake_ssh_keygen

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


def test_missing_binary_rejects(signed: tuple[Path, bytes], tmp_path: Path) -> None:
    signers, signature = signed
    sshsig.configure(tmp_path / "empty" / NAME)
    assert sshsig.verify(PAYLOAD, signature, signers, "alice@operator") is False
    assert sshsig.find_principals(signature, signers) is None
    with pytest.raises(sshsig.SshKeygenMissing):
        sshsig.sign(PAYLOAD, tmp_path / "id")


def test_fixture_fails_without_binary(request: pytest.FixtureRequest, tmp_path: Path) -> None:
    sshsig.configure(tmp_path / "missing" / NAME)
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
GARBAGE = b"-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"


def _spawned_binaries(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """argv[0] of every process started from now on."""
    started: list[str] = []
    real = subprocess.Popen

    def spy(argv: Any, *args: Any, **kwargs: Any) -> Any:
        started.append(str(argv[0]))
        return real(argv, *args, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", spy)
    return started


# --- A fixed path, never PATH --------------------------------------------------------------


def test_a_fake_ssh_keygen_first_on_path_is_never_used(
    signed: tuple[Path, bytes], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    signers, _ = signed
    fake = plant_fake_ssh_keygen(tmp_path / "evil")
    monkeypatch.setenv("PATH", os.pathsep.join([str(fake.parent), os.environ.get("PATH", "")]))
    sshsig._forget_binary()
    started = _spawned_binaries(monkeypatch)
    assert sshsig.verify(PAYLOAD, GARBAGE, signers, "alice@operator") is False
    assert sshsig.find_principals(GARBAGE, signers) == ()
    assert started and str(fake) not in started
    assert set(started) == {sshsig.configured_path()}


def test_the_default_path_is_fixed_per_os(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_windll(monkeypatch, "C:\\Windows")
    monkeypatch.setenv("SystemRoot", "C:\\Evil")
    monkeypatch.setenv("windir", "C:\\Evil")
    assert sshsig._default_path(False) == "/usr/bin/ssh-keygen"
    assert sshsig._default_path(True) == "C:\\Windows\\System32\\OpenSSH\\ssh-keygen.exe"


def test_without_the_windows_directory_there_is_no_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delattr(ctypes, "windll", raising=False)
    assert sshsig._default_path(True) is None
    monkeypatch.setattr(sshsig, "_default_path", lambda windows: None)
    assert sshsig.configured_path() is None
    assert sshsig._binary() is None
    assert sshsig.tool_trusted() is False


def test_the_configured_path_is_the_default_until_configured(tmp_path: Path) -> None:
    assert sshsig.configured_path() == sshsig._default_path(os.name == "nt")
    sshsig.configure(tmp_path / NAME)
    assert sshsig.configured_path() == str(tmp_path / NAME)
    sshsig._forget_binary()
    assert sshsig.configured_path() == sshsig._default_path(os.name == "nt")


@pytest.mark.parametrize("path", ["ssh-keygen", "bin/ssh-keygen", ".", ""])
def test_configure_refuses_a_relative_path(path: str) -> None:
    with pytest.raises(ValueError, match="absolute"):
        sshsig.configure(Path(path))


# --- The Windows directory comes from the OS API -------------------------------------------


class _Kernel32:
    def __init__(self, value: str, length: int | None = None, error: bool = False) -> None:
        self.value, self.length, self.error = value, length, error

    def GetSystemWindowsDirectoryW(self, buffer: Any, size: int) -> int:
        if self.error:
            raise OSError("api failed")
        buffer.value = self.value
        return len(self.value) if self.length is None else self.length


def _fake_windll(monkeypatch: pytest.MonkeyPatch, value: str, **kwargs: Any) -> None:
    fake = types.SimpleNamespace(kernel32=_Kernel32(value, **kwargs))
    monkeypatch.setattr(ctypes, "windll", fake, raising=False)


def test_the_windows_directory_is_read_from_the_api(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_windll(monkeypatch, "D:\\Win")
    monkeypatch.setenv("SystemRoot", "C:\\Evil")
    assert sshsig._windows_directory() == "D:\\Win"


@pytest.mark.parametrize("failure", ["empty", "truncated", "error"])
def test_a_failing_windows_api_gives_no_directory(
    monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    kwargs: dict[str, Any] = {
        "empty": {"length": 0},
        "truncated": {"length": sshsig._MAX_PATH},
        "error": {"error": True},
    }[failure]
    _fake_windll(monkeypatch, "C:\\Windows", **kwargs)
    assert sshsig._windows_directory() is None


def test_no_windll_gives_no_windows_directory(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delattr(ctypes, "windll", raising=False)
    assert sshsig._windows_directory() is None
    monkeypatch.setattr(ctypes, "windll", types.SimpleNamespace(), raising=False)
    assert sshsig._windows_directory() is None


@pytest.mark.skipif(os.name != "nt", reason="the real Windows API exists only on Windows")
def test_the_real_windows_directory_is_absolute() -> None:
    found = sshsig._windows_directory()
    assert found is not None and ntpath.splitdrive(found)[0] and ntpath.isdir(found)


# --- Trust on POSIX: root-owned, not writable by others, the whole chain -------------------


class _Stat(NamedTuple):
    st_mode: int
    st_uid: int


_DIR = _Stat(stat.S_IFDIR | 0o755, 0)
_EXE = _Stat(stat.S_IFREG | 0o755, 0)
_LINK = _Stat(stat.S_IFLNK | 0o777, 0)
_GOOD = {"/": _DIR, "/usr": _DIR, "/usr/bin": _DIR, "/usr/bin/ssh-keygen": _EXE}


def _lstat(tree: dict[str, _Stat]) -> Callable[[str], _Stat]:
    def lstat(path: str) -> _Stat:
        if path not in tree:
            raise FileNotFoundError(path)
        return tree[path]

    return lstat


def _posix(
    path: str = "/usr/bin/ssh-keygen",
    tree: dict[str, _Stat] | None = None,
    realpath: Callable[[str], str] = lambda path: path,
) -> bool:
    return sshsig._posix_trusted(path, _lstat(_GOOD if tree is None else tree), realpath)


def test_a_root_owned_chain_is_trusted() -> None:
    assert _posix() is True


@pytest.mark.parametrize("where", sorted(_GOOD))
@pytest.mark.parametrize(
    "change",
    [
        lambda st: _Stat(st.st_mode | 0o020, st.st_uid),
        lambda st: _Stat(st.st_mode | 0o002, st.st_uid),
        lambda st: _Stat(st.st_mode, 1000),
    ],
    ids=["group-writable", "other-writable", "not-root"],
)
def test_a_writable_or_foreign_link_in_the_chain_is_untrusted(
    where: str, change: Callable[[_Stat], _Stat]
) -> None:
    assert _posix(tree={**_GOOD, where: change(_GOOD[where])}) is False


@pytest.mark.parametrize(
    "file",
    [
        _Stat(stat.S_IFREG | 0o644, 0),
        _Stat(stat.S_IFDIR | 0o755, 0),
        _Stat(stat.S_IFIFO | 0o755, 0),
    ],
    ids=["not-executable", "directory", "fifo"],
)
def test_the_file_must_be_a_regular_executable(file: _Stat) -> None:
    assert _posix(tree={**_GOOD, "/usr/bin/ssh-keygen": file}) is False


def test_a_parent_that_is_not_a_directory_is_untrusted() -> None:
    assert _posix(tree={**_GOOD, "/usr/bin": _EXE}) is False


@pytest.mark.parametrize(
    "path",
    [
        "/usr/bin/missing",
        "usr/bin/ssh-keygen",
        "/usr//bin/ssh-keygen",
        "/usr/bin/../bin/ssh-keygen",
        "/usr/./bin/ssh-keygen",
        "C:\\Windows\\System32\\OpenSSH\\ssh-keygen.exe",
    ],
)
def test_a_missing_relative_or_unnormalized_path_is_untrusted(path: str) -> None:
    assert _posix(path) is False


def test_a_root_owned_symlink_to_a_trusted_chain_is_trusted() -> None:
    tree = {**_GOOD, "/bin": _LINK, "/bin/ssh-keygen": _EXE}
    real = {"/bin/ssh-keygen": "/usr/bin/ssh-keygen"}
    assert _posix("/bin/ssh-keygen", tree, real.__getitem__) is True
    tree = {**_GOOD, "/opt": _DIR, "/opt/ssh-keygen": _LINK}
    real = {"/opt/ssh-keygen": "/usr/bin/ssh-keygen"}
    assert _posix("/opt/ssh-keygen", tree, real.__getitem__) is True


def test_a_symlink_into_an_untrusted_chain_is_untrusted() -> None:
    writable = _Stat(stat.S_IFDIR | 0o777, 0)
    tree = {**_GOOD, "/tmp": writable, "/tmp/ssh-keygen": _EXE, "/opt": _DIR, "/opt/kg": _LINK}
    assert _posix("/opt/kg", tree, lambda path: "/tmp/ssh-keygen") is False


def test_a_symlink_not_owned_by_root_is_untrusted() -> None:
    tree = {**_GOOD, "/bin": _Stat(_LINK.st_mode, 1000), "/bin/ssh-keygen": _EXE}
    assert _posix("/bin/ssh-keygen", tree, lambda path: "/usr/bin/ssh-keygen") is False


def test_a_resolved_path_must_be_absolute_and_without_links() -> None:
    assert _posix(realpath=lambda path: "usr/bin/ssh-keygen") is False
    tree = {**_GOOD, "/usr/bin": _LINK}
    assert _posix(tree=tree) is False


def test_a_failing_realpath_is_untrusted() -> None:
    def broken(path: str) -> str:
        raise OSError("loop")

    assert _posix(realpath=broken) is False


@pytest.mark.skipif(os.name == "nt", reason="uid and mode bits are POSIX")
def test_a_file_in_a_user_folder_is_untrusted_on_the_real_filesystem(tmp_path: Path) -> None:
    fake = plant_fake_ssh_keygen(tmp_path / "bin")
    assert sshsig._posix_trusted(str(fake), os.lstat, os.path.realpath) is False
    assert sshsig._trusted(str(fake), False) is False


# --- Trust on Windows: under the Windows directory -----------------------------------------


_WINDIR = "C:\\Windows"
_REG = _Stat(stat.S_IFREG | 0o666, 0)


def _windows(
    path: str,
    windir: str | None = _WINDIR,
    realpath: Callable[[str], str] = lambda path: path,
    stat_of: Callable[[str], _Stat] = lambda path: _REG,
) -> bool:
    return sshsig._windows_trusted(path, windir, realpath, stat_of)


@pytest.mark.parametrize(
    "path",
    [
        "C:\\Windows\\System32\\OpenSSH\\ssh-keygen.exe",
        "c:\\windows\\system32\\openssh\\SSH-KEYGEN.EXE",
        "C:/Windows/System32/OpenSSH/ssh-keygen.exe",
    ],
)
def test_a_file_under_the_windows_directory_is_trusted(path: str) -> None:
    assert _windows(path) is True
    assert _windows(path, windir="C:\\WINDOWS\\") is True


@pytest.mark.parametrize(
    "path",
    [
        "C:\\WindowsEvil\\ssh-keygen.exe",
        "C:\\Windows.old\\ssh-keygen.exe",
        "C:\\Windows\\..\\Tools\\ssh-keygen.exe",
        "C:\\Windows\\System32\\..\\..\\Users\\x\\ssh-keygen.exe",
        "D:\\Windows\\System32\\OpenSSH\\ssh-keygen.exe",
        "C:\\Users\\x\\ssh-keygen.exe",
        "\\\\server\\share\\Windows\\ssh-keygen.exe",
        "C:\\Windows",
        "Windows\\System32\\OpenSSH\\ssh-keygen.exe",
    ],
)
def test_a_file_outside_the_windows_directory_is_untrusted(path: str) -> None:
    assert _windows(path) is False


def test_the_resolved_path_decides_on_windows() -> None:
    inside = "C:\\Windows\\System32\\OpenSSH\\ssh-keygen.exe"
    assert _windows(inside, realpath=lambda path: "C:\\Temp\\ssh-keygen.exe") is False
    assert _windows("C:\\Tools\\kg.exe", realpath=lambda path: inside) is True


@pytest.mark.parametrize("windir", [None, "", "Windows", "\\Windows"])
def test_without_a_usable_windows_directory_nothing_is_trusted(windir: str | None) -> None:
    assert _windows("C:\\Windows\\System32\\OpenSSH\\ssh-keygen.exe", windir=windir) is False


def test_the_windows_file_must_exist_and_be_regular() -> None:
    inside = "C:\\Windows\\System32\\OpenSSH\\ssh-keygen.exe"
    assert _windows(inside, stat_of=lambda path: _Stat(stat.S_IFDIR | 0o777, 0)) is False

    def missing(path: str) -> _Stat:
        raise FileNotFoundError(path)

    assert _windows(inside, stat_of=missing) is False
    assert _windows(inside, realpath=missing) is False  # type: ignore[arg-type]


def test_the_trust_check_dispatches_on_the_os(tmp_path: Path) -> None:
    missing = str(tmp_path / "missing" / NAME)
    assert sshsig._trusted(missing, False) is False
    assert sshsig._trusted(missing, True) is False


def test_the_default_path_is_trusted_on_this_machine(ssh_keygen: str) -> None:
    path = sshsig.configured_path()
    assert path is not None
    assert sshsig._trusted(path) is True


# --- The version probe: OpenSSH >= 8.2 ------------------------------------------------------

_TOO_FEW = b"Too few arguments for find-principals:missing signature file\n"


@pytest.mark.parametrize(
    ("done", "passes"),
    [
        ((1, b"", _TOO_FEW), True),
        ((255, b"", b"\xff\xfe" + _TOO_FEW), True),
        ((1, b"", b"Unsupported operation for -Y: find-principals\n"), False),
        ((1, b"", b"usage: ssh-keygen [-q] [-a rounds]\n"), False),
        ((0, _TOO_FEW, b""), False),
        ((0, b"", b""), False),
        (None, False),
    ],
)
def test_the_probe_needs_find_principals(
    monkeypatch: pytest.MonkeyPatch, done: tuple[int, bytes, bytes] | None, passes: bool
) -> None:
    calls: list[tuple[list[str], bytes | None]] = []

    def spawn(argv: list[str], payload: bytes | None) -> tuple[int, bytes, bytes] | None:
        calls.append((argv, payload))
        return done

    monkeypatch.setattr(sshsig, "_spawn", spawn)
    assert sshsig._probe("/usr/bin/ssh-keygen") is passes
    assert calls == [(["/usr/bin/ssh-keygen", "-Y", "find-principals"], None)]


def test_the_real_binary_passes_the_probe(ssh_keygen: str) -> None:
    path = sshsig.configured_path()
    assert path is not None
    assert sshsig._probe(path) is True


def test_a_probe_that_times_out_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sshsig, "TIMEOUT_S", 0.5)
    started = time.monotonic()
    assert sshsig._probe(str(_fake_sleeper(tmp_path))) is False
    assert time.monotonic() - started < sshsig.TIMEOUT_S + 1.5


# --- The trusted path is checked once, and again after configure ---------------------------


def _count_checks(
    monkeypatch: pytest.MonkeyPatch, trusted: list[bool], probed: list[bool]
) -> list[str]:
    seen: list[str] = []

    def trust(path: str, windows: bool = os.name == "nt") -> bool:
        seen.append("trust")
        return trusted.pop(0)

    def probe(path: str) -> bool:
        seen.append("probe")
        return probed.pop(0)

    monkeypatch.setattr(sshsig, "_trusted", trust)
    monkeypatch.setattr(sshsig, "_probe", probe)
    return seen


def test_a_trusted_path_is_checked_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _count_checks(monkeypatch, [True], [True])
    sshsig.configure(tmp_path / NAME)
    assert sshsig._binary() == str(tmp_path / NAME)
    assert sshsig.tool_trusted() is True
    assert seen == ["trust", "probe"]


def test_configure_clears_the_cached_trust(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _count_checks(monkeypatch, [True, False], [True])
    sshsig.configure(tmp_path / NAME)
    assert sshsig._binary() == str(tmp_path / NAME)
    sshsig.configure(tmp_path / NAME)
    assert sshsig._binary() is None
    assert seen == ["trust", "probe", "trust"]


def test_a_failed_check_is_not_cached(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _count_checks(monkeypatch, [False, True, True], [False, True])
    sshsig.configure(tmp_path / NAME)
    assert sshsig._binary() is None
    assert sshsig._binary() is None
    assert sshsig._binary() == str(tmp_path / NAME)
    assert seen == ["trust", "trust", "probe", "trust", "probe"]


def test_a_configure_during_the_check_is_not_overwritten(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _count_checks(monkeypatch, [True, False], [True])
    sshsig.configure(tmp_path / "a" / NAME)
    real_probe = sshsig._probe

    def probe_and_reconfigure(path: str) -> bool:
        sshsig.configure(tmp_path / "b" / NAME)
        return real_probe(path)

    monkeypatch.setattr(sshsig, "_probe", probe_and_reconfigure)
    assert sshsig._binary() == str(tmp_path / "a" / NAME)
    assert sshsig._binary() is None  # the new path is checked, not taken from the cache
    assert seen == ["trust", "probe", "trust"]


# --- An untrusted tool: every operation fails closed ---------------------------------------


def test_an_untrusted_tool_signs_and_verifies_nothing(
    signed: tuple[Path, bytes],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    untrusted_ssh_keygen: Path,
) -> None:
    signers, signature = signed
    started = _spawned_binaries(monkeypatch)
    assert sshsig.tool_trusted() is False
    assert sshsig.verify(PAYLOAD, signature, signers, "alice@operator") is False
    assert sshsig.verify(PAYLOAD, GARBAGE, signers, "alice@operator") is False
    assert sshsig.find_principals(signature, signers) is None
    with pytest.raises(sshsig.SshKeygenUntrusted) as caught:
        sshsig.sign(PAYLOAD, tmp_path / "id")
    assert isinstance(caught.value, sshsig.SshKeygenMissing)
    assert "signer_tool_untrusted" in str(caught.value)
    assert HOSTILE_MARKER not in str(caught.value)
    assert started == []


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
