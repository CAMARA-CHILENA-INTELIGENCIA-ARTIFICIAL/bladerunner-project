# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The single-use nonce store: one file per consumed nonce, created exclusively."""

from __future__ import annotations

import hashlib
import multiprocessing
import os
import re
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, NamedTuple

import pytest

from bladerunner.approval import nonces as nonces_module
from bladerunner.approval.nonces import NONCE, NonceStore
from bladerunner.hunt.proposals import NonceConsumer
from bladerunner.hunt.session import SESSION_ID

SESSION_A = "hs-0123456789abcdef"
SESSION_B = "hs-fedcba9876543210"
NONCE_1 = "a" * 32
NONCE_2 = "b" * 32


def _consume_in_process(root: str, barrier: object, results: object) -> None:
    store = NonceStore(Path(root))
    barrier.wait(timeout=120)  # type: ignore[attr-defined]
    results.put(store.consume(SESSION_A, NONCE_1))  # type: ignore[attr-defined]


def test_first_consumption_is_true_and_second_is_false(tmp_path: Path) -> None:
    store = NonceStore(tmp_path)
    assert store.consume(SESSION_A, NONCE_1) is True
    assert store.consume(SESSION_A, NONCE_1) is False
    assert store.consume(SESSION_A, NONCE_2) is True


def test_store_satisfies_the_consumer_protocol(tmp_path: Path) -> None:
    consumer: NonceConsumer = NonceStore(tmp_path)
    assert consumer.consume(SESSION_A, NONCE_1) is True


def test_same_nonce_text_in_two_sessions_is_consumed_by_each(tmp_path: Path) -> None:
    store = NonceStore(tmp_path)
    assert store.consume(SESSION_A, NONCE_1) is True
    assert store.consume(SESSION_B, NONCE_1) is True
    assert store.consume(SESSION_A, NONCE_1) is False
    assert store.consume(SESSION_B, NONCE_1) is False


@pytest.mark.parametrize(
    ("session_id", "nonce"),
    [
        (SESSION_A, "A" * 32),
        (SESSION_A, "a" * 31),
        (SESSION_A, "a" * 33),
        (SESSION_A, "a" * 32 + "\n"),
        (SESSION_A, ""),
        (SESSION_A, "../" + "a" * 29),
        ("hs-" + "a" * 15, NONCE_1),
        ("../hs-0123456789abcdef", NONCE_1),
        ("hs-0123456789abcdef\n", NONCE_1),
        ("hs-0123456789abcde\x00", NONCE_1),
        ("", NONCE_1),
    ],
)
def test_invalid_format_raises_before_touching_the_disk(
    tmp_path: Path, session_id: str, nonce: str
) -> None:
    store = NonceStore(tmp_path)
    with pytest.raises(ValueError):
        store.consume(session_id, nonce)
    assert list(tmp_path.iterdir()) == []


def test_file_is_named_by_the_hash_and_survives_reopening(tmp_path: Path) -> None:
    assert NonceStore(tmp_path).consume(SESSION_A, NONCE_1) is True
    name = hashlib.sha256(f"{SESSION_A}:{NONCE_1}".encode()).hexdigest()
    path = tmp_path / ".approval-nonces" / name
    assert path.is_file()
    assert NonceStore(tmp_path).consume(SESSION_A, NONCE_1) is False
    assert [p.name for p in (tmp_path / ".approval-nonces").iterdir()] == [name]


def test_missing_root_propagates_instead_of_consuming(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        NonceStore(tmp_path / "absent").consume(SESSION_A, NONCE_1)


def test_other_disk_errors_propagate_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object, **kwargs: object) -> int:
        raise PermissionError("denied")

    monkeypatch.setattr(nonces_module.os, "open", broken)
    with pytest.raises(PermissionError):
        NonceStore(tmp_path).consume(SESSION_A, NONCE_1)


def test_sixteen_threads_consume_exactly_once(tmp_path: Path) -> None:
    store = NonceStore(tmp_path)
    barrier = threading.Barrier(16)
    results: list[bool] = []
    lock = threading.Lock()

    def work() -> None:
        barrier.wait(timeout=10)
        got = store.consume(SESSION_A, NONCE_1)
        with lock:
            results.append(got)

    threads = [threading.Thread(target=work) for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == [False] * 15 + [True]


def test_four_processes_consume_exactly_once(tmp_path: Path) -> None:
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(4)
    results = ctx.Queue()
    procs = [
        ctx.Process(target=_consume_in_process, args=(str(tmp_path), barrier, results))
        for _ in range(4)
    ]
    for proc in procs:
        proc.start()
    got = [results.get(timeout=60) for _ in procs]
    for proc in procs:
        proc.join(timeout=60)
        assert proc.exitcode == 0
    assert sorted(got) == [False, False, False, True]


def test_directory_fsync_is_skipped_without_o_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(nonces_module, "_FSYNC_DIR", False)
    assert NonceStore(tmp_path).consume(SESSION_A, NONCE_1) is True


def test_directories_are_fsynced_where_supported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    synced: list[int] = []
    real_fsync = os.fsync
    monkeypatch.setattr(nonces_module.os, "fsync", lambda fd: (synced.append(fd), real_fsync(fd)))
    monkeypatch.setattr(nonces_module.os, "O_DIRECTORY", 0, raising=False)
    opened_dirs: list[str] = []
    real_open = os.open

    def spy(path: object, flags: int, *args: int) -> int:
        if Path(str(path)).is_dir():  # a directory cannot be opened on Windows: use a file
            opened_dirs.append(Path(str(path)).name)
            return real_open(
                tmp_path / "dummy", os.O_CREAT | os.O_RDWR | getattr(os, "O_BINARY", 0)
            )
        return real_open(path, flags, *args)  # type: ignore[arg-type]

    monkeypatch.setattr(nonces_module.os, "open", spy)
    monkeypatch.setattr(nonces_module, "_FSYNC_DIR", True)
    monkeypatch.setattr(nonces_module, "_DIR_FD", False)  # the path of systems without dir_fd
    store = NonceStore(tmp_path)
    assert store.consume(SESSION_A, NONCE_1) is True
    # the file, the new directory's parent (it was just created) and the directory itself
    assert len(synced) == 3
    assert opened_dirs == [tmp_path.name, ".approval-nonces"]
    assert store.consume(SESSION_A, NONCE_2) is True
    assert len(synced) == 5  # the parent is not synced again: the directory already existed


def test_concurrent_mkdir_permission_error_is_tolerated_if_the_directory_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_mkdir = Path.mkdir

    def racing(self: Path, *args: object, **kwargs: object) -> None:
        real_mkdir(self, *args, **kwargs)  # type: ignore[arg-type]
        raise PermissionError("another thread is creating it")  # what Windows reports

    monkeypatch.setattr(Path, "mkdir", racing)
    assert NonceStore(tmp_path).consume(SESSION_A, NONCE_1) is True


def test_mkdir_permission_error_propagates_if_the_directory_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def denied(self: Path, *args: object, **kwargs: object) -> None:
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "mkdir", denied)
    with pytest.raises(PermissionError):
        NonceStore(tmp_path).consume(SESSION_A, NONCE_1)


def test_nonce_directory_that_is_a_symlink_is_refused(tmp_path: Path) -> None:
    root, elsewhere = tmp_path / "root", tmp_path / "elsewhere"
    root.mkdir()
    elsewhere.mkdir()
    try:
        os.symlink(elsewhere, root / ".approval-nonces", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("this account cannot create symlinks")
    with pytest.raises(OSError):
        NonceStore(root).consume(SESSION_A, NONCE_1)
    assert list(elsewhere.iterdir()) == []


def test_nonce_directory_that_is_a_dangling_symlink_is_refused(tmp_path: Path) -> None:
    try:
        os.symlink(tmp_path / "nowhere", tmp_path / ".approval-nonces", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("this account cannot create symlinks")
    with pytest.raises(OSError):
        NonceStore(tmp_path).consume(SESSION_A, NONCE_1)


@pytest.mark.skipif(os.name != "nt", reason="junctions exist only on Windows")
def test_nonce_directory_that_is_a_junction_is_refused(tmp_path: Path) -> None:
    root, elsewhere = tmp_path / "root", tmp_path / "elsewhere"
    root.mkdir()
    elsewhere.mkdir()
    made = subprocess.run(  # nosec B603 - fixed argv list without a shell, test only
        ["cmd", "/c", "mklink", "/J", str(root / ".approval-nonces"), str(elsewhere)],
        capture_output=True,
        check=False,
    )
    assert made.returncode == 0, made.stderr
    with pytest.raises(OSError):
        NonceStore(root).consume(SESSION_A, NONCE_1)
    assert list(elsewhere.iterdir()) == []


def test_nonce_path_that_is_a_file_is_refused(tmp_path: Path) -> None:
    (tmp_path / ".approval-nonces").write_bytes(b"x")
    with pytest.raises(OSError):
        NonceStore(tmp_path).consume(SESSION_A, NONCE_1)


HOSTILE = ["a", "0", "-", "hs-", "hs-0", "a" * 31]


@pytest.mark.parametrize("pattern", [NONCE, SESSION_ID])
def test_patterns_take_linear_time(pattern: re.Pattern[str]) -> None:
    for unit in HOSTILE:
        for _ in range(3):
            times = []
            for size in (10_000, 40_000):
                text = unit * (size // len(unit))
                began = time.perf_counter()
                pattern.fullmatch(text)
                times.append(time.perf_counter() - began)
            if times[1] < 0.05 or times[1] < 8 * times[0]:
                break
        else:
            pytest.fail(f"{unit!r} took {times} seconds")


_POSIX_DIR_FD = os.open in os.supports_dir_fd and hasattr(os, "O_DIRECTORY")


@pytest.mark.skipif(not _POSIX_DIR_FD, reason="dir_fd and O_DIRECTORY are POSIX only")
def test_a_directory_swapped_for_a_symlink_before_the_write_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, elsewhere = tmp_path / "root", tmp_path / "elsewhere"
    root.mkdir()
    elsewhere.mkdir()
    store = NonceStore(root)
    assert store.consume(SESSION_A, NONCE_1) is True
    real = NonceStore._ensure_dir

    def checked_then_swapped(self: NonceStore) -> None:
        real(self)  # the check passes on the real directory...
        os.rename(root / ".approval-nonces", root / "moved")  # ...which is then swapped
        os.symlink(elsewhere, root / ".approval-nonces", target_is_directory=True)

    monkeypatch.setattr(NonceStore, "_ensure_dir", checked_then_swapped)
    with pytest.raises(OSError):
        store.consume(SESSION_A, NONCE_2)
    assert list(elsewhere.iterdir()) == []


def test_fifty_threads_consume_exactly_once(tmp_path: Path) -> None:
    store = NonceStore(tmp_path)
    barrier = threading.Barrier(50)
    results: list[bool] = []
    lock = threading.Lock()

    def work() -> None:
        barrier.wait(timeout=30)
        got = store.consume(SESSION_A, NONCE_1)
        with lock:
            results.append(got)

    threads = [threading.Thread(target=work) for _ in range(50)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == [False] * 49 + [True]


def test_thirty_processes_consume_exactly_once(tmp_path: Path) -> None:
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(30)
    results = ctx.Queue()
    procs = [
        ctx.Process(target=_consume_in_process, args=(str(tmp_path), barrier, results))
        for _ in range(30)
    ]
    for proc in procs:
        proc.start()
    got = [results.get(timeout=120) for _ in procs]
    for proc in procs:
        proc.join(timeout=120)
        assert proc.exitcode == 0
    assert sorted(got) == [False] * 29 + [True]


class _Dir(NamedTuple):
    st_mode: int


def _simulated_dir_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: int = stat.S_IFDIR | 0o700
) -> list[int]:
    """The ``dir_fd`` path on any OS: the nonce directory "opens" as a stand-in descriptor that
    ``fstat`` reports with ``mode``, and files opened relative to it go into the real directory.
    Returns the closes of the stand-in."""
    stand_in = os.open(tmp_path / "stand-in", os.O_CREAT | os.O_RDWR | getattr(os, "O_BINARY", 0))
    real_open, real_fstat, real_close = os.open, os.fstat, os.close
    folder = tmp_path / ".approval-nonces"
    closed: list[int] = []

    def fake_open(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        if dir_fd is not None:
            assert dir_fd == stand_in
            return real_open(folder / path, flags, mode)
        if Path(path) == folder:
            assert flags == nonces_module._DIR_FLAGS
            return stand_in
        return real_open(path, flags, mode)

    monkeypatch.setattr(nonces_module, "_DIR_FD", True)
    monkeypatch.setattr(nonces_module.os, "open", fake_open)
    monkeypatch.setattr(
        nonces_module.os, "fstat", lambda fd: _Dir(mode) if fd == stand_in else real_fstat(fd)
    )
    monkeypatch.setattr(
        nonces_module.os,
        "close",
        lambda fd: (closed.extend([fd] if fd == stand_in else []), real_close(fd))[1],
    )
    return closed


def test_the_dir_fd_path_spends_a_nonce_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    closed = _simulated_dir_fd(tmp_path, monkeypatch)
    store = NonceStore(tmp_path)
    assert store.consume(SESSION_A, NONCE_1) is True
    # the stand-in is closed after each use; a real one would be reopened, so reopen it here
    monkeypatch.undo()
    closed = _simulated_dir_fd(tmp_path, monkeypatch)
    assert store.consume(SESSION_A, NONCE_1) is False
    assert len(closed) == 1
    monkeypatch.undo()
    name = hashlib.sha256(f"{SESSION_A}:{NONCE_1}".encode("ascii")).hexdigest()
    assert (tmp_path / ".approval-nonces" / name).read_bytes() == SESSION_A.encode("ascii")


def test_the_dir_fd_path_refuses_what_is_not_a_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    closed = _simulated_dir_fd(tmp_path, monkeypatch, stat.S_IFREG | 0o600)
    with pytest.raises(NotADirectoryError):
        NonceStore(tmp_path).consume(SESSION_A, NONCE_1)
    assert len(closed) == 1
    monkeypatch.undo()
    assert list((tmp_path / ".approval-nonces").iterdir()) == []
