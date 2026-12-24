# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``bladerunner evidence``: export a session's evidence as a tar, unpack it safely, verify it.

The engine keeps the evidence in its container. ``cli.EXPORT_SCRIPT`` runs there
(``kubectl exec ... -c engine -- python -I -c <script> <root> <session>``) and writes the
session's folder to standard output as a plain tar: files and folders only, in a fixed order.
On a workstation ``bladerunner evidence verify`` reads that tar (or a folder) and prints INTACT or
TAMPERED against the manifest hash kept outside the evidence. An archive is the suspect's
reach too: anything but plain files and folders of one session, under its own name, is refused
and never written outside the folder it is unpacked into.
"""

from __future__ import annotations

import hashlib
import io
import os
import runpy
import stat
import subprocess  # nosec B404 - runs this interpreter with the export script, no shell
import sys
import tarfile
import tracemalloc
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from typer.testing import CliRunner

from bladerunner import cli
from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.evidence import EvidenceStore
from bladerunner.hunt.session import Mode, Scope, SessionInfo, Trigger
from tests.hunt_fakes import TEST_POLICY

runner = CliRunner()
ID = "hs-0123456789abcdef"
NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)


def _sealed(root: Path, events: int = 3) -> str:
    info = SessionInfo(
        session_id=ID,
        scope=Scope(namespace="agents", kind="Pod", name="arena-agent-0"),
        mode=Mode.OBSERVE,
        trigger=Trigger.OPERATOR,
        opened_by="ana",
        created_at=NOW,
        expires_at=NOW + timedelta(hours=1),
        policy_version=TEST_POLICY.version,
        policy_sha256=TEST_POLICY.sha256,
    )
    store = EvidenceStore(root, info, clock=ManualClock(NOW))
    for number in range(events):
        store.append("sensor", "log", {"n": number})
    return store.seal()


def _export(root: Path, session_id: str = ID) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(  # nosec B603 - this interpreter, the module's own script
        [sys.executable, "-I", "-c", cli.EXPORT_SCRIPT, str(root), session_id],
        capture_output=True,
        check=False,
        timeout=60,
    )


def _verify(path: Path, manifest: str) -> tuple[int, str]:
    result = runner.invoke(
        cli.app, ["evidence", "verify", str(path), "--manifest-sha256", manifest]
    )
    return result.exit_code, result.output


def test_evidence_verify_prints_intact_or_tampered(tmp_path: Path) -> None:
    root = tmp_path / "root"
    manifest = _sealed(root)
    code, output = _verify(root / ID, manifest)
    assert code == 0 and output.splitlines()[0] == "INTACT", output
    assert ID in output and manifest in output

    exported = _export(root)
    assert exported.returncode == 0, exported.stderr
    archive = tmp_path / "evidence.tar"
    archive.write_bytes(exported.stdout)
    code, output = _verify(archive, manifest)
    assert code == 0 and output.splitlines()[0] == "INTACT", output

    code, output = _verify(archive, "0" * 64)  # another seal: the manifest is not that one
    assert code == 1 and output.splitlines()[0] == "TAMPERED", output
    assert "expected hash" in output

    event = root / ID / "events" / "000002.json"
    event.write_bytes(event.read_bytes().replace(b'"n":1', b'"n":7'))
    code, output = _verify(root / ID, manifest)
    assert code == 1 and output.splitlines()[0] == "TAMPERED", output
    assert "000003.json" in output or "000002.json" in output


def test_the_export_is_the_same_bytes_every_time(tmp_path: Path) -> None:
    root = tmp_path / "root"
    _sealed(root)
    first, second = _export(root), _export(root)
    assert first.returncode == second.returncode == 0
    assert first.stdout == second.stdout
    with tarfile.open(fileobj=io.BytesIO(first.stdout), mode="r:") as tar:
        names = tar.getnames()
        assert names[0] == ID
        on_disk = {ID} | {
            f"{ID}/{p.relative_to(root / ID).as_posix()}" for p in (root / ID).rglob("*")
        }
        assert set(names) == on_disk and len(names) == len(on_disk)
        for member in tar.getmembers():
            assert member.isreg() or member.isdir()
            assert member.uid == member.gid == 0 and member.mtime == 0
    assert {n.split("/", 1)[0] for n in names} == {ID}


def test_the_export_refuses_a_session_name_that_is_not_one(tmp_path: Path) -> None:
    root = tmp_path / "root"
    _sealed(root)
    for bad in ("..", "", "hs-0123456789abcdef/events", "../root/" + ID):
        done = _export(root, bad)
        assert done.returncode != 0, bad
        assert done.stdout == b"", bad
    assert _export(root, "hs-ffffffffffffffff").returncode != 0  # no such session


def test_the_export_refuses_a_link_in_the_evidence(tmp_path: Path) -> None:
    root = tmp_path / "root"
    _sealed(root)
    link = root / ID / "events" / "000009.json"
    try:
        link.symlink_to(root / ID / "session.json")
    except OSError:
        pytest.skip("this system makes no symbolic link without a privilege")
    done = _export(root)
    assert done.returncode != 0
    assert b"000009.json" not in done.stdout


def _archive(*members: tuple[tarfile.TarInfo, bytes | None]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for info, data in members:
            tar.addfile(info, None if data is None else io.BytesIO(data))
    return buffer.getvalue()


def _file(name: str, data: bytes = b"{}") -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    return info, data


def _folder(name: str) -> tuple[tarfile.TarInfo, None]:
    info = tarfile.TarInfo(name)
    info.type = tarfile.DIRTYPE
    return info, None


def _special(name: str, kind: bytes, target: str = "") -> tuple[tarfile.TarInfo, None]:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.linkname = target
    return info, None


RELATIVE = "a name that is not a relative path"
PLAIN = "a name that is not a plain path"
KIND = "a member that is not a file or a folder"
ONE_SESSION = "not the folder of one session"
HOSTILE = {
    "parent": ([_folder(ID), _file(f"{ID}/../escaped.json")], PLAIN),
    "absolute": ([_folder(ID), _file("/tmp/escaped.json")], RELATIVE),
    "drive": ([_folder(ID), _file("C:/escaped.json")], RELATIVE),
    "drive_relative": ([_folder(ID), _file("C:escaped.json")], RELATIVE),
    "backslash": ([_folder(ID), _file(f"{ID}\\..\\escaped.json")], RELATIVE),
    "symlink": ([_folder(ID), _special(f"{ID}/events", tarfile.SYMTYPE, "/etc")], KIND),
    "hardlink": (
        [_folder(ID), _special(f"{ID}/session.json", tarfile.LNKTYPE, "/etc/passwd")],
        KIND,
    ),
    "device": ([_folder(ID), _special(f"{ID}/dev", tarfile.CHRTYPE)], KIND),
    "fifo": ([_folder(ID), _special(f"{ID}/fifo", tarfile.FIFOTYPE)], KIND),
    "two_sessions": ([_folder(ID), _folder("hs-fedcba9876543210")], ONE_SESSION),
    "not_a_session": ([_folder("evidence"), _file("evidence/session.json")], ONE_SESSION),
    "repeated": (
        [_folder(ID), _file(f"{ID}/session.json"), _file(f"{ID}/session.json")],
        "a member repeated",
    ),
    "dot": ([_folder(ID), _file(f"{ID}/./session.json")], PLAIN),
    "empty": ([], "empty"),
}


@pytest.mark.parametrize("case", sorted(HOSTILE))
def test_a_hostile_archive_is_refused_and_writes_nothing_outside(tmp_path: Path, case: str) -> None:
    archive = tmp_path / "in" / "evidence.tar"
    archive.parent.mkdir()
    members, reason = HOSTILE[case]
    archive.write_bytes(_archive(*members))
    code, output = _verify(archive, "0" * 64)
    assert code == 1 and output.splitlines()[0] == "TAMPERED", (case, output)
    assert f"archive: {reason}" in output, (case, output)
    assert not (tmp_path / "escaped.json").exists()
    assert sorted(p.name for p in tmp_path.rglob("*")) == ["evidence.tar", "in"]
    with pytest.raises(cli.EvidenceArchiveError):
        cli.unpack_evidence(archive, tmp_path / "out")
    assert not (tmp_path / "out" / "escaped.json").exists()


def test_an_archive_over_its_bounds_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    manifest = _sealed(root, events=5)
    archive = tmp_path / "evidence.tar"
    archive.write_bytes(_export(root).stdout)
    monkeypatch.setattr(cli, "MAX_ARCHIVE_MEMBERS", 4)
    code, output = _verify(archive, manifest)
    assert code == 1 and "archive" in output
    monkeypatch.setattr(cli, "MAX_ARCHIVE_MEMBERS", 10_000)
    monkeypatch.setattr(cli, "MAX_ARCHIVE_BYTES", 100)
    code, output = _verify(archive, manifest)
    assert code == 1 and "archive" in output


def test_unpack_writes_the_session_folder_and_refuses_an_existing_destination(
    tmp_path: Path,
) -> None:
    root = tmp_path / "root"
    manifest = _sealed(root)
    archive = tmp_path / "evidence.tar"
    archive.write_bytes(_export(root).stdout)
    result = runner.invoke(
        cli.app,
        ["evidence", "unpack", str(archive), str(tmp_path / "out"), "--manifest-sha256", manifest],
    )
    assert result.exit_code == 0, result.output
    folder = tmp_path / "out" / ID
    assert result.output.splitlines()[0] == "INTACT"
    assert result.output.splitlines()[-1] == str(folder)
    for path in (root / ID).rglob("*"):
        copy = folder / path.relative_to(root / ID)
        assert copy.is_dir() if path.is_dir() else copy.read_bytes() == path.read_bytes()
    assert _verify(folder, manifest)[0] == 0
    again = runner.invoke(
        cli.app,
        ["evidence", "unpack", str(archive), str(tmp_path / "out"), "--manifest-sha256", manifest],
    )
    assert again.exit_code != 0


def test_unpack_needs_the_manifest_hash_and_removes_what_does_not_verify(tmp_path: Path) -> None:
    root = tmp_path / "root"
    manifest = _sealed(root)
    archive = tmp_path / "evidence.tar"
    archive.write_bytes(_export(root).stdout)
    out = tmp_path / "out"
    without = runner.invoke(cli.app, ["evidence", "unpack", str(archive), str(out)])
    assert without.exit_code == 2 and not out.exists()  # a usage error: the hash is required
    other = runner.invoke(
        cli.app, ["evidence", "unpack", str(archive), str(out), "--manifest-sha256", "0" * 64]
    )
    assert other.exit_code == 1, other.output
    assert other.output.splitlines()[0] == "TAMPERED" and "expected hash" in other.output
    assert not out.exists()  # what was unpacked and did not verify is removed
    done = runner.invoke(
        cli.app, ["evidence", "unpack", str(archive), str(out), "--manifest-sha256", manifest]
    )
    assert done.exit_code == 0 and (out / ID / "manifest.json").is_file()


def test_verify_of_a_path_that_does_not_exist_is_a_usage_error(tmp_path: Path) -> None:
    code, output = _verify(tmp_path / "no-such.tar", "0" * 64)
    assert code == 2 and "TAMPERED" not in output and "INTACT" not in output
    missing = runner.invoke(
        cli.app,
        ["evidence", "unpack", str(tmp_path / "no-such.tar"), str(tmp_path / "out")]
        + ["--manifest-sha256", "0" * 64],
    )
    assert missing.exit_code == 2 and not (tmp_path / "out").exists()


def _with_extra(exported: bytes, *extra: tuple[tarfile.TarInfo, bytes | None]) -> bytes:
    """The exported archive with more members after its own, as a hostile copy would be."""
    buffer = io.BytesIO()
    with (
        tarfile.open(fileobj=io.BytesIO(exported), mode="r:") as source,
        tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar,
    ):
        for member in source.getmembers():
            tar.addfile(member, source.extractfile(member) if member.isreg() else None)
        for info, data in extra:
            tar.addfile(info, None if data is None else io.BytesIO(data))
    return buffer.getvalue()


# Names the export never writes. On Windows the first four are devices (a stem with trailing
# spaces is the device too; CONIN$ and CONOUT$ open the console): their content would vanish, or
# the open would raise, instead of showing an unexpected file.
UNKNOWN_NAMES = (
    "nul .txt",
    "con .txt",
    "CONIN$",
    "CONOUT$",
    "evil",
    "manifest.partial",
    "events/evil.json",
    "events/1.json",
    "cchia/other/x.json",
    "cchia/before/nul.json",
    "cchia/before/a b.json",
)


@pytest.mark.parametrize("name", UNKNOWN_NAMES)
def test_a_name_the_export_never_writes_is_tampered(tmp_path: Path, name: str) -> None:
    root = tmp_path / "root"
    manifest = _sealed(root)
    archive = tmp_path / "evidence.tar"
    archive.write_bytes(_with_extra(_export(root).stdout, _file(f"{ID}/{name}", b"x")))
    result = runner.invoke(
        cli.app, ["evidence", "verify", str(archive), "--manifest-sha256", manifest]
    )
    assert result.exit_code == 1, (name, result.output, result.exception)
    assert isinstance(result.exception, SystemExit)  # a verdict, never a trace
    assert result.output.splitlines()[0] == "TAMPERED", (name, result.output)
    assert "archive: a name the export never writes" in result.output
    with pytest.raises(cli.EvidenceArchiveError):
        cli.unpack_evidence(archive, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_a_cchia_file_the_session_holds_is_a_name_the_export_writes(tmp_path: Path) -> None:
    root = tmp_path / "root"
    _sealed(root)
    archive = tmp_path / "evidence.tar"
    before = root / ID / "cchia" / "before"
    (before / "evidence" / "CCHIA-K8S-001").mkdir(parents=True)
    (before / "evidence" / "CCHIA-K8S-001" / "e.json").write_bytes(b"{}")
    (before / "assessment.json").write_bytes(b"{}")
    archive.write_bytes(_export(root).stdout)  # as the export writes them, in its order
    folder = cli.unpack_evidence(archive, tmp_path / "out")
    assert (folder / "cchia" / "before" / "evidence" / "CCHIA-K8S-001" / "e.json").is_file()


@pytest.mark.parametrize(
    "tail",
    [
        b"x" * 4096,
        b"\0" * 512 * 30 + b"x",
        "second archive",
    ],
)
def test_bytes_after_the_end_of_the_archive_are_tampered(tmp_path: Path, tail: object) -> None:
    root = tmp_path / "root"
    manifest = _sealed(root)
    exported = _export(root).stdout
    if tail == "second archive":
        tail = _archive(_file(f"{ID}/evil", b"x"))
    assert isinstance(tail, bytes)
    archive = tmp_path / "evidence.tar"
    archive.write_bytes(exported + tail)
    code, output = _verify(archive, manifest)
    assert code == 1 and output.splitlines()[0] == "TAMPERED", output
    assert "archive: bytes after the end of the archive" in output


class _Sink:
    """Standard output for the export script run in this process: counts, or keeps, the bytes."""

    def __init__(self, keep: bool) -> None:
        self.size, self.kept = 0, bytearray() if keep else None

    def write(self, data: bytes) -> int:
        self.size += len(data)
        if self.kept is not None:
            self.kept += data
        return len(data)

    def flush(self) -> None:
        pass


def _export_here(
    monkeypatch: pytest.MonkeyPatch, root: Path, keep: bool = True
) -> tuple[object, _Sink]:
    sink = _Sink(keep)
    script = root.parent / "export_script.py"
    script.write_text(cli.EXPORT_SCRIPT, encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["-c", str(root), ID])
    monkeypatch.setattr(sys, "stdout", types.SimpleNamespace(buffer=sink))
    try:
        runpy.run_path(str(script), run_name="__main__")
    except SystemExit as stop:
        return stop.code, sink
    return 0, sink


def test_the_export_streams_each_file_and_never_holds_the_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    _sealed(root)
    big = root / ID / "cchia" / "after" / "big.bin"
    big.parent.mkdir(parents=True)
    size = 24 << 20
    with open(big, "wb") as handle:
        handle.truncate(size)
    tracemalloc.start()
    try:
        code, sink = _export_here(monkeypatch, root, keep=False)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert code == 0 and sink.size > size
    assert peak < 8 << 20, peak  # the export runs in the engine's container, by its memory


def _looks_regular(monkeypatch: pytest.MonkeyPatch, path: Path) -> None:
    """Make the first look at ``path`` see a regular file or a folder, as if it was swapped for
    what it is after the look (a race the export must lose safely)."""
    real = os.lstat

    def lstat(target: object, *args: object, **kwargs: object) -> os.stat_result:
        found = real(target, *args, **kwargs)  # type: ignore[arg-type]
        if os.fspath(target) == str(path):  # type: ignore[arg-type]
            kind = stat.S_IFDIR if path.is_dir() else stat.S_IFREG
            values = list(found)
            values[0] = kind | 0o644
            return os.stat_result(values)
        return found

    monkeypatch.setattr(os, "lstat", lstat)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFO on this system")
def test_the_export_refuses_a_fifo_swapped_in_after_its_look_and_never_hangs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    _sealed(root)
    fifo = root / ID / "events" / "000009.json"
    os.mkfifo(fifo)
    _looks_regular(monkeypatch, fifo)
    code, sink = _export_here(monkeypatch, root)  # a blocking open would hang here
    assert code not in (0, None) and sink.size == 0


@pytest.mark.skipif(not hasattr(os, "O_DIRECTORY"), reason="no O_DIRECTORY on this system")
def test_the_export_never_follows_a_folder_swapped_for_a_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    _sealed(root)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.json").write_bytes(b"engine")
    link = root / ID / "cchia"
    link.symlink_to(outside, target_is_directory=True)
    _looks_regular(monkeypatch, link)
    code, sink = _export_here(monkeypatch, root)
    assert code not in (0, None) and sink.size == 0
    assert sink.kept is not None and b"engine" not in sink.kept


def test_a_manifest_hash_that_is_not_one_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "root"
    _sealed(root)
    for bad in ("", "abc", "G" * 64, "0" * 63, hashlib.sha256(b"x").hexdigest().upper()):
        code, output = _verify(root / ID, bad)
        assert code != 0 and "INTACT" not in output, bad


def test_a_problem_from_the_evidence_is_shown_escaped(tmp_path: Path) -> None:
    root = tmp_path / "root"
    manifest = _sealed(root)
    (root / ID / "hostile\u202egnp.exe").write_bytes(b"x")  # a right-to-left override
    code, output = _verify(root / ID, manifest)
    assert code == 1 and output.splitlines()[0] == "TAMPERED"
    assert "\u202e" not in output and "hostile" in output


def _patched(data: bytes, name: str, start: int, value: bytes) -> bytes:
    """The archive with ``value`` written at ``start`` of the ustar header of ``name``, and the
    header's checksum made right again, as a hostile copy would do."""
    out = bytearray(data)
    for offset in range(0, len(out), tarfile.BLOCKSIZE):
        header = out[offset : offset + tarfile.BLOCKSIZE]
        if header[257:262] == b"ustar" and header[:100].rstrip(b"\0") in (
            name.encode(),
            name.encode() + b"/",
        ):
            break
    else:
        raise AssertionError(f"no header for {name}")
    out[offset + start : offset + start + len(value)] = value
    out[offset + 148 : offset + 156] = b" " * 8
    checksum = sum(out[offset : offset + tarfile.BLOCKSIZE])
    out[offset + 148 : offset + 156] = b"%06o\0 " % checksum
    return bytes(out)


def _base256(value: int) -> bytes:
    """A size field in base 256 (GNU), the form tar uses past the octal digits; negative too."""
    return bytes([0xFF if value < 0 else 0x80]) + (value % (1 << 88)).to_bytes(11, "big")


TYPE, SIZE = 156, 124
# The reviewer's cases (ld-a-attack: tar_attack.py and neg.py) on an exported session: each one
# keeps the content and the names the export writes, and changes only the member's type or size.
NOT_PLAIN_MEMBERS = {
    "contiguous": ("session.json", TYPE, tarfile.CONTTYPE),
    "old_regular": ("session.json", TYPE, tarfile.AREGTYPE),
    "negative_512": ("manifest.json", SIZE, _base256(-512)),
    "negative_1024": ("manifest.json", SIZE, _base256(-1024)),
    "negative_1536": ("manifest.json", SIZE, _base256(-1536)),
    "negative_4096": ("manifest.json", SIZE, _base256(-4096)),
    "negative_folder": ("", SIZE, _base256(-1024)),
    "base256_size": ("session.json", SIZE, None),  # its own size, in base 256
    "folder_with_size": ("events", SIZE, b"00000001000\0"),
    "garbage_size": ("events/000002.json", SIZE, b"zz0000000zz\0"),
}


@pytest.mark.parametrize("case", sorted(NOT_PLAIN_MEMBERS))
def test_only_plain_files_and_folders_with_a_plain_size_are_intact(
    tmp_path: Path, case: str
) -> None:
    root = tmp_path / "root"
    manifest = _sealed(root)
    exported = _export(root).stdout
    name, start, value = NOT_PLAIN_MEMBERS[case]
    member = f"{ID}/{name}" if name else ID
    if value is None:
        value = _base256((root / ID / name).stat().st_size)
    archive = tmp_path / "evidence.tar"
    archive.write_bytes(_patched(exported, member, start, value))
    result = runner.invoke(
        cli.app, ["evidence", "verify", str(archive), "--manifest-sha256", manifest]
    )
    assert result.exit_code == 1, (case, result.output, result.exception)
    assert isinstance(result.exception, SystemExit)  # a verdict, never a trace
    assert result.output.splitlines()[0] == "TAMPERED", (case, result.output)
    assert "archive: " in result.output
    with pytest.raises(cli.EvidenceArchiveError):
        cli.unpack_evidence(archive, tmp_path / "out")
    assert not (tmp_path / "out").exists()
    unpacked = runner.invoke(
        cli.app,
        ["evidence", "unpack", str(archive), str(tmp_path / "out"), "--manifest-sha256", manifest],
    )
    assert unpacked.exit_code == 1 and not (tmp_path / "out").exists()
    assert isinstance(unpacked.exception, SystemExit)


def test_the_patched_export_is_intact_when_nothing_changes(tmp_path: Path) -> None:
    # The helper itself: writing a header's own type and size back keeps the archive intact.
    root = tmp_path / "root"
    manifest = _sealed(root)
    exported = _export(root).stdout
    size = b"%011o\0" % (root / ID / "session.json").stat().st_size
    same = _patched(
        _patched(exported, f"{ID}/session.json", TYPE, tarfile.REGTYPE),
        f"{ID}/session.json",
        SIZE,
        size,
    )
    archive = tmp_path / "evidence.tar"
    archive.write_bytes(same)
    assert _verify(archive, manifest)[0] == 0


@pytest.mark.parametrize("size", ["-5", "abc", "0x10", " 7"])
def test_a_pax_size_that_is_not_a_plain_number_is_tampered(tmp_path: Path, size: str) -> None:
    root = tmp_path / "root"
    manifest = _sealed(root)
    buffer = io.BytesIO()
    with (
        tarfile.open(fileobj=io.BytesIO(_export(root).stdout), mode="r:") as source,
        tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar,
    ):
        for member in source.getmembers():
            if member.name.endswith("session.json"):
                member.pax_headers = {"size": size}
            tar.addfile(member, source.extractfile(member) if member.isreg() else None)
    archive = tmp_path / "evidence.tar"
    archive.write_bytes(buffer.getvalue())
    result = runner.invoke(
        cli.app, ["evidence", "verify", str(archive), "--manifest-sha256", manifest]
    )
    assert result.exit_code == 1, (size, result.output, result.exception)
    assert isinstance(result.exception, SystemExit)
    assert result.output.splitlines()[0] == "TAMPERED" and "archive: " in result.output


# The reviewer's second round (ld-a-r2: attack.py). N1: an extension header (pax ``x``, GNU ``L``
# or ``K``) that asks for more bytes than the export ever writes in one header. N2: an archive
# that reads as the same files but is not the bytes the export writes (another encoding of a
# name or a size, a global or unknown pax header, another format, a mode, bytes in fields the
# export leaves empty or in the padding of a file). Both are TAMPERED, never INTACT, never a trace.
BLOCK = tarfile.BLOCKSIZE
S = f"{ID}/session.json"


def _members(data: bytes) -> list[tuple[tarfile.TarInfo, bytes | None]]:
    found: list[tuple[tarfile.TarInfo, bytes | None]] = []
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
        for member in tar:
            source = tar.extractfile(member) if member.isreg() else None
            found.append((member, None if source is None else source.read()))
    return found


def _rebuilt(
    exported: bytes,
    pax: dict[str, str] | None = None,
    fmt: int = tarfile.PAX_FORMAT,
    global_pax: dict[str, str] | None = None,
) -> bytes:
    """The exported members written again by ``tarfile``, ``pax`` added to session.json."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=fmt, pax_headers=global_pax) as tar:
        for member, data in _members(exported):
            if pax and member.name == S:
                member.pax_headers = dict(pax)
            tar.addfile(member, None if data is None else io.BytesIO(data))
    return buffer.getvalue()


def _header_at(data: bytes, name: str) -> int:
    for offset in range(0, len(data), BLOCK):
        header = data[offset : offset + BLOCK]
        if header[257:262] == b"ustar" and header[:100].rstrip(b"\0") == name.encode():
            return offset
    raise AssertionError(f"no header for {name}")


def _checksummed(out: bytearray, offset: int) -> None:
    out[offset + 148 : offset + 156] = b" " * 8
    out[offset + 148 : offset + 156] = b"%06o\0 " % sum(out[offset : offset + BLOCK])


def _longlink(data: bytes, name: str, shown: str) -> bytes:
    """A GNU ``L`` record with ``name`` before its header, whose own name becomes ``shown``."""
    out = bytearray(data)
    offset = _header_at(data, name)
    out[offset : offset + 100] = shown.encode().ljust(100, b"\0")
    _checksummed(out, offset)
    value = name.encode() + b"\0"
    record = bytearray(BLOCK)
    record[:13] = b"././@LongLink"
    record[100:148] = b"0000644\0" + b"0000000\0" * 2 + b"%011o\0" % len(value) + b"0" * 11 + b"\0"
    record[156:157] = tarfile.GNUTYPE_LONGNAME
    record[257:265] = b"ustar  \0"
    _checksummed(record, 0)
    return bytes(out[:offset] + record + value.ljust(BLOCK, b"\0") + out[offset:])


def _in_padding(data: bytes, name: str) -> bytes:
    """Bytes hidden in the zero padding after the content of ``name``."""
    out = bytearray(data)
    offset = _header_at(data, name)
    size = int(out[offset + 124 : offset + 136].rstrip(b"\0 "), 8)
    start, end = offset + BLOCK + size, offset + BLOCK + -(-size // BLOCK) * BLOCK
    assert end > start
    out[start:end] = (b"HIDDEN" * 100)[: end - start]
    return bytes(out)


def _extension(data: bytes, kind: bytes, size: bytes) -> bytes:
    """An extension header of ``kind`` and size field ``size`` after the session's folder."""
    header = bytearray(BLOCK)
    header[:14] = b"././@PaxHeader" if kind == tarfile.XHDTYPE else b"././@LongLink\0"
    header[100:124] = b"0000644\0" + b"0000000\0" * 2
    header[124:136] = size
    header[136:148] = b"0" * 11 + b"\0"
    header[156:157] = kind
    header[257:265] = b"ustar\x0000" if kind == tarfile.XHDTYPE else b"ustar  \0"
    _checksummed(header, 0)
    return data[:BLOCK] + bytes(header) + data[BLOCK:]


def _hostile_copies(exported: bytes, root: Path) -> dict[str, bytes]:
    size = len((root / S).read_bytes())
    patched = {
        "slack_header": [
            (157, b"../../linkname".ljust(100, b"\0")),
            (265, b"root"),
            (500, b"SLACK"),
        ],
        "gnu_magic": [(257, b"ustar  \0")],
        "v7_magic": [(257, b"\0" * 8)],
        "setuid_mode": [(100, b"0006777\0")],
    }
    copies = {name: _patch_all(exported, S, changes) for name, changes in patched.items()}
    pax_path = _rebuilt(exported, {"path": S})
    pax_size = _rebuilt(exported, {"size": str(size)})
    copies |= {
        "pax_comment": _rebuilt(exported, {"comment": "hidden payload " * 20}),
        "pax_extra_keys": _rebuilt(exported, {"mtime": "123.5", "uname": "root", "uid": "0"}),
        "pax_linkpath": _rebuilt(exported, {"linkpath": "../../etc/passwd"}),
        "pax_hdrcharset": _rebuilt(exported, {"hdrcharset": "BINARY", "comment": "x"}),
        "pax_sparse_name": _rebuilt(exported, {"GNU.sparse.name": f"{ID}/evil"}),
        "pax_sparse_map": _rebuilt(
            exported,
            {"GNU.sparse.map": f"0,{size}", "GNU.sparse.size": str(size), "GNU.sparse.name": S},
        ),
        "pax_path_over_parent": _patch_all(pax_path, S, [(0, b"../../evil".ljust(100, b"\0"))]),
        "pax_path_over_other": _patch_all(
            pax_path, S, [(0, f"{ID}/evil".encode().ljust(100, b"\0"))]
        ),
        "pax_size_header_zero": _patch_all(pax_size, S, [(124, b"%011o\0" % 0)]),
        "pax_size_header_big": _patch_all(pax_size, S, [(124, b"%011o\0" % (size + 4096))]),
        "pax_global_comment": _rebuilt(exported, global_pax={"comment": "global hidden"}),
        "pax_global_path": _rebuilt(exported, global_pax={"path": "../../evil"}),
        "gnu_format": _rebuilt(exported, fmt=tarfile.GNU_FORMAT),
        "gnu_longname_over_parent": _longlink(
            _rebuilt(exported, fmt=tarfile.GNU_FORMAT), S, "../../evil"
        ),
        "padding_bytes": _in_padding(exported, S),
        "extra_empty_cchia_folders": _with_extra(
            exported,
            _folder(f"{ID}/cchia"),
            _folder(f"{ID}/cchia/before"),
            _folder(f"{ID}/cchia/before/sub"),
        ),
    }
    return copies


def _patch_all(data: bytes, name: str, changes: list[tuple[int, bytes]]) -> bytes:
    out = bytearray(data)
    offset = _header_at(data, name)
    for start, value in changes:
        out[offset + start : offset + start + len(value)] = value
    _checksummed(out, offset)
    return bytes(out)


N2_CASES = (
    "slack_header",
    "gnu_magic",
    "v7_magic",
    "setuid_mode",
    "pax_comment",
    "pax_extra_keys",
    "pax_linkpath",
    "pax_hdrcharset",
    "pax_sparse_name",
    "pax_sparse_map",
    "pax_path_over_parent",
    "pax_path_over_other",
    "pax_size_header_zero",
    "pax_size_header_big",
    "pax_global_comment",
    "pax_global_path",
    "gnu_format",
    "gnu_longname_over_parent",
    "padding_bytes",
    "extra_empty_cchia_folders",
)
# The two that a name check refuses first; every other one only the byte comparison does.
N2_REASONS = {
    "pax_sparse_name": "a name the export never writes",
    "pax_global_path": "a name that is not a plain path",
}
N1_CASES = {
    f"{kind.decode()}_{label}": (kind, size)
    for kind in (tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK)
    for label, size in (
        ("2_40", _base256(1 << 40)),
        ("2_62", _base256(1 << 62)),
        ("octal_max", b"77777777777\0"),
        ("negative", _base256(-4096)),
    )
}


def _assert_tampered(
    tmp_path: Path, archive: Path, manifest: str, case: str, reason: str | tuple[str, ...]
) -> None:
    reasons = (reason,) if isinstance(reason, str) else reason
    result = runner.invoke(
        cli.app, ["evidence", "verify", str(archive), "--manifest-sha256", manifest]
    )
    assert result.exit_code == 1, (case, result.output, result.exception)
    assert isinstance(result.exception, SystemExit), (case, result.exception)  # never a trace
    assert result.output.splitlines()[0] == "TAMPERED", (case, result.output)
    assert any(f"archive: {r}" in result.output for r in reasons), (case, reason, result.output)
    out = tmp_path / "out"
    unpacked = runner.invoke(
        cli.app, ["evidence", "unpack", str(archive), str(out), "--manifest-sha256", manifest]
    )
    assert unpacked.exit_code == 1, (case, unpacked.output, unpacked.exception)
    assert isinstance(unpacked.exception, SystemExit), (case, unpacked.exception)
    assert any(r in unpacked.output for r in reasons), (case, reason, unpacked.output)
    assert not out.exists()
    assert not (tmp_path / "evil").exists() and not (tmp_path.parent / "evil").exists()


def test_the_rebuilt_export_is_the_same_bytes(tmp_path: Path) -> None:
    # The helpers: written again with nothing added, the export is byte for byte the same, so
    # each hostile copy differs from it only by its own change.
    root = tmp_path / "root"
    _sealed(root)
    exported = _export(root).stdout
    assert _rebuilt(exported) == exported


@pytest.mark.parametrize("case", N2_CASES)
def test_an_archive_that_is_not_the_bytes_the_export_writes_is_tampered(
    tmp_path: Path, case: str
) -> None:
    root = tmp_path / "root"
    manifest = _sealed(root)
    archive = tmp_path / "evidence.tar"
    archive.write_bytes(_hostile_copies(_export(root).stdout, root)[case])
    _assert_tampered(tmp_path, archive, manifest, case, N2_REASONS.get(case, NOT_SAME))


@pytest.mark.parametrize("case", sorted(N1_CASES))
def test_an_extension_header_larger_than_the_export_writes_is_tampered(
    tmp_path: Path, case: str
) -> None:
    root = tmp_path / "root"
    manifest = _sealed(root)
    kind, size = N1_CASES[case]
    archive = tmp_path / "evidence.tar"
    archive.write_bytes(_extension(_export(root).stdout, kind, size))
    # A tarfile with CPython's fix for negative sizes (Python 3.11.18 has it, 3.12.10 does not)
    # ends the archive at that header: the bytes after it are refused instead.
    reasons = (LARGER, END) if case.endswith("_negative") else (LARGER,)
    _assert_tampered(tmp_path, archive, manifest, case, reasons)


# The reviewer's third round (ld-a-rr2: attack2.py, deepfile.py). I-1: a name deeper than the
# export ever writes is refused before anything is unpacked, never a RecursionError. m-1: a
# refusal in the middle of the comparison leaves nothing on standard error. m-3: the archive is
# exactly as long as the export writes it, its trailing zeros included.
DEEP = 1100
DEEPER = "a name deeper than the export writes"
NOT_SAME = "not the bytes the export writes"
LARGER = "a header larger than the export writes"
END = "bytes after the end of the archive"


def _deep_archive(with_folders: bool) -> bytes:
    levels = ["a"] * DEEP
    members: list[tuple[tarfile.TarInfo, bytes | None]] = [_folder(ID)]
    if with_folders:
        members += [_folder(f"{ID}/cchia"), _folder(f"{ID}/cchia/before")]
        members += [_folder(f"{ID}/cchia/before/" + "/".join(levels[:n])) for n in range(1, DEEP)]
    members.append(_file(f"{ID}/cchia/before/" + "/".join(levels) + "/f.json"))
    return _archive(*members)


@pytest.mark.parametrize("with_folders", [True, False], ids=["deep_folders", "deep_file"])
def test_a_name_deeper_than_the_export_writes_is_tampered(
    tmp_path: Path, with_folders: bool
) -> None:
    root = tmp_path / "root"
    manifest = _sealed(root)
    archive = tmp_path / "evidence.tar"
    archive.write_bytes(_deep_archive(with_folders))
    _assert_tampered(tmp_path, archive, manifest, "deep", DEEPER)
    with pytest.raises(cli.EvidenceArchiveError, match=DEEPER):
        cli.unpack_evidence(archive, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_the_deepest_name_the_export_writes_is_intact(tmp_path: Path) -> None:
    root = tmp_path / "root"
    _sealed(root)
    deep = root / ID / "cchia" / "before" / Path(*["a"] * (cli.MAX_NAME_DEPTH - 4))
    deep.mkdir(parents=True)
    (deep / "f.json").write_bytes(b"{}")
    archive = tmp_path / "evidence.tar"
    archive.write_bytes(_export(root).stdout)
    folder = cli.unpack_evidence(archive, tmp_path / "out")
    assert (folder / deep.relative_to(root / ID) / "f.json").is_file()


@pytest.mark.parametrize("tail", ["one_more_block", "no_record_padding", "one_less_block"])
def test_the_archive_is_exactly_as_long_as_the_export_writes_it(tmp_path: Path, tail: str) -> None:
    root = tmp_path / "root"
    manifest = _sealed(root)
    exported = _export(root).stdout
    with tarfile.open(fileobj=io.BytesIO(exported), mode="r:") as tar:
        tar.getmembers()
        end = tar.offset  # the end of the last member: only zeros follow, as many as written
    assert (
        len(exported) - BLOCK > end + 2 * BLOCK and exported[end:].count(0) == len(exported) - end
    )
    changed = {
        "one_more_block": exported + b"\0" * BLOCK,
        "no_record_padding": exported[: end + 2 * BLOCK],
        "one_less_block": exported[:-BLOCK],
    }[tail]
    archive = tmp_path / "evidence.tar"
    archive.write_bytes(changed)
    _assert_tampered(tmp_path, archive, manifest, tail, NOT_SAME)


_CLI_FROM = (
    "import sys; sys.path.insert(0, sys.argv.pop(1)); from bladerunner.cli import app; app()"
)


def test_a_refusal_in_the_middle_of_the_comparison_writes_nothing_on_stderr(
    tmp_path: Path,
) -> None:
    root = tmp_path / "root"
    manifest = _sealed(root)
    big = root / ID / "cchia" / "after" / "big.bin"
    big.parent.mkdir(parents=True)
    big.write_bytes(b"b" * 50_000)
    archive = tmp_path / "evidence.tar"
    # The first header (the session's folder, offset 0): the refusal comes while tarfile still
    # holds the rest of the stream in its buffer, which it writes when it is collected.
    archive.write_bytes(_patch_all(_export(root).stdout, f"{ID}/", [(100, b"0006777\0")]))
    src = str(Path(cli.__file__).resolve().parents[1])  # the CLI this test imported
    for args in (
        ["verify", str(archive)],
        ["unpack", str(archive), str(tmp_path / "out")],
    ):
        done = subprocess.run(  # nosec B603 - this interpreter and the package's own CLI
            [sys.executable, "-I", "-c", _CLI_FROM, src, "evidence"]
            + args
            + ["--manifest-sha256", manifest],
            capture_output=True,
            check=False,
            timeout=120,
        )
        out, err = done.stdout.decode(), done.stderr.decode()
        assert done.returncode == 1, (args, out, err)
        assert NOT_SAME in out + err, (args, out, err)
        assert "Traceback" not in err and "Exception ignored" not in err, (args, err)
    assert not (tmp_path / "out").exists()
