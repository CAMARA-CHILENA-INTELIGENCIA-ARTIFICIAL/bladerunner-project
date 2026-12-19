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
import subprocess  # nosec B404 - runs this interpreter with the export script, no shell
import sys
import tarfile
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


HOSTILE = {
    "parent": [_folder(ID), _file(f"{ID}/../escaped.json")],
    "absolute": [_folder(ID), _file("/tmp/escaped.json")],
    "drive": [_folder(ID), _file("C:/escaped.json")],
    "backslash": [_folder(ID), _file(f"{ID}\\..\\escaped.json")],
    "symlink": [_folder(ID), _special(f"{ID}/events", tarfile.SYMTYPE, "/etc")],
    "hardlink": [_folder(ID), _special(f"{ID}/session.json", tarfile.LNKTYPE, "/etc/passwd")],
    "device": [_folder(ID), _special(f"{ID}/dev", tarfile.CHRTYPE)],
    "fifo": [_folder(ID), _special(f"{ID}/fifo", tarfile.FIFOTYPE)],
    "two_sessions": [_folder(ID), _folder("hs-fedcba9876543210")],
    "not_a_session": [_folder("evidence"), _file("evidence/session.json")],
    "repeated": [_folder(ID), _file(f"{ID}/session.json"), _file(f"{ID}/session.json")],
    "dot": [_folder(ID), _file(f"{ID}/./session.json")],
    "empty": [],
}


@pytest.mark.parametrize("case", sorted(HOSTILE))
def test_a_hostile_archive_is_refused_and_writes_nothing_outside(tmp_path: Path, case: str) -> None:
    archive = tmp_path / "in" / "evidence.tar"
    archive.parent.mkdir()
    archive.write_bytes(_archive(*HOSTILE[case]))
    code, output = _verify(archive, "0" * 64)
    assert code == 1 and output.splitlines()[0] == "TAMPERED", (case, output)
    assert "archive" in output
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
    result = runner.invoke(cli.app, ["evidence", "unpack", str(archive), str(tmp_path / "out")])
    assert result.exit_code == 0, result.output
    folder = tmp_path / "out" / ID
    assert result.output.strip() == str(folder)
    for path in (root / ID).rglob("*"):
        copy = folder / path.relative_to(root / ID)
        assert copy.is_dir() if path.is_dir() else copy.read_bytes() == path.read_bytes()
    assert _verify(folder, manifest)[0] == 0
    again = runner.invoke(cli.app, ["evidence", "unpack", str(archive), str(tmp_path / "out")])
    assert again.exit_code != 0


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
