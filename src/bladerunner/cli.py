# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors

"""CLI de Bladerunner."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import logging
import re
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import IO, Annotated, cast

import typer
from rich.console import Console

from bladerunner.actuators.log_only import LogOnlyActuator
from bladerunner.approval import sshsig
from bladerunner.approval.payload import ApprovalPayload, PayloadError, parse_payload
from bladerunner.approval.reasons import ReasonCode
from bladerunner.core.actuator import BaseActuator
from bladerunner.core.events import ActionKind
from bladerunner.core.orchestrator import Orchestrator
from bladerunner.detectors.anomaly import AnomalyDetector
from bladerunner.detectors.rule_based import RuleBasedDetector
from bladerunner.hunt.canonical import CanonicalError, canonical
from bladerunner.hunt.corroborations import (
    DECLARED_BY,
    DETECTORS,
    corroborations_sha256,
    signed_verdicts,
)
from bladerunner.hunt.evidence import CCHIA_PHASES, verify_evidence, verify_prefix
from bladerunner.hunt.session import SESSION_ID
from bladerunner.sensors.process_sensor import ProcessSensor

app = typer.Typer(help="Bladerunner — Open Source Agent Hunter")
console = Console()


@app.command()
def watch(
    pid: int = typer.Argument(..., help="PID del agente a vigilar"),
    agent_id: str = typer.Option("agent-1", help="Identificador lógico del agente"),
    mode: str = typer.Option("observe", help="observe (enforce is disabled)"),
    interval: float = typer.Option(1.0, help="Segundos entre muestras"),
) -> None:
    """Vigila un proceso y aplica contramedidas si se descontrola."""
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    )

    if mode == "enforce":
        raise _fail("enforce is disabled until the policy-engine path exists")
    if mode != "observe":
        raise _fail(f"unknown mode {mode!r}: the only accepted mode is 'observe'")

    sensor = ProcessSensor(pid=pid, agent_id=agent_id, interval=interval)
    detectors = [RuleBasedDetector(), AnomalyDetector()]

    # No actuator touches the process: the legacy watcher only logs and alerts. KILL maps to
    # LogOnlyActuator (the observe downgrade keeps it from being reached anyway).
    actuators: dict[ActionKind, BaseActuator] = {
        ActionKind.LOG: LogOnlyActuator(),
        ActionKind.ALERT: LogOnlyActuator(),
        ActionKind.KILL: LogOnlyActuator(),
        ActionKind.ISOLATE: LogOnlyActuator(),
        ActionKind.RESTRICT: LogOnlyActuator(),
    }

    orch = Orchestrator(sensors=[sensor], detectors=detectors, actuators=actuators, mode=mode)

    console.print(f"[bold green]Bladerunner[/] vigilando PID={pid} agent={agent_id} modo={mode}")
    try:
        asyncio.run(orch.run())
    except KeyboardInterrupt:
        console.print("\n[yellow]Detenido por el usuario.[/]")


def _fail(message: str) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(code=1)


def _read_payload(request: Path) -> tuple[bytes, ApprovalPayload]:
    try:
        data = request.read_bytes()
    except OSError as error:
        raise _fail(f"cannot read the request: {type(error).__name__}") from None
    try:
        return data, parse_payload(data)
    except PayloadError as error:
        # BOM, CRLF, a final newline or other spacing are valid JSON that is not the canonical
        # spelling. Say so, and do not rewrite it: the bytes that are signed are the bytes read.
        try:
            same = canonical(json.loads(data.decode("utf-8-sig"))) == data
        except (ValueError, RecursionError, CanonicalError):
            same = True
        if not same:
            raise _fail("the request is not canonical: nothing was signed") from None
        raise _fail(f"the request is not a valid approval payload ({error})") from None


# Characters of a value read from the evidence that are shown. The evidence holds what the hunted
# agent did, so these values are hostile: each is quoted, escaped to printable ASCII, and cut.
_SHOWN = 120
_NOT_SIGNED = "nothing was signed"
# What ``approve`` shows of the verdicts before signing (D18): at most this many lines, one per
# verdict, of at most this many characters. A request that does not fit is not signed unless the
# operator asks to see all of it (``--show-all``).
MAX_VERDICT_LINES = 64
MAX_VERDICT_CHARS = 200


def _shown(value: object) -> str:
    """A value from the evidence, safe for a terminal: one quoted line of printable ASCII."""
    text = value if type(value) is str else repr(value)
    quoted = json.dumps(text[:_SHOWN], ensure_ascii=True).replace("\x7f", "\\u007f")
    return quoted if len(text) <= _SHOWN else f"{quoted}...(+{len(text) - _SHOWN} characters)"


def _recorded_verdicts(folder: Path | None, payload: ApprovalPayload) -> list[dict[str, object]]:
    """The verdicts of the request's proposal, read from its session's evidence (ADR-012).

    The folder must be the session's, intact up to the signed checkpoint, and hold the
    proposal's ``proposal_opened``, whose verdicts must hash to ``corroborations_sha256``.
    Anything else refuses to sign: the operator signs only verdicts that were shown. The
    evidence is read once: the check of the chain also finds the event.
    """
    if folder is None:
        raise _fail(
            "an approval of a proposal needs --evidence <session folder>, to show the verdicts"
            f" it signs: {_NOT_SIGNED}"
        )
    if folder.name != payload.session_id:
        raise _fail(f"--evidence is not the folder of session {payload.session_id}: {_NOT_SIGNED}")
    seq = payload.evidence.seq
    opened: list[dict[str, object]] = []

    def visit(number: int, event: dict[str, object]) -> None:
        body = event.get("payload")
        if (
            number < seq
            and event.get("source") == "session"
            and event.get("type") == "proposal_opened"
            and isinstance(body, dict)
            and body.get("proposal_id") == payload.proposal_id
        ):
            opened.append(body)

    if verify_prefix(folder, seq, visit=visit) != payload.evidence.sha256:
        raise _fail(
            f"the evidence does not hold, intact, the checkpoint the request names: {_NOT_SIGNED}"
        )
    if not opened:
        raise _fail(f"the evidence does not record the request's proposal: {_NOT_SIGNED}")
    recorded = opened[-1].get("corroborations")
    try:
        same = corroborations_sha256(recorded) == payload.corroborations_sha256
    except ValueError:
        same = False
    if not same:
        raise _fail(
            "the corroborations recorded for the proposal do not match the request's"
            f" corroborations_sha256: {_NOT_SIGNED}"
        )
    who = [item.get(DECLARED_BY) for item in cast(list[dict[str, object]], recorded)]
    return [{**v, DECLARED_BY: name} for v, name in zip(signed_verdicts(recorded), who)]


def _show_verdicts(verdicts: list[dict[str, object]], show_all: bool) -> bool:
    """Show the verdicts; False if some were cut (see ``MAX_VERDICT_LINES``) and not ``show_all``."""
    if not verdicts:
        typer.echo("corroborations: none")
        return True
    bound = any(verdict.get(DECLARED_BY) == DETECTORS for verdict in verdicts)
    typer.echo(
        f"corroborations: {len(verdicts)}"
        + (":" if bound else ", declared by the proposer (no detector checked them):")
    )
    whole = True
    for number, verdict in enumerate(verdicts, start=1):
        if number > MAX_VERDICT_LINES and not show_all:
            typer.echo(f"  (+{len(verdicts) - MAX_VERDICT_LINES} more verdicts)")
            return False
        refs = ", ".join(_shown(ref) for ref in cast(list[object], verdict["evidence_refs"]))
        line = (
            f"  {number}. detector={_shown(verdict['detector'])}"
            f" verdict={_shown(verdict['verdict'])} refs=[{refs}]"
        )
        if len(line) > MAX_VERDICT_CHARS and not show_all:
            line = f"{line[:MAX_VERDICT_CHARS]}...(+{len(line) - MAX_VERDICT_CHARS} characters)"
            whole = False
        if bound:  # after the cut: the text of a verdict never hides or imitates it
            line += (
                " -- written by the engine's detector"
                if verdict.get(DECLARED_BY) == DETECTORS
                else " -- declared by the proposer (no detector checked it)"
            )
        typer.echo(line)
    return whole


def _interactive() -> bool:
    """Whether a person can answer: stdin is a terminal."""
    return sys.stdin.isatty()


@app.command()
def approve(
    request: Annotated[
        Path, typer.Argument(help="Canonical approval request (the exact bytes to sign)")
    ],
    key: Annotated[Path, typer.Option("--key", help="Private key of the operator (ssh-keygen -Y)")],
    out: Annotated[Path | None, typer.Option("--out", help="Where to write the signature")] = None,
    evidence: Annotated[
        Path | None,
        typer.Option(
            "--evidence",
            help="The session's evidence folder: needed to approve a proposal, whose verdicts"
            " are read from it and shown before signing",
        ),
    ] = None,
    yes: Annotated[
        bool, typer.Option("--yes", help="Sign without asking for a confirmation")
    ] = False,
    show_all: Annotated[
        bool,
        typer.Option(
            "--show-all",
            help=f"Show every verdict in full: needed to sign when they do not fit in"
            f" {MAX_VERDICT_LINES} lines of {MAX_VERDICT_CHARS} characters",
        ),
    ] = False,
) -> None:
    """Sign an approval request exactly as it is. It never rebuilds or reformats the payload.

    For a proposal it first reads the verdicts recorded with it from ``--evidence``, refuses if
    they do not hash to the request's ``corroborations_sha256``, and shows each one. It asks for a
    confirmation (default no) unless ``--yes``; without a terminal it needs ``--yes``.
    """
    data, payload = _read_payload(request)
    target_path = out if out is not None else request.with_name(request.name + ".sig")
    if target_path.exists():
        raise _fail(f"{target_path} already exists: it is not overwritten")
    if not key.is_file():
        raise _fail("the key file was not found")
    verdicts = None if payload.proposal_id is None else _recorded_verdicts(evidence, payload)
    target = payload.target
    typer.echo(f"session:  {payload.session_id}")
    typer.echo(f"proposal: {payload.proposal_id if payload.proposal_id is not None else 'none'}")
    typer.echo(f"action:   {payload.action} (rung {payload.rung})")
    if payload.skip_from_rung is not None:
        typer.echo(
            f"SKIP: from rung {payload.skip_from_rung} to rung {payload.rung}, "
            f"justification sha256={payload.justification_sha256}"
        )
    typer.echo(
        f"target:   {target.cluster}/{target.namespace}/{target.kind}/{target.name} "
        f"uid={target.uid}"
    )
    typer.echo(f"evidence: seq={payload.evidence.seq} sha256={payload.evidence.sha256}")
    whole = True if verdicts is None else _show_verdicts(verdicts, show_all)
    typer.echo(f"valid:    {payload.issued_at} -> {payload.expires_at}")
    if payload.session_expires_at is not None:
        typer.echo(f"session expires: {payload.session_expires_at}")
    if payload.action == "promote_enforce":
        typer.echo("note:     once promoted, rungs 1 and 2 run with no other signature, also now")
    if not whole:
        raise _fail(
            f"the verdicts do not fit in {MAX_VERDICT_LINES} lines of {MAX_VERDICT_CHARS}"
            f" characters; read them all with --show-all: {_NOT_SIGNED}"
        )
    if not yes:
        if not _interactive():
            raise _fail(f"no terminal to confirm on, and --yes was not given: {_NOT_SIGNED}")
        if not typer.confirm("Sign this request?", default=False):
            raise _fail(f"not confirmed: {_NOT_SIGNED}")
    try:
        signature = sshsig.sign(data, key)
    except sshsig.SshKeygenUntrusted:
        raise _fail(
            f"{ReasonCode.SIGNER_TOOL_UNTRUSTED.value}: ssh-keygen at {sshsig.configured_path()}"
            " is missing, not trusted (POSIX: root-owned and not writable by others; Windows:"
            " under the Windows directory) or older than OpenSSH 8.2; nothing was signed"
        ) from None
    except sshsig.SshKeygenMissing:
        raise _fail("ssh-keygen was not found") from None
    except (sshsig.SshKeygenFailed, OSError) as error:
        raise _fail(f"signing failed: {type(error).__name__}") from None
    created = False
    try:
        with open(target_path, "xb") as handle:
            created = True
            handle.write(signature)
    except OSError as error:
        if created:  # the file is ours (exclusive create): a partial one is removed
            with contextlib.suppress(OSError):
                target_path.unlink()
        raise _fail(f"cannot write the signature: {type(error).__name__}") from None
    typer.echo(f"signature written to {target_path}")


# ``bladerunner evidence``: a session's evidence, exported from the engine and checked on a
# workstation (TASK-027). The evidence lives in the engine's container; ``EXPORT_SCRIPT`` runs
# there, ``kubectl exec <engine pod> -c engine -- python -I -c "$EXPORT_SCRIPT" <root> <session>``,
# and writes the session's folder to standard output as a plain tar: files and folders only, in
# a fixed order, with no owner, time or mode of the engine's. Standard library only: the engine's
# interpreter runs it isolated (-I).
#
# Two passes. The first looks at the whole folder and opens every file, without following a link
# and without blocking (a FIFO swapped in opens and is refused), and keeps what fstat says of it:
# a refusal there (a name that is not a session's, a link, a special file) leaves the output
# empty. The second streams each file, opened again the same way, so the session is never held
# in the engine's memory; a file that is no longer the one of the first pass (another inode,
# another size, not a regular file) stops the export with an error and a truncated output, which
# ``evidence verify`` reports as TAMPERED. On Linux every folder on the way is opened relative
# to its parent with O_DIRECTORY and O_NOFOLLOW, so a folder swapped for a link is never entered.
def _export_session(root: str, sid: str, stream: IO[bytes]) -> None:
    """Write the session ``sid`` under ``root`` to ``stream`` as the export's tar, or exit with
    the reason. The engine runs it as ``EXPORT_SCRIPT``; ``evidence verify`` and ``unpack`` run
    it on what they unpacked and compare the bytes, so both are the same code."""
    import os
    import re
    import stat
    import sys
    import tarfile

    if not re.fullmatch(r"hs-[0-9a-f]{16}", sid):
        sys.exit("not a session id")
    at = os.open in os.supports_dir_fd and hasattr(os, "O_DIRECTORY")
    folder = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    file = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    file |= getattr(os, "O_BINARY", 0)

    def open_at(rel: str, flags: int) -> int:
        parts = rel.split("/")
        if not at:
            return os.open(os.path.join(root, *parts), flags)
        fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            for part in parts[:-1]:
                inner = os.open(part, folder, dir_fd=fd)
                os.close(fd)
                fd = inner
            return os.open(parts[-1], flags, dir_fd=fd)
        finally:
            os.close(fd)

    def regular(fd: int, rel: str) -> tuple[int, int, int]:
        found = os.fstat(fd)
        if not stat.S_ISREG(found.st_mode):
            sys.exit("not a file or a folder: " + ascii(rel))
        return found.st_dev, found.st_ino, found.st_size

    def names_in(rel: str) -> list[str]:
        if not at:
            return sorted(os.listdir(os.path.join(root, rel)))
        fd = open_at(rel, folder)
        try:
            if not stat.S_ISDIR(os.fstat(fd).st_mode):
                sys.exit("not a folder: " + ascii(rel))
            return sorted(os.listdir(fd))
        finally:
            os.close(fd)

    entries: list[tuple[str, tuple[int, int, int] | None]] = []

    def walk(rel: str) -> None:
        entries.append((rel, None))
        for name in names_in(rel):
            child = rel + "/" + name
            mode = os.lstat(os.path.join(root, child)).st_mode
            if stat.S_ISDIR(mode):
                walk(child)
            elif stat.S_ISREG(mode):
                fd = open_at(child, file)
                try:
                    entries.append((child, regular(fd, child)))
                finally:
                    os.close(fd)
            else:
                sys.exit("not a file or a folder: " + ascii(child))

    try:
        if not stat.S_ISDIR(os.lstat(os.path.join(root, sid)).st_mode):
            sys.exit("not a folder: " + sid)
        walk(sid)
    except OSError as error:
        sys.exit("cannot read the evidence: " + type(error).__name__)
    # Not a context manager: on a refusal the archive must stay without its end, so a
    # truncated export never reads as whole.
    out = tarfile.open(fileobj=stream, mode="w|", format=tarfile.PAX_FORMAT)  # noqa: SIM115
    try:
        for rel, seen in entries:
            info = tarfile.TarInfo(rel)
            info.mtime, info.uid, info.gid, info.uname, info.gname = 0, 0, 0, "", ""
            if seen is None:
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                out.addfile(info)
                continue
            with os.fdopen(open_at(rel, file), "rb") as handle:
                if regular(handle.fileno(), rel) != seen:
                    sys.exit("changed while exported: " + ascii(rel))
                info.size, info.mode = seen[2], 0o644
                out.addfile(info, handle)
    except OSError as error:
        sys.exit("cannot read the evidence: " + type(error).__name__)
    out.close()


# Built from the function's source: importing this module needs the package's .py files.
EXPORT_SCRIPT = (
    "from __future__ import annotations\n"
    "import sys\n"
    + inspect.getsource(_export_session)
    + "_export_session(sys.argv[1], sys.argv[2], sys.stdout.buffer)\n"
    "sys.stdout.buffer.flush()\n"
)
MAX_ARCHIVE_MEMBERS = 200_000
# The most parts a member's name may have, the session's folder included. The export writes at
# most a few levels under cchia/<phase>/; a deeper name is refused before anything is unpacked,
# so neither unpacking nor writing the session again recurses through a hostile tree.
MAX_NAME_DEPTH = 32
MAX_ARCHIVE_BYTES = 1 << 30  # of file content: more than the engine's evidence quota holds
MAX_PROBLEMS_SHOWN = 100
_SHA256 = re.compile(r"[0-9a-f]{64}")
_DRIVE = re.compile(r"[A-Za-z]:")
# The names the export writes, by form: the session's folder, session.json, manifest.json,
# events/ with its numbered events, and cchia/before and cchia/after with CCHIA's files under
# them. CCHIA's names are plain ASCII words that no file system reads as a device or another
# place. Any other name is not the export's, so the archive is refused before anything is
# written under it: on Windows "nul .txt" is the device NUL (its content would vanish and the
# copy look intact) and CONIN$ is the console.
_EVENT_NAME = re.compile(r"(?:[0-9]{6}|[1-9][0-9]{6,})\.json")
_CCHIA_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]{0,254}")
_DEVICE_STEM = re.compile(r"(?i)con|prn|aux|nul|com[0-9]|lpt[0-9]")
_TOP_FILES = ("session.json", "manifest.json")
_TOP_FOLDERS = ("events", "cchia")
_COPY_BLOCK = 1 << 20
# A member's size: octal digits in the ustar header, ended by NUL or space (the export writes 11
# digits and a NUL), and in a pax header only decimal digits.
_HEADER_SIZE = re.compile(rb" *[0-7]{1,11}[\0 ]*")
_PAX_SIZE = re.compile(r"[0-9]{1,19}")
# What may follow the last member: the end of archive (two zero blocks) and the zero padding of
# the last record. Anything else (another archive, any other byte) is not the export's.
_MAX_END = tarfile.RECORDSIZE + 2 * tarfile.BLOCKSIZE
# The most one read of the archive may ask for: a copy block and the end of the archive. The
# export writes no header longer than a few blocks, so an extension header (pax ``x``, GNU ``L``
# or ``K``) that asks for more is refused before ``tarfile`` reserves memory for it.
_MAX_READ = _COPY_BLOCK + _MAX_END

evidence_app = typer.Typer(help="A session's evidence, exported from the engine: check it.")
app.add_typer(evidence_app, name="evidence")


class EvidenceArchiveError(Exception):
    """An archive that is not one session's evidence as ``EXPORT_SCRIPT`` writes it."""


def _archive_parts(name: str) -> list[str]:
    """The parts of a member's name, or a refusal: relative (no root, no drive, no backslash)
    and plain (no empty part, no ``.`` or ``..``, nothing unprintable)."""
    if not name or "\\" in name or name.startswith("/") or _DRIVE.match(name):
        raise EvidenceArchiveError("a name that is not a relative path")
    parts = name.split("/")
    if len(parts) > MAX_NAME_DEPTH:
        raise EvidenceArchiveError("a name deeper than the export writes")
    for part in parts:
        if part in ("", ".", "..") or len(part) > 255 or not part.isprintable():
            raise EvidenceArchiveError("a name that is not a plain path")
    return parts


def _cchia_name(part: str) -> bool:
    return (
        _CCHIA_NAME.fullmatch(part) is not None
        and not part.endswith(".")
        and not _DEVICE_STEM.fullmatch(part.split(".", 1)[0])
    )


def _exported_name(parts: list[str], is_dir: bool) -> bool:
    """Whether the export writes a member of this name and kind (``parts[0]`` is the session)."""
    rest = parts[1:]
    if not rest:
        return is_dir
    if len(rest) == 1:
        return rest[0] in (_TOP_FOLDERS if is_dir else _TOP_FILES)
    if rest[0] == "events":
        return len(rest) == 2 and not is_dir and _EVENT_NAME.fullmatch(rest[1]) is not None
    if rest[0] == "cchia" and rest[1] in CCHIA_PHASES:
        return (len(rest) > 2 or is_dir) and all(_cchia_name(part) for part in rest[2:])
    return False


def _check_size(tar: tarfile.TarFile, member: tarfile.TarInfo) -> None:
    """The size as the export writes it: octal digits in the header (never base 256, never
    negative), a pax size only as plain decimal digits, and 0 for a folder."""
    source = tar.fileobj
    if source is None:  # pragma: no cover - an archive opened from a path always has one
        raise EvidenceArchiveError("cannot be read: no file")
    source.seek(member.offset_data - tarfile.BLOCKSIZE)
    header = source.read(tarfile.BLOCKSIZE)
    pax = member.pax_headers.get("size")
    if (
        not _HEADER_SIZE.fullmatch(header[124:136])
        or (pax is not None and not _PAX_SIZE.fullmatch(pax))
        or member.size < 0
        or (member.isdir() and member.size != 0)
    ):
        raise EvidenceArchiveError("a size that is not a plain number")


def _check_end(tar: tarfile.TarFile) -> None:
    """After the last member, only the end of archive and zero padding, never more bytes."""
    source = tar.fileobj
    if source is None:  # pragma: no cover - an archive opened from a path always has one
        raise EvidenceArchiveError("cannot be read: no file")
    source.seek(tar.offset)
    rest = source.read(_MAX_END + 1)
    if (
        len(rest) > _MAX_END
        or rest.count(0) != len(rest)
        or len(rest) < 2 * tarfile.BLOCKSIZE
        or len(rest) % tarfile.BLOCKSIZE
    ):
        raise EvidenceArchiveError("bytes after the end of the archive")


def unpack_evidence(archive: Path, dest: Path) -> Path:
    """Unpack one session's exported evidence into ``dest`` (made here, never an existing one)
    and return the session's folder. Only plain files and folders of one session, within
    ``MAX_ARCHIVE_MEMBERS`` and ``MAX_ARCHIVE_BYTES``; anything else refuses and removes what
    was written. Nothing is written outside ``dest``: names are checked before any write, links
    and special files are never made."""
    try:
        dest.mkdir(parents=True, exist_ok=False)
    except OSError as error:
        raise EvidenceArchiveError(f"cannot make {dest}: {type(error).__name__}") from None
    try:
        return _unpack(archive, dest)
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise


class _Bounded:
    """The archive as ``tarfile`` reads it: no single read larger than ``_MAX_READ``."""

    def __init__(self, raw: IO[bytes], name: str) -> None:
        self.raw, self.name = raw, name

    def read(self, size: int | None = -1) -> bytes:
        if size is None or size < 0 or size > _MAX_READ:
            raise EvidenceArchiveError("a header larger than the export writes")
        return self.raw.read(size)

    def seek(self, offset: int, whence: int = 0) -> int:
        return self.raw.seek(offset, whence)

    def tell(self) -> int:
        return self.raw.tell()


class _SameBytes:
    """Where the export writes the unpacked session again: each write is compared with the
    archive. After the first difference it only counts, so a ``tarfile`` stream left open by
    the refusal writes its rest here, quietly, and never into the closed archive."""

    def __init__(self, archive: IO[bytes]) -> None:
        self.archive, self.refused = archive, False

    def write(self, data: bytes) -> int:
        if not self.refused and self.archive.read(len(data)) != data:
            self.refused = True
            raise EvidenceArchiveError("not the bytes the export writes")
        return len(data)

    def flush(self) -> None:
        pass


def _check_same_bytes(raw: IO[bytes], dest: Path, session: str) -> None:
    """The unpacked session, written again by the export's own code, is the archive byte for
    byte and as long, its trailing zeros included. Any other encoding of the same files (pax,
    GNU or v7 headers, other modes, bytes in unused fields or in padding, extra folders,
    another order, more or fewer zero blocks) is not the export's. ``raw`` is the archive
    already open for the unpack, read again from its start, never opened again by its path."""
    raw.seek(0)
    same = _SameBytes(raw)
    try:
        _export_session(str(dest), session, cast(IO[bytes], same))
    except SystemExit as stop:
        raise EvidenceArchiveError(f"not as the export writes it: {stop.code}") from None
    if raw.read(1):
        raise EvidenceArchiveError("not the bytes the export writes")


def _unpack(archive: Path, dest: Path) -> Path:
    session: str | None = None
    seen: set[str] = set()
    total = 0
    try:
        with (
            open(archive, "rb") as raw,
            tarfile.open(fileobj=cast(IO[bytes], _Bounded(raw, str(archive))), mode="r:") as tar,
        ):
            for count, member in enumerate(tar, start=1):
                if count > MAX_ARCHIVE_MEMBERS:
                    raise EvidenceArchiveError("too many members")
                parts = _archive_parts(member.name)
                if not SESSION_ID.fullmatch(parts[0]) or session not in (None, parts[0]):
                    raise EvidenceArchiveError("not the folder of one session")
                session = parts[0]
                if member.name in seen:
                    raise EvidenceArchiveError("a member repeated")
                seen.add(member.name)
                if member.type not in (tarfile.REGTYPE, tarfile.DIRTYPE):
                    raise EvidenceArchiveError("a member that is not a file or a folder")
                _check_size(tar, member)
                if not _exported_name(parts, member.isdir()):
                    raise EvidenceArchiveError("a name the export never writes")
                target = dest.joinpath(*parts)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    total += member.size
                    if total > MAX_ARCHIVE_BYTES:
                        raise EvidenceArchiveError("too large")
                    _write_member(tar, member, target)
            _check_end(tar)
            if session is not None:
                _check_same_bytes(raw, dest, session)
    except (
        tarfile.TarError,
        OSError,
        ValueError,
        MemoryError,
        OverflowError,
        RecursionError,
    ) as error:
        raise EvidenceArchiveError(f"cannot be read: {type(error).__name__}") from None
    if session is None:
        raise EvidenceArchiveError("empty")
    return dest / session


def _write_member(tar: tarfile.TarFile, member: tarfile.TarInfo, target: Path) -> None:
    source = tar.extractfile(member)
    if source is None:
        raise EvidenceArchiveError("a file with no content")
    target.parent.mkdir(parents=True, exist_ok=True)
    left = member.size
    with source, open(target, "xb") as handle:
        while left > 0:
            block = source.read(min(left, _COPY_BLOCK))
            if not block:
                raise EvidenceArchiveError("a file shorter than its header")
            handle.write(block)
            left -= len(block)


def _escaped(text: str) -> str:
    """A problem, which may name a file of the evidence, as one line of printable ASCII."""
    return json.dumps(text[:300], ensure_ascii=True)[1:-1]


def _report(problems: list[str], session: Path, manifest_sha256: str) -> None:
    """Print INTACT, or TAMPERED and each problem escaped and exit 1."""
    if problems:
        typer.echo("TAMPERED")
        for problem in problems[:MAX_PROBLEMS_SHOWN]:
            typer.echo(f"  {_escaped(problem)}")
        if len(problems) > MAX_PROBLEMS_SHOWN:
            typer.echo(f"  (+{len(problems) - MAX_PROBLEMS_SHOWN} more problems)")
        raise typer.Exit(code=1)
    typer.echo("INTACT")
    typer.echo(f"session: {_escaped(session.name)}")
    typer.echo(f"manifest_sha256: {manifest_sha256}")


_MANIFEST_OPTION = typer.Option(
    "--manifest-sha256",
    help="The SHA-256 of the manifest the seal gave, kept outside the evidence",
)


@evidence_app.command("verify")
def evidence_verify(
    path: Annotated[
        Path,
        typer.Argument(
            exists=True, help="The session's folder, or the tar the export script wrote"
        ),
    ],
    manifest_sha256: Annotated[str, _MANIFEST_OPTION],
) -> None:
    """Print INTACT if the evidence is whole, chained and sealed with that manifest, else
    TAMPERED and each problem (exit 1). An archive that is not one session's plain files and
    folders, under the names the export writes and with nothing after its end, or that is not
    byte for byte what the export writes for what it unpacks to, is TAMPERED too: it is never
    unpacked outside a temporary folder. A path that does not exist is a usage error
    (exit 2), not a verdict."""
    if not _SHA256.fullmatch(manifest_sha256):
        raise _fail("--manifest-sha256 must be 64 lowercase hexadecimal digits")
    if path.is_dir():
        problems, session = verify_evidence(path, expected_manifest_sha256=manifest_sha256), path
    else:
        session = path
        with tempfile.TemporaryDirectory(prefix="br-evidence-") as work:
            try:
                session = unpack_evidence(path, Path(work) / "unpacked")
            except EvidenceArchiveError as error:
                problems = [f"archive: {error}"]
            else:
                problems = verify_evidence(session, expected_manifest_sha256=manifest_sha256)
    _report(problems, session, manifest_sha256)


@evidence_app.command("unpack")
def evidence_unpack(
    archive: Annotated[Path, typer.Argument(exists=True, help="The tar the export script wrote")],
    dest: Annotated[Path, typer.Argument(help="A folder to make; it must not exist")],
    manifest_sha256: Annotated[str, _MANIFEST_OPTION],
) -> None:
    """Unpack an exported evidence for reading and verify what was written, as ``verify`` does.
    Success only when it is INTACT. Otherwise (TAMPERED, or an error for an archive that is refused)
    the folder made is removed and the exit is 1, so what stays on disk is what was verified."""
    if not _SHA256.fullmatch(manifest_sha256):
        raise _fail("--manifest-sha256 must be 64 lowercase hexadecimal digits")
    try:
        folder = unpack_evidence(archive, dest)
    except EvidenceArchiveError as error:
        raise _fail(f"the archive is refused: {error}") from None
    problems = verify_evidence(folder, expected_manifest_sha256=manifest_sha256)
    if problems:
        shutil.rmtree(dest, ignore_errors=True)
    _report(problems, folder, manifest_sha256)
    typer.echo(str(folder))


if __name__ == "__main__":
    app()
