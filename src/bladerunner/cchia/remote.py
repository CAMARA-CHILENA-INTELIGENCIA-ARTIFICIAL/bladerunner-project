# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The engine's end of CCHIA's container (``cchia.container``; ADR-017 item 8, amendment 1).

``ContainerAssessor`` is the session's ``Assessor`` in a deployment. A pass, within its deadline:

1. asks the granter for the run's token; without one it records ``no_credential``;
2. waits its turn, one run at a time for the whole engine (``busy`` without it);
3. hands the container the run and waits for its answer. An abort is told to the container and never
   waits for it. The turn stays taken until the container has answered, or, if it cut the exchange,
   ``LOST_HOLD_S`` more: until then a process of that run may live, and could stand in for the
   container before the next token;
4. copies the output, checks it, redacts it and seals the redacted copy (below);
5. reads the assessment from the redacted copy (``ingest``).

**The container is hostile to the engine**: CCHIA reads the suspect's objects, so its container may
do anything its uid can. Its answer has one fixed shape and a closed list of outcomes. Its output is
opened entry by entry from the volume's own descriptor, never through a link, only regular files and
folders, with plain names, at most ``MAX_DEPTH`` deep, ``MAX_OUTPUT_FILES`` entries and
``MAX_OUTPUT_BYTES`` bytes. Each file is read once: what is hashed, checked and redacted is that one
copy, whatever the file does later. Anything else refuses the whole output (``output_refused``,
``output_too_large``).

**What is sealed is the redacted output.** CCHIA's manifest must list exactly the files found, with
their hashes (``manifest_mismatch`` otherwise). Each JSON file goes through the evidence's redactor,
in a worker process that an abort kills; a file that is not JSON, or that the redactor does not
take, is withheld: never sealed as it came. ``RECORD`` lists every original, its size and sha256, and
whether it was sealed redacted or withheld and why; it says that CCHIA's manifest is of the
originals, not of the sealed files. If the assessment itself is withheld the pass is
``redaction_failed``, never "no findings".
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import secrets
import socket
import stat
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from bladerunner.cchia import ASSESSMENT, DISCARD_S, PHASES, _account, _discard, _unavailable
from bladerunner.cchia import ingest as _ingest
from bladerunner.cchia.container import (
    LEFTOVER_FILES,
    LEFTOVER_PROCESS,
    OUTPUT,
    SOCKET_REPLACED,
    WATCHDOG_S,
)
from bladerunner.cchia.runner import CLEANUP_S, MAX_OUTPUT_BYTES, MAX_OUTPUT_FILES
from bladerunner.controller.wire import DeadlineExceeded, RequestRefused, WireError, call
from bladerunner.hunt.evidence import EvidenceStore
from bladerunner.hunt.redaction import Redacted
from bladerunner.hunt.redaction_worker import LOST_CLOSING, RedactionLost, RedactionWorker
from bladerunner.hunt.session import EvidenceError, Recorder, SessionInfo
from bladerunner.policy.cchia_token import CchiaToken

logger = logging.getLogger(__name__)

RECORD: Final = "engine-record.json"
# Of one file, parsed here and redacted; an event's limit is another. With one CPU the worst hostile
# file of this size takes under 3 s: it fits in ``CLEANUP_S``, all that a run that used its whole
# deadline leaves. One of 4 MiB took 5.5 s.
MAX_JSON_BYTES: Final = 2 * 1024 * 1024
LOST_HOLD_S: Final = 2.0  # the turn's, after a container that may be ending was lost
MAX_DEPTH: Final = 8
MIN_RUN_S: Final = 1.0  # a run with less than this left does not start
COMPLETED: Final = "completed"
OUTCOMES: Final = frozenset(
    {
        *(COMPLETED, "failed", "timeout", "cancelled", "output_too_large", "error"),
        *("output_exists", "not_started", LEFTOVER_PROCESS, LEFTOVER_FILES, SOCKET_REPLACED),
    }
)
_NAME: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", re.ASCII)
_REASON: Final = re.compile(r"[a-z0-9_]{0,64}", re.ASCII)
_UNSURE: Final = frozenset({"container_lost", "timeout"})
_POLL_S: Final = 0.02
_BUSY_S: Final = 0.2
_CALL_S: Final = 5.0
_BLOCK: Final = 1 << 20

TokenSource = Callable[..., tuple[CchiaToken | None, str]]
Found = tuple[str, Mapping[str, object]]


def run_budget(deadline_s: float) -> float:
    """What a pass of ``deadline_s`` leaves for its token, its turn and its run: the container's
    cleanup and the discard of a refused copy come out of it (amendment 1, point 6)."""
    return deadline_s - CLEANUP_S - DISCARD_S


class _Stop(Exception):
    """The pass gives no evidence: ``reason`` says why."""

    def __init__(self, reason: str, **more: object) -> None:
        super().__init__(reason)
        self.reason, self.more = reason, more


@dataclass(frozen=True)
class _Original:
    size: int
    sha256: str
    data: bytes | None  # None over ``MAX_JSON_BYTES``


class _Relay:
    """One run, in a thread that holds the engine's turn until the container is done with it."""

    def __init__(
        self,
        connect: Callable[[], socket.socket],
        turn: threading.Lock,
        args: Mapping[str, object],
        end: float,
    ) -> None:
        self._connect, self._turn, self._args, self._end = connect, turn, args, end
        self.run_id = str(args["run_id"])
        self.answered = threading.Event()
        self.collected = threading.Event()  # the pass needs the output no more
        self.answer: object = None
        self.problem: str | None = None
        self._given_up = threading.Event()
        threading.Thread(target=self._run, name="cchia-relay", daemon=True).start()

    def give_up(self) -> None:
        """Tell the container to kill the run, without waiting for it."""
        self._given_up.set()
        self.collected.set()
        threading.Thread(target=self._tell, args=["cchia.cancel"], daemon=True).start()

    def _tell(self, kind: str) -> None:
        with suppress(OSError, WireError, RequestRefused), self._connect() as conn:
            call(conn, kind, {"run_id": self.run_id}, deadline_s=CLEANUP_S + _CALL_S)

    def _run(self) -> None:
        try:
            try:
                self.answer = self._ask()
            except _Stop as stop:
                self.problem = stop.reason
            finally:
                self.answered.set()
            if self.problem in _UNSURE:
                # Its first process is ending, or ended: the kernel kills the others right after,
                # and one of them could answer in its place for that instant.
                time.sleep(LOST_HOLD_S)
            self.collected.wait(max(self._end - time.monotonic(), 0) + CLEANUP_S + DISCARD_S)
            if self.problem is None:
                self._tell("cchia.done")
        finally:
            self._turn.release()

    def _ask(self) -> object:
        while True:
            left = self._end - time.monotonic()
            if left < MIN_RUN_S:
                raise _Stop("busy")
            try:
                conn = self._connect()
            except OSError:
                raise _Stop("container_unavailable") from None
            try:
                with conn:
                    # Longer than the container's own watchdog: past it, its processes are dead.
                    args = {**self._args, "deadline_s": left}
                    return call(conn, "cchia.run", args, deadline_s=left + WATCHDOG_S + _CALL_S)
            except RequestRefused as refused:
                if refused.code != "busy":
                    raise _Stop("container_refused") from None
            except DeadlineExceeded:
                raise _Stop("timeout") from None
            except (OSError, WireError, RecursionError):
                raise _Stop("container_lost") from None
            if self._given_up.wait(_BUSY_S):
                raise _Stop("cancelled")


class ContainerAssessor:
    """Runs CCHIA in its own container. See the module."""

    def __init__(
        self,
        *,
        connect: Callable[[], socket.socket],
        token: TokenSource,
        output_dir: Path,
        schema: dict[str, Any],
        deadlines: Mapping[str, float],
    ) -> None:
        if not set(deadlines) <= set(PHASES):
            raise ValueError("deadlines must map before or after to a number of seconds")
        self._connect = connect
        self._token = token
        self._output_dir = output_dir
        self._schema = schema
        self._deadlines = dict(deadlines)
        self._turn = threading.Lock()

    def __call__(
        self,
        phase: str,
        info: SessionInfo,
        recorder: Recorder,
        *,
        deadline_s: float | None = None,
        cancel: threading.Event | None = None,
    ) -> Found:
        started = time.monotonic()
        if not isinstance(recorder, EvidenceStore):
            return _unavailable("no_evidence_store")
        try:
            folder = recorder.cchia_output(phase)
        except (EvidenceError, ValueError):
            return _unavailable("output_unavailable")
        limits = [self._deadlines[phase], *([] if deadline_s is None else [deadline_s])]
        end = started + run_budget(min(limits))  # of the run; its cleanup comes after
        if end - time.monotonic() < MIN_RUN_S:
            return _unavailable("ttl_short")
        try:
            relay = self._ask(info, end, cancel or threading.Event())
        except _Stop as stop:
            kind, payload = _unavailable(stop.reason)
            return kind, {**payload, **stop.more}
        try:
            return self._collect(relay, phase, recorder, folder, end + CLEANUP_S, cancel)
        finally:
            relay.collected.set()

    def _ask(self, info: SessionInfo, end: float, cancel: threading.Event) -> _Relay:
        """The run's answer, ``completed``; ``_Stop`` for anything else."""
        token, why = self._token(
            info.session_id, wait_s=max(end - time.monotonic(), 0), cancel=cancel
        )
        if cancel.is_set():
            raise _Stop("cancelled")
        if token is None:
            raise _Stop("no_credential", credential=why)
        while not self._turn.acquire(timeout=_POLL_S):
            if cancel.is_set():
                raise _Stop("cancelled")
            if time.monotonic() >= end - MIN_RUN_S:
                raise _Stop("busy")
        args = {
            "run_id": "run-" + secrets.token_hex(16),
            "namespace": info.scope.namespace,
            "token": token.token,
        }
        relay = _Relay(self._connect, self._turn, args, end)  # it frees the turn
        while not relay.answered.wait(_POLL_S):
            late = time.monotonic() >= end + CLEANUP_S
            if late or cancel.is_set():
                relay.give_up()
                raise _Stop("cancelled" if cancel.is_set() else "timeout")
        outcome = relay.problem or _outcome(relay.answer)
        if outcome != COMPLETED:
            relay.give_up()
            raise _Stop(outcome)
        return relay

    def _collect(
        self,
        relay: _Relay,
        phase: str,
        recorder: EvidenceStore,
        folder: Path,
        end: float,
        cancel: threading.Event | None,
    ) -> Found:
        def stopped() -> str | None:
            if cancel is not None and cancel.is_set():
                return "cancelled"
            return "timeout" if time.monotonic() >= end else None

        def redact(payload: object) -> Redacted:
            return recorder.redact_cchia(
                worker,
                payload,
                lambda: stopped() is not None,
                max_size=MAX_JSON_BYTES,
                deadline_s=max(end - time.monotonic(), _POLL_S),  # never past the pass's own
            )

        worker = RedactionWorker()
        try:
            withheld = _seal_redacted(
                self._output_dir / relay.run_id / OUTPUT, folder, recorder, redact, stopped
            )
        except _Stop as stop:
            kind, payload = _unavailable(stop.reason)
            return kind, {**payload, "output_removed": _discard(folder)}
        except OSError:
            kind, payload = _unavailable("output_refused")
            return kind, {**payload, "output_removed": _discard(folder)}
        finally:
            worker.close()
        refusal = _account(recorder, phase, folder, MAX_OUTPUT_BYTES, too_large=False)
        if refusal is not None:
            return refusal
        if "assessment.json" in withheld:
            kind, payload = _unavailable("redaction_failed")
            return kind, {**payload, "files_withheld": len(withheld)}
        found = _ingest.ingest(folder, self._schema).payload(phase)
        return ASSESSMENT, {**found, "files_withheld": len(withheld)}


def _outcome(answer: object) -> str:
    """The outcome of a well-formed answer, else ``container_answer_invalid``."""
    if type(answer) is dict and set(answer) == {"outcome", "returncode", "reason"}:
        outcome, code, reason = answer["outcome"], answer["returncode"], answer["reason"]
        if (
            type(outcome) is str
            and outcome in OUTCOMES
            and (code is None or type(code) is int)
            and type(reason) is str
            and _REASON.fullmatch(reason)
        ):
            return outcome
    return "container_answer_invalid"


# --- the copy --------------------------------------------------------------------------------


def _seal_redacted(
    output: Path,
    folder: Path,
    recorder: EvidenceStore,
    redact: Callable[[object], Redacted],
    stopped: Callable[[], str | None],
) -> set[str]:
    """Write into ``folder`` the redacted copy of ``output`` and its record; the files withheld."""

    def check() -> None:
        reason = stopped()
        if reason is not None:
            raise _Stop(reason)

    originals = dict(_originals(output, check))
    if RECORD in originals or any(
        recorder.redact(name).content != name
        for name in originals  # a name is sealed as it is
    ):
        raise _Stop("output_refused")
    if not _listed(originals):
        raise _Stop("manifest_mismatch")
    folder.mkdir(0o700)
    files: list[dict[str, object]] = []
    sealed = 0
    for name, original in originals.items():
        check()
        entry: dict[str, object] = {"path": name, "size": original.size, "sha256": original.sha256}
        data, reason = _redacted(original, redact)
        check()
        if data is None:
            files.append({**entry, "sealed": "withheld", "reason": reason})
            continue
        sealed += len(data)
        if sealed > MAX_OUTPUT_BYTES:
            raise _Stop("output_too_large")
        _write(folder, name, data)
        digest = hashlib.sha256(data).hexdigest()
        files.append({**entry, "sealed": "redacted", "sealed_sha256": digest})
    record = {
        "v": 1,
        "files": files,
        "cchia_manifest": {"matches_originals": True, "matches_sealed": False},
    }
    _write(folder, RECORD, json.dumps(record, separators=(",", ":")).encode())
    return {str(item["path"]) for item in files if item["sealed"] == "withheld"}


def _redacted(
    original: _Original, redact: Callable[[object], Redacted]
) -> tuple[bytes | None, str]:
    if original.data is None:
        return None, "too_large"
    try:
        payload = json.loads(original.data)
    except (ValueError, RecursionError):
        return None, "not_json"
    try:
        found = redact(payload)
    except RedactionLost as lost:
        return None, "closing" if lost.marker == LOST_CLOSING else "redaction_lost"
    if found.refused:
        return None, "redaction_refused"
    return json.dumps(found.content, separators=(",", ":")).encode(), ""


def _listed(originals: Mapping[str, _Original]) -> bool:
    """Whether CCHIA's manifest lists exactly the files found, with the hashes of their bytes."""
    manifest = originals.get("manifest.json")
    if manifest is None or manifest.data is None:
        return False
    try:
        listed = {item["path"]: item["sha256"] for item in json.loads(manifest.data)["artifacts"]}
    except (ValueError, KeyError, TypeError, RecursionError):
        return False
    return listed == {n: o.sha256 for n, o in originals.items() if n != "manifest.json"}


def _write(folder: Path, name: str, data: bytes) -> None:
    path = folder / name
    path.parent.mkdir(0o700, parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags, 0o600), "wb") as file:
        file.write(data)


_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)  # POSIX only, as these two
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_BY_DESCRIPTOR = os.open in os.supports_dir_fd and os.scandir in os.supports_fd


class _Folder:
    """A folder of the output. On Linux it is its descriptor: an entry is reached from it alone, so
    a folder swapped for a link is never followed. Elsewhere (the tests) it is its path."""

    def __init__(self, path: Path, parent: _Folder | None = None) -> None:
        self._path, self._fd = path, -1
        if _BY_DESCRIPTOR:
            flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW
            if parent is None:
                self._fd = os.open(path, flags)
            else:
                self._fd = os.open(path.name, flags, dir_fd=parent._fd)
        elif path.is_symlink():
            raise _Stop("output_refused")

    def names(self) -> Iterator[str]:
        with os.scandir(self._fd if _BY_DESCRIPTOR else self._path) as found:
            for entry in found:
                yield entry.name

    def stat(self, name: str) -> os.stat_result:
        if _BY_DESCRIPTOR:
            return os.stat(name, dir_fd=self._fd, follow_symlinks=False)
        return os.lstat(self._path / name)

    def open(self, name: str) -> int:
        if _BY_DESCRIPTOR:  # O_NONBLOCK: a pipe put there since the look never holds the engine
            return os.open(name, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK, dir_fd=self._fd)
        return os.open(self._path / name, os.O_RDONLY | getattr(os, "O_BINARY", 0))

    def child(self, name: str) -> _Folder:
        return _Folder(self._path / name, self)

    def close(self) -> None:
        if self._fd >= 0:
            os.close(self._fd)


def _originals(output: Path, check: Callable[[], None]) -> Iterator[tuple[str, _Original]]:
    """Each file of the output, by its path in it, read once. ``_Stop`` refuses all of it."""
    entries = size = 0

    def walk(folder: _Folder, prefix: str, depth: int) -> Iterator[tuple[str, _Original]]:
        nonlocal entries, size
        try:
            for name in folder.names():
                check()
                entries += 1
                if entries > MAX_OUTPUT_FILES:
                    raise _Stop("output_too_large")
                if not _NAME.fullmatch(name):
                    raise _Stop("output_refused")
                mode = folder.stat(name).st_mode
                if stat.S_ISDIR(mode) and depth < MAX_DEPTH:
                    yield from walk(folder.child(name), f"{prefix}{name}/", depth + 1)
                elif stat.S_ISREG(mode):
                    original = _read(folder.open(name), MAX_OUTPUT_BYTES - size, check)
                    size += original.size
                    yield prefix + name, original
                else:
                    raise _Stop("output_refused")
        finally:
            folder.close()

    # The run could write in the two folders above ``output`` too: each is opened from its own
    # parent's descriptor, so a link in the place of any is not followed.
    volume = _Folder(output.parents[1])
    try:
        run = volume.child(output.parent.name)
        try:
            found = run.child(output.name)
        finally:
            run.close()
    finally:
        volume.close()
    yield from walk(found, "", 0)


def _read(descriptor: int, limit: int, check: Callable[[], None]) -> _Original:
    digest, kept, size = hashlib.sha256(), bytearray(), 0
    with os.fdopen(descriptor, "rb", buffering=0) as file:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise _Stop("output_refused")
        while block := file.read(_BLOCK):
            check()
            size += len(block)
            if size > limit:
                raise _Stop("output_too_large")
            digest.update(block)
            if size <= MAX_JSON_BYTES:
                kept += block
    data = bytes(kept) if size <= MAX_JSON_BYTES else None
    return _Original(size, digest.hexdigest(), data)
