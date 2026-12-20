# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Evidence of a hunt session: one file per event, chained by hash, and a manifest at the end.

Verification detects partial changes; the evidence is not tamper-proof. Whoever can write in the
directory can rewrite the end of an open session, or all the files and the manifest. Only a copy
of the manifest hash, kept elsewhere, reveals the latter. NTFS alternate streams are not checked.

An observation can be stored after events that came later than it: it carries where it was accepted,
and ``timeline`` puts it there.

A session without ``manifest_sha256`` has no confirmed seal. Files are not synced to disk: a power
cut can lose the last events.

CCHIA's output, when a session runs it, lives in ``cchia/before`` and ``cchia/after``: every file
under them is hashed into the manifest (``files``, by its relative path), so a changed, added or
removed byte there breaks the seal. Nothing else may be in ``cchia/``. Evidence without ``cchia/``
has the same manifest as before (ADR-009, amended).

A payload that redaction refuses (it was not normalized, or is over the limit of a normalized
event) is never stored, not even in part: the event is ``unserializable``, and its payload says
only the type it had and why (``reason``, one of ``_REASONS``).

An observation is redacted by ``redact_observation``. With a ``RedactionWorker`` (ADR-011 stage
2) that happens in the worker's process, with its deadline. The worker is this session's own: the
store claims it, and a worker already claimed by another store is refused, so the c4 wiring gives
each store a new one. ``stop_redaction`` (an abort, the TTL, the seal) kills it without waiting.
When the deadline passes, the session is closing, or the worker fails, the payload stored is only ``{"evidence_lost": <marker>,
"fingerprint": <fingerprint>}``: the marker says why, and the fingerprint is the one this store
computes, with the key of the normalizer's fingerprints, over the compact JSON of the normalized
event (sorted keys, ASCII escapes). Without a worker the observation is redacted here.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
from collections.abc import Callable, Mapping
from datetime import timezone
from pathlib import Path
from typing import Any

from bladerunner.hunt.clock import Clock, SystemClock
from bladerunner.hunt.redaction import Redacted, Redactor
from bladerunner.hunt.redaction_worker import RedactionLost, RedactionWorker
from bladerunner.hunt.session import SESSION_ID, EvidenceError, SessionInfo


class CchiaOutputTooLarge(EvidenceError):
    """A CCHIA output over its byte limit or the evidence quota: it is not hashed, never sealed."""


_VERSION = 1
_SESSION = "session.json"
_MANIFEST = "manifest.json"
_PARTIAL_MANIFEST = "manifest.partial"
_EVENTS = "events"
_CCHIA = "cchia"
ENGINE_RESTARTED = "engine_restarted"  # the session's engine died and another one found it
CCHIA_PHASES = ("before", "after")
# A hostile CCHIA output cannot make verification walk without end.
_MAX_CCHIA_FILES = 10_000
_MAX_CCHIA_DEPTH = 16

_EVENT_FILE = re.compile(rf"{_EVENTS}/([0-9]{{6}}|[1-9][0-9]{{6,}})\.json")

# What the session says of an observation: where and when it was accepted, and in which state it
# was stored. It is not part of the payload, which comes from the agent.
_OBSERVED = (
    "accepted_seq",
    "accepted_order",
    "accepted_at",
    "accepted_state",
    "stored_state",
    "late",
)
# Said of some observations only: the controller's name of the sensor that read it (TASK-014:
# each sensor of a session has its own container name, so a hand-over's two records of one
# event can be told apart). It is the controller's, never the sensor's text.
_OBSERVED_OPTIONAL = ("sensor",)

_UNSERIALIZABLE = "unserializable"
# Why an event is unserializable: redaction refused its payload, its source or its type; it is over
# the size limit; or JSON could not write it.
_REFUSED_BY_REDACTION = "redaction_refused"
_TOO_LARGE = "too_large"
_REASONS = (_REFUSED_BY_REDACTION, _TOO_LARGE, _UNSERIALIZABLE)
REASONS_NOT_STORED = frozenset(_REASONS)  # for readers of the evidence

# Limit for an event or session.json, in bytes. Redaction accepts 256 Ki bytes of JSON, and at worst
# each byte becomes a fingerprint of 35.
_MAX_SIZE = 32 * 1024 * 1024

# Only the owner can read the evidence. On Windows 0o700 would replace the inherited permissions.
_FOLDER_MODE = 0o777 if os.name == "nt" else 0o700


# Not None, which is what a session without a confirmed seal has.
_NO_OUTSIDE_HASH: Any = object()


class EvidenceStore:
    """The only writer of a session's evidence. It can be used from several threads."""

    def __init__(
        self,
        root: Path,
        info: SessionInfo,
        *,
        clock: Clock | None = None,
        redaction: RedactionWorker | None = None,
    ) -> None:
        # The id becomes a directory name.
        if not SESSION_ID.fullmatch(info.session_id):
            raise ValueError("invalid session_id")
        self._session_id = info.session_id
        self._path = Path(os.path.abspath(root)) / info.session_id
        self._clock = clock or SystemClock()
        self._key = secrets.token_bytes(
            32
        )  # of the fingerprints, in redaction and in the normalizer
        self._redactor = Redactor(self._key)
        if redaction is not None:
            redaction._claim()  # one worker per session: a worker of another one is refused
        self._worker = redaction
        self._lock = threading.RLock()
        # Redaction of hostile data keeps the interpreter busy, so a session redacts one observation
        # at a time. Each one has its own lock: no session waits for another. Its cost is bounded by
        # the limit of an input. A signal handler can need it again: it is an RLock.
        self._redacting = threading.RLock()
        self._hashes: dict[str, str] = {}  # of every file, in the order they were written
        self._head = ""  # the last of them
        self._cchia: dict[str, str] = {}  # of CCHIA's files: in the manifest, not in the chain

        redacted = self._redactor.redact(info.model_dump(mode="json"))
        if redacted.refused:
            raise ValueError("the session info is over the limit of what redaction accepts")
        session = _encode(redacted.content)
        try:
            self._path.parent.mkdir(_FOLDER_MODE, parents=True, exist_ok=True)
            self._path.mkdir(_FOLDER_MODE)  # fails if the session already has a writer
            (self._path / _EVENTS).mkdir(_FOLDER_MODE)
        except OSError as exc:
            raise EvidenceError("cannot create the evidence directory") from exc
        self._write(_SESSION, session)
        self._ready = True

    def fingerprint(self, text: str) -> str:
        """The HMAC-SHA256 of ``text`` with the key of this session's redaction, as it writes it."""
        digest = hmac.new(self._key, text.encode(errors="surrogatepass"), hashlib.sha256)
        return f"secret:hmac-sha256:{digest.hexdigest()[:16]}"

    def redact(self, payload: object) -> Redacted:
        """Do the slow part of ``append`` before it, without the lock that writes take."""
        with self._redacting:
            return self._redactor.redact(payload)

    def redact_observation(
        self, payload: object, stop: Callable[[], bool] | None = None
    ) -> Redacted:
        """Redact an observation, in the worker if there is one. ``stop`` says the session is
        closing: the worker is then given up at once. Never raises for the worker."""
        if self._worker is None:
            return self.redact(payload)
        try:
            return self._worker.redact(self._key, payload, stop=stop)
        except RedactionLost as lost:
            return self._lost(payload, lost.marker)

    def redact_cchia(
        self,
        worker: RedactionWorker,
        payload: object,
        stop: Callable[[], bool],
        *,
        max_size: int,
        deadline_s: float,
    ) -> Redacted:
        """Redact a file of CCHIA's output with this session's key, in ``worker``, the pass's own
        (ADR-017, amendment 1, point 5); ``RedactionLost`` if it fails or ``stop`` says so."""
        return worker.redact(
            self._key, payload, stop=stop, max_size=max_size, deadline_s=deadline_s
        )

    def stop_redaction(self) -> None:
        """Kill this session's redaction worker, without waiting: it is sealed, aborted or past
        its TTL. No lock: an abort calls it."""
        if self._worker is not None:
            self._worker.close()

    def _lost(self, payload: object, marker: str) -> Redacted:
        """What is stored for an observation that was not redacted: the marker and its
        fingerprint, computed here."""
        try:
            text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        except (TypeError, ValueError, RecursionError):
            text = ""
        return Redacted({"evidence_lost": marker, "fingerprint": self.fingerprint(text)})

    def append(
        self,
        source: str,
        type: str,
        payload: object,
        observed: Mapping[str, object] | None = None,
    ) -> str:
        """Store an event and return its citation. Only a disk failure is an error.

        Data that cannot be stored is replaced by an ``unserializable`` event. ``observed`` is what
        the session says of an observation, and it is stored next to the payload.
        """
        redacted = payload if isinstance(payload, Redacted) else self._redactor.redact(payload)
        with self._lock:
            self._begin()
            seq = len(self._hashes)  # session.json takes the place of event 0
            citation = f"{_EVENTS}/{seq:06d}"
            event: dict[str, object] = {
                "v": _VERSION,
                "seq": seq,
                "session_id": self._session_id,
                "recorded_at": self._clock.now().astimezone(timezone.utc).isoformat(),
                "prev_hash": self._head,
            }
            if observed is not None:
                event.update({name: observed[name] for name in _OBSERVED})
                event.update({n: observed[n] for n in _OBSERVED_OPTIONAL if n in observed})
            labels = self._redactor.redact(source), self._redactor.redact(type)
            reason = None
            if redacted.refused or any(label.refused for label in labels):
                reason = _REFUSED_BY_REDACTION
            else:
                event["source"], event["type"] = (label.content for label in labels)
                event["payload"] = redacted.content
                try:
                    data = _encode(event)
                except (TypeError, ValueError, RecursionError):
                    reason = _UNSERIALIZABLE
                else:
                    reason = _TOO_LARGE if len(data) > _MAX_SIZE else None
            if reason is not None:
                event["source"] = self._redact_label(source)
                event["type"] = _UNSERIALIZABLE
                event["payload"] = {"type": self._redact_label(type), "reason": reason}
                data = _encode(event)
            self._write(f"{citation}.json", data)
            self._ready = True
            return citation

    def seal(self) -> str:
        """Write the manifest, accept no more events and return the manifest's SHA-256."""
        self.stop_redaction()
        with self._lock:
            self._begin()
            manifest = _manifest(self._session_id, self._head, {**self._hashes, **self._cchia})
            digest = self._write(_PARTIAL_MANIFEST, _encode(manifest))
            # Renaming is the last step, so an interrupted seal never looks like a finished one.
            try:
                if os.path.lexists(self._path / _MANIFEST):
                    raise FileExistsError(_MANIFEST)
                os.rename(self._path / _PARTIAL_MANIFEST, self._path / _MANIFEST)
            except OSError as exc:
                raise EvidenceError(f"cannot write {_MANIFEST}") from exc
            return digest

    def cchia_output(self, phase: str) -> Path:
        """Where CCHIA writes its ``phase`` run (``before`` or ``after``). It is not created here:
        the runner creates it, and refuses one that exists. ``cchia/`` itself is."""
        _check_phase(phase)
        with self._lock:
            if not self._ready:
                raise EvidenceError("the evidence is sealed, or a write is in progress or failed")
            try:
                (self._path / _CCHIA).mkdir(_FOLDER_MODE, exist_ok=True)
            except OSError as exc:
                raise EvidenceError(f"cannot create {_CCHIA}/") from exc
            return self._path / _CCHIA / phase

    def add_cchia(self, phase: str, *, max_bytes: int | None = None) -> dict[str, str]:
        """Hash every file CCHIA left in ``cchia/<phase>`` into the manifest, and return them.

        A link, a special file or an output over the limits raises ``EvidenceError``: such an
        output can never verify, and the caller records that CCHIA gave no evidence. Files over
        ``max_bytes`` in all, or that ``_take_cchia`` refuses, raise ``CchiaOutputTooLarge``.
        """
        _check_phase(phase)
        with self._lock:
            if not self._ready:
                raise EvidenceError("the evidence is sealed, or a write is in progress or failed")
            problems: list[str] = []
            try:
                found = _cchia_phase(self._path, self._path / _CCHIA / phase, problems)
            except OSError as exc:
                raise EvidenceError(f"cannot read {_CCHIA}/{phase}") from exc
            if problems:
                raise EvidenceError(f"{_CCHIA}/{phase}: not only regular files, or too many")
            try:
                size = sum(os.lstat(self._path / name).st_size for name in found)
            except OSError as exc:
                raise EvidenceError(f"cannot read {_CCHIA}/{phase}") from exc
            if max_bytes is not None and size > max_bytes:
                raise CchiaOutputTooLarge(f"{_CCHIA}/{phase}: over {max_bytes} bytes")
            self._take_cchia(size)
            self._cchia.update(found)
            return dict(found)

    def _take_cchia(self, size: int) -> None:
        """Count ``size`` bytes of CCHIA output in the evidence; ``CchiaOutputTooLarge`` if they do
        not fit. Here, nothing: a store with a quota counts them."""

    def chain_head(self) -> tuple[int, str]:
        """The number and SHA-256 of the last event written. Event 0 is ``session.json``."""
        with self._lock:
            return len(self._hashes) - 1, self._head

    def verify_prefix(self, upto: int) -> str | None:
        """See the function of the same name. It reads the disk, never what is in memory."""
        return verify_prefix(self._path, upto)

    def read_event(self, seq: int) -> tuple[str, dict[str, object]]:
        """See the function of the same name. It reads the disk, never what is in memory."""
        return read_event(self._path, seq)

    def _begin(self) -> None:
        """Accept nothing more until the operation ends, which it may never do.

        After an interrupted write nobody knows what is on disk.
        """
        if not self._ready:
            raise EvidenceError("the evidence is sealed, or a write is in progress or failed")
        self._ready = False

    def _redact_label(self, label: object) -> str:
        redacted = self._redactor.redact(label).content
        return redacted[:1000] if type(redacted) is str else _UNSERIALIZABLE

    def _write(self, name: str, data: bytes) -> str:
        try:
            _write_new(self._path / name, data)
        except OSError as exc:
            raise EvidenceError(f"cannot write {name}") from exc
        self._head = self._hashes[name] = hashlib.sha256(data).hexdigest()
        return self._head


def declare_restart(
    path: Path, payload: Mapping[str, object], *, clock: Clock | None = None
) -> tuple[str, int] | None:
    """Chain an ``engine_restarted`` event to the evidence at ``path``, whose writer died with the
    session open, and return its citation and the bytes written (0 if its last event already is
    one). Only for a process that knows the writer is gone: a session has one writer at a time.

    It seals nothing: an interrupted session never looks like one that closed. None, and nothing
    written, if the session is sealed, its chain is not intact (the writer died in a write, or the
    evidence was changed), it is a link, or the disk fails. ``payload`` is the caller's fixed
    codes, stored as given: nothing here redacts it.

    The event is written whole beside the session's folder and then placed under its name at once,
    never over a file: a disk that fills up, or a process that dies at any point, leaves the chain
    as it was or with the whole event. A file left beside it is removed by the next call.
    """
    path = Path(os.path.abspath(path))
    partial = path.with_name(f".{path.name}.{ENGINE_RESTARTED}.partial")
    last: dict[str, object] = {}

    def keep(_: int, event: dict[str, object]) -> None:
        last.clear()
        last.update(event)

    try:
        _discard(partial)
        if any(is_link(folder) for folder in (path, path / _EVENTS)):
            return None
        if os.path.lexists(path / _MANIFEST):
            return None
        seq, _ = chain_head(path)
        head = verify_prefix(path, seq, visit=keep)
        if head is None:
            return None
        if (last.get("source"), last.get("type")) == ("session", ENGINE_RESTARTED):
            return f"{_EVENTS}/{seq:06d}", 0
        citation = f"{_EVENTS}/{seq + 1:06d}"
        data = _encode(
            {
                "v": _VERSION,
                "seq": seq + 1,
                "session_id": path.name,
                "recorded_at": (clock or SystemClock()).now().astimezone(timezone.utc).isoformat(),
                "prev_hash": head,
                "source": "session",
                "type": ENGINE_RESTARTED,
                "payload": dict(payload),
            }
        )
        try:
            _write_new(partial, data)
            _sync(partial)
            os.link(partial, path / f"{citation}.json")  # at once, and it never replaces a file
        except OSError:
            _discard(partial)
            return None
        _discard(partial)
    except (EvidenceError, OSError):
        return None
    return citation, len(data)


def verify_evidence(
    path: Path, *, expected_manifest_sha256: str | None = _NO_OUTSIDE_HASH
) -> list[str]:
    """Return the problems found, one per line. Never raises; an empty list means intact.

    Without ``expected_manifest_sha256``, a copy of the hash kept outside the evidence, a
    rewritten manifest is not detected. Passing None is a problem: the session that it comes
    from has no confirmed seal.
    """
    problems: list[str] = []
    if expected_manifest_sha256 is None:
        problems.append(
            f"{_MANIFEST}: its expected hash is None, the session has no confirmed seal"
        )
    try:
        _verify(Path(os.path.abspath(path)), expected_manifest_sha256, problems)
    except Exception as exc:  # noqa: BLE001 - any failure means that it is not intact
        problems.append(f"verification stopped: {type(exc).__name__}: {exc}")
    return problems


def timeline(path: Path, *, source: str | None = None) -> list[dict[str, Any]]:
    """The events of a session in the order in which they happened; with ``source``, only its own.

    It is the order of the chain, except that each observation goes where it was accepted: before
    the events written while it was being redacted. Files that cannot be read are left out, so
    check the evidence with ``verify_evidence`` first. A type means nothing without its source:
    ``source="session"`` gives the events that the session wrote about itself.
    """
    events = []
    for entry in (Path(os.path.abspath(path)) / _EVENTS).iterdir():
        event = _read(entry)[1]
        if type(event.get("seq")) is int and (source is None or event.get("source") == source):
            events.append(event)

    def order(event: dict[str, Any]) -> tuple[int, int, int]:
        accepted, number = event.get("accepted_seq"), event.get("accepted_order")
        if type(accepted) is int and type(number) is int:
            return accepted, 0, number
        return event["seq"], 1, 0

    return sorted(events, key=order)


def _verify(path: Path, expected_manifest: str | None, problems: list[str]) -> None:
    for folder in (path, path / _EVENTS):
        if is_link(folder) or not folder.is_dir():
            problems.append(f"{folder.name!r}: missing, or not a directory")
            return

    # Only files found on disk are opened, never a path taken from their content.
    found = set()
    cchia: dict[str, str] = {}
    for entry in sorted([*path.iterdir(), *(path / _EVENTS).iterdir()]):
        name = entry.relative_to(path).as_posix()
        is_known = name in (_SESSION, _MANIFEST) or _EVENT_FILE.fullmatch(name)
        if is_known and entry.is_file() and not is_link(entry):
            found.add(name)
        elif name == _CCHIA and entry.is_dir() and not is_link(entry):
            cchia = _cchia_files(path, problems)
        elif name != _EVENTS:
            problems.append(f"{name!r}: unexpected")

    session_id = path.name
    hashes: dict[str, str] = {}
    head = ""
    if _SESSION in found:
        head, session = _read(path / _SESSION)
        hashes[_SESSION] = head
        if session.get("session_id") != session_id:
            problems.append(f"{_SESSION}: damaged, or from another session")
    else:
        problems.append(f"{_SESSION}: missing")

    previous = 0
    for name in sorted(found - {_SESSION, _MANIFEST}, key=lambda name: (len(name), name)):
        seq = int(Path(name).stem)
        if seq != previous + 1:
            problems.append(f"{name}: its number does not follow the previous one")
        previous = seq
        previous_hash = head
        head, event = _read(path / name)
        hashes[name] = head
        if not _follows(event, seq, session_id, previous_hash):
            problems.append(f"{name}: damaged, or does not follow the previous file")

    if _MANIFEST not in found:
        problems.append(f"{_MANIFEST}: missing, the session is not sealed")
        return
    # Its only valid content is known, so it is compared and never parsed.
    valid = _encode(_manifest(session_id, head, {**hashes, **cchia}))
    manifest = _read_up_to(len(valid), path / _MANIFEST)
    if manifest != valid:
        problems.append(f"{_MANIFEST}: damaged, or does not match the files")
    digest = hashlib.sha256(manifest).hexdigest()
    if expected_manifest not in (None, _NO_OUTSIDE_HASH, digest):
        problems.append(f"{_MANIFEST}: does not have the expected hash")


def _check_phase(phase: object) -> None:
    if phase not in CCHIA_PHASES:
        raise ValueError(f"phase must be one of {', '.join(CCHIA_PHASES)}")


def _cchia_files(path: Path, problems: list[str]) -> dict[str, str]:
    """The hashes of the files under ``cchia/before`` and ``cchia/after``; anything else there is
    unexpected."""
    hashes: dict[str, str] = {}
    for entry in sorted((path / _CCHIA).iterdir()):
        if entry.name in CCHIA_PHASES and entry.is_dir() and not is_link(entry):
            hashes.update(_cchia_phase(path, entry, problems))
        else:
            problems.append(f"{entry.relative_to(path).as_posix()!r}: unexpected")
    return hashes


def _cchia_phase(path: Path, folder: Path, problems: list[str]) -> dict[str, str]:
    """Hash every regular file under ``folder``, by its path relative to ``path``. Links, special
    files and whatever goes past the limits are problems; links are never followed."""
    hashes: dict[str, str] = {}
    pending = [(folder, 0)]
    while pending:
        current, depth = pending.pop()
        for entry in sorted(current.iterdir()):
            name = entry.relative_to(path).as_posix()
            if is_link(entry):
                problems.append(f"{name!r}: unexpected")
            elif entry.is_dir() and depth < _MAX_CCHIA_DEPTH:
                pending.append((entry, depth + 1))
            elif entry.is_file() and len(hashes) < _MAX_CCHIA_FILES:
                hashes[name] = _hash_file(entry)
            else:
                problems.append(f"{name!r}: unexpected")
    return hashes


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for block in iter(lambda: file.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _follows(event: dict[str, object], seq: int, session_id: str, prev_hash: object) -> bool:
    """Whether an event says that it is number ``seq`` and comes after ``prev_hash``."""
    link = {"v": _VERSION, "seq": seq, "session_id": session_id, "prev_hash": prev_hash}
    return all(event.get(field) == value for field, value in link.items())


def chain_head(path: Path) -> tuple[int, str]:
    """The number and SHA-256 of the last event on disk. Event 0 is ``session.json``.

    It follows the highest event number on disk and checks neither the chain nor the links.
    A decision that must be trusted uses ``verify_prefix``.
    """
    path = Path(os.path.abspath(path))
    try:
        numbers = [
            int(entry.stem)
            for entry in (path / _EVENTS).iterdir()
            if _EVENT_FILE.fullmatch(f"{_EVENTS}/{entry.name}")
        ]
        seq = max(numbers, default=0)
        name = f"{_EVENTS}/{seq:06d}.json" if seq else _SESSION
        return seq, _read(path / name)[0]
    except OSError as exc:
        raise EvidenceError("cannot read the evidence") from exc


def verify_prefix(
    path: Path, upto: int, *, visit: Callable[[int, dict[str, object]], None] | None = None
) -> str | None:
    """The SHA-256 of event ``upto`` if events 0..``upto`` are intact on disk, otherwise None.

    Later events are not read, and each event is read once. ``visit``, if given, is called with the
    number and content of each event as it is read, so a caller can look for one without reading
    the evidence again; what it saw counts only if the result is the hash it expects. It never
    raises: whatever cannot be read is not intact.
    None covers a missing, unreadable or altered event before ``upto``, and any broken link. An
    altered event ``upto`` still gives a hash, a different one: the caller MUST compare the result
    with the hash it expects, the one that was signed.
    """
    if type(upto) is not int or upto < 0:
        return None
    try:
        return _verify_prefix(Path(os.path.abspath(path)), upto, visit)
    except (OSError, ValueError, RecursionError):
        return None


def _verify_prefix(
    path: Path, upto: int, visit: Callable[[int, dict[str, object]], None] | None = None
) -> str | None:
    for folder in (path, path / _EVENTS):
        if is_link(folder) or not folder.is_dir():
            return None
    digest, session_id = "", path.name
    # Lazily, so that a huge ``upto`` stops at the first file that is missing.
    for seq in range(upto + 1):
        entry = path / (_SESSION if seq == 0 else f"{_EVENTS}/{seq:06d}.json")
        if is_link(entry) or not entry.is_file():
            return None
        previous = digest
        digest, event = _read(entry)
        if visit is not None:
            visit(seq, event)
        if seq == 0:
            if event.get("session_id") != session_id:
                return None
        elif not _follows(event, seq, session_id, previous):
            return None
    return digest


def read_event(path: Path, seq: int) -> tuple[str, dict[str, object]]:
    """The SHA-256 of event ``seq`` and its content, read from the same bytes.

    It checks nothing else: the content is empty if it is not a JSON object, and only a hash that
    is compared with an expected one says that it was not altered. Raises ``OSError`` if the event
    cannot be read, and ``ValueError`` if ``seq`` is not the number of an event.
    """
    if type(seq) is not int or seq < 0:
        raise ValueError("seq must be the number of an event")
    path = Path(os.path.abspath(path))
    return _read(path / (_SESSION if seq == 0 else f"{_EVENTS}/{seq:06d}.json"))


def _manifest(session_id: str, head: str, hashes: dict[str, str]) -> dict[str, object]:
    return {"v": _VERSION, "session_id": session_id, "chain_head": head, "files": hashes}


def _encode(content: object) -> bytes:
    text = json.dumps(content, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return text.encode("ascii")


def _write_new(path: Path, data: bytes) -> None:
    with open(path, "xb") as file:  # never over a file that is there
        file.write(data)


def _sync(path: Path) -> None:
    with open(path, "rb+") as file:
        os.fsync(file.fileno())


def _discard(path: Path) -> None:
    """Remove a file that may be there. One that stays is beside the evidence, never part of it."""
    with contextlib.suppress(OSError):
        os.unlink(path)


def _read(path: Path) -> tuple[str, dict[str, object]]:
    """The SHA-256 of a file and its content, which is empty if it is not valid."""
    data = _read_up_to(_MAX_SIZE, path)
    try:
        content = json.loads(data) if len(data) <= _MAX_SIZE else None
    except (ValueError, RecursionError):
        content = None
    return hashlib.sha256(data).hexdigest(), content if isinstance(content, dict) else {}


def _read_up_to(size: int, path: Path) -> bytes:
    """Read a file, or one byte more than ``size`` if it is larger."""
    with open(path, "rb") as file:
        # Python reserves all the memory it is asked for, so do not ask for more than there is.
        return file.read(min(size, path.stat().st_size) + 1)


def is_link(path: Path) -> bool:
    """Whether it is a symbolic link or, on Windows, a junction."""
    try:
        os.readlink(path)
    except (OSError, ValueError):
        return False
    return True
