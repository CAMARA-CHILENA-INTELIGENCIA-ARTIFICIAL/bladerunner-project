# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Evidence of a hunt session: one file per event, chained by hash, and a manifest at the end.

Verification detects partial changes; the evidence is not tamper-proof. Whoever can write in the
directory can rewrite the end of an open session, or all the files and the manifest. Only a copy
of the manifest hash, kept elsewhere, reveals the latter.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
from collections.abc import Mapping
from contextlib import suppress
from datetime import timezone
from pathlib import Path

from bladerunner.hunt.clock import Clock, SystemClock
from bladerunner.hunt.redaction import Redactor
from bladerunner.hunt.session import EvidenceError, SessionInfo

_VERSION = 1
_SESSION = "session.json"
_MANIFEST = "manifest.json"
_EVENTS = "events"

_SESSION_ID = re.compile(r"hs-[0-9a-f]{16}")
_EVENT_FILE = re.compile(rf"{_EVENTS}/([0-9]{{6}}|[1-9][0-9]{{6,}})\.json")

_UNSERIALIZABLE = "unserializable"
# What redaction and serialization raise for data they refuse.
_REFUSED = (TypeError, ValueError, RecursionError)


class EvidenceStore:
    """The only writer of a session's evidence. It can be used from several threads."""

    def __init__(self, root: Path, info: SessionInfo, *, clock: Clock | None = None) -> None:
        # The id becomes a directory name.
        if not _SESSION_ID.fullmatch(info.session_id):
            raise ValueError("invalid session_id")
        self._session_id = info.session_id
        self._path = root / info.session_id
        self._clock = clock or SystemClock()
        self._redactor = Redactor(secrets.token_bytes(32))
        self._lock = threading.RLock()
        self._hashes: dict[str, str] = {}  # of every file, in the order they were written
        self._head = ""  # the last of them

        session = _encode(self._redactor.redact(info.model_dump(mode="json")))
        try:
            root.mkdir(parents=True, exist_ok=True)
            self._path.mkdir()  # fails if the session already has a writer
            (self._path / _EVENTS).mkdir()
        except OSError as exc:
            raise EvidenceError("cannot create the evidence directory") from exc
        self._write(_SESSION, session)
        self._ready = True

    def append(self, source: str, type: str, payload: Mapping[str, object]) -> str:
        """Store an event and return its citation. Only a disk failure is an error.

        Data that cannot be stored is replaced by an ``unserializable`` event.
        """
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
            try:
                event["source"] = self._redactor.redact(source)
                event["type"] = self._redactor.redact(type)
                event["payload"] = self._redactor.redact(payload)
                data = _encode(event)
            except _REFUSED:
                event["source"] = self._redact_label(source)
                event["type"] = _UNSERIALIZABLE
                event["payload"] = {"type": self._redact_label(type)}
                data = _encode(event)
            self._write(f"{citation}.json", data)
            self._ready = True
            return citation

    def seal(self) -> str:
        """Write the manifest, accept no more events and return the manifest's SHA-256."""
        with self._lock:
            self._begin()
            manifest = _manifest(self._session_id, self._head, self._hashes)
            try:
                return self._write(_MANIFEST, _encode(manifest))
            except BaseException:
                # The caller never got the hash, so this must not look like a finished seal.
                with suppress(OSError):
                    (self._path / _MANIFEST).unlink()
                raise

    def _begin(self) -> None:
        """Accept nothing more until the operation ends, which it may never do.

        After an interrupted write nobody knows what is on disk.
        """
        if not self._ready:
            raise EvidenceError("the evidence is sealed, or a write is in progress or failed")
        self._ready = False

    def _redact_label(self, label: object) -> str:
        try:
            redacted = self._redactor.redact(label)
        except _REFUSED:
            redacted = None
        return redacted if isinstance(redacted, str) else _UNSERIALIZABLE

    def _write(self, name: str, data: bytes) -> str:
        try:
            with open(self._path / name, "xb") as file:
                file.write(data)
        except OSError as exc:
            raise EvidenceError(f"cannot write {name}") from exc
        self._head = self._hashes[name] = hashlib.sha256(data).hexdigest()
        return self._head


def verify_evidence(path: Path, *, expected_manifest_sha256: str | None = None) -> list[str]:
    """Return the problems found, one per line. Never raises; an empty list means intact.

    Without ``expected_manifest_sha256``, a copy of the hash kept outside the evidence, a
    rewritten manifest is not detected.
    """
    problems: list[str] = []
    try:
        _verify(Path(os.path.abspath(path)), expected_manifest_sha256, problems)
    except Exception as exc:  # noqa: BLE001 - any failure means that it is not intact
        problems.append(f"verification stopped: {type(exc).__name__}: {exc}")
    return problems


def _verify(path: Path, expected_manifest: str | None, problems: list[str]) -> None:
    for folder in (path, path / _EVENTS):
        if _is_link(folder) or not folder.is_dir():
            problems.append(f"{folder.name!r}: missing, or not a directory")
            return

    # Only files found on disk are opened, never a path taken from their content.
    found = set()
    for entry in sorted([*path.iterdir(), *(path / _EVENTS).iterdir()]):
        name = entry.relative_to(path).as_posix()
        is_known = name in (_SESSION, _MANIFEST) or _EVENT_FILE.fullmatch(name)
        if is_known and entry.is_file() and not _is_link(entry):
            found.add(name)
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

    for name in sorted(found - {_SESSION, _MANIFEST}, key=lambda name: (len(name), name)):
        link = {
            "v": _VERSION,
            "seq": int(Path(name).stem),
            "session_id": session_id,
            "prev_hash": head,
        }
        head, event = _read(path / name)
        hashes[name] = head
        if any(event.get(field) != value for field, value in link.items()):
            problems.append(f"{name}: damaged, or does not follow the previous file")

    if _MANIFEST not in found:
        problems.append(f"{_MANIFEST}: missing, the session is not sealed")
        return
    manifest_hash, manifest = _read(path / _MANIFEST)
    if expected_manifest is not None and manifest_hash != expected_manifest:
        problems.append(f"{_MANIFEST}: does not have the expected hash")
    if manifest != _manifest(session_id, head, hashes):
        problems.append(f"{_MANIFEST}: damaged, or does not match the files")
        listed = manifest.get("files")
        if isinstance(listed, dict):
            for name in sorted(listed.keys() | hashes.keys()):
                if listed.get(name) != hashes.get(name):
                    problems.append(f"{name!r}: does not match the manifest")


def _manifest(session_id: str, head: str, hashes: dict[str, str]) -> dict[str, object]:
    return {"v": _VERSION, "session_id": session_id, "chain_head": head, "files": hashes}


def _encode(content: object) -> bytes:
    text = json.dumps(content, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return text.encode("ascii")


def _read(path: Path) -> tuple[str, dict[str, object]]:
    """The SHA-256 of a file and its content, which is empty if it is not a JSON object."""
    data = path.read_bytes()
    try:
        content = json.loads(data)
    except (ValueError, RecursionError):
        content = None
    return hashlib.sha256(data).hexdigest(), content if isinstance(content, dict) else {}


def _is_link(path: Path) -> bool:
    """Whether it is a symbolic link or, on Windows, a junction."""
    try:
        os.readlink(path)
    except (OSError, ValueError):
        return False
    return True
