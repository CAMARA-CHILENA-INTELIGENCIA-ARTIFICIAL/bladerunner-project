# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The detectors' reader of a session's evidence: only what is new, and only an intact chain.

``EvidenceReader.read_new`` returns the events written since its last call, up to a head the
reader never takes from the disk alone. It has exactly one anchor:

* live evidence: ``head``, the head its caller holds (the session's store ``chain_head``, read
  under the store's lock, so no event is read half written);
* sealed evidence: ``expected_manifest_sha256``, the manifest's hash kept outside the evidence.
  Before anything is read, ``verify_evidence`` checks the whole evidence against it, and the head
  is the manifest's ``chain_head`` and its last event; any file past it is tampering.

Each call:

1. reads the last event it returned again and checks it still has the hash it had: a rewritten
   boundary is tampering;
2. every ``full_check_every`` calls, checks the whole prefix up to that event (``verify_prefix``):
   an event rewritten earlier is tampering too;
3. reads each new event once, checks that it says its number (an exact ``int``), its session and
   the hash of the one before, and that the last one read has the hash of the head. A read that
   stops before the head (at ``max_events`` events or ``max_bytes`` bytes of files, and always
   after at least one event) first follows the links from there to the head without keeping
   anything, so no event is returned that the head does not confirm.

Any failure, of any kind, raises ``EvidenceTampered`` and the reader stays stopped: every later call raises too,
so no verdict is ever made over evidence that was found altered. ``Batch.complete`` says whether a
call reached the head. The reader keeps no payload: each batch is the caller's, and the caller
drops it when it is done.

Each event is classified as ``windows`` does, but the session's own events (``source ==
"session"``, as ``sensors_ready``) are kept, because coverage depends on them. An observation is
kept only if its pair is registered, its payload is a valid normalized event of that pair and its
acceptance time can be read; otherwise it is returned with a ``gap`` of a fixed vocabulary and no
payload, never dropped. Events come in chain order (their number in the hash chain), whatever
the size of a read, so reading in small or large batches gives the same sequence. ``key`` says
where ``timeline`` would place an observation (where it was accepted); a detector that orders by
it must do so over events it already holds. A payload is frozen (mappings and tuples):
``thaw`` gives plain JSON values back.

What the reader returns from an observation is the suspect's data, bounded by the normalizer: it is
compared by the detectors, never followed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any

from bladerunner.hunt.events.normalizer import REGISTERED_PAIRS
from bladerunner.hunt.events.schema import validate_event
from bladerunner.hunt.evidence import (
    REASONS_NOT_STORED,
    read_event,
    verify_evidence,
    verify_prefix,
)
from bladerunner.hunt.session import SESSION_ID, EvidenceError

DEFAULT_FULL_CHECK_EVERY = 30  # with a 2 s runner, the whole prefix about once a minute
DEFAULT_MAX_EVENTS = 4096
DEFAULT_MAX_BYTES = 16 * 1024 * 1024  # of event files kept in one batch
_VERSION = 1
_SESSION = "session"
_UNSERIALIZABLE = "unserializable"
_MARKER_KEYS = frozenset({"type", "reason"})
_LOST_KEYS = frozenset({"evidence_lost", "fingerprint"})
_MAX_STAMP = 64
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_EVENT_NAME = re.compile(r"events/([0-9]{6}|[1-9][0-9]{6,11})\.json", re.ASCII)
_MAX_MANIFEST = 64 * 1024 * 1024
_MICROSECOND = timedelta(microseconds=1)

Head = Callable[[], tuple[int, str]]


class EvidenceTampered(EvidenceError):
    """The evidence is not the chain the reader read, or not a chain at all. It stays stopped."""


@dataclass(frozen=True)
class ReadEvent:
    """One stored event as a detector sees it.

    ``payload`` is the normalized event of an observation, or what the session wrote about itself;
    ``None`` when the event could not be classified, and then ``gap`` says why. ``key`` is its
    place in ``timeline`` order; ``accepted_at`` is in microseconds since the epoch.
    """

    seq: int
    sha256: str
    source: str | None
    type: str | None
    key: tuple[int, int, int]
    accepted_at: int | None
    payload: Mapping[str, Any] | None
    gap: str | None
    sensor: str | None

    @property
    def ref(self) -> str:
        return f"events/{self.seq:06d}"


@dataclass(frozen=True)
class Batch:
    """The events of one read, in ``timeline`` order, and the head they were read up to."""

    events: tuple[ReadEvent, ...]
    head_seq: int
    head_sha256: str
    complete: bool


def _positive(name: str, value: object) -> int:
    if type(value) is not int or value < 1:
        raise ValueError(f"{name} must be a positive int")
    return value


def _is_link(path: Path) -> bool:
    try:
        os.readlink(path)
    except (OSError, ValueError):
        return False
    return True


class EvidenceReader:
    """Reads one session's evidence incrementally. One reader per session; not thread safe."""

    def __init__(
        self,
        path: Path,
        *,
        head: Head | None = None,
        expected_manifest_sha256: str | None = None,
        full_check_every: int = DEFAULT_FULL_CHECK_EVERY,
        max_events: int = DEFAULT_MAX_EVENTS,
        max_bytes: int = DEFAULT_MAX_BYTES,
        follow: bool = True,
    ) -> None:
        """``follow``: after each batch, check the links of what is left up to the head. Without
        it a read costs one batch, however many events wait, and their links and the head are
        checked when a batch reaches them."""
        self._path = Path(os.path.abspath(path))
        if SESSION_ID.fullmatch(self._path.name) is None:
            raise ValueError("not the folder of a session")
        self._full_every = _positive("full_check_every", full_check_every)
        self._max_events = _positive("max_events", max_events)
        self._max_bytes = _positive("max_bytes", max_bytes)
        if (head is None) == (expected_manifest_sha256 is None):
            raise ValueError("give the head the caller holds, or the sealed manifest's hash")
        if expected_manifest_sha256 is not None and (
            type(expected_manifest_sha256) is not str
            or _SHA256.fullmatch(expected_manifest_sha256) is None
        ):
            raise ValueError("expected_manifest_sha256 must be a lowercase SHA-256")
        self._follows = follow
        self._manifest = expected_manifest_sha256
        self._head_of: Head = head if head is not None else self._sealed_head
        self._seq = -1  # nothing read yet, not even session.json
        self._sha = ""
        self._calls = 0
        self._stopped = False

    @property
    def stopped(self) -> bool:
        return self._stopped

    @property
    def position(self) -> tuple[int, str]:
        """The number and hash of the last event read; event 0 is ``session.json``."""
        return self._seq, self._sha

    def read_new(self) -> Batch:
        """The events written since the last call. Raises ``EvidenceTampered``, then always."""
        if self._stopped:
            raise EvidenceTampered("the evidence was found altered; the reader is stopped")
        try:
            return self._read_new()
        except EvidenceTampered:
            self._stopped = True
            raise
        except Exception as exc:
            self._stopped = True
            raise EvidenceTampered("the evidence cannot be read as a chain") from exc

    def _sealed_head(self) -> tuple[int, str]:
        """The manifest's head, once the whole evidence matched the hash kept outside it."""
        if verify_evidence(self._path, expected_manifest_sha256=self._manifest):
            raise self._stop("the sealed evidence does not match its manifest")
        manifest = self._path / "manifest.json"
        with open(manifest, "rb") as file:
            data = file.read(_MAX_MANIFEST + 1)
        if hashlib.sha256(data).hexdigest() != self._manifest:
            raise self._stop("the manifest changed after it was checked")
        content = json.loads(data)
        files, head = content["files"], content["chain_head"]
        numbers = [int(m.group(1)) for m in map(_EVENT_NAME.fullmatch, files) if m is not None]
        seq = max(numbers, default=0)
        if sorted(numbers) != list(range(1, seq + 1)) or type(head) is not str:
            raise self._stop("the manifest does not name a chain")
        head_seq, head_sha = seq, head
        self._head_of = lambda: (head_seq, head_sha)  # checked once; a sealed head never moves
        return head_seq, head_sha

    def _stop(self, why: str) -> EvidenceTampered:
        self._stopped = True
        return EvidenceTampered(why)

    def _read_new(self) -> Batch:
        self._calls += 1
        for folder in (self._path, self._path / "events"):
            if _is_link(folder) or not folder.is_dir():
                raise self._stop("the evidence folder is missing or is a link")
        head = self._head_of()
        if type(head) is not tuple or len(head) != 2:
            raise self._stop("the head is not a number and a hash")
        head_seq, head_sha = head
        if type(head_seq) is not int or type(head_sha) is not str:
            raise self._stop("the head is not a number and a hash")
        if head_seq < max(self._seq, 0):
            raise self._stop("the head went back")
        if self._seq < 0:
            self._start()
        else:
            self._check_boundary()
        events: list[ReadEvent] = []
        size = 0
        while self._seq < head_seq and len(events) < self._max_events:
            event, length = self._next()
            events.append(event)
            size += length
            if size >= self._max_bytes:
                break
        if self._seq < head_seq:
            if self._follows:
                self._follow(head_seq, head_sha)
        elif self._sha != head_sha:
            raise self._stop("the last event is not the head")
        return Batch(tuple(events), self._seq, self._sha, self._seq == head_seq)

    def _follow(self, head_seq: int, head_sha: str) -> None:
        """Check the links from the last event read to the head, keeping nothing."""
        seq, previous = self._seq, self._sha
        while seq < head_seq:
            seq += 1
            digest, content, _ = self._read(seq)
            if not self._links(content, seq, previous):
                raise self._stop(f"events/{seq:06d} does not follow the event before it")
            previous = digest
            del content
        if previous != head_sha:
            raise self._stop("the last event is not the head")

    def _start(self) -> None:
        digest, content, _ = self._read(0)
        if content.get("session_id") != self._path.name:
            raise self._stop("the evidence is of another session")
        self._seq, self._sha = 0, digest

    def _check_boundary(self) -> None:
        if self._read(self._seq)[0] != self._sha:
            raise self._stop("an event already read changed")
        if self._calls % self._full_every == 0 and (
            verify_prefix(self._path, self._seq) != self._sha
        ):
            raise self._stop("the prefix already read is not intact")

    def _read(self, seq: int) -> tuple[str, dict[str, object], int]:
        """The hash, content and size of event ``seq``."""
        name = "session.json" if seq == 0 else f"events/{seq:06d}.json"
        entry = self._path / name
        if _is_link(entry) or not entry.is_file():
            raise self._stop(f"{name} is missing or is a link")
        size = entry.stat().st_size
        digest, content = read_event(self._path, seq)
        return digest, content, size

    def _links(self, content: dict[str, object], seq: int, previous: str) -> bool:
        link = {"v": _VERSION, "seq": seq, "session_id": self._path.name, "prev_hash": previous}
        return all(
            type(content.get(key)) is type(value) and content.get(key) == value
            for key, value in link.items()
        )

    def _next(self) -> tuple[ReadEvent, int]:
        seq = self._seq + 1
        digest, content, size = self._read(seq)
        if not self._links(content, seq, self._sha):
            raise self._stop(f"events/{seq:06d} does not follow the event before it")
        self._seq, self._sha = seq, digest
        return _classify(seq, digest, content), size


def _time(stamp: object) -> int | None:
    """Microseconds since the epoch of an ISO 8601 time with its offset, or None."""
    if type(stamp) is not str or len(stamp) > _MAX_STAMP:
        return None
    try:
        moment = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    if moment.utcoffset() is None:
        return None
    return (moment - _EPOCH) // _MICROSECOND


def _classify(seq: int, digest: str, content: dict[str, Any]) -> ReadEvent:
    source, kind, payload = content.get("source"), content.get("type"), content.get("payload")
    accepted_seq, order = content.get("accepted_seq"), content.get("accepted_order")
    if type(accepted_seq) is int and type(order) is int:
        key, stamp = (accepted_seq, 0, order), content.get("accepted_at")
    else:
        key, stamp = (seq, 1, 0), content.get("recorded_at")
    sensor = content.get("sensor")
    label = source if type(source) is str else None
    name = kind if type(kind) is str else None

    def event(gap: str | None, kept: Mapping[str, Any] | None, time: int | None) -> ReadEvent:
        return ReadEvent(
            seq=seq,
            sha256=digest,
            source=label,
            type=name,
            key=key,
            accepted_at=time,
            payload=None if kept is None else _freeze(kept),
            gap=gap,
            sensor=sensor if type(sensor) is str else None,
        )

    time = _time(stamp)
    if (
        kind == _UNSERIALIZABLE
        and type(payload) is dict
        and payload.keys() == _MARKER_KEYS
        and type(payload["reason"]) is str
        and payload["reason"] in REASONS_NOT_STORED
    ):
        return event("event_not_stored", None, time)
    if type(payload) is dict and payload.keys() == _LOST_KEYS:
        return event("evidence_lost", None, time)
    if source == _SESSION:
        if type(payload) is not dict or time is None:
            return event("invalid_event", None, time)
        return event(None, payload, time)
    if label is None or name is None or (label, name) not in REGISTERED_PAIRS:
        return event("unregistered_pair", None, time)
    if (
        type(payload) is not dict
        or payload.get("source") != source
        or payload.get("type") != kind
        or validate_event(payload)
    ):
        return event("invalid_event", None, time)
    if time is None:
        return event("invalid_acceptance_time", None, None)
    return event(None, payload, time)


def _freeze(value: Any) -> Any:
    """``value`` with every dict a read-only mapping and every list a tuple."""
    if type(value) is dict:
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if type(value) is list:
        return tuple(_freeze(item) for item in value)
    return value


def thaw(value: Any) -> Any:
    """A frozen payload as plain JSON values again (a copy the caller may change)."""
    if isinstance(value, Mapping):
        return {key: thaw(item) for key, item in value.items()}
    if type(value) is tuple:
        return [thaw(item) for item in value]
    return value
