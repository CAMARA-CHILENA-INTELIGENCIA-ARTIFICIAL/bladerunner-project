# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The controller's side of a sensor event (ADR-014 as amended on 2026-12-10).

The controller container parses everything hostile before it is an event; the engine container
only stores events. ``SensorIngest`` is what the sensor stream reader (``pods/log``, block e,
TASK-014) calls for each observation:

1. the normalizer (``hunt.events``) makes the bounded event, with this session's keyed
   fingerprints, and the directed-text filter adds its signals, as a session does in process;
2. the session's **own** ``RedactionWorker`` (ADR-011 stage 2, a child process with an empty
   environment that never opens the ServiceAccount token) redacts it with the session's key; a
   lost or refused redaction sends only the normalizer's shape with an empty ``fields``, the
   reason in ``limits_hit`` and, for a loss, the marker and the fingerprint of the event;
3. one ``session.record`` request carries it to the engine over the engine's socket, with a
   deadline (``engine_caller``). A refusal of the engine is raised with its code.

``open`` gives a session its key and worker; ``close`` kills the worker without waiting, and
an observation for a session that is not open raises ``KeyError``. At most ``max_sessions``
sessions are open at a time.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import socket
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Final

from bladerunner.controller.wire import DEFAULT_DEADLINE_S, WireError, call
from bladerunner.hunt.events.normalizer import normalize
from bladerunner.hunt.redaction import Redacted
from bladerunner.hunt.redaction_worker import RedactionLost, RedactionWorker

# The directed-text filter of the in-process session, reused so both paths make the same event;
# session.py is at its size cap and cannot export it under another name.
from bladerunner.hunt.session import _with_signals

MAX_SESSIONS: Final = 16
_CODE: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
REDACTION_REFUSED: Final = "redaction_refused"
EVIDENCE_LOST: Final = "evidence_lost"

Send = Callable[[str, Mapping[str, object]], object]


def engine_caller(
    connect: Callable[[], socket.socket], deadline_s: float = DEFAULT_DEADLINE_S
) -> Send:
    """One request to the engine per call, on a new connection, within ``deadline_s``."""

    def send(kind: str, args: Mapping[str, object]) -> object:
        with connect() as conn:
            return call(conn, kind, args, deadline_s=deadline_s)

    return send


@dataclass
class _Session:
    worker: RedactionWorker
    key: bytes = field(default_factory=lambda: secrets.token_bytes(32))
    closing: threading.Event = field(default_factory=threading.Event)

    def fingerprint(self, text: str) -> str:
        digest = hmac.new(self.key, text.encode(errors="surrogatepass"), hashlib.sha256)
        return f"secret:hmac-sha256:{digest.hexdigest()[:16]}"


def _empty(source: str, kind: str, reason: str, fields: Mapping[str, object]) -> dict[str, object]:
    return {
        "v": 1,
        "source": source,
        "type": kind,
        "fields": dict(fields),
        "signals": [],
        "limits_hit": [reason],
    }


class SensorIngest:
    """Normalizes and redacts each observation of a session, and sends it to the engine."""

    def __init__(
        self,
        send: Send,
        *,
        worker_factory: Callable[[], RedactionWorker] = RedactionWorker,
        max_sessions: int = MAX_SESSIONS,
    ) -> None:
        if type(max_sessions) is not int or max_sessions <= 0:
            raise ValueError("max_sessions must be a positive integer")
        self._send = send
        self._worker_factory = worker_factory
        self._max = max_sessions
        self._lock = threading.Lock()
        self._sessions: dict[str, _Session] = {}

    def open(self, session_id: str) -> None:
        """Give ``session_id`` its own fingerprint key and redaction worker."""
        with self._lock:
            if session_id in self._sessions:
                raise ValueError("the session is open already")
            if len(self._sessions) >= self._max:
                raise ValueError(f"{self._max} sessions are open")
            worker = self._worker_factory()
            worker._claim()  # one worker per session, as the evidence store claims it
            self._sessions[session_id] = _Session(worker)

    def sessions(self) -> list[str]:
        """The ids of the open sessions, in the order they were opened."""
        with self._lock:
            return list(self._sessions)

    def worker(self, session_id: str) -> RedactionWorker:
        """The redaction worker of the open session ``session_id``."""
        with self._lock:
            return self._sessions[session_id].worker

    def close(self, session_id: str) -> None:
        """Kill the session's worker without waiting; nothing more is taken for it."""
        with self._lock:
            session = self._sessions.pop(session_id, None)
        if session is not None:
            session.closing.set()
            session.worker.close()

    def _event(
        self, session: _Session, source: str, kind: str, payload: object, at: object
    ) -> object:
        normalized = _with_signals(
            normalize(source, kind, payload, fingerprint=session.fingerprint, observed_at=at)
        )
        try:
            redacted: Redacted = session.worker.redact(
                session.key, normalized.event, stop=session.closing.is_set
            )
        except RedactionLost as lost:
            text = json.dumps(
                normalized.event, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            )
            marker = {"evidence_lost": lost.marker, "fingerprint": session.fingerprint(text)}
            return _empty(source, kind, EVIDENCE_LOST, marker)
        if redacted.refused:
            return _empty(source, kind, REDACTION_REFUSED, {})
        return redacted.content

    def status(self, session_id: str, sensor: str, status: str, reason: str) -> object:
        """Declare the session's ``sensor`` (a generation's, ``br-sensor-<session>[-<n>]``)
        ``DEGRADED`` or ``UNAVAILABLE`` with a fixed code (the stream reader's, TASK-014 E4;
        never the sensor's text)."""
        if status not in ("DEGRADED", "UNAVAILABLE") or not _CODE.fullmatch(reason):
            raise ValueError("a status is DEGRADED or UNAVAILABLE with an identifier code")
        args = {"session_id": session_id, "sensor": sensor, "status": status, "reason": reason}
        return self._send("session.sensor_status", args)

    def sensor_attached(self, session_id: str, sensor: str, target_container: str) -> object:
        """Name in the evidence a signed extension's fresh sensor and its target container."""
        args = {"session_id": session_id, "sensor": sensor, "target_container": target_container}
        reply = self._send("session.sensor_attached", args)
        citation = reply.get("citation") if isinstance(reply, dict) else None
        if not isinstance(citation, str):
            raise WireError("the engine's answer is malformed")
        return citation

    def ingest(
        self,
        session_id: str,
        source: str,
        type: str,
        payload: object,
        observed_at: object = None,
        *,
        sensor: str | None = None,
    ) -> str:
        """Normalize, redact and send one observation; return its citation in the evidence.
        ``sensor``: the controller's name of the sensor container it was read from."""
        with self._lock:
            session = self._sessions[session_id]
        event = self._event(session, source, type, payload, observed_at)
        args: dict[str, object] = {
            "session_id": session_id,
            "source": source,
            "type": type,
            "event": event,
        }
        if sensor is not None:
            args["sensor"] = sensor
        reply = self._send("session.record", args)
        citation = reply.get("citation") if isinstance(reply, dict) else None
        if not isinstance(citation, str):
            raise WireError("the engine's answer is malformed")
        return citation
