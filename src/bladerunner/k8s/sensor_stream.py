# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The reader of a session's pod sensor stream (TASK-014, E4; block e ruling 4).

It runs in the **controller** container, because the stream is hostile data: the sensor shares
the agent's process namespace, and whatever it prints is read as an attacker could have shaped
it. It reads, through ``pods/log`` (the session's Role names the target pod only, E5), the log of
the session's **own** sensor container ``br-sensor-<session>`` (``log_query``), and gives each
line to ``SensorStream.feed``, which records it through ``record`` (``SensorIngest.ingest``: the
normalizer, the session's redactor, then ``session.record`` in the engine) or declares what went
wrong through ``status`` (``SensorIngest.status``: ``session.sensor_status``, a fixed code).

A line of the pod sensor (``podsensor.sensor``) is one ASCII JSON object with exactly ``seq``,
``ts``, ``source``, ``kind`` and ``data``. What the reader does with it:

* ``(pod, exec)`` and ``(pod, net)`` are recorded as events of source ``pod`` (``net`` is a
  registered pair since E4), with ``ts`` kept as the untrusted ``observed_at``;
* ``(sensors, heartbeat)`` only proves the sensor alive; ``(sensors, sensor_status)`` is recorded
  as the hostile ``(pod, sensor_report)`` text, and a DEGRADED or UNAVAILABLE one is also
  declared with the reader's own code. Nothing in the stream is ever recorded under the source
  ``sensors``, which only the session writes;
* anything else is **rejected** and counted: a line over ``MAX_LINE_BYTES`` (the sensor's own
  cap, its newline counted), bytes that are not ASCII JSON, any other shape, field, source or
  kind, and a ``seq`` that does not rise (a replay). The first rejection declares the sensor
  DEGRADED (``line_rejected``): its data has gaps. The session is never broken by a line.

Gaps and silence are never "clean" (rule 5): a ``seq`` that skips is DEGRADED
(``sequence_gap``); no heartbeat for ``HEARTBEAT_TIMEOUT_S`` (``check``), a terminated sensor
container (``terminated``), a stream that ends or fails (``follow``) are UNAVAILABLE. Each pair of
status and code is declared once per stream.

The engine's limits stay the engine's: the event cap (256 KiB, ``event_too_large``), the evidence
quota (``evidence_quota``: declared once, and the stream records nothing more), and the session's
rate (50 a second, burst 200) and byte limits (``limit_exceeded``: the session declares those
itself). A session the engine or the ingest no longer has (``no_session``, ``KeyError``) closes
the stream, as ``close`` does when the session ends: the sensor keeps running until its fixed
lifetime (4 h), and its output after the close is ignored.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from typing import Final, Protocol

from bladerunner.controller.wire import RequestRefused, WireError
from bladerunner.k8s.client import KubeError

logger = logging.getLogger(__name__)

MAX_LINE_BYTES: Final = 64 * 1024  # podsensor.sensor.MAX_LINE_BYTES, newline counted
HEARTBEAT_TIMEOUT_S: Final = 3 * 30.0  # three of the sensor's heartbeats (HEARTBEAT_S)
POD: Final = "pod"
SENSORS: Final = "sensors"
DEGRADED: Final = "DEGRADED"
UNAVAILABLE: Final = "UNAVAILABLE"

_KEYS: Final = frozenset({"seq", "ts", "source", "kind", "data"})
_RECORDED: Final = frozenset({(POD, "exec"), (POD, "net")})
_SESSION_ID: Final = re.compile(r"^hs-[0-9a-f]{16}$")
_LABEL: Final = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_NAME: Final = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_SEQ_MAX: Final = 2**53 - 1

Record = Callable[[str, str, str, object, object], object]
Status = Callable[[str, str, str], object]


def log_path(namespace: str, pod: str) -> str:
    """The ``pods/log`` path of ``pod``; ``ValueError`` for a name that is not one."""
    if not _LABEL.fullmatch(namespace) or not _NAME.fullmatch(pod):
        raise ValueError("bad namespace or pod name")
    return f"/api/v1/namespaces/{namespace}/pods/{pod}/log"


def log_query(session_id: str) -> dict[str, str]:
    """The query that follows the session's own sensor container, and no other container."""
    if type(session_id) is not str or not _SESSION_ID.fullmatch(session_id):
        raise ValueError("bad session id")
    return {"container": f"br-sensor-{session_id}", "follow": "true"}


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    found: dict[str, object] = {}
    for key, value in pairs:
        if key in found:
            raise ValueError("a key is repeated")
        found[key] = value
    return found


class _Rejected(Exception):
    """A line that is not one the pod sensor writes."""


class SensorStream:
    """One session's sensor stream. See the module."""

    def __init__(
        self,
        session_id: str,
        record: Record,
        status: Status,
        *,
        clock: Callable[[], float] = time.monotonic,
        heartbeat_timeout_s: float = HEARTBEAT_TIMEOUT_S,
    ) -> None:
        self.session_id = self._session_id = session_id
        self._record = record
        self._status = status
        self._clock = clock
        self._timeout_s = heartbeat_timeout_s
        self._lock = threading.Lock()
        self._last_seq: int | None = None
        self._alive_at = clock()
        self._declared: set[tuple[str, str]] = set()
        self._quota_spent = False
        self.closed = False
        self.counts = {"recorded": 0, "rejected": 0, "gaps": 0, "dropped": 0}

    # --- the session's end ---

    def close(self) -> None:
        """The session ended: nothing more is recorded or declared."""
        self.closed = True

    def check(self) -> None:
        """Declare the sensor UNAVAILABLE if no heartbeat came for the timeout."""
        if not self.closed and self._clock() - self._alive_at > self._timeout_s:
            self._declare(UNAVAILABLE, "heartbeat_missing")

    def terminated(self) -> None:
        """The sensor container terminated: UNAVAILABLE."""
        if not self.closed:
            self._declare(UNAVAILABLE, "sensor_terminated")

    def ended(self, code: str) -> None:
        """The stream ended (``stream_ended``) or failed (``stream_failed``): UNAVAILABLE."""
        if not self.closed:
            self._declare(UNAVAILABLE, code)

    # --- one line ---

    def feed(self, line: bytes | None) -> str:
        """Take one line (None: one over the cap) and return what was done with it."""
        with self._lock:
            if self.closed:
                return "closed"
            try:
                seq, source, kind, data, stamp = self._parse(line)
            except _Rejected as why:
                self.counts["rejected"] += 1
                self._declare(DEGRADED, "line_rejected")
                return f"rejected_{why}"
            self._alive_at = self._clock()
            if self._last_seq is not None and seq > self._last_seq + 1:
                self.counts["gaps"] += 1
                self._declare(DEGRADED, "sequence_gap")
            self._last_seq = seq
            if (source, kind) == (SENSORS, "heartbeat"):
                return "heartbeat"
            if source == SENSORS:  # the sensor's own status: hostile text, plus our code
                state = data["status"]
                if state in (DEGRADED, UNAVAILABLE):
                    self._declare(str(state), f"sensor_reported_{str(state).lower()}")
                payload = {"status": state, "reason": data["reason"]}
                return self._send(POD, "sensor_report", payload, stamp)
            return self._send(source, kind, data, stamp)

    def _parse(self, line: bytes | None) -> tuple[int, str, str, dict[str, object], str]:
        if line is None or len(line) + 1 > MAX_LINE_BYTES:
            raise _Rejected("too_long")
        try:
            value = json.loads(line.decode("ascii"), object_pairs_hook=_no_duplicates)
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise _Rejected("not_json") from None
        if type(value) is not dict or set(value) != _KEYS:
            raise _Rejected("shape")
        seq, stamp, source, kind, data = (value[k] for k in ("seq", "ts", "source", "kind", "data"))
        if type(seq) is not int or not 0 < seq <= _SEQ_MAX:
            raise _Rejected("seq")
        if self._last_seq is not None and seq <= self._last_seq:
            raise _Rejected("replay")
        if type(stamp) not in (int, float) or type(data) is not dict:
            raise _Rejected("shape")
        if (source, kind) == (SENSORS, "sensor_status"):
            if set(data) != {"sensor", "status", "reason"} or data["status"] not in (
                "AVAILABLE",
                DEGRADED,
                UNAVAILABLE,
            ):
                raise _Rejected("status")
        elif (source, kind) != (SENSORS, "heartbeat") and (source, kind) not in _RECORDED:
            raise _Rejected("source")
        return seq, str(source), str(kind), data, repr(stamp)

    def _send(self, source: str, kind: str, payload: Mapping[str, object], stamp: str) -> str:
        if self._quota_spent:
            self.counts["dropped"] += 1
            return "dropped_evidence_quota"
        try:
            self._record(self._session_id, source, kind, dict(payload), stamp)
        except KeyError:
            self.closed = True
            return "closed"
        except RequestRefused as refused:
            return self._refused(str(refused))
        except WireError:
            return self._refused("record_failed")
        self.counts["recorded"] += 1
        return "recorded"

    def _refused(self, code: str) -> str:
        if code == "no_session":
            self.closed = True
            return "closed"
        self.counts["dropped"] += 1
        if code == "evidence_quota":
            self._quota_spent = True
            self._declare(DEGRADED, "evidence_quota")
        elif code == "event_too_large":
            self._declare(DEGRADED, "event_too_large")
        elif code != "limit_exceeded":  # the session declares its own limits
            code = "record_failed"
            self._declare(DEGRADED, code)
        return f"dropped_{code}"

    def _declare(self, state: str, code: str) -> None:
        if (state, code) in self._declared:
            return
        self._declared.add((state, code))
        try:
            self._status(self._session_id, state, code)
        except (RequestRefused, WireError, KeyError, OSError) as exc:
            logger.warning("%s: the sensor status %s was not sent: %s", self._session_id, code, exc)


def follow(lines: Iterable[bytes | None], stream: SensorStream) -> None:
    """Feed ``lines`` (``KubeClient.stream_lines`` of ``log_path`` and ``log_query``) to
    ``stream`` until the stream is closed; an end or a failure of the log is UNAVAILABLE."""
    try:
        for line in lines:
            stream.feed(line)
            if stream.closed:
                return
    except (KubeError, OSError) as exc:
        logger.warning("sensor stream failed: %s", type(exc).__name__)
        stream.ended("stream_failed")
        return
    stream.ended("stream_ended")


class _LogClient(Protocol):
    def stream_lines(
        self, path: str, query: Mapping[str, str] | None, max_line_bytes: int
    ) -> Iterable[bytes | None]: ...


def read_sensor(client: _LogClient, namespace: str, pod: str, stream: SensorStream) -> None:
    """Follow the log of the stream's session's sensor container in ``pod`` until the session
    closes or the log ends (``follow``). The client's read timeout bounds the wait for a line."""
    path, query = log_path(namespace, pod), log_query(stream.session_id)
    follow(client.stream_lines(path, query, MAX_LINE_BYTES), stream)
