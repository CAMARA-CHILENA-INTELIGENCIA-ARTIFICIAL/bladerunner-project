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

* ``(pod, exec)``, ``(pod, net)`` and ``(pod, inventory)`` (the live processes and current
  connections, every ``INVENTORY_S`` of the sensor) are recorded as events of source ``pod``, with ``ts`` kept as the untrusted ``observed_at``;
* ``(sensors, heartbeat)`` proves the sensor alive, and its ``poll_s`` (a finite duration, when
  given) is the longest time between the starts of two of its scans since the last one: past
  ``SCAN_SLOW_S`` processes may have come and gone unseen for that long, DEGRADED ``scan_slow``
  (V1, security I1: large-argv sleepers stretched the 2 s poll to about 70 s, under the heartbeat
  timeout). It must have exactly the fields the sensor writes and not contradict itself
  (``beat_problem``); one the engine does not store (its limits) is declared DEGRADED
  ``heartbeat_dropped``, once, and an inventory ``inventory_dropped``: it came, so the sensor is
  not silent. It is recorded as ``(pod, heartbeat)``: its count of processes not
  stopped, for the scan that began at ``scan_start``, is the second source of a suspension
  (ADR-016 item 7). ``(sensors, sensor_status)`` is recorded
  as the hostile ``(pod, sensor_report)`` text, and a DEGRADED or UNAVAILABLE one is also
  declared with the reader's own code. Nothing in the stream is ever recorded under the source
  ``sensors``, which only the session writes;
* anything else is **rejected** and counted: a line over ``MAX_LINE_BYTES`` (the sensor's own
  cap, its newline counted), bytes that are not ASCII JSON, any other shape, field, source or
  kind, a ``ts`` that is not finite (``NaN``, ``Infinity``), and a ``seq`` that does not rise
  (a replay). The first rejection declares the sensor
  DEGRADED (``line_rejected``): its data has gaps. The session is never broken by a line.

**A flood does not hold the heartbeats back** (security review C-m3). The lines are read by one
thread, in their order, and each costs a redaction, a call to the engine and a write to its disk. A
suspect that starts processes faster than that would make every later heartbeat late, and one older
than 90 s verifies nothing. So the events its activity makes (``exec``, ``net``) go on at
``EVENT_RATE`` a second and ``EVENT_BURST`` at once, half more than the session takes of them
(``hunt.sensor_limits``); the rest are shed here, unread but for their ``seq``, and declared once,
DEGRADED ``events_shed``. The session would have dropped them, and it still counts and reports
the ones of the flood that reach it.

Gaps and silence are never "clean" (rule 5): a ``seq`` that skips, or a first line read that is
not ``seq`` 1 (the log is followed from its start, so lines were lost before the reader came), is
DEGRADED (``sequence_gap``); no heartbeat for ``HEARTBEAT_TIMEOUT_S`` (``check``), a terminated
sensor container (``terminated``), and a log the reader cannot get back (``read_sensor``,
``stream_unavailable``) are UNAVAILABLE. Each pair of status and code is declared once per stream,
and counts as declared only once its send succeeded: a send that failed (a transient wire error)
stays pending and is tried again by every ``check`` until it goes through or the stream closes (a
status is never given up while the session runs); an engine that no longer has the session
(``no_session``) closes the stream.

One stream reads one sensor: the open's (``generation`` 0, ``br-sensor-<session>``) or the one
that followed the n-th sensor's end in an extended session (``br-sensor-<session>-<n>``), whose
``seq`` starts again at 1. A stream made to read a sensor again (``after_seq``: an extension came
after the reading stopped at the old expiry) skips the lines already read.

The timer (``keep_checking``, every ``CHECK_PERIOD_S``) runs ``check`` apart from the connection:
a hostile sensor can hold one connection open with lines that are never valid (garbage, replays
after a ``seq`` jump, one endless line), and the missing heartbeat must still be declared, on time.
``check`` also ends the reading at the session's expiry (``expires_at``, the ``--until`` of the
design; a signed extension moves it, ``extend``): the sensor itself takes no argument and runs for
its fixed lifetime, so the controller stops reading it.

The connection (``read_sensor``): the log is read with its own read timeout,
``STREAM_READ_TIMEOUT_S``, longer than the heartbeat timeout with margin, so a quiet, healthy
sensor (one heartbeat every 30 s) never times the read out; the client's 10 s default is for
requests, not for a followed log. A connection that ends or fails is opened again after a pause
that backs off from ``RECONNECT_MIN_S`` to ``RECONNECT_MAX_S`` and starts over after a connection
that brought new lines. The log comes again from its start: the lines already read, at the start
of a connection, are skipped as duplicates and never recorded twice; a replay after a new line is
still rejected. ``UNAVAILABLE_AFTER`` connections in a row without a new line declare the log
UNAVAILABLE (``stream_unavailable``), and ``check`` also runs after each connection. When a
connection ends or fails, the reader asks whether the sensor container terminated (the pod's
``ephemeralContainerStatuses``): a terminated sensor is declared and its log is not read again,
but for one last read if the connection failed, so a finished log is never downloaded over and
over until the session ends. ``terminated()`` may also name the code itself: ``target_gone`` when
the pod no longer exists.

**Whose log** (security review C-I1): ``pods/log`` names a pod and a container, never a uid, and
does not say that the container is ephemeral, so whoever can make pods could make the target again
with a normal container that has the sensor's name. ``confirm()`` says whether the pod is still the
one the attach patch tested and holds the sensor as an ephemeral container. It is asked before
each connection, again once the log is open and before its first line is taken (a pod that still has
its uid then had it when the log was opened), and at most every ``CHECK_PERIOD_S`` while the
connection gives lines. Another pod ends the reading with the code ``confirm()`` names; one that
cannot be read gives no lines, as a connection that failed.

A record the engine socket loses (an ``OSError`` such as a refused or reset connection, or a wire
error) is declared DEGRADED (``record_failed``) and the line is not taken: the connection ends and
the next one, which gives the log again from its start, reads it again; nothing is lost in
silence. The engine's limits stay the engine's: the event cap (256 KiB, ``event_too_large``), the evidence
quota (``evidence_quota``: declared once, and the stream records nothing more), and the session's
rate (50 a second, burst 200) and byte limits (``limit_exceeded``: the session declares those
itself). A session the engine or the ingest no longer has (``no_session``, ``KeyError``) closes
the stream, as ``close`` does when the session ends: the sensor keeps running until its fixed
lifetime (4 h), and its output after the close is ignored.
"""

from __future__ import annotations

import functools
import json
import logging
import math
import re
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from typing import Final, Protocol

from bladerunner.controller.wire import RequestRefused, WireError
from bladerunner.k8s.client import KubeError
from bladerunner.k8s.ephemeral import sensor_name

logger = logging.getLogger(__name__)

MAX_LINE_BYTES: Final = 64 * 1024  # podsensor.sensor.MAX_LINE_BYTES, newline counted
HEARTBEAT_TIMEOUT_S: Final = 3 * 30.0  # three of the sensor's heartbeats (HEARTBEAT_S)
SCAN_SLOW_S: Final = 10.0  # podsensor.sensor.SCAN_SLOW_S: a longer poll is DEGRADED scan_slow
# The wait for one line of the followed log: the heartbeat timeout and one heartbeat of margin.
STREAM_READ_TIMEOUT_S: Final = HEARTBEAT_TIMEOUT_S + 30.0
RECONNECT_MIN_S: Final = 1.0
RECONNECT_MAX_S: Final = 30.0
UNAVAILABLE_AFTER: Final = 3  # connections in a row without a new line
CHECK_PERIOD_S: Final = 5.0  # the heartbeat timer (``keep_checking``), apart from the connection
POD: Final = "pod"
SENSORS: Final = "sensors"
DEGRADED: Final = "DEGRADED"
UNAVAILABLE: Final = "UNAVAILABLE"
EVENT_RATE: Final = 75  # of ``_FLOODS`` a second, over the session's own rate (50)
EVENT_BURST: Final = 300  # and at once (200)
RETRY: Final = "retry"  # a line whose record the engine socket lost: read again
# Every (status, code) this stream declares by itself; the controller's add to it
# (``controller.sensors.DECLARED``, ``controller.operator.DECLARED``): the engine writes each pair
# from its headroom, so the list is counted against ``engine.sessions.MAX_SENSOR_STATUSES``.
DECLARED: Final = frozenset(
    {
        (UNAVAILABLE, "heartbeat_missing"),
        (UNAVAILABLE, "sensor_terminated"),
        (UNAVAILABLE, "stream_unavailable"),
        (UNAVAILABLE, "sensor_reported_unavailable"),
        (DEGRADED, "line_rejected"),
        (DEGRADED, "sequence_gap"),
        (DEGRADED, "sensor_reported_degraded"),
        (DEGRADED, "evidence_quota"),
        (DEGRADED, "event_too_large"),
        (DEGRADED, "record_failed"),
        (DEGRADED, "scan_slow"),
        (DEGRADED, "heartbeat_dropped"),
        (DEGRADED, "inventory_dropped"),
        (DEGRADED, "events_shed"),
    }
)

_KEYS: Final = frozenset({"seq", "ts", "source", "kind", "data"})
_FLOODS: Final = frozenset({(POD, "exec"), (POD, "net")})  # as many as the suspect wants
_RECORDED: Final = frozenset({(POD, "exec"), (POD, "net"), (POD, "inventory")})
# The sensor's heartbeat (``podsensor.sensor``): its fields, and its codes for a scan that gave no
# count and for what ended the stillness (tests keep both equal to the sensor's).
_BEAT_KEYS: Final = frozenset(
    {"sensor", "poll_s", "scan_start", "complete", "partial", "not_stopped", "stopped"}
    | {"pid1_start", "sensor_pid", "sensor_start"}
    | {"still_since", "still_breaks", "still_break", "still_break_at", "still_problem"}
)
PARTIAL_CODES: Final = frozenset({"process_cap", "slow", "thread_cap", "unreadable"})
BREAK_CODES: Final = frozenset(
    {"context_switches", "cpu_time", "no_process", "not_stopped", "pid1_state"}
    | {"thread_appeared", "thread_gone", "traced"}
)
_SECONDS_MAX: Final = 10**11  # the normalizer's bound of a time
_SESSION_ID: Final = re.compile(r"^hs-[0-9a-f]{16}$")
_LABEL: Final = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_NAME: Final = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_SEQ_MAX: Final = 2**53 - 1
_CODE: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

Record = Callable[[str, str, str, object, object], object]
Status = Callable[[str, str, str], object]


def log_path(namespace: str, pod: str) -> str:
    """The ``pods/log`` path of ``pod``; ``ValueError`` for a name that is not one."""
    if not _LABEL.fullmatch(namespace) or not _NAME.fullmatch(pod):
        raise ValueError("bad namespace or pod name")
    return f"/api/v1/namespaces/{namespace}/pods/{pod}/log"


def log_query(session_id: str, generation: int = 0) -> dict[str, str]:
    """The query that follows the session's own sensor container (the open's, or the
    ``generation``-th extension's), and no other container."""
    if type(session_id) is not str or not _SESSION_ID.fullmatch(session_id):
        raise ValueError("bad session id")
    return {"container": sensor_name(session_id, generation), "follow": "true"}


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    found: dict[str, object] = {}
    for key, value in pairs:
        if key in found:
            raise ValueError("a key is repeated")
        found[key] = value
    return found


def _seconds(value: object) -> bool:
    if type(value) not in (int, float):
        return False
    return 0 <= value <= _SECONDS_MAX  # type: ignore[operator]  # false for NaN


def _whole(value: object) -> bool:
    return type(value) is int and 0 <= value <= _SEQ_MAX


def _problem_fits(data: Mapping[str, object]) -> bool:
    """Whether ``still_problem`` is what the rest of the heartbeat calls for: a known code if a
    whole scan did not find the pod still, the one of the count where the count tells it."""
    problem = data["still_problem"]
    if data["complete"] is not True or data["still_since"] is not None:
        return problem is None
    if type(problem) is not str or problem not in BREAK_CODES:
        return False
    if data["not_stopped"] != 0:
        return problem == "not_stopped"
    return (problem == "no_process") == (data["stopped"] == 0)


def beat_problem(data: Mapping[str, object]) -> str | None:
    """The first thing in a heartbeat's ``data`` the pod sensor does not write, or None: a field
    missing, added or of another shape, or fields that contradict each other."""
    if set(data) != _BEAT_KEYS or data["sensor"] != POD:
        return "fields"
    if not (_seconds(data["poll_s"]) and _seconds(data["scan_start"])):
        return "times"
    if any(data[k] is not None and not _whole(data[k]) for k in
           ("pid1_start", "sensor_pid", "sensor_start")):  # fmt: skip
        return "left_out"
    partial, since = data["partial"], data["still_since"]
    if data["complete"] is True:  # a whole scan has its count
        if partial is not None or not (_whole(data["not_stopped"]) and _whole(data["stopped"])):
            return "count"
    elif (
        data["complete"] is not False
        or type(partial) is not str
        or partial not in PARTIAL_CODES
        or any(data[k] is not None for k in ("not_stopped", "stopped", "still_since"))
    ):
        return "partial"
    if since is not None and (
        not _seconds(since)
        or since > data["scan_start"]  # type: ignore[operator]
        or data["not_stopped"] != 0
        or data["stopped"] == 0
    ):
        return "still_since"
    if not _problem_fits(data):
        return "still_problem"
    breaks, code, at = (data[k] for k in ("still_breaks", "still_break", "still_break_at"))
    if breaks == 0 and type(breaks) is int:
        return None if code is None and at is None else "still_break"
    known = type(code) is str and code in BREAK_CODES
    return None if _whole(breaks) and known and _seconds(at) else "still_break"


class _Rejected(Exception):
    """A line that is not one the pod sensor writes."""


class _Duplicate(Exception):
    """A line already read, given again at the start of a new connection."""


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
        expires_at: float | None = None,
        wall: Callable[[], float] = time.time,
        generation: int = 0,
        after_seq: int | None = None,
    ) -> None:
        sensor_name(session_id, generation)  # ValueError for a generation that is no sensor's
        if after_seq is not None and (type(after_seq) is not int or not 0 < after_seq <= _SEQ_MAX):
            raise ValueError("after_seq must be a seq")
        self.session_id = self._session_id = session_id
        self.generation = generation
        self.pod_uid: str | None = None  # of the pod the sensor was attached to, by the attach
        self._retrying = False
        self._record = record
        self._status = status
        self._clock = clock
        self._timeout_s = heartbeat_timeout_s
        self._expires_at = expires_at
        self._wall = wall
        self._lock = threading.Lock()
        self._last_seq: int | None = after_seq  # a sensor read again: what was read is skipped
        self._alive_at = self._refilled_at = clock()
        self._tokens = float(EVENT_BURST)
        # Declarations: sent ones, and the ones whose send failed with the attempts made. Only
        # ``_declare_lock`` guards them; ``feed`` takes it under ``_lock``, never the reverse.
        self._declare_lock = threading.Lock()
        self._declared: set[tuple[str, str]] = set()
        self._pending: dict[tuple[str, str], int] = {}
        self._quota_spent = False
        self._resuming = False
        self._closed = threading.Event()
        self.counts = {
            "recorded": 0,
            "rejected": 0,
            "gaps": 0,
            "dropped": 0,
            "duplicates": 0,
            "retried": 0,
            "shed": 0,
        }

    # --- the session's end ---

    @property
    def closed(self) -> bool:
        """Whether the session ended (or the engine no longer has it)."""
        return self._closed.is_set()

    def close(self) -> None:
        """The session ended (or a newer sensor took over): nothing more is recorded or
        declared."""
        if self._closed.is_set():
            return
        self._closed.set()
        with self._declare_lock:
            lost = sorted(self._pending)
        for state, code in lost:
            logger.error(
                "%s: the sensor status %s %s was never sent", self._session_id, state, code
            )

    @property
    def retrying(self) -> bool:
        """Whether the stream only sends its statuses (``retry_only``): it reads no sensor."""
        return self._retrying

    def retry_only(self) -> None:
        """No sensor is read through this stream (an extension's that was never attached): its
        timer only sends the statuses not sent yet, then closes it; it declares no heartbeat."""
        self._retrying = True

    def degraded(self, code: str) -> None:
        """Declare the session's data DEGRADED with ``code`` (a gap the controller knows of)."""
        if not self.closed:
            self._declare(DEGRADED, code)

    def pending(self) -> list[tuple[str, str]]:
        """The declarations whose send failed and that are still tried."""
        with self._declare_lock:
            return sorted(self._pending)

    def wait(self, seconds: float) -> bool:
        """Wait up to ``seconds`` for the close; whether the stream is closed."""
        return self._closed.wait(seconds)

    # --- a new connection ---

    def reconnected(self) -> None:
        """A new connection gives the log again from its start: the lines already read, at its
        start, are duplicates and are skipped, never recorded twice."""
        with self._lock:
            self._resuming = self._last_seq is not None

    @property
    def last_seq(self) -> int | None:
        """The ``seq`` of the last line taken, if any."""
        return self._last_seq

    def extend(self, expires_at: float) -> None:
        """A signed extension moved the session's expiry (``--until``) to ``expires_at``."""
        self._expires_at = expires_at

    def check(self) -> None:
        """The timer's work (``keep_checking``): close the stream at the session's expiry; send
        again the declarations whose send failed; declare the sensor UNAVAILABLE if no heartbeat
        came for the timeout."""
        if self.closed:
            return
        if self._retrying:
            for state, code in self.pending():
                self._declare(state, code)
            if not self.pending():
                self.close()  # nothing left to send: its timer ends
            return
        if self._expires_at is not None and self._wall() >= self._expires_at:
            self.close()  # the session's ``--until``: nothing is read or declared after it
            return
        with self._declare_lock:
            pending = list(self._pending)
        for state, code in pending:
            self._declare(state, code)
        if self._clock() - self._alive_at > self._timeout_s:
            self._declare(UNAVAILABLE, "heartbeat_missing")

    def terminated(self, code: str = "sensor_terminated") -> None:
        """The sensor container terminated (or, ``target_gone``, its pod is gone): UNAVAILABLE."""
        if not self.closed:
            self._declare(UNAVAILABLE, code)

    def ended(self, code: str) -> None:
        """The log cannot be read (``stream_unavailable``): UNAVAILABLE."""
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
            except _Duplicate:
                self.counts["duplicates"] += 1
                return "duplicate"
            except _Rejected as why:
                self.counts["rejected"] += 1
                self._declare(DEGRADED, "line_rejected")
                return f"rejected_{why}"
            self._resuming = False
            self._alive_at = self._clock()
            if seq > (1 if self._last_seq is None else self._last_seq + 1):
                self.counts["gaps"] += 1
                self._declare(DEGRADED, "sequence_gap")
            if (source, kind) == (SENSORS, "heartbeat"):
                if data["poll_s"] > SCAN_SLOW_S:  # type: ignore[operator]
                    self._declare(DEGRADED, "scan_slow")
                beat = {key: value for key, value in data.items() if key != "sensor"}
                done = self._send(POD, "heartbeat", beat, stamp)
                if done in (RETRY, "closed"):
                    return done
                self._last_seq = seq
                self._say_dropped("heartbeat", done)
                return "heartbeat" if done == "recorded" else done
            if source == SENSORS:  # the sensor's own status: hostile text, plus our code
                state = data["status"]
                if state in (DEGRADED, UNAVAILABLE):
                    self._declare(str(state), f"sensor_reported_{str(state).lower()}")
                done = self._send(
                    POD, "sensor_report", {"status": state, "reason": data["reason"]}, stamp
                )
            elif kind == "inventory":  # it names its pod by the controller's word, never its own
                named = {key: value for key, value in data.items() if key != "pod_uid"}
                if self.pod_uid is not None:
                    named["pod_uid"] = self.pod_uid
                done = self._send(source, kind, named, stamp)
                self._say_dropped(kind, done)
            elif (source, kind) in _FLOODS and not self._takes_one():
                self.counts["shed"] += 1
                if self.counts["shed"] == 1:  # ``check`` sends it again: a shed line costs no call
                    self._declare(DEGRADED, "events_shed")
                done = "shed"
            else:
                done = self._send(source, kind, data, stamp)
            if done != RETRY:  # a line the engine socket lost is not taken: read again (W6)
                self._last_seq = seq
            return done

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
        if type(source) is not str or type(kind) is not str:
            raise _Rejected("shape")  # a list or an object cannot be looked up below
        if type(seq) is not int or not 0 < seq <= _SEQ_MAX:
            raise _Rejected("seq")
        if self._last_seq is not None and seq <= self._last_seq:
            if self._resuming:
                raise _Duplicate
            raise _Rejected("replay")
        if type(stamp) not in (int, float) or type(data) is not dict:
            raise _Rejected("shape")
        if type(stamp) is float and not math.isfinite(stamp):
            raise _Rejected("ts")  # only a float can be other than finite: an int never overflows
        if (source, kind) == (SENSORS, "sensor_status"):
            if set(data) != {"sensor", "status", "reason"} or data["status"] not in (
                "AVAILABLE",
                DEGRADED,
                UNAVAILABLE,
            ):
                raise _Rejected("status")
        elif (source, kind) == (SENSORS, "heartbeat"):
            if beat_problem(data) is not None:
                raise _Rejected("heartbeat")
        elif (source, kind) not in _RECORDED:
            raise _Rejected("source")
        return seq, source, kind, data, repr(stamp)

    def _send(self, source: str, kind: str, payload: Mapping[str, object], stamp: str) -> str:
        if self._quota_spent:
            self.counts["dropped"] += 1
            return "dropped_evidence_quota"
        try:
            self._record(self._session_id, source, kind, dict(payload), stamp)
        except KeyError:
            self.close()
            return "closed"
        except RequestRefused as refused:
            return self._refused(str(refused))
        except (WireError, OSError):
            # The engine socket failed (refused, gone, reset, saturated): declared, and the line
            # is not taken, so the next connection, which gives the log from its start, reads it
            # again (W6). ``follow`` ends this connection.
            self.counts["retried"] += 1
            self._declare(DEGRADED, "record_failed")
            return RETRY
        self.counts["recorded"] += 1
        return "recorded"

    def _takes_one(self) -> bool:
        """Whether one more of the suspect's events goes on (``EVENT_RATE``)."""
        now = self._clock()
        refill = max(0.0, now - self._refilled_at) * EVENT_RATE
        self._tokens, self._refilled_at = min(float(EVENT_BURST), self._tokens + refill), now
        if self._tokens < 1:
            return False
        self._tokens -= 1
        return True

    def _say_dropped(self, kind: str, done: str) -> None:
        """Declare that a heartbeat or an inventory came and was not stored, which is not that
        none came. A spent quota is already declared, and drops everything from then on."""
        if done.startswith("dropped_") and done != "dropped_evidence_quota":
            self._declare(DEGRADED, f"{kind}_dropped")

    def _refused(self, code: str) -> str:
        if code == "no_session":
            self.close()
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
        """Send the pair once. It counts as sent only once the send succeeded: a failed one stays
        pending and is sent again by each ``check`` until the stream closes."""
        pair = (state, code)
        with self._declare_lock:
            tried = self._pending.get(pair, 0)
            if self.closed or pair in self._declared:
                return
            try:
                self._status(self._session_id, state, code)
            except RequestRefused as refused:
                if refused.code == "no_session":
                    self._pending.pop(pair, None)
                    self._closed.set()  # the engine no longer has the session
                    return
                self._pending[pair] = tried + 1
                self._unsent(code, tried, refused)
                return
            except (WireError, KeyError, OSError) as exc:
                self._pending[pair] = tried + 1
                self._unsent(code, tried, exc)
                return
            self._pending.pop(pair, None)
            self._declared.add(pair)

    def _unsent(self, code: str, tried: int, exc: BaseException) -> None:
        if tried == 0 or (tried + 1) % 60 == 0:  # the first failure, then every 5 minutes or so
            logger.warning(
                "%s: the sensor status %s was not sent (%d tries); it is tried again: %s",
                self._session_id,
                code,
                tried + 1,
                type(exc).__name__,
            )


class _NotOurs(Exception):
    """The pod is not the sensor's; ``code`` says why."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class _Unconfirmed(OSError):
    """The pod could not be read: whose log it is, is not known."""


def _confirm(confirm: Callable[[], str | None]) -> None:
    """Return only if the pod is the sensor's."""
    try:
        code = confirm()
    except Exception as exc:  # noqa: BLE001 - not known, which is not "ours"
        raise _Unconfirmed(type(exc).__name__) from None
    if code is not None:
        raise _NotOurs(code)


def _own_lines(
    opened: Callable[[], Iterable[bytes | None]],
    confirm: Callable[[], str | None],
    clock: Callable[[], float],
) -> Iterator[bytes | None]:
    """The lines of the log ``opened`` gives, while ``confirm`` says it is the sensor's."""
    _confirm(confirm)
    confirmed_at: float | None = None
    for line in opened():  # the first line: the log is open
        if confirmed_at is None or clock() - confirmed_at >= CHECK_PERIOD_S:
            _confirm(confirm)
            confirmed_at = clock()
        yield line


def follow(lines: Iterable[bytes | None], stream: SensorStream) -> str:
    """Feed ``lines`` (``KubeClient.stream_lines`` of ``log_path`` and ``log_query``) to
    ``stream`` and say how the connection ended: ``closed`` (the session's end), ``ended`` (the
    log ended) or ``failed`` (it could not be read). Declaring is ``read_sensor``'s: it
    reconnects."""
    try:
        for line in lines:
            if stream.feed(line) == RETRY:
                return "closed" if stream.closed else "failed"  # read again from the start
            if stream.closed:
                return "closed"
    except (KubeError, OSError) as exc:
        logger.warning("%s: the sensor log failed: %s", stream.session_id, type(exc).__name__)
        return "closed" if stream.closed else "failed"
    return "closed" if stream.closed else "ended"


class _LogClient(Protocol):
    def stream_lines(
        self,
        path: str,
        query: Mapping[str, str] | None,
        max_line_bytes: int,
        *,
        read_timeout_s: float | None = None,
    ) -> Iterable[bytes | None]: ...


def keep_checking(stream: SensorStream, period_s: float = CHECK_PERIOD_S) -> None:
    """Run ``stream.check`` every ``period_s`` until the stream closes: the heartbeat, the
    session's expiry and the declarations to send again are checked on this timer, apart from
    the connection, which a hostile sensor can hold open with lines that are never valid."""
    if not period_s > 0:
        raise ValueError("period_s must be positive")
    while not stream.wait(period_s):
        try:
            stream.check()
        except Exception as exc:  # noqa: BLE001 - the timer must go on until the close
            logger.error("%s: the sensor check failed: %s", stream.session_id, type(exc).__name__)


def _has_terminated(terminated: Callable[[], bool | str] | None) -> str | None:
    """The code of a sensor that stopped (``sensor_terminated``, or the one ``terminated()``
    names), or None while it runs or its state is not known."""
    if terminated is None:
        return None
    try:
        answer = terminated()
    except Exception as exc:  # noqa: BLE001 - not known: the log is read again
        logger.warning("the sensor's state could not be read: %s", type(exc).__name__)
        return None
    if answer is True:
        return "sensor_terminated"
    return answer if type(answer) is str and _CODE.fullmatch(answer) else None


def read_sensor(
    client: _LogClient,
    namespace: str,
    pod: str,
    stream: SensorStream,
    *,
    confirm: Callable[[], str | None],
    clock: Callable[[], float] = time.monotonic,
    pause: Callable[[float], bool] | None = None,
    terminated: Callable[[], bool | str] | None = None,
) -> None:
    """Follow the log of the stream's session's sensor container in ``pod`` until the session
    closes, reconnecting as the module says. ``pause(seconds)`` waits between connections and
    says whether the stream closed meanwhile (``SensorStream.wait`` by default).

    ``confirm()`` says whether the log is the sensor's: None, or the code of what took its place.
    It raises when that cannot be read, and then no line is taken.

    ``terminated()`` says whether the sensor container stopped; it is asked when a connection
    ends or fails. A stopped sensor is declared (``SensorStream.terminated``) and its log is not
    read again: once more only if the last connection failed, for the lines it cut. A state that
    cannot be read is taken as "running"."""
    path, query = log_path(namespace, pod), log_query(stream.session_id, stream.generation)
    wait = stream.wait if pause is None else pause
    delay, idle, draining, stopped = RECONNECT_MIN_S, 0, False, "sensor_terminated"
    while not stream.closed:
        before = stream.last_seq
        stream.reconnected()
        opened = functools.partial(
            client.stream_lines, path, query, MAX_LINE_BYTES, read_timeout_s=STREAM_READ_TIMEOUT_S
        )
        try:
            ended = follow(_own_lines(opened, confirm, clock), stream)
        except _NotOurs as other:  # nothing more of this name is the sensor's
            stream.terminated(stopped if draining else other.code)
            return
        if ended == "closed":
            return
        code = None if draining else _has_terminated(terminated)
        if draining or code is not None:
            stopped = code or stopped
            if ended == "failed" and not draining:
                draining = True  # one more read, for the lines the failure cut
                continue
            stream.terminated(stopped)
            return
        stream.check()
        if stream.last_seq != before:  # new lines: the log is back
            delay, idle = RECONNECT_MIN_S, 0
        else:
            idle += 1
            if idle == UNAVAILABLE_AFTER:
                stream.ended("stream_unavailable")
        if wait(delay):
            return
        delay = min(2 * delay, RECONNECT_MAX_S)
