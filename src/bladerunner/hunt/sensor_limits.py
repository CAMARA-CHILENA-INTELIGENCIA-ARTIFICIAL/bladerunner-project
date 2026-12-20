# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What each sensor of a hunt session can record: ``SensorLimits`` and how the session applies them.

``HuntSession`` inherits ``_SensorLimits``; the module docstring of ``hunt.session`` describes what
it does. As ``hunt.sensor_records``, it reads the names of the session module when it runs.

**The pod sensor's reserve** (security review C-m3). The pod sensor gives two kinds of events: those
the suspect's activity makes (``exec``, ``net``), as many as it wants, and the heartbeats and
inventories the sensor makes by itself, which a containment is verified with. They share the bytes
of one source, so a suspect that starts processes without end would leave the hunt unable to verify
its own suspension. Part of ``sensor_bytes`` is kept from the first kind, and the second has a
token bucket of its own, with the same rate:

* ``inventory_reserve``, 13.9 MB: one inventory a minute for the longest TTL (``MAX_TTL``, 4 h:
  240), each with all that the sensor lists (256 processes and 128 connections, 12 blocks), and the
  499 heartbeats of those 4 h, which one counter holds with them: 13.84 MB;
* ``heartbeat_reserve``, 4.1 MB, which inventories do not take either: a heartbeat every 29 s
  (``HEARTBEAT_EVERY_S``) for the longest life of an extended session (``MAX_LIFETIME``, 8 h: 993)
  and ``HEARTBEATS_AT_ONCE`` more, one block each: 4.08 MB.

The other 32 MB are for events, at least 7 800 of them. In a session extended past ``MAX_TTL`` the
inventories last only if they are smaller than the largest, which a suspect can prevent; the
heartbeats last. The sensor's total is still ``sensor_bytes``.

**Only the heartbeats at their rhythm take the reserve** (review R-1). The sensor also sends one at
once when something stops or starts, as often as the suspect makes it. One that comes before the
next is due is charged to the events' part, and is dropped once that is spent. What it said is not
lost in silence: until the same sensor's next heartbeat is stored its last word is not known
(``hunt.heartbeats.with_lost``), so a suspension is ``unverified``, and the next one's counters
(``still_breaks``) say whether something ran between.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping
from typing import TYPE_CHECKING, Final, NoReturn, cast

from bladerunner.hunt.events.normalizer import normalize
from bladerunner.hunt.quota import stored_bytes

if TYPE_CHECKING:
    from bladerunner.hunt.clock import Clock
    from bladerunner.hunt.lifecycle import State
    from bladerunner.hunt.session import Recorder, SessionInfo

_HEARTBEAT: Final = ("pod", "heartbeat")  # ``hunt.heartbeats.HEARTBEAT``
_INVENTORY: Final = ("pod", "inventory")  # ``hunt.pre_action.INVENTORY``
_RESERVED: Final = (_HEARTBEAT, _INVENTORY)
# The reserve takes one heartbeat each so many seconds: a second less than the sensor sends them
# (``podsensor.sensor.HEARTBEAT_S``), so that what the log and the sockets delay is not early.
HEARTBEAT_EVERY_S: Final = 29.0
HEARTBEATS_AT_ONCE: Final = 2


@dataclasses.dataclass(frozen=True)
class SensorLimits:
    """Limits of each sensor of a session, and of the session as a whole.

    ``rate`` events a second and ``burst`` at once per sensor; ``sensor_bytes`` stored per sensor
    and ``session_bytes`` for all of them. What is measured is the normalized event that is stored
    (its compact JSON form with ASCII escapes), before redaction, and what is charged is the
    4 KiB blocks it takes on the evidence volume (``hunt.quota``). ``inventory_reserve`` and
    ``heartbeat_reserve`` are the parts of the pod sensor's bytes kept for those two.
    """

    rate: int = 50
    burst: int = 200
    sensor_bytes: int = 50_000_000
    session_bytes: int = 500_000_000
    inventory_reserve: int = 13_900_000
    heartbeat_reserve: int = 4_100_000

    def __post_init__(self) -> None:
        for field in dataclasses.fields(self):
            value = getattr(self, field.name)
            least = 0 if field.name.endswith("_reserve") else 1
            if type(value) is not int or value < least:  # bool is not one
                raise ValueError(f"{field.name} must be a positive integer")
        if self.inventory_reserve + self.heartbeat_reserve >= self.sensor_bytes:
            raise ValueError("the reserve must be less than sensor_bytes")

    def room(self, source: str, type: str, due: bool = True) -> int:
        """How far the bytes of ``source`` can go with an event of ``type``; for a heartbeat,
        whether one was ``due``."""
        if source != "pod" or ((source, type) == _HEARTBEAT and due):
            return self.sensor_bytes
        left = self.sensor_bytes - self.heartbeat_reserve
        return left if (source, type) == _INVENTORY else left - self.inventory_reserve


@dataclasses.dataclass
class _Bucket:
    """A token bucket on the monotonic clock."""

    tokens: float
    refilled: float  # time of the last refill

    def has(self, now: float, rate: float, burst: int) -> bool:
        if now > self.refilled:  # a clock that goes back adds nothing
            self.tokens = min(float(burst), self.tokens + (now - self.refilled) * rate)
            self.refilled = now
        return self.tokens >= 1

    def take(self, now: float, rate: float, burst: int) -> bool:
        if not self.has(now, rate, burst):
            return False
        self.tokens -= 1
        return True


@dataclasses.dataclass
class _SensorUse:
    """What one sensor has used of its limits, and what was dropped. Changed under the lock."""

    since: float  # monotonic time of its first observation
    beats: _Bucket = dataclasses.field(
        default_factory=lambda: _Bucket(float(HEARTBEATS_AT_ONCE), float("-inf"))
    )  # the heartbeats that were due, and did not come yet
    buckets: dict[bool, _Bucket] = dataclasses.field(default_factory=dict)
    bytes: int = 0
    signals: int = 0
    degraded: bool = False
    reported: float | None = None  # monotonic time of the last limit_exceeded
    pending_since: float | None = None  # first drop not reported yet
    pending: dict[str, int] = dataclasses.field(
        default_factory=lambda: dict.fromkeys(_session._DROPS, 0)
    )
    totals: dict[str, int] = dataclasses.field(
        default_factory=lambda: dict.fromkeys((*_session._DROPS, "signals"), 0)
    )

    def bucket(self, reserved: bool, limits: SensorLimits) -> _Bucket:
        """The bucket of the reserved events (the module's reserve), or of the rest."""
        return self.buckets.setdefault(reserved, _Bucket(float(limits.burst), self.since))

    def due(self, now: float) -> bool:
        """Whether a heartbeat that comes now is at the sensor's rhythm, or before it."""
        return self.beats.has(now, 1 / HEARTBEAT_EVERY_S, HEARTBEATS_AT_ONCE)


class _SensorLimits:
    """How the session applies its sensors' limits. Mixed into ``HuntSession``."""

    if TYPE_CHECKING:  # what the session defines
        _clock: Clock
        _info: SessionInfo
        _limits: SensorLimits
        _uses: dict[str, _SensorUse]
        _sources: int
        _bytes: int
        _position: State
        _observing: dict[object, tuple[dict[str, object], int]]
        _recorder: Recorder
        _citations: set[str]

        def _write(
            self,
            source: str,
            type: str,
            payload: object,
            target: State | None = None,
            observed: Mapping[str, object] | None = None,
        ) -> str: ...

    def _take_token(self, source: str, type: str) -> None:
        """Accept one observation of ``source`` within its limits, or drop it."""
        now = self._clock.monotonic()
        use = self._uses.get(source)
        if use is None:
            if self._sources >= _session.MAX_SOURCES:
                other = self._uses.get(_session.OTHER_SOURCES)
                if other is None:
                    other = self._uses[_session.OTHER_SOURCES] = _SensorUse(now)
                self._drop(_session.OTHER_SOURCES, other, _session._SOURCES, now)
            self._sources += 1
            use = self._uses[source] = _SensorUse(now)
        # Any event has some bytes: a full counter drops it before it is normalized.
        if use.bytes >= self._limits.room(source, type, use.due(now)):
            self._drop(source, use, _session._SENSOR_BYTES, now)
        if self._bytes >= self._limits.session_bytes:
            self._drop(source, use, _session._SESSION_BYTES, now)
        reserved = (source, type) in _RESERVED
        bucket = use.bucket(reserved, self._limits)
        if not bucket.take(now, self._limits.rate, self._limits.burst):
            self._drop(source, use, _session._RATE, now)
        if use.pending_since is not None and self._report_due(use, now):
            self._report(source, use, now, use.pending_since)

    def _charge(
        self, ticket: object, source: str, type: str, event: dict[str, object]
    ) -> dict[str, object]:
        """Charge the normalized event to its sensor and the session, or drop it.

        Under the lock, so that observations stored at once cannot go over a limit together. What
        is charged is never given back, even if the event is not stored in the end.
        """
        use = self._uses[source]
        signals = cast("list[object]", event["signals"])  # a list in every normalized event
        room = max(_session.MAX_SENSOR_SIGNALS - use.signals, 0)
        omitted = max(len(signals) - room, 0)
        if omitted:
            notes = cast("list[str]", event["limits_hit"])
            signals = signals[:room]
            event = {
                **event,
                "signals": signals,
                "limits_hit": [*notes, _session._SENSOR_SIGNALS_OMITTED],
            }
        size = stored_bytes(_session._size(event))
        now = self._clock.monotonic()
        due = use.due(now)
        if use.bytes + size > self._limits.room(source, type, due):
            self._observing.pop(ticket)
            self._drop(source, use, _session._SENSOR_BYTES, now)
        if self._bytes + size > self._limits.session_bytes:
            self._observing.pop(ticket)
            self._drop(source, use, _session._SESSION_BYTES, now)
        if due and (source, type) == _HEARTBEAT:
            use.beats.tokens -= 1
        use.bytes += size
        self._bytes += size
        use.signals += len(signals)
        use.totals["signals"] += omitted
        return event

    def _drop(self, source: str, use: _SensorUse, reason: str, now: float) -> NoReturn:
        """Count an observation that is not stored, report it if it is due, and refuse it."""
        use.totals[reason] += 1
        use.pending[reason] += 1
        since = now if use.pending_since is None else use.pending_since
        use.pending_since = since
        if self._position is not _session.State.CLOSED:
            if not use.degraded:
                use.degraded = True
                status = {
                    "sensor": source,
                    "status": "DEGRADED",
                    "reason": _session._LIMIT_EXCEEDED,
                }
                self._write_about_sensor(_session._SENSOR_STATUS, status)
            if self._report_due(use, now):
                self._report(source, use, now, since)
        raise _session.LimitExceeded(f"over the {reason} limit; the observation was not stored")

    @staticmethod
    def _report_due(use: _SensorUse, now: float) -> bool:
        return use.reported is None or now - use.reported >= _session.LIMIT_REPORT_INTERVAL

    def _report(self, source: str, use: _SensorUse, now: float, since: float) -> None:
        """Write a ``limit_exceeded`` with the drops of ``source`` not reported yet, the first of
        them at ``since``."""
        payload: dict[str, object] = {"sensor": source}
        payload.update({f"dropped_{reason}": use.pending[reason] for reason in _session._DROPS})
        payload["dropped_total"] = sum(use.totals[reason] for reason in _session._DROPS)
        payload["window_seconds"] = int(max(0.0, now - since))
        self._write_about_sensor(_session._LIMIT_EXCEEDED, payload)
        use.reported = now
        use.pending_since = None
        use.pending = dict.fromkeys(_session._DROPS, 0)
        _session.logger.warning(
            "%s: a sensor went over its limits; the observations over them were not stored"
            " (limit_exceeded)",
            self._info.session_id,
        )

    def _report_pending(self) -> None:
        """Before the session closes: report every drop not reported yet."""
        now = self._clock.monotonic()
        for source, use in self._uses.items():
            if use.pending_since is not None:
                self._report(source, use, now, use.pending_since)

    def _write_about_sensor(self, type: str, payload: Mapping[str, object]) -> None:
        """An event of the session about one of its sensors: small, trusted, never limited.

        It is redacted by the write itself, never through ``redact``, whose lock another
        observation can hold for a whole redaction while this one holds the session's.
        """
        event = normalize(
            _session._SENSORS, type, payload, fingerprint=self._recorder.fingerprint
        ).event
        # A detector's verdict may cite it: a loss is a gap (TASK-026).
        self._citations.add(self._write(_session._SENSORS, type, event))


# Last: the session module imports this one, and the methods above read its names when they run.
from bladerunner.hunt import session as _session
