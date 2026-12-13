# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The pod sensor of each open session, in the controller container (TASK-014, E7).

The lifecycle hooks of the operator's commands (``controller.operator``) drive it:

* ``attach`` when the engine has opened a session: the sensor (``k8s.ephemeral.attach``, the
  image of the controller's config, the one the ``bladerunner-sensor-attach`` policy admits) goes
  to the session's target pod, as the engine's answer names it (``scope``), with the session's
  expiry (``expires_at``); it returns the target container (the pod's first). A refusal is
  ``AttachRefused`` with a fixed code, and nothing is kept.
* ``start`` once the engine marked the sensors ready: a ``SensorStream`` that records through the
  session's ingest (normalizer, redaction worker, ``session.record``) and declares through it
  (``session.sensor_status``), read by two daemon threads: the reader (``read_sensor``, which asks
  the pod whether the sensor terminated when its log ends) and the timer (``keep_checking``:
  the heartbeat, the declarations to send again, and the session's expiry, the ``--until`` of
  the design, after which nothing is read).
* ``extend`` when a signed extension was accepted (after the engine's answer): the new expiry,
  and a **fresh sensor** ``br-sensor-<session>-<n>`` for the n-th extension, since each sensor
  runs a fixed lifetime and takes no argument (TASK-014 E7 ruling). A session's extension sensors
  are attached one at a time (``_Sensor.extending``), each on a thread of its own, with the
  attach's retries over the regrant's window, and named in the evidence with their target
  container (``session.sensor_attached``). Each is read by a fresh stream (its ``seq`` starts at
  1), and only if it is the newest: the session's current stream only moves forward. Every
  stream still read goes on to the new expiry until the new sensor's first valid line; then every
  earlier sensor's stream is closed, so their ends are never declared as the session's. If
  nothing was being read when the extension came (the reading had stopped at the old expiry, as
  the controller's clock passed it while the engine still verified the extension), that gap is
  declared DEGRADED (``handover_gap_<n>``, one code per extension). An attach that fails is
  declared UNAVAILABLE (``extension_sensor_not_attached``) by a stream that only keeps that
  status sent, never a heartbeat; the previous sensor is read on, and its end is the session's
  UNAVAILABLE. A signed extension is never rolled back. An extension whose turn comes after a
  newer one's sensor took over is never attached (the lock is not first come, first served).
* ``stop`` when the session is closed or aborted, or the engine no longer has it: every stream of
  the session is closed, their timers end at once and their readers at the next line or read
  timeout.

Each record names the sensor container it was read from (the controller's name, never the
line's), so a hand-over's two records of one event can be told apart. Each reader asks the pod
for its own sensor's state when its log ends: a terminated sensor is
``sensor_terminated``, a pod that no longer exists ``target_gone``. The sensor runs for its fixed
lifetime (it takes no argument, ADR-014 and TASK-014 E1): what it prints after the session ended
is never read.
"""

from __future__ import annotations

import functools
import logging
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Final, Protocol

from bladerunner.controller.ingest import SensorIngest
from bladerunner.hunt.session import SESSION_ID
from bladerunner.k8s import ephemeral
from bladerunner.k8s.client import NotFound
from bladerunner.k8s.ephemeral import AttachRefused
from bladerunner.k8s.sensor_stream import (
    CHECK_PERIOD_S,
    SensorStream,
    keep_checking,
    read_sensor,
)

logger = logging.getLogger(__name__)

MAX_SESSIONS: Final = 16  # as the ingest (``controller.ingest.MAX_SESSIONS``)
MALFORMED: Final = "engine_answer_malformed"
TOO_MANY: Final = "too_many_sensors"
NOT_ATTACHED_ON_EXTENSION: Final = "extension_sensor_not_attached"
HANDOVER_GAP: Final = "handover_gap"  # nothing was read from the previous end to the new sensor
SENSOR_NOT_NAMED: Final = "sensor_not_named"  # the evidence could not name an extension's sensor
TARGET_GONE: Final = "target_gone"

Spawn = Callable[[str, Callable[[], None]], None]


class _Api(Protocol):
    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]: ...

    def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]: ...

    def stream_lines(self, *args: Any, **kwargs: Any) -> Any: ...


def handover_gap(generation: int) -> str:
    """The code of the gap before the ``generation``-th extension's sensor: one per extension,
    since the engine writes a (status, code) pair once per session."""
    if type(generation) is not int or not 1 <= generation <= ephemeral.MAX_GENERATION:
        raise ValueError(f"an extension's sensor is 1 to {ephemeral.MAX_GENERATION}")
    return f"{HANDOVER_GAP}_{generation}"


def _spawn(name: str, job: Callable[[], None]) -> None:
    threading.Thread(target=job, name=name, daemon=True).start()


def _expiry(value: object) -> float | None:
    """An aware ISO 8601 time as seconds since the epoch, or None."""
    if type(value) is not str:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return None if parsed.tzinfo is None else parsed.timestamp()


@dataclass
class _Sensor:
    namespace: str
    pod: str
    expires_at: float
    stream: SensorStream | None = None  # the latest sensor's
    generation: int = 0  # the latest sensor's: 0 at the open, n for the n-th extension
    streams: list[SensorStream] = field(default_factory=list)  # every one still to close
    extending: threading.Lock = field(default_factory=threading.Lock)  # one extension at a time


class PodSensors:
    """The pod sensors of the controller's open sessions. See the module."""

    def __init__(
        self,
        client: _Api,
        ingest: SensorIngest,
        image: str,
        *,
        wait_s: float = ephemeral.ATTACH_WAIT_S,
        check_period_s: float = CHECK_PERIOD_S,
        spawn: Spawn = _spawn,
        max_sessions: int = MAX_SESSIONS,
    ) -> None:
        self._client = client
        self._ingest = ingest
        self._image = image
        self._wait_s = wait_s
        self._period_s = check_period_s
        self._spawn = spawn
        self._max = max_sessions
        self._lock = threading.Lock()
        self._sensors: dict[str, _Sensor] = {}

    def sessions(self) -> list[str]:
        with self._lock:
            return list(self._sensors)

    def stream(self, session_id: str) -> SensorStream:
        """The stream of a started session (``KeyError`` otherwise)."""
        with self._lock:
            found = self._sensors[session_id].stream
        if found is None:
            raise KeyError(session_id)
        return found

    def attach(self, opened: Mapping[str, object]) -> str:
        """Attach the sensor of the session the engine opened (``opened``: its answer); return
        the target container."""
        session_id, scope = opened.get("session_id"), opened.get("scope")
        expires_at = _expiry(opened.get("expires_at"))
        if (
            type(session_id) is not str
            or not SESSION_ID.fullmatch(session_id)
            or not isinstance(scope, Mapping)
            or scope.get("kind") != "Pod"
            or type(scope.get("namespace")) is not str
            or type(scope.get("name")) is not str
            or expires_at is None
        ):
            raise AttachRefused(MALFORMED)
        namespace, pod = str(scope["namespace"]), str(scope["name"])
        with self._lock:
            if session_id in self._sensors:
                raise AttachRefused(ephemeral.REFUSED_ALREADY_ATTACHED)
            if len(self._sensors) >= self._max:
                raise AttachRefused(TOO_MANY)
            self._sensors[session_id] = _Sensor(namespace, pod, expires_at)
        try:
            return ephemeral.attach(
                self._client,
                namespace,
                pod,
                session_id=session_id,
                image=self._image,
                wait_s=self._wait_s,
            )
        except BaseException:
            with self._lock:
                self._sensors.pop(session_id, None)
            raise

    def start(self, session_id: str) -> None:
        """Start reading the attached sensor of ``session_id`` (``KeyError`` if it is not)."""
        with self._lock:
            sensor = self._sensors[session_id]
            stream = self._stream(session_id, sensor, 0)
            sensor.stream = stream
            sensor.streams.append(stream)
        self._read(session_id, sensor, stream)
        self._check(session_id, stream)

    def _stream(
        self,
        session_id: str,
        sensor: _Sensor,
        generation: int,
        on_first_line: Callable[[], None] | None = None,
    ) -> SensorStream:
        name = ephemeral.sensor_name(session_id, generation)  # ValueError past the last one
        return SensorStream(
            session_id,
            functools.partial(self._ingest.ingest, sensor=name),
            self._ingest.status,
            expires_at=sensor.expires_at,
            generation=generation,
            on_first_line=on_first_line,
        )

    def _name(self, session_id: str, generation: int) -> str:
        return f"{session_id}-{generation}" if generation else session_id

    def _read(self, session_id: str, sensor: _Sensor, stream: SensorStream) -> None:
        path = ephemeral.pod_path(sensor.namespace, sensor.pod)
        generation = stream.generation

        def terminated() -> bool | str:
            try:
                pod = self._client.get(path)
            except NotFound:
                return TARGET_GONE  # the pod is gone: so is its sensor, for good
            return ephemeral.sensor_terminated(pod, session_id, generation)

        def read() -> None:
            read_sensor(self._client, sensor.namespace, sensor.pod, stream, terminated=terminated)

        self._spawn(f"sensor-read-{self._name(session_id, generation)}", read)

    def _check(self, session_id: str, stream: SensorStream) -> None:
        name = f"sensor-check-{self._name(session_id, stream.generation)}"
        self._spawn(name, lambda: keep_checking(stream, self._period_s))

    def extend(self, session_id: str, expires_at: object) -> None:
        """A signed extension moved the session's expiry to ``expires_at`` (ISO 8601): attach
        and read a fresh sensor. See the module."""
        moved = _expiry(expires_at)
        if moved is None:
            logger.warning("%s: the extended expiry is malformed: kept", session_id)
            return
        with self._lock:
            sensor = self._sensors.get(session_id)
            if sensor is None:
                return
            sensor.expires_at = moved
            if sensor.stream is None:
                return  # not started yet: the start reads to the new expiry
            generation = sensor.generation = sensor.generation + 1
            still_read = [s for s in sensor.streams if not s.closed and not s.retrying]
        for stream in still_read:
            stream.extend(moved)  # read on until the new sensor speaks
        try:
            self._spawn(
                f"sensor-extend-{self._name(session_id, generation)}",
                lambda: self._attach_extension(session_id, sensor, generation),
            )
        except BaseException:
            with self._lock:
                if sensor.generation == generation:
                    sensor.generation -= 1  # no sensor of that number was tried
            raise

    def _attach_extension(self, session_id: str, sensor: _Sensor, generation: int) -> None:
        """The thread of an extension's sensor: one at a time per session, attach it, name it in
        the evidence, then read it if it is still the newest."""
        with sensor.extending:
            self._extension(session_id, sensor, generation)

    def _extension(self, session_id: str, sensor: _Sensor, generation: int) -> None:
        with self._lock:
            if self._sensors.get(session_id) is not sensor:
                return  # stopped meanwhile
            if sensor.stream is not None and sensor.stream.generation > generation:
                return  # a newer extension's sensor took over: this one is never attached
            reading = [s for s in sensor.streams if not s.closed and not s.retrying]
            try:
                stream = self._stream(
                    session_id,
                    sensor,
                    generation,
                    lambda: self._hand_over(session_id, sensor, generation),
                )
            except ValueError:  # past MAX_GENERATION: no such sensor
                stream = self._stream(session_id, sensor, 0)
            sensor.streams.append(stream)
        if not reading and stream.generation == generation:  # nothing read until it speaks
            stream.degraded(handover_gap(generation))
        try:
            if stream.generation != generation:
                raise AttachRefused(NOT_ATTACHED_ON_EXTENSION)
            target = ephemeral.attach(
                self._client,
                sensor.namespace,
                sensor.pod,
                session_id=session_id,
                image=self._image,
                wait_s=self._wait_s,
                generation=generation,
            )
        except Exception as exc:  # noqa: BLE001 - a signed extension is never rolled back
            code = exc.code if isinstance(exc, AttachRefused) else type(exc).__name__
            logger.error("%s: the extension's sensor was not attached: %s", session_id, code)
            stream.retry_only()  # no sensor to hear from: only its status is kept sent
            stream.ended(NOT_ATTACHED_ON_EXTENSION)
            self._check(session_id, stream)
            return
        with self._lock:
            newest = sensor.stream is None or generation > sensor.stream.generation
            if self._sensors.get(session_id) is not sensor or not newest:
                stream.close()  # stopped, or a newer sensor already took over: never read
                return
            sensor.stream = stream
        name = ephemeral.sensor_name(session_id, generation)
        try:
            self._ingest.sensor_attached(session_id, name, target)
        except Exception as exc:  # noqa: BLE001 - read anyway; the evidence says it is not named
            logger.error("%s: %s was not named: %s", session_id, name, type(exc).__name__)
            stream.degraded(SENSOR_NOT_NAMED)
        self._read(session_id, sensor, stream)
        self._check(session_id, stream)

    def _hand_over(self, session_id: str, sensor: _Sensor, generation: int) -> None:
        """The sensor ``generation`` spoke: every earlier sensor's stream is closed."""
        with self._lock:
            older = [
                s
                for s in sensor.streams
                if s.generation < generation and not s.closed and not s.retrying
            ]
        for stream in older:
            stream.close()

    def stop(self, session_id: str) -> None:
        """The session ended: nothing more of its sensors is read."""
        with self._lock:
            sensor = self._sensors.pop(session_id, None)
        if sensor is not None:
            for stream in sensor.streams:
                stream.close()
