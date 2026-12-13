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
  runs a fixed lifetime and takes no argument (TASK-014 E7 ruling). It is attached on a thread of
  its own, with the attach's retries over the regrant's window, and read by a fresh stream (its
  ``seq`` starts at 1). The previous sensor is read on, to the new expiry, until the new one's
  first valid line; then its stream is closed, so its end is never declared as the session's. An
  attach that fails is declared UNAVAILABLE (``extension_sensor_not_attached``): a signed
  extension is never rolled back. It also holds when the reading had already stopped at the old
  expiry (the controller's clock passed it while the engine was still verifying the extension).
* ``stop`` when the session is closed or aborted, or the engine no longer has it: every stream of
  the session is closed, their timers end at once and their readers at the next line or read
  timeout.

Each reader asks the pod for its own sensor's state when its log ends: a terminated sensor is
``sensor_terminated``, a pod that no longer exists ``target_gone``. The sensor runs for its fixed
lifetime (it takes no argument, ADR-014 and TASK-014 E1): what it prints after the session ended
is never read.
"""

from __future__ import annotations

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
TARGET_GONE: Final = "target_gone"

Spawn = Callable[[str, Callable[[], None]], None]


class _Api(Protocol):
    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]: ...

    def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]: ...

    def stream_lines(self, *args: Any, **kwargs: Any) -> Any: ...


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
        return SensorStream(
            session_id,
            self._ingest.ingest,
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
            previous = sensor.stream
            if previous is None:
                return  # not started yet: the start reads to the new expiry
            generation = sensor.generation = sensor.generation + 1
        previous.extend(moved)  # read on until the new sensor speaks
        self._spawn(
            f"sensor-extend-{self._name(session_id, generation)}",
            lambda: self._attach_extension(session_id, sensor, generation, previous),
        )

    def _attach_extension(
        self, session_id: str, sensor: _Sensor, generation: int, previous: SensorStream
    ) -> None:
        """The thread of an extension's sensor: attach it, then read it."""
        with self._lock:
            if self._sensors.get(session_id) is not sensor:
                return  # stopped meanwhile
            try:
                stream = self._stream(session_id, sensor, generation, previous.close)
            except ValueError:  # past MAX_GENERATION: no such sensor
                stream = self._stream(session_id, sensor, 0)
            sensor.streams.append(stream)
        try:
            if stream.generation != generation:
                raise AttachRefused(NOT_ATTACHED_ON_EXTENSION)
            ephemeral.attach(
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
            stream.ended(NOT_ATTACHED_ON_EXTENSION)
            self._check(session_id, stream)  # keeps the status sent until it is
            return
        with self._lock:
            if self._sensors.get(session_id) is not sensor:
                stream.close()
                return
            sensor.stream = stream
        self._read(session_id, sensor, stream)
        self._check(session_id, stream)

    def stop(self, session_id: str) -> None:
        """The session ended: nothing more of its sensors is read."""
        with self._lock:
            sensor = self._sensors.pop(session_id, None)
        if sensor is not None:
            for stream in sensor.streams:
                stream.close()
