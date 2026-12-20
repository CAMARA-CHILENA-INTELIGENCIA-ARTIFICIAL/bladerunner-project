# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The pod sensor of each open session, in the controller container (TASK-014, E7).

The lifecycle hooks of the operator's commands (``controller.operator``) drive it:

* ``attach`` when the engine has opened a session: the sensor (``k8s.ephemeral.attach``, the
  image of the controller's config, the one the ``bladerunner-sensor-attach`` policy admits) goes
  to the session's target pod, as the engine's answer names it (``scope``), with the session's
  expiry (``expires_at``); it returns the target container (the pod's first) and the uid of the
  pod the patch tested. A refusal is ``AttachRefused`` with a fixed code, and nothing is kept.
* ``start`` once the engine marked the sensors ready: a ``SensorStream`` that records through the
  session's ingest (normalizer, redaction worker, ``session.record``) and declares through it
  (``session.sensor_status``), read by two daemon threads: the reader (``read_sensor``, which asks
  the pod whether the sensor terminated when its log ends) and the timer (``keep_checking``:
  the heartbeat, the declarations to send again, and the session's expiry, the ``--until`` of
  the design, after which nothing is read).
* ``extend`` when a signed extension was accepted (after the engine's answer): the new expiry,
  read on by the current sensor. **A pod holds one sensor at a time** (W1, ADR-014 amendment of
  2026-12-13): an ephemeral container takes no resources of its own, so every sensor draws on the
  target pod's memory. No sensor is attached at the extension; when the current sensor ends (its
  fixed lifetime of 4 h, shorter than an extended session can live) and the session is still live
  and was extended, the next one, ``br-sensor-<session>-<n>``, is attached (``_follow``, on a
  thread of its own, one at a time per session, ``_Sensor.extending``), named in the evidence with
  its target container (``session.sensor_attached``) and read by a fresh stream (its ``seq``
  starts at 1). The gap from the end to the new sensor's first line is declared DEGRADED
  (``handover_gap_<n>``, one code per sensor); an end that is not the sensor's own (a non-zero
  exit code) is declared UNAVAILABLE first (``sensor_terminated``). A target whose container is restarting
  is waited for (``_attach_patiently``, DEGRADED ``extension_sensor_delayed``), before the patch or
  after it: a sensor that is already in the pod is only confirmed, never attached again, and one
  that is not confirmed in time is declared UNAVAILABLE (``sensor_left_attached``) and never read. An
  attach that fails is declared UNAVAILABLE (``extension_sensor_not_attached``) by a stream that only keeps that status
  sent, never a heartbeat; a signed extension is never rolled back. If the reading had stopped at
  the old expiry before the extension came (the controller's clock passed it while the engine
  still verified the extension), the same sensor is read again, skipping what was read.
* ``stop`` when the session is closed or aborted, or the engine no longer has it: every stream of
  the session is closed, their timers end at once and their readers at the next line or read
  timeout.

Each record names the sensor container it was read from (the controller's name, never the
line's), so a hand-over's two records of one event can be told apart. Each reader asks the pod
for its own sensor's state when its log ends: a terminated sensor is
``sensor_terminated``, a pod that no longer exists ``target_gone``. So is a pod made again under
the same name: no line of it is taken (the pod must have the uid the attach patch tested and hold
the sensor as an ephemeral container, C-I1), and no sensor of the session joins it. The sensor runs for its fixed
lifetime (it takes no argument, ADR-014 and TASK-014 E1): what it prints after the session ended
is never read.
"""

from __future__ import annotations

import functools
import logging
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Final, Protocol

from bladerunner.controller.ingest import SensorIngest
from bladerunner.hunt.session import SESSION_ID
from bladerunner.k8s import ephemeral, sensor_stream
from bladerunner.k8s.client import NotFound
from bladerunner.k8s.ephemeral import Attached, AttachRefused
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
# The target's container is between two runs: the next sensor waits for it, at most in all
# ``SUCCESSOR_WAIT_S`` (past the longest back-off of a container that keeps failing, 5 minutes).
DELAYED_ON_EXTENSION: Final = "extension_sensor_delayed"
SUCCESSOR_WAIT_S: Final = 360.0
SUCCESSOR_FIRST_DELAY_S: Final = 1.0
SUCCESSOR_MAX_DELAY_S: Final = 30.0
TARGET_GONE: Final = "target_gone"
SENSOR_LEFT: Final = ephemeral.REFUSED_LEFT  # in the pod, and never read
SENSOR_UNCONFIRMED: Final = "sensor_unconfirmed"  # an attach whose answer was lost
STUCK_WAITING: Final = "sensor_stuck_waiting"  # never started (its image never pulled): restart
SENSOR_WAITING_S: Final = 120.0  # how long a sensor may wait to start before it is declared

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


# What the session's streams declare, and what the controller's sensors add (fix wave W11).
DECLARED: Final = sensor_stream.DECLARED | frozenset(
    {
        (sensor_stream.UNAVAILABLE, TARGET_GONE),
        (sensor_stream.UNAVAILABLE, NOT_ATTACHED_ON_EXTENSION),
        (sensor_stream.UNAVAILABLE, SENSOR_LEFT),
        (sensor_stream.UNAVAILABLE, SENSOR_UNCONFIRMED),
        (sensor_stream.DEGRADED, DELAYED_ON_EXTENSION),
        (sensor_stream.DEGRADED, SENSOR_NOT_NAMED),
        (sensor_stream.UNAVAILABLE, STUCK_WAITING),
    }
    | {(sensor_stream.DEGRADED, handover_gap(n)) for n in range(1, ephemeral.MAX_GENERATION + 1)}
)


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
    stream: SensorStream | None = None  # the current sensor's
    generation: int = 0  # the last sensor tried: 0 at the open, n for the n-th that followed
    streams: list[SensorStream] = field(default_factory=list)  # every one still to close
    extended: bool = False  # a signed extension was accepted
    pod_uid: str | None = None  # of the pod the first sensor was attached to
    ended: bool = False  # the current sensor ended and was followed (or that was tried)
    extending: threading.Lock = field(default_factory=threading.Lock)  # one attach at a time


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
        wall: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._client = client
        self._wall = wall
        self._monotonic = monotonic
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

    def generation(self, session_id: str) -> int:
        """The generation of the session's last sensor tried (0 for none)."""
        with self._lock:
            sensor = self._sensors.get(session_id)
            return sensor.generation if sensor is not None else 0

    def stream(self, session_id: str) -> SensorStream:
        """The stream of a started session (``KeyError`` otherwise)."""
        with self._lock:
            found = self._sensors[session_id].stream
        if found is None:
            raise KeyError(session_id)
        return found

    def attach(self, opened: Mapping[str, object]) -> Attached:
        """Attach the sensor of the session the engine opened (``opened``: its answer); return
        the target container and the uid of its pod."""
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
            sensor = self._sensors[session_id] = _Sensor(namespace, pod, expires_at)
        try:
            attached = ephemeral.attach(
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
        sensor.pod_uid = attached.pod_uid
        return attached

    def start(self, session_id: str) -> None:
        """Start reading the attached sensor of ``session_id`` (``KeyError`` if it is not)."""
        with self._lock:
            sensor = self._sensors[session_id]
            stream = self._stream(session_id, sensor, 0)
            stream.pod_uid = sensor.pod_uid
            sensor.stream = stream
            sensor.streams.append(stream)
        self._read(session_id, sensor, stream)
        self._check(session_id, stream)

    def _stream(
        self,
        session_id: str,
        sensor: _Sensor,
        generation: int,
        after_seq: int | None = None,
    ) -> SensorStream:
        name = ephemeral.sensor_name(session_id, generation)  # ValueError past the last one
        return SensorStream(
            session_id,
            functools.partial(self._ingest.ingest, sensor=name),
            lambda sid, state, code: self._ingest.status(sid, name, state, code),
            expires_at=sensor.expires_at,
            generation=generation,
            after_seq=after_seq,
        )

    def _name(self, session_id: str, generation: int) -> str:
        return f"{session_id}-{generation}" if generation else session_id

    def _read(self, session_id: str, sensor: _Sensor, stream: SensorStream) -> None:
        path = ephemeral.pod_path(sensor.namespace, sensor.pod)
        generation = stream.generation
        since = self._monotonic()

        def ours(pod: Mapping[str, Any]) -> bool:
            return ephemeral.holds_sensor(pod, stream.pod_uid, session_id, generation)

        def confirm() -> str | None:
            try:
                return None if ours(self._client.get(path)) else TARGET_GONE
            except NotFound:
                return TARGET_GONE

        def terminated() -> bool | str:
            try:
                pod = self._client.get(path)
            except NotFound:
                return TARGET_GONE  # the pod is gone: so is its sensor, for good
            if not ours(pod):
                return TARGET_GONE  # another pod's state says nothing of this sensor
            code = ephemeral.sensor_exit_code(pod, session_id, generation)
            if code is None:
                started = ephemeral.sensor_started(pod, session_id, generation)
                if not started and self._monotonic() - since > SENSOR_WAITING_S:
                    return STUCK_WAITING  # it ends only with the pod (re-review M4)
                return False
            self._follow(session_id, sensor, stream, code)
            return True  # declared by the reader, unless the next sensor took over

        def read() -> None:
            read_sensor(
                self._client,
                sensor.namespace,
                sensor.pod,
                stream,
                confirm=confirm,
                terminated=terminated,
            )

        self._spawn(f"sensor-read-{self._name(session_id, generation)}", read)

    def _check(self, session_id: str, stream: SensorStream) -> None:
        name = f"sensor-check-{self._name(session_id, stream.generation)}"
        self._spawn(name, lambda: keep_checking(stream, self._period_s))

    def extend(self, session_id: str, expires_at: object) -> None:
        """A signed extension moved the session's expiry to ``expires_at`` (ISO 8601): the current
        sensor is read to it, and its end is followed by the next one. See the module."""
        moved = _expiry(expires_at)
        if moved is None:
            logger.warning("%s: the extended expiry is malformed: kept", session_id)
            return
        again: SensorStream | None = None
        with self._lock:
            sensor = self._sensors.get(session_id)
            if sensor is None:
                return
            sensor.expires_at = moved
            sensor.extended = True
            current = sensor.stream
            if current is None:
                return  # not started yet: the start reads to the new expiry
            if current.closed and not current.retrying and not sensor.ended:
                # the reading stopped at the old expiry: the same sensor runs on, read it again
                again = self._stream(session_id, sensor, current.generation, current.last_seq)
                again.pod_uid = current.pod_uid
                sensor.stream = again
                sensor.streams.append(again)
            still_read = [s for s in sensor.streams if not s.closed and not s.retrying]
        for stream in still_read:
            stream.extend(moved)
        if again is not None:
            self._read(session_id, sensor, again)
            self._check(session_id, again)

    def _follow(self, session_id: str, sensor: _Sensor, stream: SensorStream, code: int) -> None:
        """The sensor ``stream`` reads ended with exit ``code``: in an extended session that is
        still live, the next sensor follows it. Otherwise its reader declares the end."""
        with self._lock:
            if (
                self._sensors.get(session_id) is not sensor
                or sensor.stream is not stream
                or stream.closed
                or sensor.ended
                or not sensor.extended
                or self._wall() >= sensor.expires_at
                or stream.generation >= ephemeral.MAX_GENERATION
            ):
                return
            generation = sensor.generation = stream.generation + 1
            sensor.ended = True
        if code != 0:
            stream.terminated()  # not the sensor's own end: on the record, before the next one
        try:
            self._spawn(
                f"sensor-extend-{self._name(session_id, generation)}",
                lambda: self._attach_next(session_id, sensor, generation),
            )
        except Exception as exc:  # noqa: BLE001 - not followed: the reader declares the end
            logger.error("%s: the next sensor was not started: %s", session_id, type(exc).__name__)
            with self._lock:
                sensor.generation, sensor.ended = generation - 1, False
            return
        stream.close()  # its end is not the session's: the next sensor follows it

    def _attach_next(self, session_id: str, sensor: _Sensor, generation: int) -> None:
        """The thread of the next sensor: one at a time per session, attach it, name it in the
        evidence, then read it."""
        with sensor.extending:
            self._next(session_id, sensor, generation)

    def _next(self, session_id: str, sensor: _Sensor, generation: int) -> None:
        with self._lock:
            if self._sensors.get(session_id) is not sensor:
                return  # stopped meanwhile
            stream = self._stream(session_id, sensor, generation)
            sensor.streams.append(stream)
        stream.degraded(handover_gap(generation))  # nothing is read until it speaks
        try:
            attached = self._attach_patiently(session_id, sensor, stream)
            if attached is None:
                return  # stopped meanwhile
            target, stream.pod_uid = attached.target_container, attached.pod_uid
        except Exception as exc:  # noqa: BLE001 - a signed extension is never rolled back
            code = exc.code if isinstance(exc, AttachRefused) else type(exc).__name__
            logger.error("%s: the next sensor was not attached: %s", session_id, code)
            stream.retry_only()  # no sensor to hear from: only its status is kept sent
            if code == ephemeral.REFUSED_NOT_FOUND:
                stream.ended(TARGET_GONE)
            elif code == ephemeral.REFUSED_LEFT:
                stream.ended(SENSOR_LEFT)
            elif code == ephemeral.REFUSED_UNCONFIRMED:
                stream.ended(SENSOR_UNCONFIRMED)
            else:
                stream.ended(NOT_ATTACHED_ON_EXTENSION)
            self._check(session_id, stream)
            return
        with self._lock:
            if self._sensors.get(session_id) is not sensor:
                stream.close()  # stopped meanwhile: never read
                return
            sensor.stream, sensor.ended = stream, False
        name = ephemeral.sensor_name(session_id, generation)
        try:
            self._ingest.sensor_attached(session_id, name, target)
        except Exception as exc:  # noqa: BLE001 - read anyway; the evidence says it is not named
            logger.error("%s: %s was not named: %s", session_id, name, type(exc).__name__)
            stream.degraded(SENSOR_NOT_NAMED)
        self._read(session_id, sensor, stream)
        self._check(session_id, stream)

    def _attach_patiently(
        self, session_id: str, sensor: _Sensor, stream: SensorStream
    ) -> Attached | None:
        """Attach the next sensor. The suspect chooses when its container restarts, so one that
        does not say who it runs as at the hand-over is declared and waited for, longer each time
        and ``SUCCESSOR_WAIT_S`` in all. Once the patch was sent there is never another one: only
        who runs is asked again. None if the session ended meanwhile."""
        delay, left = SUCCESSOR_FIRST_DELAY_S, SUCCESSOR_WAIT_S
        placed: ephemeral.SensorLeft | None = None
        while not stream.closed:
            try:
                if placed is not None:
                    return ephemeral.confirm(
                        self._client,
                        sensor.namespace,
                        sensor.pod,
                        placed,
                        session_id=session_id,
                        generation=stream.generation,
                    )
                return ephemeral.attach(
                    self._client,
                    sensor.namespace,
                    sensor.pod,
                    session_id=session_id,
                    image=self._image,
                    wait_s=self._wait_s,
                    generation=stream.generation,
                    expected_uid=sensor.pod_uid,
                )
            except ephemeral.SensorLeft as there:
                if not there.later or left <= 0:
                    raise
                placed = there
            except AttachRefused as refused:
                if refused.code != ephemeral.REFUSED_IDENTITY_UNKNOWN or left <= 0:
                    raise
            stream.degraded(DELAYED_ON_EXTENSION)
            wait = min(delay, left)
            if stream.wait(wait) or self._wall() >= sensor.expires_at:
                break
            delay, left = min(2 * delay, SUCCESSOR_MAX_DELAY_S), left - wait
        stream.close()
        return None

    def stop(self, session_id: str) -> None:
        """The session ended: nothing more of its sensors is read."""
        with self._lock:
            sensor = self._sensors.pop(session_id, None)
        if sensor is not None:
            for stream in sensor.streams:
                stream.close()
