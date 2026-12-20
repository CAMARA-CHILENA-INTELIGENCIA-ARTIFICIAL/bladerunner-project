# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The controller's operator socket (C18, D9): what ``bladerunner-ctl`` reaches with
``kubectl exec``.

Each command is relayed to the engine socket as it came: the controller holds no key and decides
nothing, and the engine checks every argument and verifies every signature itself
(``engine.operator``). The controller only adds what is its own, the session's sensor ingest
(``controller.ingest``):

* ``session.open``: first the ingest and the pod sensor of the sessions the engine no longer has
  are closed (a TTL or a conclusion closes a session without the controller hearing of it); then
  the engine opens the session, the ingest opens its redaction worker, the pod sensor is attached
  to the session's target (``controller.sensors``, TASK-014 E7), the engine is told the sensors
  are ready, and only then is the sensor's log read. If the ingest cannot open, the session is
  aborted (``ingest_unavailable``); if the sensor is not attached, it is aborted with the attach's
  code (``target_runs_as_sensor_uid``, ``attach_forbidden``, ...; ``sensor_not_attached`` for
  anything else): a hunt never runs without its sensor. The engine's ``sensors_ready`` names the
  sensor, the container whose process namespace it shares (the pod's first) and the uid of the
  pod the attach patch tested, so the evidence records them. A start that fails after the attach (the sensors not marked ready, the reading not
  started) is aborted too (``not_started``); the sensor runs on in the pod, since an ephemeral
  container is never removed, and the evidence records it first (UNAVAILABLE
  ``sensor_left_attached``; ``sensor_unconfirmed`` for an attach whose answer was lost and that
  the pod could not confirm).
* ``session.abort`` and ``session.close``: relayed, then the session's ingest and sensor are
  closed, also when the engine no longer has the session (``no_session``); a close the engine
  refuses keeps them.
* ``session.extend``, ``session.promote``, ``session.release`` and ``proposals.submit_approval`` carry
  signatures, which the engine checks
  with ``ssh-keygen``: they get ``SIGNED_DEADLINE_S`` instead of the protocol's 5 s. An accepted
  extension moves the expiry the sensor is read to, after the engine's answer; the next sensor is
  attached only when the current one ends (one per pod, ``controller.sensors``). If the sensors
  cannot take the extension, it stands: it is declared (UNAVAILABLE
  ``extension_sensor_not_attached``) and the answer says so (``sensor``).

A session the engine holds open whose sensor nobody reads (the controller restarted, its readers
went with it) is declared UNAVAILABLE ``reader_lost`` and aborted by the controller (W7): at the
controller's start (``forget_lost``, tried again until the engine answers) and before every open.
Opens and this check take one lock, so a session being opened is never taken for a lost one; an
open waits ``OPEN_LOCK_WAIT_S`` for it (``open_in_progress``) and aborts at most
``MAX_LOST_PER_OPEN`` lost sessions, so its worst case stays within ``bladerunner-ctl``'s start
deadline; the start check aborts them all and is tried again if an abort fails.

An engine that cannot be reached, or answers out of shape, is ``engine_unreachable``.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Mapping
from typing import Final, NoReturn, Protocol

from bladerunner.controller import sensors as pod_sensors
from bladerunner.controller.ingest import Send, SensorIngest
from bladerunner.controller.wire import Handler, RequestRefused, WireError
from bladerunner.hunt.session import SESSION_ID
from bladerunner.k8s.ephemeral import (
    REFUSED_UNCONFIRMED,
    Attached,
    AttachRefused,
    SensorLeft,
    sensor_name,
)

logger = logging.getLogger(__name__)

SIGNED_DEADLINE_S: Final = 25.0
# The relays that wait for a CCHIA pass in the engine (ADR-017 item 5): an open, its 5 s and the
# before-pass (``settings.MAX_BEFORE_DEADLINE_S``); a close, the after-pass
# (``settings.MAX_AFTER_DEADLINE_S``), the seal and the revoke. tests/test_controller_ctl.py ties
# them to those limits.
OPEN_DEADLINE_S: Final = 25.0
CLOSE_DEADLINE_S: Final = 135.0
CONTROLLER_ACTOR: Final = "controller"
SENSOR_LEFT: Final = pod_sensors.SENSOR_LEFT  # a rolled-back start whose sensor runs on
SENSOR_UNCONFIRMED: Final = pod_sensors.SENSOR_UNCONFIRMED
EXTENSION_SENSOR: Final = "extension_sensor_not_attached"  # an extension whose sensor can't follow
READER_LOST: Final = "reader_lost"  # an open session whose sensor nobody reads
OPEN_LOCK_WAIT_S: Final = 10.0  # an open behind another one waits this long, then is refused
MAX_LOST_PER_OPEN: Final = 2  # lost sessions an open aborts; the start check aborts them all
# Every (status, code) a session's sensor can be declared with: the streams', the sensors' and
# these; the engine writes each from its headroom (``engine.sessions.MAX_SENSOR_STATUSES``).
DECLARED: Final = pod_sensors.DECLARED | frozenset(
    ("UNAVAILABLE", code)
    for code in (SENSOR_LEFT, SENSOR_UNCONFIRMED, READER_LOST, EXTENSION_SENSOR)
)
_PLAIN: Final = (
    "session.status",
    "session.extension_request",
    "session.promotion_request",
    "session.release_request",
    "proposals.list",
    "proposals.show",
)
_SIGNED: Final = (
    "session.extend",
    "session.promote",
    "session.release",
    "proposals.submit_approval",
)
_CLOSING: Final = ("session.abort", "session.close")
OPERATOR_COMMANDS: Final = ("session.open", *_PLAIN, *_SIGNED, *_CLOSING)


class Sensors(Protocol):
    """The pod sensors of the sessions (``controller.sensors.PodSensors``)."""

    def attach(self, opened: Mapping[str, object]) -> Attached | None: ...

    def start(self, session_id: str) -> None: ...

    def stop(self, session_id: str) -> None: ...

    def extend(self, session_id: str, expires_at: object) -> None: ...

    def sessions(self) -> list[str]: ...

    def generation(self, session_id: str) -> int: ...


class _NoSensors:
    """No pod sensor: the sessions run on the ingest alone (tests of the relay only)."""

    def attach(self, opened: Mapping[str, object]) -> Attached | None:
        return None

    def start(self, session_id: str) -> None:
        return None

    def stop(self, session_id: str) -> None:
        return None

    def extend(self, session_id: str, expires_at: object) -> None:
        return None

    def sessions(self) -> list[str]:
        return []

    def generation(self, session_id: str) -> int:
        return 0


def _relay(send: Send, kind: str, args: Mapping[str, object]) -> object:
    try:
        return send(kind, args)
    except RequestRefused:
        raise
    except (WireError, OSError) as exc:
        logger.warning("the engine did not answer %s: %s", kind, type(exc).__name__)
        raise RequestRefused("engine_unreachable") from None


def operator_handlers(
    send: Send, signed: Send, ingest: SensorIngest, *, sensors: Sensors | None = None
) -> dict[str, Handler]:
    """The operator's commands: ``send`` reaches the engine with the protocol's deadline,
    ``signed`` with ``SIGNED_DEADLINE_S``; ``sensors`` attaches and reads each session's pod
    sensor (none: the relay alone)."""
    return operator_service(send, signed, ingest, sensors=sensors)[0]


def operator_service(
    send: Send,
    signed: Send,
    ingest: SensorIngest,
    *,
    sensors: Sensors | None = None,
    open_send: Send | None = None,
    close_send: Send | None = None,
) -> tuple[dict[str, Handler], Callable[[], None]]:
    """The operator's commands and ``forget_lost``, the controller's start check: an open
    session nobody reads is declared ``reader_lost`` and aborted (``RequestRefused`` when the
    engine cannot be asked). ``open_send`` and ``close_send`` relay ``session.open`` and
    ``session.close`` (``OPEN_DEADLINE_S`` and ``CLOSE_DEADLINE_S``: the CCHIA passes); ``send``
    by default."""
    pods: Sensors = sensors if sensors is not None else _NoSensors()
    to_open = open_send or send
    to_close = close_send or send
    opening = threading.Lock()  # an open and the reader check, one at a time

    def forget_closed(limit: int | None = MAX_LOST_PER_OPEN) -> None:
        status = _relay(send, "status", {})
        listed = status.get("sessions") if isinstance(status, dict) else None
        if not isinstance(listed, list):
            raise RequestRefused("engine_unreachable")
        open_ids = {item.get("session_id") for item in listed if isinstance(item, dict)}
        for session_id in ingest.sessions():
            if session_id not in open_ids:
                ingest.close(session_id)
        for session_id in pods.sessions():
            if session_id not in open_ids:
                pods.stop(session_id)
        if sensors is None:
            return  # the relay alone: nothing reads a sensor, nothing is lost
        read = set(pods.sessions())
        lost = sorted(
            i for i in open_ids if type(i) is str and i not in read and SESSION_ID.fullmatch(i)
        )
        failed = False
        for session_id in lost[:limit]:  # an open's share is bounded (its deadline, M6)
            logger.error("%s: open with nobody reading its sensor: aborted", session_id)
            declare(session_id, READER_LOST)
            ingest.close(session_id)
            failed = not aborted(session_id) or failed
        if failed and limit is None:
            raise RequestRefused("engine_unreachable")  # the start check is tried again (M7)

    def aborted(session_id: str) -> bool:
        try:
            _relay(send, "session.abort", {"session_id": session_id, "actor": CONTROLLER_ACTOR})
        except RequestRefused as refused:
            return refused.code == "no_session"
        return True

    def forget_lost() -> None:
        with opening:
            forget_closed(None)

    def open_session(args: Mapping[str, object]) -> object:
        if not opening.acquire(timeout=OPEN_LOCK_WAIT_S):
            raise RequestRefused("open_in_progress")
        try:
            return _open(args)
        finally:
            opening.release()

    def _open(args: Mapping[str, object]) -> object:
        forget_closed()
        opened = _relay(to_open, "session.open", args)
        if not isinstance(opened, dict):
            raise RequestRefused("engine_unreachable")
        session_id = opened.get("session_id")
        if type(session_id) is not str or not SESSION_ID.fullmatch(session_id):
            raise RequestRefused("engine_unreachable")
        try:
            ingest.open(session_id)
        except Exception as exc:  # noqa: BLE001 - no ingest, no session
            logger.error("%s: the sensor ingest did not open: %s", session_id, type(exc).__name__)
            roll_back(session_id)
            raise RequestRefused("ingest_unavailable") from None
        try:
            attached = pods.attach(opened)
        except Exception as exc:  # noqa: BLE001 - no sensor, no hunt
            code = exc.code if isinstance(exc, AttachRefused) else "sensor_not_attached"
            if isinstance(exc, SensorLeft):  # the patch was sent: the sensor runs on (C-I2)
                logger.error("%s: the sensor is not to be read: %s", session_id, exc.why)
            else:
                logger.error("%s: the sensor was not attached: %s", session_id, code)
            if code == SENSOR_LEFT:
                leave(session_id, opened)
            if code == REFUSED_UNCONFIRMED:  # it may run in the pod: on the record
                declare(session_id, SENSOR_UNCONFIRMED)
            ingest.close(session_id)
            roll_back(session_id)
            raise RequestRefused(code) from None
        ready_args: dict[str, object] = {"session_id": session_id}
        if attached is not None:
            ready_args.update(sensor=sensor_name(session_id), **attached._asdict())
        try:
            ready = _relay(send, "session.sensors_ready", ready_args)
        except RequestRefused as refused:
            logger.error("%s: the sensors were not marked ready: %s", session_id, refused.code)
            not_started(session_id, attached, opened)
        try:
            pods.start(session_id)
        except Exception as exc:  # noqa: BLE001 - never observing with nobody reading
            logger.error(
                "%s: the sensor's reading did not start: %s", session_id, type(exc).__name__
            )
            not_started(session_id, attached, opened)
        return ready

    def declare(session_id: str, code: str, generation: int = 0) -> bool:
        try:
            ingest.status(session_id, sensor_name(session_id, generation), "UNAVAILABLE", code)
        except Exception as exc:  # noqa: BLE001 - the roll back goes on: logged
            logger.error("%s: %s was not recorded: %s", session_id, code, type(exc).__name__)
            return False
        return True

    def leave(session_id: str, opened: Mapping[str, object]) -> None:
        """Record the sensor that stays in the pod (an ephemeral container is never removed). If
        the session is closed already (a close raced the open, final review m-10), the record
        cannot take it: the controller's log names the sensor and its pod instead."""
        if declare(session_id, SENSOR_LEFT):
            return
        scope = opened.get("scope")
        where = (
            f"{scope.get('namespace')}/{scope.get('name')}"
            if isinstance(scope, dict)
            else "its target pod"
        )
        logger.error(
            "%s: sensor %s left attached in %s after the session closed: not on its record",
            session_id,
            sensor_name(session_id),
            where,
        )

    def not_started(
        session_id: str, attached: Attached | None, opened: Mapping[str, object]
    ) -> NoReturn:
        """Undo a start past the attach: the session's evidence records the sensor that runs on
        before its abort."""
        pods.stop(session_id)
        if attached is not None:
            leave(session_id, opened)
        ingest.close(session_id)
        roll_back(session_id)
        raise RequestRefused("not_started") from None

    def roll_back(session_id: str) -> None:
        """Abort a session the engine opened and the start could not finish: on the record, as
        an abort by the controller. Nothing is left half open."""
        try:
            _relay(send, "session.abort", {"session_id": session_id, "actor": CONTROLLER_ACTOR})
        except RequestRefused:
            pass  # the engine's sweep and the granter's reaper still close it

    def closing(kind: str) -> Handler:
        sender = to_close if kind == "session.close" else send

        def handle(args: Mapping[str, object]) -> object:
            session_id = args.get("session_id")
            try:
                answer = _relay(sender, kind, args)
            except RequestRefused as refused:
                if refused.code == "no_session" and type(session_id) is str:
                    pods.stop(session_id)  # the engine forgot it: so do the sensor
                    ingest.close(session_id)  # and the ingest
                raise
            if type(session_id) is str:
                pods.stop(session_id)
                ingest.close(session_id)
            return answer

        return handle

    def extend(args: Mapping[str, object]) -> object:
        answer = _relay(signed, "session.extend", args)
        session_id = args.get("session_id")
        expires_at = answer.get("expires_at") if isinstance(answer, dict) else None
        if type(session_id) is str and expires_at is not None:
            try:
                pods.extend(session_id, expires_at)
            except Exception as exc:  # noqa: BLE001 - the signed extension stands
                logger.error(
                    "%s: the extension's sensor was not started: %s", session_id, type(exc).__name__
                )
                declare(session_id, EXTENSION_SENSOR, pods.generation(session_id))
                return {**answer, "sensor": EXTENSION_SENSOR}  # type: ignore[dict-item]
        return answer

    def relayed(kind: str, sender: Send) -> Handler:
        return lambda args: _relay(sender, kind, args)

    handlers: dict[str, Handler] = {"session.open": open_session}
    handlers.update({kind: relayed(kind, send) for kind in _PLAIN})
    handlers.update({kind: relayed(kind, signed) for kind in _SIGNED})
    handlers["session.extend"] = extend
    handlers.update({kind: closing(kind) for kind in _CLOSING})
    return handlers, forget_lost
