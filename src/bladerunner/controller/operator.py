# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The controller's operator socket (C18, D9): what ``bladerunner-ctl`` reaches with
``kubectl exec``.

Each command is relayed to the engine socket as it came: the controller holds no key and decides
nothing, and the engine checks every argument and verifies every signature itself
(``engine.operator``). The controller only adds what is its own, the session's sensor ingest
(``controller.ingest``):

* ``session.open``: first the ingest of the sessions the engine no longer has is closed (a TTL
  or a conclusion closes a session without the controller hearing of it); then the engine opens
  the session, the ingest opens its redaction worker, and the engine is told the sensors are
  ready. If the ingest cannot open, the session is aborted (``ingest_unavailable``).
* ``session.abort`` and ``session.close``: relayed, then the session's ingest is closed, also when
  the engine no longer has the session (``no_session``); a close the engine refuses keeps it.
* ``session.extend`` and ``proposals.submit_approval`` carry signatures, which the engine checks
  with ``ssh-keygen``: they get ``SIGNED_DEADLINE_S`` instead of the protocol's 5 s.

An engine that cannot be reached, or answers out of shape, is ``engine_unreachable``.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Final

from bladerunner.controller.ingest import Send, SensorIngest
from bladerunner.controller.wire import Handler, RequestRefused, WireError
from bladerunner.hunt.session import SESSION_ID

logger = logging.getLogger(__name__)

SIGNED_DEADLINE_S: Final = 25.0
CONTROLLER_ACTOR: Final = "controller"
_PLAIN: Final = ("session.status", "session.extension_request", "proposals.list", "proposals.show")
_SIGNED: Final = ("session.extend", "proposals.submit_approval")
_CLOSING: Final = ("session.abort", "session.close")
OPERATOR_COMMANDS: Final = ("session.open", *_PLAIN, *_SIGNED, *_CLOSING)


def _relay(send: Send, kind: str, args: Mapping[str, object]) -> object:
    try:
        return send(kind, args)
    except RequestRefused:
        raise
    except (WireError, OSError) as exc:
        logger.warning("the engine did not answer %s: %s", kind, type(exc).__name__)
        raise RequestRefused("engine_unreachable") from None


def operator_handlers(send: Send, signed: Send, ingest: SensorIngest) -> dict[str, Handler]:
    """The operator's commands: ``send`` reaches the engine with the protocol's deadline,
    ``signed`` with ``SIGNED_DEADLINE_S``."""

    def forget_closed() -> None:
        status = _relay(send, "status", {})
        listed = status.get("sessions") if isinstance(status, dict) else None
        if not isinstance(listed, list):
            raise RequestRefused("engine_unreachable")
        open_ids = {item.get("session_id") for item in listed if isinstance(item, dict)}
        for session_id in ingest.sessions():
            if session_id not in open_ids:
                ingest.close(session_id)

    def open_session(args: Mapping[str, object]) -> object:
        forget_closed()
        opened = _relay(send, "session.open", args)
        session_id = opened.get("session_id") if isinstance(opened, dict) else None
        if type(session_id) is not str or not SESSION_ID.fullmatch(session_id):
            raise RequestRefused("engine_unreachable")
        try:
            ingest.open(session_id)
        except Exception as exc:  # noqa: BLE001 - no ingest, no session
            logger.error("%s: the sensor ingest did not open: %s", session_id, type(exc).__name__)
            roll_back(session_id)
            raise RequestRefused("ingest_unavailable") from None
        try:
            return _relay(send, "session.sensors_ready", {"session_id": session_id})
        except RequestRefused as refused:
            logger.error("%s: the sensors were not marked ready: %s", session_id, refused.code)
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
        def handle(args: Mapping[str, object]) -> object:
            session_id = args.get("session_id")
            try:
                answer = _relay(send, kind, args)
            except RequestRefused as refused:
                if refused.code == "no_session" and type(session_id) is str:
                    ingest.close(session_id)  # the engine forgot it: so does the ingest
                raise
            if type(session_id) is str:
                ingest.close(session_id)
            return answer

        return handle

    def relayed(kind: str, sender: Send) -> Handler:
        return lambda args: _relay(sender, kind, args)

    handlers: dict[str, Handler] = {"session.open": open_session}
    handlers.update({kind: relayed(kind, send) for kind in _PLAIN})
    handlers.update({kind: relayed(kind, signed) for kind in _SIGNED})
    handlers.update({kind: closing(kind) for kind in _CLOSING})
    return handlers
