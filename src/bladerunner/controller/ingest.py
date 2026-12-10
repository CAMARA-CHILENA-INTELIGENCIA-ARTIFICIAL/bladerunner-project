# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Skeleton."""

from __future__ import annotations

import socket
from collections.abc import Callable, Mapping

from bladerunner.controller.wire import call

Send = Callable[[str, Mapping[str, object]], object]


def engine_caller(connect: Callable[[], socket.socket], deadline_s: float = 5.0) -> Send:
    def send(kind: str, args: Mapping[str, object]) -> object:
        with connect() as conn:
            return call(conn, kind, args, deadline_s=deadline_s)

    return send


class SensorIngest:
    def __init__(self, send: Send) -> None:
        self._send = send

    def open(self, session_id: str) -> None:
        pass

    def close(self, session_id: str) -> None:
        pass

    def ingest(
        self, session_id: str, source: str, type: str, payload: object, observed_at: object = None
    ) -> str:
        reply = self._send(
            "session.record",
            {"session_id": session_id, "source": source, "type": type, "event": payload},
        )
        assert isinstance(reply, dict)
        return str(reply["citation"])
