# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Skeleton."""

from __future__ import annotations

import socket
from collections.abc import Callable
from typing import Final

from bladerunner.controller.wire import call
from bladerunner.hunt.proposals import TargetRef

RESOLVE_DEADLINE_S: Final = 2.0


class ResolverUnavailable(Exception):
    pass


class RemoteTargetResolver:
    def __init__(
        self, connect: Callable[[], socket.socket], *, deadline_s: float = RESOLVE_DEADLINE_S
    ) -> None:
        self._connect = connect
        self._deadline_s = deadline_s

    def current_uid(self, target: TargetRef) -> str | None:
        with self._connect() as conn:
            call(conn, "resolve_target", {}, deadline_s=5.0)
        return None
