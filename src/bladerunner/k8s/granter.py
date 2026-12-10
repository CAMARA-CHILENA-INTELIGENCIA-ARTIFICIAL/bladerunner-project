# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The granter (skeleton, red)."""

from __future__ import annotations

import http.server
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final

from bladerunner.policy.capability import OrderKey

GRANT_ACTIONS: Final = frozenset[str]()
SESSION_LABEL: Final = "bladerunner.io/session"


@dataclass(frozen=True)
class GrantOutcome:
    ok: bool
    detail: str


class Granter:
    def __init__(
        self,
        client: Any,
        key: OrderKey,
        *,
        namespaces: frozenset[str],
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._client = client

    def perform(self, envelope: bytes) -> GrantOutcome:
        return GrantOutcome(False, "not_built")


def make_server(granter: Granter, address: tuple[str, int]) -> http.server.ThreadingHTTPServer:
    server = http.server.ThreadingHTTPServer(address, http.server.BaseHTTPRequestHandler)
    server.daemon_threads = True
    return server
