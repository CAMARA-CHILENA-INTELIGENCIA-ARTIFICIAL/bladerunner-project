# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Skeleton of the Kubernetes actuator base (C13): not implemented yet."""

from __future__ import annotations

import http.server
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, ClassVar

from bladerunner.policy.capability import Order, OrderKey

QUARANTINE_ACTION = "quarantine_label_test"
QUARANTINE_LABEL = "bladerunner.io/quarantine"
CANCEL_ACTION = "cancel"


@dataclass(frozen=True)
class Outcome:
    ok: bool
    detail: str


class Mutations:
    def patch(self, ops: list[dict[str, object]]) -> dict[str, Any]:
        return {}

    def delete(self, *, propagation: str | None = None) -> dict[str, Any]:
        return {}


class KubernetesActuator:
    actions: ClassVar[frozenset[str]] = frozenset()

    def __init__(self, client: Any, key: OrderKey, *, clock: Callable[[], float] = time.time) -> None:
        self._max_decisions = 0

    def perform(self, envelope: bytes) -> Outcome:
        return Outcome(True, "x")

    def _run(self, order: Order, mutations: Mutations) -> str:
        return "x"


class QuarantineLabelActuator(KubernetesActuator):
    actions = frozenset({QUARANTINE_ACTION})


def make_server(actuator: KubernetesActuator, address: tuple[str, int]) -> http.server.ThreadingHTTPServer:
    return http.server.ThreadingHTTPServer(address, http.server.BaseHTTPRequestHandler)
