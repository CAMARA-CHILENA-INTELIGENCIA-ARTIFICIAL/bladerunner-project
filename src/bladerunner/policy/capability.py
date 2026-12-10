# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Skeleton of the signed orders across processes (C15): not implemented yet."""

from __future__ import annotations

import dataclasses
import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

KIND_ACT = "act"
KIND_GRANT = "grant"
MAX_ORDER_TTL_S = 0
MAX_ENVELOPE_BYTES = 16 * 1024
MIN_KEY_BYTES = 0


class OrderRefused(PermissionError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class OrderKey:
    def __init__(self, material: bytes) -> None:
        self._material = material

    @classmethod
    def from_file(cls, path: Path) -> OrderKey:
        return cls(path.read_bytes())

    def _mac(self, data: bytes) -> str:
        return ""


@dataclass(frozen=True)
class OrderTarget:
    kind: str
    namespace: str
    name: str
    uid: str


@dataclass(frozen=True)
class Order:
    order_id: str
    kind: str
    session_id: str
    decision_id: str | None
    action: str
    target: OrderTarget
    exp: int
    nonce: str


def new_order(
    *,
    kind: str,
    session_id: str,
    decision_id: str | None,
    action: str,
    target: OrderTarget,
    now: float,
    ttl_s: int = 30,
) -> Order:
    return Order("", kind, session_id, decision_id, action, target, 0, "")


def sign_order(key: OrderKey, order: Order) -> bytes:
    return json.dumps({"order": dataclasses.asdict(order), "mac": ""}).encode()


class OrderVerifier:
    def __init__(
        self,
        key: OrderKey,
        *,
        kind: str,
        actions: frozenset[str],
        clock: Callable[[], float] = time.time,
        max_nonces: int = 4096,
    ) -> None:
        self._clock = clock

    def verify(self, envelope: bytes) -> Order:
        return Order("", "", "", None, "", OrderTarget("", "", "", ""), 0, "")
