# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""In-memory stand-ins for the hunt session's collaborators."""

from __future__ import annotations

from collections.abc import Mapping


class FakeRecorder:
    """Keeps events in memory. With ``fail`` set it behaves like a broken disk."""

    def __init__(self) -> None:
        self.events: list[tuple[str, str, dict[str, object]]] = []
        self.sealed = False
        self.fail = False

    def append(self, source: str, type: str, payload: Mapping[str, object]) -> str:
        self._check()
        self.events.append((source, type, dict(payload)))
        return f"events/{len(self.events):06d}"

    def seal(self) -> str:
        self._check()
        self.sealed = True
        return "f" * 64

    def _check(self) -> None:
        if self.fail:
            raise OSError("disk full")
        if self.sealed:
            raise RuntimeError("already sealed")

    def of_type(self, type: str) -> list[dict[str, object]]:
        return [payload for _, event_type, payload in self.events if event_type == type]
