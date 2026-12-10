# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Skeleton of the redaction worker (C14): not implemented yet."""

from __future__ import annotations

import sys
from collections.abc import Callable
from typing import BinaryIO

from bladerunner.hunt.redaction import Redacted, Redactor

LOST_TIMEOUT = ""
LOST_CLOSING = ""
LOST_FAILED = ""
MAX_LINE_BYTES = 0
MAX_ANSWER_BYTES = 0

__all__ = ["Redactor"]


class RedactionLost(Exception):
    def __init__(self, marker: str) -> None:
        super().__init__(marker)
        self.marker = marker


class _Process:
    popen: object


class RedactionWorker:
    def __init__(self, *, deadline_s: float = 2.0, argv: list[str] | None = None) -> None:
        self._argv: list[str] = []
        self._env: dict[str, str] = {}
        self._process: _Process | None = None

    def redact(
        self, key: bytes, payload: object, *, stop: Callable[[], bool] | None = None
    ) -> Redacted:
        return Redacted(None)

    def close(self) -> None:
        pass


def serve(stdin: BinaryIO, stdout: BinaryIO) -> int:
    return 0


def main() -> int:
    return serve(sys.stdin.buffer, sys.stdout.buffer)
