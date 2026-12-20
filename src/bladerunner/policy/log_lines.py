# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Lines of the log that nobody waits for.

A write to the log may never come back: the node stops reading what the container says. An action
must not wait for one, so whoever may be on its way leaves the line here (``LogLines.put``) and one
thread of its own writes it. The queue is bounded: past it a line is dropped, whoever left it is
told (False), and the next one that is written says how many were lost. What the process had not
written when it ended is lost too: the evidence is what holds.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from typing import Final

logger = logging.getLogger(__name__)

MAX_WAITING: Final = 256


class LogLines:
    """Thread safe. Nothing here raises or waits for the log, but ``drain``."""

    def __init__(self, size: int = MAX_WAITING) -> None:
        self._waiting: queue.Queue[tuple[int, str]] = queue.Queue(size)
        self._lock = threading.Lock()
        self._writer: threading.Thread | None = None
        self._dropped = 0

    def put(self, level: int, line: str) -> bool:
        """Leave ``line`` to be written. False if it was dropped, or if nobody can write it now."""
        with self._lock:
            try:
                self._waiting.put_nowait((level, line))
            except queue.Full:
                self._dropped += 1
                return False
            if self._writer is None or not self._writer.is_alive():
                writer = threading.Thread(target=self._write, name="log-lines", daemon=True)
                try:
                    writer.start()
                except RuntimeError:  # no thread to be had: the next line tries again
                    return False
                self._writer = writer
        return True

    def drain(self, timeout_s: float) -> bool:
        """Wait until every line left so far was written, at most ``timeout_s``."""
        end = time.monotonic() + timeout_s
        with self._waiting.all_tasks_done:
            while self._waiting.unfinished_tasks:
                left = end - time.monotonic()
                if left <= 0:
                    return False
                self._waiting.all_tasks_done.wait(left)
        return True

    def _write(self) -> None:
        while True:
            level, line = self._waiting.get()
            with self._lock:
                dropped, self._dropped = self._dropped, 0
            try:
                logger.log(level, "%s", line)
                if dropped:
                    logger.error("%d lines like it were dropped: the log was too slow", dropped)
            except Exception:  # noqa: BLE001, S110  # nosec B110 - there is no other place to say it
                pass
            finally:
                self._waiting.task_done()


LINES: Final = LogLines()
