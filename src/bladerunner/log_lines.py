# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The log of a process, for which nobody waits.

A write to the log may never come back: the node stops reading what the container says. Whoever
writes a line may hold the lock of a session, and a suspect can make the engine say one (it goes
over its sensor's limits), so a log that does not answer would keep its own containment waiting.

``installed`` is the only way out of the process while it runs (``controller.processes``): the
root logger has one handler, every other one is taken away, and ``sys.stderr`` is a stream that
leaves its lines in the same queue, so what a library, a warning or a thread that died writes goes
there too. One thread writes the queue. It is bounded: past it a line is dropped and counted
(``LogLines.dropped``, in the engine's ``status``), and the next line that is written says how
many were lost. The thread writes to the file descriptor, with no lock of Python held, and the
process that ends waits ``LAST_LINES_S`` at most for it: a stuck log does not keep it alive either.
What was not written by then is lost. The evidence is what holds, not the log.
"""

from __future__ import annotations

import io
import logging
import os
import queue
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from typing import Final, TextIO

logger = logging.getLogger(__name__)

MAX_WAITING: Final = 256
MAX_LINE: Final = 16 * 1024  # characters; the rest is cut, and said
LAST_LINES_S: Final = 2.0
_STDERR: Final = 2

Write = Callable[[int, str], None]  # a level and a line


def _to_logging(level: int, line: str) -> None:
    """Where the lines go in a process that did not install its log: a command, a test."""
    logger.log(level, "%s", line)


class LogLines:
    """Thread safe. Nothing here raises or waits for the log, but ``drain``."""

    def __init__(self, size: int = MAX_WAITING, write: Write = _to_logging) -> None:
        self.write = write
        self.dropped = 0  # in all
        self._unsaid = 0  # dropped since the last line that was written
        self._waiting: queue.Queue[tuple[int, str]] = queue.Queue(size)
        self._lock = threading.Lock()
        self._writer: threading.Thread | None = None

    def put(self, level: int, line: str) -> bool:
        """Leave ``line`` to be written. False if it was dropped, or if nobody can write it now."""
        if len(line) > MAX_LINE:
            line = f"{line[:MAX_LINE]}... ({len(line)} characters)"
        with self._lock:
            kept = True
            try:
                self._waiting.put_nowait((level, line))
            except queue.Full:
                self.dropped += 1
                self._unsaid += 1
                kept = False
            return self._has_writer() and kept

    def _has_writer(self) -> bool:
        """Start the thread if there is none; with none to be had the next line tries again."""
        if self._writer is None or not self._writer.is_alive():
            writer = threading.Thread(target=self._write, name="log-lines", daemon=True)
            try:
                writer.start()
            except RuntimeError:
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
                unsaid, self._unsaid = self._unsaid, 0
            try:
                self.write(level, line)
                if unsaid:
                    said = (
                        f"{unsaid} lines of the log were dropped before this one: it was too slow"
                    )
                    self.write(logging.ERROR, said)
            except Exception:  # noqa: BLE001, S110  # nosec B110 - there is no other place to say it
                pass
            finally:
                self._waiting.task_done()


LINES: Final = LogLines()


class _Handler(logging.Handler):
    """Leaves each record of the process in ``LINES``. It never waits, so neither does whoever
    takes its lock: ``logging.shutdown`` does, when the process ends."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            LINES.put(record.levelno, self.format(record))
        except Exception:  # noqa: BLE001 - a record that cannot be formatted stops nobody
            LINES.put(logging.ERROR, f"a line of {record.name} could not be formatted")


class _Stream(io.TextIOBase):
    """``sys.stderr`` while the log is installed: whole lines, left in ``LINES``."""

    encoding = "utf-8"

    def __init__(self) -> None:
        self._part = ""
        self._part_lock = threading.Lock()

    def writable(self) -> bool:
        return True

    def write(self, text: str) -> int:
        with self._part_lock:
            *lines, self._part = (self._part + text).split("\n")
            if len(self._part) > MAX_LINE:
                lines, self._part = [*lines, self._part], ""
        for line in lines:
            LINES.put(logging.ERROR, line)
        return len(text)

    def last(self) -> None:
        """What was written with no end of line."""
        with self._part_lock:
            part, self._part = self._part, ""
        if part:
            LINES.put(logging.ERROR, part)


def _to_stream(stream: TextIO) -> Write:
    """Write each line to ``stream``: by its file descriptor if it is the process's own, so that a
    write that does not come back holds no lock of a Python stream."""
    with suppress(OSError, ValueError):
        if stream.fileno() == _STDERR:
            return _to_descriptor

    def write(level: int, line: str) -> None:
        stream.write(line + "\n")
        stream.flush()

    return write


def _to_descriptor(level: int, line: str) -> None:
    left = (line + "\n").encode("utf-8", "backslashreplace")
    while left:
        left = left[os.write(_STDERR, left) :]


@contextmanager
def installed(write: Write | None = None) -> Iterator[None]:
    """Every line of the process goes through ``LINES`` in this block, and to ``write`` (its
    standard error if None). At its end the last ones have ``LAST_LINES_S`` to be written."""
    root, stderr, stream = logging.getLogger(), sys.stderr, _Stream()
    taken = [(log, list(log.handlers), log.propagate) for log in (root, *_loggers())]
    before = LINES.write
    LINES.write = write or _to_stream(stderr)
    for log, handlers, _ in taken:
        for handler in handlers:
            log.removeHandler(handler)
        log.propagate = True
    ours = _Handler()
    root.addHandler(ours)
    sys.stderr = stream
    try:
        yield
    finally:
        stream.last()
        LINES.drain(LAST_LINES_S)
        sys.stderr = stderr
        root.removeHandler(ours)
        for log, handlers, propagate in taken:
            for handler in handlers:
                log.addHandler(handler)
            log.propagate = propagate
        LINES.write = before


def _loggers() -> list[logging.Logger]:
    found = list(logging.Logger.manager.loggerDict.values())
    return [log for log in found if isinstance(log, logging.Logger) and log.handlers]
