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
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from typing import Final, TextIO

logger = logging.getLogger(__name__)

BLOCK: Final = 1024  # characters
MAX_WAITING: Final = 4096  # blocks: as many short lines, or 4 Mi characters of long ones
MAX_LINE: Final = 16 * BLOCK  # characters; the rest is cut, and said
LAST_LINES_S: Final = 2.0
_STDERR: Final = 2

Write = Callable[[int, str], None]  # a level and a line


class _Stop:
    """In the queue: ``writer`` ends there. Any other writer goes past it: one left by a stop that
    timed out must not end the writer that came after."""

    def __init__(self, writer: threading.Thread) -> None:
        self.writer = writer


def _to_logging(level: int, line: str) -> None:
    """Where the lines go in a process that did not install its log: a command, a test."""
    logger.log(level, "%s", line)


class LogLines:
    """Thread safe. Nothing here raises or waits for the log, but ``drain``.

    A finalizer may write in the middle of any call here, in the same thread. So a lock is one that
    its thread may take again, and the lines are in a ``SimpleQueue``, whose ``put`` is reentrant.
    ``size`` is in blocks of ``BLOCK`` characters, and a line takes at least one: ``_room`` holds
    the free ones."""

    def __init__(self, size: int = MAX_WAITING, write: Write = _to_logging) -> None:
        self.write = write
        self.dropped = 0  # in all
        self._unsaid = 0  # dropped since the last line that was written
        self._waiting: queue.SimpleQueue[tuple[int, str] | threading.Event | _Stop] = (
            queue.SimpleQueue()
        )
        self._room: queue.SimpleQueue[None] = queue.SimpleQueue()
        self._free(size)
        self._lock = threading.RLock()
        self._starting = False
        self._writer: threading.Thread | None = None

    def put(self, level: int, line: str) -> bool:
        """Leave ``line`` to be written. False if it was dropped, or if nobody can write it now."""
        if len(line) > MAX_LINE:
            said = f"... ({len(line)} characters)"
            line = line[: MAX_LINE - len(said)] + said
        kept = self._take(_blocks(line))
        if kept:
            self._waiting.put((level, line))
        else:
            with self._lock:
                self.dropped += 1
                self._unsaid += 1
        return self._has_writer() and kept

    def _take(self, blocks: int) -> bool:
        for taken in range(blocks):
            try:
                self._room.get_nowait()
            except queue.Empty:
                self._free(taken)
                return False
        return True

    def _free(self, blocks: int) -> None:
        for _ in range(blocks):
            self._room.put(None)

    def _has_writer(self) -> bool:
        """Start the thread if there is none; with none to be had the next line tries again."""
        with self._lock:
            if self._writer is not None and self._writer.is_alive():
                return True
            if self._starting:  # a finalizer, inside the start below
                return False
            self._starting = True
            try:
                writer = threading.Thread(target=self._write, name="log-lines", daemon=True)
                writer.start()
            except RuntimeError:
                return False
            finally:
                self._starting = False
            self._writer = writer
            return True

    def drain(self, timeout_s: float) -> bool:
        """Wait until every line left so far was written, at most ``timeout_s``."""
        written = threading.Event()
        self._waiting.put(written)
        return self._has_writer() and written.wait(timeout_s)

    def stop(self, timeout_s: float) -> bool:
        """End the writer once every line left so far was written, at most ``timeout_s``; the next
        line starts another. For a test that traces opcodes: Python 3.12 can crash when another
        thread runs then. True if no writer is left."""
        with self._lock:
            writer = self._writer
            if writer is None or not writer.is_alive():
                return True
            self._waiting.put(_Stop(writer))
        writer.join(timeout_s)
        return not writer.is_alive()

    def _write(self) -> None:
        while True:
            item = self._waiting.get()
            if isinstance(item, _Stop):
                if item.writer is not threading.current_thread():
                    continue
                with self._lock:
                    self._writer = None
                    left = not self._waiting.empty()
                if left:  # what was left while it stopped has another writer
                    self._has_writer()
                return
            if isinstance(item, threading.Event):
                item.set()
                continue
            level, line = item
            self._write_one(level, line)
            self._free(_blocks(line))
            # Once its room is free: whatever is dropped after this has another line behind it.
            with self._lock:
                unsaid, self._unsaid = self._unsaid, 0
            if unsaid:
                said = f"{unsaid} lines of the log were dropped: it was too slow"
                self._write_one(logging.ERROR, said)

    def _write_one(self, level: int, line: str) -> None:
        with suppress(Exception):  # there is no other place to say it
            self.write(level, line)


def _blocks(line: str) -> int:
    return max(1, -(-len(line) // BLOCK))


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
        self._part_lock = threading.RLock()  # a finalizer may write in the middle of a write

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
    """``install`` for this block."""
    undo = install(write)
    try:
        yield
    finally:
        last_lines()
        undo()


def last_lines() -> None:
    """What is left has ``LAST_LINES_S`` to be written."""
    if isinstance(sys.stderr, _Stream):
        sys.stderr.last()
    LINES.drain(LAST_LINES_S)


def install(write: Write | None = None) -> Callable[[], None]:
    """Every line of the process goes through ``LINES`` from now on, and to ``write`` (its standard
    error if None). What it returns undoes it. A process that ends does not: a thread that still
    writes would take the lock of the real ``sys.stderr``, which the interpreter flushes last."""
    if write is None and isinstance(sys.stderr, _Stream):  # it is installed: never to itself
        return lambda: None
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

    def undo() -> None:
        sys.stderr = stderr
        root.removeHandler(ours)
        for log, handlers, propagate in taken:
            for handler in handlers:
                log.addHandler(handler)
            log.propagate = propagate
        LINES.write = before

    return undo


def _loggers() -> list[logging.Logger]:
    found = list(logging.Logger.manager.loggerDict.values())
    return [log for log in found if isinstance(log, logging.Logger) and log.handlers]
