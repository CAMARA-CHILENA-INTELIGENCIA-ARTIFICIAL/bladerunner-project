# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The redaction worker: redaction out of the session's process (ADR-011 stage 2, ADR-014).

A long-lived child process, ``python -I -m bladerunner.hunt.redaction_worker``, redacts the
observations of the controller's sessions. It inherits nothing it does not need: its environment
is empty (``SYSTEMROOT`` only, on Windows), it never opens the ServiceAccount token, and the
fingerprint key of each session travels with each request over its stdin, never in argv, the
environment or a file. It keeps no key between requests.

The protocol is one JSON line per request, ``{"key": <hex>, "payload": <normalized event>}``,
and one line per answer, ``{"content": ..., "refused": bool}`` (``Redactor.redact``), or
``{"error": "bad_request"}``. A line over ``MAX_LINE_BYTES`` ends the worker.

``RedactionWorker`` is the controller's side. One request at a time; each has a deadline
(``deadline_s``) and an optional ``stop``, which the session sets when it is closing (an abort,
the TTL): the caller polls both while it waits, takes no lock that an abort needs, and an abort
never waits for the worker. When the deadline passes, ``stop`` says so, or the worker fails, the
worker is killed and started again at once, and ``redact`` raises ``RedactionLost`` with the
marker to store: ``LOST_TIMEOUT``, ``LOST_CLOSING`` or ``LOST_FAILED``. The evidence then holds
the marker and the fingerprint of the observation that the controller computes itself
(``EvidenceStore.redact_observation``).
"""

from __future__ import annotations

import contextlib
import json
import os
import queue
import subprocess  # nosec B404 - a fixed argv list, never a shell
import sys
import threading
import time
from collections.abc import Callable
from typing import IO, BinaryIO, Final, cast

from bladerunner.hunt.redaction import Redacted, Redactor

LOST_TIMEOUT: Final = "[evidence lost: redaction timeout]"
LOST_CLOSING: Final = "[evidence lost: session closing]"
LOST_FAILED: Final = "[evidence lost: redaction failed]"
DEFAULT_DEADLINE_S: Final = 2.0
# A request is one normalized event (at most 256 Ki characters, escaped) and the key; an answer
# can be longer, as fingerprints replace secrets. Both caps leave a wide margin.
MAX_LINE_BYTES = 16 * 1024 * 1024
MAX_ANSWER_BYTES = 64 * 1024 * 1024
_POLL_S: Final = 0.02
_ARGV: Final = (sys.executable, "-I", "-m", "bladerunner.hunt.redaction_worker")


class RedactionLost(Exception):
    """The observation was not redacted; ``marker`` is what the evidence stores instead."""

    def __init__(self, marker: str) -> None:
        super().__init__(marker)
        self.marker = marker


def _environment() -> dict[str, str]:
    """What the worker inherits: nothing, but what Python needs to start on Windows."""
    root = os.environ.get("SYSTEMROOT")
    return {"SYSTEMROOT": root} if os.name == "nt" and root else {}


class _Process:
    """One worker process and the thread that talks to it."""

    def __init__(self, argv: list[str], env: dict[str, str]) -> None:
        self.popen = subprocess.Popen(  # nosec B603 - fixed argv, no shell
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            close_fds=True,
        )
        self.requests: queue.Queue[bytes | None] = queue.Queue()
        self.answers: queue.Queue[bytes] = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self) -> None:
        stdin, stdout = cast(IO[bytes], self.popen.stdin), cast(IO[bytes], self.popen.stdout)
        while (line := self.requests.get()) is not None:
            try:
                stdin.write(line)
                stdin.flush()
                answer = stdout.readline(MAX_ANSWER_BYTES + 1)
            except (OSError, ValueError):
                answer = b""
            self.answers.put(answer)
            if not answer:
                break
        self.popen.wait()  # reaped here, never by a caller that is waiting on a deadline

    def kill(self) -> None:
        with contextlib.suppress(OSError):
            self.popen.kill()
        self.requests.put(None)


class RedactionWorker:
    """The controller's side of the worker. Shared by sessions: one request at a time."""

    def __init__(
        self, *, deadline_s: float = DEFAULT_DEADLINE_S, argv: list[str] | None = None
    ) -> None:
        if not deadline_s > 0:
            raise ValueError("deadline_s must be positive")
        self._deadline_s = float(deadline_s)
        self._argv = list(argv) if argv is not None else list(_ARGV)
        self._env = _environment()
        self._process: _Process | None = None
        self._lock = threading.Lock()

    def redact(
        self, key: bytes, payload: object, *, stop: Callable[[], bool] | None = None
    ) -> Redacted:
        """``payload`` redacted with ``key`` in the worker, or ``RedactionLost``."""
        deadline = time.monotonic() + self._deadline_s
        try:
            request = json.dumps({"key": key.hex(), "payload": payload}).encode() + b"\n"
        except (TypeError, ValueError):
            raise RedactionLost(LOST_FAILED) from None
        while not self._lock.acquire(timeout=_POLL_S):
            self._check(stop, deadline, None)
        try:
            process = self._started()
            process.requests.put(request)
            while True:
                try:
                    answer = process.answers.get(timeout=_POLL_S)
                except queue.Empty:
                    self._check(stop, deadline, process)
                    continue
                return self._read(answer, process)
        finally:
            self._lock.release()

    def close(self) -> None:
        """Kill the worker. A later ``redact`` starts another."""
        process, self._process = self._process, None
        if process is not None:
            process.kill()

    def _started(self) -> _Process:
        if self._process is None:
            try:
                self._process = _Process(self._argv, self._env)
            except OSError:
                raise RedactionLost(LOST_FAILED) from None
        return self._process

    def _restart(self, process: _Process) -> None:
        """Kill ``process`` and start the next one now, so the next request does not wait."""
        process.kill()
        self._process = None
        with contextlib.suppress(RedactionLost):
            self._started()

    def _check(
        self, stop: Callable[[], bool] | None, deadline: float, process: _Process | None
    ) -> None:
        marker = None
        if stop is not None and stop():
            marker = LOST_CLOSING
        elif not time.monotonic() < deadline:
            marker = LOST_TIMEOUT
        if marker is None:
            return
        if process is not None:  # it is redacting what was given up: it is killed
            self._restart(process)
        raise RedactionLost(marker)

    def _read(self, answer: bytes, process: _Process) -> Redacted:
        try:
            if not answer.endswith(b"\n"):
                raise ValueError("no whole answer")
            value = json.loads(answer)
            if (
                type(value) is not dict
                or set(value) != {"content", "refused"}
                or type(value["refused"]) is not bool
            ):
                raise ValueError("malformed answer")
        except ValueError:
            self._restart(process)
            raise RedactionLost(LOST_FAILED) from None
        return Redacted(value["content"], refused=value["refused"])


# --- the worker's side ----------------------------------------------------------------------


def _answer(stdout: IO[bytes], value: object) -> None:
    stdout.write(json.dumps(value).encode() + b"\n")
    stdout.flush()


def serve(stdin: BinaryIO, stdout: BinaryIO) -> int:
    """Answer each request line until stdin ends (0) or a line is over the cap (1)."""
    while line := stdin.readline(MAX_LINE_BYTES + 1):
        if len(line) > MAX_LINE_BYTES:
            _answer(stdout, {"error": "too_large"})
            return 1
        try:
            request = json.loads(line)
            if type(request) is not dict or set(request) != {"key", "payload"}:
                raise ValueError("malformed request")
            key = bytes.fromhex(request["key"])
        except (ValueError, TypeError):
            _answer(stdout, {"error": "bad_request"})
            continue
        redacted = Redactor(key).redact(request["payload"])
        _answer(stdout, {"content": redacted.content, "refused": redacted.refused})
    return 0


def main() -> int:
    return serve(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    raise SystemExit(main())
