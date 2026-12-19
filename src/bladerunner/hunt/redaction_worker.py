# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The redaction worker: redaction out of the session's process (ADR-011 stage 2, ADR-014).

A long-lived child process, ``python -I -m bladerunner.hunt.redaction_worker``, redacts the
observations of the controller's sessions. It inherits nothing it does not need: its environment
is empty (``SYSTEMROOT`` only, on Windows), it never opens the ServiceAccount token, and the
fingerprint key of each session travels with each request over its stdin, never in argv, the
environment or a file. It keeps no key between requests.

The protocol is one JSON line per request, ``{"key": <hex>, "payload": <normalized event>}``,
(and ``"max_size"`` for a payload that is not an event, CCHIA's), and one line per answer, ``{"content": ..., "refused": bool}`` (``Redactor.redact``), or
``{"error": "bad_request"}``. A line over ``MAX_LINE_BYTES`` ends the worker.

``RedactionWorker`` is the controller's side, and each session owns its own (I2 of the c3
review): the c4 wiring gives every ``EvidenceStore`` a new ``RedactionWorker()``, and a worker
handed to a second store is refused, so a hostile event in one session can delay or lose only
that session's observations. Its process starts with the session's first observation, and
``close`` kills it without waiting when the session is sealed, aborted or past its TTL.

One request at a time; each has a deadline (``deadline_s``) that starts when the worker receives
it, never while it waits for the one before, and an optional ``stop``, which the session sets
when it is closing (an abort, the TTL): the caller polls both while it waits, takes no lock that
an abort needs, and an abort never waits for the worker. When the deadline passes or the worker
fails, the worker is killed and started again at once; when ``stop`` says so or the worker was
closed, it is killed and not started again. ``redact`` then raises ``RedactionLost`` with the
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
        self.received: float | None = None  # when the request in progress was handed over
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self) -> None:
        stdin, stdout = cast(IO[bytes], self.popen.stdin), cast(IO[bytes], self.popen.stdout)
        while (line := self.requests.get()) is not None:
            self.received = time.monotonic()  # its deadline starts here, not while it waited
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
    """The controller's side of the worker. One per session, never shared (``_claim``): one
    request at a time, and its process starts with the first one."""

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
        self._claimed = False
        self._closed = False

    def _claim(self) -> None:
        """Make this worker one session's own: a second claim is refused."""
        if self._claimed:
            raise ValueError("this redaction worker belongs to another session")
        self._claimed = True

    def redact(
        self,
        key: bytes,
        payload: object,
        *,
        stop: Callable[[], bool] | None = None,
        max_size: int | None = None,
        deadline_s: float | None = None,
    ) -> Redacted:
        """``payload`` redacted with ``key`` in the worker, or ``RedactionLost``. Its deadline
        starts when the worker receives it; while it waits for the one before, only ``stop``
        counts, and that one is killed by its own deadline. ``max_size`` and ``deadline_s`` are this
        request's own, instead of an event's and the worker's."""
        limit = self._deadline_s if deadline_s is None else deadline_s
        more = {} if max_size is None else {"max_size": max_size}
        try:
            request = json.dumps({"key": key.hex(), "payload": payload, **more}).encode() + b"\n"
        except (TypeError, ValueError):
            raise RedactionLost(LOST_FAILED) from None
        while not self._lock.acquire(timeout=_POLL_S):
            self._check(stop, None, limit)
        try:
            self._check(stop, None, limit)
            process = self._started()
            process.received = None
            process.requests.put(request)
            while True:
                try:
                    answer = process.answers.get(timeout=_POLL_S)
                except queue.Empty:
                    self._check(stop, process, limit)
                    continue
                return self._read(answer, process)
        finally:
            self._lock.release()

    def close(self) -> None:
        """Kill the worker for good, without waiting for it: the session is sealed, aborted or
        past its TTL. It takes no lock, so an abort waits for nobody; a request in progress, and
        any later one, is ``LOST_CLOSING``."""
        self._closed = True
        process, self._process = self._process, None
        if process is not None:
            process.kill()

    def _started(self) -> _Process:
        if self._closed:
            raise RedactionLost(LOST_CLOSING)
        if self._process is None:
            try:
                process = _Process(self._argv, self._env)
            except OSError:
                raise RedactionLost(LOST_FAILED) from None
            self._process = process
            if self._closed:  # closed while it started: ``close`` may not have seen it
                self._process = None
                process.kill()
                raise RedactionLost(LOST_CLOSING)
        return self._process

    def _restart(self, process: _Process) -> None:
        """Kill ``process`` and start the next one now, so the next request does not wait."""
        process.kill()
        self._process = None
        with contextlib.suppress(RedactionLost):
            self._started()

    def _check(
        self,
        stop: Callable[[], bool] | None,
        process: _Process | None,
        deadline_s: float = DEFAULT_DEADLINE_S,
    ) -> None:
        marker = None
        if self._closed or (stop is not None and stop()):
            marker = LOST_CLOSING
        elif process is not None and process.received is not None:
            received = process.received
            marker = None if time.monotonic() < received + deadline_s else LOST_TIMEOUT
        if marker is None:
            return
        if process is not None:  # it is redacting what was given up: it is killed
            if marker == LOST_CLOSING:  # the session is closing: nothing is started again
                process.kill()
                if self._process is process:
                    self._process = None
            else:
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
            if self._closed:  # ``close`` killed it under the request
                raise RedactionLost(LOST_CLOSING) from None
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
            if type(request) is not dict or not {"key", "payload"} <= set(request) <= {
                "key",
                "payload",
                "max_size",
            }:
                raise ValueError("malformed request")
            limits = {"max_size": request["max_size"]} if "max_size" in request else {}
            if any(type(limit) is not int for limit in limits.values()):
                raise ValueError("malformed limit")
            key = bytes.fromhex(request["key"])
        except (ValueError, TypeError):
            _answer(stdout, {"error": "bad_request"})
            continue
        redacted = Redactor(key).redact(request["payload"], **limits)
        _answer(stdout, {"content": redacted.content, "refused": redacted.refused})
    return 0


def main() -> int:
    return serve(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    raise SystemExit(main())
