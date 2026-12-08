# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""In-memory stand-ins for the hunt session's collaborators."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from bladerunner.approval.doubles import StaticTargetResolver
from bladerunner.hunt.proposals import PolicyRef


def plain(value: Any) -> Any:
    """A normalized value with each untrusted-text record replaced by its quoted text."""
    if type(value) is dict:
        if value.get("untrusted") is True and "quoted" in value:
            return value["quoted"]
        return {key: plain(item) for key, item in value.items()}
    if type(value) is list:
        return [plain(item) for item in value]
    return value


def fields(payload: Any) -> Any:
    """The fields of a stored observation, as plain values."""
    return plain(payload["fields"])


class FakeRecorder:
    """Keeps events in memory. With ``fail`` set it behaves like a broken disk.

    ``on_write`` runs inside every write, after the data is stored: the place where a
    signal handler would interrupt it. ``on_redact`` runs while a payload is redacted.
    """

    def __init__(self) -> None:
        self.events: list[tuple[str, str, dict[str, object]]] = []
        self.observed: list[Mapping[str, object] | None] = []  # what the session adds to each one
        self.sealed = False
        self.fail = False
        self.reentered = False
        self.on_write: Callable[[str], object] = lambda operation: None
        self.on_redact: Callable[[], object] = lambda: None
        self._writing = False

    def fingerprint(self, text: str) -> str:
        digest = hmac.new(b"fake recorder", text.encode(errors="surrogatepass"), hashlib.sha256)
        return f"secret:hmac-sha256:{digest.hexdigest()[:16]}"

    def redact(self, payload: object) -> object:
        self.on_redact()
        return payload

    def append(
        self, source: str, type: str, payload: Any, observed: Mapping[str, object] | None = None
    ) -> str:
        with self._write("append"):
            self.events.append((source, type, dict(payload)))
            self.observed.append(observed)
        return f"events/{len(self.events):06d}"

    def seal(self) -> str:
        with self._write("seal"):
            self.sealed = True
        return "f" * 64

    def _hash(self, seq: int) -> str:
        return hashlib.sha256(f"event-{seq}".encode()).hexdigest()

    def chain_head(self) -> tuple[int, str]:
        return len(self.events), self._hash(len(self.events))

    def verify_prefix(self, upto: int) -> str | None:
        if type(upto) is not int or not 0 <= upto <= len(self.events):
            return None
        return self._hash(upto)

    def read_event(self, seq: int) -> tuple[str, dict[str, object]]:
        if type(seq) is not int or not 1 <= seq <= len(self.events):
            raise FileNotFoundError(f"event {seq}")
        source, event_type, payload = self.events[seq - 1]
        content: dict[str, object] = {"seq": seq, "source": source, "type": event_type}
        content["payload"] = payload
        content.update(self.observed[seq - 1] or {})
        return self._hash(seq), content

    @contextmanager
    def _write(self, operation: str) -> Iterator[None]:
        self.reentered = self.reentered or self._writing
        if self.fail:
            raise OSError("disk full")
        if self.sealed:
            raise RuntimeError("already sealed")
        self._writing = True
        try:
            yield
            self.on_write(operation)
        finally:
            self._writing = False

    def of_type(self, type: str) -> list[dict[str, object]]:
        return [payload for _, event_type, payload in self.events if event_type == type]


class FakeTargetResolver(StaticTargetResolver):
    """The demo's static resolver, reused as the hunt tests' resolver (tests may import both packages)."""


# The policy that every test session is opened under. Its hash is computed, not a literal.
TEST_POLICY = PolicyRef(
    version="test.1",
    sha256=hashlib.sha256(b"bladerunner test policy").hexdigest(),
    huntable=frozenset({"agents", "shop", "payments", "a"}),
    deadlines={"containing_s": 600, "verifying_s": 600},
    max_extensions=4,
)
