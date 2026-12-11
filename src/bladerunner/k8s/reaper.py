# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The reaper of session bindings: the guarantee that a session's rights end (C17).

It runs in the granter process (``bladerunner-granter``), with the granter's ServiceAccount, in a
thread that sweeps at start and then every ``REAPER_PERIOD_S`` (15 s), independent of the
controller and the engine: with both dead, a session binding still goes. There is no CronJob.

Each sweep lists every rolebinding of each huntable namespace (not only the labelled ones) and
deletes, with its uid as a precondition, each one that refers to a ``bladerunner-session-*``
cluster role and:

* is past its ``bladerunner.io/expires-at``, or has none that reads as a ``stamp``;
* or was created ``MAX_LIFETIME`` (8 hours, ``hunt.session.MAX_LIFETIME``) ago or more, or has no
  readable ``creationTimestamp``, whatever its ``expires-at`` says.

A test may lower the lifetime (``max_lifetime``), never raise it; an order cannot change it.
A namespace that cannot be listed, an item that cannot be read and a delete that fails are
logged, and the sweep goes on; the next sweep tries again.
"""

from __future__ import annotations

import logging
import re
import threading
import time
from collections.abc import Callable, Mapping
from datetime import timedelta
from typing import Any, Final, Protocol

from bladerunner.k8s.client import KubeError
from bladerunner.k8s.session_rbac import SESSION_ROLE_PREFIX, bindings_path, read_binding

logger = logging.getLogger(__name__)

REAPER_PERIOD_S: Final = 15.0
MAX_LIFETIME: Final = timedelta(hours=8)  # hunt.session.MAX_LIFETIME; a test checks they agree

_LABEL: Final = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")


class ReaperClient(Protocol):
    """What the reaper needs of ``KubeClient``."""

    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]: ...

    def delete(
        self, path: str, *, uid: str | None = None, propagation: str | None = None
    ) -> dict[str, Any]: ...


class Reaper:
    """Deletes the session bindings that are due. See the module."""

    def __init__(
        self,
        client: ReaperClient,
        namespaces: frozenset[str],
        *,
        clock: Callable[[], float] = time.time,
        max_lifetime: timedelta = MAX_LIFETIME,
    ) -> None:
        if type(namespaces) is not frozenset or not namespaces:
            raise ValueError("namespaces must be a non-empty frozenset")
        if any(type(n) is not str or not _LABEL.fullmatch(n) for n in namespaces):
            raise ValueError("namespaces must be DNS labels")
        if type(max_lifetime) is not timedelta or not timedelta(0) < max_lifetime <= MAX_LIFETIME:
            raise ValueError("max_lifetime can lower MAX_LIFETIME, never raise it")
        self._client = client
        self._namespaces = sorted(namespaces)
        self._clock = clock
        self._lifetime_s = max_lifetime.total_seconds()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.period_s = REAPER_PERIOD_S

    def sweep(self) -> list[str]:
        """Delete every session binding that is due: ``namespace/name`` of each one deleted."""
        deleted: list[str] = []
        for namespace in self._namespaces:
            deleted += self._sweep(namespace)
        return deleted

    def _sweep(self, namespace: str) -> list[str]:
        collection = bindings_path(namespace)
        try:
            items = self._client.get(collection).get("items")
        except KubeError as exc:
            logger.warning(
                "reaper: cannot list rolebindings of %s: %s", namespace, type(exc).__name__
            )
            return []
        if type(items) is not list:
            logger.warning("reaper: the rolebinding list of %s is malformed", namespace)
            return []
        now = self._clock()
        deleted = []
        for item in items:
            try:
                binding = read_binding(item)
            except ValueError:
                logger.warning("reaper: a malformed rolebinding in %s was skipped", namespace)
                continue
            if not binding.role.startswith(SESSION_ROLE_PREFIX):
                continue
            expired = binding.expires_at is None or now >= binding.expires_at
            too_old = binding.created_at is None or now - binding.created_at >= self._lifetime_s
            if not (expired or too_old):
                continue
            try:
                self._client.delete(f"{collection}/{binding.name}", uid=binding.uid)
            except KubeError as exc:
                logger.warning(
                    "reaper: %s/%s was not deleted: %s", namespace, binding.name, type(exc).__name__
                )
                continue
            logger.info("reaper: deleted %s/%s", namespace, binding.name)
            deleted.append(f"{namespace}/{binding.name}")
        return deleted

    def start(self, period_s: float = REAPER_PERIOD_S) -> None:
        """Sweep now and then every ``period_s`` in a daemon thread, until ``close``."""
        if not period_s > 0:
            raise ValueError("period_s must be positive")
        if self._thread is not None:
            raise RuntimeError("the reaper is started once")
        self.period_s = period_s
        self._thread = threading.Thread(target=self._loop, name="reaper", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while True:
            try:
                self.sweep()
            except Exception as exc:  # noqa: BLE001 - the loop is the guarantee: it never stops
                logger.error("reaper: the sweep failed: %s", type(exc).__name__)
            if self._stop.wait(self.period_s):
                return

    def close(self) -> None:
        """Stop the loop; a sweep in progress ends first."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(10)
