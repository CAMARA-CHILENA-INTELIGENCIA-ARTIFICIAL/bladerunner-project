# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The reaper of session bindings: the guarantee that a session's rights end (C17).

It runs in the granter process (``bladerunner-granter``), with the granter's ServiceAccount, in a
thread that sweeps at start and then every ``REAPER_PERIOD_S`` (15 s), independent of the
controller and the engine: with both dead, a session binding still goes. There is no CronJob.

Each sweep lists every rolebinding of each huntable namespace (not only the labelled ones) and
deletes, with its uid as a precondition, each one that refers to a session role (a
``bladerunner-session-*`` cluster role or a session's Role ``br-<session>-observe``,
``br-<session>-contain`` or ``br-<session>-cchia``) and:

* is past its ``bladerunner.io/expires-at``, or has none that reads as a ``stamp``;
* or was created ``MAX_LIFETIME`` (8 hours, ``hunt.session.MAX_LIFETIME``) ago or more, or has no
  readable ``creationTimestamp``, whatever its ``expires-at`` says.

It then lists every role of the namespace and deletes, by the same two rules, each session
Role (named ``br-<session>-observe``, ``br-<session>-contain`` or ``br-<session>-cchia``, names the
``bladerunner-session-role`` admission policy reserves to the granter). It never touches a
containment object: the isolation policy, a label or a pinned owner stay (ADR-015 item 7). A deleted Role is reported as
``namespace/roles/name``, and a role list that cannot be read whole is counted under
``namespace/roles``.

A test may lower the lifetime (``max_lifetime``), never raise it; an order cannot change it.

The list is read in pages of ``PAGE_SIZE`` (``limit`` and ``continue``), so a namespace with
many rolebindings never meets the client's response cap, and each page is reaped as it is read.
A list that cannot be read whole (an error, a page that does not parse, a malformed
``continue``, more than ``MAX_PAGES`` pages) is read again from the start, up to
``LIST_ATTEMPTS`` times in the sweep; past that the namespace is logged as an ERROR and its
consecutive failed sweeps are counted in ``failed_lists`` until a list is read whole again. It is
never skipped in silence. An item that cannot be read and a delete that fails are logged, and the
sweep goes on; the next sweep tries again.
"""

from __future__ import annotations

import logging
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Final, Protocol

from bladerunner.k8s.client import KubeError
from bladerunner.k8s.session_rbac import (
    ListedBinding,
    bindings_path,
    is_session_ref,
    is_session_role,
    read_binding,
    read_role,
    roles_path,
)

logger = logging.getLogger(__name__)

REAPER_PERIOD_S: Final = 15.0
PAGE_SIZE: Final = 100  # rolebindings per list request
MAX_PAGES: Final = 1000  # of one list: a ``continue`` that never ends is cut
LIST_ATTEMPTS: Final = 3  # reads of a namespace's list in one sweep
MAX_LIFETIME: Final = timedelta(hours=8)  # hunt.session.MAX_LIFETIME; a test checks they agree

_LABEL: Final = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")


@dataclass(frozen=True)
class _Kind:
    """What the reaper sweeps: rolebindings that refer to a session role, session Roles."""

    resource: str
    suffix: str  # in what the sweep reports: "" for rolebindings, "/roles" for roles
    path: Callable[[str], str]
    read: Callable[[object], ListedBinding]
    is_session: Callable[[ListedBinding], bool]

    def __str__(self) -> str:
        return self.resource


_BINDINGS: Final = _Kind(
    "rolebindings", "", bindings_path, read_binding, lambda b: is_session_ref(b.role)
)
_ROLES: Final = _Kind("roles", "/roles", roles_path, read_role, lambda r: is_session_role(r.name))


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
        # Consecutive sweeps in which a namespace's list could not be read whole.
        self.failed_lists: dict[str, int] = {}

    def sweep(self) -> list[str]:
        """Delete every session binding that is due: ``namespace/name`` of each one deleted."""
        deleted: list[str] = []
        for namespace in self._namespaces:
            deleted += self._sweep(namespace)
        return deleted

    def _sweep(self, namespace: str) -> list[str]:
        deleted: list[str] = []
        self._sweep_kind(namespace, _BINDINGS, deleted)
        self._sweep_kind(namespace, _ROLES, deleted)
        return deleted

    def _sweep_kind(self, namespace: str, kind: _Kind, deleted: list[str]) -> None:
        key = namespace + kind.suffix
        for _ in range(LIST_ATTEMPTS):
            problem = self._read_pages(namespace, kind, deleted)
            if problem is None:
                self.failed_lists.pop(key, None)
                return
        failed = self.failed_lists[key] = self.failed_lists.get(key, 0) + 1
        logger.error(
            "reaper: the %s of %s could not be listed whole (%s), %d sweep(s) in a row",
            kind.resource,
            namespace,
            problem,
            failed,
        )

    def _read_pages(self, namespace: str, kind: _Kind, deleted: list[str]) -> str | None:
        """Read the list page by page, reaping each page. None once read whole, or why not."""
        collection = kind.path(namespace)
        cursor = ""  # the list's continue value
        for _ in range(MAX_PAGES):
            query = {"limit": str(PAGE_SIZE)}
            if cursor:
                query["continue"] = cursor
            try:
                page = self._client.get(collection, query)
            except KubeError as exc:
                return type(exc).__name__
            items = page.get("items") if type(page) is dict else None
            metadata = page.get("metadata", {}) if type(page) is dict else None
            following = metadata.get("continue", "") if type(metadata) is dict else None
            if type(items) is not list or type(following) is not str:
                return "malformed"
            self._reap(namespace, kind, collection, items, deleted)
            if not following:
                return None
            cursor = following
        return "too_many_pages"

    def _reap(
        self,
        namespace: str,
        kind: _Kind,
        collection: str,
        items: list[object],
        deleted: list[str],
    ) -> None:
        now = self._clock()
        for item in items:
            try:
                binding = kind.read(item)
            except ValueError:
                logger.warning("reaper: a malformed item of %s in %s was skipped", kind, namespace)
                continue
            if not kind.is_session(binding):
                continue
            expired = binding.expires_at is None or now >= binding.expires_at
            too_old = binding.created_at is None or now - binding.created_at >= self._lifetime_s
            name = f"{namespace}{kind.suffix}/{binding.name}"
            if not (expired or too_old) or name in deleted:
                continue
            try:
                self._client.delete(f"{collection}/{binding.name}", uid=binding.uid)
            except KubeError as exc:
                logger.warning(
                    "reaper: %s/%s was not deleted: %s", namespace, binding.name, type(exc).__name__
                )
                continue
            logger.info("reaper: deleted %s/%s", namespace, binding.name)
            deleted.append(name)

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
