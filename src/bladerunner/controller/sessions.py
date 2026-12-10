# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The controller's sessions (ADR-014, D5; the c3 review's I2).

``SessionRegistry`` opens the hunt sessions of the controller process and keeps the open ones,
at most ``max_sessions`` at a time (``SessionLimit``); a closed session is dropped. A session is
opened in ``observe`` unless the caller says otherwise, on the cluster of the deployment's
config, under the loaded policy.

In production every session's evidence goes through ``redacted_evidence``: an
``EvidenceStore`` with its **own** ``RedactionWorker``, so redaction of the suspect agent's data
runs in a child process with an empty environment that never opens the ServiceAccount token, and
a hostile observation can delay or lose only its own session's evidence. In-process redaction
is what the tests and the demos use; it is not the deployment's default.

Binding a policy engine to each session, and the operator commands (``hunt start``, ``abort``,
...), are C18.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Final

from bladerunner.hunt.clock import Clock
from bladerunner.hunt.evidence import EvidenceStore
from bladerunner.hunt.lifecycle import State
from bladerunner.hunt.redaction_worker import RedactionWorker
from bladerunner.hunt.session import HuntSession, Mode, Scope, SessionInfo
from bladerunner.policy.loader import Policy

MAX_SESSIONS: Final = 16
_LABEL: Final = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")


class SessionLimit(RuntimeError):
    """As many sessions are open as the controller allows."""


def redacted_evidence(
    root: Path, clock: Clock | None = None
) -> Callable[[SessionInfo], EvidenceStore]:
    """The production recorder of a session: its evidence under ``root``, redacted by a worker
    process of its own."""

    def open_store(info: SessionInfo) -> EvidenceStore:
        return EvidenceStore(root, info, clock=clock, redaction=RedactionWorker())

    return open_store


class SessionRegistry:
    """The open sessions of the controller process. See the module."""

    def __init__(
        self,
        *,
        policy: Policy,
        evidence_root: Path,
        cluster: str,
        clock: Clock | None = None,
        max_sessions: int = MAX_SESSIONS,
    ) -> None:
        if type(cluster) is not str or not _LABEL.fullmatch(cluster):
            raise ValueError("cluster must be a DNS label")
        if type(max_sessions) is not int or max_sessions <= 0:
            raise ValueError("max_sessions must be a positive integer")
        self._policy = policy
        self._recorder = redacted_evidence(evidence_root, clock)
        self._cluster = cluster
        self._clock = clock
        self._max = max_sessions
        self._lock = threading.Lock()
        self._sessions: dict[str, HuntSession] = {}

    def _open_ones(self) -> dict[str, HuntSession]:
        """Drop the closed sessions; the caller holds the lock."""
        for session_id in [i for i, s in self._sessions.items() if s.state is State.CLOSED]:
            del self._sessions[session_id]
        return self._sessions

    def open(
        self,
        *,
        namespace: str,
        kind: str,
        name: str,
        ttl: timedelta,
        opened_by: str,
        mode: Mode = Mode.OBSERVE,
    ) -> HuntSession:
        """Open a session on one object of the configured cluster."""
        scope = Scope(cluster=self._cluster, namespace=namespace, kind=kind, name=name)
        with self._lock:
            if len(self._open_ones()) >= self._max:
                raise SessionLimit(f"{self._max} sessions are open")
            session = HuntSession(
                scope,
                ttl,
                opened_by=opened_by,
                open_recorder=self._recorder,
                policy=self._policy.ref(),
                mode=mode,
                clock=self._clock,
            )
            self._sessions[session.info.session_id] = session
        return session

    def get(self, session_id: str) -> HuntSession | None:
        """The open session ``session_id``, or None."""
        with self._lock:
            return self._open_ones().get(session_id)

    def summary(self) -> list[dict[str, str]]:
        """The id and state of each open session."""
        with self._lock:
            return [
                {"session_id": session_id, "state": session.state.value}
                for session_id, session in self._open_ones().items()
            ]
