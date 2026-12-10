# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Skeleton."""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from bladerunner.controller.wire import Handler
from bladerunner.hunt.clock import Clock, SystemClock
from bladerunner.hunt.evidence import EvidenceStore
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.proposals import TargetResolver
from bladerunner.hunt.session import HuntSession, Mode, Scope
from bladerunner.policy.engine import CancelSender, EngineError, PolicyEngine
from bladerunner.policy.loader import Policy


@dataclass(frozen=True)
class EngineParts:
    policy: Policy
    resolver: TargetResolver
    cancel_sender: CancelSender | None
    clock: Clock


EngineFactory = Callable[[EngineParts], PolicyEngine]


class EngineSessions:
    def __init__(
        self,
        *,
        policy: Policy,
        evidence_root: Path,
        cluster: str,
        resolver: TargetResolver,
        cancel_sender: CancelSender,
        engine_factory: EngineFactory,
        clock: Clock | None = None,
    ) -> None:
        self._policy = policy
        self._root = evidence_root
        self._cluster = cluster
        self._resolver = resolver
        self._sender = cancel_sender
        self._factory = engine_factory
        self._clock = clock or SystemClock()
        self._lock = threading.Lock()
        self._sessions: dict[str, tuple[HuntSession, PolicyEngine]] = {}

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
        scope = Scope(cluster=self._cluster, namespace=namespace, kind=kind, name=name)
        session = HuntSession(
            scope,
            ttl,
            opened_by=opened_by,
            open_recorder=lambda info: EvidenceStore(self._root, info, clock=self._clock),
            policy=self._policy.ref(),
            mode=mode,
            clock=self._clock,
        )
        engine = self._factory(EngineParts(self._policy, self._resolver, None, self._clock))
        engine.bind(session)
        self._sessions[session.info.session_id] = (session, engine)
        return session

    @property
    def resolver(self) -> TargetResolver:
        return self._resolver

    def summary(self) -> list[dict[str, str]]:
        return []

    def engine(self, session_id: str) -> PolicyEngine | None:
        found = self._sessions.get(session_id)
        return None if found is None else found[1]

    def record(self, session_id: str, source: str, type: str, event: Mapping[str, object]) -> str:
        return self._sessions[session_id][0].record(source, type, event)

    def abort(self, session_id: str, actor: str) -> State:
        return self._sessions[session_id][0].apply(Event.ABORT, actor=actor)


def engine_handlers(sessions: EngineSessions) -> dict[str, Handler]:
    _ = EngineError
    return {}
