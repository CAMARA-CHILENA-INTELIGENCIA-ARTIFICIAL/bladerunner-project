# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The sessions of the engine container (ADR-014 as amended on 2026-12-10).

The hunt sessions, their policy engines, the signature verifier, the nonce store, the evidence
and the ``CancelSender`` live in the engine container, which holds ``K_act`` and ``K_grant`` and
no ServiceAccount token. Everything that touches the suspect agent's data before it is an event
(the sensor stream, the normalizer, the per-session redaction worker) runs in the controller
container, which sends the engine each observation already normalized and redacted.

* ``EngineSessions`` opens each session with a policy engine built by the deployment's
  ``EngineFactory`` from ``EngineParts``: the policy, the process's resolver (a request to the
  controller, ``engine.resolver``), the process's ``CancelSender`` and the clock. An engine
  that does not carry that sender is refused (``EngineError``) and its session aborted, so an
  abort always reaches the actuator. At most ``max_sessions`` are open at a time.
* A session's observations are the controller's events. The session checks each one has the
  normalizer's shape for its source and type, and stores it as it came: the engine neither
  normalizes nor redacts hostile data. Anything else is stored as an empty event marked
  ``not_normalized_by_the_controller``.
* ``abort`` flips the session to closed: the decision's token is cancelled at once and the
  sender posts the signed ``cancel`` from its own thread. The abort waits for nobody.
* ``engine_handlers`` answers the controller on the engine socket: ``session.record`` and
  ``session.abort``, each argument checked as hostile input.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Final

from bladerunner.controller.wire import Handler, RequestRefused
from bladerunner.hunt.clock import Clock, SystemClock
from bladerunner.hunt.evidence import EvidenceStore
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.proposals import TargetResolver
from bladerunner.hunt.redaction import Redacted
from bladerunner.hunt.session import HuntSession, LimitExceeded, Mode, Scope, SessionInfo
from bladerunner.policy.engine import CancelSender, EngineError, PolicyEngine
from bladerunner.policy.loader import Policy

MAX_SESSIONS: Final = 16
NOT_NORMALIZED: Final = "not_normalized_by_the_controller"
_EVENT_KEYS: Final = frozenset({"v", "source", "type", "fields", "signals", "limits_hit"})
_OPTIONAL_KEYS: Final = frozenset({"observed_at"})
_UNTRUSTED_KEYS: Final = frozenset({"untrusted", "quoted", "truncated", "length", "fingerprint"})
_MAX_TEXT_LENGTH: Final = 1024 * 1024 * 1024  # as event.v1.json bounds it
_ACTOR: Final = re.compile(r"^[A-Za-z0-9@._:-]{1,128}$")


@dataclass(frozen=True)
class EngineParts:
    """What the deployment's factory builds a session's policy engine from."""

    policy: Policy
    resolver: TargetResolver
    cancel_sender: CancelSender
    clock: Clock


EngineFactory = Callable[[EngineParts], PolicyEngine]


def _is_controller_event(source: str, kind: str, event: object) -> bool:
    if not isinstance(event, dict) or type(event) is not dict:
        return False
    keys = set(event)
    return (
        _EVENT_KEYS <= keys <= _EVENT_KEYS | _OPTIONAL_KEYS
        and _exact(event["v"], int)
        and event["v"] == 1
        and event["source"] == source
        and event["type"] == kind
        and _exact(event["fields"], dict)
        and _exact(event["signals"], list)
        and _exact(event["limits_hit"], list)
        and ("observed_at" not in keys or _is_untrusted_text(event["observed_at"]))
    )


def _is_untrusted_text(value: object) -> bool:
    """The normalizer's quoted copy of a sensor's text (``untrusted_text`` in event.v1.json)."""
    if type(value) is not dict or set(value) != _UNTRUSTED_KEYS:
        return False
    length = value["length"]
    return (
        value["untrusted"] is True
        and _exact(value["quoted"], str)
        and _exact(value["truncated"], bool)
        and _exact(length, int)
        and 0 <= length <= _MAX_TEXT_LENGTH
        and _exact(value["fingerprint"], str)
    )


def _exact(value: object, kind: type) -> bool:
    return type(value) is kind


class _EngineSession(HuntSession):
    """A session whose observations arrive normalized and redacted by the controller."""

    def _normalize(self, source: str, type: str, payload: object) -> dict[str, object]:
        if _is_controller_event(source, type, payload):
            return dict(payload)  # type: ignore[call-overload]
        return {
            "v": 1,
            "source": source,
            "type": type,
            "fields": {},
            "signals": [],
            "limits_hit": [NOT_NORMALIZED],
        }


class _ControllerRedacted(EvidenceStore):
    """The evidence of an engine session: observations were redacted by the controller's
    per-session worker, so they are stored as they came."""

    def redact_observation(
        self, payload: object, stop: Callable[[], bool] | None = None
    ) -> Redacted:
        return Redacted(payload)


class EngineSessions:
    """The open sessions of the engine process. See the module."""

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
        max_sessions: int = MAX_SESSIONS,
    ) -> None:
        if type(cancel_sender) is not CancelSender:
            raise TypeError("cancel_sender must be a CancelSender")
        if type(max_sessions) is not int or max_sessions <= 0:
            raise ValueError("max_sessions must be a positive integer")
        self._policy = policy
        self._root = evidence_root
        self._cluster = cluster
        self._resolver = resolver
        self._sender = cancel_sender
        self._factory = engine_factory
        self._clock = clock or SystemClock()
        self._max = max_sessions
        self._lock = threading.Lock()
        self._sessions: dict[str, tuple[HuntSession, PolicyEngine]] = {}

    @property
    def resolver(self) -> TargetResolver:
        return self._resolver

    def _store(self, info: SessionInfo) -> EvidenceStore:
        return _ControllerRedacted(self._root, info, clock=self._clock)

    def _open_ones(self) -> dict[str, tuple[HuntSession, PolicyEngine]]:
        for session_id in [i for i, (s, _) in self._sessions.items() if s.state is State.CLOSED]:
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
        """Open a session on one object of the configured cluster, with its policy engine."""
        scope = Scope(cluster=self._cluster, namespace=namespace, kind=kind, name=name)
        with self._lock:
            if len(self._open_ones()) >= self._max:
                raise EngineError(f"{self._max} sessions are open")
            session = _EngineSession(
                scope,
                ttl,
                opened_by=opened_by,
                open_recorder=self._store,
                policy=self._policy.ref(),
                mode=mode,
                clock=self._clock,
            )
            try:
                engine = self._factory(
                    EngineParts(self._policy, self._resolver, self._sender, self._clock)
                )
                if getattr(engine, "_cancel_sender", None) is not self._sender:
                    raise EngineError("the session's engine does not carry the cancel sender")
                engine.bind(session)
            except Exception:
                session.apply(Event.ABORT, actor="engine", detail="engine_not_built")
                raise
            self._sessions[session.info.session_id] = (session, engine)
        return session

    def _session(self, session_id: str) -> HuntSession | None:
        with self._lock:
            found = self._open_ones().get(session_id)
        return None if found is None else found[0]

    def engine(self, session_id: str) -> PolicyEngine | None:
        """The policy engine of the open session ``session_id``, or None."""
        with self._lock:
            found = self._open_ones().get(session_id)
        return None if found is None else found[1]

    def record(self, session_id: str, source: str, type: str, event: Mapping[str, object]) -> str:
        """Store the controller's event in the session; ``KeyError`` if it is not open."""
        session = self._session(session_id)
        if session is None:
            raise KeyError(session_id)
        return session.record(source, type, event)

    def abort(self, session_id: str, actor: str) -> State:
        """Abort the session; it never waits for an action or the cancel's post."""
        session = self._session(session_id)
        if session is None:
            raise KeyError(session_id)
        return session.apply(Event.ABORT, actor=actor, detail="operator")

    def summary(self) -> list[dict[str, str]]:
        """The id and state of each open session."""
        with self._lock:
            return [
                {"session_id": session_id, "state": session.state.value}
                for session_id, (session, _) in self._open_ones().items()
            ]


def _text(args: Mapping[str, object], name: str) -> str:
    value = args.get(name)
    if type(value) is not str:
        raise RequestRefused("bad_request")
    return value


def engine_handlers(sessions: EngineSessions) -> dict[str, Handler]:
    """What the engine socket answers the controller. Every argument is hostile input."""

    def record(args: Mapping[str, object]) -> object:
        if set(args) != {"session_id", "source", "type", "event"}:
            raise RequestRefused("bad_request")
        session_id, source, kind = (_text(args, n) for n in ("session_id", "source", "type"))
        event = args["event"]
        if type(event) is not dict:
            raise RequestRefused("bad_request")
        try:
            citation = sessions.record(session_id, source, kind, event)
        except KeyError:
            raise RequestRefused("no_session") from None
        except LimitExceeded:
            raise RequestRefused("limit_exceeded") from None
        except ValueError:
            raise RequestRefused("bad_request") from None
        return {"citation": citation}

    def abort(args: Mapping[str, object]) -> object:
        if set(args) != {"session_id", "actor"}:
            raise RequestRefused("bad_request")
        session_id, actor = _text(args, "session_id"), _text(args, "actor")
        if not _ACTOR.fullmatch(actor):
            raise RequestRefused("bad_request")
        try:
            state = sessions.abort(session_id, actor)
        except KeyError:
            raise RequestRefused("no_session") from None
        return {"state": state.value}

    def status(args: Mapping[str, object]) -> object:
        return {"sessions": sessions.summary()}

    return {"session.record": record, "session.abort": abort, "status": status}
