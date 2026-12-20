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
* The session's RoleBindings (C17), through the process's ``GrantSender``, which every session's
  engine must also carry (``execute`` reads whether contain is granted, and asks for nothing):
  ``grant_contain`` once, when a signed promotion is accepted (``promote``, ADR-015 item 4), with
  the form of the isolation the granter answered; a promotion is refused
  (``contain_grant_in_namespace``) while another session holds a contain grant in the namespace,
  since admission refuses an isolation policy with two contain Roles there (ADR-016 item 3);
  ``grant_observe`` when the session opens, until its expiry, on the pod the resolver reports; ``revoke`` when it is
  aborted (asked for at once, sent from the sender's thread) and when ``sweep`` finds it closed
  in any other way (its TTL, a conclusion), which the sweep thread does every
  ``SWEEP_PERIOD_S``; ``regrant`` until the new expiry when ``extend`` is accepted (for a session
  that holds contain, waited for and recorded, ``contain_regrant``). The granter's
  reaper deletes whatever these orders miss at its ``expires-at``.
* The evidence quota (``EvidenceQuota``): one byte budget over every session of the process,
  open and closed, counted in blocks of ``BLOCK_BYTES`` as the kubelet counts the evidence
  ``emptyDir``, and started from what is on disk (a restarted engine container keeps the
  volume). ``EVIDENCE_QUOTA_BYTES`` plus ``EVIDENCE_HEADROOM_BYTES`` is the volume's
  ``sizeLimit`` (``EVIDENCE_VOLUME_BYTES``): what a compromised controller can make the engine
  write (events, opens, checkpoints) is refused with ``EvidenceQuotaExceeded`` once it would not
  fit; what ends a session (its transitions, its seal), the nonce store and up to
  ``MAX_SENSOR_STATUSES`` distinct sensor statuses per sensor of the session, one sensor per
  generation (``sensor_status``), are always written, from the headroom, so the pod is never evicted for its evidence. That count is checked
  before the write and stored after it, outside the lock: concurrent status requests can pass it
  by the requests in flight (at most the engine socket's 8 general connections), a bounded
  overshoot. An event from the controller
  is bounded by the normalizer's limit (``Limits().event``, 256 KiB: ``EventTooLarge``), and
  the checkpoints written by an unsigned relayed command by ``MAX_RELAYED_CHECKPOINTS`` per
  session (``CheckpointLimit``).
* ``recheck``, every ``RECHECK_PERIOD_S`` while the process runs, looks again at the containment
  of each open session that has one (``PolicyEngine.recheck``, ADR-016 item 7). Each session has
  its own thread for it, one at a time, and nothing waits for it: a granter that does not answer
  delays neither an abort, the sweep nor another session. Once a session closes nobody looks any
  more: what was contained stays in place, unwatched (SECURITY.md).
* ``detect``, every ``DETECT_PERIOD_S``, gives each open session's detectors a turn
  (``engine.detection``, TASK-026), each on its own thread too. They write verdicts and propose
  rung 1, and what they propose in an ``enforce`` session is decided after the turn
  (``settle_with``); a detection is written from the headroom (at most ``MAX_DETECTED`` a session), an
  answer that found nothing only within the quota.
* **Orphans** (D26): the sessions an earlier engine process left open, found unsealed under the
  evidence folder when this one starts (``hs-*`` without ``manifest.json``). Nobody holds their
  rights nor watches what they contained. ``revoke_orphans`` asks for the revoke of each before
  the process answers anything, by the namespace in its ``session.json``, asking no resolver: its
  pod may be gone. ``declare_orphans`` then chains an ``engine_restarted`` event to each one's
  evidence (``hunt.evidence.declare_restart``), never a seal. ``status`` lists them
  (``orphans``, the newest ``MAX_ORPHANS_SHOWN``, and ``orphans_total``) with what was done: its
  revoke is ``asked`` until it ends as ``revoked``, ``nothing_granted`` or ``binding_expired``. A
  session whose scope cannot be read (``scope_unreadable``: the granter's reaper ends its rights)
  or whose evidence is not intact (``not_recorded``) says so. No containment is released: a
  person must look at it. A pod made again loses the evidence volume, and with it this list.
* ``engine_handlers`` answers the controller on the engine socket: ``session.record``,
  ``session.sensor_status`` (a sensor's DEGRADED or UNAVAILABLE, named by its generation, with a
  fixed code of the controller's stream reader, TASK-014 E4) and ``session.abort``, each argument checked as
  hostile input.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import threading
from collections import deque
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Final

from bladerunner.controller.wire import Handler, RequestRefused
from bladerunner.engine.detection import DETECT_PERIOD_S, Detection
from bladerunner.hunt.clock import Clock, SystemClock
from bladerunner.hunt.detectors.runner import DetectorRunner
from bladerunner.hunt.events.normalizer import Limits
from bladerunner.hunt.evidence import (
    CchiaOutputTooLarge,
    EvidenceStore,
    declare_restart,
    is_link,
    read_event,
)
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.promotion import PromotionRejected, PromotionVerifier
from bladerunner.hunt.proposals import ApprovalRequest, TargetRef, TargetResolver
from bladerunner.hunt.quota import BLOCK_BYTES, EVENT_ENVELOPE_BYTES, blocks
from bladerunner.hunt.redaction import Redacted
from bladerunner.hunt.release import ReleaseVerifier
from bladerunner.hunt.sensor_names import parse_sensor_name
from bladerunner.hunt.session import (
    MAX_LIFETIME,
    SESSION_ID,
    Assessor,
    EvidenceError,
    ExtensionVerifier,
    HuntSession,
    LimitExceeded,
    Mode,
    Scope,
    SessionBusy,
    SessionInfo,
)
from bladerunner.log_lines import LINES
from bladerunner.policy.capability import OrderTarget
from bladerunner.policy.engine import (
    CONTAIN_GRANT_UNKNOWN,
    CONTAIN_NOT_GRANTED,
    ENGINE_ACTOR,
    GRANT_WAIT_S,
    CancelSender,
    EngineError,
    PolicyEngine,
)
from bladerunner.policy.grants import GRANTED, QUEUED, UNKNOWN, GrantSender
from bladerunner.policy.isolation import CONTAIN_IN_NAMESPACE
from bladerunner.policy.loader import Policy

logger = logging.getLogger(__name__)

MAX_SESSIONS: Final = 8  # open at once: bounds what a compromised controller holds (ADR-014)
SWEEP_PERIOD_S: Final = 1.0
# Half of the time between two heartbeats of the pod sensor, which says at once that something
# woke: a loss is in the evidence within a period and a reading of the granter (at most 5 s for
# each wait) of being seen. Each look is a dozen small reads of the API by the granter.
RECHECK_PERIOD_S: Final = 15.0
MAX_ORPHANS_SHOWN: Final = 32  # in ``status``; every one is revoked and declared
_ANY_UID: Final = "0"  # the resolver ignores a target's uid
NOT_NORMALIZED: Final = "not_normalized_by_the_controller"
_EVENT_KEYS: Final = frozenset({"v", "source", "type", "fields", "signals", "limits_hit"})
_OPTIONAL_KEYS: Final = frozenset({"observed_at"})
_UNTRUSTED_KEYS: Final = frozenset({"untrusted", "quoted", "truncated", "length", "fingerprint"})
_MAX_TEXT_LENGTH: Final = 1024 * 1024 * 1024  # as event.v1.json bounds it
_ACTOR: Final = re.compile(r"^[A-Za-z0-9@._:-]{1,128}$")
POD_SENSOR: Final = "pod"  # what evidence before the generations names; read as generation 0
SENSOR_STATES: Final = frozenset({"DEGRADED", "UNAVAILABLE"})
_SENSORS_SOURCE: Final = "sensors"  # the session's own source, never the controller's
# Distinct (status, code) pairs per sensor (one per generation) written from the headroom, never
# refused for the quota; more of them are ordinary writes. Each is one small fixed-shape event.
# 32 holds every pair the controller can declare for one sensor (``controller.operator.DECLARED``:
# 10 UNAVAILABLE codes, 12 DEGRADED ones and one ``handover_gap_<n>`` per extension, 23 at most
# for one sensor) and the naming of that sensor (``sensor_attached``): 24, with room for a few
# more (tests/test_controller_sensors.py counts it from that list). The sensors of a session are
# at most ``MAX_EXTENSIONS + 1``: 32 x 5 = 160 events of 2 KiB plus a 4 KiB block each, under 1 MiB
# of the 256 MiB headroom per session.
MAX_SENSOR_STATUSES: Final = 32
_CODE: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_CONTAINER: Final = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")


def _own_sensor(session_id: str, sensor: object, *, extension: bool | None) -> bool:
    """Whether ``sensor`` names a sensor of ``session_id`` (``extension``: True for an
    extension's only, None for any)."""
    parsed = parse_sensor_name(sensor)
    if parsed is None or parsed[0] != session_id:
        return False
    return extension is None or (parsed[1] > 0) is extension


MAX_EVENT_BYTES: Final = Limits().event  # 256 KiB, as the normalizer bounds what it makes
# The evidence volume (controller.yaml, ``evidence`` emptyDir ``sizeLimit``) and its split.
EVIDENCE_VOLUME_BYTES: Final = 1024 * 1024 * 1024
EVIDENCE_HEADROOM_BYTES: Final = 256 * 1024 * 1024  # transitions, seals, nonces, sensor statuses
EVIDENCE_QUOTA_BYTES: Final = EVIDENCE_VOLUME_BYTES - EVIDENCE_HEADROOM_BYTES
OPEN_RESERVE_BYTES: Final = 64 * 1024  # an open: its folders, session.json, first transitions
CHECKPOINT_RESERVE_BYTES: Final = 16 * 1024
MAX_RELAYED_CHECKPOINTS: Final = 128  # per session, by an unsigned relayed command


@dataclass(frozen=True)
class EngineParts:
    """What the deployment's factory builds a session's policy engine from."""

    policy: Policy
    resolver: TargetResolver
    cancel_sender: CancelSender
    clock: Clock
    grant_sender: GrantSender


EngineFactory = Callable[[EngineParts], PolicyEngine]


class EvidenceQuotaExceeded(Exception):
    """What was asked would take the evidence past the process's quota."""


class EventTooLarge(ValueError):
    """An event from the controller is over the normalizer's limit."""


class NoSignedExtension(ValueError):
    """An extension's sensor of a generation that no accepted signed extension of the session
    made."""


class CheckpointLimit(Exception):
    """The session took ``MAX_RELAYED_CHECKPOINTS`` checkpoints from relayed commands."""


class EvidenceQuota:
    """The bytes of evidence of the process, in blocks, against its quota. Thread-safe."""

    def __init__(self, limit: int, used: int = 0) -> None:
        if type(limit) is not int or limit <= 0:
            raise ValueError("the evidence quota must be a positive integer")
        self._limit = limit
        self._used = used
        self._lock = threading.Lock()

    @classmethod
    def on_disk(cls, root: Path, limit: int) -> EvidenceQuota:
        """The quota with what is under ``root`` already counted: every file and folder."""
        used = 0
        for folder, folders, files in os.walk(root):
            used += BLOCK_BYTES * len(folders)
            for name in files:
                try:
                    used += blocks(os.lstat(os.path.join(folder, name)).st_size)
                except OSError:
                    used += BLOCK_BYTES
        return cls(limit, used)

    @property
    def used(self) -> int:
        with self._lock:
            return self._used

    def require(self, size: int) -> None:
        """``EvidenceQuotaExceeded`` unless ``size`` more bytes fit."""
        if not self.fits(size):
            raise EvidenceQuotaExceeded(f"the evidence quota of {self._limit} bytes is spent")

    def fits(self, size: int) -> bool:
        with self._lock:
            return self._used + blocks(size) <= self._limit

    def charge(self, size: int) -> None:
        """Count bytes written: never refused, so what ends a session is always written."""
        with self._lock:
            self._used += blocks(size)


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
        if source == _SENSORS_SOURCE:
            # The session's own words about a sensor (``record_unavailable``): ``record`` refuses
            # this source to the controller, so the payload is the engine's fixed codes.
            return super()._normalize(source, type, payload)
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
    per-session worker, so they are stored as they came. Every write counts in the process's
    ``EvidenceQuota``."""

    def __init__(
        self, root: Path, info: SessionInfo, *, quota: EvidenceQuota, clock: Clock | None = None
    ) -> None:
        self._quota = quota
        quota.charge(2 * BLOCK_BYTES)  # the session's folder and its events folder
        super().__init__(root, info, clock=clock)

    def _write(self, name: str, data: bytes) -> str:
        digest = super()._write(name, data)
        self._quota.charge(len(data))
        return digest

    def _take_cchia(self, size: int) -> None:
        try:
            self._quota.require(size)
        except EvidenceQuotaExceeded:
            raise CchiaOutputTooLarge(
                "the CCHIA output does not fit in the evidence quota"
            ) from None
        self._quota.charge(size)

    def redact_observation(
        self, payload: object, stop: Callable[[], bool] | None = None
    ) -> Redacted:
        return Redacted(payload)


@dataclass
class _Orphan:
    """An unsealed session of an earlier engine process, and what was done about it."""

    session_id: str
    target: OrderTarget | None  # None: its ``session.json`` does not say it
    ended: int | None = None  # when its rights end at the latest, if its opening time is known
    event: str = "pending"  # its ``engine_restarted``'s citation, or ``not_recorded``

    @property
    def revoke(self) -> str:
        return "scope_unreadable" if self.target is None else "asked"

    def shown(self, revoke: str) -> dict[str, str | None]:
        target = self.target
        return {
            "session_id": self.session_id,
            "namespace": None if target is None else target.namespace,
            "name": None if target is None else target.name,
            "revoke": revoke,
            "event": self.event,
        }


class TooManySessions(EngineError):
    """``MAX_SESSIONS`` (or the process's ``max_sessions``) sessions are open already."""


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
        grant_sender: GrantSender,
        engine_factory: EngineFactory,
        clock: Clock | None = None,
        max_sessions: int = MAX_SESSIONS,
        extension_verifiers: Callable[[HuntSession], ExtensionVerifier] | None = None,
        promotion_verifiers: Callable[[HuntSession], PromotionVerifier] | None = None,
        release_verifiers: Callable[[HuntSession], ReleaseVerifier] | None = None,
        signer_config: str | None = None,
        evidence_quota: int = EVIDENCE_QUOTA_BYTES,
        assessor: Assessor | None = None,
        cchia_off: bool = False,
    ) -> None:
        """``extension_verifiers`` gives each session its extension verifier; without it every
        extension is denied. ``promotion_verifiers`` gives each its promotion verifier (ADR-015) and
        ``release_verifiers`` its release verifier (ADR-016 item 9), without which none is released;
        without it no session is ever promoted to ``enforce``. ``signer_config`` is the path the
        process loaded its signer configuration from: every session records it in
        ``session.json``.
        ``evidence_quota`` is the bytes the evidence of every session may take (see the module);
        what is under ``evidence_root`` already counts.
        ``assessor`` runs CCHIA before and after each session (ADR-017); the before-pass runs once
        the session is registered and its grants asked for, outside the registry's lock. Without
        it no session is assessed, and ``assessed`` says so; with ``cchia_off`` each session
        records that the configuration turned CCHIA off."""
        if cchia_off and assessor is not None:
            raise ValueError("CCHIA cannot be off and have an assessor")
        if type(cancel_sender) is not CancelSender:
            raise TypeError("cancel_sender must be a CancelSender")
        if type(grant_sender) is not GrantSender:
            raise TypeError("grant_sender must be a GrantSender")
        if type(max_sessions) is not int or max_sessions <= 0:
            raise ValueError("max_sessions must be a positive integer")
        self._policy = policy
        self._root = evidence_root
        self._cluster = cluster
        self._resolver = resolver
        self._sender = cancel_sender
        self._grants = grant_sender
        self._extensions = extension_verifiers
        self._promotions = promotion_verifiers
        self._releases = release_verifiers
        self._signer_config = signer_config
        self._quota = EvidenceQuota.on_disk(evidence_root, evidence_quota)
        self._checkpoints: dict[str, int] = {}  # relayed checkpoints taken, per open session
        self._extended: dict[str, int] = {}  # signed extensions accepted, per open session
        # The pod sensor's statuses written from the headroom, per session (fix round 1, I2).
        self._sensor_statuses: dict[str, dict[tuple[str, str, str], str]] = {}
        self._factory = engine_factory
        self._assessor = assessor
        self._cchia_off = cchia_off
        self._clock = clock or SystemClock()
        self._max = max_sessions
        self._lock = threading.Lock()
        self._sessions: dict[str, tuple[HuntSession, PolicyEngine]] = {}
        self._revoke_lock = threading.Lock()
        self._revoke_asked: set[str] = set()  # aborted here, revoke already asked for
        self._late_lock = threading.Lock()
        # Late regrant answers not yet recorded, per session, in the sender's order (N-8).
        self._late: dict[str, deque[tuple[str, str, int]]] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._recheck_thread: threading.Thread | None = None
        self._orphans: list[_Orphan] = []
        self._orphan_thread: threading.Thread | None = None
        self._looks: dict[str, threading.Thread] = {}  # the last look at each session
        self._detection = Detection(
            policy.detectors, evidence_root, self._quota.fits, then=self._settled
        )
        self._answered: set[str] = set()  # promoted, with the contain grant answered on the record
        self._settle: Callable[[str], None] | None = None  # who carries a decision out
        self._detect_thread: threading.Thread | None = None

    @property
    def resolver(self) -> TargetResolver:
        return self._resolver

    @property
    def policy(self) -> Policy:
        """The policy every session of the process is opened under."""
        return self._policy

    def _store(self, info: SessionInfo) -> EvidenceStore:
        return _ControllerRedacted(self._root, info, quota=self._quota, clock=self._clock)

    def _open_ones(self) -> dict[str, tuple[HuntSession, PolicyEngine]]:
        """The open sessions. Each one found closed is forgotten and its bindings revoked, but
        not before its after-pass and seal: CCHIA runs within the session's rights (R-I1)."""
        for session_id in [
            i
            for i, (s, _) in self._sessions.items()
            if s.state is State.CLOSED and not s.after_pass_pending
        ]:
            del self._sessions[session_id]
            self._checkpoints.pop(session_id, None)
            self._extended.pop(session_id, None)
            self._sensor_statuses.pop(session_id, None)
            self._detection.forget(session_id)
            self._answered.discard(session_id)
            with self._late_lock:  # answers a failed step left queued go with the session
                self._late.pop(session_id, None)
            with self._revoke_lock:
                asked = session_id in self._revoke_asked
                self._revoke_asked.discard(session_id)
            if not asked:
                self._grants.revoke(session_id)
        return self._sessions

    def _target_of(self, scope: Scope) -> Callable[[], OrderTarget | None]:
        """The session's object as the granter's orders name it, resolved when first needed."""

        def resolve() -> OrderTarget | None:
            ref = TargetRef(
                cluster=scope.cluster,
                namespace=scope.namespace,
                kind=scope.kind,
                name=scope.name,
                uid=_ANY_UID,
            )
            uid = self._resolver.current_uid(ref)
            if uid is None:
                return None
            return OrderTarget(kind=scope.kind, namespace=scope.namespace, name=scope.name, uid=uid)

        return resolve

    def open(
        self,
        *,
        namespace: str,
        kind: str,
        name: str,
        ttl: timedelta,
        opened_by: str,
    ) -> HuntSession:
        """Open a session on one object of the configured cluster, with its policy engine.

        Always in ``observe`` (ADR-015): only a signed promotion (``promote``) makes it ``enforce``.
        """
        scope = Scope(cluster=self._cluster, namespace=namespace, kind=kind, name=name)
        with self._lock:
            if len(self._open_ones()) >= self._max:
                raise TooManySessions(f"{self._max} sessions are open")
            self._quota.require(OPEN_RESERVE_BYTES)
            session = _EngineSession(
                scope,
                ttl,
                opened_by=opened_by,
                open_recorder=self._store,
                policy=self._policy.ref(),
                mode=Mode.OBSERVE,
                clock=self._clock,
                extension_verifier_factory=self._extensions,
                signer_config=self._signer_config,
                assessor=self._assessor,
                assess_before=False,  # below, without the registry's lock (ADR-017 item 4)
            )
            try:
                if self._cchia_off:
                    session.record_cchia_off()
                engine = self._factory(
                    EngineParts(
                        self._policy, self._resolver, self._sender, self._clock, self._grants
                    )
                )
                if getattr(engine, "_cancel_sender", None) is not self._sender:
                    raise EngineError("the session's engine does not carry the cancel sender")
                if getattr(engine, "_grant_sender", None) is not self._grants:
                    raise EngineError("the session's engine does not carry the grant sender")
                engine.bind(session)
                if self._promotions is not None:
                    session.bind_promotion_verifier(self._promotions(session))
                if self._releases is not None:
                    session.bind_release_verifier(self._releases(session))
            except Exception:
                session.apply(Event.ABORT, actor="engine", detail="engine_not_built")
                raise
            session_id = session.info.session_id
            self._sessions[session_id] = (session, engine)
            self._grants.register(
                session_id, self._target_of(scope), on_cchia=self._cchia_recorder(session)
            )
            self._grants.grant_observe(session_id, int(session.expires_at.timestamp()))
        # The CCHIA before-pass may take its whole deadline: nothing else waits for it, and an
        # abort meanwhile cancels it (ADR-017 items 4 and 6).
        # Already logged, and the session is closed and swept; or a close's pass runs, and the
        # close declares this one (``closed``).
        with suppress(EvidenceError, SessionBusy):
            session.assess_before()
        return session

    @property
    def assessed(self) -> bool:
        """Whether the sessions run CCHIA (an assessor was given)."""
        return self._assessor is not None

    def session(self, session_id: str) -> HuntSession | None:
        """The open session ``session_id``, or None."""
        return self._session(session_id)

    def _session(self, session_id: str) -> HuntSession | None:
        with self._lock:
            found = self._open_ones().get(session_id)
        return None if found is None else found[0]

    def engine(self, session_id: str) -> PolicyEngine | None:
        """The policy engine of the open session ``session_id``, or None."""
        with self._lock:
            found = self._open_ones().get(session_id)
        return None if found is None else found[1]

    def record(
        self,
        session_id: str,
        source: str,
        type: str,
        event: Mapping[str, object],
        sensor: str | None = None,
    ) -> str:
        """Store the controller's event in the session; ``KeyError`` if it is not open,
        ``EventTooLarge`` over ``MAX_EVENT_BYTES``, ``EvidenceQuotaExceeded`` if it does not fit.
        ``sensor``: the session's own sensor that read it (``br-sensor-<session>[-<n>]``), or
        ``ValueError``."""
        if sensor is not None and not _own_sensor(session_id, sensor, extension=None):
            raise ValueError("not a sensor of this session")
        session = self._session(session_id)
        if session is None:
            raise KeyError(session_id)
        try:
            size = len(json.dumps(event, separators=(",", ":")))  # as the normalizer counts it
        except (TypeError, ValueError, RecursionError):
            raise ValueError("the event is not JSON") from None
        if size > MAX_EVENT_BYTES:
            raise EventTooLarge(f"the event is over {MAX_EVENT_BYTES} bytes")
        self._quota.require(size + EVENT_ENVELOPE_BYTES)
        return session.record(source, type, event, sensor=sensor)

    def _headroom_left(self, session_id: str, sensor: str) -> bool:
        """Whether ``sensor`` (a generation's) may still write a status from the headroom. Under
        the lock."""
        known = self._sensor_statuses.setdefault(session_id, {})
        return sum(1 for key in known if key[0] == sensor) < MAX_SENSOR_STATUSES

    def sensor_attached(self, session_id: str, sensor: str, target_container: str) -> str:
        """Record that a signed extension's sensor (``br-sensor-<session>-<n>``) was attached,
        sharing ``target_container``'s process namespace (TASK-014 E7); ``ValueError`` for any
        other sensor or a container name that is not one, ``KeyError`` if it is not open, and
        ``NoSignedExtension`` for a generation past the signed extensions the session accepted:
        an attach nobody signed for never ends the earlier sensor's unavailability in the windows.
        Like the sensor statuses, it is written from the headroom within ``MAX_SENSOR_STATUSES``
        of its generation."""
        if not _own_sensor(session_id, sensor, extension=True) or not _CONTAINER.fullmatch(
            target_container
        ):
            raise ValueError("not an extension's sensor of this session")
        session = self._session(session_id)
        if session is None:
            raise KeyError(session_id)
        parsed = parse_sensor_name(sensor)
        with self._lock:
            accepted = self._extended.get(session_id, 0)
        if parsed is None or parsed[1] > accepted:
            raise NoSignedExtension("no signed extension of the session made this sensor")
        key = (sensor, "AVAILABLE", "")
        with self._lock:
            known = self._sensor_statuses.setdefault(session_id, {})
            if key in known:
                return known[key]
            if not self._headroom_left(session_id, sensor):
                self._quota.require(EVENT_ENVELOPE_BYTES)
        citation = session.record_sensor_attached(sensor, target_container)
        with self._lock:
            known = self._sensor_statuses.setdefault(session_id, {})
            if self._headroom_left(session_id, sensor):
                known[key] = citation
        return citation

    def sensor_status(self, session_id: str, sensor: str, status: str, reason: str) -> str:
        """Record the controller's ``DEGRADED`` or ``UNAVAILABLE`` for ``sensor``, one of the
        session's own (``br-sensor-<session>[-<n>]``, a generation's), with the controller's fixed
        code (TASK-014, E4); ``ValueError`` for any other sensor, ``KeyError`` if it is not open."""
        if not _own_sensor(session_id, sensor, extension=None):
            raise ValueError("not a sensor of this session")
        session = self._session(session_id)
        if session is None:
            raise KeyError(session_id)
        key = (sensor, status, reason)
        with self._lock:
            known = self._sensor_statuses.setdefault(session_id, {})
            if key in known:
                return known[key]  # a repeat writes nothing more
            if not self._headroom_left(session_id, sensor):
                # Past the bound a status is an ordinary write: under the quota.
                self._quota.require(EVENT_ENVELOPE_BYTES)
        # Within the bound it is written from the headroom, like a transition: the declaration
        # that the sensor's data stopped must be recorded even once the quota is spent.
        citation = session.record_unavailable(sensor, reason, status=status)
        engine = self.engine(session_id)
        if engine is not None:
            engine.notify_sensor(sensor, reason)
        with self._lock:
            known = self._sensor_statuses.setdefault(session_id, {})
            if self._headroom_left(session_id, sensor):
                known[key] = citation
        return citation

    def allow_checkpoint(self, session_id: str) -> None:
        """For a relayed command about to write a checkpoint in the open session ``session_id``:
        ``CheckpointLimit`` past ``MAX_RELAYED_CHECKPOINTS``, ``EvidenceQuotaExceeded`` if it
        does not fit. Counted when allowed."""
        with self._lock:
            taken = self._checkpoints.get(session_id, 0)
            if taken >= MAX_RELAYED_CHECKPOINTS:
                raise CheckpointLimit(f"{MAX_RELAYED_CHECKPOINTS} checkpoints were taken")
            self._quota.require(CHECKPOINT_RESERVE_BYTES)
            self._checkpoints[session_id] = taken + 1

    def abort(self, session_id: str, actor: str, *, detail: str = "operator") -> State:
        """Abort the session; it never waits for an action, the cancel's post or the revoke's."""
        session = self._session(session_id)
        if session is None:
            raise KeyError(session_id)
        state = session.apply(Event.ABORT, actor=actor, detail=detail)
        with self._revoke_lock:  # never the registry's lock, which an open may hold
            self._revoke_asked.add(session_id)
        self._grants.revoke(session_id)
        return state

    def extend(
        self, session_id: str, extra: timedelta, *, actor: str, approval: ApprovalRequest
    ) -> tuple[str, str] | None:
        """Extend the session's TTL (``ExtensionRejected`` if refused), then regrant its
        bindings until the new expiry. A session that holds contain is regranted marked promoted,
        and the granter's answer is waited for and recorded (``contain_regrant``) with the scope
        it answered: a regrant never moves it. If it was not granted, contain ends at its old
        expiry: ``GrantSender.contain_granted`` is False from then on, and no action runs.

        Returns the answer to the contain regrant and its outcome, or None for a session that
        holds no contain. A regrant held back by an action of the session (ADR-016 item 3) is
        not waited for past ``GRANT_WAIT_S``, since the operator's call has a deadline: the
        answer is then ``queued`` (``regrant_queued``), and ``contain_regrant`` is recorded when
        the granter answers."""
        session = self._session(session_id)
        if session is None:
            raise KeyError(session_id)
        session.extend_ttl(extra, actor=actor, approval=approval)
        with self._lock:
            self._extended[session_id] = self._extended.get(session_id, 0) + 1
        until = int(session.expires_at.timestamp())
        if not self._grants.contain_granted(session_id):
            self._grants.regrant(session_id, until)
            return None

        def over() -> bool:  # no lock and no write: the sender's thread asks it
            return session.engine_stopped() or self._clock.now() >= session.expires_at

        def late(answer: str, outcome: str) -> None:
            # From the sender's one thread, which never waits for a CCHIA pass of the session
            # (N-4): the answer is queued in the sender's order and recorded from a thread of its
            # own, handed to a pass if one runs (N-8).
            self._hand_late(session_id, session, (answer, outcome, until))

        answer, outcome = self._grants.ask_regrant(
            session_id, until, wait_s=GRANT_WAIT_S, on_late=late, closed=over
        )
        if answer != QUEUED:
            # Through the same queue as a late answer, recorded from the operator's thread: an
            # earlier regrant's late answer is already queued, so the two keep the sender's order
            # (R5-m1).
            self._queue_late(session_id, (answer, outcome, until))
            self._record_late(session_id, session)
        return answer, outcome

    def _cchia_recorder(self, session: HuntSession) -> Callable[[str, str, int], None]:
        """Records how CCHIA's rights went with each grant order of ``session`` (``cchia_rights``),
        in a thread of its own: the sender's, which calls it, never waits for a CCHIA pass. Each
        event names its order and expiry, so two that cross are still told apart."""
        session_id = session.info.session_id

        def record(order: str, outcome: str, expires_at: int) -> None:
            try:
                session.record_cchia_rights(order, outcome, expires_at)
            except Exception as exc:  # noqa: BLE001 - a thread of its own: nothing above it logs
                logger.error(
                    "%s: the state of cchia's rights was not recorded: %s",
                    session_id,
                    type(exc).__name__,
                )

        def hand(order: str, outcome: str, expires_at: int) -> None:
            name = f"cchia-rights-{session_id}"
            threading.Thread(
                target=record, args=(order, outcome, expires_at), name=name, daemon=True
            ).start()

        return hand

    def _hand_late(self, session_id: str, session: HuntSession, late: tuple[str, str, int]) -> None:
        """Queue a late regrant answer of the session, in the sender's order, and start a thread
        that records what is queued; it never waits for the recording (the sender calls it)."""
        self._queue_late(session_id, late)
        name = f"regrant-answer-{session_id}"
        threading.Thread(
            target=self._record_late, args=(session_id, session), name=name, daemon=True
        ).start()

    def _queue_late(self, session_id: str, answer: tuple[str, str, int]) -> None:
        """Queue a regrant answer of the session, late or direct, in the order it arrives."""
        with self._late_lock:
            self._late.setdefault(session_id, deque()).append(answer)

    def _take_late(self, session_id: str) -> list[tuple[str, str, int, dict[str, object] | None]]:
        """Every late regrant answer of the session queued so far, oldest first, with the scope
        of a grant; none is left queued. Called inside the session's step."""
        with self._late_lock:
            queued = self._late.pop(session_id, deque())
        taken: list[tuple[str, str, int, dict[str, object] | None]] = []
        for answer, outcome, until in queued:
            scope = self._grants.contain_scope(session_id) if answer == GRANTED else None
            taken.append((answer, outcome, until, scope))
        return taken

    def _record_late(self, session_id: str, session: HuntSession) -> None:
        """Record the session's regrant answers queued so far, in the order they were queued,
        whichever thread enters the session first (N-8, R5-m1). Whatever goes wrong is logged
        with its type and how many answers it took, never its message, and never reaches
        ``threading.excepthook`` (R4-m1)."""
        taken: list[int] = []

        def take() -> list[tuple[str, str, int, dict[str, object] | None]]:
            answers = self._take_late(session_id)
            taken.append(len(answers))
            return answers

        try:
            session.record_contain_regrants(take)
        except Exception as exc:  # noqa: BLE001 - a thread of its own: nothing above it logs
            if not taken:  # the step failed before it took them: they stay queued
                logger.error(
                    "%s: the contain regrant answers were left queued: %s",
                    session_id,
                    type(exc).__name__,
                )
                return
            lost = sum(taken)
            logger.error(
                "%s: %d contain regrant %s not recorded: %s",
                session_id,
                lost,
                "answer was" if lost == 1 else "answers were",
                type(exc).__name__,
            )

    def promote(self, session_id: str, *, actor: str, approval: ApprovalRequest) -> tuple[str, str]:
        """Promote the session to ``enforce`` with a signed ``promote_enforce`` approval
        (``PromotionRejected`` if refused; ``KeyError`` if it is not open). Returns the granter's
        answer to the contain grant and the sender's outcome, which the operator is shown.

        Then, once (ADR-015 item 4): ask the granter for the contain binding, marked promoted, and
        record its answer and the scope it resolved (``contain_grant``); and evaluate an open proposal again, on a new
        checkpoint, which starts a rung 1 or 2 that needs no signature (ADR-007; it does not wait for
        it). Neither is ever done for a session that is not in ``enforce``."""
        session = self._session(session_id)
        engine = self.engine(session_id)
        if session is None or engine is None:
            raise KeyError(session_id)
        if self._grants.contain_live_in(session.info.scope.namespace, besides=session_id):
            session.refuse_promotion(CONTAIN_IN_NAMESPACE, actor)
        session.promote(actor=actor, approval=approval)
        if session.mode is not Mode.ENFORCE:  # explicit: an observe session never holds contain
            return "refused", "not_promoted"
        until = int(session.expires_at.timestamp())
        answer, outcome = self._grants.ask_contain(session_id, until, wait_s=GRANT_WAIT_S)
        scope = self._grants.contain_scope(session_id) if answer == GRANTED else None
        form = self._grants.contain_isolation(session_id) if answer == GRANTED else None
        try:
            session.record_contain_grant(
                answer, outcome, until, scope, None if form is None else form.answer()
            )
        except (PromotionRejected, EvidenceError) as exc:
            logger.error(
                "%s: the contain answer was not recorded: %s", session_id, type(exc).__name__
            )
        self._evaluate_again(session_id, session, engine)
        return answer, outcome

    def _evaluate_again(self, session_id: str, session: HuntSession, engine: PolicyEngine) -> None:
        """The open proposal, if any, decided again after the promotion, on a new checkpoint. One
        per promotion, so it is never charged to the controller's (``MAX_RELAYED_CHECKPOINTS``)."""
        try:
            proposal = session.current_proposal
            if proposal is not None:
                session.checkpoint(actor=ENGINE_ACTOR, proposal_id=proposal.proposal_id)
                if self._settle is None:
                    engine.decide(proposal.proposal_id)
        except Exception as exc:  # noqa: BLE001 - the promotion stands; the reason is logged
            logger.error(
                "%s: the open proposal was not evaluated again: %s", session_id, type(exc).__name__
            )
        with self._lock:  # from here on a turn of the detectors may settle a proposal too
            if session_id in self._sessions:  # not one that closed meanwhile
                self._answered.add(session_id)
        self._settled(session_id)

    def settle_with(self, settle: Callable[[str], None]) -> None:
        """``settle(session_id)`` decides the open proposal of a promoted session and starts what
        needs no signature (``engine.operator``). Called after a promotion and after each turn of
        the detectors, from several threads; it must not raise nor wait for an action."""
        self._settle = settle

    def _settled(self, session_id: str) -> None:
        with self._lock:
            answered = session_id in self._answered
        if answered and self._settle is not None:
            self._settle(session_id)

    def contain_refusal(self, session_id: str) -> str | None:
        """Why no action may run for want of the contain grant, or None."""
        answer = self._grants.contain_answer(session_id)
        if answer == GRANTED:
            return None
        return CONTAIN_GRANT_UNKNOWN if answer == UNKNOWN else CONTAIN_NOT_GRANTED

    def sweep(self) -> None:
        """Forget the sessions that are closed, and ask for their revoke."""
        with self._lock:
            self._open_ones()

    def revoke_orphans(self) -> list[str]:
        """Ask for the revoke of every unsealed session on disk that is not this process's, and
        return their ids. Raises ``OSError`` if the evidence folder cannot be listed: not knowing
        is never "none". See the module."""
        try:
            with os.scandir(self._root) as entries:
                found = sorted(
                    entry.name
                    for entry in entries
                    if SESSION_ID.fullmatch(entry.name)
                    and (
                        is_link(Path(entry.path))  # never followed: it is an orphan nobody can read
                        or entry.is_dir(follow_symlinks=False)
                        and not os.path.lexists(os.path.join(entry.path, "manifest.json"))
                    )
                )
        except FileNotFoundError:
            found = []  # no session ever wrote here
        with self._lock:
            found = [session_id for session_id in found if session_id not in self._sessions]
        orphans = []
        for session_id in found:
            target, ended = self._orphan_scope(session_id)
            orphans.append(_Orphan(session_id, target, ended))
            logger.error(
                "%s: left open by an engine that died: its revoke is %s, and nobody watches what"
                " it contained",
                session_id,
                orphans[-1].revoke,
            )
            if target is not None:
                self._grants.revoke_orphan(session_id, target, ended)
        # The newest first, so that old ones never hide them in ``status``; an unknown time may be
        # the newest.
        orphans.sort(key=lambda o: math.inf if o.ended is None else o.ended, reverse=True)
        with self._lock:
            self._orphans = orphans
        return found

    def _orphan_scope(self, session_id: str) -> tuple[OrderTarget | None, int | None]:
        """What the ``session.json`` of an orphan says to revoke, and when its rights end at the
        latest; None for what it does not say."""
        if is_link(self._root / session_id):
            return None, None
        try:
            _, info = read_event(self._root / session_id, 0)
            scope = info["scope"]
            if info["session_id"] != session_id or not isinstance(scope, dict):
                return None, None
            if scope["cluster"] != self._cluster:
                return None, None
            target = OrderTarget(
                kind=scope["kind"], namespace=scope["namespace"], name=scope["name"], uid=_ANY_UID
            )
        except (OSError, KeyError, ValueError):
            return None, None
        try:
            created = datetime.fromisoformat(str(info.get("created_at")))
            return target, int((created + MAX_LIFETIME).timestamp())
        except (ValueError, OverflowError, OSError):
            return target, None  # tried until the granter acknowledges it

    def declare_orphans(self) -> None:
        """Say in the evidence of each orphan that its engine died (``engine_restarted``)."""
        with self._lock:
            orphans = list(self._orphans)
        for orphan in orphans:
            payload = {"revoke": orphan.revoke, "containment": "not_watched"}
            written = None
            try:
                path = self._root / orphan.session_id
                written = declare_restart(path, payload, clock=self._clock)
            except Exception as exc:  # noqa: BLE001 - said below, and the others are still made
                logger.error("%s: %s", orphan.session_id, type(exc).__name__)
            if written is None:
                logger.error("%s: its evidence could not say so", orphan.session_id)
                orphan.event = "not_recorded"
                continue
            orphan.event, size = written
            if size:
                self._quota.charge(size)  # never refused, as what ends a session

    def orphans(self) -> tuple[list[dict[str, str | None]], int]:
        """The newest ``MAX_ORPHANS_SHOWN`` orphans found at the start, and how many there are."""
        with self._lock:
            orphans = self._orphans
        shown = orphans[:MAX_ORPHANS_SHOWN]
        ended = self._grants.orphans_ended()
        return [o.shown(ended.get(o.session_id, o.revoke)) for o in shown], len(orphans)

    def recheck(self) -> None:
        """Look again at the containment of each open session that has one, each on its own
        thread; one whose last look did not end is left for the next time. Waits for none."""
        with self._lock:
            self._looks = {i: look for i, look in self._looks.items() if look.is_alive()}
            for session_id, (_, engine) in self._open_ones().items():
                if not engine.watching or session_id in self._looks:
                    continue
                look = threading.Thread(
                    target=engine.recheck, name=f"recheck-{session_id}", daemon=True
                )
                self._looks[session_id] = look
                look.start()

    def watch(self, session_id: str, pod_uid: str, labels: Mapping[str, str] | None) -> None:
        """Give the open session its detectors' runner (``engine.detection``), on the pod its
        sensor was attached to."""
        with self._lock:
            found = self._open_ones().get(session_id)
        if found is not None:
            self._detection.watch(*found, pod_uid, labels)

    def detector(self, session_id: str) -> DetectorRunner | None:
        return self._detection.runner(session_id)

    def detectors_state(self, session_id: str) -> str:
        return self._detection.state(session_id)

    def also_seen(self, session_id: str) -> list[dict[str, object]]:
        return self._detection.also_seen(session_id)

    def limits_reached(self, session_id: str) -> list[str]:
        return self._detection.limits_reached(session_id)

    def open_ids(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._open_ones())

    def detect(self) -> None:
        """Start a turn of the detectors of each open session. Waits for none."""
        self._detection.turn(self.open_ids())

    def join_detectors(self, timeout_s: float) -> None:
        """Wait for the turns that run."""
        self._detection.join(timeout_s)

    def _looking(self) -> bool:
        with self._lock:
            return any(look.is_alive() for look in self._looks.values())

    def start(
        self,
        period_s: float = SWEEP_PERIOD_S,
        *,
        recheck_s: float = RECHECK_PERIOD_S,
        detect_s: float = DETECT_PERIOD_S,
    ) -> None:
        """Sweep every ``period_s``, look at the containments again every ``recheck_s`` and turn
        the detectors every ``detect_s``, each in a daemon thread, until ``close``; and declare
        the orphans found, once."""
        if not (period_s > 0 and recheck_s > 0 and detect_s > 0):
            raise ValueError("period_s, recheck_s and detect_s must be positive")
        if self._thread is not None:
            raise RuntimeError("the sweep is started once")
        self._thread = threading.Thread(
            target=self._loop, args=(period_s, self.sweep), name="session-sweep", daemon=True
        )
        self._recheck_thread = threading.Thread(
            target=self._loop, args=(recheck_s, self.recheck), name="session-recheck", daemon=True
        )
        self._detect_thread = threading.Thread(
            target=self._loop, args=(detect_s, self.detect), name="session-detect", daemon=True
        )
        self._thread.start()
        self._recheck_thread.start()
        self._detect_thread.start()
        if self._orphans:  # reading their whole chain takes a while: nothing waits for it
            self._orphan_thread = threading.Thread(
                target=self.declare_orphans, name="orphan-declare", daemon=True
            )
            self._orphan_thread.start()

    def _loop(self, period_s: float, turn: Callable[[], None]) -> None:
        while not self._stop.wait(period_s):
            try:
                turn()
            except Exception as exc:  # noqa: BLE001 - the sweep and the watch must go on
                name = getattr(turn, "__name__", "turn")
                logger.error("the session %s failed: %s", name, type(exc).__name__)

    def close(self) -> None:
        """Stop the sweep, the watch and the detectors."""
        self._stop.set()
        for thread in (
            self._thread,
            self._recheck_thread,
            self._detect_thread,
            self._orphan_thread,
        ):
            if thread is not None:
                thread.join(5)
        self.join_detectors(5)

    def pending_revokes(self) -> list[str]:
        """The sessions whose revoke the granter has not acknowledged yet."""
        return self._grants.pending_revokes()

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
        keys = {"session_id", "source", "type", "event"}
        if set(args) not in (keys, keys | {"sensor"}):
            raise RequestRefused("bad_request")
        session_id, source, kind = (_text(args, n) for n in ("session_id", "source", "type"))
        sensor = _text(args, "sensor") if "sensor" in args else None
        event = args["event"]
        if type(event) is not dict:
            raise RequestRefused("bad_request")
        try:
            citation = sessions.record(session_id, source, kind, event, sensor)
        except KeyError:
            raise RequestRefused("no_session") from None
        except LimitExceeded:
            raise RequestRefused("limit_exceeded") from None
        except EventTooLarge:
            raise RequestRefused("event_too_large") from None
        except EvidenceQuotaExceeded:
            raise RequestRefused("evidence_quota") from None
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
        orphans, total = sessions.orphans()
        return {
            "sessions": sessions.summary(),
            "pending_revokes": sessions.pending_revokes(),
            "orphans": orphans,
            "orphans_total": total,
            "cchia": "on" if sessions.assessed else "off",  # off: no session is assessed (ADR-017)
            "log_lines_dropped": LINES.dropped,  # since the engine started: the log was too slow
        }

    def sensor_status(args: Mapping[str, object]) -> object:
        if set(args) != {"session_id", "sensor", "status", "reason"}:
            raise RequestRefused("bad_request")
        session_id, sensor, state, reason = (
            _text(args, n) for n in ("session_id", "sensor", "status", "reason")
        )
        if state not in SENSOR_STATES or not _CODE.fullmatch(reason):
            raise RequestRefused("bad_request")
        try:
            citation = sessions.sensor_status(session_id, sensor, state, reason)
        except ValueError:
            raise RequestRefused("bad_request") from None
        except KeyError:
            raise RequestRefused("no_session") from None
        except EvidenceQuotaExceeded:
            raise RequestRefused("evidence_quota") from None
        return {"citation": citation}

    def sensor_attached(args: Mapping[str, object]) -> object:
        if set(args) != {"session_id", "sensor", "target_container"}:
            raise RequestRefused("bad_request")
        session_id, sensor, target = (
            _text(args, n) for n in ("session_id", "sensor", "target_container")
        )
        try:
            citation = sessions.sensor_attached(session_id, sensor, target)
        except NoSignedExtension:
            raise RequestRefused("no_signed_extension") from None
        except ValueError:
            raise RequestRefused("bad_request") from None
        except KeyError:
            raise RequestRefused("no_session") from None
        except EvidenceQuotaExceeded:
            raise RequestRefused("evidence_quota") from None
        return {"citation": citation}

    return busy_as_a_code(
        {
            "session.record": record,
            "session.sensor_status": sensor_status,
            "session.sensor_attached": sensor_attached,
            "session.abort": abort,
            "status": status,
        }
    )


SESSION_BUSY = "session_busy"


def _from_busy(error: BaseException | None) -> bool:
    """Whether ``error`` is a ``SessionBusy``, or was raised from one or while one was handled
    (``__cause__`` and ``__context__``, ``from None`` included): any error raised while handling
    a refusal of a pass is answered ``session_busy`` too, which a caller may always retry."""
    seen = 0
    while error is not None and seen < 16:  # the chain is short; never loop on a cycle
        if isinstance(error, SessionBusy):
            return True
        error, seen = error.__cause__ or error.__context__, seen + 1
    return False


def busy_as_a_code(handlers: Mapping[str, Handler]) -> dict[str, Handler]:
    """``handlers``, answering ``session_busy`` for a call refused because the session runs its
    CCHIA pass (``SessionBusy``, ADR-017 item 4), whatever code the handler made of it."""

    def wrap(handler: Handler) -> Handler:
        def answered(args: Mapping[str, object]) -> object:
            try:
                return handler(args)
            except Exception as exc:
                if _from_busy(exc):
                    raise RequestRefused(SESSION_BUSY) from None
                raise

        return answered

    return {kind: wrap(handler) for kind, handler in handlers.items()}
