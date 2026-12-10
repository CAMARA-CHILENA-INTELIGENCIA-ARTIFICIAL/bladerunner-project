# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Hunt session: a hunt with a fixed scope and mode that always ends.

The session closes when its TTL expires, when someone aborts it, or when its evidence
cannot be written, and it never reopens. The TTL is evaluated when the session is used,
so whoever owns the session must poll ``state``.

An abort waits for nobody. It can arrive from another thread while the lock is taken, or from a
signal handler, which runs in the thread it interrupts and so in the middle of another operation.
In both cases it leaves a request in ``_closing``, and the operation in progress records it. If that
operation was already closing the session for another reason, the abort is recorded with that close,
or only logged if the close was already being written. An abort of a closed session returns CLOSED.

An observation is normalized and redacted outside the lock, so events can be stored while it waits.
What is stored is its normalized copy (``events.normalizer``), never the payload as given, with the
signals of the directed-text filter in ``signals``. ``on_normalized`` receives that copy before
redaction (``raw_view``); whatever it raises is logged by type and the event is stored anyway. An
observation that cannot be normalized is stored as an empty event whose ``limits_hit`` says so. Its
event says where it was accepted (``accepted_seq``, the number that the next event had then, and
``accepted_order``), when and in which state, and ``late`` if a transition was stored meanwhile.

Each sensor (the ``source`` of ``record``) has limits (``SensorLimits``): a token bucket on the
monotonic clock, the bytes it can store, and the bytes that all sensors of the session can store. An
observation over one of them is not stored and ``record`` raises ``LimitExceeded``; the session is
never closed by a limit. Every drop is counted (``limit_counts``). The first one marks the sensor
``DEGRADED`` (a ``sensor_status`` event: its data has gaps for the rest of the session), and the
drops are reported as ``limit_exceeded`` events of source ``sensors``, at most one per sensor and
minute while the session is open (at a drop or an accepted observation a minute after the last
report), plus a last one per sensor before the session closes for whatever is still unreported. The session writes these events itself, outside any bucket.
A session tracks at most ``MAX_SOURCES`` sources: an observation of any other is not stored, and is
counted and reported as the drops of one sensor named ``OTHER_SOURCES``. A ``source`` must be the
fixed identity of a sensor, never a name that changes.
Each sensor also has a cap of directed-text signals (``MAX_SENSOR_SIGNALS``); signals over it are
left out of the event, counted, and noted in its ``limits_hit``.

A checkpoint records the evidence shown so far: the number and hash of the last event before it, a
nonce and both clocks. What a human signs names a checkpoint, and is later checked against it. A
proposal is opened with ``open_proposal``: it writes ``proposal_opened`` and then the ``propose``
transition, both before the state changes.

The policy engine binds the session once (``bind_engine``), which makes a random HMAC key that only
the returned ``EngineBinding`` holds (``hunt.gate``). ``propose``, ``authorize``,
``action_finished``, ``containment_held``, ``containment_failed`` and ``continue_hunt``
(``GATED_EVENTS``) are refused by ``apply``: they are taken only through the ``engine_*`` methods
and ``open_proposal``, with that binding (checked by identity) and a decision whose MAC under the
key the session recomputes from the decision's own fields. ``authorize`` needs a decision that the
session recorded (``policy_decision``) with outcome ``execute``, never used, for the current
proposal and policy, with no transition since; it settles the decision's approvals and authorizes
in one step under the lock. Each later step is taken once, for that decision, in its phase.
``abort``, ``reject``, ``checkpoint``, ``record`` and the approval methods stay open to anyone.
Whatever was authorized is listed in a ``containment_active`` event just before the transition that
closes the session, whichever way it closes: nothing reverts a containment.

An approval is settled with ``settle_approval``: under the lock it runs a check that it receives
(this module knows nothing of signatures), spends the nonce and writes ``approval_accepted``, or
writes ``approval_rejected`` with the reason. A closed session writes neither: the reason is only
logged. The check sees the session as it is (``ApprovalContext``); settling does not apply the TTL,
so a due session is reported by the check and closed by its next use.

What hostile approval requests can write is capped: at most ``MAX_REJECTIONS_PER_PROPOSAL``
``approval_rejected`` events for each proposal (requests with no proposal in force share one count)
and ``MAX_REJECTIONS_PER_SESSION`` in all. ``extension_rejected`` events draw on the same session
budget and on the cap of the no-proposal key, so hostile extensions write at most
``MAX_REJECTIONS_PER_PROPOSAL`` events and cannot use up the budget that the rejections of a real
proposal need; ``recorded`` counts both kinds. A rejection past a cap is not written but counted;
the first one writes ``approval_rejections_suppressed`` with the counts, and the final count is
written in another ``approval_rejections_suppressed`` event (``final: true``) just before the
transition that closes the session. The caller sees every rejection: only its evidence is capped.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import TYPE_CHECKING, Annotated, Any, NoReturn, Protocol, TypeVar, cast

from pydantic import BaseModel, StringConstraints

from bladerunner.hunt.canonical import canonical
from bladerunner.hunt.clock import Clock, SystemClock
from bladerunner.hunt.corroborations import DECLARED_BY, PROPOSER, corroborations_sha256
from bladerunner.hunt.events.directed_text import scan, scan_joined
from bladerunner.hunt.events.normalizer import Limits, Normalized, normalize
from bladerunner.hunt.gate import (
    EngineBinding,
    EngineView,
    GatedDecision,
    Settlement,
    decision_fields,
    new_binding,
)
from bladerunner.hunt.lifecycle import TRANSITIONS, Event, State
from bladerunner.hunt.redaction import Redacted, redact

if TYPE_CHECKING:  # proposals imports this module
    from bladerunner.hunt.proposals import (
        ApprovalRequest,
        NonceConsumer,
        PolicyRef,
        ProposalDraft,
        ProposalRecord,
        TargetRef,
    )

logger = logging.getLogger(__name__)

T = TypeVar("T")
D = TypeVar("D", bound=GatedDecision)

# Source and types of the events the session writes about itself. Sensors cannot use them, and
# readers must check the source as well as the type.
_SESSION = "session"
_SESSION_TYPES = (
    "transition",
    "transition_rejected",
    "ttl_extended",
    "extension_rejected",
    "record_rejected",
    "checkpoint",
    "proposal_opened",
    "approval_accepted",
    "approval_rejected",
    "approval_rejections_suppressed",
    "policy_decision",
    "containment_verified",
    "containment_active",
    "cchia_assessment",
    "cchia_unavailable",
)
_CCHIA_TYPES = ("cchia_assessment", "cchia_unavailable")
# An abort or an expiry waits for nobody: it never runs the assessment, it records why not.
_NO_AFTER_PASS = {Event.ABORT: "aborted", Event.TTL_EXPIRED: "expired"}

# Source of the events that the session writes about its sensors: that one gave no data
# (``record_unavailable``) or went over a limit.
_SENSORS = "sensors"
_SENSOR_STATUS = "sensor_status"
_LIMIT_EXCEEDED = "limit_exceeded"
_RESERVED_TYPES = (*_SESSION_TYPES, _SENSOR_STATUS, _LIMIT_EXCEEDED)

_SHA256 = re.compile(r"[0-9a-f]{64}")
SESSION_ID = re.compile(r"hs-[0-9a-f]{16}")  # ``hs-`` and 16 hex digits; matched with fullmatch

# Sources and types. Only ASCII, so that none has characters that look like others.
_NAME = re.compile(r"[a-z][a-z0-9_.-]{0,62}")
_MAX_SOURCE = 32  # event.v1: source maxLength

# Longest text that the session accepts in those events, in characters.
_MAX_TEXT = 10_000

_MAX_LOGGED_ACTOR = 200

# The actor of what the engine reads without naming one.
_ENGINE = "policy_engine"

# Most requests to close recorded with the one that closes the session.
_MAX_ALSO_REQUESTED = 16

# Signals of an observation: event.v1 takes 64 at most, and the event stays within its size limit.
_MAX_SIGNALS = 64
_MAX_EVENT = Limits().event
_SIGNALS_OMITTED = "signals_omitted: signals"
_SENSOR_SIGNALS_OMITTED = "signals_omitted: sensor_signals"

# Directed-text signals that one sensor can store in a session. A window takes 1 024, and at the
# default rate an agent that fills every event reaches this in seconds: from then on its events only
# say, in ``limits_hit``, that signals were left out.
MAX_SENSOR_SIGNALS = 10_000
# Seconds between two ``limit_exceeded`` reports of one sensor, on the monotonic clock.
LIMIT_REPORT_INTERVAL = 60.0
# Why an observation was not stored. Fixed names: never the sensor's.
_RATE = "rate"
_SENSOR_BYTES = "sensor_bytes"
_SESSION_BYTES = "session_bytes"
_SOURCES = "sources"
_DROPS = (_RATE, _SENSOR_BYTES, _SESSION_BYTES, _SOURCES)
# Sources that one session tracks. An observation of another source is not stored: it is counted
# (``sources``) under ``OTHER_SOURCES``, a name that no source can have, and reported like the drops
# of a sensor. So a sensor that rotates its name cannot make the session write without end.
MAX_SOURCES = 64
OTHER_SOURCES = "~other"
# What an observation that the normalizer refused holds instead. Never its content.
_NOT_NORMALIZED = "normalization_failed: payload"
# What an observation holds when the directed-text filter failed on it: its signals are left out.
_ANALYZER_FAILED = "signals_omitted: analyzer_failed"

# Provisional: TASK-027 will measure what a hunt needs.
MAX_TTL = timedelta(hours=4)
MAX_EXTENSION = timedelta(hours=1)
# Extensions that a session takes, and how long it can live from created_at, on either clock.
# Past that, a new session with a revised scope.
MAX_EXTENSIONS = 4
MAX_LIFETIME = timedelta(hours=8)
# The longest a session stays in containing or verifying, whatever its policy says (ADR-010).
MAX_ACTION_DEADLINE_S = 3600
_ACTION_STATES = frozenset({State.CONTAINING, State.VERIFYING})

LABEL = r"[a-z0-9]([-a-z0-9]*[a-z0-9])?"

# Reasons that the session itself gives when it settles an approval.
NONCE_REUSED = "nonce_reused"
SESSION_CLOSED = "session_closed"

# ``approval_rejected`` events written per proposal and per session. Past either cap a rejection
# is only counted (``approval_rejections_suppressed``). ``extension_rejected`` is charged to the
# no-proposal key and to the session cap, like an approval with no proposal in force. There is no
# caller identity at this layer, so these caps are the limit on what hostile requests cost.
MAX_REJECTIONS_PER_PROPOSAL = 16
MAX_REJECTIONS_PER_SESSION = 256

# Events that only the bound policy engine can cause, each through its own method. ``apply``
# refuses them; ``open_proposal`` (PROPOSE) needs the binding as well.
GATED_EVENTS = frozenset(
    {
        Event.PROPOSE,
        Event.AUTHORIZE,
        Event.ACTION_FINISHED,
        Event.CONTAINMENT_HELD,
        Event.CONTAINMENT_FAILED,
        Event.CONTINUE_HUNT,
    }
)
_EXECUTE = "execute"
_REJECT = "reject"
_OUTCOMES = frozenset({_EXECUTE, "propose_only", _REJECT})
_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")  # what an actuator reports, matched with fullmatch
# Phases of the authorized decision, in order. ``held`` waits for the operator's choice: close
# with the containment in place (``engine_conclude``) or keep hunting (``engine_continue``).
_AUTHORIZED = "authorized"
_FINISHED = "finished"
_HELD = "held"


@dataclasses.dataclass
class _Active:
    """The decision that the session authorized, and how far its action got."""

    decision_id: str
    mac: str
    rung: int
    action: str
    target_uid: str
    phase: str
    entry: dict[str, object]  # its line in ``containment_active``


@dataclasses.dataclass(frozen=True)
class SensorLimits:
    """Limits of each sensor of a session, and of the session as a whole.

    ``rate`` events a second and ``burst`` at once per sensor; ``sensor_bytes`` stored per sensor
    and ``session_bytes`` for all of them. What is measured is the normalized event that is stored
    (its compact JSON form with ASCII escapes), before redaction.
    """

    rate: int = 50
    burst: int = 200
    sensor_bytes: int = 50_000_000
    session_bytes: int = 500_000_000

    def __post_init__(self) -> None:
        for field in dataclasses.fields(self):
            value = getattr(self, field.name)
            if type(value) is not int or value <= 0:  # bool is not one
                raise ValueError(f"{field.name} must be a positive integer")


@dataclasses.dataclass
class _SensorUse:
    """What one sensor has used of its limits, and what was dropped. Changed under the lock."""

    tokens: float
    refilled: float  # monotonic time of the last refill
    bytes: int = 0
    signals: int = 0
    degraded: bool = False
    reported: float | None = None  # monotonic time of the last limit_exceeded
    pending_since: float | None = None  # first drop not reported yet
    pending: dict[str, int] = dataclasses.field(default_factory=lambda: dict.fromkeys(_DROPS, 0))
    totals: dict[str, int] = dataclasses.field(
        default_factory=lambda: dict.fromkeys((*_DROPS, "signals"), 0)
    )


class Mode(str, Enum):
    OBSERVE = "observe"
    ENFORCE = "enforce"


class Trigger(str, Enum):
    OPERATOR = "operator"
    TRIPWIRE = "tripwire"


class Scope(BaseModel, frozen=True, revalidate_instances="always"):
    """The one Kubernetes object under investigation. Wildcards are not valid names."""

    cluster: Annotated[str, StringConstraints(pattern=rf"^{LABEL}$", max_length=63)] = "local"
    namespace: Annotated[str, StringConstraints(pattern=rf"^{LABEL}$", max_length=63)]
    kind: Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9]*$", max_length=63)]
    name: Annotated[str, StringConstraints(pattern=rf"^{LABEL}(\.{LABEL})*$", max_length=253)]


class SessionInfo(BaseModel, frozen=True):
    """What was decided when the session was opened. Extensions do not change it."""

    session_id: str
    scope: Scope
    mode: Mode
    trigger: Trigger
    opened_by: str
    created_at: datetime
    expires_at: datetime
    policy_version: str
    policy_sha256: str


class Recorder(Protocol):
    """Where the evidence of one session goes.

    The session logs only the type of an exception that a method raises, never its message,
    but an exception must still not carry payload text.
    """

    def fingerprint(self, text: str) -> str:
        """The keyed fingerprint of ``text``, with the key of ``redact``: ``secret:hmac-sha256:``
        and 16 hex digits. The normalizer gives it to every text it keeps."""

    def redact(self, payload: object) -> object:
        """Return what ``append`` takes as a payload. It can be slow, and several can run at once."""

    def append(
        self,
        source: str,
        type: str,
        payload: object,
        observed: Mapping[str, object] | None = None,
    ) -> str:
        """Store an event and return its citation. ``observed`` says where an observation was
        accepted; it is None for the events of the session."""

    def seal(self) -> str:
        """Accept no more events and return the SHA-256 of the manifest."""

    def chain_head(self) -> tuple[int, str]:
        """The number and SHA-256 of the last event stored. Event 0 is the session itself."""

    def verify_prefix(self, upto: int) -> str | None:
        """The SHA-256 of event ``upto`` if events 0..``upto`` are intact on disk, else None.

        None covers a missing, unreadable or altered event before ``upto``, and broken links. An
        altered event ``upto`` still gives a hash, a different one: callers MUST compare the
        result with the expected signed hash."""

    def read_event(self, seq: int) -> tuple[str, Mapping[str, object]]:
        """The SHA-256 of event ``seq`` and its content, read from the same bytes on disk.

        It checks nothing else. It raises ``OSError`` if the event cannot be read."""


class Assessor(Protocol):
    """Runs the CCHIA assessment of ``phase`` (``before`` or ``after``) and says what to record.

    It returns the type, ``cchia_assessment`` or ``cchia_unavailable``, and the payload of the
    session event. Whatever it raises or returns otherwise is recorded as ``cchia_unavailable``.
    It runs with the session's lock held, so it must end: it bounds its own time. ``before`` runs
    when the session opens and ``after`` on a normal close only: an abort or an expiry never waits
    for it, and records ``cchia_unavailable`` with ``reason`` ``aborted`` or ``expired``.
    """

    def __call__(
        self, phase: str, info: SessionInfo, recorder: Recorder
    ) -> tuple[str, Mapping[str, object]]: ...


@dataclasses.dataclass(frozen=True)
class Checkpoint:
    """A checkpoint as written: event ``seq``, whose file has hash ``sha256``.

    It cites the evidence shown before it, event ``upto_seq`` (always ``seq - 1``) with hash
    ``upto_head``. ``issued_wall`` has no fractions of a second.
    """

    seq: int
    sha256: str
    nonce: str
    upto_seq: int
    upto_head: str
    issued_wall: datetime
    issued_mono: float
    transitions: int
    proposal_id: str | None
    state: State


@dataclasses.dataclass(frozen=True)
class ApprovalContext:
    """What an approval check sees, taken under the session's lock.

    ``checkpoints`` lists every checkpoint written, as (seq, proposal_id), in order: it only says
    where they are, and the check reads their content from the evidence. ``pending_accepted`` has
    the ``accepted_seq`` of the observations that were accepted and are not stored yet. ``stored``
    is the number of the last event written. ``proposal_seq`` is the event ``proposal_opened`` of
    ``proposal``, whose verdicts an approval signs; the check reads it from the evidence.
    """

    info: SessionInfo
    state: State
    transitions: int
    proposal: ProposalRecord | None
    proposal_seq: int
    checkpoints: tuple[tuple[int, str | None], ...]
    pending_accepted: tuple[int, ...]
    stored: int
    expires_at: datetime
    deadline: float
    overdue: bool
    now_wall: datetime
    now_mono: float
    recorder: Recorder


# Returns why the approval is rejected, or None. It must not write anything.
ApprovalCheck = Callable[[ApprovalContext], "str | None"]


class ScopeNotHuntable(ValueError):
    """The namespace of the scope is not in the policy's allow-list. No evidence was created."""


class TransitionRejected(Exception):
    """The event is not allowed in the current state or mode."""


class ProposalNotStorable(TransitionRejected):
    """The proposal was not opened: the evidence would not store it exactly as it was made."""


class EngineAlreadyBound(RuntimeError):
    """A policy engine is already bound to the session: a session has one engine at most."""


class ExtensionRejected(Exception):
    """The TTL was not extended."""


class EvidenceError(Exception):
    """Evidence could not be written. The session, if there is one, is closed."""


class LimitExceeded(Exception):
    """The observation went over a limit of its sensor or of the session and was not stored.

    The session stays open, and the drop is counted and reported."""


# Receives the session, the resulting expiry, the actor and the signed request. Signing the
# resulting expiry, not the added time, means a signature cannot extend a session twice.
ExtensionVerifier = Callable[[SessionInfo, datetime, str, "ApprovalRequest"], bool]


def deny_extension(
    info: SessionInfo, expires_at: datetime, actor: str, approval: ApprovalRequest
) -> bool:
    return False


def _require_text(name: str, value: object) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be text and not blank")


def _require_timedelta(name: str, value: object) -> None:
    if type(value) is not timedelta:  # a subclass can change how it is compared
        raise ValueError(f"{name} must be a timedelta")


def _is_name(value: object) -> bool:
    # A subclass of str can say that it is not equal to a reserved name.
    return type(value) is str and _NAME.fullmatch(value) is not None


# Text for the log goes through ``redaction.redact``, whose key is random per process: its
# fingerprints cannot be matched with those in the evidence. What bounds its work is the
# ``_MAX_TEXT`` cap that ``_recordable`` applies before the text reaches it.
_LOG_PLACEHOLDER = "[unavailable]"


def _loggable(text: object) -> str:
    """Text for a log line: redacted, then cut. Never raises; a failure leaves a placeholder."""
    try:
        clean = redact(_recordable(text)).content
        return clean[:_MAX_LOGGED_ACTOR] if type(clean) is str else _LOG_PLACEHOLDER
    except Exception:  # noqa: BLE001 - the log path never fails, and never shows the input
        return _LOG_PLACEHOLDER


def _recordable(text: object) -> str:
    """Replace what could make the recorder discard a whole event of the session.

    It is not truncated: half a secret may no longer be recognized.
    """
    if not isinstance(text, str):
        return "[not text]"
    text = str.__str__(text)  # a subclass can change its length
    return text if len(text) <= _MAX_TEXT else "[too long]"


def _plain_json(value: object, name: str) -> Any:
    """``value`` as plain JSON values, checked by the canonical encoder, or ``ValueError``."""
    try:
        return json.loads(canonical(value))
    except ValueError as exc:
        raise ValueError(f"{name} must be plain JSON") from exc


def _proposal_extra(
    draft: ProposalDraft,
    corroborations: Sequence[Mapping[str, object]],
    skip_justification: str | None,
) -> dict[str, object]:
    """What ``proposal_opened`` adds to the draft. The justification must match its hash."""
    if skip_justification is None:
        if draft.justification_sha256 is not None:
            raise ValueError("a skip names a justification: give it with its hash")
    else:
        if type(skip_justification) is not str or len(skip_justification) > _MAX_TEXT:
            raise ValueError(f"skip_justification must be text of at most {_MAX_TEXT} characters")
        try:
            digest = hashlib.sha256(skip_justification.encode("utf-8")).hexdigest()
        except UnicodeEncodeError as exc:
            raise ValueError("skip_justification holds a lone surrogate") from exc
        if digest != draft.justification_sha256:
            raise ValueError("skip_justification does not match the draft's justification_sha256")
    if isinstance(corroborations, (str, bytes, Mapping)):
        raise TypeError("corroborations must be a sequence of mappings")
    # Until the detectors write their own verdicts (TASK-026), each one is the proposer's claim,
    # and the evidence says so whatever the caller wrote (ADR-012).
    declared = [{**dict(item), DECLARED_BY: PROPOSER} for item in corroborations]
    plain = _plain_json(declared, "corroborations")
    corroborations_sha256(plain)  # raises ValueError for anything that is not a list of verdicts
    return {"corroborations": plain, "skip_justification": skip_justification}


def _texts(value: object) -> Iterator[str]:
    """Every text of a normalized view, keys included, in the order they are written."""
    pending = [value]
    while pending:
        item = pending.pop()
        if type(item) is str:
            yield item
        elif type(item) is dict:
            for key, child in reversed(item.items()):
                pending += (child, key)
        elif type(item) is list:
            pending.extend(reversed(item))


def _lists(value: object) -> Iterator[list[object]]:
    """Every list of a normalized view, in the order they are written."""
    pending = [value]
    while pending:
        item = pending.pop()
        if type(item) is dict:
            pending.extend(reversed(item.values()))
        elif type(item) is list:
            yield item
            pending.extend(reversed(item))


def _size(value: object) -> int:
    """Bytes of the compact JSON form with ASCII escapes, as the normalizer counts them."""
    return len(json.dumps(value, separators=(",", ":")))


def _with_signals(normalized: Normalized) -> Normalized:
    """The normalized event with the signals that the directed-text filter finds in its texts.

    The filter reads the copy before redaction: each text, and then the texts of each list
    joined, as a command line reads (``argv``). Signals that would take the event over its size
    limit are left out, and a note says so.
    """
    found: list[dict[str, object]] = []
    fields = normalized.raw_view["fields"]
    for text in _texts(fields):
        if len(found) >= _MAX_SIGNALS:
            break
        signals = scan(text, max_signals=_MAX_SIGNALS - len(found))
        found += (signal.as_event_signal() for signal in signals)
    for items in _lists(fields):
        if len(found) >= _MAX_SIGNALS:
            break
        signals = scan_joined(items, max_signals=_MAX_SIGNALS - len(found))
        found += (signal.as_event_signal() for signal in signals)
    if not found:
        return normalized
    event = dict(normalized.event)
    room = _MAX_EVENT - _size(event) - _size(_SIGNALS_OMITTED) - 1
    kept: list[dict[str, object]] = []
    hit = normalized.limits_hit
    for signal in found:
        room -= _size(signal) + 1
        if room < 0:
            hit = (*hit, _SIGNALS_OMITTED)
            event["limits_hit"] = list(hit)
            break
        kept.append(signal)
    event["signals"] = kept
    return dataclasses.replace(normalized, event=event, limits_hit=hit)


class HuntSession:
    def __init__(
        self,
        scope: Scope,
        ttl: timedelta,
        *,
        opened_by: str,
        open_recorder: Callable[[SessionInfo], Recorder],
        policy: PolicyRef,
        trigger: Trigger = Trigger.OPERATOR,
        mode: Mode = Mode.OBSERVE,
        clock: Clock | None = None,
        verify_extension: ExtensionVerifier | None = None,
        extension_verifier_factory: Callable[[HuntSession], ExtensionVerifier] | None = None,
        max_ttl: timedelta = MAX_TTL,
        max_extension: timedelta = MAX_EXTENSION,
        on_normalized: Callable[[Normalized], None] | None = None,
        limits: SensorLimits | None = None,
        assessor: Assessor | None = None,
    ) -> None:
        """``max_ttl`` and ``max_extension`` can lower the limits of this module, not raise them.

        ``on_normalized`` receives each observation once it is normalized, before redaction and
        without the lock. It must not keep ``raw_view``, which has not been redacted. It sees
        the signals before the per-sensor cap is applied. It must return: an abort does not wait
        for it, but the seal does, since the close waits for every observation in progress, so a
        hook that hangs leaves the session closed and its evidence unsealed.

        ``policy`` is required in every mode: the session records its version and hash, takes
        at most its ``max_extensions`` (never more than ``MAX_EXTENSIONS``), and is not opened
        if the namespace of ``scope`` is not in its ``huntable`` allow-list
        (``ScopeNotHuntable``, raised before ``open_recorder`` is called). Its ``deadlines`` are
        read here, capped at ``MAX_ACTION_DEADLINE_S``: each entry into ``containing`` or
        ``verifying`` gets that long on both clocks, and the first poll past it aborts the session
        with ``unverified_action``.

        An extension is checked by ``verify_extension`` or, when the verifier needs the session
        (``ApprovalVerifier.extension_verifier``), by what ``extension_verifier_factory`` returns:
        it is called once, last, with the session fully built. Not both (``TypeError``); neither
        means that every extension is denied. If the factory raises or returns something that is
        not callable, the session is aborted (detail ``extension_verifier_factory``), so its
        evidence is closed and sealed, and the error propagates (``TypeError`` for a result that is
        not callable).
        """
        from bladerunner.hunt.proposals import PolicyRef  # proposals imports this module

        if verify_extension is not None and extension_verifier_factory is not None:
            raise TypeError("pass verify_extension or extension_verifier_factory, not both")

        if type(policy) is not PolicyRef:  # a subclass or a look-alike could change its fields
            raise TypeError("policy must be a PolicyRef")
        self._policy = policy
        self._max_extensions = min(policy.max_extensions, MAX_EXTENSIONS)
        # Read once: a policy changed after the opening changes nothing.
        self._action_limits = {
            state: min(policy.deadlines[f"{state.value}_s"], MAX_ACTION_DEADLINE_S)
            for state in _ACTION_STATES
        }
        # The action state the session is in, with both clocks when it entered it.
        self._action: tuple[State, datetime, float] | None = None
        limits = SensorLimits() if limits is None else limits
        if type(limits) is not SensorLimits:
            raise ValueError("limits must be SensorLimits")
        self._limits = limits
        self._uses: dict[str, _SensorUse] = {}
        self._sources = 0  # in ``_uses``, without ``OTHER_SOURCES``
        self._bytes = 0  # stored by all sensors
        _require_timedelta("ttl", ttl)
        _require_timedelta("max_ttl", max_ttl)
        _require_timedelta("max_extension", max_extension)
        self._clock = clock or SystemClock()
        self._verify_extension: ExtensionVerifier = (
            deny_extension if verify_extension is None else verify_extension
        )
        self._on_normalized = on_normalized
        self._max_extension = min(max_extension, MAX_EXTENSION)
        self._lock = threading.RLock()
        self._busy = False
        # The session is closed if either of these says so, and neither can be undone:
        # the table has no way out of CLOSED, and a request is never withdrawn.
        self._position = State.TRIGGERED  # where the recorded transitions lead
        # Requests to close: event, actor and detail. The first is the one that counts.
        self._closing: list[tuple[Event, str, str]] = []
        # Observations accepted and not yet stored: where they were accepted, and how many
        # transitions had been stored then.
        self._observing: dict[object, tuple[dict[str, object], int]] = {}
        self._stored = 0  # events, without session.json
        self._transitions = 0
        self._accepted = 0
        self._proposals = 0  # ids given, so that none is used twice
        self._proposal: ProposalRecord | None = None
        self._proposal_seq = 0  # the ``proposal_opened`` of the current proposal
        # The hash of the verdicts recorded with each proposal, as an approval signs it.
        self._verdicts_sha256: dict[str, str] = {}
        self._checkpoints: list[tuple[int, str | None]] = []  # where each one is, and its proposal
        # ``approval_rejected`` written, per proposal id (None: no proposal) and in all, and those
        # that were not written because of a cap.
        self._rejected: dict[str | None, int] = {}
        self._rejected_total = 0
        self._suppressed = 0
        self._writing = False  # still set after a write means that it was interrupted
        self._manifest_sha256: str | None = None
        # The policy engine: its binding, the decisions written (and the MAC of each one that
        # executes), those spent, the one in force, the containment applied and the ladder.
        self._binding: EngineBinding | None = None
        self._decisions = 0
        self._executable: dict[str, str] = {}
        self._spent_decisions: set[str] = set()
        self._active: _Active | None = None
        self._containment: list[dict[str, object]] = []
        self._highest_verified = 0
        self._failed_rung: int | None = None
        # What a proposal may cite: the observations stored, and the skip justifications written.
        self._citations: set[str] = set()
        self._justifications: set[str] = set()

        _require_text("opened_by", opened_by)
        created_at = self._clock.now()
        if ttl <= timedelta(0):
            raise ValueError("ttl must be positive")
        if ttl > min(max_ttl, MAX_TTL):
            raise ValueError("ttl is too long")
        try:
            self._expires_at = created_at + ttl
        except OverflowError as exc:
            raise ValueError("ttl ends after the last possible date") from exc
        self._deadline = self._clock.monotonic() + ttl.total_seconds()
        self._extensions = 0
        self._overdue = False

        self._info = SessionInfo(
            session_id=f"hs-{secrets.token_hex(8)}",
            scope=scope,
            mode=mode,
            trigger=trigger,
            opened_by=opened_by,
            created_at=created_at,
            expires_at=self._expires_at,
            policy_version=policy.version,
            policy_sha256=policy.sha256,
        )
        namespace = self._info.scope.namespace  # a validated label: safe to log
        if namespace not in policy.huntable:
            logger.warning(
                "namespace %r is not huntable under policy %s; the session was not opened",
                namespace,
                policy.version,
            )
            raise ScopeNotHuntable(f"namespace {namespace!r} is not in the policy's allow-list")
        if self._info.trigger is Trigger.TRIPWIRE and self._info.mode is not Mode.OBSERVE:
            raise ValueError("a session opened by a tripwire can only observe")
        try:
            self._recorder = open_recorder(self._info)
        except Exception as exc:
            raise EvidenceError("cannot open the evidence; the session was not created") from exc
        if self._recorder is None:
            raise EvidenceError("open_recorder returned no recorder; the session was not created")
        self._assessor = assessor
        self._assess("before")
        if extension_verifier_factory is not None:
            self._bind_extension_verifier(extension_verifier_factory)

    def _bind_extension_verifier(self, factory: Callable[[HuntSession], ExtensionVerifier]) -> None:
        """Ask ``factory`` for the extension verifier. If it fails, the session is aborted."""
        try:
            verifier = factory(self)
            if not callable(verifier):
                raise TypeError("extension_verifier_factory must return a callable")
        except BaseException:
            # An evidence failure here already closed the session and was logged: the factory's
            # error is the one to report.
            with suppress(EvidenceError):
                self.apply(Event.ABORT, actor="session", detail="extension_verifier_factory")
            raise
        self._verify_extension = verifier

    @property
    def info(self) -> SessionInfo:
        return self._info

    @property
    def policy(self) -> PolicyRef:
        """The policy the session was opened under."""
        return self._policy

    @property
    def clock(self) -> Clock:
        """The clock the session reads. A bound engine must read the same one."""
        return self._clock

    @property
    def state(self) -> State:
        """Current state. Reading it applies the TTL, so it may close the session.

        It takes the lock only if there is something to close, and never waits for an operation.
        """
        if self._busy or self._observing and self._closing:
            return self._current()  # what is in progress will do it
        if self._position is not State.CLOSED and (
            self._closing or self._writing or self._is_due()
        ):
            self._run(self._apply_ttl, EvidenceError)
        return self._current()

    @property
    def expires_at(self) -> datetime:
        return self._expires_at

    @property
    def current_proposal(self) -> ProposalRecord | None:
        """The proposal opened with ``open_proposal`` that has not been rejected, if any.

        A failed containment keeps it; a closed session has none.
        """
        return None if self.state is State.CLOSED else self._proposal

    @property
    def manifest_sha256(self) -> str | None:
        """Set once the evidence is sealed. Keep a copy outside the evidence directory.

        None means that there is no confirmed seal, and ``verify_evidence`` reports it. After an
        abort, the seal waits for the operations that were in progress.
        """
        return self._manifest_sha256

    def apply(self, event: Event, *, actor: str, detail: str = "") -> State:
        """Take a transition, or raise ``TransitionRejected``. An abort never waits for another call.

        Only a log handler that hangs can delay its return, with the session already closed.
        A signal handler should abort and return. If it raises during a write, the session
        closes but its evidence stays unsealed.
        """
        event = Event(event)
        if event is Event.ABORT and not (isinstance(actor, str) and actor.strip()):
            actor = "unknown"  # an abort is never refused for this
        _require_text("actor", actor)
        actor, detail = _recordable(actor), _recordable(detail)
        if event is Event.ABORT:
            return self._abort(actor, detail)
        with self._lock:
            reached = self._run(lambda: self._transition(event, actor, detail), TransitionRejected)
            if reached is not State.CLOSED and self._current() is State.CLOSED:
                raise TransitionRejected("the session was closed during the transition")
            return reached

    def open_proposal(
        self,
        draft: ProposalDraft,
        *,
        actor: str,
        binding: EngineBinding | None = None,
        corroborations: Sequence[Mapping[str, object]] = (),
        skip_justification: str | None = None,
    ) -> ProposalRecord:
        """Give the draft the next id, record it and take ``propose``. Only while observing, and
        only for the bound policy engine: without its ``binding`` it raises ``TransitionRejected``
        (``TypeError`` for something that is not a binding) and records why.

        ``proposal_opened`` holds the draft with its id, its ``corroborations`` (verdicts as plain
        JSON, each marked ``declared_by: "proposer"``; anything else raises ``ValueError``) and
        the ``skip_justification`` whose SHA-256 the draft names; the session checks that hash and
        then counts the justification as stored. Ids are ``pr-1``, ``pr-2``, ... and are never
        reused in a session, not even after a reject.
        """
        from bladerunner.hunt.proposals import ProposalDraft, ProposalRecord

        if type(draft) is not ProposalDraft:
            raise TypeError("draft must be a ProposalDraft")
        _require_text("actor", actor)
        actor = _recordable(actor)
        fields = {name: getattr(draft, name) for name in ProposalDraft.model_fields}
        extra = _proposal_extra(draft, corroborations, skip_justification)
        with self._lock:
            record = self._run(
                lambda: self._open_proposal(binding, ProposalRecord, fields, extra, actor),
                TransitionRejected,
            )
            if self._current() is State.CLOSED:
                raise TransitionRejected("the session was closed while the proposal was opened")
            return record

    # --- The policy engine, bound to the session ---

    def bind_engine(self) -> EngineBinding:
        """Bind the one policy engine of this session and return its binding, which holds a fresh
        random HMAC key. A second call raises ``EngineAlreadyBound``."""
        with self._lock:
            if self._binding is not None:
                raise EngineAlreadyBound("a policy engine is already bound to this session")
            self._binding = new_binding(secrets.token_bytes(32), self._info.session_id)
            return self._binding

    def engine_view(self, binding: EngineBinding) -> EngineView:
        """The session as the engine sees it, under the lock, once the TTL and the deadlines are
        applied. It writes nothing unless the binding is refused."""
        with self._lock:
            return self._run(lambda: self._engine_view(binding), TransitionRejected)

    def engine_reject_draft(
        self,
        binding: EngineBinding,
        *,
        actor: str,
        reason: str,
        proposal: Mapping[str, object] | None,
    ) -> None:
        """Record that the engine rejected a proposal before opening it: ``policy_decision`` with
        outcome ``reject``, the ``reason`` (an identifier) and the proposal as plain JSON."""
        _require_text("actor", actor)
        actor = _recordable(actor)
        if type(reason) is not str or not _CODE.fullmatch(reason):
            raise ValueError("reason must be an identifier")
        plain = None if proposal is None else _plain_json(dict(proposal), "proposal")
        payload = {
            "actor": actor,
            "stage": "propose",
            "outcome": _REJECT,
            "reasons": [reason],
            "proposal": plain,
        }
        with self._lock:
            self._run(lambda: self._engine_record(binding, actor, payload), TransitionRejected)
            if self._current() is State.CLOSED:
                raise TransitionRejected("the session was closed during the rejection")

    def engine_decide(
        self,
        binding: EngineBinding,
        decide: Callable[[EngineView], D],
        *,
        actor: str,
        notes: Sequence[Mapping[str, object]] = (),
    ) -> D:
        """Make a decision on the current proposal and record it, in one step under the lock.

        ``decide`` receives the view (TTL and deadlines applied) and returns the decision, MAC'd
        with the binding. The session checks the MAC, the id (the view's ``next_decision_id``),
        the transitions, the proposal and the policy hash, then writes ``policy_decision`` with
        the decision (never its MAC) and ``notes`` as plain JSON. A ``reject`` takes ``reject``.
        An ``execute`` decision is refused unless the session is in ``enforce``.
        Only in ``proposal``; anything else raises ``TransitionRejected`` and records why.
        """
        _require_text("actor", actor)
        actor = _recordable(actor)
        plain = _plain_json([dict(note) for note in notes], "notes")
        with self._lock:
            decision = self._run(
                lambda: self._engine_decide(binding, decide, actor, plain), TransitionRejected
            )
            if self._current() is State.CLOSED:
                raise TransitionRejected("the session was closed during the decision")
            return decision

    def engine_authorize(
        self,
        binding: EngineBinding,
        decision: GatedDecision,
        *,
        actor: str,
        gate: ApprovalCheck,
        settlements: Sequence[Settlement] = (),
    ) -> State:
        """Authorize ``decision``, in one step under the lock (M3).

        It checks the binding, the state and mode, and the decision: its MAC, that it was
        recorded with outcome ``execute`` and never used, that no transition happened since,
        that it is for the current proposal and policy, and that it has approvals exactly when
        it needs a signature. Then ``gate`` (the engine's checks of time) runs with the session
        as it is, each approval is settled as ``settle_approval`` does (nonce spent,
        ``approval_accepted`` written), and ``authorize`` is taken with the decision id, the seq
        of each ``approval_accepted`` and the transition count. Any failure raises
        ``TransitionRejected`` with nothing authorized, and the decision is spent once its MAC
        checks out.
        """
        _require_text("actor", actor)
        actor = _recordable(actor)
        settled = tuple(settlements)
        if any(type(settlement) is not Settlement for settlement in settled):
            raise TypeError("settlements must be Settlement")
        if not callable(gate):
            raise TypeError("gate must be callable")
        with self._lock:
            reached = self._run(
                lambda: self._engine_authorize(binding, decision, actor, gate, settled),
                TransitionRejected,
            )
            if self._current() is State.CLOSED:
                raise TransitionRejected("the session was closed during the authorization")
            return reached

    def engine_finish(
        self, binding: EngineBinding, decision: GatedDecision, *, actor: str, ok: bool, detail: str
    ) -> State:
        """Take ``action_finished`` for the authorized decision, with what the actuator reported:
        ``ok`` and ``detail`` (an identifier code)."""
        _require_text("actor", actor)
        actor = _recordable(actor)
        if type(ok) is not bool:
            raise TypeError("ok must be a bool")
        if type(detail) is not str or not _CODE.fullmatch(detail):
            raise ValueError("detail must be an identifier code")
        return self._engine_step(lambda: self._engine_finish(binding, decision, actor, ok, detail))

    def engine_verified(
        self, binding: EngineBinding, decision: GatedDecision, *, actor: str, held: bool
    ) -> State:
        """Write ``containment_verified`` for the action of ``decision``, which finished. A
        containment that held stays in ``verifying`` until ``engine_conclude`` or
        ``engine_continue``; one that failed takes ``containment_failed`` back to ``proposal``."""
        _require_text("actor", actor)
        actor = _recordable(actor)
        if type(held) is not bool:
            raise TypeError("held must be a bool")
        return self._engine_step(lambda: self._engine_verified(binding, decision, actor, held))

    def engine_conclude(
        self, binding: EngineBinding, decision: GatedDecision, *, actor: str
    ) -> State:
        """Close with the containment in place: ``containment_held``, after it was verified."""
        _require_text("actor", actor)
        actor = _recordable(actor)
        return self._engine_step(
            lambda: self._engine_after_held(binding, decision, actor, Event.CONTAINMENT_HELD)
        )

    def engine_continue(
        self, binding: EngineBinding, decision: GatedDecision, *, actor: str
    ) -> State:
        """Keep hunting: ``continue_hunt``, after the containment was verified. Enforce only."""
        _require_text("actor", actor)
        actor = _recordable(actor)
        return self._engine_step(
            lambda: self._engine_after_held(binding, decision, actor, Event.CONTINUE_HUNT)
        )

    def _engine_step(self, step: Callable[[], State]) -> State:
        with self._lock:
            reached = self._run(step, TransitionRejected)
            if reached is not State.CLOSED and self._current() is State.CLOSED:
                raise TransitionRejected("the session was closed during the step")
            return reached

    def checkpoint(self, *, actor: str, proposal_id: str | None = None) -> Checkpoint:
        """Record what has been shown so far, for a human to sign. Any open state.

        With ``proposal_id`` it names the current proposal, and is only taken in ``proposal``.
        """
        _require_text("actor", actor)
        actor = _recordable(actor)
        with self._lock:
            checkpoint = self._run(lambda: self._checkpoint(actor, proposal_id), TransitionRejected)
            if self._current() is State.CLOSED:
                raise TransitionRejected("the session was closed during the checkpoint")
            return checkpoint

    def approval_request(
        self,
        proposal_id: str | None,
        checkpoint: Checkpoint,
        *,
        action: str,
        rung: int,
        target: TargetRef,
        valid_for: timedelta,
        session_expires_at: datetime | None = None,
        skip_from_rung: int | None = None,
        justification_sha256: str | None = None,
    ) -> bytes:
        """The canonical bytes an operator signs to approve ``action`` on ``checkpoint``.

        The session, the evidence, the nonce and the issue time come from the checkpoint; the
        approval is valid for ``valid_for`` after it. For ``extend_ttl`` pass the new expiry as
        ``session_expires_at``. For a proposal, ``corroborations_sha256`` is the hash of the verdicts
        recorded in its ``proposal_opened`` (ADR-012); an extension has none. Nothing else is
        validated beyond the encoding: the verifier refuses a payload that does not fit its rules.
        """
        if proposal_id != checkpoint.proposal_id:
            raise ValueError("proposal_id must be the one the checkpoint names")
        verdicts = None if proposal_id is None else self._verdicts_sha256.get(proposal_id)
        if proposal_id is not None and verdicts is None:
            raise ValueError("proposal_id was not opened by this session")

        def stamp(moment: datetime) -> str:
            return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        issued = checkpoint.issued_wall
        payload: dict[str, object] = {
            "v": 2,
            "session_id": self._info.session_id,
            "proposal_id": proposal_id,
            "action": action,
            "rung": rung,
            "target": dict(target),
            "evidence": {"seq": checkpoint.seq, "sha256": checkpoint.sha256},
            "skip_from_rung": skip_from_rung,
            "justification_sha256": justification_sha256,
            "corroborations_sha256": verdicts,
            "nonce": checkpoint.nonce,
            "issued_at": stamp(issued),
            "expires_at": stamp(issued + valid_for),
            "session_expires_at": None if session_expires_at is None else stamp(session_expires_at),
        }
        return canonical(payload)

    def record(self, source: str, type: str, payload: Mapping[str, object]) -> str:
        """Store an observation and return its citation.

        Readers must tell the events of the session by their source, not only by their type. The
        payload is read once, after it is accepted, and only its normalized copy is stored: it must
        not change during the call. It raises ``LimitExceeded`` if the observation goes over a
        limit of ``source`` or of the session (``SensorLimits``): it is then counted, not stored.
        """
        if (
            not _is_name(source)
            or len(source) > _MAX_SOURCE
            or source.startswith((_SESSION, _SENSORS))
        ):
            raise ValueError(
                f"source must match {_NAME.pattern}, have at most {_MAX_SOURCE} characters"
                " and not be a reserved one"
            )
        if not _is_name(type) or type in _RESERVED_TYPES:
            raise ValueError(f"type must match {_NAME.pattern} and not be one of the session's")
        return self._observe(source, type, payload)

    def limit_counts(self, source: str) -> dict[str, int]:
        """Observations of ``source`` dropped by each limit, and the signals left out of its events."""
        with self._lock:
            use = self._uses.get(source)
            return dict(use.totals) if use else dict.fromkeys((*_DROPS, "signals"), 0)

    def record_unavailable(self, sensor: str, reason: str) -> str:
        """Record that a sensor gave no data, which is never the same as no activity.

        Any name is accepted, so that this is never lost.
        """
        payload = {
            "sensor": _recordable(sensor),
            "status": "UNAVAILABLE",
            "reason": _recordable(reason),
        }
        return self._observe(_SENSORS, _SENSOR_STATUS, payload)

    def extend_ttl(self, extra: timedelta, *, actor: str, approval: ApprovalRequest) -> None:
        """Extend the TTL by ``extra`` if ``approval`` signs the resulting expiry.

        The limits come first, under the lock: an extension over the cap of the policy
        (``max_extensions``, at most ``MAX_EXTENSIONS``), or one that would make the
        session live more than ``MAX_LIFETIME`` from ``created_at``, is rejected without asking
        the verifier, so no signature is checked and no nonce is spent.

        The approval is checked like an action's, on a checkpoint without proposal and with the
        session's scope as its target. If the object in scope was recreated or is gone, the
        extension is rejected (``target_recreated``): open a new session with a revised scope.
        """
        _require_text("actor", actor)
        recorded = _recordable(actor)  # the verifier needs the real one
        current, proposed = self._run(
            lambda: self._propose_extension(extra, recorded), ExtensionRejected
        )
        # Outside the lock: a slow or hung verifier must never block an abort.
        try:
            accepted = self._verify_extension(self._info, proposed, actor, approval)
        except Exception as exc:  # noqa: BLE001 - whatever it is, the extension is rejected
            # Only its type: the message or the traceback could hold the signature.
            name = type(exc).__name__
            logger.error("%s: the extension verifier failed: %s", self._info.session_id, name)
            accepted = False
        with self._lock:
            self._run(
                lambda: self._extend(current, proposed, recorded, accepted is True),
                ExtensionRejected,
            )
            if self._current() is State.CLOSED:
                raise ExtensionRejected("the session was closed during the extension")

    def inspect_approval(self, check: ApprovalCheck) -> str | None:
        """Run ``check`` under the lock and return its reason. It writes and spends nothing.

        Advisory: it does not go through ``_run``, so it can see the state between two steps of an
        operation that a signal handler interrupted. Only ``settle_approval`` decides.
        """
        with self._lock:
            return check(self._approval_context())

    def settle_approval(
        self,
        check: ApprovalCheck,
        *,
        nonce: str,
        nonces: NonceConsumer,
        summary: Mapping[str, object],
    ) -> bool:
        """Accept an approval, or record why not. True only if it was accepted and written.

        Under the lock: run ``check``; if it passes, spend the nonce and write ``approval_accepted``
        with the current head; otherwise write ``approval_rejected`` with the reason. A nonce
        that was spent already, or a nonce store that fails, is ``nonce_reused``. If the write fails
        after the nonce was spent, the nonce stays spent and ``EvidenceError`` is raised. A closed
        session writes nothing and returns False: the reason is only logged. Inside another
        operation it raises ``TransitionRejected``. ``summary`` must hold no signature, only hashes.
        """
        with self._lock:
            return self._run(
                lambda: self._settle(check, nonce, nonces, dict(summary)), TransitionRejected
            )

    def _approval_context(self) -> ApprovalContext:
        return ApprovalContext(
            info=self._info,
            state=self._current(),
            transitions=self._transitions,
            proposal=self._proposal,
            proposal_seq=self._proposal_seq,
            checkpoints=tuple(self._checkpoints),
            pending_accepted=tuple(
                cast(int, accepted["accepted_seq"]) for accepted, _ in self._observing.values()
            ),
            stored=self._stored,
            expires_at=self._expires_at,
            deadline=self._deadline,
            overdue=self._overdue,
            now_wall=self._clock.now(),
            now_mono=self._clock.monotonic(),
            recorder=self._recorder,
        )

    def _abort(self, actor: str, detail: str) -> State:
        request = (Event.ABORT, actor, detail)
        if self._position is not State.CLOSED:
            self._closing.append(request)  # closed from here on
        if not self._closing or self._closing[0] is not request:
            # Already closed, or closing: the close records it if it is not written yet.
            shown = _loggable(actor)
            logger.warning("%s: aborted by %r once closed or closing", self._info.session_id, shown)
            return State.CLOSED
        # Whatever is in progress sees the request when it ends and records it. In this order: an
        # observation stops being one only during an operation.
        if self._observing or self._busy:
            shown = _loggable(actor)
            logger.warning("%s: aborted by %r mid-operation", self._info.session_id, shown)
        else:
            self._run(lambda: None, TransitionRejected)
        return State.CLOSED

    def _observe(self, source: str, type: str, payload: Mapping[str, object]) -> str:
        """Store an observation. Its data is hostile, so it is normalized and redacted without the
        lock."""
        ticket = object()
        try:
            self._run(lambda: self._accept(ticket, source), EvidenceError)
            event = self._normalize(source, type, payload)
            if source != _SENSORS:  # what the session writes about its sensors has no limits
                event = self._run(lambda: self._charge(ticket, source, event), EvidenceError)
            redacted = self._recorder.redact(event)
            return self._run(lambda: self._store(ticket, source, type, redacted), EvidenceError)
        finally:
            if ticket in self._observing:
                with suppress(EvidenceError):  # already logged; do not hide the first error
                    self._run(lambda: self._abandon(ticket, source, type), EvidenceError)

    def _normalize(self, source: str, type: str, payload: object) -> dict[str, object]:
        """The event to store, made without the lock. Nothing raised here loses the observation."""
        session_id = self._info.session_id
        try:
            normalized = normalize(source, type, payload, fingerprint=self._recorder.fingerprint)
        except Exception as exc:  # noqa: BLE001 - stored as a note, never as its content
            logger.error(
                "%s: an observation was not normalized: %s", session_id, exc.__class__.__name__
            )
            return {
                "v": 1,
                "source": source,
                "type": type,
                "fields": {},
                "signals": [],
                "limits_hit": [_NOT_NORMALIZED],
            }
        try:
            normalized = _with_signals(normalized)
        except Exception as exc:  # noqa: BLE001 - the analyzer is optional: the event is kept
            logger.error("%s: the analyzer failed: %s", session_id, exc.__class__.__name__)
            # The notes reserve of the normalizer leaves room for this one (MIN_EVENT).
            hit = (*normalized.limits_hit, _ANALYZER_FAILED)
            event = {**normalized.event, "signals": [], "limits_hit": list(hit)}
            normalized = dataclasses.replace(normalized, event=event, limits_hit=hit)
        if self._on_normalized is not None:
            # A copy: what the hook does with it never changes what is stored.
            view = dataclasses.replace(normalized, event=copy.deepcopy(normalized.event))
            try:
                self._on_normalized(view)
            except Exception as exc:  # noqa: BLE001 - only its type: the message can hold the text
                logger.error("%s: on_normalized failed: %s", session_id, exc.__class__.__name__)
        return normalized.event

    # --- One operation at a time ---

    def _run(self, operation: Callable[[], T], rejection: type[Exception]) -> T:
        """Run one operation. A call that arrives in the middle of another is rejected."""
        with self._lock:
            if self._busy:
                logger.warning("%s: rejected a nested operation", self._info.session_id)
                raise rejection("another operation is in progress")
            # ``_busy`` is cleared twice, so that a Ctrl-C during one cleanup leaves the other.
            try:
                try:
                    self._busy = True
                    self._close_if_interrupted()
                    result = operation()
                finally:
                    self._busy = False
                self._finish()
                return result
            except BaseException:
                with suppress(EvidenceError):  # already logged; do not hide the first error
                    self._finish()
                raise

    def _finish(self) -> None:
        """End the operation and record a request to close, unless an observation is pending."""
        self._busy = False  # first, so that a later abort is recorded by its own call
        self._close_if_interrupted()
        if self._closing and not self._observing:
            self._busy = True
            if self._position is not State.CLOSED:
                self._advance(*self._closing[0], request=self._closing[0])
            self._busy = False

    def _close_if_interrupted(self) -> None:
        """A second signal can stop ``_write`` before it closes the session itself."""
        if self._writing:
            self._position = State.CLOSED

    def _current(self) -> State:
        return State.CLOSED if self._closing else self._position

    # --- Everything below runs inside _run ---

    def _transition(self, event: Event, actor: str, detail: str) -> State:
        self._apply_ttl()
        if event in GATED_EVENTS:
            reason = f"{event.value} only goes through the policy engine"
            self._record_rejection("transition_rejected", reason, actor, detail)
            raise TransitionRejected(reason)
        state = self._current()
        transition = TRANSITIONS.get((state, event))
        if (
            transition is None
            or event is Event.TTL_EXPIRED  # only the clock emits it
            or (transition.enforce_only and self._info.mode is not Mode.ENFORCE)
        ):
            reason = f"{event.value} is not allowed in {state.value}"
            self._record_rejection("transition_rejected", reason, actor, detail)
            raise TransitionRejected(reason)
        self._advance(event, actor, detail)
        self._apply_ttl()
        # A close that waits for an observation has already happened for the caller.
        waiting = self._closing and self._closing[0][0] in (event, Event.TTL_EXPIRED)
        return State.CLOSED if waiting else self._position

    def _open_proposal(
        self,
        binding: object,
        record: type[ProposalRecord],
        fields: dict[str, object],
        extra: dict[str, object],
        actor: str,
    ) -> ProposalRecord:
        self._apply_ttl()
        self._check_binding(binding, actor, "propose")
        state = self._current()
        if state is not State.OBSERVING:
            reason = f"a proposal cannot be opened in {state.value}"
            self._record_rejection("transition_rejected", reason, actor)
            raise TransitionRejected(reason)
        self._proposals += 1
        proposal = record.model_validate({"proposal_id": f"pr-{self._proposals}", **fields})
        # The proposal first: both events are written before the state changes.
        opened = {"actor": actor, **proposal.model_dump(mode="json"), **extra}
        redacted = self._storable(opened, actor)
        self._write(_SESSION, "proposal_opened", redacted)
        self._proposal_seq = self._stored
        self._verdicts_sha256[proposal.proposal_id] = corroborations_sha256(extra["corroborations"])
        if proposal.justification_sha256 is not None:
            self._justifications.add(proposal.justification_sha256)
        self._advance(Event.PROPOSE, actor, proposal.proposal_id)
        self._proposal = proposal
        self._failed_rung = None  # already cleared when the last proposal ended: never inherited
        return proposal

    def _storable(self, opened: dict[str, object], actor: str) -> object:
        """``opened`` redacted once, as ``append`` will store it, or ``ProposalNotStorable``.

        A proposal is opened only if the evidence holds it exactly as it was made: not refused by
        redaction (it would be stored as ``unserializable``), within the size of an event, and
        unchanged by redaction, so a skip justification stored still hashes to the signed hash.
        """
        redacted = self._recorder.redact(opened)
        refused = isinstance(redacted, Redacted) and redacted.refused
        content = redacted.content if isinstance(redacted, Redacted) else redacted
        reason = None
        if refused:
            reason = "redaction refused the proposal"
        elif _size(content) > _MAX_EVENT:
            reason = "the proposal is too large to store"
        elif content != opened:
            reason = "redaction changed the proposal"
        if reason is not None:
            self._record_rejection("transition_rejected", reason, actor, "propose")
            raise ProposalNotStorable(reason)
        return redacted

    # --- The policy engine's steps; inside _run ---

    def _check_binding(self, binding: object, actor: str, step: str) -> None:
        """Refuse a step of the engine without this session's binding, and record why."""
        if binding is not None and not isinstance(binding, EngineBinding):
            self._record_rejection("transition_rejected", "not an engine binding", actor, step)
            raise TypeError("binding must be an EngineBinding")
        if binding is None or binding is not self._binding:
            self._refuse(f"{step} only goes through the bound policy engine", actor, step)

    def _refuse(self, reason: str, actor: str, step: str) -> NoReturn:
        self._record_rejection("transition_rejected", reason, actor, step)
        raise TransitionRejected(reason)

    def _check_transition(self, event: Event, actor: str) -> None:
        state = self._current()
        transition = TRANSITIONS.get((state, event))
        if transition is None or (transition.enforce_only and self._info.mode is not Mode.ENFORCE):
            self._refuse(f"{event.value} is not allowed in {state.value}", actor, event.value)

    def _engine_view(self, binding: object) -> EngineView:
        self._apply_ttl()
        self._check_binding(binding, _ENGINE, "view")
        return self._view()

    def _view(self) -> EngineView:
        return EngineView(
            session_id=self._info.session_id,
            state=self._current(),
            mode=self._info.mode,
            scope=self._info.scope,
            expires_wall=self._expires_at,
            expires_mono=self._deadline,
            proposal=self._proposal,
            next_decision_id=f"dc-{self._decisions + 1}",
            transitions=self._transitions,
            evidence_ids=frozenset(self._citations),
            justifications=frozenset(self._justifications),
            highest_verified=self._highest_verified,
            failed_rung=self._failed_rung,
            now_wall=self._clock.now(),
            now_mono=self._clock.monotonic(),
        )

    def _engine_record(self, binding: object, actor: str, payload: dict[str, object]) -> None:
        self._apply_ttl()
        self._check_binding(binding, actor, "decide")
        if self._current() is State.CLOSED:
            self._refuse("the session is closed", actor, "decide")
        self._write(_SESSION, "policy_decision", payload)

    def _verified_fields(self, decision: object, actor: str, step: str) -> dict[str, object]:
        """The decision's fields, once its MAC under this session's key checks out."""
        try:
            fields = decision_fields(cast(GatedDecision, decision))
            data = canonical(fields)
            mac = cast(GatedDecision, decision).mac
        except (AttributeError, TypeError, ValueError):
            self._refuse("the decision is malformed", actor, step)
        assert self._binding is not None  # nosec B101 - _check_binding ran first
        expected = self._binding.mac(data)
        if type(mac) is not str or not mac.isascii() or not hmac.compare_digest(mac, expected):
            self._refuse("the decision's MAC does not match", actor, step)
        return fields

    def _checked_decision(self, decision: object, actor: str, step: str) -> dict[str, object]:
        """A decision of this session's engine, for its current proposal, policy and history."""
        fields = self._verified_fields(decision, actor, step)
        if fields["outcome"] not in _OUTCOMES:
            self._refuse("the decision has no known outcome", actor, step)
        if fields["policy_sha256"] != self._policy.sha256:
            self._refuse("the decision is for another policy", actor, step)
        if fields["transitions"] != self._transitions:
            self._refuse("the session moved since the decision", actor, step)
        if self._proposal is None or fields["proposal_id"] != self._proposal.proposal_id:
            self._refuse("the decision is not for the current proposal", actor, step)
        return fields

    def _engine_decide(
        self,
        binding: object,
        decide: Callable[[EngineView], D],
        actor: str,
        notes: object,
    ) -> D:
        self._apply_ttl()
        self._check_binding(binding, actor, "decide")
        state = self._current()
        if state is not State.PROPOSAL:
            self._refuse(f"a decision is made in proposal, not in {state.value}", actor, "decide")
        decision = decide(self._view())
        fields = self._checked_decision(decision, actor, "decide")
        decision_id = cast(str, fields["decision_id"])
        if decision_id != f"dc-{self._decisions + 1}":
            self._refuse("the decision does not have the next id", actor, "decide")
        if fields["outcome"] == _EXECUTE and self._info.mode is not Mode.ENFORCE:
            # A second line: ``evaluate`` never decides to execute in observe either.
            self._refuse("an execute decision needs enforce mode", actor, "decide")
        payload = {"actor": actor, "decision": fields, "approvals": notes}
        self._write(_SESSION, "policy_decision", payload)
        self._decisions += 1
        if fields["outcome"] == _EXECUTE:
            self._executable[decision_id] = cast(str, decision.mac)
        elif fields["outcome"] == _REJECT:
            self._advance(Event.REJECT, actor, decision_id, extra={"decision_id": decision_id})
            self._apply_ttl()
        return decision

    def _engine_authorize(
        self,
        binding: object,
        decision: GatedDecision,
        actor: str,
        gate: ApprovalCheck,
        settlements: tuple[Settlement, ...],
    ) -> State:
        self._apply_ttl()
        self._check_binding(binding, actor, "authorize")
        self._check_transition(Event.AUTHORIZE, actor)
        fields = self._checked_decision(decision, actor, "authorize")
        decision_id = cast(str, fields["decision_id"])
        if fields["outcome"] != _EXECUTE or self._executable.get(decision_id) != decision.mac:
            self._refuse("the decision was not recorded to execute", actor, "authorize")
        if decision_id in self._spent_decisions:
            self._refuse("the decision was used already", actor, "authorize")
        self._spent_decisions.add(decision_id)
        if fields["requires_signature"] is not bool(settlements):
            self._refuse("a signed decision needs its approvals, and only it", actor, "authorize")
        reason = gate(self._approval_context())
        if reason is not None:
            shown = _recordable(reason) if type(reason) is str else "[not text]"
            self._refuse(f"the engine refused: {shown}", actor, "authorize")
        accepted: list[int] = []
        for settlement in settlements:
            summary = dict(settlement.summary)
            if not self._settle(settlement.check, settlement.nonce, settlement.nonces, summary):
                self._refuse("an approval was not accepted", actor, "authorize")
            accepted.append(self._stored)
        proposal = cast("ProposalRecord", self._proposal)
        extra = {
            "decision_id": decision_id,
            "decision_transitions": fields["transitions"],
            "approval_seqs": accepted,
        }
        self._advance(Event.AUTHORIZE, actor, decision_id, extra=extra)
        self._apply_ttl()
        reached = self._reached(Event.AUTHORIZE)
        entry: dict[str, object] = {
            "decision_id": decision_id,
            "rung": proposal.rung,
            "action": proposal.action,
            "target_uid": proposal.target.uid,
            "status": "authorized",
        }
        self._containment.append(entry)
        self._active = _Active(
            decision_id, cast(str, decision.mac), proposal.rung, proposal.action,
            proposal.target.uid, _AUTHORIZED, entry,
        )  # fmt: skip
        return reached

    def _checked_active(self, decision: object, phase: str, actor: str, step: str) -> _Active:
        """The authorized decision, presented again, at the step it has reached."""
        fields = self._verified_fields(decision, actor, step)
        active = self._active
        if active is None or fields["decision_id"] != active.decision_id:
            self._refuse("the decision is not the one in force", actor, step)
        if active.phase != phase:
            self._refuse(f"{step} is not the next step of {active.decision_id}", actor, step)
        return active

    def _engine_finish(
        self, binding: object, decision: GatedDecision, actor: str, ok: bool, detail: str
    ) -> State:
        self._apply_ttl()
        self._check_binding(binding, actor, "action_finished")
        self._check_transition(Event.ACTION_FINISHED, actor)
        active = self._checked_active(decision, _AUTHORIZED, actor, "action_finished")
        extra = {"decision_id": active.decision_id, "ok": ok, "result": detail}
        self._advance(Event.ACTION_FINISHED, actor, active.decision_id, extra=extra)
        self._apply_ttl()
        active.phase = _FINISHED
        active.entry["status"] = "applied" if ok else "apply_failed"
        return self._reached(Event.ACTION_FINISHED)

    def _engine_verified(
        self, binding: object, decision: GatedDecision, actor: str, held: bool
    ) -> State:
        self._apply_ttl()
        self._check_binding(binding, actor, "containment_verified")
        self._check_transition(Event.CONTAINMENT_FAILED, actor)  # only from verifying
        active = self._checked_active(decision, _FINISHED, actor, "containment_verified")
        verified = {
            "actor": actor,
            "decision_id": active.decision_id,
            "rung": active.rung,
            "action": active.action,
            "target_uid": active.target_uid,
            "held": held,
        }
        self._write(_SESSION, "containment_verified", verified)
        if held:
            active.phase = _HELD
            active.entry["status"] = "verified"
            self._highest_verified = max(self._highest_verified, active.rung)
            if self._failed_rung is not None and self._failed_rung <= self._highest_verified:
                self._failed_rung = None
            return self._position
        active.entry["status"] = "failed"
        if active.rung > self._highest_verified:
            self._failed_rung = active.rung
        self._active = None
        extra = {"decision_id": active.decision_id}
        self._advance(Event.CONTAINMENT_FAILED, actor, active.decision_id, extra=extra)
        self._apply_ttl()
        return self._reached(Event.CONTAINMENT_FAILED)

    def _engine_after_held(
        self, binding: object, decision: GatedDecision, actor: str, event: Event
    ) -> State:
        self._apply_ttl()
        self._check_binding(binding, actor, event.value)
        self._check_transition(event, actor)
        active = self._checked_active(decision, _HELD, actor, event.value)
        self._active = None
        self._advance(event, actor, active.decision_id, extra={"decision_id": active.decision_id})
        self._apply_ttl()
        return self._reached(event)

    def _reached(self, event: Event) -> State:
        """Where a step led, as ``_transition`` reports it: a close that waits for an
        observation has already happened for the caller; a close requested meanwhile has not."""
        waiting = self._closing and self._closing[0][0] in (event, Event.TTL_EXPIRED)
        return State.CLOSED if waiting else self._position

    def _checkpoint(self, actor: str, proposal_id: object) -> Checkpoint:
        self._apply_ttl()
        state = self._current()
        reason = None
        if state is State.CLOSED:
            reason = "the session is closed"
        elif proposal_id is not None and not (
            state is State.PROPOSAL
            and self._proposal is not None
            and type(proposal_id) is str  # a subclass can say it is equal to anything
            and proposal_id == self._proposal.proposal_id
        ):
            reason = "a checkpoint can only name the current proposal, in proposal"
        if reason is not None:
            self._record_rejection("transition_rejected", reason, actor, "checkpoint")
            raise TransitionRejected(reason)
        # Drops not reported yet are written first, so the head that is signed counts them. Under
        # the lock, so the checkpoint is the event that follows this head.
        self._report_pending()
        upto_seq, upto_head = self._head(self._stored)
        now = self._clock.now().astimezone(timezone.utc).replace(microsecond=0)
        checkpoint = Checkpoint(
            seq=upto_seq + 1,
            sha256="",
            nonce=secrets.token_hex(16),
            upto_seq=upto_seq,
            upto_head=upto_head,
            issued_wall=now,
            issued_mono=self._clock.monotonic(),
            transitions=self._transitions,
            proposal_id=proposal_id if type(proposal_id) is str else None,
            state=state,
        )
        payload = {
            "actor": actor,
            "nonce": checkpoint.nonce,
            "upto_seq": upto_seq,
            "upto_head": upto_head,
            "issued_wall": now.replace(tzinfo=None).isoformat() + "Z",
            "issued_mono": checkpoint.issued_mono,
            "transitions": checkpoint.transitions,
            "proposal_id": checkpoint.proposal_id,
            "state": state.value,
        }
        self._write(_SESSION, "checkpoint", payload)
        self._checkpoints.append((checkpoint.seq, checkpoint.proposal_id))
        digest = self._head(checkpoint.seq)[1]
        return dataclasses.replace(checkpoint, sha256=digest)

    def _settle(
        self,
        check: ApprovalCheck,
        nonce: str,
        nonces: NonceConsumer,
        summary: dict[str, object],
    ) -> bool:
        context = self._approval_context()
        reason = check(context)
        if context.state is State.CLOSED:
            # The evidence takes no more. The line is fixed: nothing the check returned is logged.
            logger.warning("%s: approval rejected once closed", self._info.session_id)
            return False
        if reason is None:
            try:
                spent = nonces.consume(self._info.session_id, nonce) is True
            except Exception as exc:  # noqa: BLE001 - a store that fails never accepts
                name = type(exc).__name__
                logger.error("%s: the nonce store failed: %s", self._info.session_id, name)
                spent = False
            if spent:
                seq, digest = self._head(self._stored)
                head = {"seq": seq, "sha256": digest}
                self._write(_SESSION, "approval_accepted", {**summary, "current_head": head})
                return True
            reason = NONCE_REUSED
        self._reject_approval(summary, reason)
        return False

    def _reject_approval(self, summary: dict[str, object], reason: str) -> None:
        """Write ``approval_rejected``, or count it if a cap is reached."""
        key = None if self._proposal is None else self._proposal.proposal_id
        if not self._within_caps(key):
            self._suppress_rejection()
            return
        self._write(_SESSION, "approval_rejected", {**summary, "reason": _recordable(reason)})
        self._charge_rejection(key)

    def _within_caps(self, key: str | None) -> bool:
        return (
            self._rejected.get(key, 0) < MAX_REJECTIONS_PER_PROPOSAL
            and self._rejected_total < MAX_REJECTIONS_PER_SESSION
        )

    def _charge_rejection(self, key: str | None) -> None:
        self._rejected[key] = self._rejected.get(key, 0) + 1
        self._rejected_total += 1

    def _suppress_rejection(self) -> None:
        """Count a rejection that a cap keeps out of the evidence; the first one is announced."""
        self._suppressed += 1
        if self._suppressed == 1:
            self._write_suppressed(final=False)

    def _write_suppressed(self, *, final: bool) -> None:
        self._write(
            _SESSION,
            "approval_rejections_suppressed",
            {
                "suppressed": self._suppressed,
                "recorded": self._rejected_total,
                "max_per_proposal": MAX_REJECTIONS_PER_PROPOSAL,
                "max_per_session": MAX_REJECTIONS_PER_SESSION,
                "final": final,
            },
        )

    def _head(self, expected: int) -> tuple[int, str]:
        """The head of the evidence, which must be event ``expected``. If not, close.

        A head that is not the last event written means that nobody knows what a checkpoint cites.
        """
        try:
            seq, digest = self._recorder.chain_head()
            if type(seq) is not int or seq != expected:
                raise ValueError("the head is not the last event written")
            if type(digest) is not str or not _SHA256.fullmatch(digest):
                raise ValueError("the head has no valid hash")
            return seq, digest
        except Exception as exc:
            self._position = State.CLOSED
            logger.error(
                "%s: evidence head unreadable (%s), session closed",
                self._info.session_id,
                type(exc).__name__,
            )
            raise EvidenceError("cannot read the evidence head; the session is closed") from exc

    def _accept(self, ticket: object, source: str) -> None:
        self._apply_ttl()
        if self._current() is State.CLOSED:
            self._refuse_observation(source)
        if source != _SENSORS:
            self._take_token(source)
        self._accepted += 1
        accepted: dict[str, object] = {
            "accepted_seq": self._stored + 1,
            "accepted_order": self._accepted,
            "accepted_at": self._clock.now().astimezone(timezone.utc).isoformat(),
            "accepted_state": self._position.value,
        }
        self._observing[ticket] = accepted, self._transitions

    def _store(self, ticket: object, source: str, type: str, redacted: object) -> str:
        if self._position is State.CLOSED:  # a request to close waits for this observation
            self._refuse_observation(source)
        accepted, transitions = self._observing[ticket]
        observed = {
            **accepted,
            "stored_state": self._position.value,
            "late": self._transitions != transitions,
        }
        citation = self._write(source, type, redacted, observed=observed)
        self._citations.add(citation)
        self._observing.pop(ticket)  # after it, so that an interruption leaves a trace
        return citation

    # --- Limits of the sensors ---

    def _take_token(self, source: str) -> None:
        """Accept one observation of ``source`` within its limits, or drop it."""
        now = self._clock.monotonic()
        use = self._uses.get(source)
        if use is None:
            if self._sources >= MAX_SOURCES:
                other = self._uses.get(OTHER_SOURCES)
                if other is None:
                    other = self._uses[OTHER_SOURCES] = _SensorUse(0.0, now)
                self._drop(OTHER_SOURCES, other, _SOURCES, now)
            self._sources += 1
            use = self._uses[source] = _SensorUse(float(self._limits.burst), now)
        if now > use.refilled:  # a clock that goes back adds nothing
            refill = (now - use.refilled) * self._limits.rate
            use.tokens = min(float(self._limits.burst), use.tokens + refill)
            use.refilled = now
        # Any event has some bytes: a full counter drops it before it is normalized.
        if use.bytes >= self._limits.sensor_bytes:
            self._drop(source, use, _SENSOR_BYTES, now)
        if self._bytes >= self._limits.session_bytes:
            self._drop(source, use, _SESSION_BYTES, now)
        if use.tokens < 1:
            self._drop(source, use, _RATE, now)
        use.tokens -= 1
        if use.pending_since is not None and self._report_due(use, now):
            self._report(source, use, now, use.pending_since)

    def _charge(self, ticket: object, source: str, event: dict[str, object]) -> dict[str, object]:
        """Charge the normalized event to its sensor and the session, or drop it.

        Under the lock, so that observations stored at once cannot go over a limit together. What
        is charged is never given back, even if the event is not stored in the end.
        """
        use = self._uses[source]
        signals = cast("list[object]", event["signals"])  # a list in every normalized event
        room = max(MAX_SENSOR_SIGNALS - use.signals, 0)
        omitted = max(len(signals) - room, 0)
        if omitted:
            notes = cast("list[str]", event["limits_hit"])
            signals = signals[:room]
            event = {**event, "signals": signals, "limits_hit": [*notes, _SENSOR_SIGNALS_OMITTED]}
        size = _size(event)
        now = self._clock.monotonic()
        if use.bytes + size > self._limits.sensor_bytes:
            self._observing.pop(ticket)
            self._drop(source, use, _SENSOR_BYTES, now)
        if self._bytes + size > self._limits.session_bytes:
            self._observing.pop(ticket)
            self._drop(source, use, _SESSION_BYTES, now)
        use.bytes += size
        self._bytes += size
        use.signals += len(signals)
        use.totals["signals"] += omitted
        return event

    def _drop(self, source: str, use: _SensorUse, reason: str, now: float) -> NoReturn:
        """Count an observation that is not stored, report it if it is due, and refuse it."""
        use.totals[reason] += 1
        use.pending[reason] += 1
        since = now if use.pending_since is None else use.pending_since
        use.pending_since = since
        if self._position is not State.CLOSED:
            if not use.degraded:
                use.degraded = True
                status = {"sensor": source, "status": "DEGRADED", "reason": _LIMIT_EXCEEDED}
                self._write_about_sensor(_SENSOR_STATUS, status)
            if self._report_due(use, now):
                self._report(source, use, now, since)
        raise LimitExceeded(f"over the {reason} limit; the observation was not stored")

    @staticmethod
    def _report_due(use: _SensorUse, now: float) -> bool:
        return use.reported is None or now - use.reported >= LIMIT_REPORT_INTERVAL

    def _report(self, source: str, use: _SensorUse, now: float, since: float) -> None:
        """Write a ``limit_exceeded`` with the drops of ``source`` not reported yet, the first of
        them at ``since``."""
        payload: dict[str, object] = {"sensor": source}
        payload.update({f"dropped_{reason}": use.pending[reason] for reason in _DROPS})
        payload["dropped_total"] = sum(use.totals[reason] for reason in _DROPS)
        payload["window_seconds"] = int(max(0.0, now - since))
        self._write_about_sensor(_LIMIT_EXCEEDED, payload)
        use.reported = now
        use.pending_since = None
        use.pending = dict.fromkeys(_DROPS, 0)
        logger.warning(
            "%s: a sensor went over its limits; the observations over them were not stored"
            " (limit_exceeded)",
            self._info.session_id,
        )

    def _report_pending(self) -> None:
        """Before the session closes: report every drop not reported yet."""
        now = self._clock.monotonic()
        for source, use in self._uses.items():
            if use.pending_since is not None:
                self._report(source, use, now, use.pending_since)

    def _write_about_sensor(self, type: str, payload: Mapping[str, object]) -> None:
        """An event of the session about one of its sensors: small, trusted, never limited.

        It is redacted by the write itself, never through ``redact``, whose lock another
        observation can hold for a whole redaction while this one holds the session's.
        """
        event = normalize(_SENSORS, type, payload, fingerprint=self._recorder.fingerprint).event
        self._write(_SENSORS, type, event)

    def _abandon(self, ticket: object, source: str, type: str) -> None:
        self._observing.pop(ticket)
        if self._position is not State.CLOSED:
            reason = "the observation was interrupted"
            payload = {"reason": reason, "actor": source, "detail": type}
            self._write(_SESSION, "record_rejected", payload)

    def _refuse_observation(self, source: str) -> NoReturn:
        self._record_rejection("record_rejected", "the session is closed", source)
        raise EvidenceError("the session is closed")

    def _propose_extension(self, extra: timedelta, actor: str) -> tuple[datetime, datetime]:
        current = self._expires_at
        self._check_extendable(current, actor)
        if type(extra) is not timedelta:
            self._reject_extension("the extension must be a timedelta", actor)
        if extra <= timedelta(0):
            self._reject_extension("the extension must be positive", actor)
        if extra > self._max_extension:
            self._reject_extension("the extension is too long", actor)
        if self._extensions >= self._max_extensions:
            self._reject_extension(f"too many extensions: {self._max_extensions} at most", actor)
        try:
            proposed = current + extra
        except OverflowError:
            self._reject_extension("the extension ends after the last possible date", actor)
        # The lifetime is measured on the expiry, never on the wall clock now. One check bounds
        # both clocks: the wall expiry and the monotonic deadline start together (ttl after
        # created_at and after the monotonic reading at creation) and every extension moves both
        # by the same amount, so the deadline is never more than MAX_LIFETIME after creation
        # either. The TTL then closes the session on whichever clock gets there first.
        if proposed - self._info.created_at > MAX_LIFETIME:
            self._reject_extension(f"the session would live more than {MAX_LIFETIME}", actor)
        return current, proposed

    def _extend(self, current: datetime, proposed: datetime, actor: str, accepted: bool) -> None:
        self._check_extendable(current, actor)
        if not accepted:
            self._reject_extension("the signature was not accepted", actor)
        payload = {"actor": actor, "expires_at": proposed.isoformat()}
        self._write(_SESSION, "ttl_extended", payload)
        self._expires_at = proposed
        self._deadline += (proposed - current).total_seconds()
        self._extensions += 1

    def _apply_ttl(self) -> None:
        """Close the session if it is overdue, unless an action is in progress, and abort an
        action that is past its deadline.

        The TTL never closes an action state, so when the TTL and the deadline have both passed
        it is the deadline that aborts, with its own detail.
        """
        if self._current() is State.CLOSED:
            return
        if self._ttl_is_due():
            self._overdue = True  # setting a clock back does not undo it
        missed = self._missed_deadline()
        if missed is not None:
            self._advance(Event.ABORT, actor="clock", detail=missed)
        elif self._overdue and (self._current(), Event.TTL_EXPIRED) in TRANSITIONS:
            self._advance(Event.TTL_EXPIRED, actor="clock")

    def _is_due(self) -> bool:
        """The TTL or the deadline of the current action has passed."""
        return self._ttl_is_due() or self._missed_deadline() is not None

    def _ttl_is_due(self) -> bool:
        """Whichever clock expires first decides."""
        return (
            self._overdue
            or self._clock.now() >= self._expires_at
            or self._clock.monotonic() >= self._deadline
        )

    def _missed_deadline(self) -> str | None:
        """The detail of the abort if the current action state is past its deadline.

        Measured from the entry on each clock, and either clock decides: setting the wall clock
        back never extends it, since the monotonic clock still gets there.
        """
        if self._action is None:
            return None
        state, wall, mono = self._action
        limit = self._action_limits[state]
        if self._clock.now() - wall >= timedelta(seconds=limit) or (
            self._clock.monotonic() - mono >= limit
        ):
            return f"{state.value}_deadline"
        return None

    def _advance(
        self,
        event: Event,
        actor: str,
        detail: str = "",
        request: tuple[Event, str, str] | None = None,
        extra: Mapping[str, object] | None = None,
    ) -> None:
        """Record a transition from the table and take it. ``request`` is the request to close that
        it records, if it comes from one.

        If it closes the session, it is recorded after the observations that are in progress, and
        with the other requests to close that came meanwhile.
        """
        origin = self._position
        target = TRANSITIONS[(origin, event)].target
        if target is State.CLOSED and self._observing:
            self._closing.append((event, actor, detail))
            return
        payload: dict[str, object] = {
            "from": origin.value,
            "event": event.value,
            "to": target.value,
            "actor": actor,
            "detail": detail,
        }
        payload.update(extra or {})
        if event is Event.ABORT and origin in (State.CONTAINING, State.VERIFYING):
            payload["unverified_action"] = True
        if target is State.CLOSED:
            self._report_pending()
            if self._suppressed:
                self._write_suppressed(final=True)
            if self._containment:
                # Nothing reverts a containment: what was authorized stays listed with how far
                # it got, whichever way the session closes.
                rungs = [dict(entry) for entry in self._containment]
                self._write(_SESSION, "containment_active", {"rungs": rungs})
            if event in _NO_AFTER_PASS:
                self._skip_assess(_NO_AFTER_PASS[event])
            else:
                self._assess("after")
        others = [other for other in self._closing if other is not request]
        if target is State.CLOSED and others:
            payload["also_requested"] = [
                {"event": other[0].value, "actor": other[1], "detail": other[2]}
                for other in others[:_MAX_ALSO_REQUESTED]
            ]
            if len(others) > _MAX_ALSO_REQUESTED:
                payload["also_requested_omitted"] = len(others) - _MAX_ALSO_REQUESTED
        # Fixed at the entry, on both clocks; any other state has none. Only an action state reads
        # the clocks: an abort never depends on them.
        entry = None
        if target in _ACTION_STATES:
            entry = (target, self._clock.now(), self._clock.monotonic())
        self._write(_SESSION, "transition", payload, target)
        self._action = entry
        if target in (State.OBSERVING, State.CLOSED):
            self._proposal = None  # a proposal is over whichever way the session leaves it
            self._failed_rung = None  # a failed rung is retried on its own proposal only

    def _assess(self, phase: str) -> None:
        """Run the assessor, if there is one, and record what it found or that it gave nothing."""
        if self._assessor is None:
            return
        try:
            kind, found = self._assessor(phase, self._info, self._recorder)
            if kind not in _CCHIA_TYPES:
                raise ValueError("the assessor returned another event type")
            payload: dict[str, object] = {**dict(found), "phase": phase}
        except Exception as exc:  # noqa: BLE001 - CCHIA never stops a session: it is no evidence
            logger.warning(
                "%s: CCHIA %s gave no evidence (%s)",
                self._info.session_id,
                phase,
                exc.__class__.__name__,
            )
            kind = "cchia_unavailable"
            payload = {"phase": phase, "status": "no_evidence", "reason": "assessor_failed"}
        self._write(_SESSION, kind, payload)

    def _skip_assess(self, reason: str) -> None:
        """Record that the after-pass did not run, if there is an assessor."""
        if self._assessor is not None:
            payload = {"phase": "after", "status": "no_evidence", "reason": reason}
            self._write(_SESSION, "cchia_unavailable", payload)

    def _write(
        self,
        source: str,
        type: str,
        payload: object,
        target: State | None = None,
        observed: Mapping[str, object] | None = None,
    ) -> str:
        """Write evidence, then move to ``target``. If anything interrupts it, close.

        After an interruption nobody knows what was stored, so nothing else is written.
        """
        try:
            self._writing = True
            citation = self._recorder.append(source, type, payload, observed)
            self._stored += 1
            if target is not None:
                self._transitions += 1
            if target is State.CLOSED:
                self._manifest_sha256 = self._recorder.seal()
            if target is not None:
                self._position = target
            self._writing = False
            return citation
        except BaseException as exc:
            self._position = State.CLOSED
            logger.error(
                "%s: evidence failure (%s), session closed",
                self._info.session_id,
                exc.__class__.__name__,  # ``type`` is a parameter here,
            )
            if isinstance(exc, Exception):
                raise EvidenceError("cannot write evidence; the session is closed") from exc
            raise

    def _check_extendable(self, expected_expiry: datetime, actor: str) -> None:
        self._apply_ttl()
        if self._overdue or self._current() is State.CLOSED:
            self._reject_extension("the session is expired or closed", actor)
        if self._expires_at != expected_expiry:
            self._reject_extension("the expiry changed since the request", actor)

    def _reject_extension(self, reason: str, actor: str) -> NoReturn:
        """Record why, within the caps of the no-proposal key and the session, and raise
        ``ExtensionRejected``."""
        if self._current() is not State.CLOSED and not self._within_caps(None):
            self._suppress_rejection()
        else:
            self._record_rejection("extension_rejected", reason, actor)
            self._charge_rejection(None)
        raise ExtensionRejected(reason)

    def _record_rejection(self, type: str, reason: str, actor: str, detail: str = "") -> None:
        if self._current() is State.CLOSED:
            # The evidence takes no more. The detail is not redacted, so it stays out of the log.
            shown = _loggable(actor)
            logger.warning("%s: %s by %r: %s", self._info.session_id, type, shown, reason)
            return
        self._write(_SESSION, type, {"reason": reason, "actor": actor, "detail": detail})
