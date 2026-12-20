# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What the engine answers the operator's commands (C18), relayed by the controller.

``bladerunner-ctl`` runs in the controller container and talks to the controller's operator
socket; the controller relays each command to the engine socket (``controller.operator``). The
controller holds no key, so nothing it relays is trusted here: every argument is hostile input,
checked field by field, and every signature is verified by the engine itself, with the session's
verifier over the policy's ``allowed_signers`` (the same trust root as every approval). A
compromised controller can open, close and abort sessions and read what the operator reads, and
each open grants its own ServiceAccount observe rights in the target's namespace (ADR-014,
amendment of 2026-12-11 and its corrections: ``get pods/log`` and the sensor attach on the
session's target pod only, through the session's Role, at most ``MAX_TTL``, at most
``MAX_SESSIONS`` open);
it cannot make the engine act, grant contain or extend a session without a human signature the
engine verified.

* ``session.open``: a session on one object of the configured cluster, always in ``observe``
  (ADR-015). The wire keeps its ``mode`` key, so an older controller fails closed: ``enforce`` is
  refused with ``open_is_observe_only``, whatever else the open carries. A ``policy`` that is
  not null must name the version the engine runs (``policy_mismatch``). The session takes
  ``prepare`` at once; ``session.sensors_ready`` takes it to ``observing`` once the controller's
  sensor ingest is open.
* ``session.promotion_request`` writes a checkpoint and returns the bytes to sign to promote the
  session to ``enforce`` (``promote_enforce``, rung 0, the session's current expiry);
  it says too which proposal is open and whether promoting runs it at once (``runs_at_once``).
  ``session.promote`` takes those bytes and their signatures (``promotion_rejected`` if they are
  not accepted). ``session.status`` reports the effective mode.
* ``session.release_request`` and ``session.release`` are the same for a containment
  (``release_containment``, rung 0, ADR-016 item 9): the bytes name the pod that was contained, as
  the evidence has it and not as the API has it now, and the decisions that were applied
  (``nothing_applied`` without any). ``session.release`` answers once the signature is taken
  (``release_rejected`` otherwise, with nothing undone) and the steps run on the engine's own
  thread; ``session.status`` says how it stands (``release``: ``started``, ``partial``, ``unknown``
  or ``released``, with its steps). A close meanwhile is ``release_in_progress``.
* ``session.status``, ``session.abort`` (in ``engine.sessions``) and ``session.close``. A close is
  orderly: with a containment that held it concludes (``containment_held``); in ``observing`` it
  takes the lifecycle's ``close`` (ADR-017), which runs the after-pass before the seal; in the
  other states with no action in progress it closes the session with an ``abort`` event, detail
  ``operator_close``; with an action in progress or a containment not verified it is refused
  (``not_closable``): ``abort`` stops anything. A session that leaves ``observing`` between the
  read of its state and its ``close`` (a proposal) is closed with the ``abort`` all the same.
* While a session runs its CCHIA pass, every command on it but ``session.abort`` is answered
  ``session_busy`` at once (ADR-017 item 4): nothing was done, and it can be tried again.
* ``session.extension_request`` writes a checkpoint and returns the bytes to sign for an
  extension; ``session.extend`` takes those bytes and their signatures. The checkpoints these
  unsigned commands write (this one, ``session.promotion_request`` and ``proposals.show``) are
  capped per session
  (``checkpoint_limit``) and count in the evidence quota (``evidence_quota``).
* ``proposals.list``, ``proposals.show`` (writes the checkpoint of what was shown and returns the
  bytes to sign) and ``proposals.submit_approval``: the engine decides with the approval it
  verified, and executes only a decision that **required** a signature and found it; the action
  runs on the engine's own thread (``run``), then its verification. Once the containment held the
  session goes on in ``observing`` (``continue_hunt``): that is where it can be released, or the next
  rung proposed. ``decide`` and ``execute`` are not commands.
* **Rungs 1 and 2 in ``enforce`` run by policy** (ADR-007): ``settle`` decides the open proposal of a
  promoted session, after the promotion and after each turn of its detectors, and takes the same
  path when the decision is to execute and needs no signature. No command starts it, and no runner
  can. After a signed release the decision needs a signature, which ``proposals.submit_approval``
  takes as for any rung (ADR-016, amendment of 2026-12-20).
  ``session.status`` says it in ``automatic``: ``on``, ``observe``,
  ``signature_required_after_release``, ``signature_required``, or why there is no contain grant.
"""

from __future__ import annotations

import logging
import re
import threading
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta
from typing import Final

from pydantic import ValidationError

from bladerunner.approval.verifier import MAX_PAYLOAD_BYTES, MAX_SIGNATURES
from bladerunner.controller.wire import Handler, RequestRefused
from bladerunner.engine.sessions import (
    CheckpointLimit,
    EngineSessions,
    EvidenceQuotaExceeded,
    TooManySessions,
    busy_as_a_code,
)
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.notices import AUTHORIZED, ENDED
from bladerunner.hunt.promotion import PromotionRejected
from bladerunner.hunt.proposals import PROPOSAL_ID, ApprovalRequest, TargetRef
from bladerunner.hunt.release import (
    NOT_RELEASABLE,
    RELEASE_IN_PROGRESS,
    STARTED,
    ReleasePlan,
    ReleaseRejected,
)
from bladerunner.hunt.session import (
    MAX_EXTENSION,
    MAX_TTL,
    SESSION_ID,
    CloseDeadline,
    ExtensionRejected,
    HuntSession,
    Mode,
    ScopeNotHuntable,
    SessionBusy,
    TransitionRejected,
)
from bladerunner.log_lines import LINES
from bladerunner.policy.engine import (
    BELOW_THRESHOLD,
    CONTAIN_GRANT_UNKNOWN,
    CORROBORATION_MISSING,
    SIGNATURE_AFTER_FAILURE,
    SIGNATURE_AFTER_RELEASE,
    DecisionRefused,
    EngineError,
    NoOpenProposal,
    PolicyEngine,
)
from bladerunner.policy.models import Decision, Outcome, Rung
from bladerunner.policy.notices import CHANNEL_FAILED
from bladerunner.policy.release_turn import NOT_STARTED

logger = logging.getLogger(__name__)

# Reasons of a decision that no signature changes: the proposal and the policy are what they are.
UNSIGNABLE: Final = frozenset({BELOW_THRESHOLD, CORROBORATION_MISSING})
MAX_LABELS = 64  # of a pod: as many as the controller sends (``k8s.ephemeral``)
_LABEL_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?"
_LABEL_KEY = re.compile(rf"(?:[a-z0-9](?:[a-z0-9.-]{{0,251}}[a-z0-9])?/)?{_LABEL_NAME}")
_LABEL_VALUE = re.compile(rf"(?:{_LABEL_NAME})?")

ACTOR: Final = re.compile(r"^[A-Za-z0-9@._:-]{1,128}$")
MAX_SIGNATURE_TEXT: Final = 64 * 1024
CLOSE_DETAIL: Final = "operator_close"
CHANNEL: Final = "operator_socket"  # how an open came: the detail of its ``prepare``
HUNTED_KIND: Final = "Pod"
_ANY_UID: Final = "00000000-0000-0000-0000-000000000000"
_POD_UID: Final = re.compile(r"[0-9a-f-]{1,64}")  # as ``TargetRef.uid``
_CONTAINER: Final = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")  # a container name
_MODES: Final = {mode.value: mode for mode in Mode}
PROMOTE_ENFORCE: Final = "promote_enforce"
RELEASE_CONTAINMENT: Final = "release_containment"

MAX_AUTOMATIC_TRIES: Final = 5  # of one proposal, while nothing was authorized
RUN_BY_POLICY: Final = "run_by_policy"
NOT_DECIDED: Final = "not_decided"
THREAD_NOT_STARTED: Final = "thread_not_started"
ACTION_ERROR: Final = "action_error"

Runner = Callable[[Callable[[], None]], None]
# ``(session_id, "authorized" | "ended", decision, action)``: an action was authorized and its
# actuator is about to be called, or it ended and ``action`` says how, its verification included.
# It must answer at once: the action waits for it.
Notice = Callable[[str, str, Decision, Mapping[str, object] | None], None]


def _no_notice(
    session_id: str, moment: str, decision: Decision, action: Mapping[str, object] | None
) -> None:
    """Nobody is told outside the cluster (TASK-032). The engine tells the operator itself, in its
    log, the evidence and ``hunt status`` (``policy.notices``)."""


def _in_thread(job: Callable[[], None]) -> None:
    threading.Thread(target=job, name="operator-action", daemon=True).start()


def _keys(args: Mapping[str, object], *names: str) -> None:
    if set(args) != set(names):
        raise RequestRefused("bad_request")


def _text(args: Mapping[str, object], name: str, pattern: re.Pattern[str] | None = None) -> str:
    value = args[name]
    if type(value) is not str or (pattern is not None and not pattern.fullmatch(value)):
        raise RequestRefused("bad_request")
    return value


def _seconds(args: Mapping[str, object], name: str, most: timedelta) -> timedelta:
    value = args[name]
    if type(value) is not int or not 0 < value <= most.total_seconds():
        raise RequestRefused("bad_request")
    return timedelta(seconds=value)


def _releasing(session: HuntSession) -> bool:
    release = session.release
    return release is not None and release["state"] == STARTED


def _approval(args: Mapping[str, object]) -> ApprovalRequest:
    """The signed bytes and their signatures, as text: bounded before anything is encoded."""
    request, signatures = args["request"], args["signatures"]
    if type(request) is not str or not 0 < len(request) <= MAX_PAYLOAD_BYTES:
        raise RequestRefused("bad_request")
    if type(signatures) is not list or not 0 < len(signatures) <= MAX_SIGNATURES:
        raise RequestRefused("bad_request")
    if any(type(s) is not str or not 0 < len(s) <= MAX_SIGNATURE_TEXT for s in signatures):
        raise RequestRefused("bad_request")
    try:
        return ApprovalRequest(
            request.encode("ascii"), tuple(s.encode("ascii") for s in signatures)
        )
    except UnicodeEncodeError:
        raise RequestRefused("bad_request") from None


def _labels(value: object) -> dict[str, str] | None:
    """A pod's labels, as Kubernetes writes them, or None."""
    if value is None:
        return None
    if type(value) is not dict or len(value) > MAX_LABELS:
        raise RequestRefused("bad_request")
    for key, text in value.items():
        if type(key) is not str or type(text) is not str:
            raise RequestRefused("bad_request")
        if not _LABEL_KEY.fullmatch(key) or not _LABEL_VALUE.fullmatch(text):
            raise RequestRefused("bad_request")
    return dict(value)


def _decision(decision: Decision) -> dict[str, object]:
    return {
        "decision_id": decision.decision_id,
        "outcome": decision.outcome.value,
        "requested": int(decision.requested),
        "eligible": int(decision.eligible),
        "reasons": list(decision.reasons),
        "requires_signature": decision.requires_signature,
    }


def _why_signed(decision: Decision) -> str:
    """Why a decision needs a signature, as the policy engine says it."""
    found = [reason for reason in decision.reasons if reason.startswith("signature_required")]
    return next(iter((*found, *decision.reasons)), "signature_required")


def _no_signature_runs(decision: Decision) -> bool:
    """Whether a decision that is not to execute stays so whoever signs."""
    return not decision.requires_signature or bool(UNSIGNABLE & set(decision.reasons))


class Operations:
    """The operator's commands on the engine's sessions. See the module."""

    def __init__(
        self,
        sessions: EngineSessions,
        *,
        run: Runner | None = None,
        notice: Notice = _no_notice,
    ) -> None:
        self._sessions = sessions
        self._run = run or _in_thread
        self._notice = notice
        self._lock = threading.Lock()
        # Per session: what each submitted approval led to, by proposal id.
        self._outcomes: dict[str, dict[str, dict[str, object]]] = {}
        self._held: dict[str, Decision] = {}  # a decision whose containment held, per session
        # Per session: the proposals taken to be run by policy, and how many times each was.
        self._tries: dict[str, dict[str, int]] = {}
        self._taken: dict[str, set[str]] = {}
        sessions.settle_with(self.settle)

    def _open(self, args: Mapping[str, object]) -> tuple[str, HuntSession, PolicyEngine]:
        session_id = _text(args, "session_id", SESSION_ID)
        session = self._sessions.session(session_id)
        engine = self._sessions.engine(session_id)
        if session is None or engine is None:
            raise RequestRefused("no_session")
        return session_id, session, engine

    def _allow_checkpoint(self, session_id: str) -> None:
        try:
            self._sessions.allow_checkpoint(session_id)
        except CheckpointLimit:
            raise RequestRefused("checkpoint_limit") from None
        except EvidenceQuotaExceeded:
            raise RequestRefused("evidence_quota") from None

    def _outcome(self, session_id: str, proposal_id: str, **values: object) -> None:
        open_ids = self._sessions.open_ids()  # before this lock: it has its own
        with self._lock:
            for memory in (
                self._outcomes,
                self._held,
                self._tries,
                self._taken,
            ):  # nobody can ask for a closed session's
                for gone in [i for i in memory if i not in open_ids and i != session_id]:
                    del memory[gone]
            found = self._outcomes.setdefault(session_id, {}).setdefault(proposal_id, {})
            found.update(values)

    # --- sessions ---

    def open(self, args: Mapping[str, object]) -> object:
        _keys(args, "namespace", "kind", "name", "ttl_s", "mode", "policy", "actor")
        mode = _MODES.get(args["mode"]) if type(args["mode"]) is str else None
        if mode is Mode.ENFORCE:
            # ADR-015 item 1: before anything else, so no other field changes the answer.
            raise RequestRefused("open_is_observe_only")
        if mode is not Mode.OBSERVE:
            raise RequestRefused("bad_request")
        namespace, kind, name = (_text(args, n) for n in ("namespace", "kind", "name"))
        if kind != HUNTED_KIND:
            raise RequestRefused("not_a_pod")
        actor = _text(args, "actor", ACTOR)
        ttl = _seconds(args, "ttl_s", MAX_TTL)
        policy = args["policy"]
        if policy is not None and type(policy) is not str:
            raise RequestRefused("bad_request")
        if policy is not None and policy != self._sessions.policy.version:
            raise RequestRefused("policy_mismatch")
        try:
            session = self._sessions.open(
                namespace=namespace, kind=kind, name=name, ttl=ttl, opened_by=actor
            )
        except ScopeNotHuntable:
            raise RequestRefused("not_huntable") from None
        except TooManySessions:
            raise RequestRefused("too_many_sessions") from None
        except EvidenceQuotaExceeded:
            raise RequestRefused("evidence_quota") from None
        except EngineError:
            raise RequestRefused("not_opened") from None
        except (ValueError, ValidationError):
            raise RequestRefused("bad_request") from None
        session.apply(Event.PREPARE, actor=actor, detail=CHANNEL)
        return self._status(session)

    def sensors_ready(self, args: Mapping[str, object]) -> object:
        """``observing``. With ``sensor``, ``target_container`` and ``pod_uid`` (TASK-014 E7: the
        session's own sensor, ``br-sensor-<session>``, the container whose process namespace it
        shares, and the uid of the pod its attach patch tested, H5), the three go into the
        transition's detail, so the evidence says what was watched. A sensor whose pod is not
        named is refused: it would be unknown whose processes it sees. The session then gets its
        detectors (TASK-026); ``labels`` are the pod's at the attach, by which they choose its
        pattern: without them they have none, and say ``no_evidence``."""
        uid: str | None = None
        labels = _labels(args.get("labels"))
        if set(args) - {"labels"} == {"session_id", "sensor", "target_container", "pod_uid"}:
            session_id = _text(args, "session_id")
            sensor = _text(args, "sensor")
            target = _text(args, "target_container", _CONTAINER)
            if sensor != f"br-sensor-{session_id}":
                raise RequestRefused("bad_request")
            uid = _text(args, "pod_uid", _POD_UID)
            detail = f"sensor={sensor} target_container={target} pod_uid={uid}"
        else:
            _keys(args, "session_id")
            detail = ""
        _, session, _ = self._open({"session_id": args["session_id"]})
        try:
            session.apply(Event.SENSORS_READY, actor="controller", detail=detail)
        except TransitionRejected:
            raise RequestRefused("bad_state") from None
        if uid is not None:
            self._sessions.watch(session.info.session_id, uid, labels)
        return self._status(session)

    def _status(self, session: HuntSession) -> dict[str, object]:
        info = session.info
        proposal = session.current_proposal
        with self._lock:
            outcomes = dict(self._outcomes.get(info.session_id, {}))
        return {
            "session_id": info.session_id,
            "state": session.state.value,
            "mode": session.mode.value,  # the effective mode
            "scope": info.scope.model_dump(),
            "opened_by": info.opened_by,
            "created_at": info.created_at.isoformat(),
            "expires_at": session.expires_at.isoformat(),
            "policy_version": info.policy_version,
            "proposal_id": None if proposal is None else proposal.proposal_id,
            "containment": session.containment,
            "release": session.release,
            "notice": session.notice,  # the operator's last one (D41)
            "outcomes": outcomes,
            "detectors": self._sessions.detectors_state(info.session_id),
            "detections": [{"event": at, "detector": name} for at, name in session.detections],
            "also_seen": self._sessions.also_seen(info.session_id),
            "limits_reached": self._sessions.limits_reached(info.session_id),
            "automatic": self._automatic(session),
        }

    def _automatic(self, session: HuntSession) -> str:
        """Whether the engine runs rungs 1 and 2 by itself in this session, or why not."""
        if session.mode is not Mode.ENFORCE:
            return Mode.OBSERVE.value
        if session.automatic_stopped:
            return SIGNATURE_AFTER_RELEASE
        if int(Rung.SUSPEND) in self._sessions.policy.signature_required_rungs:
            return "signature_required"  # rungs 1 and 2 are listed both or neither
        refusal = self._sessions.contain_refusal(session.info.session_id)
        return refusal or (SIGNATURE_AFTER_FAILURE if session.automatic_over else "on")

    def status(self, args: Mapping[str, object]) -> object:
        _keys(args, "session_id")
        _, session, _ = self._open(args)
        return self._status(session)

    def close(self, args: Mapping[str, object]) -> object:
        _keys(args, "session_id", "actor")
        session_id, session, engine = self._open(args)
        actor = _text(args, "actor", ACTOR)
        if session.after_pass_pending:
            # A close waits for its observations or runs its after-pass (R3-m1): busy, as during
            # a direct close's pass. Never the abort below, which would cancel that pass.
            raise SessionBusy("the session's close runs its CCHIA pass")
        if _releasing(session):
            raise RequestRefused(RELEASE_IN_PROGRESS)  # its steps would end on no record
        # A close is taken for "it held": one that does not is released, or aborted.
        if any(entry["status"] == "lost" for entry in session.containment):
            raise RequestRefused("containment_lost")
        if any(entry.get("doubt") for entry in session.containment):
            raise RequestRefused("containment_in_doubt")
        # The answer says how each one stands.
        closed = self._close(session_id, session, engine, actor)
        return {**closed, "containment": session.containment}

    def _close(
        self, session_id: str, session: HuntSession, engine: PolicyEngine, actor: str
    ) -> dict[str, object]:
        state = session.state
        if state is State.VERIFYING:
            with self._lock:
                held = self._held.get(session_id)
            if held is None:
                raise RequestRefused("not_closable")
            try:
                engine.conclude(held)
            except DecisionRefused:
                raise RequestRefused("not_closable") from None
            except CloseDeadline:  # aborted, on the record; it seals once its observations end
                raise RequestRefused("close_deadline") from None
            self._sessions.sweep()  # forgets it and asks for its revoke now
            return {"state": State.CLOSED.value, "closed_by": "conclude"}
        if state is State.CONTAINING:
            raise RequestRefused("not_closable")
        if state is State.OBSERVING:
            return self._close_observing(session, actor)
        return self._abort(session_id, actor)

    def _close_observing(self, session: HuntSession, actor: str) -> dict[str, object]:
        """The lifecycle's ``close`` (ADR-017): the after-pass runs, then the seal and the revoke.
        A session that left observing meanwhile (an abort, its TTL) is closed all the same."""
        try:
            closed = session.close(actor=actor, detail=CLOSE_DETAIL)
        except SessionBusy:
            raise  # session_busy: its CCHIA pass runs, and a second close waits for nothing
        except CloseDeadline:
            # Aborted (``close_deadline``, on the record); it seals once its observations end,
            # and the sweep revokes it only then.
            raise RequestRefused("close_deadline") from None
        except TransitionRejected:
            if session.state is not State.CLOSED:
                # It left observing between the read and the close (a proposal): the close is
                # then the abort it was before ADR-017.
                return self._abort(session.info.session_id, actor)
            closed = State.CLOSED
        self._sessions.sweep()  # forgets it and asks for its revoke now
        return {"state": closed.value, "closed_by": "close"}

    def _abort(self, session_id: str, actor: str) -> dict[str, object]:
        try:
            closed = self._sessions.abort(session_id, actor, detail=CLOSE_DETAIL)
        except KeyError:
            raise RequestRefused("no_session") from None
        return {"state": closed.value, "closed_by": "close"}

    def extension_request(self, args: Mapping[str, object]) -> object:
        _keys(args, "session_id", "actor", "extra_s")
        _, session, _ = self._open(args)
        actor = _text(args, "actor", ACTOR)
        extra = _seconds(args, "extra_s", MAX_EXTENSION)
        return self._session_request(session, actor, "extend_ttl", session.expires_at + extra)

    def promotion_request(self, args: Mapping[str, object]) -> object:
        """The bytes to sign to promote the session to ``enforce`` (ADR-015), and, apart from them,
        what is open now: promoting runs a proposal of rung 1 or 2 at once, and one that comes
        between the request and the promotion too."""
        _keys(args, "session_id", "actor")
        _, session, _ = self._open(args)
        actor = _text(args, "actor", ACTOR)
        asked = self._session_request(session, actor, PROMOTE_ENFORCE, session.expires_at)
        proposal = session.current_proposal
        signed = self._sessions.policy.signature_required_rungs
        return {
            **asked,
            **self._told(session),
            "proposal": None if proposal is None else proposal.model_dump(mode="json"),
            "runs_at_once": proposal is not None
            and proposal.rung <= Rung.ISOLATE
            and proposal.skip_from_rung is None
            and proposal.rung not in signed,
        }

    def _session_request(
        self, session: HuntSession, actor: str, action: str, expires: datetime
    ) -> dict[str, object]:
        """A checkpoint without proposal and the bytes of a rung 0 ``action`` on the scope."""
        scope = session.info.scope
        try:
            uid = self._sessions.resolver.current_uid(TargetRef(**scope.model_dump(), uid=_ANY_UID))
        except Exception as exc:  # noqa: BLE001 - the operator sees a code, never the text
            logger.error("the resolver failed at a %s request: %s", action, type(exc).__name__)
            raise RequestRefused("unresolved") from None
        if uid is None:
            raise RequestRefused("target_not_found")
        data = self._bytes_to_sign(
            session,
            actor,
            action,
            TargetRef(**scope.model_dump(), uid=uid),
            session_expires_at=expires,
        )
        return {"request": data.decode("ascii"), "session_expires_at": expires.isoformat()}

    def _bytes_to_sign(
        self,
        session: HuntSession,
        actor: str,
        action: str,
        target: TargetRef,
        *,
        session_expires_at: datetime,
        applied: tuple[str, ...] | None = None,
    ) -> bytes:
        """A checkpoint without proposal and the bytes of a rung 0 ``action`` on ``target``."""
        self._allow_checkpoint(session.info.session_id)
        try:
            checkpoint = session.checkpoint(actor=actor)
        except TransitionRejected:
            raise RequestRefused("bad_state") from None
        return session.approval_request(
            None,
            checkpoint,
            action=action,
            rung=0,
            target=target,
            valid_for=self._sessions.policy.approval_validity,
            session_expires_at=session_expires_at,
            applied=applied,
        )

    def release_request(self, args: Mapping[str, object]) -> object:
        """The bytes to sign to release what the session contains (ADR-016 item 9)."""
        _keys(args, "session_id", "actor")
        _, session, _ = self._open(args)
        actor = _text(args, "actor", ACTOR)
        target, applied = session.contained, session.applied
        if target is None or not applied:
            raise RequestRefused("nothing_applied")
        # Not given to sign where the release would be refused once signed.
        if session.state not in (State.OBSERVING, State.PROPOSAL):
            raise RequestRefused(NOT_RELEASABLE)
        if _releasing(session):
            raise RequestRefused(RELEASE_IN_PROGRESS)
        data = self._bytes_to_sign(
            session,
            actor,
            RELEASE_CONTAINMENT,
            target,
            session_expires_at=session.expires_at,
            applied=applied,
        )
        return {
            "request": data.decode("ascii"),
            "applied": list(applied),
            **self._told(session),
        }

    @staticmethod
    def _told(session: HuntSession) -> dict[str, object]:
        """What whoever signs is shown, apart from the bytes: how each containment stands, with its
        losses and doubts, and the last notice."""
        return {"containment": session.containment, "notice": session.notice}

    def release(self, args: Mapping[str, object]) -> object:
        """Release the containment, if a person with the right signed it. See the module."""
        _keys(args, "session_id", "actor", "request", "signatures")
        session_id, _, engine = self._open(args)
        actor = _text(args, "actor", ACTOR)
        approval = _approval(args)
        try:
            plan = engine.authorize_release(approval, actor=actor)
        except ReleaseRejected:  # why is on the record: the socket is told no more
            raise RequestRefused("release_rejected") from None
        try:
            self._run(lambda: self._carry(session_id, engine, plan))
        except Exception as exc:  # noqa: BLE001 - no thread: nothing will ever carry it
            logger.error("%s: the release did not start: %s", session_id, type(exc).__name__)
            engine.abandon_release(plan)
            raise RequestRefused(NOT_STARTED) from None
        return {"release_id": plan.release_id, "status": "running"}

    @staticmethod
    def _carry(session_id: str, engine: PolicyEngine, plan: ReleasePlan) -> None:
        try:
            engine.carry_release(plan)
        except Exception as exc:  # noqa: BLE001 - the release's thread must never die in silence
            logger.error("%s: the release failed: %s", session_id, type(exc).__name__)

    def promote(self, args: Mapping[str, object]) -> object:
        _keys(args, "session_id", "actor", "request", "signatures")
        session_id, session, _ = self._open(args)
        actor = _text(args, "actor", ACTOR)
        approval = _approval(args)
        try:
            answer, outcome = self._sessions.promote(session_id, actor=actor, approval=approval)
        except KeyError:
            raise RequestRefused("no_session") from None
        except PromotionRejected:
            raise RequestRefused("promotion_rejected") from None
        # The mode alone says nothing of contain: no action runs unless the granter granted it.
        return {**self._status(session), "contain": {"answer": answer, "outcome": outcome}}

    def extend(self, args: Mapping[str, object]) -> object:
        _keys(args, "session_id", "actor", "extra_s", "request", "signatures")
        session_id, session, _ = self._open(args)
        actor = _text(args, "actor", ACTOR)
        extra = _seconds(args, "extra_s", MAX_EXTENSION)
        approval = _approval(args)
        try:
            regrant = self._sessions.extend(session_id, extra, actor=actor, approval=approval)
        except KeyError:
            raise RequestRefused("no_session") from None
        except ExtensionRejected:
            raise RequestRefused("extension_rejected") from None
        reply: dict[str, object] = {"expires_at": session.expires_at.isoformat()}
        if regrant is not None:  # a session that holds contain: what its regrant answered
            reply["contain_regrant"] = {"answer": regrant[0], "outcome": regrant[1]}
        return reply

    # --- proposals ---

    def proposals(self, args: Mapping[str, object]) -> object:
        _keys(args, "session_id")
        session_id, session, _ = self._open(args)
        proposal = session.current_proposal
        with self._lock:
            outcomes = {k: dict(v) for k, v in self._outcomes.get(session_id, {}).items()}
        found: dict[str, dict[str, object]] = {
            proposal_id: {"proposal_id": proposal_id, "open": False, **outcome}
            for proposal_id, outcome in outcomes.items()
        }
        if proposal is not None:
            found[proposal.proposal_id] = {
                **found.get(proposal.proposal_id, {}),
                **proposal.model_dump(mode="json"),
                "open": True,
            }
        return {"proposals": [found[key] for key in sorted(found)]}

    def show(self, args: Mapping[str, object]) -> object:
        _keys(args, "session_id", "proposal_id", "actor")
        _, session, _ = self._open(args)
        proposal_id = _text(args, "proposal_id", PROPOSAL_ID)
        actor = _text(args, "actor", ACTOR)
        record = session.current_proposal
        if record is None or record.proposal_id != proposal_id:
            raise RequestRefused("no_proposal")
        self._allow_checkpoint(session.info.session_id)
        try:
            checkpoint = session.checkpoint(actor=actor, proposal_id=proposal_id)
        except TransitionRejected:
            raise RequestRefused("no_proposal") from None
        data = session.approval_request(
            proposal_id,
            checkpoint,
            action=record.action,
            rung=record.rung,
            target=record.target,
            valid_for=self._sessions.policy.approval_validity,
            skip_from_rung=record.skip_from_rung,
            justification_sha256=record.justification_sha256,
        )
        return {
            "proposal": record.model_dump(mode="json"),
            # A loss does not lower the ladder: whoever signs the next rung is shown it, and the
            # checkpoint they sign comes after it in the evidence.
            **self._told(session),
            "checkpoint_seq": checkpoint.seq,
            "request": data.decode("ascii"),
        }

    def submit_approval(self, args: Mapping[str, object]) -> object:
        _keys(args, "session_id", "proposal_id", "request", "signatures")
        session_id, _, engine = self._open(args)
        proposal_id = _text(args, "proposal_id", PROPOSAL_ID)
        approvals = [_approval(args)]
        try:
            decision = engine.decide(proposal_id, approvals)
        except NoOpenProposal:
            raise RequestRefused("no_proposal") from None
        except DecisionRefused as exc:
            raise RequestRefused(exc.reason) from None
        executing = signed = decision.outcome is Outcome.EXECUTE and decision.requires_signature
        summary = _decision(decision)
        self._outcome(session_id, proposal_id, decision=summary, action=None)
        if executing:
            self._outcome(session_id, proposal_id, action={"status": "running"})

            def act() -> None:
                refused = self._act(session_id, engine, decision, approvals)
                if refused is not None:
                    self._not_settled(session_id, engine, decision, "start", refused)
                    engine.notify_signature(proposal_id, refused)

            if not self._start(session_id, act):
                executing = False
                self._refused(session_id, proposal_id, THREAD_NOT_STARTED)
                self._not_settled(session_id, engine, decision, "start", THREAD_NOT_STARTED)
                engine.notify_signature(proposal_id, THREAD_NOT_STARTED)
        answer = {**summary, "executing": executing}
        if decision.outcome is Outcome.EXECUTE and not executing:
            # Not used either way: the engine runs it, or no thread started and it can be sent again.
            answer["not_executing"] = THREAD_NOT_STARTED if signed else RUN_BY_POLICY
        return answer

    # --- by policy, with no signature (ADR-007) ---

    def settle(self, session_id: str) -> None:
        """Decide the open proposal of a promoted session and start it if the decision is to execute
        and asks for no signature (``EngineSessions.settle_with``).

        Each proposal is taken once: a promotion and a turn of the detectors that come together
        start one action. It is given back, ``MAX_AUTOMATIC_TRIES`` times, only when nothing was
        authorized; then it is decided again, so a release or an abort that came first counts.
        When the tries run out, and when the action was authorized and did not hold, the proposal
        needs a signature (``submit_approval``): there is always somebody who can contain."""
        session, engine = self._sessions.session(session_id), self._sessions.engine(session_id)
        proposal = None if session is None else session.current_proposal
        if session is None or engine is None or proposal is None:
            return
        proposal_id = proposal.proposal_id
        with self._lock:
            taken = self._taken.setdefault(session_id, set())
            tries = self._tries.setdefault(session_id, {})
            if proposal_id in taken or tries.get(proposal_id, 0) >= MAX_AUTOMATIC_TRIES:
                return
            taken.add(proposal_id)
        try:
            decision = engine.decide(proposal_id)
        except SessionBusy:  # its CCHIA pass runs: not a try
            with self._lock:
                taken.discard(proposal_id)
            return
        except Exception as exc:  # noqa: BLE001 - the detectors' turns and the promotion go on
            logger.error("%s: %s not decided: %s", session_id, proposal_id, type(exc).__name__)
            self._give_back(session_id, engine, proposal_id, NOT_DECIDED)
            return
        self._outcome(session_id, proposal_id, decision=_decision(decision), action=None)
        if decision.outcome is not Outcome.EXECUTE and _no_signature_runs(decision):
            logger.error("%s: %s: nothing runs it", session_id, decision.decision_id)
            engine.notify_not_run(proposal_id, decision.reasons)
            return
        if decision.requires_signature:  # nobody else says that it waits for a person
            engine.notify_signature(proposal_id, _why_signed(decision))
            return
        refusal = self._sessions.contain_refusal(session_id)
        if refusal is not None:
            self._outcome(
                session_id, proposal_id, action={"status": "not_started", "detail": refusal}
            )
            self._not_started(session_id, engine, decision, refusal)
            if refusal == CONTAIN_GRANT_UNKNOWN:
                self._give_back(session_id, engine, proposal_id, refusal)
            else:
                self._over(session_id, engine, proposal_id, refusal)
            return
        self._outcome(session_id, proposal_id, action={"status": "running"})
        if not self._start(session_id, lambda: self._by_policy(session_id, engine, decision)):
            self._refused(session_id, proposal_id, THREAD_NOT_STARTED)
            self._not_run(session_id, engine, decision, THREAD_NOT_STARTED)

    def _start(self, session_id: str, job: Callable[[], None]) -> bool:
        """Whether the action's thread started. It never raises: what was accepted stays so."""
        try:
            self._run(job)
        except Exception as exc:  # noqa: BLE001 - as many threads as the system has, or no memory
            logger.error("%s: no thread for an action: %s", session_id, type(exc).__name__)
            return False
        return True

    def _refused(self, session_id: str, proposal_id: str, reason: str) -> None:
        self._outcome(session_id, proposal_id, action={"status": "refused", "detail": reason})

    def _by_policy(self, session_id: str, engine: PolicyEngine, decision: Decision) -> None:
        refused = self._act(session_id, engine, decision, [])
        if refused is not None:
            self._not_run(session_id, engine, decision, refused)

    def _not_run(
        self, session_id: str, engine: PolicyEngine, decision: Decision, reason: str
    ) -> None:
        self._not_started(session_id, engine, decision, reason)
        self._give_back(session_id, engine, decision.proposal_id, reason)

    def _give_back(
        self, session_id: str, engine: PolicyEngine, proposal_id: str, reason: str
    ) -> None:
        """One try less, with nothing authorized; after the last one a person must sign."""
        with self._lock:
            tries = self._tries.setdefault(session_id, {})
            tries[proposal_id] = tries.get(proposal_id, 0) + 1
            last = tries[proposal_id] >= MAX_AUTOMATIC_TRIES
            if not last:
                self._taken.setdefault(session_id, set()).discard(proposal_id)
        if last:
            self._over(session_id, engine, proposal_id, reason)

    @staticmethod
    def _over(session_id: str, engine: PolicyEngine, proposal_id: str, reason: str) -> None:
        logger.error("%s: %s needs a signature: %s", session_id, proposal_id, reason)
        try:
            engine.automatic_over(proposal_id, reason)
        except Exception as exc:  # noqa: BLE001 - it closed or moved on meanwhile
            logger.warning("%s: not written: %s", session_id, type(exc).__name__)
        else:
            engine.notify_signature(proposal_id, reason)

    @staticmethod
    def _not_started(
        session_id: str, engine: PolicyEngine, decision: Decision, reason: str
    ) -> None:
        logger.error("%s: %s not run by policy: %s", session_id, decision.decision_id, reason)
        try:
            engine.not_started(decision, reason)
        except Exception as exc:  # noqa: BLE001 - a closed session: its evidence says why
            logger.warning("%s: not written: %s", session_id, type(exc).__name__)

    @staticmethod
    def _not_settled(
        session_id: str, engine: PolicyEngine, decision: Decision, stage: str, reason: str
    ) -> None:
        logger.error("%s: %s: %s: %s", session_id, decision.decision_id, stage, reason)
        try:
            engine.not_settled(decision, stage, reason)
        except Exception as exc:  # noqa: BLE001 - a closed session: its evidence says why
            logger.warning("%s: not written: %s", session_id, type(exc).__name__)

    def _tell(
        self,
        session_id: str,
        engine: PolicyEngine,
        moment: str,
        decision: Decision,
        action: Mapping[str, object] | None,
    ) -> None:
        engine.notify_action(moment, decision, action)
        try:
            self._notice(session_id, moment, decision, action)
        except Exception as exc:  # noqa: BLE001 - whoever is told never stops an action
            LINES.put(logging.ERROR, f"{session_id}: the notice failed: {type(exc).__name__}")
            engine.notice_failed(moment, CHANNEL_FAILED)

    def _act(
        self,
        session_id: str,
        engine: PolicyEngine,
        decision: Decision,
        approvals: list[ApprovalRequest],
    ) -> str | None:
        """Execute ``decision`` with the approvals it was decided on, then verify it. Returns why
        it did not start, with nothing authorized, or None. Every other end is in the evidence,
        the session's status and the notice (``ended``), and it never raises."""
        proposal_id = decision.proposal_id
        authorized: list[bool] = []

        def told() -> None:
            authorized.append(True)
            self._tell(session_id, engine, AUTHORIZED, decision, None)

        def ended(action: Mapping[str, object]) -> None:
            self._outcome(session_id, proposal_id, action=action)
            self._tell(session_id, engine, ENDED, decision, action)

        try:
            result = engine.execute(decision, approvals, on_authorized=told)
        except Exception as exc:  # noqa: BLE001 - the action's thread must report, never die
            reason = exc.reason if isinstance(exc, DecisionRefused) else ACTION_ERROR
            if not authorized:
                self._refused(session_id, proposal_id, reason)
                return reason
            self._not_settled(session_id, engine, decision, "execute", reason)
            ended({"status": "error", "detail": reason})
            return None
        action: dict[str, object] = {
            "status": "finished",
            "ok": result.ok,
            "detail": result.detail,
            "action": result.action.value,
        }
        try:
            verified = engine.verify(decision)
        except Exception as exc:  # noqa: BLE001
            reason = exc.reason if isinstance(exc, DecisionRefused) else ACTION_ERROR
            self._not_settled(session_id, engine, decision, "verify", reason)
            action["verification"] = reason if isinstance(exc, DecisionRefused) else "error"
            ended(action)
            return None
        action["verification"] = (
            "unverified" if not verified.checked else "held" if verified.held else "failed"
        )
        action |= {
            "code": verified.code,
            "rung": int(verified.rung),  # the one reached: 2 for a suspend that only isolated
            "suspension": verified.suspension,
        }
        if verified.held:
            try:
                engine.continue_hunt(decision)  # where it can be released, or go up a rung
            except Exception as exc:  # noqa: BLE001 - it stays contained: a close concludes it
                with self._lock:
                    self._held[session_id] = decision
                if not isinstance(exc, DecisionRefused):
                    self._not_settled(session_id, engine, decision, "continue", ACTION_ERROR)
        ended(action)
        return None


def operator_handlers(operations: Operations) -> dict[str, Handler]:
    """The operator's commands, as the engine socket answers them."""
    return busy_as_a_code(
        {
            "session.open": operations.open,
            "session.sensors_ready": operations.sensors_ready,
            "session.status": operations.status,
            "session.close": operations.close,
            "session.extension_request": operations.extension_request,
            "session.extend": operations.extend,
            "session.promotion_request": operations.promotion_request,
            "session.promote": operations.promote,
            "session.release_request": operations.release_request,
            "session.release": operations.release,
            "proposals.list": operations.proposals,
            "proposals.show": operations.show,
            "proposals.submit_approval": operations.submit_approval,
        }
    )
