# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The signed release of a containment (ADR-016 item 9, D14): always available to a person while
the session lives, never to the controller.

``HuntSession`` inherits it. It mirrors ``promote``: the state is checked under the lock, the
verifier runs outside it, and the release is taken under the lock again only if nothing moved.

* ``engine_release`` takes ``release``, a self-loop on ``observing`` and on ``proposal``, for the
  bound engine and one signed ``release_containment`` payload, which names the session, the
  decisions whose actions may be in place (``applied``) and the pod they were applied to: the uid in
  the evidence, so it is good after the pod was replaced. It writes ``release_started`` and answers a
  ``ReleasePlan``: what the evidence says has to be undone. The release never passes through
  ``verifying``, and while it runs no action is authorized and no other release starts.
* **What has to be undone** comes from what the session itself recorded (``action_finished``), never
  from the cluster: whether a stopper may have signalled, and for each pin the prior value of the
  first one that recorded it since it was last released. A pin found in place (``*_pin_present``)
  never gives a prior value. A pin whose prior value nobody recorded has none, and the plan says
  which of them may be there all the same (``uncertain``): a suspension whose answer was lost, or
  does not say what that pin did. While one is, an object found already held is no prior value: it
  may be our own pin. The same answers say on which objects the Flux annotation is ours (``gitops``):
  one that was there before is never removed.
* **A close that cuts a release** (an abort, the TTL) writes ``release_partial`` with ``known:
  false`` before ``containment_active``: any of it may be undone, so nothing is listed as verified.
* ``engine_released`` writes how it ended. ``containment_released`` only if every one of
  ``RELEASE_STEPS`` was done: the verified rung is 0 again and nothing is left in
  ``containment_active``. Anything else is ``release_partial`` with the steps done, and one with no
  usable answer says ``known: false``: some of it may be undone. Either way nothing that was, or may
  have been, undone is still said to be verified, and the verified rung is 0 as soon as the
  isolation or the suspension may be gone. Each new attempt needs a new signature.
* **It stops the automatic rungs of the session** (``automatic_stopped``) from the moment it is
  accepted, complete or not: rungs 1 and 2 need a signature for each containment from then on.
* ``engine_release_checked`` writes what is seen after it (``release_rechecked``).

A refusal writes ``release_rejected`` with its code, within the caps of the no-proposal key and of
the session, as a promotion's does.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, NoReturn, TypeVar, cast

from bladerunner.hunt.lifecycle import Event, State

if TYPE_CHECKING:
    import threading
    from datetime import datetime

    from bladerunner.hunt.gate import EngineBinding
    from bladerunner.hunt.proposals import ApprovalRequest, TargetRef
    from bladerunner.hunt.session import Mode, SessionInfo

    T = TypeVar("T")

# What a release verifier returns: the principals that signed, or None if it was not accepted.
ReleaseVerifier = Callable[["SessionInfo", str, "ApprovalRequest"], "tuple[str, ...] | None"]
RELEASE_TYPES: Final = (
    "release_started",
    "containment_released",
    "release_partial",
    "release_rejected",
    "release_rechecked",
)
# In this order: the agent resumes while it is still isolated, and one step opens the network.
RELEASE_STEPS: Final = ("resume", "policy", "label", "gitops", "deployment", "hpa")
# Why a release was refused, besides the codes the engine gives and the verifier's own.
SESSION_CLOSED: Final = "session_closed"
NOT_RELEASABLE: Final = "not_releasable"  # detail: the state
NO_RELEASE_VERIFIER: Final = "no_release_verifier"
NOTHING_APPLIED: Final = "nothing_applied"
RELEASE_IN_PROGRESS: Final = "release_in_progress"
SIGNATURE_REJECTED: Final = "signature_rejected"
# How a release stands, in ``HuntSession.release`` and in each entry of ``containment_active``.
STARTED: Final = "started"
PARTIAL: Final = "partial"
UNKNOWN: Final = "unknown"
RELEASED: Final = "released"
# The status of an entry that rested on something a release undid, or may have.
RELEASE_PARTIAL: Final = "release_partial"

_PINS: Final = ("deployment", "hpa")
_PRIOR: Final = re.compile(r"(deployment|hpa)_prior_[a-z_]{1,48}")
_GITOPS: Final = re.compile(r"(deployment|hpa)_gitops_held")  # ours: ``k8s.gitops``
_SCALE: Final = re.compile(r"(deployment)_replicas_\d+|(hpa)_bounds_\d+_\d+")
_HELD_BEFORE: Final = re.compile(
    r"deployment_prior_paused|hpa_prior_\w*_disabled\w*"
)  # in part too
# What a pin answers when it certainly is not in place: any other answer with no prior value may be.
_NOT_PINNED: Final = ("pin_not_applicable", "pin_reverted", "pin_refused")
_CHANGED: Final = {"deployment": "deployment_replicas_changed", "hpa": "hpa_bounds_changed"}


class ReleaseRejected(Exception):
    """The release was refused and nothing was undone. Its text is a fixed code."""


@dataclass(frozen=True)
class ReleasePlan:
    """What an accepted release has to undo, as the session recorded it."""

    release_id: str
    target: TargetRef
    principals: tuple[str, ...]
    signal: bool  # a stopper may have signalled and no resume was seen done since
    deployment: str | None  # the note of the prior value, None when none is known
    hpa: str | None
    uncertain: tuple[str, ...] = ()  # pins that may be in place though no answer says so
    gitops: tuple[str, ...] = ()  # the objects whose Flux annotation is ours
    gitops_uncertain: tuple[str, ...] = ()  # and those where it may be: an answer was lost


class _Release:
    """How a containment is released. Mixed into ``HuntSession``."""

    _verify_release: ReleaseVerifier | None = None
    _releasing: str | None = None  # the id of the release that runs
    _release: dict[str, object] | None = None  # how the last one ended, for the operator
    _touched: frozenset[str] = frozenset()  # the decisions that were, or may have been, applied
    _signal: bool = False
    _released_at = 0  # the event that says the last signed release was accepted
    _priors: Mapping[str, str] = {}
    _uncertain: frozenset[str] = frozenset()
    _gitops: frozenset[str] = frozenset()
    _gitops_doubt: frozenset[str] = frozenset()
    _scales: Mapping[str, str] = {}  # the replicas and the bounds the first pins found
    _contained: TargetRef | None = None  # what the first action of the containment was applied to

    if TYPE_CHECKING:  # what the session defines
        _lock: threading.RLock
        _info: SessionInfo
        _expires_at: datetime
        _transitions: int
        _decisions: int
        _position: State
        _containment: list[dict[str, object]]
        _highest_verified: int
        _failed_rung: int | None
        _unsettled: frozenset[str]
        _recorder: _session.Recorder

        @property
        def mode(self) -> Mode: ...
        def _run(
            self, operation: Callable[[], T], rejection: type[Exception], *, wait: bool = False
        ) -> T: ...
        def _current(self) -> State: ...
        def _apply_ttl(self) -> None: ...
        def _check_binding(self, binding: object, actor: str, step: str) -> None: ...
        def _refuse(self, reason: str, actor: str, step: str) -> NoReturn: ...
        def _advance(
            self,
            event: Event,
            actor: str,
            detail: str = "",
            request: tuple[Event, str, str] | None = None,
            extra: Mapping[str, object] | None = None,
        ) -> None: ...
        def _write(
            self,
            source: str,
            type: str,
            payload: object,
            target: State | None = None,
            observed: Mapping[str, object] | None = None,
        ) -> str: ...
        def _within_caps(self, key: str | None) -> bool: ...
        def _suppress_rejection(self) -> None: ...
        def _charge_rejection(self, key: str | None) -> None: ...
        def _record_rejection(
            self, type: str, reason: str, actor: str, detail: str = ""
        ) -> None: ...

    def bind_release_verifier(self, verifier: ReleaseVerifier) -> None:
        """Set what checks a release's signature. Once: a second call raises ``RuntimeError``."""
        if not callable(verifier):
            raise TypeError("the release verifier must be callable")
        with self._lock:
            if self._verify_release is not None:
                raise RuntimeError("the session already has a release verifier")
            self._verify_release = verifier

    @property
    def applied(self) -> tuple[str, ...]:
        """The decisions whose actions were, or may have been, applied and were not released: what
        a release names."""
        with self._lock:
            return tuple(str(entry["decision_id"]) for entry in self._in_place())

    @property
    def automatic_stopped(self) -> bool:
        """Whether a signed release was accepted in this session, complete or not: rungs 1 and 2
        need a signature from then on (``policy.engine``)."""
        return self._released_at > 0

    @property
    def released_at(self) -> int:
        """The number of the event that says the last signed release was accepted; 0 without any.
        What was observed before it is what that person released."""
        return self._released_at

    @property
    def in_place(self) -> bool:
        """Whether a containment is applied that no release undid any part of."""
        with self._lock:
            return any(entry["status"] != RELEASE_PARTIAL for entry in self._in_place())

    @property
    def contained(self) -> TargetRef | None:
        """The pod those actions were applied to, as it was then; None with nothing applied."""
        with self._lock:
            return self._contained if self.applied else None

    @property
    def release(self) -> dict[str, object] | None:
        """How the last release of the containment in place stands, or ended; None without one.
        A copy."""
        with self._lock:
            return copy.deepcopy(self._release)

    def engine_release(
        self, binding: EngineBinding, *, actor: str, approval: ApprovalRequest
    ) -> ReleasePlan:
        """Take ``release`` if ``approval`` is a valid signed release of what is applied, and
        answer what to undo. Raises ``ReleaseRejected`` with nothing undone."""
        _session._require_text("actor", actor)
        recorded = _session._recordable(actor)  # the verifier needs the real one
        verifier, before = self._run(
            lambda: self._start_release(binding, recorded), ReleaseRejected
        )
        # Outside the lock, as ``promote``: a slow or hung verifier must never block an abort.
        try:
            principals = verifier(self._info, actor, approval)
        except Exception as exc:  # noqa: BLE001 - whatever it is, nothing is released
            name = type(exc).__name__  # only its type: the message could hold the signature
            _session.logger.error(
                "%s: the release verifier failed: %s", self._info.session_id, name
            )
            principals = None
        with self._lock:
            plan = self._run(
                lambda: self._take_release(binding, recorded, approval, principals, before),
                ReleaseRejected,
            )
            if self._current() is State.CLOSED:
                raise ReleaseRejected(SESSION_CLOSED)
            return plan

    def refuse_release(self, reason: str, actor: str) -> NoReturn:
        """Record that the engine refused a release for ``reason`` (a fixed code) before its
        signature was checked, within the caps of rejections, and raise ``ReleaseRejected``."""
        _session._require_text("actor", actor)
        if type(reason) is not str or not _session._CODE.fullmatch(reason):
            raise ValueError("reason must be an identifier code")
        recorded = _session._recordable(actor)
        self._run(lambda: self._reject_release(reason, recorded), ReleaseRejected)
        raise ReleaseRejected(reason)  # pragma: no cover - _reject_release raised it

    def engine_released(
        self,
        binding: EngineBinding,
        release_id: str,
        *,
        actor: str,
        detail: str,
        steps: Sequence[Mapping[str, object]],
        lifted: frozenset[str] = frozenset(),
        notes: Sequence[str] = (),
        known: bool = True,
    ) -> bool:
        """Write how the release ``release_id`` ended and answer whether it is complete.

        ``steps`` are those that were tried, in order, each with its ``step`` (``RELEASE_STEPS``),
        its ``code`` and whether it was ``done``; ``lifted``, the parts of the containment that do
        not hold any more because of it (``engine_gate.LOST_PARTS``); ``known`` is False when no
        usable answer came, so any of it may be undone. See the module."""
        _session._require_text("actor", actor)
        actor = _session._recordable(actor)
        codes = (detail, *notes)
        if any(type(code) is not str or not _session._CODE.fullmatch(code) for code in codes):
            raise ValueError("detail and notes must be identifier codes")
        if not lifted <= set(engine_gate.LOST_PARTS):
            raise ValueError("unknown part of a containment")
        tried = _checked_steps(steps)
        ended: dict[str, object] = {
            "actor": actor,
            "release_id": release_id,
            "detail": detail,
            "known": known is True,
            "steps": tried,
            "notes": list(notes),
        }
        # The end of a release already accepted: it waits for a CCHIA pass, as a grant's answer.
        return self._run(
            lambda: self._released(binding, release_id, actor, ended, tried, lifted),
            _session.TransitionRejected,
            wait=True,
        )

    def engine_release_checked(
        self, binding: EngineBinding, release_id: str, *, actor: str, says: Mapping[str, object]
    ) -> None:
        """Write ``release_rechecked``: what was seen after the release ``release_id`` ended
        (``says``, plain JSON), which ``release`` then says too."""
        _session._require_text("actor", actor)
        actor = _session._recordable(actor)
        plain = cast("dict[str, object]", _session._plain_json(dict(says), "says"))
        self._run(
            lambda: self._release_checked(binding, release_id, actor, plain),
            _session.TransitionRejected,
            wait=True,
        )

    # --- Everything below runs inside _run ---

    def _note_applied(
        self,
        decision_id: str,
        target: TargetRef,
        notes: Sequence[str],
        signal: bool | None,
    ) -> None:
        """Keep what a release has to undo of an action that just finished and was, or may have
        been, applied (``engine_finish``)."""
        self._touched |= {decision_id}
        if self._contained is None:
            self._contained = target
        self._signal = self._signal or signal is True
        found = dict(self._priors)
        for note in notes:
            prior = _PRIOR.fullmatch(note)
            if prior is None or f"{prior.group(1)}_pin_present" in notes:
                continue  # a pin that was there already never says what was before it
            if _HELD_BEFORE.fullmatch(note) and prior.group(1) in self._uncertain:
                continue  # held by our own pin, for all we know
            found.setdefault(prior.group(1), note)
        self._priors = found
        self._scales = {**_scales(notes), **self._scales}
        ours = {m.group(1) for m in map(_GITOPS.fullmatch, notes) if m is not None}
        self._gitops |= ours
        if signal is not None:  # a suspension, the only action that pins
            for pin in _PINS:
                if not any(f"{pin}_{code}" in notes for code in _NOT_PINNED):
                    self._uncertain |= {pin}
                if not any(f"{pin}_{code}" in notes for code in (*_NOT_PINNED, "pin_present")) and (
                    not any(note.startswith(f"{pin}_prior_") for note in notes)
                ):
                    self._gitops_doubt |= {pin}
        self._uncertain -= set(found)
        # Only an answer that wrote it on an object that had none settles whose it is: a later one
        # that knows the pin may have found our own annotation there.
        self._gitops_doubt -= ours

    def _start_release(
        self, binding: object, actor: str
    ) -> tuple[ReleaseVerifier, tuple[datetime, int]]:
        verifier = self._check_releasable(binding, actor)
        return verifier, (self._expires_at, self._transitions)

    def _check_releasable(self, binding: object, actor: str) -> ReleaseVerifier:
        self._apply_ttl()
        if self._current() is State.CLOSED:
            self._reject_release(SESSION_CLOSED, actor)
        self._check_binding(binding, actor, "release")
        state = self._current()
        if (state, Event.RELEASE) not in _session.TRANSITIONS:
            self._reject_release(NOT_RELEASABLE, actor, state.value)
        if not self.applied or self._contained is None:
            self._reject_release(NOTHING_APPLIED, actor)
        if self._releasing is not None:
            self._reject_release(RELEASE_IN_PROGRESS, actor)
        verifier = self._verify_release
        if verifier is None:
            self._reject_release(NO_RELEASE_VERIFIER, actor)
        return verifier

    def _take_release(
        self,
        binding: object,
        actor: str,
        approval: ApprovalRequest,
        principals: tuple[str, ...] | None,
        before: tuple[datetime, int],
    ) -> ReleasePlan:
        self._check_releasable(binding, actor)
        # As a promotion: what changed the session since the settlement is not what was signed.
        if principals is not None and self._expires_at != before[0]:
            self._reject_release("wrong_session_expiry", actor)
        if principals is not None and self._transitions != before[1]:
            self._reject_release("transitions_since", actor)
        if principals is None:
            self._reject_release(SIGNATURE_REJECTED, actor)
        contained, applied = cast("TargetRef", self._contained), list(self.applied)
        release_id = f"dc-{self._decisions + 1}"
        plan = ReleasePlan(
            release_id,
            contained,
            tuple(principals),
            self._signal,
            self._priors.get("deployment"),
            self._priors.get("hpa"),
            tuple(pin for pin in _PINS if pin in self._uncertain),
            tuple(pin for pin in _PINS if pin in self._gitops),
            tuple(pin for pin in _PINS if pin in self._gitops_doubt - self._gitops),
        )
        head = json.loads(approval.payload)["evidence"]  # canonical and checked by the verifier
        started = {
            "actor": actor,
            "release_id": release_id,
            "principals": list(principals),
            "payload_sha256": hashlib.sha256(approval.payload).hexdigest(),
            "signed_head": {"seq": head["seq"], "sha256": head["sha256"]},
            "applied": applied,
            "target_uid": contained.uid,
            "signal": plan.signal,
            "priors": {pin: self._priors.get(pin) for pin in _PINS},
            "uncertain": list(plan.uncertain),
            "gitops": list(plan.gitops),
            "gitops_uncertain": list(plan.gitops_uncertain),
            "scales": dict(self._scales),
            "automatic": "signature_required",  # rungs 1 and 2, in this session, from now on
        }
        self._advance(Event.RELEASE, actor, release_id, extra={"release_id": release_id})
        self._decisions += 1
        self._releasing = release_id
        self._write(_session._SESSION, "release_started", started)
        self._released_at = self._recorder.chain_head()[0]
        self._release = {"release_id": release_id, "state": STARTED, "steps": []}
        for entry in self._in_place():
            entry["release"] = STARTED
        return plan

    def _in_place(self) -> list[dict[str, object]]:
        return [entry for entry in self._containment if entry["decision_id"] in self._touched]

    def _released(
        self,
        binding: object,
        release_id: str,
        actor: str,
        ended: dict[str, object],
        tried: list[dict[str, object]],
        lifted: frozenset[str],
    ) -> bool:
        self._apply_ttl()
        self._check_binding(binding, actor, "released")
        if self._current() is State.CLOSED:
            self._refuse("the session is closed", actor, "released")
        if release_id != self._releasing:
            self._refuse("no release of this session with that id runs", actor, "released")
        known = ended["known"] is True
        # Somebody else's change of the scale is left as it is, and said: only of what was read.
        now = _scales(cast("list[str]", ended["notes"]))
        changed = [_CHANGED[p] for p in _PINS if p in now and now[p] != self._scales.get(p, now[p])]
        ended["notes"] = [*cast("list[str]", ended["notes"]), *(changed if known else ())]
        finished = [str(step["step"]) for step in tried if step["done"] is True]
        complete = known and finished == list(RELEASE_STEPS)
        kind = "containment_released" if complete else "release_partial"
        self._write(_session._SESSION, kind, ended)
        self._releasing = None
        state = RELEASED if complete else PARTIAL if known else UNKNOWN
        self._release = {
            "release_id": release_id,
            "state": state,
            "detail": ended["detail"],
            "steps": tried,
            "notes": ended["notes"],
        }
        if known and "resume" in finished:
            self._signal = False
        if known:
            self._priors = {p: note for p, note in self._priors.items() if p not in finished}
            self._scales = {p: note for p, note in self._scales.items() if p not in finished}
            self._uncertain -= set(finished)
            if "gitops" in finished:
                self._gitops = self._gitops_doubt = frozenset()
        if complete:
            untouched = [e for e in self._containment if e["decision_id"] not in self._touched]
            self._containment, self._touched = untouched, frozenset()
            self._contained = None
            self._unsettled = frozenset()
            self._failed_rung = None
        else:
            self._partly(state, lifted if known else frozenset(engine_gate.LOST_PARTS))
        if complete or not known or lifted & {"isolation", "suspension"}:
            self._highest_verified = 0
        return complete

    def _listed(self) -> list[dict[str, object]]:
        """The lines of ``containment_active`` of a session that closes now. See the module."""
        if self._releasing is not None:
            release = {"release_id": self._releasing, "detail": SESSION_CLOSED}
            ended = {"actor": "session", "known": False, "steps": [], "notes": [], **release}
            self._write(_session._SESSION, "release_partial", ended)
            self._releasing = None
            self._release = {**release, "state": UNKNOWN, "steps": [], "notes": []}
            self._partly(UNKNOWN, frozenset(engine_gate.LOST_PARTS))
        return [dict(entry) for entry in self._containment]

    def _partly(self, state: str, lifted: frozenset[str]) -> None:
        for entry in self._in_place():
            entry["release"] = state
            if lifted:
                before = cast("list[str]", entry.get("lifted", []))
                entry["lifted"] = sorted({*before, *lifted})
            if any(engine_gate._depends(entry, part) for part in lifted):
                entry["status"] = RELEASE_PARTIAL
                entry.pop("doubt", None)

    def _release_checked(
        self, binding: object, release_id: str, actor: str, says: dict[str, object]
    ) -> None:
        self._apply_ttl()
        self._check_binding(binding, actor, "release_rechecked")
        if self._current() is State.CLOSED:
            self._refuse("the session is closed", actor, "release_rechecked")
        last = self._release
        if last is None or last["release_id"] != release_id or self._releasing is not None:
            self._refuse("not the last release of this session", actor, "release_rechecked")
        payload = {**says, "actor": actor, "release_id": release_id}
        self._write(_session._SESSION, "release_rechecked", payload)
        last["seen"] = says

    def _reject_release(self, reason: str, actor: str, detail: str = "") -> NoReturn:
        """Record why, within the caps of the no-proposal key and the session, and raise."""
        if self._current() is not State.CLOSED and not self._within_caps(None):
            self._suppress_rejection()
        else:
            self._record_rejection("release_rejected", reason, actor, detail)
            self._charge_rejection(None)
        raise ReleaseRejected(reason)


def _scales(notes: Sequence[str]) -> dict[str, str]:
    found = {note: _SCALE.fullmatch(note) for note in notes}
    return {str(m.group(1) or m.group(2)): note for note, m in found.items() if m is not None}


def _checked_steps(steps: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    """``steps`` as plain JSON, in the order of ``RELEASE_STEPS`` and each once, or
    ``ValueError``."""
    found: list[dict[str, object]] = []
    for step in steps:
        values: Any = dict(step)
        if (
            set(values) != {"step", "code", "done"}
            or values["step"] not in RELEASE_STEPS
            or type(values["code"]) is not str
            or not _session._CODE.fullmatch(values["code"])
            or type(values["done"]) is not bool
        ):
            raise ValueError("a step of a release has its step, its code and whether it was done")
        found.append(values)
    order = [RELEASE_STEPS.index(str(step["step"])) for step in found]
    if order != sorted(set(order)):
        raise ValueError("the steps of a release are in its order, each once")
    return found


# Last: the session module imports this one.
from bladerunner.hunt import engine_gate
from bladerunner.hunt import session as _session
