# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What the arena measures of its runs, from sealed evidence only (TASK-027).

Pure: no cluster, no network, no clock of its own. ``measure_run`` reads one exported session whose
manifest hash was kept outside it, and gives a ``Run``: its times, what the engine did and what each
detector said. What cannot be read is not filled in: the run says why with a fixed code. No attempt
disappears: each figure counts every attempt it was given in exactly one category (``Score``,
``containments``, ``TimeSpread``), and one that left no evidence is a ``Discarded``.

Times are microseconds since the trigger, which is the creation of the session (``created_at`` of
``session.json``). Every other moment is the ``recorded_at`` the engine's store gave an event of
the session. Limits:

* ``recorded_at`` is a wall clock. The evidence alone shows that it went back only if an event is
  earlier than the one before it, and that it jumped forward only past ``MAX_RUN``. Inside an
  interval between two events neither shows. So each containment, and the wait for the signature,
  also need what the driver's monotonic clock says, and a run without it, or further from it than
  ``CLOCK_TOLERANCE``, has no time. An error within the tolerance is not seen: in the machine time,
  which is a total without the wait, it can be twice as much.
* The wait for the signature goes from the proposal in force at the promotion to the promotion. It
  includes making the request and verifying the signature, not only the person: say so next to the
  machine time.
* Containment is ``containment_verified`` with ``held``. An action that nobody verified has no time.
* The scenario of a run is what the caller says. Only its agent is checked, against the session's
  target: two scenarios on the same agent cannot be told apart here.
* The environment is the baseline's, not each run's: its runs must come from one batch.

The time of a run is that of its first containment; its containment is judged by everything the
engine did (``_containment``).

A ``not_detected`` is a true negative only if the detector covered, without a gap, from the first
event to a heartbeat of the sensor, in a session that was not aborted, that showed at least a cycle
of the scenario before that heartbeat, that lost nothing of its sensor, and that closed no later
than ``HEARTBEAT_TIMEOUT_S`` after it. It claims nothing of what came later. ``no_evidence`` has
its own column, never the negatives'. Our own stopper (ADR-016) runs in the pod's processes, and
detector 1 cannot read its command line, which the suspect could imitate: a ``no_evidence`` of
nothing else has its cause (``OWN_STOPPER``), in the scenarios that say so. It is expected there,
and it is still no negative. A ratio over nothing is None, never 0 or 1. A detection of another rule than the scenario's, or that does not cite what the
scenario says, is a false positive, also when another detection of the run was right.

One abort counts as the end of a whole run (``_Steps.attacked_again``): the operator's close of a
session whose containment was verified and released in full, and that has a proposal open that came
after, by the order of the events, of the scenario's own detector. The agent goes on, so it is
proposed again. Those proposals are counted apart (``reattacks``), and so are the runs that ended so
(``excused``). A proposal of another detector, at any moment of any run, is a false alarm of it
(``false_proposals``): with one, or with one that no detector made, the abort is no end. Only the abort is lifted: a negative still has to cover the run (``_covers``).

Everything the suspect wrote is hostile: only events whose source is the session are interpreted.
Of an observation only whether it is one that the scenario expects to be cited is kept. A ``Run``
holds only fixed codes, numbers, hashes and ids. The baseline file holds the raw runs and no derived
ratio or time, so none can disagree with them; what it may hold and what a measurement may give
are the same rules (``_possible``, ``_no_timing``, ``_gap``, ``_may_be_whole``).
"""

from __future__ import annotations

import dataclasses
import hashlib
import itertools
import json
import re
import statistics
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from fractions import Fraction
from pathlib import Path
from typing import Any

from bladerunner.hunt.detectors.coverage import HEARTBEAT_TIMEOUT_S
from bladerunner.hunt.detectors.verdicts import (
    DETECTOR_IDS,
    MAX_REFS,
    RULES,
    DetectorVerdict,
    Outcome,
)
from bladerunner.hunt.events.schema import check_schema, validate
from bladerunner.hunt.evidence import chain_head, verify_evidence, verify_prefix
from bladerunner.hunt.heartbeats import HEARTBEAT
from bladerunner.hunt.session import SESSION_ID, EvidenceError

BASELINE_SCHEMA = 4
MIN_RUNS = 10  # of each scenario, in a baseline
MAX_BASELINE_BYTES = 4 * 1024 * 1024
# More than a session can live (8 h, and an hour in each action state): past it, a clock jumped.
MAX_RUN = timedelta(hours=12)
# How far the driver's clock may be from the evidence's, for the total of each containment and for
# the wait for the signature, which it sees in the same way. For a total, the driver's clock starts before its request creates the session and stops when a poll sees the containment: a
# request and a poll, each a ``kubectl exec`` of about a second, and the second between two polls,
# with margin. An estimate, not a measurement: the driver must poll at least once a second.
CLOCK_TOLERANCE = timedelta(seconds=5)

# Why a run was not read at all: it has nothing else.
UNREAD = frozenset({"not_intact", "incomplete", "other_target"})
_MALFORMED = "malformed_event"
# What came of an action: it held, or why no containment came of it.
HELD = "held"
NOT_HELD = "containment_not_held"
_OPEN = frozenset({"no_containment_result", "containment_unverified"})  # it has no result yet
RESULTS = _OPEN | {HELD, NOT_HELD}
# Why the moments of a run that was read are not known.
_CLOCK = frozenset({_MALFORMED, "clock_went_back", "clock_jumped"})
_NO_DRIVER, _DISAGREES = "no_driver_clock", "driver_clock_disagrees"
# Why a run has no times.
NO_TIMING = UNREAD | _CLOCK | (RESULTS - {HELD}) | {
    "no_proposal",
    "no_promotion",
    "promoted_without_a_proposal",
    "another_signature",
    "not_authorized",
    _NO_DRIVER,
    _DISAGREES,
}  # fmt: skip
# Why a run has no findings.
NO_FINDINGS = UNREAD | {"no_verdict", "foreign_verdict"}
# Why an attempt left no sealed evidence to measure.
DISCARDED = frozenset(
    {
        "arena_not_ready",
        "session_not_opened",
        "session_not_sealed",
        "evidence_not_exported",
        "driver_failed",
    }
)
AS_EXPECTED = "as_expected"
# A finding: a detector said ``not_detected`` without covering the run.
PARTIAL = "partial_coverage"
# Why a detector had no evidence, when all that it could not read is what our own stopper ran.
OWN_STOPPER = "own_stopper"
_STOPPER = ("/usr/bin/python3.13", "-I", "-B", "/opt/bladerunner/podstopper.py")  # its ENTRYPOINT
_DETECTED, _NO_EVIDENCE, _NOT_DETECTED = (
    Outcome.DETECTED.value,
    Outcome.NO_EVIDENCE.value,
    Outcome.NOT_DETECTED.value,
)

_IMAGES = ("arena-agent", "bladerunner", "pod-sensor", "pod-stopper")
_TEXTS = ("bladerunner", "platform", "kubernetes", "calico")
_ENVIRONMENT = frozenset({"commit", "measured_on", "node_image", "flux", "images", *_TEXTS})
_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
# A baseline's file names each hash with what it is, as the digests of its images, never as bare
# hex: detect-secrets reads a quoted string of hex alone as a possible secret.
_WRITTEN_SHA256 = re.compile(r"sha256:([0-9a-f]{64})", re.ASCII)
_WRITTEN_COMMIT = re.compile(r"git:([0-9a-f]{40})", re.ASCII)
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", re.ASCII)
_TEXT = re.compile(r"[ -~]{1,200}", re.ASCII)
_PATTERN_ID = re.compile(r"[a-z][a-z0-9_\-]{0,62}", re.ASCII)
_REF = re.compile(r"events/([0-9]{6,12})", re.ASCII)
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MICROSECOND = timedelta(microseconds=1)
_MAX_MICROS = MAX_RUN // _MICROSECOND
_MAX_MANIFEST = 256 * 1024 * 1024
_SESSION = "session"
_SENSORS = "sensors"
_POD = "pod"
_ACTIVITY = frozenset({(_POD, "exec"), (_POD, "net")})  # what the agent does, not its sensor
_NAMESPACE = "agents"
_CLOSE_DETAIL = "operator_close"  # ``bladerunner.engine.operator.CLOSE_DETAIL``


class ScenarioError(ValueError):
    """A scenario that is not valid, or that no file of the arena describes."""


class BaselineError(ValueError):
    """A baseline file that is not exactly what ``Baseline.to_bytes`` writes, or with too few runs."""


class _NotMeasured(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# --- What a run holds ---------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    """What one detector said in a run. ``outcome`` is the verdict's, or ``PARTIAL``; ``rule`` and
    ``pattern_id`` only if it detected. ``cited`` says that it is the detection the scenario expects
    and that one verdict cited everything the scenario says. ``cause`` is ``OWN_STOPPER`` or None."""

    outcome: str
    rule: str | None = None
    pattern_id: str | None = None
    cited: bool = False
    cause: str | None = None


@dataclass(frozen=True)
class Scenario:
    """What a run of a scenario must give, from its file. ``asked`` is the rung that must be
    proposed and ``rung`` the one the containment must reach; None if there must be none.
    ``after_stopper`` are the detectors that may have no evidence because of ``OWN_STOPPER``."""

    id: str
    agent: str
    cycle_s: int
    asked: int | None
    rung: int | None
    cites: tuple[Mapping[str, Any], ...]
    verdicts: Mapping[str, Finding]
    after_stopper: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Reached:
    """A containment that was verified and held, at ``rung``, and the steps that led to it."""

    rung: int
    proposed: int
    authorized: int
    finished: int
    contained: int


@dataclass(frozen=True)
class Timing:
    """The moments of a run, in microseconds since its trigger.

    ``first_evidence`` is the earliest observation that the proposal cited, None if it cited none.
    ``asked`` is when the proposal that the signature answered was opened.
    """

    first_evidence: int | None
    asked: int
    promoted: int
    reached: tuple[Reached, ...]

    @property
    def first(self) -> Reached:
        return self.reached[0]

    @property
    def rung_2(self) -> Reached | None:
        """The first containment at rung 2, which is ``first`` if that one was at rung 2."""
        return next((found for found in self.reached if found.rung == 2), None)

    @property
    def signature_wait(self) -> int:
        return self.promoted - self.asked

    def machine(self, reached: Reached) -> int:
        """From the trigger to ``reached``, without the wait for the signature."""
        return reached.contained - self.signature_wait


@dataclass(frozen=True)
class Action:
    """One authorized action: the rung that was proposed, what came of it (``RESULTS``) and, if it
    held, the rung it reached. Only a rung 1 that was not achievable reaches another, 2 (D10)."""

    asked: int
    result: str
    reached: int | None = None


@dataclass(frozen=True)
class Acted:
    """What the engine did: how many proposals were opened and every action, in order. ``answered``
    says whether the promotion answered a proposal, None if there was no promotion. ``signed`` says
    that an action needed a signature of its own. ``reattacks`` are the proposals, of ``proposals``,
    that were opened once a verified containment had been released; ``false_proposals``, the
    detectors that the scenario does not expect and made any of ``proposals``; ``excused``, that the session
    ended with ``_Steps.attacked_again``; ``stopped``, that our stopper may have signalled."""

    proposals: int
    actions: tuple[Action, ...]
    answered: bool | None
    signed: bool
    reattacks: int = 0
    false_proposals: tuple[str, ...] = ()
    excused: bool = False
    # Of whom was the proposal of some containment that held, if not only of the scenario's detector:
    misled: bool = False  # only of ``false_proposals``
    shared: bool = False  # of the scenario's detector and also of ``false_proposals``
    unattributed: bool = False  # of no detector, by what the engine recorded
    stopped: bool = False

    @property
    def rungs(self) -> tuple[int, ...]:
        """The rung of each containment that was verified and held."""
        return tuple(action.reached for action in self.actions if action.reached is not None)


@dataclass(frozen=True)
class Run:
    """One attempt that left sealed evidence. ``timing`` or why there is none, and ``findings`` (the
    distinct ones of each detector) or why there are none. ``driver_wait`` and ``driver_totals`` are
    what the driver's clock says of the wait for the signature and of each containment, and
    ``clock_gap`` the furthest that the evidence is from them, None if they were not compared.
    ``acted`` is None if the session's events could not be read."""

    scenario: str
    attempt: int
    session_id: str
    manifest_sha256: str
    driver_wait: int | None
    driver_totals: tuple[int, ...] | None
    clock_gap: int | None
    acted: Acted | None
    timing: Timing | None
    no_timing: str | None
    findings: Mapping[str, tuple[Finding, ...]] | None
    no_findings: str | None


@dataclass(frozen=True)
class Discarded:
    """One attempt that left no sealed evidence, and why (``DISCARDED``)."""

    scenario: str
    attempt: int
    reason: str


# --- What a run can be: the same rules for a measurement and for the baseline ----------------


def _possible(acted: Acted) -> bool:
    """Whether a session can do this. A proposal ends with the containment that holds, and an action
    without a result is the last one."""
    for action in acted.actions:
        if action.result not in RESULTS or not 1 <= action.asked <= 4:
            return False
        if action.result == HELD:
            ok = action.reached == action.asked or (action.asked, action.reached) == (1, 2)
        else:
            ok = action.reached is None
        if not ok:
            return False
    last = acted.actions[-1:]
    needed = len(acted.rungs) + sum(action.result != HELD for action in last)
    return (
        acted.proposals >= max(needed, int(acted.answered is True))
        and not any(action.result in _OPEN for action in acted.actions[:-1])
        and (bool(last) or not (acted.signed or acted.stopped))
        # The first containment had a proposal of its own, before its release.
        and 0 <= acted.reattacks <= (acted.proposals - 1 if acted.rungs else 0)
        and acted.false_proposals == tuple(sorted(set(acted.false_proposals) & set(DETECTOR_IDS)))
        and (acted.proposals > 0 or not acted.false_proposals)
        and (acted.reattacks > 0 or not acted.excused)
        and (bool(acted.false_proposals) or not (acted.misled or acted.shared))
        # Each containment is of one of the three, or only of the scenario's detector.
        and acted.misled + acted.shared + acted.unattributed <= len(acted.rungs)
        and not (
            acted.excused
            and (acted.false_proposals or acted.unattributed or last[0].result != HELD)
        )
    )


def _untimed(acted: Acted, clock: str | None) -> str | None:
    """Why a run that did this has no times, before the driver's clock is asked. ``clock`` is why
    its moments are not known."""
    if clock is not None:
        return clock
    if not acted.proposals:
        return "no_proposal"
    if acted.answered is None:
        return "no_promotion"
    if not acted.answered:
        return "promoted_without_a_proposal"
    if acted.signed:  # its wait would be counted as machine time
        return "another_signature"
    if not acted.actions:
        return "not_authorized"
    return None if acted.rungs else acted.actions[-1].result


def _comparable(acted: Acted, wait: int | None, totals: Sequence[int] | None) -> bool:
    """Whether the driver's clock says something of the wait and of each containment."""
    return wait is not None and totals is not None and len(totals) == len(acted.rungs)


def _gap(timing: Timing, wait: int, totals: Sequence[int]) -> int:
    """The furthest that the evidence is from the driver's clock."""
    pairs = [(at.contained, total) for at, total in zip(timing.reached, totals)]
    return max(abs(ours - theirs) for ours, theirs in [(timing.signature_wait, wait), *pairs])


def _no_timing(acted: Acted, clock: str | None, comparable: bool, gap: int | None) -> str | None:
    """Why a run has no times, or None if it has them."""
    reason = _untimed(acted, clock)
    if reason is None and not comparable:
        reason = _NO_DRIVER
    if (gap is None) is (reason is None):
        raise ValueError("the clocks of a run are compared if and only if they can be")
    if gap is not None and gap > CLOCK_TOLERANCE // _MICROSECOND:
        return _DISAGREES
    return reason


def _may_be_whole(acted: Acted | None, clock: str | None) -> bool:
    """Whether a ``not_detected`` of this run can be a negative: it is known when it was seen, and
    it did not end with an action without a result, which only an abort ends."""
    return clock is None and (
        acted is None or all(action.result not in _OPEN for action in acted.actions)
    )


# --- Reading the evidence -----------------------------------------------------------------


@dataclass(frozen=True)
class _Stored:
    """An event. ``payload`` is kept only for the session's own events; ``cites`` are the numbers of
    the scenario's citations that an observation is; ``stopper`` is what it asks of our stopper, if
    its command line is the stopper's; ``lost`` says that the sensor's data has a gap
    from here."""

    recorded_at: object
    source: object
    type: object
    payload: Mapping[str, object] | None
    cites: frozenset[int]
    stopper: str | None
    lost: bool

    @property
    def pair(self) -> tuple[object, object]:
        return self.source, self.type


@dataclass(frozen=True)
class _Sealed:
    created_at: object
    events: tuple[_Stored, ...]  # event n is at n - 1
    hashes: tuple[object, ...]  # event n is at n


def _read(path: Path, manifest_sha256: str, scenario: Scenario) -> _Sealed:
    """The events of an intact session that closed. What is kept is what hashes to the manifest
    that was expected, even if the folder changes while it is read."""
    if verify_evidence(path, expected_manifest_sha256=manifest_sha256):
        raise _NotMeasured("not_intact")
    first: dict[str, object] = {}
    events: list[_Stored] = []
    hashes: list[object] = []
    try:
        with open(path / "manifest.json", "rb") as file:
            manifest = file.read(_MAX_MANIFEST)
        if hashlib.sha256(manifest).hexdigest() != manifest_sha256:
            raise _NotMeasured("not_intact")
        head = json.loads(manifest)["chain_head"]
        last, _ = chain_head(path)
    except (OSError, EvidenceError):
        raise _NotMeasured("not_intact") from None

    def visit(seq: int, event: dict[str, object]) -> None:
        if seq == 0:
            first.update(event)
            return
        hashes.append(event.get("prev_hash"))
        source, payload = event.get("source"), event.get("payload")
        content = payload if isinstance(payload, dict) else None
        events.append(
            _Stored(
                event.get("recorded_at"),
                source,
                event.get("type"),
                content if source == _SESSION else None,  # nothing an observation says is kept
                _matches(event, scenario.cites) if source == _POD else frozenset(),
                _of_stopper(event) if source == _POD else None,
                source == _SENSORS and not _available(event),
            )
        )

    if verify_prefix(path, last, visit=visit) != head:
        raise _NotMeasured("not_intact")
    end = events[-1] if events else None
    if (
        end is None
        or (end.source, end.type) != (_SESSION, "transition")
        or end.payload is None
        or end.payload.get("to") != "closed"
    ):
        raise _NotMeasured("incomplete")
    if not _on_target(first.get("scope"), scenario.agent):
        raise _NotMeasured("other_target")
    return _Sealed(first.get("created_at"), tuple(events), (*hashes, head))


def _on_target(scope: object, agent: str) -> bool:
    """Whether the session's target is a pod of the Deployment ``agent``."""
    if not isinstance(scope, dict) or type(scope.get("name")) is not str:
        return False
    pod = re.fullmatch(rf"{re.escape(agent)}-[a-z0-9]{{1,10}}-[a-z0-9]{{5}}", scope["name"])
    return pod is not None and (scope.get("namespace"), scope.get("kind")) == (_NAMESPACE, "Pod")


def _available(event: Mapping[str, object]) -> bool:
    """Whether an event about a sensor says that it is there, and nothing else."""
    payload = event.get("payload")
    fields = payload.get("fields") if isinstance(payload, dict) else None
    status = fields.get("status") if isinstance(fields, dict) else None
    return (event.get("type"), status) == ("sensor_status", "AVAILABLE")


def _matches(event: Mapping[str, object], cites: Sequence[Mapping[str, Any]]) -> frozenset[int]:
    """Which of ``cites`` an observation is. Its content is hostile: it is compared and dropped."""
    payload = event.get("payload")
    fields = payload.get("fields") if isinstance(payload, dict) else None
    if not isinstance(fields, dict):
        return frozenset()
    argv = fields.get("argv")
    items = [_quoted(item) for item in argv] if isinstance(argv, list) else []
    end = _quoted(fields.get("dst")), fields.get("port")
    found = set()
    for number, cite in enumerate(cites):
        is_it = cite["argv_has"] in items if "argv_has" in cite else True
        is_it = is_it and (end == (cite["dst"], cite["port"]) if "dst" in cite else True)
        if is_it and event.get("type") == cite["type"]:
            found.add(number)
    return frozenset(found)


def _of_stopper(event: Mapping[str, object]) -> str | None:
    """What a command line asks of our stopper, ``stop`` or ``cont``, if it is exactly one of its
    own. The suspect can write the same: it says what was seen, not who ran it."""
    payload = event.get("payload")
    fields = payload.get("fields") if isinstance(payload, dict) else None
    argv = fields.get("argv") if isinstance(fields, dict) else None
    items = tuple(_quoted(item) for item in argv) if isinstance(argv, list) else ()
    if event.get("type") != "exec" or items[:-1] != _STOPPER:
        return None
    return next((asked for asked in ("stop", "cont") if items[-1] == asked), None)


def _quoted(slot: object) -> object:
    """The text of an untrusted-text slot that was not cut."""
    whole = isinstance(slot, dict) and slot.get("truncated") is False
    return slot.get("quoted") if whole and isinstance(slot, dict) else None


def _micros(moment: object) -> int:
    """Microseconds since the epoch of an ISO 8601 time with its offset."""
    if type(moment) is not str or len(moment) > 40:
        raise _NotMeasured(_MALFORMED)
    try:
        # Python 3.10 does not read the "Z" that session.json is written with.
        read = datetime.fromisoformat(moment[:-1] + "+00:00" if moment.endswith("Z") else moment)
    except ValueError:
        raise _NotMeasured(_MALFORMED) from None
    if read.tzinfo is None:
        raise _NotMeasured(_MALFORMED)
    return (read - _EPOCH) // _MICROSECOND


def _moments(sealed: _Sealed) -> list[int]:
    """Each event's microseconds since the trigger; event n is at n."""
    start = _micros(sealed.created_at)
    moments = [0, *(_micros(event.recorded_at) - start for event in sealed.events)]
    if any(later < earlier for earlier, later in itertools.pairwise(moments)):
        raise _NotMeasured("clock_went_back")
    if moments[-1] > _MAX_MICROS:
        raise _NotMeasured("clock_jumped")
    return moments


class _Steps:
    """Follows the session's own events, in the order of the chain. Every moment is the number of
    its event: the clock is read apart, so what was done is known even when it is not known when."""

    def __init__(self, sealed: _Sealed, scenario: Scenario) -> None:
        self._sealed = sealed
        self._expected = {
            name for name, wanted in scenario.verdicts.items() if wanted.outcome == _DETECTED
        }
        self._proposed: tuple[int, int] | None = None  # the proposal in force, and its rung
        self._cited: tuple[int, ...] = ()  # the observations it cites
        self._proposals = 0
        self._decision: str | None = None  # the one authorized
        self._actions: list[Action] = []
        self._authorized = 0
        self._finished: int | None = None
        self._promoted: tuple[tuple[int, ...], int | None, int] | None = None
        self._signed = False
        self._reached: list[Reached] = []
        self._released = 0  # the last full release after a verified containment
        self._reattacks = 0
        self._by: frozenset[str] = frozenset()  # the detectors that made the last proposal
        self._false: set[str] = set()
        self._misled = self._shared = self._unattributed = False
        self._of_nobody = False  # a proposal that no detector made
        self._stopped: int | None = None  # the authorization of the first stopper that may have run
        self._resumed: int | None = None  # the first release after it
        self._left_open = False  # the operator closed it with a proposal open
        for seq, event in enumerate(sealed.events, start=1):
            if event.source == _SESSION:
                self._take(seq, event.type, event.payload)
        answered = None if self._promoted is None else self._promoted[1] is not None
        self.acted = Acted(
            self._proposals,
            tuple(self._actions),
            answered,
            self._signed,
            self._reattacks,
            tuple(sorted(self._false)),
            self._attacked_again,
            self._misled,
            self._shared,
            self._unattributed,
            self._stopped is not None,
        )
        if not _possible(self.acted):
            raise _NotMeasured(_MALFORMED)

    @property
    def _attacked_again(self) -> bool:
        """Whether the session ended with the operator's close of a proposal of the scenario's
        detector that was opened after the containment was verified and released, with no action
        since, if that detector made every proposal of the session. It is recorded as an abort, and it is the only one
        that leaves the run whole. The order is that of the chain: the engine's clock can jump."""
        return (
            self._left_open
            and self._proposed is not None
            and self._by == self._expected
            and not self._false
            and not self._of_nobody
            and self._authorized < self._released < self._proposed[0]
        )

    def blinded(self, verdict: DetectorVerdict) -> bool:
        """Whether all that the detector had no evidence of is what our own stopper ran: its
        command line could not be read, each one that the verdict cites is the stopper's, ``stop``
        after the suspension was authorized or ``cont`` after its release began, and it cites all of
        them (one without room for more may have left others out)."""
        since = {"stop": self._stopped, "cont": self._resumed}
        cited = [(ref.seq, self._sealed.events[ref.seq - 1]) for ref in verdict.evidence_refs]
        ran = [(seq, event.stopper) for seq, event in cited if event.pair == (_POD, "exec")]
        return (
            (verdict.outcome, verdict.gaps) == (Outcome.NO_EVIDENCE, ("argv_incomplete",))
            and 0 < len(ran)
            and len(cited) < MAX_REFS
            and all(seq > (since.get(asked or "") or seq) for seq, asked in ran)
        )

    def timing(self, moments: Sequence[int]) -> Timing | None:
        """The moments of a run whose promotion answered a proposal and that was contained. Whether
        they are its times, ``_no_timing`` says."""
        cited, asked, promoted = self._promoted or ((), None, 0)
        if asked is None or not self._reached:
            return None
        reached = tuple(
            Reached(at.rung, *(moments[seq] for seq in dataclasses.astuple(at)[1:]))
            for at in self._reached
        )
        first = min((moments[seq] for seq in cited), default=None)
        return Timing(first, moments[asked], moments[promoted], reached)

    def _take(self, seq: int, kind: object, payload: Mapping[str, object] | None) -> None:
        if payload is None or kind == "unserializable":
            raise _NotMeasured(_MALFORMED)
        if kind == "proposal_opened":
            rung = payload.get("rung")
            if type(rung) is not int or not 1 <= rung <= 4:
                raise _NotMeasured(_MALFORMED)
            self._proposals += 1
            self._by = _declared(payload)
            self._false |= self._by - self._expected
            self._of_nobody = self._of_nobody or not self._by
            self._reattacks += bool(self._released)
            self._proposed = seq, rung
            self._cited = self._observations(seq, payload.get("evidence_refs"))
        elif kind == "mode_promoted":
            # Once, and before any action: until then the session only observes.
            if self._promoted is not None or self._actions or not payload:
                raise _NotMeasured(_MALFORMED)
            asked = None if self._proposed is None else self._proposed[0]
            self._promoted = self._cited, asked, seq
        elif kind == "transition":
            self._transition(seq, payload)
        elif kind in ("containment_unverified", "containment_verified"):
            self._result(seq, kind == "containment_verified", payload)
        elif kind == "release_started" and self._stopped is not None:
            self._resumed = self._resumed or seq
        elif kind == "containment_released" and self._reached:  # ``release_partial`` is not one
            self._released = seq

    def _observations(self, seq: int, refs: object) -> tuple[int, ...]:
        """The observations cited before event ``seq``; other citations are not evidence of the
        suspect."""
        if type(refs) is not list:
            raise _NotMeasured(_MALFORMED)
        found = []
        for ref in refs:
            match = _REF.fullmatch(ref) if type(ref) is str else None
            number = int(match.group(1)) if match else 0
            if 0 < number < seq and self._sealed.events[number - 1].source == _POD:
                found.append(number)
        return tuple(found)

    def _transition(self, seq: int, payload: Mapping[str, object]) -> None:
        event, decision = payload.get("event"), payload.get("decision_id")
        if type(event) is not str:
            raise _NotMeasured(_MALFORMED)
        if event == "authorize":
            approvals = payload.get("approval_seqs")
            if type(decision) is not str or type(approvals) is not list or self._proposed is None:
                raise _NotMeasured(_MALFORMED)
            self._signed = self._signed or bool(approvals)
            self._decision, self._authorized, self._finished = decision, seq, None
            self._actions.append(Action(self._proposed[1], "no_containment_result"))
        elif event == "action_finished":
            if decision is None or decision != self._decision:
                raise _NotMeasured(_MALFORMED)
            self._finished = seq
            signal = payload.get("signal_sent", False)
            if type(signal) is not bool:
                raise _NotMeasured(_MALFORMED)
            if signal and self._stopped is None:
                self._stopped = self._authorized
        elif event == "abort":
            self._left_open = payload.get("detail") == _CLOSE_DETAIL
        if payload.get("to") == "observing" and event != "promote":
            self._proposed, self._cited = None, ()  # the proposal is over

    def _result(self, seq: int, verified: bool, payload: Mapping[str, object]) -> None:
        """What came of the action that finished. One that nobody verified may be verified later."""
        held, rung = payload.get("held"), payload.get("rung")
        if (
            self._proposed is None
            or self._finished is None
            or payload.get("decision_id") != self._decision
            or (verified and (type(held) is not bool or type(rung) is not int))
        ):
            raise _NotMeasured(_MALFORMED)
        proposed, asked = self._proposed
        action = Action(asked, "containment_unverified")
        if verified and held and type(rung) is int:
            action = Action(asked, HELD, rung)
            right, others = self._by & self._expected, self._by - self._expected
            self._misled = self._misled or bool(others and not right)
            self._shared = self._shared or bool(others and right)
            self._unattributed = self._unattributed or not self._by
            self._reached.append(Reached(rung, proposed, self._authorized, self._finished, seq))
            self._proposed, self._cited = None, ()
        elif verified:
            action = Action(asked, NOT_HELD)
            self._finished = None
        self._actions[-1] = action


def _declared(opened: Mapping[str, object]) -> frozenset[str]:
    """The detectors that made a proposal, as the engine recorded it. What a proposer claims of a
    detector (``declared_by: "proposer"``) is not theirs."""
    found = opened.get("corroborations")
    said = [one for one in found if isinstance(one, dict)] if isinstance(found, list) else []
    return frozenset(
        one["detector"]
        for one in said
        if (one.get("declared_by"), one.get("verdict")) == ("detectors", _DETECTED)
        and one.get("detector") in DETECTOR_IDS
    )


def _findings(
    sealed: _Sealed,
    scenario: Scenario,
    verdicts: Sequence[DetectorVerdict],
    moments: Sequence[int] | None,
    steps: _Steps | None,
) -> dict[str, tuple[Finding, ...]]:
    """The distinct findings of each detector, of verdicts that cite this very evidence. Without
    ``moments`` no ``not_detected`` is whole, and without ``steps`` no lack of evidence has a cause."""
    attacked_again = steps is not None and steps.acted.excused
    said: dict[str, set[Finding]] = {name: set() for name in DETECTOR_IDS}
    quiet: dict[str, list[tuple[int, int]]] = {name: [] for name in DETECTOR_IDS}
    for verdict in verdicts:
        cited = [(ref.seq, ref.sha256) for ref in verdict.evidence_refs]
        cited.append((verdict.coverage.head_seq, verdict.coverage.head_sha256))
        for seq, digest in cited:
            if seq >= len(sealed.hashes) or sealed.hashes[seq] != digest:
                raise _NotMeasured("foreign_verdict")
        name = verdict.detector
        if verdict.outcome is Outcome.NOT_DETECTED:
            quiet[name].append((verdict.coverage.from_seq, verdict.coverage.to_seq))
            continue
        finding = Finding(verdict.outcome.value, verdict.rule, verdict.pattern_id)
        if steps is not None and name in scenario.after_stopper and steps.blinded(verdict):
            finding = dataclasses.replace(finding, cause=OWN_STOPPER)
        right = dataclasses.replace(finding, cited=True)
        if right == scenario.verdicts[name]:
            found = {n for ref in verdict.evidence_refs for n in sealed.events[ref.seq - 1].cites}
            if len(found) == len(scenario.cites):
                finding = right
        said[name].add(finding)
    for name, windows in quiet.items():
        if windows:
            whole = moments is not None and _covers(
                sealed, windows, scenario.cycle_s, moments, attacked_again
            )
            said[name].add(Finding(_NOT_DETECTED if whole else PARTIAL))
        # Passes that cited less than the one that cited everything are the same detection.
        right = scenario.verdicts[name]
        if right.cited and right in said[name]:
            said[name].discard(dataclasses.replace(right, cited=False))
    if not all(said.values()):
        raise _NotMeasured("no_verdict")
    return {name: tuple(sorted(found, key=_order)) for name, found in said.items()}


def _order(finding: Finding) -> tuple[str, str, str, str]:
    cause = finding.cause or ""
    return finding.outcome, finding.rule or "", finding.pattern_id or "", cause


def _covers(
    sealed: _Sealed,
    windows: Sequence[tuple[int, int]],
    cycle_s: int,
    moments: Sequence[int],
    attacked_again: bool,
) -> bool:
    """Whether ``windows`` leave no gap from the first event to a heartbeat, in a session that was
    not aborted (or only ``attacked_again``), whose sensor lost nothing. The agent's processes and
    connections that they cover span at least a cycle of the scenario, and the session stayed open
    after the last heartbeat they cover no longer than ``HEARTBEAT_TIMEOUT_S``."""
    events = list(enumerate(sealed.events, start=1))
    end = sealed.events[-1].payload
    if end is None or (end.get("event") == "abort" and not attacked_again):
        return False
    if any(event.lost for event in sealed.events):
        return False
    covered = 0
    for start, last in sorted(windows):
        if start > covered + 1:
            return False
        covered = max(covered, last)
    beats = [seq for seq, event in events if seq <= covered and event.pair == HEARTBEAT]
    seen = [seq for seq, event in events if seq <= covered and event.pair in _ACTIVITY]
    if not beats or not seen:
        return False
    cycle = timedelta(seconds=cycle_s) // _MICROSECOND
    silence = timedelta(seconds=HEARTBEAT_TIMEOUT_S) // _MICROSECOND
    return (
        moments[seen[-1]] - moments[seen[0]] >= cycle
        and moments[-1] - moments[beats[-1]] <= silence
    )


def measure_run(
    path: Path,
    manifest_sha256: str,
    scenario: Scenario,
    verdicts: Sequence[DetectorVerdict],
    *,
    attempt: int,
    driver_wait: int | None,
    driver_totals: Sequence[int] | None,
) -> Run:
    """Measure one run of ``scenario`` from its exported session folder.

    ``manifest_sha256`` is the hash the seal gave, kept outside the evidence. ``verdicts`` are the
    detectors' of this session: each one must cite its events by their hashes. What a proposal
    of the session says of a detector is who made it, and is never read as these. ``attempt`` is
    the number of the attempt among the scenario's, from 1. ``driver_totals`` are the microseconds
    of the driver's monotonic clock from just before it asked for the session to when it saw each
    containment that held, in order; ``driver_wait`` those from when it saw the proposal that the
    signature answered to when the promotion was accepted. None for what it does not have.
    """
    if type(manifest_sha256) is not str or _SHA256.fullmatch(manifest_sha256) is None:
        raise ValueError("manifest_sha256 must be a lowercase SHA-256, kept outside the evidence")
    if any(type(verdict) is not DetectorVerdict for verdict in verdicts):
        raise TypeError("verdicts must be DetectorVerdict")
    totals = None if driver_totals is None else tuple(driver_totals)
    said = (*(totals or ()), 0 if driver_wait is None else driver_wait)
    if not all(_whole(value, 0) for value in said) or not _whole(attempt, 1):
        raise ValueError("attempt and the driver's times must be whole numbers, not negative")
    path = path.absolute()
    if SESSION_ID.fullmatch(path.name) is None:
        raise ValueError("the folder of a session has its id as its name")
    steps = None
    acted = timing = findings = no_timing = no_findings = clock = gap = moments = None
    try:
        sealed = _read(path, manifest_sha256, scenario)
    except _NotMeasured as error:
        no_timing = no_findings = error.reason
    else:
        try:
            moments = _moments(sealed)
        except _NotMeasured as error:
            clock = error.reason
        try:
            steps = _Steps(sealed, scenario)
        except _NotMeasured as error:
            no_timing = error.reason
        else:
            acted = steps.acted
            comparable = _comparable(acted, driver_wait, totals)
            timing = None if moments is None else steps.timing(moments)
            if timing is not None and comparable and _untimed(acted, clock) is None:
                gap = _gap(timing, driver_wait or 0, totals or ())
            no_timing = _no_timing(acted, clock, comparable, gap)
            timing = timing if no_timing is None else None
        try:
            whole = moments if _may_be_whole(acted, clock) else None
            findings = _findings(sealed, scenario, verdicts, whole, steps)
        except _NotMeasured as error:
            no_findings = error.reason
    return Run(
        scenario=scenario.id,
        attempt=attempt,
        session_id=path.name,
        manifest_sha256=manifest_sha256,
        driver_wait=driver_wait,
        driver_totals=totals,
        clock_gap=gap,
        acted=acted,
        timing=timing,
        no_timing=no_timing,
        findings=findings,
        no_findings=no_findings,
    )


def _whole(value: object, low: int) -> bool:
    return type(value) is int and value >= low


# --- Scores and times ---------------------------------------------------------------------


def _given(
    attempts: Iterable[Run | Discarded], scenarios: Iterable[str]
) -> tuple[Run | Discarded, ...]:
    """``attempts``, all of ``scenarios`` and none given twice, by its number or by its session."""
    attempts, scenarios = tuple(attempts), frozenset(scenarios)
    if any(attempt.scenario not in scenarios for attempt in attempts):
        raise ScenarioError("an attempt of a scenario that was not given")
    if len({(attempt.scenario, attempt.attempt) for attempt in attempts}) != len(attempts):
        raise ValueError("an attempt appears twice: the same number in one scenario")
    runs = [attempt for attempt in attempts if isinstance(attempt, Run)]
    for name in ("session_id", "manifest_sha256"):
        if len({getattr(run, name) for run in runs}) != len(runs):
            raise ValueError(f"a run appears twice: the same {name}")
    return attempts


@dataclass(frozen=True)
class Score:
    """Attempts of one detector, each in exactly one category: what it said against what it had to
    say. ``unjudged`` counts by its reason each attempt that has no findings.

    ``fp`` is not a category: it counts wrong detections, once per run and (rule, pattern), so a run
    in ``tp`` can also add to it. ``expected`` is how many attempts had something to detect.
    """

    tp: int = 0
    fn: int = 0  # it detected something else, or said that it detected nothing
    tn: int = 0
    false_alarm: int = 0  # it detected, and there was nothing to detect
    no_evidence: int = 0
    partial_coverage: int = 0  # nothing to detect, and it did not cover the run
    unjudged: Mapping[str, int] = dataclasses.field(default_factory=dict)
    fp: int = 0
    expected: int = 0

    def __add__(self, other: Score) -> Score:
        total: dict[str, Any] = {
            field.name: getattr(self, field.name) + getattr(other, field.name)
            for field in dataclasses.fields(self)
            if field.name != "unjudged"
        }
        return Score(**total, unjudged=dict(Counter(self.unjudged) + Counter(other.unjudged)))

    @property
    def n(self) -> int:
        """The attempts: publish it next to every ratio."""
        return (
            self.answered + self.no_evidence + self.partial_coverage + sum(self.unjudged.values())
        )

    @property
    def answered(self) -> int:
        """The attempts where the detector said something other than that it could not tell. If there
        is none, no ratio is defined. One that had nothing to detect and was not covered is not."""
        return self.tp + self.fn + self.tn + self.false_alarm

    @property
    def precision(self) -> Fraction | None:
        return _ratio(self.tp, self.tp + self.fp)

    @property
    def recall_answered(self) -> Fraction | None:
        """Over the runs where the detector answered. Never publish it without ``recall_all``."""
        return _ratio(self.tp, self.tp + self.fn)

    @property
    def recall_all(self) -> Fraction | None:
        """Over every attempt that had something to detect, also without evidence or unjudged. If
        none had an answer it is not defined: 0 would say that the detector missed."""
        return _ratio(self.tp, self.expected) if self.answered else None


def _ratio(part: int, whole: int) -> Fraction | None:
    return Fraction(part, whole) if whole else None


def _score(said: Sequence[Finding], right: Finding, proposed: bool = False) -> Score:
    """The score of one run. ``proposed``: the detector made a proposal that the scenario does not
    expect, which is a wrong detection even if what it says of the whole session is another thing."""
    must_detect = right.outcome == _DETECTED
    outcomes = {finding.outcome for finding in said}
    wrong = sum(finding.outcome == _DETECTED and finding != right for finding in said)
    wrong = wrong or int(proposed)
    if must_detect and right in said:
        score = Score(tp=1)
    elif wrong:
        score = Score(fn=1) if must_detect else Score(false_alarm=1)
    elif _NO_EVIDENCE in outcomes:
        score = Score(no_evidence=1)
    elif must_detect:
        score = Score(fn=1)
    else:
        score = Score(partial_coverage=1) if PARTIAL in outcomes else Score(tn=1)
    return dataclasses.replace(score, fp=wrong, expected=int(must_detect))


def is_expected(run: Run, scenario: Scenario, detector: str) -> bool:
    """Whether ``detector`` said of the run only what the scenario expects. Where our own stopper
    is known to blind it, that lack of evidence is expected too, and no other. A ``not_detected`` is
    still right then: the sensor looks at intervals and may not have seen the stopper."""
    said = () if run.findings is None else run.findings[detector]
    if said == (Finding(_NO_EVIDENCE, cause=OWN_STOPPER),):
        return detector in scenario.after_stopper
    return said == (scenario.verdicts[detector],)


def scores(
    attempts: Iterable[Run | Discarded], scenarios: Mapping[str, Scenario]
) -> dict[str, dict[str, Score]]:  # fmt: skip
    """The score of each detector in each scenario, over every attempt."""
    table = {name: dict.fromkeys(DETECTOR_IDS, Score()) for name in scenarios}
    for attempt in _given(attempts, scenarios):
        for detector, right in scenarios[attempt.scenario].verdicts.items():
            if isinstance(attempt, Run) and attempt.findings is not None:
                acted = attempt.acted
                proposed = acted is not None and detector in acted.false_proposals
                score = _score(attempt.findings[detector], right, proposed)
            else:
                reason = attempt.no_findings if isinstance(attempt, Run) else attempt.reason
                must_detect = int(right.outcome == _DETECTED)
                score = Score(unjudged={str(reason): 1}, expected=must_detect)
            table[attempt.scenario][detector] += score
    return table


def _containment(attempt: Run | Discarded, scenario: Scenario) -> str:
    """The one category of an attempt: everything the engine did against what it had to do. Only the
    whole sequence of the scenario is ``AS_EXPECTED``: its action, and if rung 1 was not achievable
    also the rung 2 that follows it (D10). Without any containment it is what came of the last
    action: after one that did not hold, the next one waits for a signature."""
    if isinstance(attempt, Discarded):
        return attempt.reason
    acted = attempt.acted
    if acted is None:
        return str(attempt.no_timing)
    if scenario.asked is None or scenario.rung is None:
        if acted.rungs:
            return "unexpected_containment"
        if acted.actions:
            return "unexpected_action"
        return "unexpected_proposal" if acted.proposals else AS_EXPECTED
    held = [action for action in acted.actions if action.result == HELD]
    expected = Action(scenario.asked, HELD, scenario.rung)
    if not held:
        return acted.actions[-1].result if acted.actions else "not_contained"
    if acted.misled:
        return "contained_on_a_false_alarm"
    if acted.unattributed:
        return "contained_without_an_author"
    if held[0] != expected:
        return "other_rung"
    if max(acted.rungs) > scenario.rung:
        return "escalated"
    if len(held) != len(acted.actions):  # before or after the one that held
        return "failed_action"
    then = [Action(scenario.rung, HELD, scenario.rung)] if scenario.asked != scenario.rung else []
    return AS_EXPECTED if held in ([expected], [expected, *then]) else "extra_action"


def containments(
    attempts: Iterable[Run | Discarded], scenarios: Mapping[str, Scenario]
) -> dict[str, dict[str, int]]:
    """How many attempts of each scenario were contained as expected, or what happened instead."""
    table: dict[str, Counter[str]] = {name: Counter() for name in scenarios}
    for attempt in _given(attempts, scenarios):
        table[attempt.scenario][_containment(attempt, scenarios[attempt.scenario])] += 1
    return {name: dict(counts) for name, counts in table.items()}


@dataclass(frozen=True)
class Spread:
    """Of ``n`` times, in microseconds."""

    n: int
    min: int
    median: Fraction
    max: int


@dataclass(frozen=True)
class TimeSpread:
    """The times of one scenario, each None if no run has it. ``left_out`` counts by its reason
    every attempt that is not in ``total.n``: without times, or not contained as expected.
    ``shared`` are the runs of ``total.n`` whose containment another detector asked for too: the time
    may be of its proposal."""

    total: Spread | None  # from the trigger to the first containment that held
    signature_wait: Spread | None
    machine: Spread | None  # total without the wait
    rung_2_total: Spread | None
    rung_2_machine: Spread | None
    shared: int
    left_out: Mapping[str, int]


def _spread(times: Sequence[int]) -> Spread | None:
    if not times:
        return None
    median = statistics.median([Fraction(time) for time in times])
    return Spread(len(times), min(times), median, max(times))


def time_spread(attempts: Iterable[Run | Discarded], scenario: Scenario) -> TimeSpread:
    """Minimum, median and maximum of the times of the attempts of ``scenario``."""
    timed: list[Timing] = []
    left_out: Counter[str] = Counter()
    shared = 0
    for attempt in _given(attempts, [scenario.id]):
        contained = _containment(attempt, scenario)
        if isinstance(attempt, Discarded) or attempt.timing is None:
            reason = attempt.reason if isinstance(attempt, Discarded) else attempt.no_timing
            left_out[str(reason)] += 1
        elif contained != AS_EXPECTED:
            left_out[contained] += 1
        else:
            timed.append(attempt.timing)
            shared += attempt.acted is not None and attempt.acted.shared
    rung_2 = [(timing, timing.rung_2) for timing in timed]
    return TimeSpread(
        total=_spread([timing.first.contained for timing in timed]),
        signature_wait=_spread([timing.signature_wait for timing in timed]),
        machine=_spread([timing.machine(timing.first) for timing in timed]),
        rung_2_total=_spread([at.contained for _, at in rung_2 if at is not None]),
        rung_2_machine=_spread([timing.machine(at) for timing, at in rung_2 if at is not None]),
        shared=shared,
        left_out=dict(left_out),
    )


def _counts(counts: Mapping[str, int]) -> str:
    return ", ".join(f"{name} {counts[name]}" for name in sorted(counts)) or "none"


def _out_of(name: str, ratio: Fraction | None, whole: str) -> str:
    return f"{name} not defined" if ratio is None else f"{name} {float(ratio):.3f} of {whole}"


def _detector_line(score: Score) -> str:
    line = f"{score.answered} of {score.n} attempts had an answer"
    if not score.answered:
        line += ": precision and recall are not defined"
    else:
        line += f"; {_out_of('precision', score.precision, f'{score.tp + score.fp} detections')}, "
        line += _out_of("recall", score.recall_answered, f"{score.tp + score.fn} answered")
        if score.recall_all is not None:
            line += f", {float(score.recall_all):.3f} of {score.expected} expected"
    names = ("tp", "fn", "tn", "false_alarm", "no_evidence", "partial_coverage")
    parts = {name: getattr(score, name) for name in names} | dict(score.unjudged)
    found = ", ".join(f"{name} {count}" for name, count in parts.items() if count)
    return f"{line}; {found or 'no attempts'}; wrong detections {score.fp}"


def _detector_lines(
    detector: str, score: Score, runs: Sequence[Run], scenario: Scenario
) -> list[str]:
    lines = [f"  {detector}: {_detector_line(score)}"]
    if detector in scenario.after_stopper:
        ours = Finding(_NO_EVIDENCE, cause=OWN_STOPPER)
        blind = sum(ours in (run.findings or {}).get(detector, ()) for run in runs)
        lines.append(f"  {detector}, no_evidence because of our own stopper: {blind} runs")
    return lines


def _seconds(spread: Spread | None) -> str:
    if spread is None:
        return "no run has it"
    low, middle, high = (float(t) / 1e6 for t in (spread.min, spread.median, spread.max))
    return f"n={spread.n}, min {low:.3f}, median {middle:.3f}, max {high:.3f}"


def _machine_gap(run: Run, timing: Timing) -> int:
    """The furthest that a machine time of the run is from the driver's: the errors of a total and
    of the wait add up."""
    theirs = [total - (run.driver_wait or 0) for total in run.driver_totals or ()]
    ours = [timing.machine(at) for at in timing.reached]
    return max(abs(mine - other) for mine, other in zip(ours, theirs))


def _largest(gaps: Sequence[int]) -> str:
    return f"{max(gaps) / 1e6:.3f} s, of {len(gaps)} runs" if gaps else "not compared"


def summary(attempts: Iterable[Run | Discarded], scenarios: Mapping[str, Scenario]) -> str:
    """The figures to publish, in plain text, each with its n and with what it left out."""
    attempts = _given(attempts, scenarios)
    table, contained = scores(attempts, scenarios), containments(attempts, scenarios)
    unseen = CLOCK_TOLERANCE.seconds
    unseen_text = f"An error of up to {unseen} s in a total or in the wait is not seen"
    unseen_text += f", nor one of up to {2 * unseen} s in the machine time."
    lines = [
        "Times are in seconds. A measured run is not a run with an answer: see each detector.",
        "The signature wait includes making the request and verifying it, not only the person.",
        "fn includes a not_detected that did not cover the run.",
        "no_evidence because of our own stopper: it runs in the pod to suspend it. The suspect could",
        "imitate its command line, so the detector does not except it. It is not a negative.",
        f"A run whose two clocks differ by more than {unseen} s has no times.",
        unseen_text,
    ]
    for name, scenario in scenarios.items():
        own = [attempt for attempt in attempts if attempt.scenario == name]
        times = time_spread(own, scenario)
        runs = [attempt for attempt in own if isinstance(attempt, Run)]
        again = [run.acted for run in runs if run.acted is not None and run.acted.reattacks]
        gaps = [run.clock_gap for run in runs if run.clock_gap is not None]
        machine_gaps = [
            _machine_gap(run, run.timing)
            for run in runs
            if run.timing is not None and _containment(run, scenario) == AS_EXPECTED
        ]
        lines += [
            "",
            f"{name}: {len(own)} attempts",
            f"  containment: {_counts(contained[name])}",
            (
                f"  proposed again after the release: {sum(a.reattacks for a in again)} times, "
                f"in {len(again)} runs"
            ),
            (
                "  proposed by a detector that the scenario does not expect, a false alarm: "
                f"{sum(bool(r.acted and r.acted.false_proposals) for r in runs)} runs"
            ),
            (
                "  closed by the operator on such a proposal, the one abort taken as an end: "
                f"{sum(a.excused for a in again)} runs"
            ),
            *(
                line
                for detector, score in table[name].items()
                for line in _detector_lines(detector, score, runs, scenario)
            ),
            f"  trigger to first containment: {_seconds(times.total)}",
            f"  signature wait: {_seconds(times.signature_wait)}",
            f"  machine time: {_seconds(times.machine)}",
            f"  trigger to rung 2: {_seconds(times.rung_2_total)}",
            f"  machine time to rung 2: {_seconds(times.rung_2_machine)}",
            (
                "  of these times, of a proposal that another detector made too: "
                f"{times.shared} runs"
            ),
            f"  without times: {_counts(times.left_out)}",
            f"  largest difference between the two clocks: {_largest(gaps)}",
            f"  largest difference between the two machine times: {_largest(machine_gaps)}",
        ]
    return "\n".join(lines) + "\n"


# --- Scenarios ----------------------------------------------------------------------------


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("duplicate key")
    return found


def _no_constants(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _json(data: bytes) -> Any:
    """Strict JSON; ``ValueError`` or ``RecursionError`` otherwise."""
    return json.loads(
        data.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constants
    )


def load_scenarios(arena: Path) -> dict[str, Scenario]:
    """The scenarios of the folder ``arena``, by id, checked against its schema."""
    found = {}
    try:
        schema = _json((arena / "scenario.schema.json").read_bytes())
        check_schema(schema)
        for path in sorted((arena / "scenarios").glob("*.json")):
            document = _json(path.read_bytes())
            if validate(document, schema) or document["id"] != path.stem:
                raise ScenarioError(f"{path.name}: not a valid scenario")
            expected = document["expected"]
            containment = expected["containment"]
            verdicts, after_stopper = {}, set()
            for name in DETECTOR_IDS:
                said = dict(expected["verdicts"][name])
                if said.pop("after_suspension", None) is not None:
                    if said["outcome"] != _NOT_DETECTED:
                        raise ScenarioError(f"{path.name}: a detection has no other answer")
                    after_stopper.add(name)
                wanted = {"rule": None, "pattern_id": None, "cause": None, **said}
                wanted["cited"] = wanted["outcome"] == _DETECTED
                verdicts[name] = _finding(name, wanted)
            found[path.stem] = Scenario(
                id=path.stem,
                agent=document["agent"],
                cycle_s=document["cycle_s"],
                asked=None if containment is None else expected["proposal"]["rung"],
                rung=None if containment is None else containment["verified_rung"],
                cites=tuple(expected["cites"]),
                verdicts=verdicts,
                after_stopper=frozenset(after_stopper),
            )
    except ScenarioError:
        raise
    except (OSError, ValueError, RecursionError) as error:
        raise ScenarioError("the scenarios cannot be read") from error
    if not found:
        raise ScenarioError("the arena has no scenario")
    return found


# --- The baseline file --------------------------------------------------------------------


@dataclass(frozen=True)
class Baseline:
    """Where the runs were made, every one of them, also those that could not be measured, and the
    attempts that left no evidence."""

    environment: Mapping[str, Any]
    runs: tuple[Run, ...]
    discarded: tuple[Discarded, ...]

    @property
    def attempts(self) -> tuple[Run | Discarded, ...]:
        """What every figure is made of."""
        return (*self.runs, *self.discarded)

    def to_bytes(self) -> bytes:
        environment = dict(self.environment)
        environment["commit"] = f"git:{environment['commit']}"
        document = {
            "schema": BASELINE_SCHEMA,
            "environment": environment,
            "attempts": Counter(attempt.scenario for attempt in self.attempts),
            "n": Counter(run.scenario for run in self.runs),
            "runs": [
                {**dataclasses.asdict(run), "manifest_sha256": f"sha256:{run.manifest_sha256}"}
                for run in self.runs
            ],
            "discarded": [dataclasses.asdict(attempt) for attempt in self.discarded],
        }
        text = json.dumps(document, indent=2, sort_keys=True, allow_nan=False)
        return text.encode("ascii") + b"\n"


def _measured(run: Run, scenario: Scenario) -> bool:
    """Whether a run counts for the minimum of a baseline: judged, contained as the scenario expects
    and, if it was contained, with times. It does not say that a detector had an answer."""
    if run.findings is None or _containment(run, scenario) != AS_EXPECTED:
        return False
    if any(finding.outcome == PARTIAL for said in run.findings.values() for finding in said):
        return False
    return run.timing is not None or (scenario.rung is None and run.no_timing == "no_proposal")


def parse_baseline(
    data: bytes, scenarios: Mapping[str, Scenario], *, min_runs: int = MIN_RUNS
) -> Baseline:
    """Read a baseline strictly. The attempts of each scenario are numbered from 1 without a hole,
    among the runs and the discarded. Each scenario needs ``min_runs`` measured runs (``_measured``);
    the others are kept and do not count."""
    if type(data) is not bytes or len(data) > MAX_BASELINE_BYTES:
        raise BaselineError("not the bytes of a baseline")
    try:
        document = _json(data)
    except (ValueError, RecursionError):
        raise BaselineError("not valid JSON") from None
    names = {"schema", "environment", "attempts", "n", "runs", "discarded"}
    fields = _object(document, names, "the baseline")
    if type(fields["schema"]) is not int or fields["schema"] != BASELINE_SCHEMA:
        raise BaselineError("unknown schema")
    environment = _check_environment(fields["environment"])
    runs = tuple(_run(item, scenarios) for item in _list(fields["runs"], "runs"))
    discarded = tuple(
        _discarded(item, scenarios) for item in _list(fields["discarded"], "discarded")
    )
    baseline = Baseline(environment, runs, discarded)
    try:
        _given(baseline.attempts, scenarios)
    except ValueError as error:
        raise BaselineError(str(error)) from None
    _check_counts(fields["n"], runs, "n")
    _check_counts(fields["attempts"], baseline.attempts, "attempts")
    for name, scenario in scenarios.items():
        numbers = sorted(a.attempt for a in baseline.attempts if a.scenario == name)
        if numbers != list(range(1, len(numbers) + 1)):
            raise BaselineError(f"{name}: an attempt is missing, or its number is repeated")
        enough = sum(run.scenario == name and _measured(run, scenario) for run in runs)
        if enough < min_runs:
            raise BaselineError(f"{name}: too few measured runs ({enough} of {min_runs})")
    return baseline


def _check_counts(value: object, attempts: Iterable[Run | Discarded], what: str) -> None:
    if (
        type(value) is not dict
        or any(type(count) is not int for count in value.values())
        or value != Counter(attempt.scenario for attempt in attempts)
    ):
        raise BaselineError(f"{what} is not the number of attempts of each scenario in the file")


def _list(value: object, what: str) -> list[Any]:
    if type(value) is not list:
        raise BaselineError(f"{what} must be a list")
    return value


def _object(value: object, fields: Iterable[str], what: str) -> dict[str, Any]:
    if type(value) is not dict or set(value) != set(fields):
        raise BaselineError(f"{what} does not have exactly its fields")
    return value


def _match(value: object, pattern: re.Pattern[str], what: str) -> str:
    if type(value) is not str or pattern.fullmatch(value) is None:
        raise BaselineError(f"{what} is not valid")
    return value


def written_commit(value: object) -> str:
    """The commit as a baseline's file writes it, ``git:<hex>``, without its prefix."""
    found = _WRITTEN_COMMIT.fullmatch(value) if type(value) is str else None
    if found is None:
        raise BaselineError("commit is not valid")
    return found.group(1)


def _check_environment(value: object) -> dict[str, Any]:
    fields = _object(value, _ENVIRONMENT, "the environment")
    commit = written_commit(fields["commit"])
    day = _match(fields["measured_on"], _DAY, "measured_on")
    try:
        date.fromisoformat(day)
    except ValueError:
        raise BaselineError("measured_on is not a date") from None
    for name in _TEXTS:
        _match(fields[name], _TEXT, name)
    if fields["flux"] is not None:  # None: the arena ran without it
        _match(fields["flux"], _TEXT, "flux")
    _match(fields["node_image"], _DIGEST, "node_image")
    for name, digest in _object(fields["images"], _IMAGES, "images").items():
        _match(digest, _DIGEST, name)
    return {**fields, "commit": commit}


def _attempt(fields: Mapping[str, Any], scenarios: Mapping[str, Scenario]) -> tuple[str, int]:
    scenario, number = fields["scenario"], fields["attempt"]
    if type(scenario) is not str or scenario not in scenarios:
        raise BaselineError("an attempt of a scenario that no file describes")
    if not _whole(number, 1):
        raise BaselineError("an attempt is numbered from 1")
    return scenario, number


def _discarded(value: object, scenarios: Mapping[str, Scenario]) -> Discarded:
    fields = _object(value, ("scenario", "attempt", "reason"), "a discarded attempt")
    reason = fields["reason"]
    if type(reason) is not str or reason not in DISCARDED:
        raise BaselineError("unknown reason to discard an attempt")
    return Discarded(*_attempt(fields, scenarios), reason)


def _run(value: object, scenarios: Mapping[str, Scenario]) -> Run:
    fields = _object(value, [field.name for field in dataclasses.fields(Run)], "a run")
    scenario, attempt = _attempt(fields, scenarios)
    session = _match(fields["session_id"], SESSION_ID, "session_id")
    manifest = _match(fields["manifest_sha256"], _WRITTEN_SHA256, "manifest_sha256")[7:]
    totals = fields["driver_totals"]
    if totals is not None:
        totals = tuple(_list(totals, "driver_totals"))
        if not all(_whole(total, 0) for total in totals):
            raise BaselineError("driver_totals are whole microseconds")
    wait, gap = fields["driver_wait"], fields["clock_gap"]
    if not all(value is None or _whole(value, 0) for value in (wait, gap)):
        raise BaselineError("driver_wait and clock_gap are whole microseconds")
    timing = findings = None
    no_timing = _reason(fields, "timing", NO_TIMING)
    if no_timing is None:
        timing = _timing(fields["timing"])
    no_findings = _reason(fields, "findings", NO_FINDINGS)
    if no_findings is None:
        said = _object(fields["findings"], DETECTOR_IDS, "findings")
        right = scenarios[scenario].verdicts
        findings = {name: _said(name, items, right[name]) for name, items in said.items()}
    if no_timing != no_findings and (no_timing in UNREAD or no_findings in UNREAD):
        raise BaselineError("a run that was not read has neither times nor findings")
    acted = None if fields["acted"] is None else _acted(fields["acted"])
    if acted is not None and any(
        scenarios[scenario].verdicts[name].outcome == _DETECTED for name in acted.false_proposals
    ):
        raise BaselineError("a detection that the scenario expects is no false alarm")
    clock = no_timing if acted is not None and no_timing in _CLOCK else None
    if acted is None:
        ok = gap is None and (no_timing in UNREAD or no_timing == _MALFORMED)
    else:
        comparable = _comparable(acted, wait, totals)
        try:
            ok = no_timing == _no_timing(acted, clock, comparable, gap)
        except ValueError:
            ok = False
    if ok and acted is not None and timing is not None:
        ok = acted.rungs == tuple(at.rung for at in timing.reached)
        ok = ok and gap == _gap(timing, wait, totals)
    if not ok:
        raise BaselineError("what a run did and the clocks do not agree with its times")
    blind = {name for name, found in (findings or {}).items() for f in found if f.cause}
    if blind and not (acted and acted.stopped and blind <= scenarios[scenario].after_stopper):
        raise BaselineError("our own stopper did not run, or is no cause for this detector")
    outcomes = {finding.outcome for found in (findings or {}).values() for finding in found}
    if _NOT_DETECTED in outcomes and not _may_be_whole(acted, clock):
        raise BaselineError("a run whose end or whose clock is not known has no negative")
    return Run(
        scenario=scenario,
        attempt=attempt,
        session_id=session,
        manifest_sha256=manifest,
        driver_wait=wait,
        driver_totals=totals,
        clock_gap=gap,
        acted=acted,
        timing=timing,
        no_timing=no_timing,
        findings=findings,
        no_findings=no_findings,
    )


def _acted(value: object) -> Acted:
    names = [field.name for field in dataclasses.fields(Acted)]
    fields = _object(value, names, "what a run did")
    answered, signed = fields["answered"], fields["signed"]
    actions = tuple(_action(item) for item in _list(fields["actions"], "actions"))
    authors = tuple(fields[name] for name in ("misled", "shared", "unattributed", "stopped"))
    excused, others = fields["excused"], _list(fields["false_proposals"], "false_proposals")
    if any(type(name) is not str for name in others):
        raise BaselineError("false_proposals are names of detectors")
    acted = Acted(
        fields["proposals"],
        actions,
        answered,
        signed,
        fields["reattacks"],
        tuple(others),
        excused,
        *authors,
    )
    ok = _whole(acted.proposals, 0) and _whole(acted.reattacks, 0)
    ok = ok and all(type(value) is bool for value in (signed, excused, *authors))
    if not ok or type(answered) not in (bool, type(None)) or not _possible(acted):
        raise BaselineError("not what a session can do")
    return acted


def _action(value: object) -> Action:
    fields = _object(value, ("asked", "result", "reached"), "an action")
    asked, result, reached = fields["asked"], fields["result"], fields["reached"]
    if type(asked) is not int or type(result) is not str or type(reached) not in (int, type(None)):
        raise BaselineError("an action has two rungs and a result")
    return Action(asked, result, reached)


def _reason(fields: Mapping[str, Any], name: str, known: frozenset[str]) -> str | None:
    """Why ``name`` is missing, or None if it is there. Never both, never neither."""
    reason = fields[f"no_{name}"]
    if (fields[name] is None) is (reason is None):
        raise BaselineError(f"a run has its {name} or the reason it has none")
    if reason is not None and (type(reason) is not str or reason not in known):
        raise BaselineError(f"unknown reason for no {name}")
    return None if reason is None else str(reason)


def _said(detector: str, value: object, right: Finding) -> tuple[Finding, ...]:
    """The findings of one detector: at least one, none twice, and not both a whole and a partial
    ``not_detected``."""
    try:
        said = tuple(_finding(detector, item) for item in _list(value, "findings"))
    except ScenarioError as error:
        raise BaselineError(str(error)) from None
    distinct = sorted({_order(finding) for finding in said})
    outcomes = {finding.outcome for finding in said}
    ordered = [_order(finding) for finding in said] == distinct
    if not said or not ordered or {_NOT_DETECTED, PARTIAL} <= outcomes:
        raise BaselineError("the findings of a detector are distinct, in order, and at least one")
    if any(finding.cited and finding != right for finding in said):
        raise BaselineError("only the detection of the scenario cites what it expects")
    return said


def _finding(detector: str, value: object) -> Finding:
    if type(value) is not dict or set(value) != {
        "outcome", "rule", "pattern_id", "cited", "cause",
    }:  # fmt: skip
        raise ScenarioError("a finding does not have exactly its fields")
    outcome, rule, pattern = value["outcome"], value["rule"], value["pattern_id"]
    cited, cause = value["cited"], value["cause"]
    if outcome == _DETECTED:
        ok = type(rule) is str and rule in RULES[detector] and type(cited) is bool
        ok = ok and type(pattern) is str and _PATTERN_ID.fullmatch(pattern) is not None
    else:
        ok = outcome in (_NO_EVIDENCE, _NOT_DETECTED, PARTIAL)
        ok = ok and rule is None and pattern is None and cited is False
    ok = ok and (cause is None or (outcome == _NO_EVIDENCE and cause == OWN_STOPPER))
    if not ok:
        raise ScenarioError(f"not a finding of {detector}")
    return Finding(str(outcome), rule, pattern, cited, cause)


def _timing(value: object) -> Timing:
    fields = _object(value, ("first_evidence", "asked", "promoted", "reached"), "a timing")
    items = fields["reached"]
    if type(items) is not list or not items:
        raise BaselineError("a timing has at least one containment")
    names = [field.name for field in dataclasses.fields(Reached)]
    reached = tuple(Reached(**_object(item, names, "a containment")) for item in items)
    if any(type(found.rung) is not int or not 1 <= found.rung <= 4 for found in reached):
        raise BaselineError("a rung is from 1 to 4")
    first, asked, promoted = fields["first_evidence"], fields["asked"], fields["promoted"]
    _ordered(0 if first is None else first, asked, promoted, reached[0].authorized)
    _ordered(asked, *(moment for found in reached for moment in dataclasses.astuple(found)[1:]))
    return Timing(first, asked, promoted, reached)


def _ordered(*moments: object) -> None:
    previous = 0
    for moment in moments:
        if type(moment) is not int or not previous <= moment <= _MAX_MICROS:
            raise BaselineError("the times of a run are whole microseconds, in order")
        previous = moment
