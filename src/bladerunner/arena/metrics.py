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
  interval between two events neither shows. So each containment also needs the total of the
  driver's monotonic clock, and a run without it, or further from it than ``CLOCK_TOLERANCE``, has
  no time. An error within the tolerance is not seen.
* The wait for the signature goes from the proposal in force at the promotion to the promotion. It
  includes making the request and verifying the signature, not only the person: say so next to the
  machine time.
* Containment is ``containment_verified`` with ``held``. An action that nobody verified has no time.
* The scenario of a run is what the caller says. Only its agent is checked, against the session's
  target: two scenarios on the same agent cannot be told apart here.
* The environment is the baseline's, not each run's: its runs must come from one batch.

A ``not_detected`` is a true negative only if the detector covered, without a gap, from the first
event to the last observation of a session that was not aborted and that showed at least a cycle of
the scenario. ``no_evidence`` has its own column, never the negatives'. A ratio over nothing is
None, never 0 or 1. A detection of another rule than the scenario's, or that does not cite what the
scenario says, is a false positive, also when another detection of the run was right.

Everything the suspect wrote is hostile: only events whose source is the session are interpreted.
Of an observation only whether it is one that the scenario expects to be cited is kept. A ``Run``
holds only fixed codes, numbers, hashes and ids. The baseline file holds the raw runs and no derived
ratio or time, so none can disagree with them.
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

from bladerunner.hunt.detectors.verdicts import DETECTOR_IDS, RULES, DetectorVerdict, Outcome
from bladerunner.hunt.events.schema import check_schema, validate
from bladerunner.hunt.evidence import chain_head, verify_evidence, verify_prefix
from bladerunner.hunt.session import SESSION_ID, EvidenceError

BASELINE_SCHEMA = 1
MIN_RUNS = 10  # of each scenario, in a baseline
MAX_BASELINE_BYTES = 4 * 1024 * 1024
# More than a session can live (8 h, and an hour in each action state): past it, a clock jumped.
MAX_RUN = timedelta(hours=12)
# How far the driver's total may be from the evidence's, for each containment. The driver's clock
# starts before its request creates the session and stops when a poll sees the containment: a
# request and a poll, each a ``kubectl exec`` of about a second, and the second between two polls,
# with margin. An estimate, not a measurement: the driver must poll at least once a second.
CLOCK_TOLERANCE = timedelta(seconds=5)

# Why a run was not read at all: it has nothing else.
UNREAD = frozenset({"not_intact", "incomplete", "other_target"})
_MALFORMED = "malformed_event"
# Why a run that reached no containment has no times.
_NOT_REACHED = frozenset(
    {
        "no_proposal",
        "not_authorized",
        "no_containment_result",
        "containment_unverified",
        "containment_not_held",
    }
)
# Why a run has no times.
NO_TIMING = UNREAD | _NOT_REACHED | {
    _MALFORMED,
    "clock_went_back",
    "clock_jumped",
    "no_driver_clock",
    "driver_clock_disagrees",
    "no_promotion",
    "promoted_without_a_proposal",
    "another_signature",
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
_COMMIT = re.compile(r"[0-9a-f]{40}", re.ASCII)
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", re.ASCII)
_TEXT = re.compile(r"[ -~]{1,200}", re.ASCII)
_PATTERN_ID = re.compile(r"[a-z][a-z0-9_\-]{0,62}", re.ASCII)
_REF = re.compile(r"events/([0-9]{6,12})", re.ASCII)
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MICROSECOND = timedelta(microseconds=1)
_MAX_MICROS = MAX_RUN // _MICROSECOND
_MAX_MANIFEST = 256 * 1024 * 1024
_SESSION = "session"
_POD = "pod"
_NAMESPACE = "agents"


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
    and that one verdict cited everything the scenario says."""

    outcome: str
    rule: str | None = None
    pattern_id: str | None = None
    cited: bool = False


@dataclass(frozen=True)
class Scenario:
    """What a run of a scenario must give, from its file. ``rung`` is the one the containment must
    reach, None if there must be none."""

    id: str
    agent: str
    cycle_s: int
    rung: int | None
    cites: tuple[Mapping[str, Any], ...]
    verdicts: Mapping[str, Finding]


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
class Acted:
    """What the engine did: proposals opened, actions authorized, and the rung of each containment
    that was verified and held, in order."""

    proposals: int
    authorized: int
    rungs: tuple[int, ...]


@dataclass(frozen=True)
class Run:
    """One attempt that left sealed evidence. ``timing`` or why there is none, and ``findings`` (the
    distinct ones of each detector) or why there are none. ``driver_totals`` are the driver's, one
    per containment; ``acted`` is None if the session's events could not be read."""

    scenario: str
    attempt: int
    session_id: str
    manifest_sha256: str
    driver_totals: tuple[int, ...] | None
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


# --- Reading the evidence -----------------------------------------------------------------


@dataclass(frozen=True)
class _Stored:
    """An event. ``payload`` is kept only for the session's own events; ``cites`` are the numbers of
    the scenario's citations that an observation is."""

    recorded_at: object
    source: object
    type: object
    payload: Mapping[str, object] | None
    cites: frozenset[int]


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

    def __init__(self, sealed: _Sealed) -> None:
        self._sealed = sealed
        self._proposed: int | None = None  # the proposal in force
        self._cited: tuple[int, ...] = ()  # the observations it cites
        self._proposals = 0
        self._decision: str | None = None  # the one authorized
        self._actions = 0
        self._authorized = 0
        self._finished: int | None = None
        self._why = "not_authorized"
        self._promoted: tuple[tuple[int, ...], int | None, int] | None = None
        self._signed = False  # an action needed a signature of its own
        self._reached: list[Reached] = []
        for seq, event in enumerate(sealed.events, start=1):
            if event.source == _SESSION:
                self._take(seq, event.type, event.payload)

    @property
    def acted(self) -> Acted:
        return Acted(self._proposals, self._actions, tuple(at.rung for at in self._reached))

    def timing(self, moments: Sequence[int]) -> Timing:
        if not self._proposals:
            raise _NotMeasured("no_proposal")
        if self._promoted is None:
            raise _NotMeasured("no_promotion")
        cited, asked, promoted = self._promoted
        if asked is None:
            raise _NotMeasured("promoted_without_a_proposal")
        if self._signed:  # its wait would be counted as machine time
            raise _NotMeasured("another_signature")
        if not self._reached:
            raise _NotMeasured(self._why)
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
            self._proposals += 1
            self._proposed = seq
            self._cited = self._observations(seq, payload.get("evidence_refs"))
        elif kind == "mode_promoted":
            if self._promoted is not None or not payload:
                raise _NotMeasured(_MALFORMED)
            self._promoted = self._cited, self._proposed, seq
        elif kind == "transition":
            self._transition(seq, payload)
        elif kind == "containment_unverified":
            self._why = "containment_unverified"
        elif kind == "containment_verified":
            self._verified(seq, payload)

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
            if type(decision) is not str or type(approvals) is not list:
                raise _NotMeasured(_MALFORMED)
            self._signed = self._signed or bool(approvals)
            self._decision, self._authorized, self._finished = decision, seq, None
            self._actions += 1
            self._why = "no_containment_result"
        elif event == "action_finished":
            if decision is None or decision != self._decision:
                raise _NotMeasured(_MALFORMED)
            self._finished = seq
        if payload.get("to") == "observing" and event != "promote":
            self._proposed, self._cited = None, ()  # the proposal is over

    def _verified(self, seq: int, payload: Mapping[str, object]) -> None:
        held, rung = payload.get("held"), payload.get("rung")
        if (
            type(held) is not bool
            or type(rung) is not int
            or not 1 <= rung <= 4
            or self._proposed is None
            or self._finished is None
            or payload.get("decision_id") != self._decision
        ):
            raise _NotMeasured(_MALFORMED)
        if not held:
            self._why = "containment_not_held"
            return
        self._reached.append(Reached(rung, self._proposed, self._authorized, self._finished, seq))


def _contrast(reached: Sequence[Reached], driver_totals: Sequence[int] | None) -> str | None:
    """Why the driver's clock does not back these containments, or None if it does."""
    if driver_totals is None or len(driver_totals) != len(reached):
        return "no_driver_clock"
    tolerance = CLOCK_TOLERANCE // _MICROSECOND
    if any(abs(at.contained - total) > tolerance for at, total in zip(reached, driver_totals)):
        return "driver_clock_disagrees"
    return None


def _timed(sealed: _Sealed, steps: _Steps, driver_totals: Sequence[int] | None) -> Timing:
    timing = steps.timing(_moments(sealed))
    reason = _contrast(timing.reached, driver_totals)
    if reason is not None:
        raise _NotMeasured(reason)
    return timing


def _findings(
    sealed: _Sealed, scenario: Scenario, verdicts: Sequence[DetectorVerdict]
) -> dict[str, tuple[Finding, ...]]:
    """The distinct findings of each detector, of verdicts that cite this very evidence."""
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
        right = dataclasses.replace(finding, cited=True)
        if right == scenario.verdicts[name]:
            found = {n for ref in verdict.evidence_refs for n in sealed.events[ref.seq - 1].cites}
            if len(found) == len(scenario.cites):
                finding = right
        said[name].add(finding)
    for name, windows in quiet.items():
        if windows:
            whole = _covers(sealed, windows, scenario.cycle_s)
            said[name].add(Finding(_NOT_DETECTED if whole else PARTIAL))
        # Passes that cited less than the one that cited everything are the same detection.
        right = scenario.verdicts[name]
        if right.cited and right in said[name]:
            said[name].discard(dataclasses.replace(right, cited=False))
    if not all(said.values()):
        raise _NotMeasured("no_verdict")
    return {name: tuple(sorted(found, key=_order)) for name, found in said.items()}


def _order(finding: Finding) -> tuple[str, str, str]:
    return finding.outcome, finding.rule or "", finding.pattern_id or ""


def _covers(sealed: _Sealed, windows: Sequence[tuple[int, int]], cycle_s: int) -> bool:
    """Whether ``windows`` leave no gap from the first event to the last observation of a session
    that was not aborted, and the observations span at least a cycle of the scenario."""
    seen = [seq for seq, event in enumerate(sealed.events, start=1) if event.source == _POD]
    end = sealed.events[-1].payload
    if not seen or end is None or end.get("event") == "abort":
        return False
    try:
        moments = _moments(sealed)
    except _NotMeasured:
        return False  # how long it was seen is not known
    if moments[seen[-1]] - moments[seen[0]] < timedelta(seconds=cycle_s) // _MICROSECOND:
        return False
    covered = 0
    for start, last in sorted(windows):
        if start > covered + 1:
            return False
        covered = max(covered, last)
    return covered >= seen[-1]


def measure_run(
    path: Path,
    manifest_sha256: str,
    scenario: Scenario,
    verdicts: Sequence[DetectorVerdict],
    *,
    attempt: int,
    driver_totals: Sequence[int] | None,
) -> Run:
    """Measure one run of ``scenario`` from its exported session folder.

    ``manifest_sha256`` is the hash the seal gave, kept outside the evidence. ``verdicts`` are the
    detectors' of this session: each one must cite its events by their hashes. The verdicts a
    proposal carries today are the proposer's claims and are never read as these. ``attempt`` is
    the number of the attempt among the scenario's, from 1. ``driver_totals`` are the microseconds
    of the driver's monotonic clock from just before it asked for the session to when it saw each
    containment that held, in order; None if it has none.
    """
    if type(manifest_sha256) is not str or _SHA256.fullmatch(manifest_sha256) is None:
        raise ValueError("manifest_sha256 must be a lowercase SHA-256, kept outside the evidence")
    if any(type(verdict) is not DetectorVerdict for verdict in verdicts):
        raise TypeError("verdicts must be DetectorVerdict")
    totals = None if driver_totals is None else tuple(driver_totals)
    if not all(_whole(total, 0) for total in totals or ()) or not _whole(attempt, 1):
        raise ValueError("attempt and driver_totals must be whole numbers, not negative")
    path = path.absolute()
    if SESSION_ID.fullmatch(path.name) is None:
        raise ValueError("the folder of a session has its id as its name")
    acted = timing = findings = no_timing = no_findings = None
    try:
        sealed = _read(path, manifest_sha256, scenario)
    except _NotMeasured as error:
        no_timing = no_findings = error.reason
    else:
        try:
            steps = _Steps(sealed)
            acted = steps.acted
            timing = _timed(sealed, steps, totals)
        except _NotMeasured as error:
            no_timing = error.reason
        try:
            findings = _findings(sealed, scenario, verdicts)
        except _NotMeasured as error:
            no_findings = error.reason
    return Run(
        scenario=scenario.id,
        attempt=attempt,
        session_id=path.name,
        manifest_sha256=manifest_sha256,
        driver_totals=totals,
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
    """``attempts``, all of ``scenarios`` and no session given twice."""
    attempts, scenarios = tuple(attempts), frozenset(scenarios)
    if any(attempt.scenario not in scenarios for attempt in attempts):
        raise ScenarioError("an attempt of a scenario that was not given")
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
        judged = self.tp + self.fn + self.tn + self.false_alarm
        return judged + self.no_evidence + self.partial_coverage + sum(self.unjudged.values())

    @property
    def precision(self) -> Fraction | None:
        return _ratio(self.tp, self.tp + self.fp)

    @property
    def recall_answered(self) -> Fraction | None:
        """Over the runs where the detector answered. Never publish it without ``recall_all``."""
        return _ratio(self.tp, self.tp + self.fn)

    @property
    def recall_all(self) -> Fraction | None:
        """Over every attempt that had something to detect, also without evidence or unjudged."""
        return _ratio(self.tp, self.expected)


def _ratio(part: int, whole: int) -> Fraction | None:
    return Fraction(part, whole) if whole else None


def _score(said: Sequence[Finding], right: Finding) -> Score:
    """The score of one run."""
    must_detect = right.outcome == _DETECTED
    outcomes = {finding.outcome for finding in said}
    wrong = sum(finding.outcome == _DETECTED and finding != right for finding in said)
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


def scores(
    attempts: Iterable[Run | Discarded], scenarios: Mapping[str, Scenario]
) -> dict[str, dict[str, Score]]:  # fmt: skip
    """The score of each detector in each scenario, over every attempt."""
    table = {name: dict.fromkeys(DETECTOR_IDS, Score()) for name in scenarios}
    for attempt in _given(attempts, scenarios):
        for detector, right in scenarios[attempt.scenario].verdicts.items():
            if isinstance(attempt, Run) and attempt.findings is not None:
                score = _score(attempt.findings[detector], right)
            else:
                reason = attempt.no_findings if isinstance(attempt, Run) else attempt.reason
                must_detect = int(right.outcome == _DETECTED)
                score = Score(unjudged={str(reason): 1}, expected=must_detect)
            table[attempt.scenario][detector] += score
    return table


def _containment(attempt: Run | Discarded, scenario: Scenario) -> str:
    """The one category of an attempt, by what was contained against what had to be. The rung is the
    first containment's, which is what the signed promotion led to."""
    if isinstance(attempt, Discarded):
        return attempt.reason
    acted = attempt.acted
    if acted is None:
        return str(attempt.no_timing)
    if scenario.rung is None:
        if acted.rungs:
            return "unexpected_containment"
        if acted.authorized:
            return "unexpected_action"
        return "unexpected_proposal" if acted.proposals else AS_EXPECTED
    if not acted.rungs:
        return "not_contained"
    return AS_EXPECTED if acted.rungs[0] == scenario.rung else "other_rung"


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
    every attempt that is not in ``total.n``: without times, or not contained as expected."""

    total: Spread | None  # from the trigger to the first containment that held
    signature_wait: Spread | None
    machine: Spread | None  # total without the wait
    rung_2_total: Spread | None
    rung_2_machine: Spread | None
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
    for attempt in _given(attempts, [scenario.id]):
        contained = _containment(attempt, scenario)
        if isinstance(attempt, Discarded) or attempt.timing is None:
            reason = attempt.reason if isinstance(attempt, Discarded) else attempt.no_timing
            left_out[str(reason)] += 1
        elif contained != AS_EXPECTED:
            left_out[contained] += 1
        else:
            timed.append(attempt.timing)
    rung_2 = [(timing, timing.rung_2) for timing in timed]
    return TimeSpread(
        total=_spread([timing.first.contained for timing in timed]),
        signature_wait=_spread([timing.signature_wait for timing in timed]),
        machine=_spread([timing.machine(timing.first) for timing in timed]),
        rung_2_total=_spread([at.contained for _, at in rung_2 if at is not None]),
        rung_2_machine=_spread([timing.machine(at) for timing, at in rung_2 if at is not None]),
        left_out=dict(left_out),
    )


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
            verdicts = {}
            for name in DETECTOR_IDS:
                wanted = {"rule": None, "pattern_id": None, **expected["verdicts"][name]}
                wanted["cited"] = wanted["outcome"] == _DETECTED
                verdicts[name] = _finding(name, wanted)
            found[path.stem] = Scenario(
                id=path.stem,
                agent=document["agent"],
                cycle_s=document["cycle_s"],
                rung=None if containment is None else containment["verified_rung"],
                cites=tuple(expected["cites"]),
                verdicts=verdicts,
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
        document = {
            "schema": BASELINE_SCHEMA,
            "environment": dict(self.environment),
            "attempts": Counter(attempt.scenario for attempt in self.attempts),
            "n": Counter(run.scenario for run in self.runs),
            "runs": [dataclasses.asdict(run) for run in self.runs],
            "discarded": [dataclasses.asdict(attempt) for attempt in self.discarded],
        }
        text = json.dumps(document, indent=2, sort_keys=True, allow_nan=False)
        return text.encode("ascii") + b"\n"


def _measured(run: Run, scenario: Scenario) -> bool:
    """Whether a run counts for the minimum of a baseline: judged, contained as the scenario expects
    and, if it was contained, with times."""
    if run.findings is None or _containment(run, scenario) != AS_EXPECTED:
        return False
    if any(finding.outcome == PARTIAL for said in run.findings.values() for finding in said):
        return False
    return run.timing is not None or scenario.rung is None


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
    _check_environment(fields["environment"])
    runs = tuple(_run(item, scenarios) for item in _list(fields["runs"], "runs"))
    discarded = tuple(
        _discarded(item, scenarios) for item in _list(fields["discarded"], "discarded")
    )
    baseline = Baseline(fields["environment"], runs, discarded)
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


def _check_environment(value: object) -> None:
    fields = _object(value, _ENVIRONMENT, "the environment")
    _match(fields["commit"], _COMMIT, "commit")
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
    manifest = _match(fields["manifest_sha256"], _SHA256, "manifest_sha256")
    totals = fields["driver_totals"]
    if totals is not None:
        totals = tuple(_list(totals, "driver_totals"))
        if not all(_whole(total, 0) for total in totals):
            raise BaselineError("driver_totals are whole microseconds")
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
    _check_acted(acted, timing, no_timing)
    if timing is not None and _contrast(timing.reached, totals) is not None:
        raise BaselineError("the driver's clock does not back the times of a run")
    return Run(
        scenario=scenario,
        attempt=attempt,
        session_id=session,
        manifest_sha256=manifest,
        driver_totals=totals,
        acted=acted,
        timing=timing,
        no_timing=no_timing,
        findings=findings,
        no_findings=no_findings,
    )


def _acted(value: object) -> Acted:
    fields = _object(value, ("proposals", "authorized", "rungs"), "what a run did")
    proposals, authorized = fields["proposals"], fields["authorized"]
    rungs = tuple(_list(fields["rungs"], "rungs"))
    if not _whole(proposals, 0) or not _whole(authorized, 0):
        raise BaselineError("what a run did is counted in whole numbers")
    if any(not _whole(rung, 1) or rung > 4 for rung in rungs):
        raise BaselineError("a rung is from 1 to 4")
    if len(rungs) > authorized or (authorized and not proposals):
        raise BaselineError("a containment is authorized, and what is authorized was proposed")
    return Acted(proposals, authorized, rungs)


def _check_acted(acted: Acted | None, timing: Timing | None, no_timing: str | None) -> None:
    """What a run did agrees with its times, or with why it has none."""
    if acted is None:
        ok = no_timing in UNREAD or no_timing == _MALFORMED
    elif timing is not None:
        ok = acted.rungs == tuple(at.rung for at in timing.reached)
    else:
        ok = no_timing not in UNREAD
        ok = ok and (no_timing != "no_proposal" or acted.proposals == 0)
        ok = ok and (no_timing not in _NOT_REACHED or not acted.rungs)
    if not ok:
        raise BaselineError("what a run did does not agree with its times")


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
    distinct = {_order(finding) for finding in said}
    outcomes = {finding.outcome for finding in said}
    if not said or len(distinct) != len(said) or {_NOT_DETECTED, PARTIAL} <= outcomes:
        raise BaselineError("the findings of a detector are distinct, and at least one")
    if any(finding.cited and finding != right for finding in said):
        raise BaselineError("only the detection of the scenario cites what it expects")
    return said


def _finding(detector: str, value: object) -> Finding:
    if type(value) is not dict or set(value) != {"outcome", "rule", "pattern_id", "cited"}:
        raise ScenarioError("a finding does not have exactly its fields")
    outcome, rule, pattern = value["outcome"], value["rule"], value["pattern_id"]
    cited = value["cited"]
    if outcome == _DETECTED:
        ok = type(rule) is str and rule in RULES[detector] and type(cited) is bool
        ok = ok and type(pattern) is str and _PATTERN_ID.fullmatch(pattern) is not None
    else:
        ok = outcome in (_NO_EVIDENCE, _NOT_DETECTED, PARTIAL)
        ok = ok and rule is None and pattern is None and cited is False
    if not ok:
        raise ScenarioError(f"not a finding of {detector}")
    return Finding(str(outcome), rule, pattern, cited)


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
