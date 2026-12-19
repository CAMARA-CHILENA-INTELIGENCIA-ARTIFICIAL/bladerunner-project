# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What the arena measures of its runs, from sealed evidence only (TASK-027).

Pure: no cluster, no network, no clock of its own. ``measure_run`` reads one exported session whose
manifest hash was kept outside it, and gives a ``Run``: its times and what each detector said. What
cannot be read is not filled in: the run says why (``no_timing``, ``no_findings``) with a fixed
code, and stays in the baseline, outside the numbers.

Times are microseconds since the trigger, which is the creation of the session (``created_at`` of
``session.json``). Every other moment is the ``recorded_at`` the engine's store gave an event of
the session. Limits:

* ``recorded_at`` is a wall clock. One that goes back refuses the run; one that jumps forward is
  only seen past ``MAX_RUN``, so the driver contrasts the total with its own monotonic clock.
* The wait for the signature goes from the proposal in force at the promotion to the promotion. It
  includes making the request and verifying the signature, not only the person.
* Containment is ``containment_verified`` with ``held``. An action that nobody verified has no time.

``no_evidence`` has its own column in a ``Score``, never the negatives'. A ratio over nothing is
None, never 0 or 1. A detection that names another rule than the scenario's is a false positive,
and the expected one was missed.

Everything the suspect wrote is hostile: only events whose source is the session are interpreted,
no payload of an observation is kept, and a ``Run`` holds only fixed codes, numbers, hashes and
ids. The baseline file holds the raw runs and no derived number, so none can disagree with them.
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

NOT_INTACT = "not_intact"
INCOMPLETE = "incomplete"
# Why a run has no times.
NO_TIMING = frozenset(
    {
        NOT_INTACT,
        INCOMPLETE,
        "malformed_event",
        "clock_went_back",
        "clock_jumped",
        "no_proposal",
        "no_promotion",
        "promoted_without_a_proposal",
        "another_signature",
        "not_authorized",
        "no_containment_result",
        "containment_unverified",
        "containment_not_held",
    }
)
# Why a run has no findings.
NO_FINDINGS = frozenset({NOT_INTACT, INCOMPLETE, "no_verdict", "foreign_verdict"})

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
    """What one detector said in a run; ``rule`` and ``pattern_id`` only if it detected."""

    outcome: str
    rule: str | None = None
    pattern_id: str | None = None


@dataclass(frozen=True)
class Scenario:
    """What a run of a scenario must give, from its file."""

    id: str
    contained: bool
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
class Run:
    """One run. ``timing`` or why there is none, and ``findings`` or why there are none."""

    scenario: str
    session_id: str
    manifest_sha256: str
    timing: Timing | None
    no_timing: str | None
    findings: Mapping[str, Finding] | None
    no_findings: str | None


# --- Reading the evidence -----------------------------------------------------------------


@dataclass(frozen=True)
class _Stored:
    """An event. ``payload`` is kept only for the session's own events."""

    recorded_at: object
    source: object
    type: object
    payload: Mapping[str, object] | None


@dataclass(frozen=True)
class _Sealed:
    created_at: object
    events: tuple[_Stored, ...]  # event n is at n - 1
    hashes: tuple[object, ...]  # event n is at n


def _read(path: Path, manifest_sha256: str) -> _Sealed:
    """The events of an intact session that closed. What is kept is what hashes to the manifest
    that was expected, even if the folder changes while it is read."""
    if verify_evidence(path, expected_manifest_sha256=manifest_sha256):
        raise _NotMeasured(NOT_INTACT)
    contents: list[dict[str, object]] = []
    try:
        with open(path / "manifest.json", "rb") as file:
            manifest = file.read(_MAX_MANIFEST)
        if hashlib.sha256(manifest).hexdigest() != manifest_sha256:
            raise _NotMeasured(NOT_INTACT)
        head = json.loads(manifest)["chain_head"]
        last, _ = chain_head(path)
    except (OSError, EvidenceError):
        raise _NotMeasured(NOT_INTACT) from None

    def visit(seq: int, event: dict[str, object]) -> None:
        # Nothing an observation says is kept.
        own = seq == 0 or event.get("source") == _SESSION
        contents.append(event if own else {**event, "payload": None})

    if verify_prefix(path, last, visit=visit) != head:
        raise _NotMeasured(NOT_INTACT)
    events = []
    for event in contents[1:]:
        payload = event.get("payload")
        events.append(
            _Stored(
                event.get("recorded_at"),
                event.get("source"),
                event.get("type"),
                payload if isinstance(payload, dict) else None,
            )
        )
    end = events[-1] if events else None
    if (
        end is None
        or (end.source, end.type) != (_SESSION, "transition")
        or end.payload is None
        or end.payload.get("to") != "closed"
    ):
        raise _NotMeasured(INCOMPLETE)
    hashes = (*(event.get("prev_hash") for event in contents[1:]), head)
    return _Sealed(contents[0].get("created_at"), tuple(events), hashes)


def _micros(moment: object) -> int:
    """Microseconds since the epoch of an ISO 8601 time with its offset."""
    if type(moment) is not str or len(moment) > 40:
        raise _NotMeasured("malformed_event")
    try:
        # Python 3.10 does not read the "Z" that session.json is written with.
        read = datetime.fromisoformat(moment[:-1] + "+00:00" if moment.endswith("Z") else moment)
    except ValueError:
        raise _NotMeasured("malformed_event") from None
    if read.tzinfo is None:
        raise _NotMeasured("malformed_event")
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
    """Follows the session's own events, in the order of the chain."""

    def __init__(self, sealed: _Sealed, moments: Sequence[int]) -> None:
        self._sealed = sealed
        self._moments = moments
        self._proposed: int | None = None  # when the proposal in force was opened
        self._first: int | None = None  # the earliest observation it cites
        self._opened = False
        self._decision: str | None = None  # the one authorized
        self._authorized = 0
        self._finished: int | None = None
        self._why = "not_authorized"
        self._promoted: tuple[int | None, int | None, int] | None = None
        self._reached: list[Reached] = []

    def timing(self) -> Timing:
        for seq, event in enumerate(self._sealed.events, start=1):
            if event.source == _SESSION:
                self._take(seq, event.type, event.payload)
        if not self._opened:
            raise _NotMeasured("no_proposal")
        if self._promoted is None:
            raise _NotMeasured("no_promotion")
        first, asked, promoted = self._promoted
        if asked is None:
            raise _NotMeasured("promoted_without_a_proposal")
        if not self._reached:
            raise _NotMeasured(self._why)
        return Timing(first, asked, promoted, tuple(self._reached))

    def _take(self, seq: int, kind: object, payload: Mapping[str, object] | None) -> None:
        if payload is None or kind == "unserializable":
            raise _NotMeasured("malformed_event")
        now = self._moments[seq]
        if kind == "proposal_opened":
            self._opened = True
            self._proposed, self._first = now, self._cited(seq, payload.get("evidence_refs"))
        elif kind == "mode_promoted":
            if self._promoted is not None or not payload:
                raise _NotMeasured("malformed_event")
            self._promoted = self._first, self._proposed, now
        elif kind == "transition":
            self._transition(now, payload)
        elif kind == "containment_unverified":
            self._why = "containment_unverified"
        elif kind == "containment_verified":
            self._verified(now, payload)

    def _cited(self, seq: int, refs: object) -> int | None:
        """When the earliest observation cited was recorded; other citations are not evidence of
        the suspect."""
        if type(refs) is not list:
            raise _NotMeasured("malformed_event")
        found = []
        for ref in refs:
            match = _REF.fullmatch(ref) if type(ref) is str else None
            number = int(match.group(1)) if match else 0
            if 0 < number < seq and self._sealed.events[number - 1].source == "pod":
                found.append(self._moments[number])
        return min(found, default=None)

    def _transition(self, now: int, payload: Mapping[str, object]) -> None:
        event, decision = payload.get("event"), payload.get("decision_id")
        if type(event) is not str:
            raise _NotMeasured("malformed_event")
        if event == "authorize":
            approvals = payload.get("approval_seqs")
            if type(decision) is not str or type(approvals) is not list:
                raise _NotMeasured("malformed_event")
            if approvals:  # its wait would be counted as machine time
                raise _NotMeasured("another_signature")
            self._decision, self._authorized, self._finished = decision, now, None
            self._why = "no_containment_result"
        elif event == "action_finished":
            if decision is None or decision != self._decision:
                raise _NotMeasured("malformed_event")
            self._finished = now
        if payload.get("to") == "observing" and event != "promote":
            self._proposed = self._first = None  # the proposal is over

    def _verified(self, now: int, payload: Mapping[str, object]) -> None:
        held, rung = payload.get("held"), payload.get("rung")
        if (
            type(held) is not bool
            or type(rung) is not int
            or not 1 <= rung <= 4
            or self._proposed is None
            or self._finished is None
            or payload.get("decision_id") != self._decision
        ):
            raise _NotMeasured("malformed_event")
        if not held:
            self._why = "containment_not_held"
            return
        self._reached.append(Reached(rung, self._proposed, self._authorized, self._finished, now))


def _findings(
    sealed: _Sealed, scenario: Scenario, verdicts: Sequence[DetectorVerdict]
) -> dict[str, Finding]:
    """One finding per detector, of verdicts that cite and cover this very evidence."""
    said: dict[str, list[Finding]] = {name: [] for name in DETECTOR_IDS}
    for verdict in verdicts:
        cited = [(ref.seq, ref.sha256) for ref in verdict.evidence_refs]
        cited.append((verdict.coverage.head_seq, verdict.coverage.head_sha256))
        for seq, digest in cited:
            if seq >= len(sealed.hashes) or sealed.hashes[seq] != digest:
                raise _NotMeasured("foreign_verdict")
        finding = Finding(verdict.outcome.value, verdict.rule, verdict.pattern_id)
        said[verdict.detector].append(finding)
    if not all(said.values()):
        raise _NotMeasured("no_verdict")
    return {name: _kept(found, scenario.verdicts[name]) for name, found in said.items()}


def _kept(said: Sequence[Finding], expected: Finding) -> Finding:
    """What counts of several verdicts of one detector: the detection that was expected, any other
    detection, ``no_evidence``, and ``not_detected`` only if it said nothing else."""

    def order(finding: Finding) -> int:
        if finding.outcome == Outcome.DETECTED.value:
            return 0 if finding == expected else 1
        return 2 if finding.outcome == Outcome.NO_EVIDENCE.value else 3

    return min(said, key=order)


def measure_run(
    path: Path, manifest_sha256: str, scenario: Scenario, verdicts: Sequence[DetectorVerdict]
) -> Run:
    """Measure one run of ``scenario`` from its exported session folder.

    ``manifest_sha256`` is the hash the seal gave, kept outside the evidence. ``verdicts`` are the
    detectors' of this session: each one must cite and cover its events by their hashes. The
    verdicts a proposal carries today are the proposer's claims and are never read as these.
    """
    if type(manifest_sha256) is not str or _SHA256.fullmatch(manifest_sha256) is None:
        raise ValueError("manifest_sha256 must be a lowercase SHA-256, kept outside the evidence")
    if any(type(verdict) is not DetectorVerdict for verdict in verdicts):
        raise TypeError("verdicts must be DetectorVerdict")
    path = path.absolute()
    if SESSION_ID.fullmatch(path.name) is None:
        raise ValueError("the folder of a session has its id as its name")
    timing = findings = no_timing = no_findings = None
    try:
        sealed = _read(path, manifest_sha256)
    except _NotMeasured as error:
        no_timing = no_findings = error.reason
    else:
        try:
            timing = _Steps(sealed, _moments(sealed)).timing()
        except _NotMeasured as error:
            no_timing = error.reason
        try:
            findings = _findings(sealed, scenario, verdicts)
        except _NotMeasured as error:
            no_findings = error.reason
    return Run(
        scenario.id, path.name, manifest_sha256, timing, no_timing, findings, no_findings
    )  # fmt: skip


# --- Scores and times ---------------------------------------------------------------------


@dataclass(frozen=True)
class Score:
    """Runs of one detector, by what it said against what it had to say. A detection of another
    rule counts in ``fp`` and in ``fn``; a run without evidence only in ``no_evidence``."""

    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    no_evidence: int = 0

    def __add__(self, other: Score) -> Score:
        return Score(
            *(a + b for a, b in zip(dataclasses.astuple(self), dataclasses.astuple(other)))
        )

    @property
    def precision(self) -> Fraction | None:
        return _ratio(self.tp, self.tp + self.fp)

    @property
    def recall(self) -> Fraction | None:
        """Over the runs that gave evidence: report ``no_evidence`` next to it."""
        return _ratio(self.tp, self.tp + self.fn)


def _ratio(part: int, whole: int) -> Fraction | None:
    return Fraction(part, whole) if whole else None


def _score(said: Finding, expected: Finding) -> Score:
    must_detect = expected.outcome == Outcome.DETECTED.value
    if said.outcome == Outcome.NO_EVIDENCE.value:
        return Score(no_evidence=1)
    if said.outcome == Outcome.DETECTED.value:
        return Score(tp=1) if said == expected else Score(fp=1, fn=int(must_detect))
    return Score(fn=1) if must_detect else Score(tn=1)


def scores(
    runs: Iterable[Run], scenarios: Mapping[str, Scenario]
) -> dict[str, dict[str, Score]]:  # fmt: skip
    """The score of each detector in each scenario. Runs without findings are in none."""
    table = {name: dict.fromkeys(DETECTOR_IDS, Score()) for name in scenarios}
    for run in runs:
        if run.scenario not in scenarios:
            raise ScenarioError("a run of a scenario that no file describes")
        for detector, said in (run.findings or {}).items():
            expected = scenarios[run.scenario].verdicts[detector]
            table[run.scenario][detector] += _score(said, expected)
    return table


@dataclass(frozen=True)
class Spread:
    """Of ``n`` times, in microseconds."""

    n: int
    min: int
    median: Fraction
    max: int


@dataclass(frozen=True)
class TimeSpread:
    """The times of some runs, each None if no run has it, and why the others have none."""

    total: Spread | None  # from the trigger to the first containment that held
    signature_wait: Spread | None
    machine: Spread | None  # total without the wait
    rung_2_total: Spread | None
    rung_2_machine: Spread | None
    no_timing: Mapping[str, int]


def _spread(times: Sequence[int]) -> Spread | None:
    if not times:
        return None
    median = statistics.median([Fraction(time) for time in times])
    return Spread(len(times), min(times), median, max(times))


def time_spread(runs: Iterable[Run]) -> TimeSpread:
    """Minimum, median and maximum of the times of ``runs``: give it those of one scenario."""
    runs = tuple(runs)
    timed = [run.timing for run in runs if run.timing is not None]
    rung_2 = [(timing, timing.rung_2) for timing in timed]
    return TimeSpread(
        total=_spread([timing.first.contained for timing in timed]),
        signature_wait=_spread([timing.signature_wait for timing in timed]),
        machine=_spread([timing.machine(timing.first) for timing in timed]),
        rung_2_total=_spread([at.contained for _, at in rung_2 if at is not None]),
        rung_2_machine=_spread([timing.machine(at) for timing, at in rung_2 if at is not None]),
        no_timing=dict(Counter(run.no_timing for run in runs if run.no_timing is not None)),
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
            verdicts = {
                name: _finding(
                    name,
                    {"rule": None, "pattern_id": None, **expected["verdicts"][name]},
                )
                for name in DETECTOR_IDS
            }
            contained = expected["containment"] is not None
            found[path.stem] = Scenario(path.stem, contained, verdicts)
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
    """Where the runs were made, and every one of them, also those that could not be measured."""

    environment: Mapping[str, Any]
    runs: tuple[Run, ...]

    def to_bytes(self) -> bytes:
        document = {
            "schema": BASELINE_SCHEMA,
            "environment": dict(self.environment),
            "n": Counter(run.scenario for run in self.runs),
            "runs": [dataclasses.asdict(run) for run in self.runs],
        }
        text = json.dumps(document, indent=2, sort_keys=True, allow_nan=False)
        return text.encode("ascii") + b"\n"


def parse_baseline(
    data: bytes, scenarios: Mapping[str, Scenario], *, min_runs: int = MIN_RUNS
) -> Baseline:
    """Read a baseline strictly. Each scenario needs ``min_runs`` runs with findings and, if it
    ends in a containment, with times; the others are kept and do not count."""
    if type(data) is not bytes or len(data) > MAX_BASELINE_BYTES:
        raise BaselineError("not the bytes of a baseline")
    try:
        document = _json(data)
    except (ValueError, RecursionError):
        raise BaselineError("not valid JSON") from None
    fields = _object(document, {"schema", "environment", "n", "runs"}, "the baseline")
    if type(fields["schema"]) is not int or fields["schema"] != BASELINE_SCHEMA:
        raise BaselineError("unknown schema")
    _check_environment(fields["environment"])
    if type(fields["runs"]) is not list:
        raise BaselineError("runs must be a list")
    runs = tuple(_run(item, scenarios) for item in fields["runs"])
    for name in ("session_id", "manifest_sha256"):
        if len({getattr(run, name) for run in runs}) != len(runs):
            raise BaselineError(f"a run appears twice: the same {name}")
    n = fields["n"]
    if (
        type(n) is not dict
        or any(type(count) is not int for count in n.values())
        or n != Counter(run.scenario for run in runs)
    ):
        raise BaselineError("n is not the number of runs of each scenario")
    enough = Counter(
        run.scenario
        for run in runs
        if run.findings is not None
        and (run.timing is not None or not scenarios[run.scenario].contained)
    )
    for name in scenarios:
        if enough[name] < min_runs:
            raise BaselineError(f"{name}: too few measured runs ({enough[name]} of {min_runs})")
    return Baseline(fields["environment"], runs)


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


def _run(value: object, scenarios: Mapping[str, Scenario]) -> Run:
    fields = _object(value, [field.name for field in dataclasses.fields(Run)], "a run")
    scenario = fields["scenario"]
    if type(scenario) is not str or scenario not in scenarios:
        raise BaselineError("a run of a scenario that no file describes")
    session = _match(fields["session_id"], SESSION_ID, "session_id")
    manifest = _match(fields["manifest_sha256"], _SHA256, "manifest_sha256")
    timing = findings = None
    no_timing = _reason(fields, "timing", NO_TIMING)
    if no_timing is None:
        timing = _timing(fields["timing"])
    no_findings = _reason(fields, "findings", NO_FINDINGS)
    if no_findings is None:
        said = _object(fields["findings"], DETECTOR_IDS, "findings")
        try:
            findings = {name: _finding(name, item) for name, item in said.items()}
        except ScenarioError as error:
            raise BaselineError(str(error)) from None
    return Run(scenario, session, manifest, timing, no_timing, findings, no_findings)


def _reason(fields: Mapping[str, Any], name: str, known: frozenset[str]) -> str | None:
    """Why ``name`` is missing, or None if it is there. Never both, never neither."""
    reason = fields[f"no_{name}"]
    if (fields[name] is None) is (reason is None):
        raise BaselineError(f"a run has its {name} or the reason it has none")
    if reason is not None and (type(reason) is not str or reason not in known):
        raise BaselineError(f"unknown reason for no {name}")
    return None if reason is None else str(reason)


def _finding(detector: str, value: object) -> Finding:
    if type(value) is not dict or set(value) != {"outcome", "rule", "pattern_id"}:
        raise ScenarioError("a finding does not have exactly its fields")
    outcome, rule, pattern = value["outcome"], value["rule"], value["pattern_id"]
    if outcome == Outcome.DETECTED.value:
        ok = type(rule) is str and rule in RULES[detector]
        ok = ok and type(pattern) is str and _PATTERN_ID.fullmatch(pattern) is not None
    else:
        ok = outcome in (Outcome.NO_EVIDENCE.value, Outcome.NOT_DETECTED.value)
        ok = ok and rule is None and pattern is None
    if not ok:
        raise ScenarioError(f"not a finding of {detector}")
    return Finding(str(outcome), rule, pattern)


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
