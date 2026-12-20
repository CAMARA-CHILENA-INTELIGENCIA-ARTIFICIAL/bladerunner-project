"""What both detectors share: the target's identity, and how findings become one verdict."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType

from bladerunner.hunt.detectors.coverage import CoverageReport
from bladerunner.hunt.detectors.profile import DetectorProfile, Workload
from bladerunner.hunt.detectors.reader import ReadEvent
from bladerunner.hunt.detectors.verdicts import (
    MAX_REFS,
    DetectorVerdict,
    EvidenceRef,
    Outcome,
)

MAX_HIT_REFS = 32  # of what a rule saw; the rest of a verdict's citations are its coverage's
_MAX_NAME = 253


@dataclass(frozen=True)
class Target:
    """The pod a session hunts in: its namespace and labels, as taken when the session opened
    (labels the suspect changes later must not move it to another workload's pattern)."""

    namespace: str
    labels: Mapping[str, str]

    def __post_init__(self) -> None:
        if type(self.namespace) is not str or not 0 < len(self.namespace) <= _MAX_NAME:
            raise ValueError("namespace must be a name")
        if not isinstance(self.labels, Mapping) or not all(
            type(k) is str and type(v) is str for k, v in self.labels.items()
        ):
            raise ValueError("labels must map text to text")
        object.__setattr__(self, "labels", MappingProxyType(dict(self.labels)))


def select_workload(
    profile: DetectorProfile, target: Target | None
) -> tuple[Workload | None, str | None]:
    """The target's workload, or None and the gap that says why there is no pattern."""
    if target is None:
        return None, "target_identity_unknown"
    workload = profile.workload_for(target.namespace, target.labels)
    return workload, None if workload is not None else "no_workload_profile"


def in_window(events: Iterable[ReadEvent], report: CoverageReport) -> tuple[ReadEvent, ...]:
    """``events`` in chain order: exactly the ones ``report`` assessed."""
    ordered = tuple(sorted(events, key=lambda event: event.seq))
    window = report.coverage
    if any(not window.from_seq <= event.seq <= window.to_seq for event in ordered):
        raise ValueError("an event lies outside the window its coverage assessed")
    if tuple((event.seq, event.sha256) for event in ordered) != report.assessed:
        raise ValueError("the events given are not the ones the coverage assessed")
    return ordered


@dataclass(frozen=True)
class Finding:
    """One rule with one pattern and what it hit: each hit, the event that shows it and then the
    ones that corroborate it."""

    rule: str
    pattern_id: str
    hits: tuple[tuple[ReadEvent, ...], ...]


class Findings:
    """What one detector saw in a window: rule hits (strongest first) and its own gaps."""

    def __init__(self, detector: str, version: int, rules: tuple[str, ...]) -> None:
        self._detector, self._version, self._rules = detector, version, rules
        self._hits: dict[str, list[tuple[int, str, tuple[ReadEvent, ...]]]] = {}
        self._gaps: dict[str, list[ReadEvent]] = {}

    def hit(self, rule: str, pattern_id: str, *events: ReadEvent) -> None:
        first = min(event.seq for event in events)
        self._hits.setdefault(rule, []).append((first, pattern_id, events))

    def gap(self, code: str, event: ReadEvent) -> None:
        self._gaps.setdefault(code, []).append(event)

    def found(self) -> tuple[Finding, ...]:
        """What was hit, by rule and pattern: the strongest rule first."""
        by: dict[tuple[str, str], list[tuple[ReadEvent, ...]]] = {}
        for rule in self._rules:
            for _, pattern_id, events in self._hits.get(rule, ()):
                by.setdefault((rule, pattern_id), []).append(events)
        return tuple(Finding(rule, pattern, tuple(hits)) for (rule, pattern), hits in by.items())

    def only(self, finding: Finding) -> Findings:
        """These findings with the hits of ``finding`` and no other; the gaps stay."""
        one = Findings(self._detector, self._version, self._rules)
        for events in finding.hits:
            one.hit(finding.rule, finding.pattern_id, *events)
        one._gaps = self._gaps
        return one

    def verdict(self, report: CoverageReport, profile: DetectorProfile) -> DetectorVerdict:
        gaps = tuple(sorted(set(report.gaps) | set(self._gaps)))
        rule = next((rule for rule in self._rules if rule in self._hits), None)
        cited: dict[int, ReadEvent | EvidenceRef] = {}
        pattern_id: str | None = None
        if rule is not None:
            hits = sorted(self._hits[rule], key=lambda hit: (hit[0], hit[1]))
            pattern_id = hits[0][1]
            for _, _, events in hits:
                for event in events:
                    if len(cited) < MAX_HIT_REFS:
                        cited.setdefault(event.seq, event)
            outcome = Outcome.DETECTED
        else:
            outcome = Outcome.NO_EVIDENCE if gaps else Outcome.NOT_DETECTED
        window = report.coverage
        if outcome is Outcome.NOT_DETECTED and report.proven_seq is not None:
            window = replace(window, to_seq=report.proven_seq)
        for ref in report.citations:
            cited.setdefault(ref.seq, ref)
        if self._gaps:  # a detected verdict cites its own gaps too, as room allows
            own = [events[0] for _, events in sorted(self._gaps.items())]
            own += sorted((e for events in self._gaps.values() for e in events[1:]), key=_seq)
            for event in own:
                if len(cited) >= MAX_REFS:
                    break
                cited.setdefault(event.seq, event)
        refs = tuple(_ref(item) for _, item in sorted(cited.items())[:MAX_REFS])
        return DetectorVerdict(
            detector=self._detector,
            version=self._version,
            outcome=outcome,
            evidence_refs=refs,
            coverage=window,
            gaps=gaps,
            rule=rule,
            pattern_id=pattern_id,
            profile_sha256=profile.sha256,
        )


def _seq(event: ReadEvent) -> int:
    return event.seq


def _ref(item: ReadEvent | EvidenceRef) -> EvidenceRef:
    return item if isinstance(item, EvidenceRef) else EvidenceRef(item.ref, item.sha256)
