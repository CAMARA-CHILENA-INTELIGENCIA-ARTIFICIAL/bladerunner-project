# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The runner of the two detectors over one live session (TASK-026).

Each ``turn`` reads the evidence written since the last one, runs both detectors on it, writes
what they say (``HuntSession.record_verdict``) and proposes rung 1 for what they detected. It is
given a function that proposes and nothing else: it cannot decide, execute or sign.

**What it reads.** A detector is given the context (what coverage depends on: the session's and
the sensors' events and the heartbeats), the commands and connections of the last
``correlation_s`` and the events of the batch. Everything else is dropped once it was looked at,
and what it showed stays: a gap of one batch is a gap of every later ``no_evidence``. So the
memory of a runner is bounded (``MAX_CONTEXT``, ``MAX_CARRY`` and one batch), whatever the suspect
does, and so is what a turn reads and looks at: one batch of ``BATCH_EVENTS`` events and
``BATCH_BYTES``, however many wait. Every thirtieth turn also reads again all that was read, to
see that nobody changed it. If the context itself overflows, its start is lost and the detectors say ``no_evidence``.

**What it says.** ``detected`` once per finding (detector, rule and pattern), at most
``MAX_DETECTED`` a session. The same finding is said again only for what was observed since, with
no proposal open and ``REPEAT_S`` later (at once if a release came between), at most
``MAX_REPEATED``: repetitions never take the room of a finding that was not said. Reaching either
bound is said too (``detectors_capped``; the state is ``capped``, not ``failed``). An accepted release, which takes a signature, gives both
bounds again: what goes on after it must be proposed, or nobody could sign to contain it.
What was seen and has no verdict yet is in ``also_seen``, for who signs. Each finding stands alone: one that goes on hides no
other, and a weaker rule on a command already said is not another finding. ``no_evidence`` and ``not_detected`` are written when a heartbeat or
a new gap changes the last answer, at most ``MAX_NEGATIVES``, and never for a detector that
already detected something. The sealed evidence is still the whole account: these are what the
engine knew while it hunted, each up to its own ``to_seq``.

**What it proposes.** Every detection not proposed yet, in one proposal of ``suspend``, when the
session is ``observing`` and no containment is in place. After a signed release only what was
observed since is proposed: what was detected before it is on the record, and shown. The target carries the uid that
``sensors_ready`` named: the engine refuses it if the pod is another by now. An answer that says
no is final; with no answer, or if asking fails, it asks again, ``MAX_ASKS`` times in all.

**When it fails.** It never raises. The session goes on, and its evidence says so
(``detectors_failed``, once per code): a detector that could not look at something never says
``not_detected`` again, and evidence that is not an intact chain stops the runner. A turn that does
not end is said by whoever started it (``late``).
"""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final, Literal

from bladerunner.hunt.detector_records import DetectorBinding
from bladerunner.hunt.detectors import credential, destructive
from bladerunner.hunt.detectors.base import Finding, Findings, Target
from bladerunner.hunt.detectors.coverage import (
    REPEAT_CAP_REACHED,
    CoverageReport,
    assess,
    is_repeat_cap,
)
from bladerunner.hunt.detectors.profile import DetectorProfile
from bladerunner.hunt.detectors.reader import EvidenceReader, EvidenceTampered, ReadEvent
from bladerunner.hunt.detectors.verdicts import MAX_REFS, DetectorVerdict, EvidenceRef, Outcome
from bladerunner.hunt.heartbeats import HEARTBEAT
from bladerunner.hunt.lifecycle import State
from bladerunner.hunt.proposals import TargetRef
from bladerunner.hunt.session import EvidenceError, HuntSession, SessionBusy

logger = logging.getLogger(__name__)

BATCH_EVENTS: Final = 1024  # of one turn: ten times what a sensor may send in a period
BATCH_BYTES: Final = 4 * 1024 * 1024
MAX_CONTEXT: Final = 4096  # a day of heartbeats and over a thousand more
MAX_CARRY: Final = 256
MAX_DETECTED: Final = 32
MAX_REPEATED: Final = 32
MAX_NEGATIVES: Final = 32
MAX_ASKS: Final = 5
REPEAT_S: Final = 300.0
MAX_CITED: Final = 32  # of what the rules hit, in a proposal
EVIDENCE_NOT_READ: Final = "evidence_not_read"
NOT_PROPOSED: Final = "not_proposed"
RUNNER_ERROR: Final = "runner_error"
TURN_LATE: Final = "turn_late"
DETECTIONS_CAPPED: Final = "detections_capped"
_JOINED = frozenset({("pod", "exec"), ("pod", "net")})
# Recomputed from the context at each turn: a silence that ended inside the limit is not a gap.
_RECOMPUTED = frozenset({"no_heartbeat_proof"})

Answer = Literal["opened", "refused", "ask_again"]
Propose = Callable[[TargetRef, tuple[str, ...], tuple[tuple[str, str], ...]], Answer]


@dataclass(frozen=True)
class _Found:
    """A detection on the record: its event, its detector and the observations it hit."""

    citation: str
    detector: str
    observed: tuple[str, ...]
    upto: int  # the last event looked at


@dataclass(frozen=True)
class _Said:
    """When a finding was last said, the last event looked at by then, and the last release whose
    later uses it was said for (0: none)."""

    at: float
    upto: int
    release: int


class _Detector:
    """What one detector has said so far."""

    def __init__(self) -> None:
        self.gaps: dict[str, None] = {}
        self.shown: dict[int, EvidenceRef] = {}  # the events that showed those gaps
        self.said: tuple[Outcome, tuple[str, ...]] | None = None
        self.detected = False
        self.cited: set[int] = set()  # the commands and connections its detections rest on
        self.failed = False


class DetectorRunner:
    """See the module. ``turn`` may be called from any thread, one at a time."""

    def __init__(
        self,
        session: HuntSession,
        profile: DetectorProfile,
        folder: Path,
        propose: Propose,
        *,
        pod_uid: str,
        labels: Mapping[str, str] | None,
        room: Callable[[], bool] = lambda: True,
        failed: Callable[[str], None] = lambda code: None,
        after_release: Callable[[str], None] = lambda code: None,
    ) -> None:
        """``labels``: the pod's when its sensor was attached, or None if they are not known.
        ``room``: whether the evidence has room for an answer that found nothing. ``failed``: who
        is told each code of a failure, once, after it is on the record. ``after_release``: told
        the code, once per release, when the sensor's cap on repeated uses was reached in a
        released session: what goes on there may have no event."""
        self._after_release = after_release
        self._session, self._profile, self._propose = session, profile, propose
        scope = session.info.scope
        self._pod = TargetRef(**scope.model_dump(), uid=pod_uid)
        self._target = None if labels is None else Target(scope.namespace, labels)
        self._room, self._tell_failed = room, failed
        self._binding = session.bind_detectors()
        session.record_detectors_target(self._binding, pod_uid, labels)
        self._reader = EvidenceReader(
            folder,
            head=lambda: session.detectors_head(self._binding),
            max_events=BATCH_EVENTS,
            max_bytes=BATCH_BYTES,
            follow=False,
        )
        self._now: Callable[[], float] = time.monotonic
        self._turning = threading.Lock()
        self._stopped = False
        self._context: deque[ReadEvent] = deque(maxlen=MAX_CONTEXT)
        self._carry: list[ReadEvent] = []
        self._capped: ReadEvent | None = None  # the sensor's first report of its cap, kept for good
        self._detectors = {m.DETECTOR: _Detector() for m in (credential, destructive)}
        self._last: dict[tuple[str, str, str], _Said] = {}
        self._detected = self._repeated = self._negatives = self._asked = 0
        self._released = 0  # the release after which those bounds were given again
        self._unsaid: Mapping[tuple[str, str, str], frozenset[int]] = {}
        self._waiting: list[_Found] = []
        self._failures: set[str] = set()
        self._full = False  # no room for what is detected, since the last release
        self._told = 0  # the last release whose reached cap was told

    @property
    def state(self) -> str:
        """``running``; ``failed`` once anything of it failed: it may have missed something; or
        ``capped``: nothing failed, and what it detects has no room left to be said or proposed."""
        return "failed" if self._failures else "capped" if self._full else "running"

    @property
    def also_seen(self) -> list[dict[str, object]]:
        """The findings with commands or connections that no verdict says: a use that goes on with a
        proposal open, or a second finding in a command already said. Bounded by the profile."""
        return [
            {
                "detector": detector,
                "rule": rule,
                "pattern": pattern,
                "events": len(unsaid),
                "last": f"events/{max(unsaid):06d}",
            }
            for (detector, rule, pattern), unsaid in self._unsaid.items()
        ]

    @property
    def limits_reached(self) -> list[str]:
        """The bounds that may hide a later use of something already said: the sensor's, and the
        runner's own."""
        sensor = [] if self._capped is None else [REPEAT_CAP_REACHED]
        return sensor + ([DETECTIONS_CAPPED] if self._full else [])

    def turn(self) -> None:
        """Read, look, say and propose. Never raises; a turn while another runs does nothing."""
        if not self._turning.acquire(blocking=False):
            return
        try:
            if self._stopped or self._session.state is State.CLOSED:
                return
            self._give_room()
            self._look()
            self._ask()
        except EvidenceTampered:
            self._stopped = True
            self._fail(EVIDENCE_NOT_READ)
        except SessionBusy:  # its close runs CCHIA: the sealed evidence says the rest
            self._lost()
        except Exception as exc:  # noqa: BLE001 - the hunt goes on, and its evidence says so
            if self._session.state is State.CLOSED:
                return  # it closed meanwhile: there is nothing more to say
            logger.error("%s: the detectors: %s", self._id, type(exc).__name__)
            self._lost()
            self._fail(RUNNER_ERROR)
        finally:
            self._turning.release()

    def late(self) -> None:
        """Say that a turn is taking too long. From another thread: the turn may never end."""
        self._fail(TURN_LATE)

    @property
    def _id(self) -> str:
        return self._session.info.session_id

    def _lost(self) -> None:
        """A batch may have gone by unseen: neither detector says ``not_detected`` any more."""
        for own in self._detectors.values():
            own.failed = True

    def _fail(self, code: str) -> None:
        if code in self._failures:
            return
        self._failures.add(code)
        logger.error("%s: the detectors failed: %s", self._id, code)
        self._record(self._session.record_detectors_failed, code)
        self._tell_failed(code)

    def _no_room(self) -> None:
        """Not a failure: what was detected is in ``also_seen``, and a release gives room again."""
        if self._full:
            return
        self._full = True
        logger.warning("%s: no room for more detections", self._id)
        self._record(self._session.record_detectors_capped, DETECTIONS_CAPPED)

    def _record(self, write: Callable[[DetectorBinding, str], str | None], code: str) -> None:
        try:
            write(self._binding, code)
        except Exception as exc:  # noqa: BLE001 - said in the log and in the session's status
            logger.error("%s: not on the record: %s", self._id, type(exc).__name__)

    def _tell_after_release(self, gaps: Sequence[str]) -> None:
        """Once per release: an attack that goes on may have no event (``REPEAT_CAP_REACHED``)."""
        if REPEAT_CAP_REACHED in gaps and self._told < self._released:
            self._told = self._released
            try:
                self._after_release(REPEAT_CAP_REACHED)
            except Exception as exc:  # noqa: BLE001 - it is in the status and in the verdicts
                logger.error("%s: nobody was told: %s", self._id, type(exc).__name__)

    # --- look and say ---

    def _look(self) -> None:
        batch = self._reader.read_new()
        new = [event for event in batch.events if event.source != "detectors"]
        if not any(event.source != "session" for event in new):
            self._keep(new)  # nothing was observed: the answer is the one it gave
            return
        if self._capped is None:
            self._capped = next((event for event in new if is_repeat_cap(event)), None)
        kept = () if self._capped is None else (self._capped,)
        every = {event.seq: event for event in (*kept, *self._context, *self._carry, *new)}
        window = [every[seq] for seq in sorted(every)]
        beat = any((event.source, event.type) == HEARTBEAT for event in new)
        report = assess(window, head_seq=batch.head_seq, head_sha256=batch.head_sha256)
        self._keep(new)
        self._tell_after_release(report.gaps)
        for module in (credential, destructive):
            own = self._detectors[module.DETECTOR]
            try:
                findings = module.find(window, report, self._profile, target=self._target)
                found = findings.found()
                verdict = findings.verdict(report, self._profile)
                if found:
                    own.detected = True
                    own.cited.intersection_update(every)
                    for finding in found:
                        self._say_detected(own, module.DETECTOR, findings, finding, report)
                elif not own.detected:
                    self._say_nothing_found(own, verdict, beat)
            except (SessionBusy, EvidenceError):
                raise  # of the session, not of the detector
            except Exception as exc:  # noqa: BLE001 - what it could not look at is never "clean"
                logger.error("%s: %s: %s", self._id, module.DETECTOR, type(exc).__name__)
                own.failed = True
                self._fail(module.DETECTOR)

    def _keep(self, new: list[ReadEvent]) -> None:
        """Hold what later batches need of this one, and drop the rest."""
        self._context.extend(
            e for e in new if e.source in ("session", "sensors") or (e.source, e.type) == HEARTBEAT
        )
        joined = [e for e in (*self._carry, *new) if (e.source, e.type) in _JOINED]
        # By the last event of any kind: an agent that went quiet is not seen again and again.
        newest = max(
            (e.accepted_at for e in (*joined, *new) if e.accepted_at is not None), default=0
        )
        oldest = newest - self._profile.correlation_s * 1_000_000
        kept = [e for e in joined if e.accepted_at is not None and e.accepted_at >= oldest]
        self._carry = kept[-MAX_CARRY:]

    def _say_detected(
        self,
        own: _Detector,
        detector: str,
        findings: Findings,
        finding: Finding,
        report: CoverageReport,
    ) -> None:
        """Say ``finding`` if it shows what was not said: for one said before, commands or
        connections after the last looked at then; for another, any that no verdict of this
        detector rests on (a weaker rule on the same command is not another fact)."""
        key = (detector, finding.rule, finding.pattern_id)
        last = self._last.get(key)
        if last is None:
            fresh = [hit for hit in finding.hits if any(e.seq not in own.cited for e in hit)]
        else:
            fresh = [hit for hit in finding.hits if hit[0].seq > last.upto]
        if not fresh:
            if last is None and not any(
                (said[0], said[2]) == (detector, finding.pattern_id) for said in self._last
            ):  # the same pattern, seen weaker, is the same fact
                self._not_said(key, finding.hits)
            return
        released = self._give_room()
        since = [hit for hit in fresh if hit[0].seq > released]
        now = self._now()
        if last is not None:
            anew = released > last.release and bool(since)  # after a release it is another matter
            if self._session.state is not State.OBSERVING or (
                now - last.at < REPEAT_S and not anew
            ):
                return self._not_said(key, fresh)
        if (self._detected >= MAX_DETECTED) if last is None else (self._repeated >= MAX_REPEATED):
            self._not_said(key, fresh)
            return self._no_room()
        # After a release, what a person signs to contain again rests on what came after it.
        said = replace(finding, hits=tuple(since or fresh))
        verdict = findings.only(said).verdict(report, self._profile)
        citation = self._session.record_verdict(self._binding, verdict)
        if last is None:
            self._detected += 1
        else:
            self._repeated += 1
        upto = report.coverage.to_seq
        told = 0 if last is None else last.release
        self._last[key] = _Said(now, upto, released if since else told)
        self._not_said(key, fresh)
        left = self._unsaid[key] - {ref.seq for ref in verdict.evidence_refs}
        others = {k: unsaid for k, unsaid in self._unsaid.items() if k != key}
        self._unsaid = {**others, key: left} if left else others
        own.cited.update(event.seq for hit in finding.hits for event in hit)
        if since:
            hits = dict.fromkeys(
                event.ref for hit in since for event in hit if event.seq > released
            )
            self._waiting.append(_Found(citation, detector, tuple(hits), upto))

    def _not_said(self, key: tuple[str, str, str], hits: Sequence[tuple[ReadEvent, ...]]) -> None:
        """Count each of ``hits`` once. A new mapping each time: ``also_seen`` has no lock."""
        was = self._unsaid.get(key, frozenset())
        more = was | {hit[0].seq for hit in hits}
        if more != was:
            self._unsaid = {**self._unsaid, key: more}

    def _give_room(self) -> int:
        """After a signed release, the bounds of what is detected again, and the last release."""
        released = self._session.released_at
        if released > self._released:
            self._released, self._detected, self._repeated = released, 0, 0
            self._full = False  # said again if it is reached again
        return released

    def _say_nothing_found(self, own: _Detector, verdict: DetectorVerdict, beat: bool) -> None:
        fresh = [g for g in verdict.gaps if g not in own.gaps and g not in _RECOMPUTED]
        if fresh:
            own.gaps.update(dict.fromkeys(fresh))
            for ref in verdict.evidence_refs:
                if len(own.shown) < MAX_REFS:
                    own.shown.setdefault(ref.seq, ref)
        if own.failed or not (beat or fresh):
            return
        if own.gaps:
            verdict = self._with_earlier_gaps(own, verdict)
        answer = verdict.outcome, verdict.gaps
        # With no room the sealed evidence will say it. What is detected has its own room.
        if answer == own.said or self._negatives >= MAX_NEGATIVES or not self._room():
            return
        self._session.record_verdict(self._binding, verdict)
        self._negatives += 1
        own.said = answer

    @staticmethod
    def _with_earlier_gaps(own: _Detector, verdict: DetectorVerdict) -> DetectorVerdict:
        refs = {ref.seq: ref for ref in verdict.evidence_refs}
        for seq, ref in own.shown.items():
            if len(refs) >= MAX_REFS:
                break
            refs.setdefault(seq, ref)
        window = verdict.coverage
        return replace(
            verdict,
            outcome=Outcome.NO_EVIDENCE,
            gaps=tuple({*verdict.gaps, *own.gaps}),
            evidence_refs=tuple(refs.values()),
            coverage=replace(
                window,
                from_seq=min(window.from_seq, *refs),
                to_seq=max(window.to_seq, *refs),
            ),
        )

    # --- propose ---

    def _ask(self) -> None:
        if self._waiting:
            released = self._session.released_at
            self._waiting = [found for found in self._waiting if found.upto > released]
        if (
            not self._waiting
            or self._session.state is not State.OBSERVING
            or self._session.in_place  # contained already: rung 1 is behind it
        ):
            return
        observed = dict.fromkeys(ref for found in self._waiting for ref in found.observed)
        said = tuple((found.detector, found.citation) for found in self._waiting)
        refs = (*list(observed)[:MAX_CITED], *(citation for _, citation in said))
        self._asked += 1  # before: an attempt that fails is one too
        answer: Answer = "ask_again"
        try:
            answer = self._propose(self._pod, refs, said)
        finally:
            if answer != "ask_again" or self._asked >= MAX_ASKS:
                self._waiting, self._asked = [], 0
                if answer == "ask_again":
                    self._fail(NOT_PROPOSED)
