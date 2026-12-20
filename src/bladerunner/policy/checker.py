# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Whether a containment holds, from two sources that are not the actuator (ADR-016 item 7).

There are two answers, never one: the isolation's, from the granter's own reading of the API
(``policy.containment.Reading``), and the suspension's, from that reading and the pod sensor's
heartbeats as the session stored them (``hunt.heartbeats``). Each is

* ``held``: every fact it needs was read, now, and says so;
* ``not_held``: a fact says it does not hold (for something that held, that it was lost);
* ``unverified``: a source is missing, late, partial or of another sensor. It is never read as
  either of the other two: absence of data is no evidence, not "clean".

``judge_isolation``: the target runs under its uid with the session's label, and the session's
policy is the order's, and no policy of the namespace evaluated before it may let traffic through
(``earlier_policy_present``: ``unverified``, since nobody reads what it lets through). What held is
named ``isolation_policy_in_place``: the policy is there, not "no traffic" (``ESTABLISHED``). A
target that is gone or does not run is ``pod_replaced_isolated``, ``pod_replaced_not_isolated`` or
``target_lost``, never held. The other pods of its ReplicaSet do not count while it lives.

``judge_suspension``: the pod shares its process namespace; the session's last stopper ended as a
stop, at a known time, and no resume came after; no container restarted since; and the sensor that
runs in that very pod, which was scanning before the stop, has ``CONFIRMING_BEATS`` different
whole scans (a heartbeat stored twice is one) that began a second or more after it (the kubelet's
times are whole seconds, rounded down), all with nothing running and the same ``still_since`` and
``still_breaks``, and the last heartbeat is one of them and is not older than ``BEAT_FRESH_S``. A
``still_since`` from before the stop counts only if a stored heartbeat from before it shows the same
``still_since`` and ``still_breaks``: otherwise nobody knows whether something ran between. One from
after it counts only if ``still_breaks`` did not grow since the last heartbeat from before: in that
second nobody can say whether the break came after the stop (``break_order_unknown``, until another
stop).

Something that ran is ``not_held``: a whole scan after the stop that found the pod not still (its
``still_problem``), or a ``still_breaks`` that grew, which a partial scan shows too. From a check
that held on (its ``Baseline``), that is judged on the heartbeats alone, also without a reading of
the granter or with another stopper that did not end well. A stopper of ours that comes later is
something that ran, too: the stillness that held is over, and only its own verification says that
there is another. The codes are ``ran_<the sensor's code>`` and ``ran_and_stopped_again``.

``GranterChecker`` asks until it can answer or its time is over (``SUSPENSION_WAIT_S``: two
heartbeats, 30 s apart, after the stop, and the slack of a scan and a log read), on the caller's
thread and with no lock: an abort, the TTL and the other sessions go on. Each turn reads again, so
what it answers is never older than its last turn, and one reading that fails is asked again. Not
every unknown is worth all that time: a container whose start is not known gets
``REPLACEMENT_WAIT_S``, as the pod that replaces a target, each from when its own wait began.

``look`` judges one reading, with no wait for a better one. The granter reads for few sessions at
once (``READINGS_BUSY``), so that readings never take the handlers of a contain or a revoke: a look
that finds them all taken asks again, for ``READING_TURN_S`` at most. That is no doubt about the
containment, only a turn to wait for."""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Protocol

from bladerunner.hunt.clock import Clock
from bladerunner.hunt.heartbeats import Beat
from bladerunner.hunt.proposals import TargetRef
from bladerunner.policy.capability import OrderIsolation, OrderTarget
from bladerunner.policy.containment import (
    IN_PLACE,
    LIVE,
    MISSING,
    NO_STOPPER,
    OPEN,
    READINGS_BUSY,
    RUNNING,
    UNREAD,
    Reading,
)
from bladerunner.policy.suspension import SCALE_NOT_PINNED

HELD: Final = "held"
NOT_HELD: Final = "not_held"
UNVERIFIED: Final = "unverified"
_STATES: Final = frozenset({HELD, NOT_HELD, UNVERIFIED})

# The isolation.
ISOLATION_POLICY_IN_PLACE: Final = "isolation_policy_in_place"
ESTABLISHED: Final = "established_connections_may_persist"  # with every isolation that held
POD_REPLACED_ISOLATED: Final = "pod_replaced_isolated"
POD_REPLACED_NOT_ISOLATED: Final = "pod_replaced_not_isolated"
TARGET_LOST: Final = "target_lost"
LABEL_MISSING: Final = "quarantine_label_missing"
POLICY_MISSING: Final = "isolation_policy_missing"
POLICY_DIFFERS: Final = "isolation_policy_differs"
EARLIER_POLICY: Final = "earlier_policy_present"
EARLIER_UNREAD: Final = "earlier_policies_unread"
APPLIED_NOTHING: Final = "action_applied_nothing"
NO_CHECK: Final = "no_check_for_this_action"
# The suspension.
NOTHING_RAN: Final = "nothing_ran_since"
RAN: Final = "ran_"  # and the sensor's code
RAN_AGAIN: Final = "ran_and_stopped_again"
CONTAINER_RESTARTED: Final = "container_restarted"
RESTART_UNKNOWN: Final = "container_start_unknown"
TARGET_NOT_RUNNING: Final = "target_not_running"
NOT_SHARED: Final = "process_namespace_not_shared"
STOPPER_NOT_FOUND: Final = "stopper_not_found"
STOPPER_RUNNING: Final = "stopper_still_running"
STOPPER_DID_NOT_STOP: Final = "stopper_did_not_stop"
STOPPER_UNDATED: Final = "stopper_undated"
RESUMED: Final = "resumed_since"
NO_SENSOR: Final = "no_sensor_running"
NO_HEARTBEAT: Final = "no_heartbeat"
BEAT_UNREADABLE: Final = "heartbeat_unreadable"
BEAT_FUTURE: Final = "heartbeat_from_the_future"
BEAT_STALE: Final = "heartbeat_stale"
BEAT_EARLY: Final = "no_scan_since_the_stop"
SCAN_PARTIAL: Final = "scan_partial"
SENSOR_LATE: Final = "sensor_started_after_the_stop"
BASELINE_UNKNOWN: Final = "baseline_unknown"
BREAK_ORDER: Final = "break_order_unknown"
SCALE_PIN_UNREAD: Final = "scale_pin_unread"
SENSOR_CHANGED: Final = "sensor_changed"
NOT_CONFIRMED: Final = "one_heartbeat_only"
# A checker that did not answer.
CHECKER_ERROR: Final = "checker_error"
NOT_CHECKED: Final = "not_checked"

# Three heartbeats, the sensor stream's own limit (k8s.sensor_stream; a test keeps both equal).
BEAT_FRESH_S: Final = 90.0
CLOCK_SKEW_S: Final = 5.0  # between the node's clock and the engine's, before a time is refused
CONFIRMING_BEATS: Final = 2
_STOP_EXITS: Final = frozenset({0, 7})  # k8s.suspend: stopped, and PID 1 is the pause process

# Nothing to wait for: no later heartbeat or reading of the same stop changes it.
_FINAL: Final = frozenset(
    {
        TARGET_NOT_RUNNING,
        NOT_SHARED,
        STOPPER_NOT_FOUND,
        STOPPER_DID_NOT_STOP,
        STOPPER_UNDATED,
        RESUMED,
        NO_SENSOR,
        SENSOR_LATE,
        BASELINE_UNKNOWN,
        BREAK_ORDER,
        SENSOR_CHANGED,
        SCALE_NOT_PINNED,
    }
)

SUSPENSION_WAIT_S: Final = 80.0
REPLACEMENT_WAIT_S: Final = 20.0  # for the pod that replaces the target, from when it went
POLL_S: Final = 2.0
READ_TIMEOUT_S: Final = 5.0
# For a look's turn to read: two readings that take ``READ_TIMEOUT_S`` end before it, so ten sessions
# looked at at once are all read, four at a time (``k8s.granter.MAX_READINGS``).
READING_TURN_S: Final = 13.0
TURN_POLL_S: Final = 0.5

_CODE: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}\Z")


@dataclass(frozen=True)
class Answer:
    """One of the two answers: its state and the code that says why."""

    state: str
    code: str

    def __post_init__(self) -> None:
        if self.state not in _STATES or type(self.code) is not str or not _CODE.match(self.code):
            raise ValueError("malformed answer")


@dataclass(frozen=True)
class Baseline:
    """The stillness that a check that held was judged on."""

    sensor: str
    still_since: float
    still_breaks: int


@dataclass(frozen=True)
class ContainmentCheck:
    """What a checker found. ``suspension`` is None if it was not asked; ``reading`` is what the
    isolation was judged on, None without one."""

    isolation: Answer
    suspension: Answer | None = None
    reading: Reading | None = None
    baseline: Baseline | None = None  # only with a suspension that held


def _never() -> bool:
    return False


@dataclass(frozen=True)
class ContainmentQuestion:
    """What the engine asks about one action: its target, the form its policy was decided in
    (None: the action does not isolate), and whether its suspension is in question too."""

    session_id: str
    decision_id: str
    target: TargetRef
    isolation: OrderIsolation | None
    suspension: bool
    beats: Callable[[], Sequence[Beat]]
    stopped: Callable[[], bool] = _never  # the session is closing: nobody waits any more


class ContainmentChecker(Protocol):
    """Says whether the containment of an action holds. Its answer is the only one that counts."""

    def check(self, question: ContainmentQuestion) -> ContainmentCheck: ...


class ContainmentReader(Protocol):
    """The granter's reading (``policy.grants.GrantSender``)."""

    def read_containment(
        self, session_id: str, target: OrderTarget, isolation: OrderIsolation, *, wait_s: float
    ) -> tuple[Reading | None, str]: ...


def judge_isolation(reading: Reading | None, code: str) -> Answer:
    """The isolation, from the granter's ``reading``, or why there is none (``code``)."""
    if reading is None:
        return Answer(UNVERIFIED, code)
    if reading.target != RUNNING:
        if reading.others_open:
            return Answer(NOT_HELD, POD_REPLACED_NOT_ISOLATED)
        covered = reading.others > 0 and reading.others_known
        return Answer(NOT_HELD, POD_REPLACED_ISOLATED if covered else TARGET_LOST)
    if reading.policy != IN_PLACE:
        missing = reading.policy == MISSING
        return Answer(NOT_HELD, POLICY_MISSING if missing else POLICY_DIFFERS)
    if not reading.labelled:
        return Answer(NOT_HELD, LABEL_MISSING)
    if not reading.earlier_known:
        return Answer(UNVERIFIED, EARLIER_UNREAD)
    if reading.earlier_open:
        return Answer(UNVERIFIED, EARLIER_POLICY)
    return Answer(HELD, ISOLATION_POLICY_IN_PLACE)


def judge_suspension(
    reading: Reading | None,
    beats: Sequence[Beat],
    now_wall: datetime,
    now_mono: float,
    baseline: Baseline | None = None,
) -> tuple[Answer, Baseline | None]:
    """The suspension, and its baseline if it held. ``baseline``: that of an earlier check that
    held, which a later one goes on from. See the module."""
    if baseline is not None:
        ran = _ran_since(beats, baseline)
        if ran is not None:
            return Answer(NOT_HELD, ran), None
    if reading is None:
        return Answer(UNVERIFIED, NOT_CHECKED), None
    doubt = _unjudgeable(reading)
    if doubt is not None or reading.stopper_finished is None:
        return Answer(UNVERIFIED, doubt or STOPPER_UNDATED), None
    after = float(reading.stopper_finished) + 1.0
    if reading.restarted:
        return Answer(NOT_HELD, CONTAINER_RESTARTED), None
    if baseline is None:
        ran = _ran(beats, after)
        if ran is not None:
            return Answer(NOT_HELD, ran), None
    found = _still(reading, beats, after, now_wall, now_mono, baseline)
    if isinstance(found, str):
        return Answer(UNVERIFIED, found), None
    return Answer(HELD, NOTHING_RAN), found


def _unjudgeable(reading: Reading) -> str | None:
    """Why no heartbeat can be compared with the stop, if none can."""
    if reading.target != RUNNING:
        return TARGET_NOT_RUNNING
    if not reading.shared:
        return NOT_SHARED
    if reading.stopper == NO_STOPPER:
        return STOPPER_NOT_FOUND
    if reading.stopper == LIVE:
        return STOPPER_RUNNING
    return None if reading.stopper_exit in _STOP_EXITS else STOPPER_DID_NOT_STOP


def _ran_since(beats: Sequence[Beat], baseline: Baseline) -> str | None:
    """What a heartbeat says ran since the stillness of ``baseline``, if any does: its own sensor's
    counter grew, whatever the clocks say, or a scan from after it began found something running."""
    for beat in beats:
        own = beat.sensor == baseline.sensor
        if beat.readable and own and beat.still_breaks > baseline.still_breaks:
            return RAN_AGAIN if beat.still_problem is None else RAN + beat.still_problem
    return _ran([b for b in beats if b.scan_start > baseline.still_since], 0.0)


def _ran(beats: Sequence[Beat], after: float) -> str | None:
    """What a heartbeat says ran after the stop, if any does. Each sensor's counter is its own."""
    breaks: dict[str | None, int] = {}
    for beat in beats:
        if not beat.readable or beat.scan_start < after:
            continue
        if beat.still_problem is not None:
            return RAN + beat.still_problem
        if beat.still_breaks > breaks.setdefault(beat.sensor, beat.still_breaks):
            return RAN_AGAIN
    return None


def _still(
    reading: Reading,
    beats: Sequence[Beat],
    after: float,
    now_wall: datetime,
    now_mono: float,
    baseline: Baseline | None,
) -> Baseline | str:
    """The stillness since the stop, or why it is not known."""
    if reading.resumed:
        return RESUMED
    if reading.hpa_pin == OPEN:
        return SCALE_NOT_PINNED
    if reading.hpa_pin == UNREAD:
        return SCALE_PIN_UNREAD
    if reading.restart_unknown:
        return RESTART_UNKNOWN
    if reading.sensor is None:
        return NO_SENSOR
    if baseline is not None and baseline.sensor != reading.sensor:
        return SENSOR_CHANGED
    own = [beat for beat in beats if beat.sensor == reading.sensor]
    if not own:
        return NO_HEARTBEAT
    last = own[-1]
    since, breaks = last.still_since, last.still_breaks
    unusable = _unusable(last, after, now_wall, now_mono)
    if unusable is not None or since is None:
        return unusable or BEAT_UNREADABLE
    same = [b for b in own if b.complete and (b.still_since, b.still_breaks) == (since, breaks)]
    if baseline is None:
        before = [beat for beat in own if beat.readable and beat.scan_start < after]
        if not before:
            return SENSOR_LATE
        if since < after and not any(beat in same for beat in before):
            return BASELINE_UNKNOWN
        if breaks > max(before, key=lambda beat: beat.scan_start).still_breaks:
            return BREAK_ORDER
    elif (since, breaks) != (baseline.still_since, baseline.still_breaks):
        return BASELINE_UNKNOWN
    if len({beat.scan_start for beat in same if beat.scan_start >= after}) < CONFIRMING_BEATS:
        return NOT_CONFIRMED
    return Baseline(reading.sensor, since, breaks)


def _unusable(last: Beat, after: float, now_wall: datetime, now_mono: float) -> str | None:
    """Why the last heartbeat says nothing about now, if it does not. Its age is the largest of
    the three there are: a late log, a slow store or a clock that stepped only makes it older."""
    if not last.readable or last.accepted_at is None:
        return BEAT_UNREADABLE
    wall = now_wall.timestamp()
    ages = (now_mono - last.stored_mono, wall - last.accepted_at, wall - last.scan_start)
    if max(ages) > BEAT_FRESH_S:
        return BEAT_STALE
    if min(ages) < -CLOCK_SKEW_S:
        return BEAT_FUTURE
    if last.scan_start < after:
        return BEAT_EARLY
    return None if last.complete else SCAN_PARTIAL


def _short_wait(found: ContainmentCheck) -> str | None:
    """What ``found`` waits for, if it comes soon or never: the pod that replaces the target
    (``NOT_HELD``), or a container whose start is not known (``RESTART_UNKNOWN``; the same second as
    the stopper's never changes). None for any other wait."""
    if found.isolation.state == NOT_HELD:
        return NOT_HELD
    suspension = found.suspension
    unknown = suspension is not None and suspension.code == RESTART_UNKNOWN
    return RESTART_UNKNOWN if unknown else None


class GranterChecker:
    """The containment checker of the deployment. See the module."""

    def __init__(
        self,
        reader: ContainmentReader,
        clock: Clock,
        *,
        suspension_wait_s: float = SUSPENSION_WAIT_S,
        replacement_wait_s: float = REPLACEMENT_WAIT_S,
        poll_s: float = POLL_S,
        reading_turn_s: float = READING_TURN_S,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if not callable(getattr(reader, "read_containment", None)):
            raise TypeError("reader must have read_containment")
        self._reader = reader
        self._clock = clock
        self._replacement_wait_s = replacement_wait_s
        self._suspension_wait_s = suspension_wait_s
        self._poll_s = poll_s
        self._reading_turn_s = reading_turn_s
        self._sleep = sleep

    def check(self, question: ContainmentQuestion) -> ContainmentCheck:
        """Ask until both answers are final or the time is over; what is unknown then is
        ``unverified``."""
        began = self._clock.monotonic()
        waiting: str | None = None  # for which short wait, and since when: each has its own time
        since = began
        while True:
            found = self._read(question, None)
            now = self._clock.monotonic()
            if _short_wait(found) != waiting:
                waiting, since = _short_wait(found), now
            over = now - began >= self._suspension_wait_s or question.stopped()
            if over or not self._worth_waiting(found, now - since):
                return found
            self._sleep(self._poll_s)

    def _worth_waiting(self, found: ContainmentCheck, short_for: float) -> bool:
        """Whether another turn may answer what this one did not: a reading that failed, the pod
        that replaces the target, a container that starts again, or the next heartbeat."""
        isolation, suspension = found.isolation, found.suspension
        if isolation.state == UNVERIFIED:
            return isolation.code not in (NO_CHECK, EARLIER_POLICY)
        if isolation.state == NOT_HELD:
            coming = isolation.code in (TARGET_LOST, POD_REPLACED_NOT_ISOLATED)
            return coming and short_for < self._replacement_wait_s
        if _short_wait(found) is not None:
            return short_for < self._replacement_wait_s
        return (
            suspension is not None
            and suspension.state == UNVERIFIED
            and suspension.code not in _FINAL
        )

    def look(
        self, question: ContainmentQuestion, baseline: Baseline | None = None
    ) -> ContainmentCheck:
        """One reading, judged now, with no wait for a better one: only for its turn."""
        until = self._clock.monotonic() + self._reading_turn_s
        while True:
            found = self._read(question, baseline)
            if found.isolation.code != READINGS_BUSY or question.stopped():
                return found
            if self._clock.monotonic() >= until:
                return found
            self._sleep(TURN_POLL_S)

    def _read(self, question: ContainmentQuestion, baseline: Baseline | None) -> ContainmentCheck:
        if question.isolation is None:
            return ContainmentCheck(Answer(UNVERIFIED, NO_CHECK))
        ref = question.target
        target = OrderTarget(kind=ref.kind, namespace=ref.namespace, name=ref.name, uid=ref.uid)
        reading, code = self._reader.read_containment(
            question.session_id, target, question.isolation, wait_s=READ_TIMEOUT_S
        )
        isolation = judge_isolation(reading, code)
        if not question.suspension:
            return ContainmentCheck(isolation, reading=reading)
        # The heartbeats after the reading: what woke while it was read is in them.
        suspension, found = judge_suspension(
            reading, question.beats(), self._clock.now(), self._clock.monotonic(), baseline
        )
        return ContainmentCheck(isolation, suspension, reading, found)
