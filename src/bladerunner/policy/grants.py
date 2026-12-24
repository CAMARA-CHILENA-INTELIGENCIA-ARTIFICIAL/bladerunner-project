# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The engine's sender of ``K_grant`` orders to the granter (C17; ADR-014, D5).

The engine container holds ``K_grant``; the granter creates and deletes the session RoleBindings.
``GrantSender`` turns what the engine asks for into signed orders (``policy.capability``):

* ``grant_observe`` when a session opens (``engine.sessions``);
* ``grant_contain`` (``ask_contain``) once, when a signed promotion to ``enforce`` is accepted
  (ADR-015 item 4), marked ``promoted``: the only call that waits for the granter's answer, at
  most ``wait_s``. Its answer is ``granted``, ``refused`` or ``unknown`` (no answer came, or the
  granter's own API failed after it may have changed the binding: the binding may exist), and ``contain_granted`` remembers a grant until the revoke; ``execute``
  asks nothing more but ``contain_answer``: from the moment a contain order leaves until a usable
  answer comes, or the expiry it asked for, what is not granted is ``unknown``, not ``refused``. The granter answers a grant with the scope it resolved itself (ADR-015
  item 5), which ``contain_scope`` keeps until the revoke and the engine records; a scope that
  does not name the order's pod and the session's isolation policy is not read as a grant
  (``unknown``), and neither is an ok that names no scope (``scope_missing``). A grant whose
  waiter gave up before it left is never sent (``waiter_gone``); one already on its way is waited
  for to its answer, within the post's own timeout (V1 fix wave V5): what the engine records and
  what the cluster holds agree;
* ``regrant`` when a signed extension is accepted. For a session that holds contain it is
  ``ask_regrant``: marked promoted and waited for as ``ask_contain``; a grant answers the same
  scope (any other, or none, is ``unknown``), and only a grant moves the end of contain to the new expiry.
  Otherwise the contain binding expires when it did, and ``contain_granted`` turns False then:
  it holds only until the expiry last granted to the contain binding;
* ``revoke`` when the session closes, is aborted or its TTL expires;
* ``check_isolation`` right before an action that isolates, when the form granted is wide
  (ADR-016 item 2): a read-only order that goes ahead of the queued observe orders, as a contain
  grant does, and whose answer is the form now (``IsolationChoice``), or None if no usable answer
  came in time. The granter's answer to the contain grant carries the form too, which
  ``contain_isolation`` keeps until the revoke.

The answer to a ``grant_observe`` or a ``regrant`` may also say how CCHIA's own rights went
(``k8s.granter``, ADR-017 item 2), as a code. It changes nothing of the order's outcome: a grant
whose CCHIA part failed is acknowledged and never sent again for it. The code goes to the listener
given to ``register`` (``engine.sessions`` records it in the evidence), from the sender's thread.
Without CCHIA's binding there is no token (``no_cchia_binding``), and its pass has no credential.

``ask_cchia_token`` (TASK-034, ADR-017 item 1) asks for CCHIA's token for one run and waits for it. It
leaves in its turn, after the session's own grant, and is asked again (a new order) until ``wait_s``
while the granter says the session's cchia binding is not there yet or no answer comes. The answer
is opened with the key and the order it answers (``policy.cchia_token``): one for another order, or
an expired token, is no answer. The token is handed to the caller and kept nowhere, nor logged; the
outcome is its code. No token is ``None``: the run has no credential, which is never "no findings".
An abort (``cancel``) ends the wait at once.

``read_containment`` (ADR-016 item 7) asks the granter to read a containment again and answers
what it read, from the caller's own thread: a reading changes nothing, so it needs no place among
the orders below, and neither a revoke nor a promotion ever waits for one.

One contain grant lives per namespace (ADR-016 item 3): ``contain_live_in`` says whether a session
other than the one asking holds one, from the moment its contain order leaves until its revoke is
acknowledged or its binding expires. A contain regrant of a session never runs while an action of
that session holds the turn (``policy.contain_turn``: ``begin_action``, ``end_action``): it is held
back in the queue. ``ask_regrant`` still waits no more than ``wait_s``, since a signed extension
has a deadline: a regrant held past it answers ``queued`` (``regrant_queued``), stays queued, and
leaves once the turn is free; its answer then goes to ``on_late``, from the sender's thread. A
queued regrant whose session is over by then (``closed``: concluded, aborted or past its expiry)
never leaves (``session_closed``): between the close and the sweep's revoke it would make the
contain Role and binding again.

Orders leave one at a time, in the order they were asked for, from the sender's thread
(``start``), but for two that go ahead. Before each order, the revokes due by then are sent: a
revoke waits for the order in progress, for other due revokes and for the contain grants waiting,
not for the other queued orders of other sessions; the orders of its own session asked for before
it are settled first. A ``grant_contain``, which a promotion waits for, goes after at most one
of those revokes, and before the observe grants and regrants waiting and the observe grants sent
again. Each order is signed when it leaves, so its
60 s do not run while it waits. The session's target is resolved in the sender's thread the first time an order needs it (``register``), and
kept: a session whose target was never resolved was never granted, so its revoke has nothing to
send. At most ``max_pending`` grant orders wait; past it a grant is not sent (logged).

A ``revoke`` never waits and is never dropped (fix round 1, I2): it marks the session revoked at
once, so no grant of that session still waiting is sent after it, and it is kept, one per
session, apart from the queue. The sender's thread sends it before its next order, and again
after each failure (no answer, or any answer but ``revoked``) with a backoff of 0.5 s doubling up
to 15 s, until the granter answers ``revoked`` or, after the first attempt, the latest expiry granted
to the session has passed (``binding_expired``: the granter's reaper deletes it then). ``pending_revokes`` lists the
sessions whose revoke is not yet acknowledged; ``close`` tries them again for at most
``drain_s``. Every attempt is kept in ``outcomes``.

A granter that has just started refuses the orders signed before it did (``issued_before_start``;
its time is in whole seconds, so one signed in its first second may be refused too). That refusal
proves that nothing was done, and the order is signed again:

* a grant, a regrant or a ``check_isolation`` goes back to the head of its queue and leaves again
  ``AGAIN_S`` later, for at most ``GRANT_RETRY_S``, and while its waiter waits if it has one. The
  other queued orders of its session wait behind it, so an extension never overtakes the grant it
  extends. Past that it settles as any refused order (``issued_before_start``);
* a ``revoke`` is sent again as after any failure, and the attempt does not count as the first one:
  ``binding_expired`` never stands for a revoke that no granter has taken;
* a token's order is asked for again by its waiter.

A ``grant_observe`` that is not acknowledged (no answer, or any answer but a grant) is sent again
with the same backoff (W5): right after a control-plane scale-up the first one can be lost, and
the controller's attach waits for it. It is given up once the session is revoked (no grant is
ever sent after its revoke) or ``GRANT_RETRY_S`` after the first attempt (``retry_given_up``).
Giving up only ends the asking, and refuses nothing by itself: if the observe binding is not there,
the sensor's attach is refused and the open is rolled back (``attach_forbidden``); if only the
answers were lost, the session goes on with its rights. The granter answers a grant that was
already made ``already_granted`` (``k8s.granter``).
"""

from __future__ import annotations

import logging
import re
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final

from bladerunner.policy.capability import (
    CHECK_CONTAINMENT,
    KIND_GRANT,
    OrderIsolation,
    OrderKey,
    OrderTarget,
    new_order,
    sign_order,
)
from bladerunner.policy.cchia_token import CchiaToken, open_token
from bladerunner.policy.contain_turn import ContainTurn
from bladerunner.policy.containment import Reading
from bladerunner.policy.isolation import IsolationChoice
from bladerunner.policy.remote import (
    NotSent,
    parse_url,
    post_containment_envelope,
    post_grant_envelope,
    post_token_envelope,
)

logger = logging.getLogger(__name__)

# The granter's own failures that may come after it changed the binding (it may have deleted and
# made it again before the API failed, or not have undone a grant revoked meanwhile): its answer is
# unknown, never refused.
_MAYBE_CHANGED: Final = re.compile(
    r"^(api_unreachable|malformed_answer|api_error_5[0-9]{2}|undo_failed)$"
)

GRANT_OBSERVE: Final = "grant_observe"
GRANT_CONTAIN: Final = "grant_contain"
REGRANT: Final = "regrant"
REVOKE: Final = "revoke"
CHECK_ISOLATION: Final = "check_isolation"
CCHIA_TOKEN: Final = "cchia_token"
MAX_PENDING: Final = 1024
MAX_GRANT_OUTCOMES: Final = 256
MAX_REVOKED: Final = 4096  # sessions remembered as revoked
SEND_FAILED: Final = "send_failed"  # it left, or may have, and no usable answer came
NO_ANSWER: Final = "no_answer"  # no usable answer to a reading
NOT_SENT: Final = "not_sent"  # no connection to the granter: the order did not leave
ISSUED_BEFORE_START: Final = "issued_before_start"  # the granter started after it was signed
AGAIN_S: Final = 0.5  # how long such an order waits to be signed again
REVOKED: Final = "revoked"
BINDING_EXPIRED: Final = "binding_expired"
FIRST_BACKOFF_S: Final = 0.5
MAX_BACKOFF_S: Final = 15.0
DRAIN_S: Final = 3.0
SESSION_REVOKED: Final = "session_revoked"
SESSION_CLOSED: Final = "session_closed"  # a queued regrant whose session is over: never sent
TARGET_UNRESOLVED: Final = "target_unresolved"
NOTHING_GRANTED: Final = "nothing_granted"
GRANT_RETRY_S: Final = 60.0  # how long a lost grant_observe is sent again
RETRY_GIVEN_UP: Final = "retry_given_up"
WAITER_GONE: Final = "waiter_gone"  # a grant_contain whose waiter gave up before it left
NOT_QUEUED: Final = "not_queued"  # too many orders waited: never sent
# A contain regrant held back by an action of its session past the wait: answered later.
QUEUED: Final = "queued"
REGRANT_QUEUED: Final = "regrant_queued"
SCOPE_MISSING: Final = "scope_missing"  # an ok to a contain order that names no scope
CANCELLED: Final = "cancelled"  # the waiter of a token was cancelled (an abort)
# What a token is asked for again: the session's grant may still be on its way.
_ASK_AGAIN: Final = frozenset(
    {"no_cchia_binding", "api_unreachable", ISSUED_BEFORE_START, SEND_FAILED, NOT_SENT}
)
ASK_AGAIN_S: Final = 0.25
_WAIT_SLICE_S: Final = 0.05  # how often a token's waiter looks at its ``cancel``
GRANTED: Final = "granted"
REFUSED: Final = "refused"
UNKNOWN: Final = "unknown"
# The sender's own codes: no answer of the granter's.
_LOCAL: Final = frozenset(
    {
        SEND_FAILED,
        NOT_SENT,
        SESSION_REVOKED,
        TARGET_UNRESOLVED,
        WAITER_GONE,
        NOT_QUEUED,
        SESSION_CLOSED,
    }
)
_FIRST: Final = frozenset({GRANT_CONTAIN, CHECK_ISOLATION})  # ahead of the queued observe orders

TargetSource = Callable[[], "OrderTarget | None"]
# What a queued contain regrant answers, once it does: ``(answer, outcome)``.
LateAnswer = Callable[[str, str], None]
# How CCHIA's rights went with an order: ``(action, outcome, expires_at)``. It must not wait.
CchiaListener = Callable[[str, str, int], None]
# What a post answers: ``(ok, detail)``, or ``(ok, detail, scope)`` from the granter.
GrantPost = Callable[[str, bytes, float], Sequence[object]]


@dataclass
class _Pending:
    session_id: str
    action: str
    expires_at: int
    done: threading.Event | None = None
    ok: list[bool] = field(default_factory=list)
    started: bool = False  # its target is resolved: on its way to the granter
    outcome: list[str] = field(default_factory=list)
    promoted: bool | None = None
    abandoned: bool = False  # its waiter gave up before it left: never sent
    unknown_before: int | None = None  # what ``_contain_unknown`` held when it left
    isolation: list[IsolationChoice] = field(default_factory=list)  # the form it answered
    queued: bool = False  # its waiter was answered ``queued``: settled from the sender's thread
    late: LateAnswer | None = None
    closed: Callable[[], bool] | None = None  # whether its session is over, for a queued one
    token: list[CchiaToken] = field(default_factory=list, repr=False)
    settle: bool = False  # its waiter's time is over: the answer on its way is the last one
    refused_at: float | None = None  # when it was first refused as issued before the start
    not_before: float = 0.0  # when it may leave again, both on the monotonic clock

    @property
    def contain_regrant(self) -> bool:
        return self.action == REGRANT and self.promoted is True


@dataclass
class _Retry:
    pending: _Pending
    first_at: float  # on the monotonic clock
    next_at: float
    delay: float


@dataclass
class _Revoke:
    next_at: float = 0.0  # on the monotonic clock
    delay: float = 0.0
    attempts: int = 0


class GrantSender:
    """Sends the engine's grant orders to the granter at ``url``. See the module."""

    def __init__(
        self,
        key: OrderKey,
        url: str,
        *,
        timeout_s: float = 2.0,
        poll_s: float = 0.05,
        clock: Callable[[], float] = time.time,
        post: GrantPost | None = None,
        post_token: GrantPost | None = None,
        read: GrantPost | None = None,
        max_pending: int = MAX_PENDING,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if type(key) is not OrderKey:
            raise TypeError("key must be an OrderKey")
        host, port = parse_url(url)
        if not timeout_s > 0 or not poll_s > 0:
            raise ValueError("timeout_s and poll_s must be positive")
        if type(max_pending) is not int or max_pending <= 0:
            raise ValueError("max_pending must be a positive integer")

        def post_http(url: str, envelope: bytes, timeout_s: float) -> Sequence[object]:
            return post_grant_envelope(host, port, envelope, timeout_s)

        def post_token_http(url: str, envelope: bytes, timeout_s: float) -> Sequence[object]:
            return post_token_envelope(host, port, envelope, timeout_s)

        def post_read(url: str, envelope: bytes, timeout_s: float) -> Sequence[object]:
            return post_containment_envelope(host, port, envelope, timeout_s)

        self._read = read if read is not None else post_read
        self._key = key
        self._url = url
        self._timeout_s = timeout_s
        self._poll_s = poll_s
        self._clock = clock
        self._monotonic = monotonic
        self._post = post if post is not None else post_http
        self._post_token = post_token if post_token is not None else post_token_http
        self._max_pending = max_pending
        self._lock = threading.Lock()
        self._send_lock = threading.Lock()  # one order at a time, in order
        self._pending: deque[_Pending] = deque()
        self._contain: deque[_Pending] = deque()  # grant_contain: before ``_pending``
        self._sources: dict[str, TargetSource] = {}
        self._cchia_listeners: dict[str, CchiaListener] = {}
        self._targets: dict[str, OrderTarget] = {}
        self._revoked: OrderedDict[str, None] = OrderedDict()
        self._revokes: dict[str, _Revoke] = {}  # not yet acknowledged, one per session
        self._orphans: dict[str, str] = {}  # how the revoke of each orphan ended, "" until then
        self._retries: dict[str, _Retry] = {}  # grant_observe not yet acknowledged (W5)
        self._expiry: dict[str, int] = {}  # the latest expiry sent for each session
        self._contained: set[str] = set()  # sessions whose contain grant was granted
        self._contain_until: dict[str, int] = {}  # the expiry granted to each contain binding
        # Until when a contain binding may exist by an order that left with no usable answer yet.
        self._contain_unknown: dict[str, int] = {}
        self._scopes: dict[str, dict[str, object]] = {}  # the scope of each contain grant
        self._isolations: dict[str, IsolationChoice] = {}  # the form each contain grant answered
        self._had_contain: set[str] = set()  # a contain order left; cleared by the revoke's ack
        self._turn = ContainTurn(clock)
        self._outcomes: deque[tuple[str, str, str]] = deque(maxlen=MAX_GRANT_OUTCOMES)
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # --- what the engine asks for ---

    def register(
        self, session_id: str, target: TargetSource, *, on_cchia: CchiaListener | None = None
    ) -> None:
        """Where the target of ``session_id`` comes from, and who is told how CCHIA's rights went:
        both called in the sender's thread."""
        with self._lock:
            self._sources[session_id] = target
            if on_cchia is not None:
                self._cchia_listeners[session_id] = on_cchia

    def grant_observe(self, session_id: str, expires_at: int) -> None:
        self._enqueue(_Pending(session_id, GRANT_OBSERVE, expires_at))

    def regrant(self, session_id: str, expires_at: int) -> None:
        self._enqueue(_Pending(session_id, REGRANT, expires_at))

    def ask_contain(self, session_id: str, expires_at: int, *, wait_s: float) -> tuple[str, str]:
        """Grant containment to a promoted session and wait for the granter, at most ``wait_s``.

        Returns the answer (``granted``, ``refused``, or ``unknown`` when no answer came and the
        binding may exist) and the sender's outcome. An order never sent is ``refused``: the
        cluster holds no binding, and the evidence says so."""
        return self._ask(session_id, GRANT_CONTAIN, expires_at, wait_s)

    def ask_regrant(
        self,
        session_id: str,
        expires_at: int,
        *,
        wait_s: float,
        on_late: LateAnswer | None = None,
        closed: Callable[[], bool] | None = None,
    ) -> tuple[str, str]:
        """Regrant a session that holds contain (a signed extension), marked promoted, and wait
        for the granter as ``ask_contain`` does. Only a ``granted`` answer moves the end of
        contain to ``expires_at``; otherwise the contain binding expires when it did, and
        ``contain_granted`` turns False then.

        If an action of the session still holds the turn once ``wait_s`` has passed, the answer
        is ``queued`` (``regrant_queued``): the regrant leaves when the turn is free, and its
        answer goes to ``on_late`` then, from the sender's thread. If ``closed`` says the session
        is over by then, it never leaves, and the answer is ``refused`` (``session_closed``)."""
        return self._ask(session_id, REGRANT, expires_at, wait_s, on_late, closed)

    def _ask(
        self,
        session_id: str,
        action: str,
        expires_at: int,
        wait_s: float,
        on_late: LateAnswer | None = None,
        closed: Callable[[], bool] | None = None,
    ) -> tuple[str, str]:
        done = threading.Event()
        pending = _Pending(session_id, action, expires_at, done, promoted=True)
        if pending.contain_regrant:
            self._turn.regrant_queued(session_id)
        if not self._enqueue(pending):
            if pending.contain_regrant:
                self._turn.regrant_done(session_id)
            return REFUSED, NOT_QUEUED
        if not done.wait(wait_s) and pending.contain_regrant:
            with self._lock:  # the look that counts: ``_send`` settles under the same lock
                held = (
                    not pending.started and not pending.outcome and self._turn.in_force(session_id)
                )
                if held:
                    pending.queued, pending.late, pending.closed = True, on_late, closed
            if held:
                return QUEUED, REGRANT_QUEUED
        if not done.is_set():
            with self._lock:
                pending.abandoned, pending.settle = not pending.started, pending.started
            if pending.abandoned:
                return REFUSED, WAITER_GONE  # never sent: nothing was granted
            done.wait(self._timeout_s + 1.0)  # on its way: its answer, within the post's timeout
        return self._answer(pending)

    def _answer(self, pending: _Pending) -> tuple[str, str]:
        """What the order answered, as ``_ask`` returns it, and what the sender keeps of it."""
        session_id, action, expires_at = pending.session_id, pending.action, pending.expires_at
        if not pending.outcome:
            return UNKNOWN, SEND_FAILED
        outcome = pending.outcome[0]
        if pending.ok == [True]:
            with self._lock:
                if session_id not in self._revoked and (
                    action == GRANT_CONTAIN or session_id in self._contained
                ):
                    self._contained.add(session_id)
                    self._contain_until[session_id] = expires_at
                self._contain_unknown.pop(session_id, None)
            return GRANTED, outcome
        if _maybe_granted(outcome):
            return UNKNOWN, outcome
        # This order granted nothing (a refused regrant may have deleted the binding before it was
        # refused: rights are lost then, never gained). One before it may still be unknown.
        with self._lock:
            if pending.unknown_before is None:
                self._contain_unknown.pop(session_id, None)
            elif session_id not in self._revoked:
                self._contain_unknown[session_id] = pending.unknown_before
        return REFUSED, outcome

    def contain_granted(self, session_id: str) -> bool:
        """Whether the session's contain grant was granted, not revoked since, and its binding
        has not reached the expiry the granter last granted it (a refused regrant leaves it)."""
        with self._lock:
            until = self._contain_until.get(session_id)
            contained = session_id in self._contained
        return contained and until is not None and self._clock() < until

    def contain_answer(self, session_id: str) -> str:
        """What is known of the session's contain binding now: ``granted`` (``contain_granted``);
        ``unknown`` if a contain order left and no usable answer came in time, until the expiry
        it asked for (a late answer does not change it: it is not in the evidence); ``refused``
        otherwise (refused, never asked, never sent, expired or revoked)."""
        if self.contain_granted(session_id):
            return GRANTED
        with self._lock:
            until = self._contain_unknown.get(session_id)
        return UNKNOWN if until is not None and self._clock() < until else REFUSED

    def contain_scope(self, session_id: str) -> dict[str, object] | None:
        """The scope the granter answered to the session's contain grant, until the revoke."""
        with self._lock:
            scope = self._scopes.get(session_id)
            return None if scope is None else dict(scope)

    def contain_isolation(self, session_id: str) -> IsolationChoice | None:
        """The form of the isolation the granter answered to the session's contain grant, until
        the revoke; None if it answered none."""
        with self._lock:
            return self._isolations.get(session_id)

    def check_isolation(self, session_id: str, *, wait_s: float) -> IsolationChoice | None:
        """Ask the granter for the form now (``check_isolation``) and wait, at most ``wait_s``
        (and, once it left, for its answer within the post's timeout). The form it answered; the
        narrow form with the granter's code if it refused; None if no usable answer came."""
        done = threading.Event()
        pending = _Pending(session_id, CHECK_ISOLATION, 0, done)
        if not self._enqueue(pending):
            return None
        if not done.wait(wait_s):
            with self._lock:
                pending.abandoned, pending.settle = not pending.started, pending.started
            if pending.abandoned:
                return None
            done.wait(self._timeout_s + 1.0)
        if not done.is_set() or not pending.outcome:
            return None
        if pending.isolation:
            return pending.isolation[0]
        outcome = pending.outcome[0]
        if pending.ok == [False] and outcome not in _LOCAL and outcome != SCOPE_MISSING:
            try:
                return IsolationChoice.narrow(outcome)
            except ValueError:
                return None
        return None

    def ask_cchia_token(
        self, session_id: str, *, wait_s: float, cancel: threading.Event | None = None
    ) -> tuple[CchiaToken | None, str]:
        """A token of ``bladerunner-cchia`` for one run of the session's CCHIA, waited for at most
        ``wait_s``, and the outcome; ``(None, why)`` without one. See the module."""
        deadline = time.monotonic() + wait_s
        while True:
            pending = _Pending(session_id, CCHIA_TOKEN, 0, threading.Event())
            if not self._enqueue(pending):
                return None, NOT_QUEUED
            token, outcome = self._wait_token(pending, deadline, cancel)
            if token is not None:
                return token, outcome
            if outcome not in _ASK_AGAIN or time.monotonic() + ASK_AGAIN_S >= deadline:
                return None, outcome
            if cancel is None:
                time.sleep(ASK_AGAIN_S)
            elif cancel.wait(ASK_AGAIN_S):
                return None, CANCELLED

    def _wait_token(
        self, pending: _Pending, deadline: float, cancel: threading.Event | None
    ) -> tuple[CchiaToken | None, str]:
        """The token and the outcome of its order, or why its waiter left; an order that had not left by
        then never does, and the answer of one that had is dropped."""
        assert pending.done is not None  # nosec B101 - made by ``ask_cchia_token``
        why = None
        while why is None and not pending.done.wait(_WAIT_SLICE_S):
            if cancel is not None and cancel.is_set():
                why = CANCELLED
            elif time.monotonic() >= deadline:
                why = WAITER_GONE
        if why is None:
            return pending.token[0] if pending.token else None, pending.outcome[0]
        with self._lock:
            pending.abandoned = not pending.started
        return None, why if pending.abandoned or why == CANCELLED else SEND_FAILED

    def read_containment(
        self, session_id: str, target: OrderTarget, isolation: OrderIsolation, *, wait_s: float
    ) -> tuple[Reading | None, str]:
        """The granter's reading of the session's containment of ``target`` in the form
        ``isolation`` (``k8s.containment_read``), and its code. Without a whole reading, None and
        why: the granter's code, ``no_answer`` or ``session_revoked``. Posted from the caller's
        own thread, each wait of the post ``wait_s`` at most. Never raises."""
        with self._lock:
            if session_id in self._revoked:
                return None, SESSION_REVOKED
        try:
            order = new_order(
                kind=KIND_GRANT,
                session_id=session_id,
                decision_id=None,
                action=CHECK_CONTAINMENT,
                target=target,
                now=self._clock(),
                isolation=isolation,
            )
            ok, code, reading = self._read(self._url, sign_order(self._key, order), wait_s)
            if type(ok) is not bool or type(code) is not str:
                raise ValueError("the granter's answer is malformed")
            if not ok:
                return None, code
            if type(reading) is not Reading:
                raise ValueError("an ok without a reading")
        except Exception as exc:  # noqa: BLE001 - no reading, whatever went wrong
            logger.warning("%s: the containment was not read: %s", session_id, type(exc).__name__)
            return None, NO_ANSWER
        return reading, code

    def contain_live_in(self, namespace: str, *, besides: str) -> bool:
        """Whether a session other than ``besides`` may hold a contain binding in ``namespace``:
        a contain order of it left, and its revoke is not acknowledged and its binding not
        expired."""
        with self._lock:
            sessions = [s for s in self._had_contain if s != besides]
            targets = {s: self._targets.get(s) for s in sessions}
            unrevoked = {s for s in sessions if s in self._revokes}
        for session_id in sessions:
            target = targets[session_id]
            if target is None or target.namespace != namespace:
                continue
            if session_id in unrevoked or self.contain_answer(session_id) != REFUSED:
                return True
        return False

    def begin_action(self, session_id: str, *, wait_s: float) -> bool:
        """Take the session's turn for an action (``policy.contain_turn``)."""
        return self._turn.begin_action(session_id, wait_s=wait_s)

    def end_action(self, session_id: str, *, until: float | None = None) -> None:
        """Give the session's turn back; an unanswered action keeps it ``until`` then."""
        self._turn.end_action(session_id, until=until)
        self._wake.set()

    def action_in_force(self, session_id: str) -> bool:
        return self._turn.in_force(session_id)

    def revoke(self, session_id: str) -> None:
        """Revoke the session's bindings. Never waits and is never dropped: no later grant of it
        is sent, and it is sent again until acknowledged."""
        with self._lock:
            self._revoked[session_id] = None
            self._contained.discard(session_id)
            self._contain_until.pop(session_id, None)
            self._contain_unknown.pop(session_id, None)
            self._scopes.pop(session_id, None)
            self._isolations.pop(session_id, None)
            while len(self._revoked) > MAX_REVOKED:
                self._revoked.popitem(last=False)
            self._revokes.setdefault(session_id, _Revoke())
        self._wake.set()

    def revoke_orphan(self, session_id: str, target: OrderTarget, expires_at: int | None) -> None:
        """Revoke a session that an earlier engine process granted and this one never held (D26).
        A revoke acts on the session's label in ``target``'s namespace and reads no uid. It is
        tried again until acknowledged, or until ``expires_at``, when its rights have ended."""
        with self._lock:
            self._orphans[session_id] = ""
            self._targets[session_id] = target
            if expires_at is not None:
                self._expiry[session_id] = expires_at
        self.revoke(session_id)

    def orphans_ended(self) -> dict[str, str]:
        """How the revoke of each orphan ended: ``revoked``, ``nothing_granted`` or
        ``binding_expired``. One still asked for is not here."""
        with self._lock:
            return {session_id: how for session_id, how in self._orphans.items() if how}

    def pending_revokes(self) -> list[str]:
        """The sessions whose revoke the granter has not acknowledged yet."""
        with self._lock:
            return sorted(self._revokes)

    def outcomes(self) -> list[tuple[str, str, str]]:
        """``(session_id, action, outcome)`` of the last orders, oldest first."""
        with self._lock:
            return list(self._outcomes)

    def _enqueue(self, pending: _Pending) -> bool:
        with self._lock:
            if len(self._pending) + len(self._contain) >= self._max_pending:
                logger.error(
                    "%s: %s not sent: too many orders wait", pending.session_id, pending.action
                )
                return False
            first = pending.action in _FIRST
            (self._contain if first else self._pending).append(pending)
        self._wake.set()
        return True

    # --- the sender's thread ---

    def send_pending(self, *, force: bool = False) -> None:
        """Send every grant waiting, in order, then each revoke left (all if ``force``). Before
        each grant, the revokes due and the contain grants waiting by then. See the module."""
        tried: set[str] = set()  # the sessions whose revoke this pass sent
        with self._send_lock:
            while True:
                self._send_first(tried)
                pending = self._next_pending()
                if pending is None:
                    break
                self._send(pending)
            now = self._monotonic()
            with self._lock:
                retries = [s for s, r in self._retries.items() if r.next_at <= now]
            for session_id in retries:
                self._send_first(tried)
                self._send_retry(session_id)
            self._send_first(tried, force=force)

    def _next_pending(self) -> _Pending | None:
        """The first queued order that may leave now: a contain regrant whose session's turn is
        taken by an action waits, as one to be signed again does until its time, and so do the orders
        of that session after it."""
        now = self._monotonic()
        with self._lock:
            held: set[str] = set()
            for index, pending in enumerate(self._pending):
                if pending.session_id in held:
                    continue
                if pending.not_before > now or (
                    pending.contain_regrant and self._turn.in_force(pending.session_id)
                ):
                    held.add(pending.session_id)
                    continue
                del self._pending[index]
                return pending
        return None

    def _send_first(self, tried: set[str], *, force: bool = False) -> None:
        """What goes before the next grant: each revoke due, with the contain grants waiting by
        then after each, so that a promotion waits for one revoke and not for all of them. With
        ``force``, every revoke that ``tried`` does not hold, due or not."""
        while True:
            now = self._monotonic()
            with self._lock:
                due = [
                    session_id
                    for session_id, revoke in self._revokes.items()
                    if (session_id not in tried if force else revoke.next_at <= now)
                ]
            sent = False
            for session_id in due:
                self._settle_queued(session_id)
                self._send_revoke(session_id)
                tried.add(session_id)
                sent = self._send_contain() or sent
            if not self._send_contain() and not sent:
                return  # else a revoke asked for meanwhile goes before the next grant too

    def _send_contain(self) -> bool:
        """Send the contain grants waiting, in order. Whether there was any."""
        sent = False
        while True:
            now = self._monotonic()
            with self._lock:
                due = [n for n, p in enumerate(self._contain) if p.not_before <= now]
                if not due:
                    return sent
                pending = self._contain[due[0]]
                del self._contain[due[0]]
            self._send(pending)
            sent = True

    def _settle_queued(self, session_id: str) -> None:
        """Settle the session's own orders still queued (``session_revoked``: none is sent)
        before its revoke, so that grant and revoke keep their order."""
        own: list[_Pending] = []
        with self._lock:
            for queue in (self._contain, self._pending):
                own += [pending for pending in queue if pending.session_id == session_id]
                others = [pending for pending in queue if pending.session_id != session_id]
                queue.clear()
                queue.extend(others)
        for pending in own:
            self._send(pending)

    def _send_retry(self, session_id: str) -> None:
        """Send a lost ``grant_observe`` again, or give it up (W5)."""
        with self._lock:
            retry = self._retries[session_id]
            revoked = session_id in self._revoked
            given_up = not revoked and self._monotonic() - retry.first_at > GRANT_RETRY_S
            if revoked or given_up:
                del self._retries[session_id]
            if given_up:
                self._outcomes.append((session_id, GRANT_OBSERVE, RETRY_GIVEN_UP))
        if given_up:
            logger.error("%s: grant_observe was not acknowledged: given up", session_id)
        if revoked or given_up:
            return
        ok, outcome = False, SEND_FAILED
        try:
            ok, outcome = self._carry(retry.pending)
        finally:
            with self._lock:
                self._outcomes.append((session_id, GRANT_OBSERVE, outcome))
                if ok or outcome == SESSION_REVOKED:
                    self._retries.pop(session_id, None)
                else:
                    retry.delay = min(retry.delay * 2, MAX_BACKOFF_S)
                    retry.next_at = self._monotonic() + retry.delay

    def _send_revoke(self, session_id: str) -> None:
        outcome = self._carry_revoke(session_id)
        with self._lock:
            self._outcomes.append((session_id, REVOKE, outcome))
            if outcome in (REVOKED, NOTHING_GRANTED, BINDING_EXPIRED):
                if session_id in self._orphans:
                    self._orphans[session_id] = outcome
                self._revokes.pop(session_id, None)
                self._had_contain.discard(session_id)
                self._targets.pop(session_id, None)
                self._sources.pop(session_id, None)
                self._cchia_listeners.pop(session_id, None)
                self._expiry.pop(session_id, None)
                return
            revoke = self._revokes[session_id]
            if outcome == ISSUED_BEFORE_START:
                revoke.attempts -= 1  # no granter took it: the next one is still the first
            revoke.delay = min(revoke.delay * 2, MAX_BACKOFF_S) or FIRST_BACKOFF_S
            revoke.next_at = self._monotonic() + revoke.delay
        logger.warning("%s: the revoke was not acknowledged (%s); retrying", session_id, outcome)

    def _carry_revoke(self, session_id: str) -> str:
        with self._lock:
            target = self._targets.get(session_id)
            expiry = self._expiry.get(session_id)
            revoke = self._revokes[session_id]
            retry = revoke.attempts > 0
            revoke.attempts += 1
        if target is None:
            return NOTHING_GRANTED
        if retry and expiry is not None and self._clock() >= expiry:
            return BINDING_EXPIRED  # the reaper deletes it; the first attempt is always sent
        ok, outcome = self._post_order(session_id, REVOKE, target, None)
        return REVOKED if ok and outcome == REVOKED else outcome

    def _send(self, pending: _Pending) -> None:
        ok, outcome = False, SEND_FAILED
        try:
            ok, outcome = self._carry(pending)
        finally:
            if outcome != ISSUED_BEFORE_START or not self._sign_again(pending):
                self._settle(pending, ok, outcome)

    def _settle(self, pending: _Pending, ok: bool, outcome: str) -> None:
        """Keep the outcome of an order and hand it to its waiter."""
        with self._lock:  # with ``_ask``'s look at a held regrant
            pending.ok.append(ok)
            pending.outcome.append(outcome)
            queued = pending.queued
            self._outcomes.append((pending.session_id, pending.action, outcome))
            retried = pending.action == GRANT_OBSERVE and outcome != SESSION_REVOKED
            if retried and not ok and pending.session_id not in self._retries:
                now = self._monotonic()
                first = now if pending.refused_at is None else pending.refused_at
                self._retries[pending.session_id] = _Retry(
                    pending, first, now + FIRST_BACKOFF_S, FIRST_BACKOFF_S
                )
        if pending.contain_regrant:
            self._turn.regrant_done(pending.session_id)
        if pending.done is not None:
            pending.done.set()
        if queued:
            self._answer_late(pending)

    def _sign_again(self, pending: _Pending) -> bool:
        """Put an order that the granter refused as issued before it started back at the head of
        its queue, unsettled, unless its time is over. See the module."""
        if pending.action == CCHIA_TOKEN:
            return False  # its waiter asks again
        now = self._monotonic()
        with self._lock:
            if pending.refused_at is None:
                pending.refused_at = now
            if pending.settle or now - pending.refused_at > GRANT_RETRY_S:
                return False
            pending.started = False  # nothing was done: its waiter may give it up meanwhile
            pending.not_before = now + AGAIN_S
            if pending.promoted is True:
                if pending.unknown_before is None:
                    self._contain_unknown.pop(pending.session_id, None)
                elif pending.session_id not in self._revoked:
                    self._contain_unknown[pending.session_id] = pending.unknown_before
            queue = self._contain if pending.action in _FIRST else self._pending
            queue.appendleft(pending)
        return True

    def _answer_late(self, pending: _Pending) -> None:
        """Settle a regrant whose waiter was answered ``queued``, and hand its answer on."""
        answer = self._answer(pending)
        if pending.late is None:
            return
        try:
            pending.late(*answer)
        except Exception as exc:  # noqa: BLE001 - the sender's thread goes on
            logger.error(
                "%s: the late regrant answer was not taken: %s",
                pending.session_id,
                type(exc).__name__,
            )

    def _carry(self, pending: _Pending) -> tuple[bool, str]:
        session_id = pending.session_id
        stopped = self._stopped(pending)  # before its target, which may take I/O
        if stopped is not None:
            return False, stopped
        target = self._target(session_id)
        if target is None:
            return False, TARGET_UNRESOLVED
        with self._lock:  # the look that counts, taken with the marks: from here on it leaves
            stopped = self._stopped(pending)
            if stopped is not None:
                return False, stopped
            pending.started = True
            latest = self._expiry.get(session_id, 0)
            self._expiry[session_id] = max(latest, pending.expires_at)
            if pending.promoted is True:
                self._had_contain.add(session_id)
                before = self._contain_unknown.get(session_id)
                pending.unknown_before = before
                self._contain_unknown[session_id] = max(before or 0, pending.expires_at)
        if pending.action == CCHIA_TOKEN:
            return self._post_token_order(session_id, target, pending.token)
        expires_at = None if pending.action == CHECK_ISOLATION else pending.expires_at
        return self._post_order(
            session_id, pending.action, target, expires_at, pending.promoted, pending.isolation
        )

    def _stopped(self, pending: _Pending) -> str | None:
        """Why ``pending`` must not leave, or None."""
        if pending.session_id in self._revoked:
            return SESSION_REVOKED
        if pending.queued and pending.closed is not None and _over(pending.closed):
            return SESSION_CLOSED
        return WAITER_GONE if pending.abandoned else None

    def _post_order(
        self,
        session_id: str,
        action: str,
        target: OrderTarget,
        expires_at: int | None,
        promoted: bool | None = None,
        isolation: list[IsolationChoice] | None = None,
    ) -> tuple[bool, str]:
        try:
            order = new_order(
                kind=KIND_GRANT,
                session_id=session_id,
                decision_id=None,
                action=action,
                target=target,
                now=self._clock(),
                expires_at=expires_at,
                promoted=promoted,
            )
            answer = self._post(self._url, sign_order(self._key, order), self._timeout_s)
            ok, outcome = answer[0], answer[1]
            if type(ok) is not bool or type(outcome) is not str:
                raise ValueError("the granter's answer is malformed")
            scope = answer[2] if len(answer) > 2 else None
            form = answer[3] if len(answer) > 3 else None
            cchia = answer[4] if len(answer) > 4 else None
            if cchia is not None and type(cchia) is not str:
                raise ValueError("the granter's answer is malformed")
            choice = None if form is None or ok is not True else IsolationChoice.read(form)
            if choice is not None and action == CHECK_ISOLATION and isolation is not None:
                isolation.append(choice)
            if scope is not None:
                self._keep_scope(session_id, action, target, ok, scope)
            elif ok and (action == GRANT_CONTAIN or (action == REGRANT and promoted is True)):
                # The granter answers every contain grant with its scope: absence is not granted.
                logger.error("%s: %s answered ok without a scope", session_id, action)
                return False, SCOPE_MISSING
            if choice is not None and action == GRANT_CONTAIN:
                with self._lock:
                    if session_id not in self._revoked:
                        self._isolations[session_id] = choice
        except NotSent:
            logger.error("%s: %s was not sent: no connection", session_id, action)
            return False, NOT_SENT
        except Exception as exc:  # noqa: BLE001 - a failed send is recorded, never raised
            logger.error("%s: %s was not sent: %s", session_id, action, type(exc).__name__)
            return False, SEND_FAILED
        logger.info("%s: %s sent, the granter answered %s", session_id, action, outcome)
        if cchia is not None and expires_at is not None:
            self._tell_cchia(session_id, action, cchia, expires_at)
        return ok, outcome

    def _tell_cchia(self, session_id: str, action: str, cchia: str, expires_at: int) -> None:
        with self._lock:
            listener = self._cchia_listeners.get(session_id)
        if listener is None:
            return
        try:
            listener(action, cchia, expires_at)
        except Exception as exc:  # noqa: BLE001 - CCHIA's state never loses a grant
            logger.error(
                "%s: the state of cchia's rights was not taken: %s", session_id, type(exc).__name__
            )

    def _post_token_order(
        self, session_id: str, target: OrderTarget, token: list[CchiaToken]
    ) -> tuple[bool, str]:
        """Send one ``cchia_token`` order and open its answer into ``token``."""
        try:
            order = new_order(
                kind=KIND_GRANT,
                session_id=session_id,
                decision_id=None,
                action=CCHIA_TOKEN,
                target=target,
                now=self._clock(),
            )
            answer = self._post_token(self._url, sign_order(self._key, order), self._timeout_s)
            ok, outcome, sealed = answer
            if type(ok) is not bool or type(outcome) is not str:
                raise ValueError("the granter's answer is malformed")
            if ok:
                found = open_token(self._key, order, sealed)  # type: ignore[arg-type]
                if not self._clock() < found.expires_at:
                    raise ValueError("the token has expired")
                token.append(found)
        except NotSent:
            logger.error("%s: %s was not sent: no connection", session_id, CCHIA_TOKEN)
            return False, NOT_SENT
        except Exception as exc:  # noqa: BLE001 - no usable answer is no token, never raised
            logger.error("%s: %s gave no token: %s", session_id, CCHIA_TOKEN, type(exc).__name__)
            return False, SEND_FAILED
        logger.info("%s: %s sent, the granter answered %s", session_id, CCHIA_TOKEN, outcome)
        return ok, outcome

    def _keep_scope(
        self, session_id: str, action: str, target: OrderTarget, ok: bool, scope: object
    ) -> None:
        """Keep a contain grant's scope if it names the order's pod and the session's isolation
        policy, and a regrant's if it is the scope kept for the grant (a regrant never moves it);
        ``ValueError`` otherwise (the answer is then not read as a grant)."""
        pod = scope.get("pod") if type(scope) is dict else None
        if (
            action not in (GRANT_CONTAIN, REGRANT)
            or ok is not True
            or type(scope) is not dict
            or pod != {"name": target.name, "uid": target.uid}
            or scope.get("isolation_policy") != f"br-{session_id}-isolate"
        ):
            raise ValueError("the scope is not this grant's")
        with self._lock:
            if action == REGRANT:
                kept = self._scopes.get(session_id)
                if kept is None or _objects(kept) != _objects(scope):
                    raise ValueError("a regrant answered another scope")
                scope = kept  # with what the grant said of Flux, before any action
            if session_id not in self._revoked:
                self._scopes[session_id] = dict(scope)

    def _target(self, session_id: str) -> OrderTarget | None:
        with self._lock:
            target = self._targets.get(session_id)
            source = self._sources.get(session_id)
        if target is not None or source is None:
            return target
        try:
            target = source()
        except Exception as exc:  # noqa: BLE001 - an unresolved target is never granted
            logger.warning("%s: the target was not resolved: %s", session_id, type(exc).__name__)
            return None
        if target is not None:
            with self._lock:
                self._targets[session_id] = target
        return target

    def start(self) -> None:
        """Send in a daemon thread until ``close``."""
        with self._lock:
            if self._thread is not None:
                raise RuntimeError("the sender is started once")
            self._thread = threading.Thread(target=self._loop, name="grant-sender", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            self._wake.wait(self._poll_s)
            self._wake.clear()
            if not self._stop.is_set():
                self.send_pending()

    def close(self, *, drain_s: float = DRAIN_S) -> None:
        """Stop the thread (an order in progress ends within its timeout first), then try the
        revokes not yet acknowledged again for at most ``drain_s``."""
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(self._timeout_s + 5)
        deadline = time.monotonic() + drain_s
        while self.pending_revokes() and time.monotonic() < deadline:
            self.send_pending(force=True)
            if self.pending_revokes():
                time.sleep(min(0.2, max(0.0, deadline - time.monotonic())))


def _maybe_granted(outcome: str) -> bool:
    """Whether a contain answer that is not a grant may still have left a binding: no answer, an
    ok without a scope, or the granter's own failure after a possible change."""
    return outcome in (SEND_FAILED, SCOPE_MISSING) or _MAYBE_CHANGED.fullmatch(outcome) is not None


def _over(closed: Callable[[], bool]) -> bool:
    """Whether ``closed`` says the session is over; one that cannot say is taken as over."""
    try:
        return bool(closed())
    except Exception:  # noqa: BLE001 - fail closed: a regrant never leaves on a doubt
        return True


def _objects(scope: Mapping[str, object]) -> dict[str, object]:
    """What a scope names: all of it but what it says of Flux, whose labels may change."""
    return {key: value for key, value in scope.items() if key != "gitops"}
