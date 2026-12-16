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
* ``revoke`` when the session closes, is aborted or its TTL expires.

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

A ``grant_observe`` that is not acknowledged (no answer, or any answer but a grant) is sent again
with the same backoff (W5): right after a control-plane scale-up the first one can be lost, and
the controller's attach waits for it. It is given up once the session is revoked (no grant is
ever sent after its revoke) or ``GRANT_RETRY_S`` after the first attempt (``retry_given_up``);
the session's open is then refused and rolled back (``attach_forbidden``). The granter answers a
grant that was already made ``already_granted`` (``k8s.granter``).
"""

from __future__ import annotations

import logging
import re
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Final

from bladerunner.policy.capability import KIND_GRANT, OrderKey, OrderTarget, new_order, sign_order
from bladerunner.policy.remote import NotSent, parse_url, post_grant_envelope

logger = logging.getLogger(__name__)

# The granter's own failures that may come after it changed the binding (it may have deleted and
# made it again before the API failed): its answer is unknown, never refused.
_MAYBE_CHANGED: Final = re.compile(r"^(api_unreachable|malformed_answer|api_error_5[0-9]{2})$")

GRANT_OBSERVE: Final = "grant_observe"
GRANT_CONTAIN: Final = "grant_contain"
REGRANT: Final = "regrant"
REVOKE: Final = "revoke"
MAX_PENDING: Final = 1024
MAX_GRANT_OUTCOMES: Final = 256
MAX_REVOKED: Final = 4096  # sessions remembered as revoked
SEND_FAILED: Final = "send_failed"  # it left, or may have, and no usable answer came
NOT_SENT: Final = "not_sent"  # no connection to the granter: the order did not leave
REVOKED: Final = "revoked"
BINDING_EXPIRED: Final = "binding_expired"
FIRST_BACKOFF_S: Final = 0.5
MAX_BACKOFF_S: Final = 15.0
DRAIN_S: Final = 3.0
SESSION_REVOKED: Final = "session_revoked"
TARGET_UNRESOLVED: Final = "target_unresolved"
NOTHING_GRANTED: Final = "nothing_granted"
GRANT_RETRY_S: Final = 60.0  # how long a lost grant_observe is sent again
RETRY_GIVEN_UP: Final = "retry_given_up"
WAITER_GONE: Final = "waiter_gone"  # a grant_contain whose waiter gave up before it left
NOT_QUEUED: Final = "not_queued"  # too many orders waited: never sent
SCOPE_MISSING: Final = "scope_missing"  # an ok to a contain order that names no scope
GRANTED: Final = "granted"
REFUSED: Final = "refused"
UNKNOWN: Final = "unknown"

TargetSource = Callable[[], "OrderTarget | None"]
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

        self._key = key
        self._url = url
        self._timeout_s = timeout_s
        self._poll_s = poll_s
        self._clock = clock
        self._monotonic = monotonic
        self._post = post if post is not None else post_http
        self._max_pending = max_pending
        self._lock = threading.Lock()
        self._send_lock = threading.Lock()  # one order at a time, in order
        self._pending: deque[_Pending] = deque()
        self._contain: deque[_Pending] = deque()  # grant_contain: before ``_pending``
        self._sources: dict[str, TargetSource] = {}
        self._targets: dict[str, OrderTarget] = {}
        self._revoked: OrderedDict[str, None] = OrderedDict()
        self._revokes: dict[str, _Revoke] = {}  # not yet acknowledged, one per session
        self._retries: dict[str, _Retry] = {}  # grant_observe not yet acknowledged (W5)
        self._expiry: dict[str, int] = {}  # the latest expiry sent for each session
        self._contained: set[str] = set()  # sessions whose contain grant was granted
        self._contain_until: dict[str, int] = {}  # the expiry granted to each contain binding
        # Until when a contain binding may exist by an order that left with no usable answer yet.
        self._contain_unknown: dict[str, int] = {}
        self._scopes: dict[str, dict[str, object]] = {}  # the scope of each contain grant
        self._outcomes: deque[tuple[str, str, str]] = deque(maxlen=MAX_GRANT_OUTCOMES)
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # --- what the engine asks for ---

    def register(self, session_id: str, target: TargetSource) -> None:
        """Where the target of ``session_id`` comes from: called in the sender's thread."""
        with self._lock:
            self._sources[session_id] = target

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

    def ask_regrant(self, session_id: str, expires_at: int, *, wait_s: float) -> tuple[str, str]:
        """Regrant a session that holds contain (a signed extension), marked promoted, and wait
        for the granter as ``ask_contain`` does. Only a ``granted`` answer moves the end of
        contain to ``expires_at``; otherwise the contain binding expires when it did, and
        ``contain_granted`` turns False then."""
        return self._ask(session_id, REGRANT, expires_at, wait_s)

    def _ask(self, session_id: str, action: str, expires_at: int, wait_s: float) -> tuple[str, str]:
        done = threading.Event()
        pending = _Pending(session_id, action, expires_at, done, promoted=True)
        if not self._enqueue(pending):
            return REFUSED, NOT_QUEUED
        if not done.wait(wait_s):
            with self._lock:
                pending.abandoned = not pending.started
            if pending.abandoned:
                return REFUSED, WAITER_GONE  # never sent: nothing was granted
            done.wait(self._timeout_s + 1.0)  # on its way: its answer, within the post's timeout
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

    def revoke(self, session_id: str) -> None:
        """Revoke the session's bindings. Never waits and is never dropped: no later grant of it
        is sent, and it is sent again until acknowledged."""
        with self._lock:
            self._revoked[session_id] = None
            self._contained.discard(session_id)
            self._contain_until.pop(session_id, None)
            self._contain_unknown.pop(session_id, None)
            self._scopes.pop(session_id, None)
            while len(self._revoked) > MAX_REVOKED:
                self._revoked.popitem(last=False)
            self._revokes.setdefault(session_id, _Revoke())
        self._wake.set()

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
            first = pending.action == GRANT_CONTAIN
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
                with self._lock:
                    if not self._pending:
                        break
                    pending = self._pending.popleft()
                self._send(pending)
            now = self._monotonic()
            with self._lock:
                retries = [s for s, r in self._retries.items() if r.next_at <= now]
            for session_id in retries:
                self._send_first(tried)
                self._send_retry(session_id)
            self._send_first(tried, force=force)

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
            with self._lock:
                if not self._contain:
                    return sent
                pending = self._contain.popleft()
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
                self._revokes.pop(session_id, None)
                self._targets.pop(session_id, None)
                self._sources.pop(session_id, None)
                self._expiry.pop(session_id, None)
                return
            revoke = self._revokes[session_id]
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
            pending.ok.append(ok)
            pending.outcome.append(outcome)
            with self._lock:
                self._outcomes.append((pending.session_id, pending.action, outcome))
                retried = pending.action == GRANT_OBSERVE and outcome != SESSION_REVOKED
                if retried and not ok and pending.session_id not in self._retries:
                    now = self._monotonic()
                    self._retries[pending.session_id] = _Retry(
                        pending, now, now + FIRST_BACKOFF_S, FIRST_BACKOFF_S
                    )
            if pending.done is not None:
                pending.done.set()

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
                before = self._contain_unknown.get(session_id)
                pending.unknown_before = before
                self._contain_unknown[session_id] = max(before or 0, pending.expires_at)
        return self._post_order(
            session_id, pending.action, target, pending.expires_at, pending.promoted
        )

    def _stopped(self, pending: _Pending) -> str | None:
        """Why ``pending`` must not leave, or None."""
        if pending.session_id in self._revoked:
            return SESSION_REVOKED
        return WAITER_GONE if pending.abandoned else None

    def _post_order(
        self,
        session_id: str,
        action: str,
        target: OrderTarget,
        expires_at: int | None,
        promoted: bool | None = None,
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
            if scope is not None:
                self._keep_scope(session_id, action, target, ok, scope)
            elif ok and (action == GRANT_CONTAIN or (action == REGRANT and promoted is True)):
                # The granter answers every contain grant with its scope: absence is not granted.
                logger.error("%s: %s answered ok without a scope", session_id, action)
                return False, SCOPE_MISSING
        except NotSent:
            logger.error("%s: %s was not sent: no connection", session_id, action)
            return False, NOT_SENT
        except Exception as exc:  # noqa: BLE001 - a failed send is recorded, never raised
            logger.error("%s: %s was not sent: %s", session_id, action, type(exc).__name__)
            return False, SEND_FAILED
        logger.info("%s: %s sent, the granter answered %s", session_id, action, outcome)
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
            if action == REGRANT and self._scopes.get(session_id) != scope:
                raise ValueError("a regrant answered another scope")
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
