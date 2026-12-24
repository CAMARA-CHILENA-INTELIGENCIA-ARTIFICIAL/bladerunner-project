# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The granter: the receiving end of the engine's ``K_grant`` orders (ADR-014, D5; diseño §4).

It runs in its own Deployment (``bladerunner-granter``) with its own ServiceAccount, which may
``create``, ``delete``, ``get``, ``list`` and ``watch`` rolebindings in the huntable namespaces,
``create``, ``delete``, ``get``, ``list``, ``escalate`` and ``bind`` roles there (the session's
observe, contain and cchia Roles, whose shape the ``bladerunner-session-role`` admission policy pins),
and read what a contain grant names: ``get`` pods, ReplicaSets and Deployments and ``list`` HPAs,
to decide the isolation form, ``list`` pods and ReplicaSets, filtered by label and bounded, and,
to read a containment again, ``get`` and ``list`` Calico network policies; never ``update`` or
``patch`` (``deploy/k8s/bladerunner-system``). It holds ``K_grant`` and acts on nothing but an order signed
with it. ``Granter.perform`` checks, for every envelope:

1. the MAC, the shape, the kind (``grant``), the action (``GRANT_ACTIONS``), the expiry and the
   single use of the nonce (``policy.capability.OrderVerifier``);
2. that the order's namespace is one of the huntable namespaces it was configured with;
3. that the target is a Pod: a session binding names its target pod (D11).

What it executes (C16 and C17; the binding's shape is ``k8s.session_rbac``):

* ``grant_observe`` and ``grant_contain``: create the session's Role of that mode, then its
  binding, in the order's namespace, annotated with the order's target pod and with the order's
  ``expires_at``, which must be in the future and at most ``MAX_LIFETIME`` (8 h) ahead. The
  observe Role's rules name the order's target pod only. ``grant_contain`` is carried out only
  for an order marked ``promoted`` (``not_promoted`` otherwise, ADR-015 item 4); its Role names
  the scope the granter resolves with its own reads (``k8s.contain_scope``: ``target_recreated``,
  ``owner_recreated``, ``ambiguous_hpa``), and its answer carries that scope. It also decides the
  form of the isolation (``k8s.isolation_form``, ADR-016 items 1 and 2): for ``wide`` the Role
  carries the ``pod-template-hash`` as an annotation, and the answer carries the form and, for
  ``narrow``, the reason. A contain grant is refused while a contain Role of another session is
  in the namespace (``contain_grant_in_namespace``): admission refuses an isolation policy with
  two. A retried grant whose Role exists (409) goes on only if that Role is the one it would make
  but for the hash (``role_mismatch``), and answers the form that Role allows: never wide if the
  Role holds no hash or another one; a contain binding that exists with the order's role, subject, session and
  mode labels and target-pod annotation is ``already_granted`` and left as it is (its
  ``expires-at`` is extended only by ``regrant``); any other shape is refused
  (``binding_mismatch``);
* CCHIA's rights (ADR-017 item 2), after a ``grant_observe`` that was carried out: its read-only
  Role, then its binding, the same way; and after a ``regrant``, its Role and binding made fresh.
  They are evidence's, never the session's: the answer is the one of the session's own rights, and
  ``cchia`` says apart, as a code, how CCHIA's went (``no_cchia_binding``: there was none to
  regrant). They are done in a thread of their own and waited for until ``CCHIA_ANSWER_S`` after
  the order came (``unanswered`` past it), so a slow or failing CCHIA part neither takes nor
  delays the session's; at most ``MAX_CCHIA_PARTS`` at once (``busy``);
* ``regrant`` (a signed TTL extension): for each Role and then each binding of the session,
  delete it with its uid as a precondition and create it again, in its own shape, with the
  order's ``expires_at``, observe's before contain's. A Role is made fresh only while the binding of its mode is there; with
  no session binding at all, or with only the cchia one (its rights never outlive the session's
  own), nothing is touched (``nothing_to_regrant``). A regrant never widens
  or moves the contain scope: contain is regranted only for an order marked ``promoted``
  (``not_promoted``) whose target is the pod the contain Role was granted on, and only if the
  granter's own reads still find the owners that Role's annotations name, no more and no fewer
  (``scope_changed``: the pod or an owner recreated or deleted, an HPA added, removed or
  replaced, the contain Role gone, or, for an order marked ``promoted``, the contain binding
  gone: an ok never comes without the scope it regranted). On a
  refusal the contain Role and binding are left to expire at their ``expires-at``, nothing else
  is deleted, the observe ones are still made fresh, and the answer is the refusal; a contain
  regrant answers the scope, which the engine records. It keeps the hash the contain Role held,
  without deciding the form again: from the creation of the policy on the form is fixed (a hash
  of another shape is ``scope_changed``). Never a patch: the granter holds no ``update`` or
  ``patch``;
* ``check_isolation`` (read-only, right before an action, ADR-016 item 2): reads the session's
  contain Role, which must name the order's pod (``no_contain_role``, ``scope_changed``), and
  decides the form again. It answers ``checked`` with the form: ``wide`` only if the Role holds a
  hash and the reads now give wide with that same hash; narrow otherwise, with the reason
  (``granted_narrow``, ``hash_changed`` or the reads' own). It writes nothing;
* ``cchia_token`` (ADR-017 item 1): one token of ``bladerunner-cchia`` for one run of CCHIA. Only
  with the session's cchia Role and binding there in the shape it makes, not expired and not being
  deleted (``no_cchia_binding``). It asks for ``TOKEN_SECONDS`` (600, the API's minimum) and binds
  the token to no object (ADR-017, amendment 1: the API binds one only to a pod of its own account,
  and no pod runs as this one), so the token is worth what the session's cchia binding is: nothing
  once the binding is gone. A token whose ``expirationTimestamp`` is past what it asked for plus
  ``TOKEN_MARGIN_S`` is refused (``token_expiry``). The answer carries it sealed for that order
  (``policy.cchia_token``); it is never logged nor kept;
* ``check_containment`` (read-only, after an action and while the session lives, ADR-016 item 7):
  the granter's second reading of the containment in the form the order carries
  (``k8s.containment_read``), for the contain Role's scope and pod. It answers ``read`` with the
  facts, or a code and no facts for anything it cannot read whole;
* ``revoke``: lists the rolebindings of the namespace with the session's label and deletes each
  one whose ``roleRef`` is a session role, then the session's Roles (observe, contain and cchia), each
  with its uid as a precondition. It never touches a containment object: the isolation policy,
  a label or a pinned owner stay (ADR-015 item 7).

**A revoke during a grant.** Orders are served at once, and the engine stops waiting for one after
2 s while it may still be creating. So a ``revoke`` first marks its session, in memory, and waits for
nothing. A grant or regrant (and each CCHIA part) is refused if its session is marked when it begins
(``session_revoked``), and looks again after its last creation, whatever its outcome: if the mark
came, it deletes everything of the session that is there, each object with its uid as a
precondition, and answers ``session_revoked``. Either the revoke's list sees what was created, or
the grant sees the mark. The undo lists and deletes again after a failure, ``UNDO_TRIES`` times in
all. If it still fails it is logged and answered (``undo_failed``), and the reaper deletes what is
left at its expiry. A deletion that the API answers 404 or 409 is done unless the object is still
there with the uid that was listed: another order of the session deleted it, or made it again.

**Two orders that cross.** For the same reason an order may begin while an earlier one of its
session still runs. Each waits its turn, in order, for the session's own rights, and apart from
them for CCHIA's: a Role and its binding never end with the expiries of two orders. A ``revoke``
waits for no turn.

A mark is kept for ``MAX_ORDER_TTL_S`` (60 s, the longest an order lives) and while a grant of its
session is in progress. An order signed before the revoke has expired by then, and one that expires
between its check and its start is refused (``expired``): no order can need a mark that is gone.
At most ``MAX_MARKS`` are kept, and none is dropped for another: past it a revoke deletes all the
same, but is not acknowledged (``busy``), and the engine sends it again. The engine sends one order
at a time, each revoke at least two calls to the API, so it does not reach it. The marks die with
the process, as the orders in progress do (one replica, ``Recreate``). So does what the nonces
remember: an order of any kind signed before this granter was built is refused
(``issued_before_start``), whether a revoke came after it or not, and the engine signs again what
it still wants (``policy.grants``).

The reaper (``k8s.reaper``) runs in the same process and deletes what is due even if no
``revoke`` ever arrives.

``make_server`` is the receiver (``k8s.receiver``): plain HTTP from the standard library,
``POST /v1/orders``, inside the cluster behind a ``NetworkPolicy`` that admits the controller pod
only, each request bounded in time and the handlers in number, with handlers reserved for
``revoke``. The MAC gives the integrity. An outcome is a fixed code, never free text.
"""

from __future__ import annotations

import logging
import re
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any, Final, Protocol

from bladerunner.k8s.client import ApiError, Conflict, KubeError, NotFound
from bladerunner.k8s.contain_scope import ScopeRefused, resolve_scope
from bladerunner.k8s.containment_read import read_containment
from bladerunner.k8s.isolation_form import decide_form
from bladerunner.k8s.reaper import MAX_LIFETIME
from bladerunner.k8s.receiver import (
    MAX_HANDLERS,
    READ_DEADLINE_S,
    RESERVED_HANDLERS,
    OrderServer,
    make_order_server,
)
from bladerunner.k8s.session_rbac import (
    CCHIA,
    CONTAIN,
    HPA_PRIOR_ANNOTATION,
    MODE_LABEL,
    OBSERVE,
    SESSION_LABEL,
    SUBJECTS,
    SYSTEM_NAMESPACE,
    TARGET_POD_ANNOTATION,
    TEMPLATE_HASH_ANNOTATION,
    ContainScope,
    ListedBinding,
    Owner,
    binding_name,
    bindings_path,
    cchia_role,
    contain_role,
    granted_hash,
    granted_scope,
    is_session_ref,
    is_session_role,
    mode_of,
    parse_stamp,
    read_binding,
    read_role,
    role_mode,
    role_name,
    roles_path,
    session_binding,
    session_role,
)
from bladerunner.policy.capability import (
    CHECK_CONTAINMENT,
    KIND_GRANT,
    MAX_ORDER_TTL_S,
    Order,
    OrderKey,
    OrderRefused,
    OrderVerifier,
)
from bladerunner.policy.cchia_token import CchiaToken, seal_token
from bladerunner.policy.containment import READINGS_BUSY
from bladerunner.policy.isolation import (
    CONTAIN_IN_NAMESPACE,
    GRANTED_NARROW,
    HASH_CHANGED,
    WIDE,
    IsolationChoice,
)

logger = logging.getLogger(__name__)

GRANT_OBSERVE: Final = "grant_observe"
GRANT_CONTAIN: Final = "grant_contain"
REVOKE: Final = "revoke"
REGRANT: Final = "regrant"
CHECK_ISOLATION: Final = "check_isolation"
CCHIA_TOKEN: Final = "cchia_token"
CCHIA_OFF: Final = "cchia_off"
GRANT_ACTIONS: Final = frozenset(
    {GRANT_OBSERVE, GRANT_CONTAIN, REVOKE, REGRANT, CHECK_ISOLATION, CHECK_CONTAINMENT, CCHIA_TOKEN}
)
GRANT_MODES: Final = {GRANT_OBSERVE: OBSERVE, GRANT_CONTAIN: CONTAIN}
NOTHING_TO_REGRANT: Final = "nothing_to_regrant"
ALREADY_GRANTED: Final = "already_granted"
BINDING_MISMATCH: Final = "binding_mismatch"
ROLE_MISMATCH: Final = "role_mismatch"
NOT_PROMOTED: Final = "not_promoted"
SCOPE_CHANGED: Final = "scope_changed"
# How many contain Roles one list may answer: past it the grant is refused.
ROLE_LIST_LIMIT: Final = 500
NO_CONTAIN_ROLE: Final = "no_contain_role"
CHECKED: Final = "checked"
ISSUED: Final = "issued"
NO_CCHIA_BINDING: Final = "no_cchia_binding"
TOKEN_EXPIRY: Final = "token_expiry"  # nosec B105 - a refusal's code, not a credential
TOKEN_SECONDS: Final = 600  # the API's minimum: one token per run (ADR-017 item 1)
TOKEN_MARGIN_S: Final = 30  # how far the API's clock may be ahead of this one
TOKEN_PATH: Final = f"/api/v1/namespaces/{SYSTEM_NAMESPACE}/serviceaccounts/{SUBJECTS[CCHIA]}/token"
SESSION_REVOKED: Final = "session_revoked"
UNDO_FAILED: Final = "undo_failed"
BUSY: Final = "busy"
UNDO_TRIES: Final = 3
UNDO_PAUSE_S: Final = 0.2  # between two tries
MAX_MARKS: Final = 4096  # revoked sessions remembered at once
# When the answer leaves, CCHIA's part done or not: the engine waits 2 s (``GrantSender``).
CCHIA_ANSWER_S: Final = 1.5
UNANSWERED: Final = "unanswered"  # CCHIA's part had not ended by then; it goes on
MAX_CCHIA_PARTS: Final = 16
READ: Final = "read"
# ``check_containment`` orders served at once. The engine waits 5 s for each and asks again, while an
# API that hangs keeps the thread: past these, one is refused and the other handlers stay free for
# the grants (Lb11 review M-5).
MAX_READINGS: Final = 4
# Orders that grant nothing and carry no binding expiry.
_NO_EXPIRY: Final = frozenset({REVOKE, CHECK_ISOLATION, CHECK_CONTAINMENT, CCHIA_TOKEN})

_DETAIL: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_LABEL: Final = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")


@dataclass(frozen=True)
class GrantOutcome:
    """What the granter answers: ``detail`` is an identifier code, never free text. A contain
    grant also answers its ``scope`` (``ContainScope.answer``), which the engine records, and the
    form of the isolation (``IsolationChoice.answer``), which ``check_isolation`` answers alone.
    ``sealed`` is CCHIA's token, encrypted for the order that asked for it. ``cchia`` is how CCHIA's
    own rights went, a code too, whatever the session's: never a reason for ``ok`` to be False."""

    ok: bool
    detail: str
    scope: Mapping[str, object] | None = None
    isolation: Mapping[str, object] | None = None
    sealed: str | None = None
    cchia: str | None = None
    containment: Mapping[str, object] | None = None  # a check_containment's reading

    def __post_init__(self) -> None:
        for code in (self.detail, "none" if self.cchia is None else self.cchia):
            if type(code) is not str or not _DETAIL.fullmatch(code):
                raise ValueError("detail and cchia must be identifier codes")


class BindingClient(Protocol):
    """What the granter needs of ``KubeClient``."""

    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]: ...

    def create(self, path: str, obj: Mapping[str, object]) -> dict[str, Any]: ...

    def delete(
        self, path: str, *, uid: str | None = None, propagation: str | None = None
    ) -> dict[str, Any]: ...


class _Malformed(Exception):
    """The API's answer is not what a list of rolebindings looks like."""


class Granter:
    """Verifies each ``K_grant`` order and carries it out. See the module."""

    def __init__(
        self,
        client: BindingClient,
        key: OrderKey,
        *,
        namespaces: frozenset[str],
        clock: Callable[[], float] = time.time,
        cchia_wait_s: float = CCHIA_ANSWER_S,
        max_marks: int = MAX_MARKS,
        max_cchia_parts: int = MAX_CCHIA_PARTS,
        cchia: bool = True,
    ) -> None:
        """Without ``cchia`` a session gives CCHIA's account nothing, and no token is issued."""
        if type(namespaces) is not frozenset or not namespaces:
            raise ValueError("namespaces must be a non-empty frozenset")
        if any(type(n) is not str or not _LABEL.fullmatch(n) for n in namespaces):
            raise ValueError("namespaces must be DNS labels")
        self._client = client
        self._key = key
        self._namespaces = namespaces
        self._clock = clock
        self._verifier = OrderVerifier(
            key, kind=KIND_GRANT, actions=GRANT_ACTIONS, clock=clock, not_before=clock()
        )
        self._readings = threading.BoundedSemaphore(MAX_READINGS)
        self._cchia = cchia
        self._cchia_wait_s = cchia_wait_s
        self._max_marks = max_marks
        self._cchia_parts = threading.BoundedSemaphore(max_cchia_parts)
        # The marks of the revokes and the grants in progress. The lock is held for these two
        # dictionaries only, never during a call to the API: a revoke waits for no grant.
        self._marks = threading.Lock()
        self._revoked: dict[str, float] = {}  # session -> until when its mark is kept
        self._making: dict[str, int] = {}  # session -> its grants in progress
        self._turn = threading.Condition()
        # (session, "session" or "cchia") -> the orders that wait for their turn, the first has it
        self._turns: dict[tuple[str, str], deque[object]] = {}

    def perform(self, envelope: bytes) -> GrantOutcome:
        """Verify ``envelope`` and carry out its order. Never raises for what it is sent."""
        began = time.monotonic()
        try:
            order = self._verifier.verify(envelope)
        except OrderRefused as exc:
            return GrantOutcome(False, exc.reason)
        if order.target.namespace not in self._namespaces:
            return GrantOutcome(False, "namespace_not_huntable")
        if order.target.kind != "Pod":
            return GrantOutcome(False, "unsupported_target")
        if order.action == GRANT_CONTAIN and order.promoted is not True:
            return GrantOutcome(False, NOT_PROMOTED)
        expires_at = 0
        if order.action not in _NO_EXPIRY:
            refusal = self._expiry_refusal(order.expires_at)
            if refusal is not None:
                return GrantOutcome(False, refusal)
            expires_at = order.expires_at or 0
        if order.action == REVOKE:
            return self._revoke(order)
        if order.action == CHECK_ISOLATION:
            return _outcome(lambda: self._check_isolation(order))
        if order.action == CHECK_CONTAINMENT:
            if not self._readings.acquire(blocking=False):
                return GrantOutcome(False, READINGS_BUSY)
            try:
                return _outcome(lambda: self._check_containment(order))
            finally:
                self._readings.release()
        if order.action == CCHIA_TOKEN:
            if not self._cchia:
                return GrantOutcome(False, CCHIA_OFF)
            return _outcome(lambda: self._cchia_token(order))
        return self._grant(order, expires_at, began)

    def _grant(self, order: Order, expires_at: int, began: float) -> GrantOutcome:
        """A grant or regrant: the session's own rights, then CCHIA's, which change nothing of
        the answer but ``cchia``."""
        if order.action == GRANT_CONTAIN:
            return self._made(order, lambda: self._grant_contain(order, expires_at))
        cchia: Callable[[], GrantOutcome]
        if order.action == GRANT_OBSERVE:
            outcome = self._made(order, lambda: self._grant_mode(order, OBSERVE, expires_at))
            if not outcome.ok:
                return outcome

            def cchia() -> GrantOutcome:
                return self._grant_mode(order, CCHIA, expires_at)

        else:
            extended: list[str] = []
            outcome = self._made(order, lambda: self._regrant(order, expires_at, extended))
            # A contain regrant may be refused with observe's made: CCHIA's go with the session's.
            if not extended or outcome.detail in (SESSION_REVOKED, UNDO_FAILED):
                return outcome

            def cchia() -> GrantOutcome:
                return self._regrant_cchia(order, expires_at)

        if not self._cchia:
            return outcome
        code = self._beside(order, cchia, began)
        if code == UNDO_FAILED:
            return GrantOutcome(False, UNDO_FAILED)
        if code == SESSION_REVOKED or self._is_revoked(order):
            return GrantOutcome(False, SESSION_REVOKED)  # it came meanwhile and deleted the rest
        return replace(outcome, cchia=code)

    def _made(self, order: Order, make: Callable[[], GrantOutcome]) -> GrantOutcome:
        """``make``'s outcome, unless the session is revoked before it or during it."""
        refusal = self._begin(order)
        if refusal is not None:
            return GrantOutcome(False, refusal)
        return self._make(order, make, "session", self._queue(order, "session"))

    def _queue(self, order: Order, part: str) -> object:
        """A place behind the orders of the session that already wait to make ``part``."""
        ticket = object()
        with self._turn:
            self._turns.setdefault((order.session_id, part), deque()).append(ticket)
        return ticket

    def _leave(self, order: Order, part: str, ticket: object) -> None:
        with self._turn:
            waiting = self._turns[order.session_id, part]
            waiting.remove(ticket)
            if not waiting:
                del self._turns[order.session_id, part]
            self._turn.notify_all()

    def _begin(self, order: Order) -> str | None:
        """Count a grant of the order's session in progress, or say why it must not begin."""
        with self._marks:
            self._forget_marks()
            if order.session_id in self._revoked:
                return SESSION_REVOKED
            if not self._clock() < order.exp:
                return "expired"  # since its check: a mark of its session may be gone
            self._making[order.session_id] = self._making.get(order.session_id, 0) + 1
            return None

    def _make(
        self, order: Order, make: Callable[[], GrantOutcome], part: str, ticket: object
    ) -> GrantOutcome:
        """Run ``make`` in its turn, counted by ``_begin``, and undo it if a revoke came. See the
        module."""
        try:
            with self._turn:
                self._turn.wait_for(lambda: self._turns[order.session_id, part][0] is ticket)
            outcome = _outcome(make)
            if not self._is_revoked(order):
                return outcome
            undone = self._undo(order)
            if undone.ok:
                return GrantOutcome(False, SESSION_REVOKED)
            logger.error(
                "%s: a grant revoked while it was made was not undone (%s): the reaper deletes"
                " what is left when it expires",
                order.session_id,
                undone.detail,
            )
            return GrantOutcome(False, UNDO_FAILED)
        finally:
            self._leave(order, part, ticket)
            self._end(order)

    def _undo(self, order: Order) -> GrantOutcome:
        outcome = _outcome(lambda: self._delete_all(order))
        for _ in range(UNDO_TRIES - 1):
            if outcome.ok:
                break
            time.sleep(UNDO_PAUSE_S)
            outcome = _outcome(lambda: self._delete_all(order))
        return outcome

    def _end(self, order: Order) -> None:
        with self._marks:
            left = self._making[order.session_id] - 1
            if left:
                self._making[order.session_id] = left
            else:
                del self._making[order.session_id]

    def _beside(self, order: Order, make: Callable[[], GrantOutcome], began: float) -> str:
        """CCHIA's part in a thread of its own, waited for until ``cchia_wait_s`` after ``began``:
        how it went, as a code. It goes on past that, and is undone by a revoke all the same."""
        if not self._cchia_parts.acquire(blocking=False):
            return BUSY
        refusal = self._begin(order)
        if refusal is not None:
            self._cchia_parts.release()
            return refusal
        details: list[str] = []
        ticket = self._queue(order, CCHIA)

        def part() -> None:
            try:
                details.append(self._make(order, make, CCHIA, ticket).detail)
            finally:
                self._cchia_parts.release()

        thread = threading.Thread(target=part, name="cchia-rights", daemon=True)
        try:
            thread.start()
        except RuntimeError:  # no thread left: the session's rights are made all the same
            self._leave(order, CCHIA, ticket)
            self._end(order)
            self._cchia_parts.release()
            return BUSY
        thread.join(max(0.0, began + self._cchia_wait_s - time.monotonic()))
        return details[0] if details else UNANSWERED

    def _is_revoked(self, order: Order) -> bool:
        with self._marks:
            return order.session_id in self._revoked

    def _forget_marks(self) -> None:
        """Under ``_marks``: drop each mark that no order can need any more. See the module."""
        now = self._clock()
        for session_id in [s for s, until in self._revoked.items() if not now < until]:
            if session_id not in self._making:
                del self._revoked[session_id]

    def _revoke(self, order: Order) -> GrantOutcome:
        with self._marks:  # first: from here on a grant of the session undoes what it makes
            self._forget_marks()
            marked = order.session_id in self._revoked or len(self._revoked) < self._max_marks
            if marked:
                self._revoked[order.session_id] = self._clock() + MAX_ORDER_TTL_S
        outcome = _outcome(lambda: self._delete_all(order))
        if outcome.ok and not marked:
            logger.error("%s: a revoke was not marked: too many are remembered", order.session_id)
            return GrantOutcome(False, BUSY)
        return outcome

    def _delete_all(self, order: Order) -> GrantOutcome:
        """Delete the session's bindings, then its Roles; one already gone is deleted."""
        namespace = order.target.namespace
        for binding in self._session_bindings(order):
            self._delete(f"{bindings_path(namespace)}/{binding.name}", binding.uid)
        for role in self._session_roles(order):
            self._delete(f"{roles_path(namespace)}/{role.name}", role.uid)
        return GrantOutcome(True, "revoked")

    def _delete(self, path: str, uid: str) -> None:
        try:
            self._client.delete(path, uid=uid)
        except (NotFound, Conflict):  # two orders of the session may delete or make it at once
            if self._uid_at(path) == uid:
                raise

    def _uid_at(self, path: str) -> object:
        """The uid of the object there now, or None if there is none."""
        try:
            metadata = self._client.get(path).get("metadata")
        except NotFound:
            return None
        if type(metadata) is not dict:
            raise _Malformed
        return metadata.get("uid")

    def _expiry_refusal(self, expires_at: int | None) -> str | None:
        if expires_at is None:
            return "no_expiry"
        now = self._clock()
        if not expires_at > now:
            return "expiry_past"
        if expires_at > now + MAX_LIFETIME.total_seconds():
            return "expiry_too_long"
        return None

    def _grant_mode(self, order: Order, mode: str, expires_at: int) -> GrantOutcome:
        """Create the session's Role of ``mode`` (observe or cchia), then its binding."""
        namespace = order.target.namespace
        try:
            self._create_role(order, mode, expires_at)
        except Conflict:
            # A retried grant (W5): the Role is the session's exactly, or nothing is bound.
            if not self._same(roles_path(namespace), self._role(order, mode, expires_at)):
                return GrantOutcome(False, ROLE_MISMATCH)
        try:
            self._create(order, mode, expires_at)
        except Conflict:
            expected = self._binding(order, mode, expires_at)
            same = self._same(bindings_path(namespace), expected)
            return GrantOutcome(same, ALREADY_GRANTED if same else BINDING_MISMATCH)
        return GrantOutcome(True, "granted")

    def _grant_contain(self, order: Order, expires_at: int) -> GrantOutcome:
        """The contain Role of the scope the granter resolves itself, then its binding."""
        namespace = order.target.namespace
        if self._other_contain(order):
            return GrantOutcome(False, CONTAIN_IN_NAMESPACE)
        scope = resolve_scope(self._client, namespace, order.target.name, order.target.uid)
        choice = decide_form(self._client, namespace, scope)
        held = choice.hash if choice.form == WIDE else None
        role = self._contain_role(order, scope, expires_at, held)
        try:
            self._client.create(roles_path(namespace), role)
        except Conflict:
            # A retried grant: the Role it would make but for the hash, whose form it answers, and
            # for what the HPA was at the first one: it may be pinned by now.
            found = self._client.get(f"{roles_path(namespace)}/{role['metadata']['name']}")
            try:
                existing = granted_hash(found)
                granted_scope(found)  # its prior has the shape of one
            except ValueError:
                return GrantOutcome(False, ROLE_MISMATCH)
            if not _matches(found, role, ignore=(TEMPLATE_HASH_ANNOTATION, HPA_PRIOR_ANNOTATION)):
                return GrantOutcome(False, ROLE_MISMATCH)
            choice = _allowed(existing, choice)
        detail = "granted"
        try:
            self._create(order, CONTAIN, expires_at)
        except Conflict:
            detail = self._existing_contain(order)
        if detail == BINDING_MISMATCH:
            return GrantOutcome(False, detail)
        return GrantOutcome(True, detail, scope.answer(order.session_id), choice.answer())

    def _other_contain(self, order: Order) -> bool:
        """Whether a contain Role of another session is in the order's namespace, or may be: a
        list that does not fit in ``ROLE_LIST_LIMIT`` items, or says more are left, cannot say
        there is none, and refuses the grant as one found does."""
        found = self._client.get(
            roles_path(order.target.namespace),
            {"labelSelector": f"{MODE_LABEL}={CONTAIN}", "limit": str(ROLE_LIST_LIMIT)},
        )
        items = found.get("items")
        metadata = found.get("metadata", {})
        if type(items) is not list or type(metadata) is not dict:
            raise _Malformed
        if (
            metadata.get("continue")
            or metadata.get("remainingItemCount")
            or len(items) > ROLE_LIST_LIMIT
        ):
            return True
        for item in items:
            metadata = item.get("metadata") if type(item) is dict else None
            labels = metadata.get("labels") if type(metadata) is dict else None
            if type(labels) is not dict:
                raise _Malformed
            if labels.get(SESSION_LABEL) != order.session_id:
                return True
        return False

    def _check_isolation(self, order: Order) -> GrantOutcome:
        """The form the session's contain Role allows now. See the module. Writes nothing."""
        namespace = order.target.namespace
        try:
            found = self._client.get(
                f"{roles_path(namespace)}/{role_name(order.session_id, CONTAIN)}"
            )
            granted = granted_scope(found)
            held = granted_hash(found)
        except NotFound:
            return GrantOutcome(False, NO_CONTAIN_ROLE)
        except ValueError:
            return GrantOutcome(False, SCOPE_CHANGED)
        if granted.pod != Owner(order.target.name, order.target.uid):
            return GrantOutcome(False, SCOPE_CHANGED)
        if held is None:
            choice = IsolationChoice.narrow(GRANTED_NARROW)  # narrow never turns wide
        else:
            choice = _allowed(held, decide_form(self._client, namespace, granted))
        return GrantOutcome(True, CHECKED, None, choice.answer())

    def _check_containment(self, order: Order) -> GrantOutcome:
        """The session's containment read again, in the order's form. See the module. Writes
        nothing."""
        namespace, isolation = order.target.namespace, order.isolation
        if isolation is None:  # the order's own shape refuses it
            raise _Malformed
        path = f"{roles_path(namespace)}/{role_name(order.session_id, CONTAIN)}"
        try:
            granted = granted_scope(self._client.get(path))
        except NotFound:
            return GrantOutcome(False, NO_CONTAIN_ROLE)
        except ValueError:
            return GrantOutcome(False, SCOPE_CHANGED)
        if granted.pod != Owner(order.target.name, order.target.uid):
            return GrantOutcome(False, SCOPE_CHANGED)
        try:
            reading = read_containment(
                self._client, namespace, order.session_id, granted, isolation
            )
        except (ValueError, TypeError, AttributeError):  # an answer of another shape
            raise _Malformed from None
        return GrantOutcome(True, READ, containment=reading.answer())

    def _cchia_token(self, order: Order) -> GrantOutcome:
        """One token of ``bladerunner-cchia``, sealed for ``order``. See the module."""
        if not self._cchia_bound(order):
            return GrantOutcome(False, NO_CCHIA_BINDING)
        asked_at = self._clock()
        answer = self._client.create(
            TOKEN_PATH,
            {
                "apiVersion": "authentication.k8s.io/v1",
                "kind": "TokenRequest",
                "spec": {"expirationSeconds": TOKEN_SECONDS},
            },
        )
        status = answer.get("status")
        if type(status) is not dict:
            raise _Malformed
        expires_at = parse_stamp(status.get("expirationTimestamp"))
        if expires_at is None:
            raise _Malformed
        if not asked_at < expires_at <= asked_at + TOKEN_SECONDS + TOKEN_MARGIN_S:
            return GrantOutcome(False, TOKEN_EXPIRY)
        try:
            token = CchiaToken(status.get("token"), expires_at)  # type: ignore[arg-type]
        except ValueError:
            raise _Malformed from None
        return GrantOutcome(True, ISSUED, sealed=seal_token(self._key, order, token))

    def _cchia_bound(self, order: Order) -> bool:
        """Whether the session's cchia Role and binding are both there, live and as made here: a
        token without them would read nothing, and CCHIA would find nothing."""
        namespace, name = order.target.namespace, binding_name(order.session_id, CCHIA)
        try:
            binding = self._client.get(f"{bindings_path(namespace)}/{name}")
            role = self._client.get(f"{roles_path(namespace)}/{name}")
            listed = read_binding(binding)
        except (NotFound, ValueError):
            return False
        now, expires_at, created_at = self._clock(), listed.expires_at, listed.created_at
        if (
            expires_at is None
            or created_at is None
            or not now < min(expires_at, created_at + MAX_LIFETIME.total_seconds())
        ):
            return False  # the reaper's two rules: what is due is not live
        return (
            _matches(binding, self._binding(order, CCHIA, expires_at))
            and _matches(role, self._role(order, CCHIA, expires_at))
            and not any("deletionTimestamp" in found["metadata"] for found in (binding, role))
        )

    def _regrant(self, order: Order, expires_at: int, extended: list[str]) -> GrantOutcome:
        """Each observe and contain Role and binding of the session made fresh in its own shape;
        the modes made so go into ``extended``. See the module."""
        collection = bindings_path(order.target.namespace)
        roles = roles_path(order.target.namespace)
        # Observe's first: the API lists by name, and a failure ends the order where it happens.
        bindings = sorted(self._session_bindings(order), key=lambda b: mode_of(b.role) != OBSERVE)
        modes = {mode_of(binding.role) for binding in bindings} - {None, CCHIA}
        if not modes:
            # No Role without a binding to use it, nor CCHIA's rights without the session's own.
            return GrantOutcome(False, NOTHING_TO_REGRANT)
        scope: ContainScope | None = None
        held: str | None = None
        refusal: str | None = None
        if CONTAIN in modes:
            try:
                scope, held = self._granted_scope(order)
            except ScopeRefused as exc:
                refusal = exc.reason  # contain is left to expire; observe is still regranted
                modes.discard(CONTAIN)
        elif order.promoted is True:
            # Asked for contain, but its binding is gone: never an ok without the scope.
            refusal = SCOPE_CHANGED
        listed = sorted(self._session_roles(order), key=lambda r: role_mode(r.name) != OBSERVE)
        for role in listed:
            mode = role_mode(role.name)
            if mode is None or mode not in modes:
                continue  # a Role is made fresh only for the binding of its mode
            self._client.delete(f"{roles}/{role.name}", uid=role.uid)
            if mode == CONTAIN and scope is not None:
                self._client.create(roles, self._contain_role(order, scope, expires_at, held))
            else:
                self._create_role(order, mode, expires_at)
        for binding in bindings:
            mode = mode_of(binding.role)
            if mode is None or mode not in modes:
                continue
            self._client.delete(f"{collection}/{binding.name}", uid=binding.uid)
            self._create(order, mode, expires_at)
            extended.append(mode)
        if refusal is not None:
            return GrantOutcome(False, refusal)
        if not extended:
            return GrantOutcome(False, NOTHING_TO_REGRANT)
        answer = None if scope is None else scope.answer(order.session_id)
        return GrantOutcome(True, "regranted", answer)

    def _regrant_cchia(self, order: Order, expires_at: int) -> GrantOutcome:
        """CCHIA's Role and binding made fresh, if its binding is there."""
        namespace = order.target.namespace
        bindings = [b for b in self._session_bindings(order) if mode_of(b.role) == CCHIA]
        if not bindings:
            return GrantOutcome(False, NO_CCHIA_BINDING)
        for role in self._session_roles(order):
            if role_mode(role.name) == CCHIA:
                self._client.delete(f"{roles_path(namespace)}/{role.name}", uid=role.uid)
                self._create_role(order, CCHIA, expires_at)
        for binding in bindings:
            self._client.delete(f"{bindings_path(namespace)}/{binding.name}", uid=binding.uid)
            self._create(order, CCHIA, expires_at)
        return GrantOutcome(True, "regranted")

    def _granted_scope(self, order: Order) -> tuple[ContainScope, str | None]:
        """The scope the contain Role was granted on, and the hash it holds, if the order is
        promoted, names that Role's target pod and the granter's own reads still find the same
        owners; ``ScopeRefused`` otherwise (``not_promoted``, ``scope_changed``): a regrant never
        widens or moves it, and keeps the form."""
        if order.promoted is not True:
            raise ScopeRefused(NOT_PROMOTED)
        namespace = order.target.namespace
        try:
            found = self._client.get(
                f"{roles_path(namespace)}/{role_name(order.session_id, CONTAIN)}"
            )
            granted = granted_scope(found)
            held = granted_hash(found)
        except (NotFound, ValueError):  # the contain Role is gone, or not in its shape
            raise ScopeRefused(SCOPE_CHANGED) from None
        if held is not None and granted.deployment is None:
            raise ScopeRefused(SCOPE_CHANGED)
        if granted.pod != Owner(order.target.name, order.target.uid):
            raise ScopeRefused(SCOPE_CHANGED)
        try:
            now = resolve_scope(self._client, namespace, granted.pod.name, granted.pod.uid)
        except NotFound:  # the pod or an owner it names is gone
            raise ScopeRefused(SCOPE_CHANGED) from None
        except ScopeRefused as exc:
            if exc.reason == "malformed_answer":
                raise
            raise ScopeRefused(SCOPE_CHANGED) from None
        if now != granted:
            raise ScopeRefused(SCOPE_CHANGED)
        return replace(granted, gitops=now.gitops), held

    def _contain_role(
        self,
        order: Order,
        scope: ContainScope,
        expires_at: int,
        template_hash: str | None = None,
    ) -> dict[str, Any]:
        return contain_role(
            session_id=order.session_id,
            namespace=order.target.namespace,
            scope=scope,
            expires_at=expires_at,
            template_hash=template_hash,
        )

    def _same(self, collection: str, expected: dict[str, Any]) -> bool:
        """Whether the object of ``expected``'s name in ``collection`` is ``expected``: its labels,
        annotations, rules, roleRef and subjects, every one (a retried grant_observe, W5)."""
        found = self._client.get(f"{collection}/{expected['metadata']['name']}")
        return _matches(found, expected)

    def _existing_contain(self, order: Order) -> str:
        """``already_granted`` if the session's contain binding is the one this order would
        make (but for its expiry), else ``binding_mismatch``. Nothing is changed."""
        name = binding_name(order.session_id, CONTAIN)
        found = self._client.get(f"{bindings_path(order.target.namespace)}/{name}")
        expected = session_binding(
            session_id=order.session_id,
            mode=CONTAIN,
            namespace=order.target.namespace,
            target_pod=order.target.name,
            expires_at=1,
        )
        metadata = found.get("metadata")
        if type(metadata) is not dict:
            return BINDING_MISMATCH
        labels, annotations = metadata.get("labels"), metadata.get("annotations")
        want = expected["metadata"]
        same = (
            found.get("roleRef") == expected["roleRef"]
            and found.get("subjects") == expected["subjects"]
            and type(labels) is dict
            and labels.get(SESSION_LABEL) == want["labels"][SESSION_LABEL]
            and labels.get(MODE_LABEL) == want["labels"][MODE_LABEL]
            and type(annotations) is dict
            and annotations.get(TARGET_POD_ANNOTATION) == want["annotations"][TARGET_POD_ANNOTATION]
        )
        return ALREADY_GRANTED if same else BINDING_MISMATCH

    def _role(self, order: Order, mode: str, expires_at: int) -> dict[str, Any]:
        """The session's Role of ``mode``, observe or cchia (contain's: ``_contain_role``)."""
        return (cchia_role if mode == CCHIA else session_role)(
            session_id=order.session_id,
            namespace=order.target.namespace,
            target_pod=order.target.name,
            expires_at=expires_at,
        )

    def _create_role(self, order: Order, mode: str, expires_at: int) -> None:
        role = self._role(order, mode, expires_at)
        self._client.create(roles_path(order.target.namespace), role)

    def _session_roles(self, order: Order) -> list[ListedBinding]:
        """The session's Roles: labelled with its session and named as one of its Roles."""
        found = self._client.get(
            roles_path(order.target.namespace),
            {"labelSelector": f"{SESSION_LABEL}={order.session_id}"},
        )
        items = found.get("items")
        if type(items) is not list:
            raise _Malformed
        try:
            listed = [read_role(item) for item in items]
        except ValueError:
            raise _Malformed from None
        return [role for role in listed if is_session_role(role.name)]

    def _binding(self, order: Order, mode: str, expires_at: int) -> dict[str, Any]:
        return session_binding(
            session_id=order.session_id,
            mode=mode,
            namespace=order.target.namespace,
            target_pod=order.target.name,
            expires_at=expires_at,
        )

    def _create(self, order: Order, mode: str, expires_at: int) -> None:
        body = self._binding(order, mode, expires_at)
        self._client.create(bindings_path(order.target.namespace), body)

    def _session_bindings(self, order: Order) -> list[ListedBinding]:
        """The bindings labelled with the order's session that refer to a session role."""
        found = self._client.get(
            bindings_path(order.target.namespace),
            {"labelSelector": f"{SESSION_LABEL}={order.session_id}"},
        )
        items = found.get("items")
        if type(items) is not list:
            raise _Malformed
        try:
            bindings = [read_binding(item) for item in items]
        except ValueError:
            raise _Malformed from None
        session = []
        for binding in bindings:
            if not is_session_ref(binding.role):
                logger.warning(
                    "%s: binding %s is not a session binding", order.session_id, binding.name
                )
                continue
            session.append(binding)
        return session


def _outcome(carry: Callable[[], GrantOutcome]) -> GrantOutcome:
    """What ``carry`` answers, or the code of what the API or a scope refused."""
    try:
        return carry()
    except _Malformed:
        return GrantOutcome(False, "malformed_answer")
    except ScopeRefused as exc:
        return GrantOutcome(False, exc.reason)
    except ApiError as exc:
        return GrantOutcome(False, f"api_error_{exc.status}")
    except KubeError:
        return GrantOutcome(False, "api_unreachable")


def _matches(found: object, expected: dict[str, Any], *, ignore: tuple[str, ...] = ()) -> bool:
    """Whether ``found`` is ``expected``: its labels, annotations (but ``ignore``), rules,
    roleRef and subjects, every one."""
    metadata = found.get("metadata") if type(found) is dict else None
    if type(found) is not dict or type(metadata) is not dict:
        return False
    want = expected["metadata"]
    annotations = metadata.get("annotations")
    wanted = want.get("annotations")
    if type(annotations) is dict and type(wanted) is dict:
        annotations = {k: v for k, v in annotations.items() if k not in ignore}
        wanted = {k: v for k, v in wanted.items() if k not in ignore}
    return (
        metadata.get("labels") == want.get("labels")
        and annotations == wanted
        and all(found.get(key) == expected.get(key) for key in ("rules", "roleRef", "subjects"))
    )


def _allowed(held: str | None, choice: IsolationChoice) -> IsolationChoice:
    """The form a contain Role that holds ``held`` allows, given the reads' ``choice``: wide only
    if both are wide with the same hash; a narrow choice keeps its own reason."""
    if choice.form != WIDE:
        return choice
    if held is None:
        return IsolationChoice.narrow(GRANTED_NARROW)
    if held != choice.hash:
        return IsolationChoice.narrow(HASH_CHANGED)
    return choice


def make_server(
    granter: Granter,
    address: tuple[str, int],
    *,
    read_deadline_s: float = READ_DEADLINE_S,
    max_handlers: int = MAX_HANDLERS,
    reserved_handlers: int = RESERVED_HANDLERS,
) -> OrderServer:
    """The HTTP receiver of ``granter`` on ``address``: ``POST /v1/orders``. Not started.

    Its reserved handlers answer only ``revoke`` (``k8s.receiver``)."""
    return make_order_server(
        granter,
        address,
        read_deadline_s=read_deadline_s,
        max_handlers=max_handlers,
        reserved_handlers=reserved_handlers,
        reserved_action=REVOKE,
    )
