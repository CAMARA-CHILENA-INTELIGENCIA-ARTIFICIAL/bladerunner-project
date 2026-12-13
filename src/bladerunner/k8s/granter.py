# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The granter: the receiving end of the engine's ``K_grant`` orders (ADR-014, D5; diseño §4).

It runs in its own Deployment (``bladerunner-granter``) with its own ServiceAccount, which may
``create``, ``delete``, ``get``, ``list`` and ``watch`` rolebindings in the huntable namespaces,
``create``, ``delete``, ``get``, ``list``, ``escalate`` and ``bind`` roles there (the session's
observe Role, E5, whose shape the ``bladerunner-session-role`` admission policy pins), and
``bind`` the cluster role ``bladerunner-session-contain``; never ``update`` or ``patch``
(``deploy/k8s/bladerunner-system``). It holds ``K_grant`` and acts on nothing but an order signed
with it. ``Granter.perform`` checks, for every envelope:

1. the MAC, the shape, the kind (``grant``), the action (``GRANT_ACTIONS``), the expiry and the
   single use of the nonce (``policy.capability.OrderVerifier``);
2. that the order's namespace is one of the huntable namespaces it was configured with;
3. that the target is a Pod: a session binding names its target pod (D11).

What it executes (C16 and C17; the binding's shape is ``k8s.session_rbac``):

* ``grant_observe`` and ``grant_contain``: create the session's binding of that mode in the
  order's namespace (for ``grant_observe``, first the session's Role, whose rules name the
  order's target pod only), annotated with the order's target pod and with the order's ``expires_at``,
  which must be in the future and at most ``MAX_LIFETIME`` (8 h) ahead. ``grant_contain`` is
  idempotent for its session, since the engine asks for it before every action: if the binding
  exists (409) and its role, subject, session and mode labels and target-pod annotation are the
  order's, it answers ``already_granted`` and leaves it as it is (its ``expires-at`` is extended
  only by ``regrant``); any other shape is refused (``binding_mismatch``);
* ``regrant`` (a signed TTL extension): for each Role and then each binding of the session,
  delete it with its uid as a precondition and create it again with the order's ``expires_at``.
  The observe Role is made fresh only while the observe binding that uses it is there; with no
  session binding at all nothing is touched (``nothing_to_regrant``). Never a patch: the
  granter holds no ``update`` or ``patch``;
* ``revoke``: lists the rolebindings of the namespace with the session's label and deletes each
  one whose ``roleRef`` is a session role, then the session's Roles, each with its uid as a
  precondition.

The reaper (``k8s.reaper``) runs in the same process and deletes what is due even if no
``revoke`` ever arrives.

``make_server`` is the receiver (``k8s.receiver``): plain HTTP from the standard library,
``POST /v1/orders``, inside the cluster behind a ``NetworkPolicy`` that admits the controller pod
only, each request bounded in time and the handlers in number. The MAC gives the integrity. An outcome is a fixed code, never free text.
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final, Protocol

from bladerunner.k8s.client import ApiError, Conflict, KubeError
from bladerunner.k8s.reaper import MAX_LIFETIME
from bladerunner.k8s.receiver import (
    MAX_HANDLERS,
    READ_DEADLINE_S,
    OrderServer,
    make_order_server,
)
from bladerunner.k8s.session_rbac import (
    CONTAIN,
    MODE_LABEL,
    OBSERVE,
    SESSION_LABEL,
    TARGET_POD_ANNOTATION,
    ListedBinding,
    binding_name,
    bindings_path,
    is_session_ref,
    is_session_role,
    mode_of,
    read_binding,
    read_role,
    roles_path,
    session_binding,
    session_role,
)
from bladerunner.policy.capability import (
    KIND_GRANT,
    Order,
    OrderKey,
    OrderRefused,
    OrderVerifier,
)

logger = logging.getLogger(__name__)

GRANT_OBSERVE: Final = "grant_observe"
GRANT_CONTAIN: Final = "grant_contain"
REVOKE: Final = "revoke"
REGRANT: Final = "regrant"
GRANT_ACTIONS: Final = frozenset({GRANT_OBSERVE, GRANT_CONTAIN, REVOKE, REGRANT})
GRANT_MODES: Final = {GRANT_OBSERVE: OBSERVE, GRANT_CONTAIN: CONTAIN}
NOTHING_TO_REGRANT: Final = "nothing_to_regrant"
ALREADY_GRANTED: Final = "already_granted"
BINDING_MISMATCH: Final = "binding_mismatch"
ROLE_MISMATCH: Final = "role_mismatch"

_DETAIL: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_LABEL: Final = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")


@dataclass(frozen=True)
class GrantOutcome:
    """What the granter answers: ``detail`` is an identifier code, never free text."""

    ok: bool
    detail: str

    def __post_init__(self) -> None:
        if type(self.detail) is not str or not _DETAIL.fullmatch(self.detail):
            raise ValueError("detail must be an identifier code")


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
    ) -> None:
        if type(namespaces) is not frozenset or not namespaces:
            raise ValueError("namespaces must be a non-empty frozenset")
        if any(type(n) is not str or not _LABEL.fullmatch(n) for n in namespaces):
            raise ValueError("namespaces must be DNS labels")
        self._client = client
        self._namespaces = namespaces
        self._clock = clock
        self._verifier = OrderVerifier(key, kind=KIND_GRANT, actions=GRANT_ACTIONS, clock=clock)

    def perform(self, envelope: bytes) -> GrantOutcome:
        """Verify ``envelope`` and carry out its order. Never raises for what it is sent."""
        try:
            order = self._verifier.verify(envelope)
        except OrderRefused as exc:
            return GrantOutcome(False, exc.reason)
        if order.target.namespace not in self._namespaces:
            return GrantOutcome(False, "namespace_not_huntable")
        if order.target.kind != "Pod":
            return GrantOutcome(False, "unsupported_target")
        expires_at = 0
        if order.action != REVOKE:
            refusal = self._expiry_refusal(order.expires_at)
            if refusal is not None:
                return GrantOutcome(False, refusal)
            expires_at = order.expires_at or 0
        try:
            detail = self._carry_out(order, expires_at)
        except _Malformed:
            return GrantOutcome(False, "malformed_answer")
        except ApiError as exc:
            return GrantOutcome(False, f"api_error_{exc.status}")
        except KubeError:
            return GrantOutcome(False, "api_unreachable")
        return GrantOutcome(
            detail not in (NOTHING_TO_REGRANT, BINDING_MISMATCH, ROLE_MISMATCH), detail
        )

    def _expiry_refusal(self, expires_at: int | None) -> str | None:
        if expires_at is None:
            return "no_expiry"
        now = self._clock()
        if not expires_at > now:
            return "expiry_past"
        if expires_at > now + MAX_LIFETIME.total_seconds():
            return "expiry_too_long"
        return None

    def _carry_out(self, order: Order, expires_at: int) -> str:
        collection = bindings_path(order.target.namespace)
        roles = roles_path(order.target.namespace)
        if order.action == REVOKE:
            for binding in self._session_bindings(order):
                self._client.delete(f"{collection}/{binding.name}", uid=binding.uid)
            for role in self._session_roles(order):
                self._client.delete(f"{roles}/{role.name}", uid=role.uid)
            return "revoked"
        if order.action == REGRANT:
            bindings = self._session_bindings(order)
            if not any(mode_of(binding.role) is not None for binding in bindings):
                return NOTHING_TO_REGRANT  # no Role is made fresh without a binding to use it
            if any(mode_of(binding.role) == OBSERVE for binding in bindings):
                # The observe Role is made fresh only for the observe binding that uses it.
                for role in self._session_roles(order):
                    self._client.delete(f"{roles}/{role.name}", uid=role.uid)
                    self._create_role(order, expires_at)
            regranted = False
            for binding in bindings:
                mode = mode_of(binding.role)
                if mode is None:
                    continue
                self._client.delete(f"{collection}/{binding.name}", uid=binding.uid)
                self._create(order, mode, expires_at)
                regranted = True
            return "regranted" if regranted else NOTHING_TO_REGRANT
        mode = GRANT_MODES[order.action]
        if mode == OBSERVE:
            try:
                self._create_role(order, expires_at)
            except Conflict:
                # A retried grant (W5): the Role is the session's exactly, or nothing is bound.
                if not self._same(
                    roles_path(order.target.namespace), self._role(order, expires_at)
                ):
                    return ROLE_MISMATCH
        try:
            self._create(order, mode, expires_at)
        except Conflict:
            if mode == CONTAIN:
                return self._existing_contain(order)
            expected = self._binding(order, mode, expires_at)
            same = self._same(bindings_path(order.target.namespace), expected)
            return ALREADY_GRANTED if same else BINDING_MISMATCH
        return "granted"

    def _same(self, collection: str, expected: dict[str, Any]) -> bool:
        """Whether the object of ``expected``'s name in ``collection`` is ``expected``: its labels,
        annotations, rules, roleRef and subjects, every one (a retried grant_observe, W5)."""
        found = self._client.get(f"{collection}/{expected['metadata']['name']}")
        metadata = found.get("metadata")
        if type(metadata) is not dict:
            return False
        want = expected["metadata"]
        return (
            metadata.get("labels") == want.get("labels")
            and metadata.get("annotations") == want.get("annotations")
            and all(found.get(key) == expected.get(key) for key in ("rules", "roleRef", "subjects"))
        )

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

    def _role(self, order: Order, expires_at: int) -> dict[str, Any]:
        return session_role(
            session_id=order.session_id,
            namespace=order.target.namespace,
            target_pod=order.target.name,
            expires_at=expires_at,
        )

    def _create_role(self, order: Order, expires_at: int) -> None:
        self._client.create(roles_path(order.target.namespace), self._role(order, expires_at))

    def _session_roles(self, order: Order) -> list[ListedBinding]:
        """The session's observe Roles: labelled with its session and named as one."""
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


def make_server(
    granter: Granter,
    address: tuple[str, int],
    *,
    read_deadline_s: float = READ_DEADLINE_S,
    max_handlers: int = MAX_HANDLERS,
) -> OrderServer:
    """The HTTP receiver of ``granter`` on ``address``: ``POST /v1/orders``. Not started."""
    return make_order_server(
        granter, address, read_deadline_s=read_deadline_s, max_handlers=max_handlers
    )
