# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Orders across processes, signed with HMAC-SHA256 (ADR-014, D5).

The policy engine is the only holder of both keys that order anything:

* ``K_act``, shared by the engine and the actuator (``KIND_ACT`` orders);
* ``K_grant``, shared by the engine and the granter (``KIND_GRANT`` orders).

The controller container mounts neither, so the process that parses the suspect agent's data
cannot order anything. An order is the canonical JSON (``hunt.canonical``) of
``{order_id, kind, session_id, decision_id, action, target{kind, namespace, name, uid}, exp,
nonce}``, with ``decision_id`` null in granter orders, and travels as ``{"order": ..., "mac":
<hex>}``. ``exp`` is a whole number of seconds since the epoch, at most ``MAX_ORDER_TTL_S`` (60)
ahead of the receiver's clock. A granter order also carries ``expires_at``: the expiry of the
session binding it grants, in whole seconds since the epoch (C17), or null (``revoke``); an
actuator order has no such field.

Every order carries ``issued_at``: when it was signed, in whole seconds since the epoch, at most
``MAX_ORDER_TTL_S`` before ``exp``. A receiver refuses one issued before it started
(``not_before``, ``issued_before_start``), so an order captured or delayed before a restart, which
empties the table of nonces (and the granter's marks of its revokes), is not carried out after it.
The time is the engine's clock: an engine ahead of the receiver by some seconds leaves that
window open for as long.

An actuator order also carries (ADR-015 item 5, ADR-016 items 2 and 9):

* ``scope``: the name and uid of the target pod, its ReplicaSet, its Deployment and its HPA, each
  owner null if the grant names none. The actuator touches nothing else and compares it with its
  own reads;
* ``isolation``: ``{form, hash}``, the form of the isolation decided for it: ``narrow`` (hash null)
  or ``wide`` with the pod template hash.

Only the signed release of a containment (``release_containment``, ADR-016 item 9) also carries
``release``, and it always does: what the session's evidence says has to be undone.

``scope`` and ``isolation`` are null in a ``cancel``, which touches nothing, and in no other actuator
order. A field that is missing, or that is not one of these, is refused (``malformed``).

The receiver (``OrderVerifier``) checks, in this order and before anything else: the size and
shape of the envelope, the MAC (``hmac.compare_digest``), the shape of the order, that it
executes that kind and that action, the expiry, that it was not issued before the receiver
started, and that the nonce was never seen. Nonces are kept
in memory until their order expires, at most ``max_nonces`` at a time; with the table full a new
order is refused (``busy``): fail closed. Each refusal raises ``OrderRefused`` with a fixed
reason, never with the key or the order's text.

A key is raw bytes, at least ``MIN_KEY_BYTES``, handed over in memory or read from a mounted
Secret file (``OrderKey.from_file``). It is never put in argv or the environment, logged, copied
or pickled.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, NoReturn

from bladerunner.hunt.canonical import CanonicalError, canonical

KIND_ACT: Final = "act"
KIND_GRANT: Final = "grant"
CANCEL_ACTION: Final = "cancel"  # an actuator order that stops a decision and touches nothing
NARROW: Final = "narrow"
WIDE: Final = "wide"
MAX_ORDER_TTL_S: Final = 60
DEFAULT_ORDER_TTL_S: Final = 30
# How long one action may keep making calls in the actuator process (ADR-016 item 11), and how long
# each of its calls to the API may wait. Both here, where the engine's wait is derived from them
# (``policy.remote.ACTION_WAIT_S``): the engine imports nothing of the actuator process.
ACTION_DEADLINE_S: Final = 20.0
ACTUATOR_CLIENT_TIMEOUT_S: Final = 5.0
# The action ``suspend`` runs the pins, the label, the isolation and its verification (the
# ordinary 20 s) and then the stopper's whole wait (``k8s.suspend.STOPPER_WAIT_S``, 15 s, which
# the suspect can force by stopping the stopper): it has a deadline of its own, and its order a
# longer life, in the same relation to the engine's wait as every other action's (Lb8 review I2).
SUSPEND_ACTION: Final = "suspend"
SUSPEND_DEADLINE_S: Final = 35.0
SUSPEND_ORDER_TTL_S: Final = 50
# The release of a containment waits for the container that resumes as long as the suspension does
# for the one that stops: it has the same times.
RELEASE_ACTION: Final = "release_containment"
_LONG_ACTIONS: Final = frozenset({SUSPEND_ACTION, RELEASE_ACTION})
MAX_ENVELOPE_BYTES: Final = 16 * 1024
MIN_KEY_BYTES: Final = 32
MAX_KEY_BYTES: Final = 4096
DEFAULT_MAX_NONCES: Final = 4096

_ORDER_ID: Final = re.compile(r"^or-[0-9a-f]{32}$")
_NONCE: Final = re.compile(r"^[0-9a-f]{32}$")
_SESSION_ID: Final = re.compile(r"^hs-[0-9a-f]{16}$")
_DECISION_ID: Final = re.compile(r"^dc-[0-9]{1,9}$")
_ACTION: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_KIND: Final = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,62}$")
_LABEL: Final = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_NAME: Final = re.compile(
    r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?(\.[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)*$"
)
_UID: Final = re.compile(r"^[0-9a-f-]{1,64}$")
_MAC: Final = re.compile(r"^[0-9a-f]{64}$")
_KINDS: Final = frozenset({KIND_ACT, KIND_GRANT})
_ORDER_FIELDS: Final = frozenset(
    {"order_id", "kind", "session_id", "decision_id", "action", "target", "exp", "nonce"}
    | {"issued_at"}
)
_GRANT_FIELDS: Final = _ORDER_FIELDS | {"expires_at"}
_ACT_FIELDS: Final = _ORDER_FIELDS | {"scope", "isolation"}
# A ``grant_contain`` order, and the ``regrant`` of a session that holds contain, also carry
# ``promoted``: the session was promoted to enforce (ADR-015).
# The granter's reading of a containment is the only grant order that carries the isolation's form:
# the one decided, which the policy is compared with (ADR-016 items 2 and 7).
CHECK_CONTAINMENT: Final = "check_containment"
_PROMOTED_ACTIONS: Final = frozenset({"grant_contain", "regrant"})
_TARGET_FIELDS: Final = frozenset({"kind", "namespace", "name", "uid"})
_SCOPE_FIELDS: Final = frozenset({"pod", "replicaset", "deployment", "hpa", "gitops"})
_OBJECT_FIELDS: Final = frozenset({"name", "uid"})
_ISOLATION_FIELDS: Final = frozenset({"form", "hash"})
_RELEASE_FIELDS: Final = frozenset(
    {"signal", "deployment", "hpa", "uncertain", "gitops", "gitops_uncertain"}
)
_PINS: Final = ("deployment", "hpa")
_PRIOR: Final = re.compile(r"^(deployment|hpa)_prior_[a-z_]{1,48}$")  # ``k8s.pins``
_HASH: Final = re.compile(r"^[a-z0-9]{1,63}$")  # a ``pod-template-hash``


class OrderRefused(PermissionError):
    """The order was refused before anything was done. ``reason`` is a fixed code."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"order refused: {reason}")
        self.reason = reason


class OrderKey:
    """The key of one kind of order. Opaque: it is never shown, copied or pickled."""

    __slots__ = ("_material",)

    def __init__(self, material: bytes) -> None:
        if type(material) is not bytes:
            raise TypeError("a key is bytes")
        if not MIN_KEY_BYTES <= len(material) <= MAX_KEY_BYTES:
            raise ValueError(f"a key has {MIN_KEY_BYTES} to {MAX_KEY_BYTES} bytes")
        self._material = material

    @classmethod
    def from_file(cls, path: Path) -> OrderKey:
        """Read a key from a mounted Secret file; a trailing line break is not part of it."""
        try:
            with open(path, "rb") as file:
                material = file.read(MAX_KEY_BYTES + 3)
        except OSError:
            raise ValueError("cannot read the key file") from None
        return cls(material.rstrip(b"\r\n"))

    def _mac(self, data: bytes) -> str:
        return hmac.new(self._material, data, hashlib.sha256).hexdigest()

    def _derive(self, info: bytes) -> bytes:
        """A key of its own for ``info`` (``policy.cchia_token``). The prefix keeps it apart from
        every MAC of an order, whose canonical JSON starts with a brace."""
        data = b"bladerunner derived key\x00" + info
        return hmac.new(self._material, data, hashlib.sha256).digest()

    def __repr__(self) -> str:
        return "OrderKey(<opaque>)"

    def __copy__(self) -> NoReturn:
        raise TypeError("an OrderKey cannot be copied")

    def __deepcopy__(self, memo: object) -> NoReturn:
        raise TypeError("an OrderKey cannot be copied")

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError("an OrderKey cannot be pickled")


@dataclass(frozen=True)
class OrderTarget:
    """The object an order acts on, pinned by its uid."""

    kind: str
    namespace: str
    name: str
    uid: str

    def __post_init__(self) -> None:
        if not (
            type(self.kind) is str
            and _KIND.fullmatch(self.kind)
            and type(self.namespace) is str
            and _LABEL.fullmatch(self.namespace)
            and type(self.name) is str
            and len(self.name) <= 253
            and _NAME.fullmatch(self.name)
            and type(self.uid) is str
            and _UID.fullmatch(self.uid)
        ):
            raise ValueError("malformed order target")


@dataclass(frozen=True)
class OrderObject:
    """One object of an order's scope: its name and its uid."""

    name: str
    uid: str

    def __post_init__(self) -> None:
        if not (
            type(self.name) is str
            and len(self.name) <= 253
            and _NAME.fullmatch(self.name)
            and type(self.uid) is str
            and _UID.fullmatch(self.uid)
        ):
            raise ValueError("malformed object of a scope")

    def fields(self) -> dict[str, object]:
        return {"name": self.name, "uid": self.uid}


@dataclass(frozen=True)
class OrderScope:
    """The objects an actuator order may touch: the target pod and the owners the contain grant
    names. An owner is present only if its parent is. ``gitops`` are the pinned ones that the grant
    declared, before any action, as managed by Flux: a suspension freezes no other."""

    pod: OrderObject
    replicaset: OrderObject | None = None
    deployment: OrderObject | None = None
    hpa: OrderObject | None = None
    gitops: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        owners = (self.replicaset, self.deployment, self.hpa)
        if type(self.pod) is not OrderObject or any(
            owner is not None and type(owner) is not OrderObject for owner in owners
        ):
            raise ValueError("the parts of a scope are objects")
        if (self.deployment is not None and self.replicaset is None) or (
            self.hpa is not None and self.deployment is None
        ):
            raise ValueError("an owner without its parent")
        there = [pin for pin in _PINS if getattr(self, pin) is not None]
        if type(self.gitops) is not tuple or self.gitops != tuple(
            pin for pin in there if pin in self.gitops
        ):
            raise ValueError("the objects Flux manages are not owners of the scope")

    def fields(self) -> dict[str, object]:
        def part(owner: OrderObject | None) -> dict[str, object] | None:
            return None if owner is None else owner.fields()

        return {
            "pod": self.pod.fields(),
            "replicaset": part(self.replicaset),
            "deployment": part(self.deployment),
            "hpa": part(self.hpa),
            "gitops": list(self.gitops),
        }


def read_scope(value: object) -> OrderScope:
    """The scope in ``value``, exactly its four parts and ``gitops``, or ``ValueError``."""
    if type(value) is not dict or set(value) != _SCOPE_FIELDS:
        raise ValueError("scope fields")
    parts: dict[str, OrderObject | None] = {}
    flux = value["gitops"]
    if type(flux) is not list:
        raise ValueError("the objects Flux manages are not a list")
    for key, part in value.items():
        if key == "gitops":
            continue
        if part is not None and (type(part) is not dict or set(part) != _OBJECT_FIELDS):
            raise ValueError("the fields of an object of the scope")
        parts[key] = None if part is None else OrderObject(**part)
    return OrderScope(**parts, gitops=tuple(flux))  # type: ignore[arg-type]


@dataclass(frozen=True)
class OrderIsolation:
    """The form of the isolation an order carries (ADR-016 items 1 and 2): ``narrow``, or ``wide``
    with the hash of the pod template."""

    form: str
    hash: str | None = None

    def __post_init__(self) -> None:
        if self.form == NARROW:
            ok = self.hash is None
        else:
            ok = self.form == WIDE and type(self.hash) is str and bool(_HASH.fullmatch(self.hash))
        if not ok:
            raise ValueError("malformed isolation")

    def fields(self) -> dict[str, object]:
        return {"form": self.form, "hash": self.hash}


def _read_isolation(value: object) -> OrderIsolation:
    if type(value) is not dict or set(value) != _ISOLATION_FIELDS:
        raise ValueError("isolation fields")
    return OrderIsolation(**value)


@dataclass(frozen=True)
class OrderRelease:
    """What a release has to undo, as the session's evidence has it (``hunt.release``): whether a
    stopper may have signalled, and the note of the value each pin changed (``k8s.pins``), None
    when the evidence has none. ``uncertain`` are the pins, in this order, that may have been
    applied with no answer that says so and no prior value: held, they are not "never pinned".
    ``gitops`` are the pinned objects whose Flux annotation is the session's, and
    ``gitops_uncertain`` those where it may be, for the same lost answer."""

    signal: bool
    deployment: str | None = None
    hpa: str | None = None
    uncertain: tuple[str, ...] = ()
    gitops: tuple[str, ...] = ()
    gitops_uncertain: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        ok = type(self.signal) is bool
        for listed in (self.uncertain, self.gitops, self.gitops_uncertain):
            ok = ok and type(listed) is tuple
            ok = ok and listed == tuple(pin for pin in _PINS if pin in listed)
        for pin, note in (("deployment", self.deployment), ("hpa", self.hpa)):
            if note is not None:
                found = _PRIOR.fullmatch(note) if type(note) is str else None
                ok = ok and found is not None and found.group(1) == pin
        if not ok:
            raise ValueError("malformed release")

    def fields(self) -> dict[str, object]:
        return {
            "signal": self.signal,
            "deployment": self.deployment,
            "hpa": self.hpa,
            "uncertain": list(self.uncertain),
            "gitops": list(self.gitops),
            "gitops_uncertain": list(self.gitops_uncertain),
        }


def _read_release(value: object) -> OrderRelease:
    if type(value) is not dict or set(value) != _RELEASE_FIELDS:
        raise ValueError("release fields")
    lists = {key: value[key] for key in ("uncertain", "gitops", "gitops_uncertain")}
    if any(type(listed) is not list for listed in lists.values()):
        raise ValueError("release fields")
    return OrderRelease(**{**value, **{key: tuple(listed) for key, listed in lists.items()}})


@dataclass(frozen=True)
class Order:
    """One order. Granter orders (``KIND_GRANT``) have no ``decision_id``; actuator orders must.
    Every actuator order but a ``cancel`` carries ``scope``, whose pod is its target, and
    ``isolation``; of the granter's, only a ``check_containment`` carries ``isolation``, the form it
    compares with, and none carries ``scope``.
    Only a granter order may carry ``expires_at``, the expiry of the binding it grants, and only a
    ``grant_contain`` or a ``regrant`` carries ``promoted`` (always True): the engine asks for
    contain, and regrants it, only for a session promoted to ``enforce`` (ADR-015 item 4)."""

    order_id: str
    kind: str
    session_id: str
    decision_id: str | None
    action: str
    target: OrderTarget
    exp: int
    nonce: str
    issued_at: int
    expires_at: int | None = None
    promoted: bool | None = None
    scope: OrderScope | None = None
    isolation: OrderIsolation | None = None
    release: OrderRelease | None = None  # of a ``release_containment``, always and only

    def __post_init__(self) -> None:
        ok = bool(
            type(self.order_id) is str
            and _ORDER_ID.fullmatch(self.order_id)
            and self.kind in _KINDS
            and type(self.session_id) is str
            and _SESSION_ID.fullmatch(self.session_id)
            and type(self.action) is str
            and _ACTION.fullmatch(self.action)
            and type(self.target) is OrderTarget
            and type(self.exp) is int
            and 0 < self.exp < 2**53
            and type(self.nonce) is str
            and _NONCE.fullmatch(self.nonce)
            and type(self.issued_at) is int
            and 0 < self.issued_at < self.exp <= self.issued_at + MAX_ORDER_TTL_S
        )
        if self.kind == KIND_ACT:
            ok = (
                ok
                and type(self.decision_id) is str
                and bool(_DECISION_ID.fullmatch(self.decision_id))
                and self._scope_fits()
            )
        else:
            ok = ok and self.decision_id is None
            ok = ok and self.scope is None
            form = OrderIsolation if self.action == CHECK_CONTAINMENT else type(None)
            ok = ok and type(self.isolation) is form
        releases = self.kind == KIND_ACT and self.action == RELEASE_ACTION
        ok = ok and type(self.release) is (OrderRelease if releases else type(None))
        if self.expires_at is not None:
            ok = ok and (
                self.kind == KIND_GRANT
                and type(self.expires_at) is int
                and 0 < self.expires_at < 2**53
            )
        if self.promoted is not None:
            ok = ok and (
                self.kind == KIND_GRANT
                and self.action in _PROMOTED_ACTIONS
                and self.promoted is True
            )
        if not ok:
            raise ValueError("malformed order")

    def _scope_fits(self) -> bool:
        scope, isolation = self.scope, self.isolation
        if self.action == CANCEL_ACTION:
            return scope is None and isolation is None
        return (
            type(scope) is OrderScope
            and type(isolation) is OrderIsolation
            and self.target.kind == "Pod"
            and scope.pod == OrderObject(self.target.name, self.target.uid)
            # The wide form covers the pods of one Deployment's template (ADR-016 item 1).
            and (isolation.form != WIDE or scope.deployment is not None)
        )

    def fields(self) -> dict[str, object]:
        """The order as plain JSON values: what the MAC covers."""
        target = self.target
        fields: dict[str, object] = {
            "order_id": self.order_id,
            "kind": self.kind,
            "session_id": self.session_id,
            "decision_id": self.decision_id,
            "action": self.action,
            "target": {
                "kind": target.kind,
                "namespace": target.namespace,
                "name": target.name,
                "uid": target.uid,
            },
            "exp": self.exp,
            "nonce": self.nonce,
            "issued_at": self.issued_at,
        }
        if self.kind == KIND_GRANT:
            fields["expires_at"] = self.expires_at
            if self.isolation is not None:
                fields["isolation"] = self.isolation.fields()
        else:
            fields["scope"] = None if self.scope is None else self.scope.fields()
            fields["isolation"] = None if self.isolation is None else self.isolation.fields()
        if self.release is not None:
            fields["release"] = self.release.fields()
        if self.promoted is not None:
            fields["promoted"] = self.promoted
        return fields


def action_deadline_s(action: str) -> float:
    """How long the actuator process may keep making calls for ``action`` (ADR-016 item 11)."""
    return SUSPEND_DEADLINE_S if action in _LONG_ACTIONS else ACTION_DEADLINE_S


def order_ttl_s(action: str) -> int:
    """How long an order for ``action`` lives: longer than the engine waits for its answer."""
    return SUSPEND_ORDER_TTL_S if action in _LONG_ACTIONS else DEFAULT_ORDER_TTL_S


def new_order(
    *,
    kind: str,
    session_id: str,
    decision_id: str | None,
    action: str,
    target: OrderTarget,
    now: float,
    ttl_s: int = DEFAULT_ORDER_TTL_S,
    expires_at: int | None = None,
    promoted: bool | None = None,
    scope: OrderScope | None = None,
    isolation: OrderIsolation | None = None,
    release: OrderRelease | None = None,
) -> Order:
    """A fresh order with a random id and nonce, valid ``ttl_s`` seconds from ``now``, which it
    carries as ``issued_at``. ``expires_at`` is the expiry of the binding a granter
    order grants; ``scope`` and ``isolation`` are those of an actuator order, and ``isolation`` also
    that of a ``check_containment``."""
    if type(ttl_s) is not int or not 0 < ttl_s <= MAX_ORDER_TTL_S:
        raise ValueError(f"ttl_s must be in (0, {MAX_ORDER_TTL_S}]")
    return Order(
        order_id=f"or-{secrets.token_hex(16)}",
        kind=kind,
        session_id=session_id,
        decision_id=decision_id,
        action=action,
        target=target,
        exp=int(now) + ttl_s,
        nonce=secrets.token_hex(16),
        issued_at=int(now),
        expires_at=expires_at,
        promoted=promoted,
        scope=scope,
        isolation=isolation,
        release=release,
    )


def sign_order(key: OrderKey, order: Order) -> bytes:
    """The envelope of ``order``: its fields and their MAC under ``key``.

    Only the policy engine signs: ``tests/test_policy_static.py`` reports any other reference.
    """
    fields = order.fields()
    return json.dumps({"order": fields, "mac": key._mac(canonical(fields))}).encode()


def _parse(fields: Mapping[str, object]) -> Order:
    grant = fields.get("kind") == KIND_GRANT
    allowed: tuple[frozenset[str], ...] = (_ACT_FIELDS, _ACT_FIELDS | {"release"})
    if grant:
        allowed = (_GRANT_FIELDS, _GRANT_FIELDS | {"promoted"}, _GRANT_FIELDS | {"isolation"})
    if frozenset(fields) not in allowed:
        raise ValueError("order fields")
    target = fields["target"]
    if type(target) is not dict or set(target) != _TARGET_FIELDS:
        raise ValueError("target fields")
    scope, isolation = fields.get("scope"), fields.get("isolation")
    return Order(
        order_id=fields["order_id"],  # type: ignore[arg-type]
        kind=fields["kind"],  # type: ignore[arg-type]
        session_id=fields["session_id"],  # type: ignore[arg-type]
        decision_id=fields["decision_id"],  # type: ignore[arg-type]
        action=fields["action"],  # type: ignore[arg-type]
        target=OrderTarget(**target),
        exp=fields["exp"],  # type: ignore[arg-type]
        nonce=fields["nonce"],  # type: ignore[arg-type]
        issued_at=fields["issued_at"],  # type: ignore[arg-type]
        expires_at=fields.get("expires_at"),  # type: ignore[arg-type]
        promoted=fields.get("promoted"),  # type: ignore[arg-type]
        scope=None if scope is None else read_scope(scope),
        isolation=None if isolation is None else _read_isolation(isolation),
        release=_read_release(fields["release"]) if "release" in fields else None,
    )


class OrderVerifier:
    """The receiver's check of each order: one verifier per receiver, used from any thread.

    ``not_before`` is when the receiver started, on ``clock``: an order issued before it is
    refused. An order's time is in whole seconds, rounded down, so one issued within the second
    the receiver started in may be refused too."""

    def __init__(
        self,
        key: OrderKey,
        *,
        kind: str,
        actions: frozenset[str],
        clock: Callable[[], float] = time.time,
        max_nonces: int = DEFAULT_MAX_NONCES,
        not_before: float | None = None,
    ) -> None:
        if type(key) is not OrderKey:
            raise TypeError("key must be an OrderKey")
        if kind not in _KINDS:
            raise ValueError("unknown kind of order")
        if type(actions) is not frozenset or not all(
            type(a) is str and _ACTION.fullmatch(a) for a in actions
        ):
            raise ValueError("actions must be a frozenset of action names")
        if type(max_nonces) is not int or max_nonces <= 0:
            raise ValueError("max_nonces must be a positive integer")
        self._key = key
        self._kind = kind
        self._actions = actions
        self._clock = clock
        self._max_nonces = max_nonces
        self._not_before = not_before
        self._nonces: dict[str, int] = {}  # nonce -> exp of its order
        self._lock = threading.Lock()

    def verify(self, envelope: bytes) -> Order:
        """The order in ``envelope``, once; ``OrderRefused`` for anything else."""
        if type(envelope) is not bytes or len(envelope) > MAX_ENVELOPE_BYTES:
            raise OrderRefused("malformed")
        try:
            data = json.loads(envelope)
        except (ValueError, RecursionError):  # deep nesting fits under the cap
            raise OrderRefused("malformed") from None
        if type(data) is not dict or set(data) != {"order", "mac"}:
            raise OrderRefused("malformed")
        fields, mac = data["order"], data["mac"]
        if type(fields) is not dict or type(mac) is not str or not _MAC.fullmatch(mac):
            raise OrderRefused("malformed")
        try:
            expected = self._key._mac(canonical(fields))
        except (CanonicalError, RecursionError):
            raise OrderRefused("malformed") from None
        if not hmac.compare_digest(expected, mac):
            raise OrderRefused("bad_mac")
        try:
            order = _parse(fields)
        except (TypeError, ValueError):
            raise OrderRefused("malformed") from None
        if order.kind != self._kind:
            raise OrderRefused("wrong_kind")
        if order.action not in self._actions:
            raise OrderRefused("unknown_action")
        now = self._clock()
        if not now < order.exp:
            raise OrderRefused("expired")
        if order.exp > now + MAX_ORDER_TTL_S:
            raise OrderRefused("too_long")
        started = self._not_before
        if started is not None and order.issued_at < started:
            raise OrderRefused("issued_before_start")
        with self._lock:
            for nonce in [n for n, exp in self._nonces.items() if not now < exp]:
                del self._nonces[nonce]
            if order.nonce in self._nonces:
                raise OrderRefused("replayed")
            if len(self._nonces) >= self._max_nonces:
                raise OrderRefused("busy")
            self._nonces[order.nonce] = order.exp
        return order
