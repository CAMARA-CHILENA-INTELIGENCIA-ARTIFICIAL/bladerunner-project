# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The form of a session's isolation (ADR-016 items 1 and 2, as amended on 2026-12-18).

The policy ``br-<session>-isolate`` has one of two selectors: ``narrow`` covers the pods labelled
with the session's quarantine label, ``wide`` also every pod whose ``pod-template-hash`` label is
the hash of the target's ReplicaSet, so that a replacement of the target is born isolated. The
granter decides the form with its own reads (``k8s.isolation_form``) and answers it; the engine
records it, asks again right before the action, and puts the form in the order.

``IsolationChoice`` is that answer: ``wide`` with the hash, or ``narrow`` with the reason, a fixed
code. ``settle`` is the engine's rule for the check before the action: the form may turn wide into
narrow, never the reverse, and without an answer it is narrow. This module does no I/O.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from bladerunner.policy.capability import NARROW, WIDE, OrderIsolation

__all__ = ["NARROW", "WIDE", "IsolationChoice", "settle"]

# Why the form is narrow: fixed codes.
NO_DEPLOYMENT: Final = "no_deployment"  # no Deployment owns the target through its ReplicaSet
REPLICAS_NOT_ONE: Final = "replicas_not_one"
ROLLOUT_IN_PROGRESS: Final = "rollout_in_progress"
OTHER_REPLICASET_ACTIVE: Final = "other_replicaset_active"
NO_TEMPLATE_HASH: Final = "no_template_hash"  # the ReplicaSet has no usable hash label
# The ReplicaSet's hash label is not the hash its (immutable) selector holds.
TEMPLATE_HASH_MISMATCH: Final = "template_hash_mismatch"
HASH_SHARED: Final = "hash_shared"  # a pod of another owner has the same hash
TWO_LIVE_PODS: Final = "two_live_pods"  # the ReplicaSet has two live pods
LIST_TOO_LONG: Final = "list_too_long"
READ_FAILED: Final = "read_failed"
MALFORMED: Final = "malformed_answer"
OWNER_CHANGED: Final = "owner_changed"  # an owner was recreated since the scope was resolved
GRANTED_NARROW: Final = "granted_narrow"  # the contain Role holds no hash: it never widens
HASH_CHANGED: Final = "hash_changed"  # the check found another hash than the Role's
NO_ANSWER: Final = "no_answer"  # the check before the action got no usable answer
ISOLATION_UNKNOWN: Final = "isolation_unknown"  # the grant answered no form
NO_GRANTER: Final = "no_granter"  # an engine with no grant sender: nothing decided a form
# The granter refuses a contain grant, and the engine a promotion, while another session holds a
# contain grant in the namespace (ADR-016 item 3).
CONTAIN_IN_NAMESPACE: Final = "contain_grant_in_namespace"

_CODE: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_HASH: Final = re.compile(r"^[a-z0-9]{1,63}$")  # as ``policy.capability`` reads a hash
_FIELDS: Final = frozenset({"form", "hash", "reason"})


def is_template_hash(value: object) -> bool:
    """Whether ``value`` has the shape of a ``pod-template-hash`` label value."""
    return type(value) is str and _HASH.fullmatch(value) is not None


@dataclass(frozen=True)
class IsolationChoice:
    """``wide`` with the pod template hash and no reason, or ``narrow`` with no hash and its
    reason, a fixed code."""

    form: str
    hash: str | None
    reason: str | None

    def __post_init__(self) -> None:
        if self.form == WIDE:
            ok = is_template_hash(self.hash) and self.reason is None
        else:
            ok = (
                self.form == NARROW
                and self.hash is None
                and type(self.reason) is str
                and _CODE.fullmatch(self.reason) is not None
            )
        if not ok:
            raise ValueError("malformed isolation choice")

    @classmethod
    def wide(cls, template_hash: str) -> IsolationChoice:
        return cls(WIDE, template_hash, None)

    @classmethod
    def narrow(cls, reason: str) -> IsolationChoice:
        return cls(NARROW, None, reason)

    def answer(self) -> dict[str, object]:
        """As the granter answers it and the engine records it."""
        return {"form": self.form, "hash": self.hash, "reason": self.reason}

    def order(self) -> OrderIsolation:
        """The ``isolation`` an actuator order carries."""
        return OrderIsolation(self.form, self.hash)

    @classmethod
    def read(cls, value: object) -> IsolationChoice:
        """The choice in an answer, exactly its three fields, or ``ValueError``."""
        if not isinstance(value, Mapping) or set(value) != _FIELDS:
            raise ValueError("isolation fields")
        return cls(value["form"], value["hash"], value["reason"])


def settle(granted: IsolationChoice | None, checked: IsolationChoice | None) -> IsolationChoice:
    """The form for the action: the one granted at the promotion, as the check right before the
    action leaves it. Wide only if both are wide with the same hash; narrow otherwise, with the
    check's reason, or ``hash_changed``, ``no_answer``, ``isolation_unknown``."""
    if granted is None:
        return IsolationChoice.narrow(ISOLATION_UNKNOWN)
    if granted.form != WIDE:
        return granted
    if checked is None:
        return IsolationChoice.narrow(NO_ANSWER)
    if checked.form != WIDE:
        return checked
    if checked.hash != granted.hash:
        return IsolationChoice.narrow(HASH_CHANGED)
    return granted
