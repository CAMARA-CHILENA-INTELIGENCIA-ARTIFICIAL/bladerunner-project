# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The isolation policy of a session, as the actuator writes it (ADR-016 items 1, 3, 5 and 7).

``br-<session>-isolate`` is a Calico ``NetworkPolicy`` of ``crd.projectcalico.org/v1``, labelled
``bladerunner.io/session=<session>``, with order 10, types Ingress and Egress and one ``Deny``
rule each way with no match. Its selector is the order's form:

* narrow: ``bladerunner.io/quarantine == '<session>'``;
* wide: ``bladerunner.io/quarantine == '<session>' || pod-template-hash == '<hash>'``.

Nothing here reads a client: ``isolation_policy`` builds the object, ``same_policy`` compares a
stored one with it (the CRD stores ``tier: default``, and the order may come back as a float), and
the codes are the ``isolate_network`` action's (``k8s.actuator.IsolateActuator``). The admission
policies ``bladerunner-isolation-shape`` and ``bladerunner-isolation-policy`` check the same shape
and, against the session's contain Role, the selector.
"""

from __future__ import annotations

import re
from typing import Any, Final

from bladerunner.policy.capability import WIDE, OrderIsolation

ISOLATE_NETWORK: Final = "isolate_network"
CALICO_API: Final = "crd.projectcalico.org/v1"
SESSION_LABEL: Final = "bladerunner.io/session"  # as k8s.session_rbac
QUARANTINE_LABEL: Final = "bladerunner.io/quarantine"
TEMPLATE_HASH_LABEL: Final = "pod-template-hash"
POLICY_ORDER: Final = 10
DEFAULT_TIER: Final = "default"
ENDED_PHASES: Final = frozenset({"Failed", "Succeeded"})

# Outcomes of the action.
ISOLATION_APPLIED: Final = "isolation_applied"
ISOLATION_POLICY_DIFFERS: Final = "isolation_policy_differs"  # another policy under the name
TARGET_ENDED: Final = "target_ended"  # also a note, with the wide form
PARTIAL_LABEL_FAILED_ISOLATED: Final = "partial_label_failed_isolated"
PARTIAL_LABEL_FAILED_NOT_ISOLATED: Final = "partial_label_failed_not_isolated"
# Notes of the action: what was applied and what was not checked.
ISOLATION_POLICY_APPLIED: Final = "isolation_policy_applied"
ISOLATION_POLICY_ALREADY_PRESENT: Final = "isolation_policy_already_present"  # none written
QUARANTINE_LABEL_APPLIED: Final = "quarantine_label_applied"
LABEL_NOT_APPLICABLE: Final = "label_not_applicable"
ESTABLISHED_CONNECTIONS_MAY_PERSIST: Final = "established_connections_may_persist"
ISOLATION_NOT_VERIFIED: Final = "isolation_not_verified"

_SESSION_ID: Final = re.compile(r"^hs-[0-9a-f]{16}$")
_HASH: Final = re.compile(r"^[a-z0-9]{1,63}$")


def policy_name(session_id: str) -> str:
    return f"br-{session_id}-isolate"


def policies_path(namespace: str) -> str:
    """The collection of Calico network policies of ``namespace``."""
    return f"/apis/{CALICO_API}/namespaces/{namespace}/networkpolicies"


def selector(session_id: str, isolation: OrderIsolation) -> str:
    """The selector of the order's form (see the module)."""
    narrow = f"{QUARANTINE_LABEL} == '{session_id}'"
    if isolation.form != WIDE:
        return narrow
    if type(isolation.hash) is not str or not _HASH.fullmatch(isolation.hash):
        raise ValueError("the wide form needs a pod-template-hash")
    return f"{narrow} || {TEMPLATE_HASH_LABEL} == '{isolation.hash}'"


def isolation_policy(session_id: str, namespace: str, isolation: OrderIsolation) -> dict[str, Any]:
    """The object the actuator creates for ``session_id`` in the order's form."""
    if type(session_id) is not str or not _SESSION_ID.fullmatch(session_id):
        raise ValueError("session_id must look like hs-<16 hex>")
    return {
        "apiVersion": CALICO_API,
        "kind": "NetworkPolicy",
        "metadata": {
            "name": policy_name(session_id),
            "namespace": namespace,
            "labels": {SESSION_LABEL: session_id},
        },
        "spec": {
            "order": POLICY_ORDER,
            "selector": selector(session_id, isolation),
            "types": ["Ingress", "Egress"],
            "ingress": [{"action": "Deny"}],
            "egress": [{"action": "Deny"}],
        },
    }


def same_policy(found: object, wanted: dict[str, Any]) -> bool:
    """Whether ``found``, as the API returned it, is ``wanted``: the same name and session
    label, and the same spec but for the ``tier: default`` the CRD adds (and an order of the same
    value). Other labels and the server's own metadata are not compared."""
    if type(found) is not dict:
        return False
    metadata, spec = found.get("metadata"), found.get("spec")
    if type(metadata) is not dict or type(spec) is not dict:
        return False
    labels = metadata.get("labels")
    want = wanted["metadata"]
    if metadata.get("name") != want["name"] or type(labels) is not dict:
        return False
    if labels.get(SESSION_LABEL) != want["labels"][SESSION_LABEL]:
        return False
    stored = dict(spec)
    if stored.get("tier") == DEFAULT_TIER:
        del stored["tier"]
    order = stored.get("order")
    if type(order) not in (int, float) or order != POLICY_ORDER:
        return False
    stored["order"] = POLICY_ORDER
    return bool(stored == wanted["spec"])
