# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The granter's contain grant (ADR-015 items 4, 5 and 7).

``grant_contain`` is carried out only for an order marked ``promoted``. The granter resolves the
target's owners with its own reads, never from the order: the pod (its uid must be the order's),
its controlling ReplicaSet, that ReplicaSet's Deployment and the one HPA whose ``scaleTargetRef``
is that Deployment. It creates the Role ``br-<session>-contain`` naming them, binds it to the
actuator, and answers the scope it resolved. ``regrant`` makes each Role fresh in its own shape;
``revoke`` deletes the contain Role and binding and never a containment object."""

from __future__ import annotations

import http.client
import json
import threading
from typing import Any

import pytest

from bladerunner.k8s.client import Conflict
from bladerunner.k8s.granter import Granter, GrantOutcome, make_server
from bladerunner.k8s.session_rbac import (
    ContainScope,
    Owner,
    contain_role,
    session_binding,
    session_role,
    stamp,
)
from bladerunner.policy.capability import KIND_GRANT, OrderKey, OrderTarget, new_order, sign_order
from tests.k8s_fakes import SpyClient

K_GRANT = OrderKey(b"g" * 32)
NOW = 1_800_000_000.0
UNTIL = int(NOW) + 1800
SESSION = "hs-0123456789abcdef"
UID = "0b5e7f9a-1111-4222-8333-944455556666"
POD_NAME = "agent-7d9f-abcde"
TARGET = OrderTarget(kind="Pod", namespace="agents", name=POD_NAME, uid=UID)
RBAC = "/apis/rbac.authorization.k8s.io/v1/namespaces/agents"
BINDINGS = f"{RBAC}/rolebindings"
ROLES = f"{RBAC}/roles"
POD_PATH = f"/api/v1/namespaces/agents/pods/{POD_NAME}"
RS_PATH = "/apis/apps/v1/namespaces/agents/replicasets/agent-7d9f"
DEPLOY_PATH = "/apis/apps/v1/namespaces/agents/deployments/agent"
HPAS = "/apis/autoscaling/v2/namespaces/agents/horizontalpodautoscalers"
RS_UID = "1b5e7f9a-1111-4222-8333-944455556666"
DEPLOY_UID = "2b5e7f9a-1111-4222-8333-944455556666"
HPA_UID = "3b5e7f9a-1111-4222-8333-944455556666"
FULL = ContainScope(
    pod=Owner(POD_NAME, UID),
    replicaset=Owner("agent-7d9f", RS_UID),
    deployment=Owner("agent", DEPLOY_UID),
    hpa=Owner("agent-hpa", HPA_UID),
)


def _envelope(
    action: str,
    *,
    promoted: bool | None = True,
    expires_at: int | None = UNTIL,
    target: OrderTarget = TARGET,
) -> bytes:
    order = new_order(
        kind=KIND_GRANT,
        session_id=SESSION,
        decision_id=None,
        action=action,
        target=target,
        now=NOW,
        expires_at=expires_at,
        promoted=promoted if action in ("grant_contain", "regrant") else None,
    )
    return sign_order(K_GRANT, order)


def _granter(spy: SpyClient) -> Granter:
    return Granter(spy, K_GRANT, namespaces=frozenset({"agents"}), clock=lambda: NOW)


def _ref(kind: str, name: str, uid: str, api: str = "apps/v1", controller: bool = True) -> dict:
    return {"apiVersion": api, "kind": kind, "name": name, "uid": uid, "controller": controller}


def _object(name: str, uid: str, *owners: dict[str, Any]) -> dict[str, Any]:
    metadata: dict[str, Any] = {"name": name, "namespace": "agents", "uid": uid}
    if owners:
        metadata["ownerReferences"] = list(owners)
    return {"metadata": metadata}


def _hpa(name: str, uid: str, target: str = "agent", kind: str = "Deployment") -> dict[str, Any]:
    return {
        "metadata": {"name": name, "namespace": "agents", "uid": uid},
        "spec": {"scaleTargetRef": {"apiVersion": "apps/v1", "kind": kind, "name": target}},
    }


def _chain(**changes: object) -> dict[str, object]:
    """The answers of a pod owned by a ReplicaSet of a Deployment scaled by one HPA."""
    answers: dict[str, object] = {
        POD_PATH: _object(POD_NAME, UID, _ref("ReplicaSet", "agent-7d9f", RS_UID)),
        RS_PATH: _object("agent-7d9f", RS_UID, _ref("Deployment", "agent", DEPLOY_UID)),
        DEPLOY_PATH: _object("agent", DEPLOY_UID),
        HPAS: {
            "items": [
                _hpa("agent-hpa", HPA_UID),
                _hpa("other-hpa", "4b5e7f9a-1111", target="other"),
                _hpa("rs-hpa", "5b5e7f9a-1111", target="agent", kind="ReplicaSet"),
            ]
        },
    }
    answers.update(changes)
    return answers


def _writes(spy: SpyClient) -> list[tuple[str, str]]:
    return [(m, p) for m, p, _ in spy.calls if m != "GET"]


def _binding() -> dict[str, Any]:
    return session_binding(
        session_id=SESSION,
        mode="contain",
        namespace="agents",
        target_pod=POD_NAME,
        expires_at=UNTIL,
    )


def _role(scope: ContainScope = FULL, expires_at: int = UNTIL) -> dict[str, Any]:
    return contain_role(session_id=SESSION, namespace="agents", scope=scope, expires_at=expires_at)


# --- grant_contain ---------------------------------------------------------------------------


@pytest.mark.parametrize("promoted", [None])
def test_the_granter_refuses_a_contain_order_not_marked_promoted(promoted: bool | None) -> None:
    spy = SpyClient(_chain())
    outcome = _granter(spy).perform(_envelope("grant_contain", promoted=promoted))
    assert outcome == GrantOutcome(False, "not_promoted")
    assert spy.calls == []


def test_grant_contain_resolves_the_owner_chain_itself() -> None:
    spy = SpyClient(_chain())
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    assert outcome == GrantOutcome(True, "granted", FULL.answer(SESSION))
    gets = [p for m, p, _ in spy.calls if m == "GET"]
    assert gets == [POD_PATH, RS_PATH, DEPLOY_PATH, HPAS]
    posts = [(p, b) for m, p, b in spy.calls if m == "POST"]
    assert posts == [(ROLES, _role()), (BINDINGS, _binding())]


def test_a_bare_pod_gets_the_pod_and_the_isolation_policy_only() -> None:
    spy = SpyClient({POD_PATH: _object(POD_NAME, UID)})
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    scope = ContainScope(pod=Owner(POD_NAME, UID))
    assert outcome == GrantOutcome(True, "granted", scope.answer(SESSION))
    assert [p for m, p, _ in spy.calls if m == "GET"] == [POD_PATH]
    assert next(b for m, p, b in spy.calls if m == "POST") == _role(scope)


@pytest.mark.parametrize("kind", ["StatefulSet", "DaemonSet", "Job"])
def test_another_controller_gets_no_owner_rule(kind: str) -> None:
    api = "batch/v1" if kind == "Job" else "apps/v1"
    pod = _object(POD_NAME, UID, _ref(kind, "agent", DEPLOY_UID, api=api))
    spy = SpyClient({POD_PATH: pod})
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    assert outcome.ok and outcome.scope == ContainScope(pod=Owner(POD_NAME, UID)).answer(SESSION)
    assert [p for m, p, _ in spy.calls if m == "GET"] == [POD_PATH]


def test_an_owner_reference_that_is_not_the_controller_is_not_followed() -> None:
    pod = _object(POD_NAME, UID, _ref("ReplicaSet", "agent-7d9f", RS_UID, controller=False))
    spy = SpyClient({POD_PATH: pod})
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    assert outcome.ok and outcome.scope is not None and outcome.scope["replicaset"] is None


def test_a_replicaset_without_a_deployment_gets_its_own_rule_only() -> None:
    spy = SpyClient(_chain(**{RS_PATH: _object("agent-7d9f", RS_UID)}))
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    scope = ContainScope(pod=Owner(POD_NAME, UID), replicaset=Owner("agent-7d9f", RS_UID))
    assert outcome == GrantOutcome(True, "granted", scope.answer(SESSION))
    assert HPAS not in [p for _, p, _ in spy.calls]


def test_a_deployment_without_an_hpa_gets_no_hpa_rule() -> None:
    spy = SpyClient(_chain(**{HPAS: {"items": []}}))
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    assert outcome.ok and outcome.scope is not None and outcome.scope["hpa"] is None


def test_grant_contain_refuses_a_recreated_pod() -> None:
    other = _object(POD_NAME, "9b5e7f9a-1111", _ref("ReplicaSet", "agent-7d9f", RS_UID))
    spy = SpyClient(_chain(**{POD_PATH: other}))
    assert _granter(spy).perform(_envelope("grant_contain")) == GrantOutcome(
        False, "target_recreated"
    )
    assert _writes(spy) == []


def test_grant_contain_refuses_a_recreated_owner() -> None:
    """The ReplicaSet the pod names by uid is not the one of that name now."""
    spy = SpyClient(_chain(**{RS_PATH: _object("agent-7d9f", "8b5e7f9a-1111")}))
    assert _granter(spy).perform(_envelope("grant_contain")) == GrantOutcome(
        False, "owner_recreated"
    )
    assert _writes(spy) == []


def test_grant_contain_refuses_two_hpas() -> None:
    two = {"items": [_hpa("agent-hpa", HPA_UID), _hpa("agent-hpa-2", "6b5e7f9a-1111")]}
    spy = SpyClient(_chain(**{HPAS: two}))
    assert _granter(spy).perform(_envelope("grant_contain")) == GrantOutcome(False, "ambiguous_hpa")
    assert _writes(spy) == []


@pytest.mark.parametrize(
    "answer",
    [
        {"metadata": "x"},
        {"metadata": {"name": POD_NAME}},
        {"metadata": {"name": POD_NAME, "uid": UID, "ownerReferences": "x"}},
        {"metadata": {"name": POD_NAME, "uid": UID, "ownerReferences": [{"controller": True}]}},
    ],
)
def test_a_malformed_pod_is_refused(answer: dict[str, Any]) -> None:
    spy = SpyClient({POD_PATH: answer})
    assert _granter(spy).perform(_envelope("grant_contain")) == GrantOutcome(
        False, "malformed_answer"
    )
    assert _writes(spy) == []


def test_a_malformed_hpa_list_is_refused() -> None:
    spy = SpyClient(_chain(**{HPAS: {"items": "x"}}))
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    assert outcome == GrantOutcome(False, "malformed_answer")


def test_a_retried_grant_contain_with_the_same_role_and_binding_is_already_granted() -> None:
    existing = _role()
    existing["metadata"]["uid"] = "1111-0020"
    bound = _binding()
    bound["metadata"]["uid"] = "1111-0021"
    answers = _chain(**{ROLES: Conflict(409, "POST"), f"{ROLES}/br-{SESSION}-contain": existing})
    answers.update({BINDINGS: Conflict(409, "POST"), f"{BINDINGS}/br-{SESSION}-contain": bound})
    spy = SpyClient(answers)
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    assert outcome == GrantOutcome(True, "already_granted", FULL.answer(SESSION))
    assert not [c for c in spy.calls if c[0] == "DELETE"]


def test_a_retried_grant_contain_with_another_role_is_role_mismatch() -> None:
    wider = _role()
    wider["rules"][0]["resourceNames"] = ["another-pod"]
    answers = _chain(**{ROLES: Conflict(409, "POST"), f"{ROLES}/br-{SESSION}-contain": wider})
    spy = SpyClient(answers)
    assert _granter(spy).perform(_envelope("grant_contain")) == GrantOutcome(False, "role_mismatch")
    assert ("POST", BINDINGS) not in _writes(spy)  # nothing is bound to it


# --- revoke and regrant ------------------------------------------------------------------------


def _listed(name: str, uid: str, role: str | None = None, kind: str = "Role") -> dict[str, Any]:
    item: dict[str, Any] = {
        "metadata": {
            "name": name,
            "uid": uid,
            "creationTimestamp": stamp(int(NOW) - 60),
            "annotations": {"bladerunner.io/expires-at": stamp(UNTIL - 600)},
        }
    }
    if role is not None:
        item["roleRef"] = {"kind": kind, "name": role}
    return item


OBSERVE_NAME = f"br-{SESSION}-observe"
CONTAIN_NAME = f"br-{SESSION}-contain"


def _both() -> dict[str, object]:
    answers = _chain()
    answers[BINDINGS] = {
        "items": [
            _listed(OBSERVE_NAME, "1111-0001", OBSERVE_NAME),
            _listed(CONTAIN_NAME, "1111-0002", CONTAIN_NAME),
        ]
    }
    answers[ROLES] = {
        "items": [_listed(OBSERVE_NAME, "2222-0001"), _listed(CONTAIN_NAME, "2222-0002")]
    }
    answers[f"{ROLES}/{CONTAIN_NAME}"] = _role()  # the scope the contain grant named
    return answers


def test_revoke_deletes_the_contain_role() -> None:
    spy = SpyClient(_both())
    assert _granter(spy).perform(_envelope("revoke", expires_at=None)) == GrantOutcome(
        True, "revoked"
    )
    assert _writes(spy) == [
        ("DELETE", f"{BINDINGS}/{OBSERVE_NAME}"),
        ("DELETE", f"{BINDINGS}/{CONTAIN_NAME}"),
        ("DELETE", f"{ROLES}/{OBSERVE_NAME}"),
        ("DELETE", f"{ROLES}/{CONTAIN_NAME}"),
    ]
    # Never a containment object: no read or write of network policies, pods or owners.
    assert not [p for _, p, _ in spy.calls if "projectcalico" in p or "/pods/" in p]


def test_regrant_recreates_the_contain_role_in_its_contain_shape() -> None:
    spy = SpyClient(_both())
    assert _granter(spy).perform(_envelope("regrant")) == GrantOutcome(
        True, "regranted", FULL.answer(SESSION)
    )
    writes = [(m, p, b) for m, p, b in spy.calls if m != "GET"]
    observe_role = session_role(
        session_id=SESSION, namespace="agents", target_pod=POD_NAME, expires_at=UNTIL
    )
    observe_binding = session_binding(
        session_id=SESSION,
        mode="observe",
        namespace="agents",
        target_pod=POD_NAME,
        expires_at=UNTIL,
    )
    gone = {"propagation": None}
    assert writes == [
        ("DELETE", f"{ROLES}/{OBSERVE_NAME}", {"uid": "2222-0001", **gone}),
        ("POST", ROLES, observe_role),
        ("DELETE", f"{ROLES}/{CONTAIN_NAME}", {"uid": "2222-0002", **gone}),
        ("POST", ROLES, _role()),  # the owners read again, in the contain shape
        ("DELETE", f"{BINDINGS}/{OBSERVE_NAME}", {"uid": "1111-0001", **gone}),
        ("POST", BINDINGS, observe_binding),
        ("DELETE", f"{BINDINGS}/{CONTAIN_NAME}", {"uid": "1111-0002", **gone}),
        ("POST", BINDINGS, _binding()),
    ]


def test_regrant_on_a_recreated_pod_leaves_contain_to_expire_and_regrants_observe() -> None:
    answers = _both()
    answers[POD_PATH] = _object(POD_NAME, "9b5e7f9a-1111")
    spy = SpyClient(answers)
    outcome = _granter(spy).perform(_envelope("regrant"))
    assert outcome == GrantOutcome(False, "scope_changed")
    assert [(m, p) for m, p in _writes(spy)] == [
        ("DELETE", f"{ROLES}/{OBSERVE_NAME}"),
        ("POST", ROLES),
        ("DELETE", f"{BINDINGS}/{OBSERVE_NAME}"),
        ("POST", BINDINGS),
    ]


def test_regrant_with_two_hpas_now_leaves_contain_to_expire() -> None:
    answers = _both()
    answers[HPAS] = {"items": [_hpa("agent-hpa", HPA_UID), _hpa("agent-hpa-2", "6b5e7f9a-1111")]}
    spy = SpyClient(answers)
    assert _granter(spy).perform(_envelope("regrant")) == GrantOutcome(False, "scope_changed")
    assert ("DELETE", f"{ROLES}/{CONTAIN_NAME}") not in _writes(spy)
    assert ("DELETE", f"{BINDINGS}/{CONTAIN_NAME}") not in _writes(spy)


OTHER_UID = "7b5e7f9a-1111-4222-8333-944455556666"
OBSERVE_ONLY = [
    ("DELETE", f"{ROLES}/{OBSERVE_NAME}"),
    ("POST", ROLES),
    ("DELETE", f"{BINDINGS}/{OBSERVE_NAME}"),
    ("POST", BINDINGS),
]


@pytest.mark.parametrize(
    ("granted", "now"),
    [
        # An HPA appeared on the Deployment since the grant: never added to the contain Role.
        (ContainScope(FULL.pod, FULL.replicaset, FULL.deployment), {}),
        # The HPA the grant named is gone.
        (FULL, {HPAS: {"items": []}}),
        # Another HPA of the same name (a new uid).
        (FULL, {HPAS: {"items": [_hpa("agent-hpa", OTHER_UID)]}}),
        # Another HPA under another name.
        (FULL, {HPAS: {"items": [_hpa("agent-hpa-2", HPA_UID)]}}),
        # The pod's ReplicaSet is now another one.
        (
            FULL,
            {
                POD_PATH: _object(POD_NAME, UID, _ref("ReplicaSet", "agent-8e0a", OTHER_UID)),
                "/apis/apps/v1/namespaces/agents/replicasets/agent-8e0a": _object(
                    "agent-8e0a", OTHER_UID, _ref("Deployment", "agent", DEPLOY_UID)
                ),
            },
        ),
        # The ReplicaSet lost its Deployment.
        (FULL, {RS_PATH: _object("agent-7d9f", RS_UID)}),
        # Two HPAs now: the set differs.
        (FULL, {HPAS: {"items": [_hpa("agent-hpa", HPA_UID), _hpa("agent-hpa-2", OTHER_UID)]}}),
        # The pod was recreated under its name.
        (FULL, {POD_PATH: _object(POD_NAME, OTHER_UID)}),
    ],
)
def test_regrant_refuses_a_changed_contain_scope(
    granted: ContainScope, now: dict[str, object]
) -> None:
    """A regrant never widens or moves the contain scope: it reads the scope the grant named
    from the contain Role's annotations and checks it again with its own reads. Any owner added,
    removed or changed is ``scope_changed``: the contain Role and binding are left to expire at
    their own ``expires-at``, nothing else is deleted, and observe is still made fresh."""
    answers = _both()
    answers[f"{ROLES}/{CONTAIN_NAME}"] = _role(granted)
    answers.update(now)
    spy = SpyClient(answers)
    assert _granter(spy).perform(_envelope("regrant")) == GrantOutcome(False, "scope_changed")
    assert _writes(spy) == OBSERVE_ONLY


def test_regrant_never_moves_the_contain_role_to_another_pod() -> None:
    """An order that names another pod than the one the contain Role was granted on moves
    nothing: ``scope_changed``, and that other pod is never read."""
    other = OrderTarget(kind="Pod", namespace="agents", name="other-pod", uid=OTHER_UID)
    answers = _both()
    answers["/api/v1/namespaces/agents/pods/other-pod"] = _object("other-pod", OTHER_UID)
    spy = SpyClient(answers)
    outcome = _granter(spy).perform(_envelope("regrant", target=other))
    assert outcome == GrantOutcome(False, "scope_changed")
    assert "/api/v1/namespaces/agents/pods/other-pod" not in [p for _, p, _ in spy.calls]
    assert ("DELETE", f"{ROLES}/{CONTAIN_NAME}") not in _writes(spy)
    assert ("DELETE", f"{BINDINGS}/{CONTAIN_NAME}") not in _writes(spy)


def test_regrant_of_contain_requires_an_order_marked_promoted() -> None:
    spy = SpyClient(_both())
    outcome = _granter(spy).perform(_envelope("regrant", promoted=None))
    assert outcome == GrantOutcome(False, "not_promoted")
    assert POD_PATH not in [p for _, p, _ in spy.calls]
    assert _writes(spy) == OBSERVE_ONLY


def test_regrant_with_no_contain_role_to_read_leaves_contain_to_expire() -> None:
    answers = _both()
    del answers[f"{ROLES}/{CONTAIN_NAME}"]
    answers[ROLES] = {"items": [_listed(OBSERVE_NAME, "2222-0001")]}
    spy = SpyClient(answers)
    assert _granter(spy).perform(_envelope("regrant")) == GrantOutcome(False, "scope_changed")
    assert _writes(spy) == OBSERVE_ONLY


def test_regrant_with_the_target_pod_deleted_leaves_contain_to_expire() -> None:
    """The pod the contain Role names is gone (the API answers 404): the scope cannot be
    checked, so contain is left to expire (``scope_changed``) and observe is still made fresh."""
    answers = _both()
    del answers[POD_PATH]
    spy = SpyClient(answers)
    assert _granter(spy).perform(_envelope("regrant")) == GrantOutcome(False, "scope_changed")
    assert _writes(spy) == OBSERVE_ONLY


def test_a_promoted_regrant_with_no_contain_binding_left_is_not_a_contain_regrant() -> None:
    """The engine marks a regrant promoted only for a session it holds contain for. If the
    contain binding is gone (deleted out of band), only observe is made fresh, and the answer
    says contain was not regranted (``scope_changed``): an ok is never answered without the
    scope it regranted. The contain Role is left to expire, never read or rewritten."""
    answers = _both()
    answers[BINDINGS] = {"items": [_listed(OBSERVE_NAME, "1111-0001", OBSERVE_NAME)]}
    spy = SpyClient(answers)
    assert _granter(spy).perform(_envelope("regrant")) == GrantOutcome(False, "scope_changed")
    assert _writes(spy) == OBSERVE_ONLY
    assert POD_PATH not in [p for _, p, _ in spy.calls]


def test_regrant_of_observe_only_reads_no_owner() -> None:
    answers = _both()
    answers[BINDINGS] = {"items": [_listed(OBSERVE_NAME, "1111-0001", OBSERVE_NAME)]}
    answers[ROLES] = {"items": [_listed(OBSERVE_NAME, "2222-0001")]}
    spy = SpyClient(answers)
    outcome = _granter(spy).perform(_envelope("regrant", promoted=None))
    assert outcome == GrantOutcome(True, "regranted")
    assert POD_PATH not in [p for _, p, _ in spy.calls]


# --- the receiver answers the scope -------------------------------------------------------------


def test_the_receiver_answers_the_scope_of_a_contain_grant() -> None:
    spy = SpyClient(_chain())
    server = make_server(_granter(spy), ("127.0.0.1", 0))
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        body = _envelope("grant_contain")
        connection.request("POST", "/v1/orders", body=body)
        answer = json.loads(connection.getresponse().read())
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
    assert answer == {"ok": True, "detail": "granted", "scope": FULL.answer(SESSION)}
