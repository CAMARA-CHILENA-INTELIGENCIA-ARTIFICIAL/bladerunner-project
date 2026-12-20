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

import dataclasses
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
    granted_scope,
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
    # The ReplicaSet carries no hash label here: the narrow form, with that reason.
    isolation = {"form": "narrow", "hash": None, "reason": "no_template_hash"}
    assert outcome == GrantOutcome(True, "granted", FULL.answer(SESSION), isolation)
    gets = [p for m, p, _ in spy.calls if m == "GET"]
    assert gets == [ROLES, POD_PATH, RS_PATH, DEPLOY_PATH, HPAS, RS_PATH]
    posts = [(p, b) for m, p, b in spy.calls if m == "POST"]
    scope = dataclasses.replace(FULL, hpa_prior="none")  # an HPA with no behaviour
    assert posts == [(ROLES, _role(scope)), (BINDINGS, _binding())]


def test_a_bare_pod_gets_the_pod_and_the_isolation_policy_only() -> None:
    spy = SpyClient({POD_PATH: _object(POD_NAME, UID)})
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    scope = ContainScope(pod=Owner(POD_NAME, UID))
    isolation = {"form": "narrow", "hash": None, "reason": "no_deployment"}
    assert outcome == GrantOutcome(True, "granted", scope.answer(SESSION), isolation)
    assert [p for m, p, _ in spy.calls if m == "GET"] == [ROLES, POD_PATH]
    assert next(b for m, p, b in spy.calls if m == "POST") == _role(scope)


@pytest.mark.parametrize("kind", ["StatefulSet", "DaemonSet", "Job"])
def test_another_controller_gets_no_owner_rule(kind: str) -> None:
    api = "batch/v1" if kind == "Job" else "apps/v1"
    pod = _object(POD_NAME, UID, _ref(kind, "agent", DEPLOY_UID, api=api))
    spy = SpyClient({POD_PATH: pod})
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    assert outcome.ok and outcome.scope == ContainScope(pod=Owner(POD_NAME, UID)).answer(SESSION)
    assert [p for m, p, _ in spy.calls if m == "GET"] == [ROLES, POD_PATH]


def test_an_owner_reference_that_is_not_the_controller_is_not_followed() -> None:
    pod = _object(POD_NAME, UID, _ref("ReplicaSet", "agent-7d9f", RS_UID, controller=False))
    spy = SpyClient({POD_PATH: pod})
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    assert outcome.ok and outcome.scope is not None and outcome.scope["replicaset"] is None


def test_a_replicaset_without_a_deployment_gets_its_own_rule_only() -> None:
    spy = SpyClient(_chain(**{RS_PATH: _object("agent-7d9f", RS_UID)}))
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    scope = ContainScope(pod=Owner(POD_NAME, UID), replicaset=Owner("agent-7d9f", RS_UID))
    isolation = {"form": "narrow", "hash": None, "reason": "no_deployment"}
    assert outcome == GrantOutcome(True, "granted", scope.answer(SESSION), isolation)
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
    answers = _chain(
        **{f"POST {ROLES}": Conflict(409, "POST"), f"{ROLES}/br-{SESSION}-contain": existing}
    )
    answers.update(
        {f"POST {BINDINGS}": Conflict(409, "POST"), f"{BINDINGS}/br-{SESSION}-contain": bound}
    )
    spy = SpyClient(answers)
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    isolation = {"form": "narrow", "hash": None, "reason": "no_template_hash"}
    assert outcome == GrantOutcome(True, "already_granted", FULL.answer(SESSION), isolation)
    assert not [c for c in spy.calls if c[0] == "DELETE"]


def test_a_retried_grant_contain_with_another_role_is_role_mismatch() -> None:
    wider = _role()
    wider["rules"][0]["resourceNames"] = ["another-pod"]
    answers = _chain(
        **{f"POST {ROLES}": Conflict(409, "POST"), f"{ROLES}/br-{SESSION}-contain": wider}
    )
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
        True, "regranted", FULL.answer(SESSION), cchia="no_cchia_binding"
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
    assert outcome == GrantOutcome(False, "scope_changed", cchia="no_cchia_binding")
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
    assert _granter(spy).perform(_envelope("regrant")) == GrantOutcome(
        False, "scope_changed", cchia="no_cchia_binding"
    )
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
    assert _granter(spy).perform(_envelope("regrant")) == GrantOutcome(
        False, "scope_changed", cchia="no_cchia_binding"
    )
    assert _writes(spy) == OBSERVE_ONLY


def test_regrant_never_moves_the_contain_role_to_another_pod() -> None:
    """An order that names another pod than the one the contain Role was granted on moves
    nothing: ``scope_changed``, and that other pod is never read."""
    other = OrderTarget(kind="Pod", namespace="agents", name="other-pod", uid=OTHER_UID)
    answers = _both()
    answers["/api/v1/namespaces/agents/pods/other-pod"] = _object("other-pod", OTHER_UID)
    spy = SpyClient(answers)
    outcome = _granter(spy).perform(_envelope("regrant", target=other))
    assert outcome == GrantOutcome(False, "scope_changed", cchia="no_cchia_binding")
    assert "/api/v1/namespaces/agents/pods/other-pod" not in [p for _, p, _ in spy.calls]
    assert ("DELETE", f"{ROLES}/{CONTAIN_NAME}") not in _writes(spy)
    assert ("DELETE", f"{BINDINGS}/{CONTAIN_NAME}") not in _writes(spy)


def test_regrant_of_contain_requires_an_order_marked_promoted() -> None:
    spy = SpyClient(_both())
    outcome = _granter(spy).perform(_envelope("regrant", promoted=None))
    assert outcome == GrantOutcome(False, "not_promoted", cchia="no_cchia_binding")
    assert POD_PATH not in [p for _, p, _ in spy.calls]
    assert _writes(spy) == OBSERVE_ONLY


def test_regrant_with_no_contain_role_to_read_leaves_contain_to_expire() -> None:
    answers = _both()
    del answers[f"{ROLES}/{CONTAIN_NAME}"]
    answers[ROLES] = {"items": [_listed(OBSERVE_NAME, "2222-0001")]}
    spy = SpyClient(answers)
    assert _granter(spy).perform(_envelope("regrant")) == GrantOutcome(
        False, "scope_changed", cchia="no_cchia_binding"
    )
    assert _writes(spy) == OBSERVE_ONLY


def test_regrant_with_the_target_pod_deleted_leaves_contain_to_expire() -> None:
    """The pod the contain Role names is gone (the API answers 404): the scope cannot be
    checked, so contain is left to expire (``scope_changed``) and observe is still made fresh."""
    answers = _both()
    del answers[POD_PATH]
    spy = SpyClient(answers)
    assert _granter(spy).perform(_envelope("regrant")) == GrantOutcome(
        False, "scope_changed", cchia="no_cchia_binding"
    )
    assert _writes(spy) == OBSERVE_ONLY


def test_a_promoted_regrant_with_no_contain_binding_left_is_not_a_contain_regrant() -> None:
    """The engine marks a regrant promoted only for a session it holds contain for. If the
    contain binding is gone (deleted out of band), only observe is made fresh, and the answer
    says contain was not regranted (``scope_changed``): an ok is never answered without the
    scope it regranted. The contain Role is left to expire, never read or rewritten."""
    answers = _both()
    answers[BINDINGS] = {"items": [_listed(OBSERVE_NAME, "1111-0001", OBSERVE_NAME)]}
    spy = SpyClient(answers)
    assert _granter(spy).perform(_envelope("regrant")) == GrantOutcome(
        False, "scope_changed", cchia="no_cchia_binding"
    )
    assert _writes(spy) == OBSERVE_ONLY
    assert POD_PATH not in [p for _, p, _ in spy.calls]


def test_regrant_of_observe_only_reads_no_owner() -> None:
    answers = _both()
    answers[BINDINGS] = {"items": [_listed(OBSERVE_NAME, "1111-0001", OBSERVE_NAME)]}
    answers[ROLES] = {"items": [_listed(OBSERVE_NAME, "2222-0001")]}
    spy = SpyClient(answers)
    outcome = _granter(spy).perform(_envelope("regrant", promoted=None))
    assert outcome == GrantOutcome(True, "regranted", cchia="no_cchia_binding")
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
    assert answer == {
        "ok": True,
        "detail": "granted",
        "scope": FULL.answer(SESSION),
        "isolation": {"form": "narrow", "hash": None, "reason": "no_template_hash"},
    }


# --- the isolation form (ADR-016 items 1 to 3) ---------------------------------------------------

HASH = "5f8c5f8c"
RS_LIST = "/apis/apps/v1/namespaces/agents/replicasets"
POD_LIST = "/api/v1/namespaces/agents/pods"
HASH_ANNOTATION = "bladerunner.io/pod-template-hash"
WIDE = {"form": "wide", "hash": HASH, "reason": None}


def _narrow(reason: str) -> dict[str, object]:
    return {"form": "narrow", "hash": None, "reason": reason}


def _wide_chain(**changes: object) -> dict[str, object]:
    """``_chain`` with what the wide form needs: one replica, no rollout, the hash label, and the
    target the only pod with that hash."""
    rs = _object("agent-7d9f", RS_UID, _ref("Deployment", "agent", DEPLOY_UID))
    rs["metadata"]["labels"] = {"app": "agent", "pod-template-hash": HASH}
    selector = {"matchLabels": {"app": "agent", "pod-template-hash": HASH}}
    rs.update({"spec": {"replicas": 1, "selector": selector}, "status": {"replicas": 1}})
    deployment = _object("agent", DEPLOY_UID)
    deployment["metadata"]["generation"] = 2
    deployment["spec"] = {"replicas": 1, "selector": {"matchLabels": {"app": "agent"}}}
    deployment["status"] = {"observedGeneration": 2, "replicas": 1, "updatedReplicas": 1}
    pod = _object(POD_NAME, UID, _ref("ReplicaSet", "agent-7d9f", RS_UID))
    pod["metadata"]["labels"] = {"pod-template-hash": HASH}
    pod["status"] = {"phase": "Running"}
    answers = _chain(**{RS_PATH: rs, DEPLOY_PATH: deployment})
    answers[RS_LIST] = {"metadata": {}, "items": [rs]}
    answers[POD_LIST] = {"metadata": {}, "items": [pod]}
    answers.update(changes)
    return answers


def _wide_role(expires_at: int = UNTIL, template_hash: str = HASH) -> dict[str, Any]:
    role = _role(expires_at=expires_at)
    role["metadata"]["annotations"][HASH_ANNOTATION] = template_hash
    return role


def _contain_roles(*sessions: str) -> dict[str, Any]:
    """A list of contain Roles of these sessions, as the API answers it."""
    items = []
    for n, session in enumerate(sessions):
        item = _listed(f"br-{session}-contain", f"3333-000{n}")
        item["metadata"]["labels"] = {
            "bladerunner.io/session": session,
            "bladerunner.io/mode": "contain",
        }
        items.append(item)
    return {"items": items}


def test_a_wide_grant_writes_the_hash_into_the_role_and_answers_the_form() -> None:
    spy = SpyClient(_wide_chain())
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    assert outcome == GrantOutcome(True, "granted", FULL.answer(SESSION), WIDE)
    posts = [(p, b) for m, p, b in spy.calls if m == "POST"]
    role = _wide_role()
    role["metadata"]["annotations"][PRIOR_KEY] = "none"
    assert posts == [(ROLES, role), (BINDINGS, _binding())]


def test_a_narrow_grant_writes_no_hash_and_answers_the_reason() -> None:
    answers = _wide_chain()
    answers[DEPLOY_PATH]["spec"]["replicas"] = 2  # type: ignore[index]
    spy = SpyClient(answers)
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    assert outcome == GrantOutcome(
        True, "granted", FULL.answer(SESSION), _narrow("replicas_not_one")
    )
    role = next(b for m, p, b in spy.calls if m == "POST" and p == ROLES)
    assert HASH_ANNOTATION not in role["metadata"]["annotations"]


def test_the_granter_reads_the_pods_and_replicasets_filtered_by_label() -> None:
    spy = SpyClient(_wide_chain())
    _granter(spy).perform(_envelope("grant_contain"))
    lists = {p: q for m, p, q in spy.calls if m == "GET" and p in (RS_LIST, POD_LIST)}
    assert lists == {
        RS_LIST: {"labelSelector": "app=agent", "limit": "500"},
        POD_LIST: {
            "labelSelector": f"pod-template-hash={HASH}",
            "fieldSelector": "status.phase!=Failed,status.phase!=Succeeded",
            "limit": "500",
        },
    }


def test_a_contain_grant_is_refused_while_another_session_holds_one_in_the_namespace() -> None:
    """Admission refuses an isolation policy with two contain Roles in the namespace: the granter
    makes no second one (it also covers an engine that restarted and forgot the first)."""
    other = "hs-fedcba9876543210"
    spy = SpyClient(_wide_chain(**{ROLES: _contain_roles(other)}))
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    assert outcome == GrantOutcome(False, "contain_grant_in_namespace")
    assert _writes(spy) == []
    query = next(q for m, p, q in spy.calls if m == "GET" and p == ROLES)
    assert query == {"labelSelector": "bladerunner.io/mode=contain", "limit": "500"}


@pytest.mark.parametrize(
    "roles",
    [
        {"metadata": {"continue": "token"}, "items": []},
        {"metadata": {"remainingItemCount": 2}, "items": []},
        {"metadata": {}, "items": [_listed(f"r-{n}", f"3333-{n:04d}") for n in range(501)]},
    ],
)
def test_a_contain_role_list_that_does_not_fit_refuses_the_grant(roles: dict[str, Any]) -> None:
    """A first page that ends with more to read cannot say there is no other contain Role: the
    grant is refused, as for one found, with nothing written."""
    for item in roles["items"]:
        item["metadata"]["labels"] = {"bladerunner.io/session": SESSION}
    spy = SpyClient(_wide_chain(**{ROLES: roles}))
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    assert outcome == GrantOutcome(False, "contain_grant_in_namespace")
    assert _writes(spy) == []


def test_the_session_own_contain_role_does_not_block_its_retried_grant() -> None:
    existing = _wide_role()
    existing["metadata"]["uid"] = "1111-0020"
    bound = _binding()
    bound["metadata"]["uid"] = "1111-0021"
    answers = _wide_chain(
        **{
            f"GET {ROLES}": _contain_roles(SESSION),
            f"POST {ROLES}": Conflict(409, "POST"),
            f"{ROLES}/br-{SESSION}-contain": existing,
            f"POST {BINDINGS}": Conflict(409, "POST"),
            f"{BINDINGS}/br-{SESSION}-contain": bound,
        }
    )
    spy = SpyClient(answers)
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    assert outcome == GrantOutcome(True, "already_granted", FULL.answer(SESSION), WIDE)


@pytest.mark.parametrize(
    ("existing_hash", "now", "answer"),
    [
        # The Role holds no hash: it never widens, whatever the reads say now.
        (None, {}, _narrow("granted_narrow")),
        # The Role holds a hash and the reads now say narrow: narrow, with their reason.
        (HASH, {"two": True}, _narrow("two_live_pods")),
        # The Role holds another hash than the one read now.
        ("abc123", {}, _narrow("hash_changed")),
    ],
)
def test_a_retried_grant_answers_the_form_the_existing_role_allows(
    existing_hash: str | None, now: dict[str, bool], answer: dict[str, object]
) -> None:
    existing = _role() if existing_hash is None else _wide_role(template_hash=existing_hash)
    answers = _wide_chain(
        **{
            f"POST {ROLES}": Conflict(409, "POST"),
            f"{ROLES}/br-{SESSION}-contain": existing,
        }
    )
    if now.get("two"):
        second = json.loads(json.dumps(answers[POD_LIST]["items"][0]))  # type: ignore[index]
        second["metadata"].update({"name": "agent-7d9f-zzzzz", "uid": "9b5e7f9a-2222"})
        answers[POD_LIST]["items"].append(second)  # type: ignore[index]
    spy = SpyClient(answers)
    outcome = _granter(spy).perform(_envelope("grant_contain"))
    assert outcome == GrantOutcome(True, "granted", FULL.answer(SESSION), answer)
    assert [m for m, p, _ in spy.calls if m == "DELETE"] == []


def test_regrant_keeps_the_hash_of_the_contain_role_without_deciding_again() -> None:
    """From the creation of the policy the form is fixed: a regrant makes the Role fresh with the
    hash it held, and reads no pod or ReplicaSet list to decide anew."""
    answers = _both()
    answers[f"{ROLES}/{CONTAIN_NAME}"] = _wide_role()
    spy = SpyClient(answers)
    assert _granter(spy).perform(_envelope("regrant")) == GrantOutcome(
        True, "regranted", FULL.answer(SESSION), cchia="no_cchia_binding"
    )
    made = [b for m, p, b in spy.calls if m == "POST" and p == ROLES]
    assert made[-1] == _wide_role()
    assert not [p for _, p, _ in spy.calls if p in (RS_LIST, POD_LIST)]


def test_regrant_of_a_role_with_a_hash_and_no_deployment_leaves_contain_to_expire() -> None:
    """The wide form needs a Deployment: a Role that holds a hash without one is not in the shape
    the granter makes, and is never regranted as it is."""
    scope = ContainScope(pod=FULL.pod, replicaset=FULL.replicaset)
    answers = _both()
    answers[RS_PATH] = _object("agent-7d9f", RS_UID)  # the ReplicaSet has no Deployment now
    role = _role(scope)  # contain_role itself refuses a hash without a Deployment
    role["metadata"]["annotations"][HASH_ANNOTATION] = HASH
    answers[f"{ROLES}/{CONTAIN_NAME}"] = role
    spy = SpyClient(answers)
    assert _granter(spy).perform(_envelope("regrant")) == GrantOutcome(
        False, "scope_changed", cchia="no_cchia_binding"
    )
    assert _writes(spy) == OBSERVE_ONLY


@pytest.mark.parametrize("bad", ["", "UPPER", "a/b", "x" * 64])
def test_regrant_of_a_role_with_a_hash_of_another_shape_leaves_contain_to_expire(bad: str) -> None:
    answers = _both()
    answers[f"{ROLES}/{CONTAIN_NAME}"] = _wide_role(template_hash=bad)
    spy = SpyClient(answers)
    assert _granter(spy).perform(_envelope("regrant")) == GrantOutcome(
        False, "scope_changed", cchia="no_cchia_binding"
    )
    assert _writes(spy) == OBSERVE_ONLY


# --- check_isolation: the read before the action (ADR-016 item 2) -------------------------------


def _check(answers: dict[str, object], target: OrderTarget = TARGET) -> tuple[GrantOutcome, Any]:
    spy = SpyClient(answers)
    outcome = _granter(spy).perform(_envelope("check_isolation", expires_at=None, target=target))
    return outcome, spy


def test_check_isolation_answers_wide_while_every_condition_holds() -> None:
    outcome, spy = _check(_wide_chain(**{f"{ROLES}/{CONTAIN_NAME}": _wide_role()}))
    assert outcome == GrantOutcome(True, "checked", None, WIDE)
    assert _writes(spy) == []


def test_check_isolation_turns_wide_into_narrow_with_the_reason() -> None:
    answers = _wide_chain(**{f"{ROLES}/{CONTAIN_NAME}": _wide_role()})
    answers[DEPLOY_PATH]["status"]["updatedReplicas"] = 0  # type: ignore[index]
    outcome, spy = _check(answers)
    assert outcome == GrantOutcome(True, "checked", None, _narrow("rollout_in_progress"))
    assert _writes(spy) == []


def test_check_isolation_never_turns_narrow_into_wide() -> None:
    outcome, spy = _check(_wide_chain(**{f"{ROLES}/{CONTAIN_NAME}": _role()}))
    assert outcome == GrantOutcome(True, "checked", None, _narrow("granted_narrow"))
    assert not [p for _, p, _ in spy.calls if p in (RS_LIST, POD_LIST)]


def test_check_isolation_with_another_hash_now_is_narrow() -> None:
    role = _wide_role(template_hash="abc123")
    outcome, _ = _check(_wide_chain(**{f"{ROLES}/{CONTAIN_NAME}": role}))
    assert outcome == GrantOutcome(True, "checked", None, _narrow("hash_changed"))


def test_check_isolation_after_the_target_evicted_itself_stays_wide() -> None:
    """The amendment: the evicted target (Failed, same uid) and its live replacement."""
    answers = _wide_chain(**{f"{ROLES}/{CONTAIN_NAME}": _wide_role()})
    pods = answers[POD_LIST]["items"]  # type: ignore[index]
    pods[0]["status"]["phase"] = "Failed"
    replacement = json.loads(json.dumps(pods[0]))
    replacement["metadata"].update({"name": "agent-7d9f-zzzzz", "uid": "9b5e7f9a-2222"})
    replacement["status"]["phase"] = "Pending"
    pods.append(replacement)
    outcome, _ = _check(answers)
    assert outcome == GrantOutcome(True, "checked", None, WIDE)


def test_check_isolation_without_a_contain_role_is_refused() -> None:
    outcome, spy = _check(_wide_chain())
    assert outcome == GrantOutcome(False, "no_contain_role")
    assert _writes(spy) == []


def test_check_isolation_for_another_pod_than_the_role_names_is_refused() -> None:
    other = OrderTarget(kind="Pod", namespace="agents", name="other-pod", uid=UID)
    outcome, spy = _check(_wide_chain(**{f"{ROLES}/{CONTAIN_NAME}": _wide_role()}), other)
    assert outcome == GrantOutcome(False, "scope_changed")
    assert not [p for _, p, _ in spy.calls if p in (RS_LIST, POD_LIST)]


def test_check_isolation_with_an_api_failure_is_narrow() -> None:
    from bladerunner.k8s.client import ApiError

    answers = _wide_chain(**{f"{ROLES}/{CONTAIN_NAME}": _wide_role(), POD_LIST: ApiError(503, "G")})
    outcome, _ = _check(answers)
    assert outcome == GrantOutcome(True, "checked", None, _narrow("read_failed"))


def test_the_receiver_answers_the_isolation_of_a_contain_grant() -> None:
    spy = SpyClient(_wide_chain())
    server = make_server(_granter(spy), ("127.0.0.1", 0))
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        connection.request("POST", "/v1/orders", body=_envelope("grant_contain"))
        answer = json.loads(connection.getresponse().read())
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
    assert answer == {
        "ok": True,
        "detail": "granted",
        "scope": FULL.answer(SESSION),
        "isolation": WIDE,
    }


# --- the HPA's prior behaviour (ADR-016 item 9) ---------------------------------------------------

PRIOR_KEY = "bladerunner.io/hpa-prior"


def _scaled(behaviour: object) -> dict[str, object]:
    hpa = _hpa("agent-hpa", HPA_UID)
    if behaviour is not None:
        hpa["spec"]["behavior"] = behaviour
    return _chain(**{HPAS: {"items": [hpa]}})


def _made(spy: SpyClient) -> dict[str, Any]:
    return next(body for method, path, body in spy.calls if (method, path) == ("POST", ROLES))


@pytest.mark.parametrize(
    ("behaviour", "prior"),
    [
        (None, "none"),
        ({"scaleUp": {"selectPolicy": "Max"}, "scaleDown": {"selectPolicy": "Min"}}, "Max/Min"),
        (
            {"scaleUp": {"selectPolicy": "Disabled"}, "scaleDown": {"selectPolicy": "Disabled"}},
            "Disabled/Disabled",
        ),
    ],
)
def test_a_contain_grant_keeps_what_the_hpa_had_before(behaviour: object, prior: str) -> None:
    spy = SpyClient(_scaled(behaviour))
    assert _granter(spy).perform(_envelope("grant_contain")).ok
    assert _made(spy)["metadata"]["annotations"][PRIOR_KEY] == prior


@pytest.mark.parametrize(
    "behaviour",
    [
        {"scaleUp": {"selectPolicy": "Max"}},
        {"scaleUp": {"selectPolicy": "x"}, "scaleDown": {"selectPolicy": "Max"}},
        {"scaleUp": {"selectPolicy": ["Max"]}, "scaleDown": {"selectPolicy": "Max"}},
        "Max",
    ],
)
def test_a_behaviour_nobody_can_read_leaves_no_prior_so_the_pin_is_not_admitted(
    behaviour: object,
) -> None:
    spy = SpyClient(_scaled(behaviour))
    assert _granter(spy).perform(_envelope("grant_contain")).ok
    assert PRIOR_KEY not in _made(spy)["metadata"]["annotations"]


def test_a_grant_without_an_hpa_keeps_no_prior() -> None:
    spy = SpyClient(_chain(**{HPAS: {"items": []}}))
    assert _granter(spy).perform(_envelope("grant_contain")).ok
    assert PRIOR_KEY not in _made(spy)["metadata"]["annotations"]


def test_a_regrant_keeps_the_prior_of_the_role_and_not_the_pinned_value() -> None:
    """By then the HPA is pinned: read again, the release would return to Disabled."""
    disabled = {"selectPolicy": "Disabled"}
    answers = _both() | _scaled({"scaleUp": disabled, "scaleDown": disabled})
    role = _role(dataclasses.replace(FULL, hpa_prior="Max/Min"))
    answers[f"GET {ROLES}/br-{SESSION}-contain"] = role
    spy = SpyClient(answers)
    assert _granter(spy).perform(_envelope("regrant", promoted=True)).ok
    made = [b for m, path, b in spy.calls if (m, path) == ("POST", ROLES)]
    priors = [b["metadata"]["annotations"].get(PRIOR_KEY) for b in made]
    assert "Max/Min" in priors and "Disabled/Disabled" not in priors


def test_the_prior_is_no_part_of_the_scope_that_is_compared_nor_answered() -> None:
    assert dataclasses.replace(FULL, hpa_prior="Max/Min") == FULL
    assert dataclasses.replace(FULL, hpa_prior="none").answer(SESSION) == FULL.answer(SESSION)
    for bad in ("max/min", "Max", "Max/Min/Max", "", 3):
        with pytest.raises(ValueError, match="prior"):
            dataclasses.replace(FULL, hpa_prior=bad)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="prior"):
        ContainScope(pod=FULL.pod, hpa_prior="none")


def test_a_role_with_a_prior_of_another_shape_grants_no_scope() -> None:
    role = _role(FULL)
    role["metadata"]["annotations"][PRIOR_KEY] = "Sideways/Max"
    with pytest.raises(ValueError, match="prior"):
        granted_scope(role)


def test_a_retried_grant_keeps_the_prior_of_the_role_that_is_there() -> None:
    """The HPA changed, or was pinned, since the first answer was lost."""
    answers = _scaled({"scaleUp": {"selectPolicy": "Min"}, "scaleDown": {"selectPolicy": "Min"}})
    answers[f"POST {ROLES}"] = Conflict(409, "POST")
    role = _role(dataclasses.replace(FULL, hpa_prior="Max/Min"))
    answers[f"GET {ROLES}/br-{SESSION}-contain"] = role
    spy = SpyClient(answers)
    assert _granter(spy).perform(_envelope("grant_contain")).ok
