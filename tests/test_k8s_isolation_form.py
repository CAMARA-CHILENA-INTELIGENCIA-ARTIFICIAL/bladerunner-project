# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The form of the isolation, decided by the granter with its own reads (ADR-016 item 1, as
amended on 2026-12-18).

The wide form (``quarantine == <session> || pod-template-hash == <hash>``) needs all of: a
Deployment owns the target through its ReplicaSet; ``spec.replicas`` is 1; no rollout is in
progress and no other ReplicaSet of the Deployment has replicas; the ReplicaSet carries the
``pod-template-hash`` label (never the suffix of its name); every pod of the namespace with that
label value is owned by that ReplicaSet, by UID; and at most one of those is live. Only live pods
are listed: an ended pod cannot be isolated, and a suspect that piles up its own evicted pods must
not be able to force the narrow form. The hash is read from the ReplicaSet's label and must be the
one its immutable selector holds. Anything else, an error, a list that does not fit or any doubt
is the narrow form, with its reason."""

from __future__ import annotations

from typing import Any

import pytest

from bladerunner.k8s.client import ApiError, TransportError
from bladerunner.k8s.isolation_form import LIST_LIMIT, decide_form
from bladerunner.k8s.session_rbac import ContainScope, Owner
from bladerunner.policy.isolation import (
    HASH_SHARED,
    LIST_TOO_LONG,
    MALFORMED,
    NARROW,
    NO_DEPLOYMENT,
    NO_TEMPLATE_HASH,
    OTHER_REPLICASET_ACTIVE,
    OWNER_CHANGED,
    READ_FAILED,
    REPLICAS_NOT_ONE,
    ROLLOUT_IN_PROGRESS,
    TEMPLATE_HASH_MISMATCH,
    TWO_LIVE_PODS,
    WIDE,
    IsolationChoice,
)
from tests.k8s_fakes import SpyClient

NS = "agents"
POD = Owner("agent-7d9f-abcde", "0b5e7f9a-1111-4222-8333-944455556666")
RS = Owner("agent-7d9f", "1b5e7f9a-1111-4222-8333-944455556666")
DEPLOY = Owner("agent", "2b5e7f9a-1111-4222-8333-944455556666")
SCOPE = ContainScope(pod=POD, replicaset=RS, deployment=DEPLOY)
HASH = "5f8c5f8c"
RS_PATH = f"/apis/apps/v1/namespaces/{NS}/replicasets/{RS.name}"
DEPLOY_PATH = f"/apis/apps/v1/namespaces/{NS}/deployments/{DEPLOY.name}"
RS_LIST = f"/apis/apps/v1/namespaces/{NS}/replicasets"
POD_LIST = f"/api/v1/namespaces/{NS}/pods"
OTHER_UID = "9b5e7f9a-1111-4222-8333-944455556666"
LIVE_ONLY = "status.phase!=Failed,status.phase!=Succeeded"
_ENDED = ("Failed", "Succeeded")


class LiveSpy(SpyClient):
    """``SpyClient`` that applies the pods list's field selector as the API does."""

    def get(self, path: str, query: Any = None) -> dict[str, Any]:
        found = super().get(path, query)
        if path != POD_LIST or not query or query.get("fieldSelector") != LIVE_ONLY:
            return found
        items = found.get("items")
        if type(items) is not list:
            return found
        live = [
            item
            for item in items
            if not (
                type(item) is dict
                and type(item.get("status")) is dict
                and item["status"].get("phase") in _ENDED
            )
        ]
        return {**found, "items": live}


def _ref(kind: str, owner: Owner) -> dict[str, Any]:
    return {
        "apiVersion": "apps/v1",
        "kind": kind,
        "name": owner.name,
        "uid": owner.uid,
        "controller": True,
    }


def _rs(
    *,
    name: str = RS.name,
    uid: str = RS.uid,
    labels: dict[str, str] | None = None,
    replicas: int | None = 1,
    status: int = 1,
    owner: Owner = DEPLOY,
    selector_hash: str | None = HASH,
) -> dict[str, Any]:
    match = (
        {"app": "agent"}
        if selector_hash is None
        else {"app": "agent", "pod-template-hash": selector_hash}
    )
    spec: dict[str, Any] = {"selector": {"matchLabels": match}}
    if replicas is not None:
        spec["replicas"] = replicas
    return {
        "metadata": {
            "name": name,
            "uid": uid,
            "labels": {"app": "agent", "pod-template-hash": HASH} if labels is None else labels,
            "ownerReferences": [_ref("Deployment", owner)],
        },
        "spec": spec,
        "status": {"replicas": status},
    }


def _deployment(**changes: Any) -> dict[str, Any]:
    found: dict[str, Any] = {
        "metadata": {"name": DEPLOY.name, "uid": DEPLOY.uid, "generation": 3},
        "spec": {"replicas": 1, "selector": {"matchLabels": {"app": "agent"}}},
        "status": {"observedGeneration": 3, "replicas": 1, "updatedReplicas": 1},
    }
    for key, value in changes.items():
        part, field = key.split("__")
        found[part][field] = value
    return found


def _pod(name: str, uid: str, phase: str = "Running", owner: Owner = RS) -> dict[str, Any]:
    return {
        "metadata": {
            "name": name,
            "uid": uid,
            "labels": {"pod-template-hash": HASH},
            "ownerReferences": [_ref("ReplicaSet", owner)],
        },
        "status": {"phase": phase},
    }


def _answers(**changes: object) -> dict[str, object]:
    answers: dict[str, object] = {
        RS_PATH: _rs(),
        DEPLOY_PATH: _deployment(),
        RS_LIST: {"metadata": {}, "items": [_rs()]},
        POD_LIST: {"metadata": {}, "items": [_pod(POD.name, POD.uid)]},
    }
    for key, value in changes.items():
        answers[{"rs": RS_PATH, "deploy": DEPLOY_PATH, "rss": RS_LIST, "pods": POD_LIST}[key]] = (
            value
        )
    return answers


def _decide(answers: dict[str, object], scope: ContainScope = SCOPE) -> IsolationChoice:
    return decide_form(LiveSpy(answers), NS, scope)


def _narrow(reason: str) -> IsolationChoice:
    return IsolationChoice(NARROW, None, reason)


def test_a_deployment_of_one_replica_with_its_pod_alone_is_wide() -> None:
    spy = SpyClient(_answers())
    assert decide_form(spy, NS, SCOPE) == IsolationChoice(WIDE, HASH, None)


def test_the_lists_are_filtered_by_label_and_bounded() -> None:
    spy = SpyClient(_answers())
    decide_form(spy, NS, SCOPE)
    queries = {path: query for method, path, query in spy.calls if method == "GET" and query}
    assert queries[RS_LIST] == {"labelSelector": "app=agent", "limit": str(LIST_LIMIT)}
    assert queries[POD_LIST] == {
        "labelSelector": f"pod-template-hash={HASH}",
        "fieldSelector": LIVE_ONLY,
        "limit": str(LIST_LIMIT),
    }


def test_the_hash_is_read_from_the_label_never_the_name() -> None:
    """An adopted ReplicaSet whose name ends in something hash-like but carries no label."""
    rs = _rs(name="agent-7d9f", labels={"app": "agent"})
    assert _decide(_answers(rs=rs)) == _narrow(NO_TEMPLATE_HASH)


@pytest.mark.parametrize("value", ["", "UPPER", "a/b", "x" * 64, 5])
def test_a_hash_of_another_shape_is_narrow(value: object) -> None:
    rs = _rs(labels={"app": "agent", "pod-template-hash": value})  # type: ignore[dict-item]
    assert _decide(_answers(rs=rs)) == _narrow(NO_TEMPLATE_HASH)


@pytest.mark.parametrize(
    "scope",
    [ContainScope(pod=POD), ContainScope(pod=POD, replicaset=RS)],
)
def test_without_a_deployment_through_its_replicaset_it_is_narrow(scope: ContainScope) -> None:
    spy = SpyClient(_answers())
    assert decide_form(spy, NS, scope) == _narrow(NO_DEPLOYMENT)
    assert spy.calls == []


@pytest.mark.parametrize("replicas", [0, 2, 3])
def test_replicas_other_than_one_is_narrow(replicas: int) -> None:
    assert _decide(_answers(deploy=_deployment(spec__replicas=replicas))) == _narrow(
        REPLICAS_NOT_ONE
    )


def test_a_deployment_whose_replicas_are_not_said_is_narrow() -> None:
    deployment = _deployment()
    del deployment["spec"]["replicas"]
    assert _decide(_answers(deploy=deployment)) == _narrow(REPLICAS_NOT_ONE)


@pytest.mark.parametrize(
    "rs",
    [_rs(replicas=3), _rs(replicas=0), _rs(replicas=None), _rs(status=2)],
)
def test_the_replicaset_of_the_scope_with_other_than_one_replica_is_narrow(
    rs: dict[str, Any],
) -> None:
    """Scaled directly, or not yet followed by its pods: its next pods would be siblings of the
    target, not its replacements."""
    assert _decide(_answers(rs=rs)) == _narrow(REPLICAS_NOT_ONE)


def test_the_hash_label_must_be_the_one_of_the_immutable_selector() -> None:
    """The label can be patched; the selector cannot. A label that is not the selector's hash
    names pods that no replacement will be."""
    rs = _rs(selector_hash="abc123")
    assert _decide(_answers(rs=rs)) == _narrow(TEMPLATE_HASH_MISMATCH)


def test_a_replicaset_whose_selector_has_no_hash_is_narrow() -> None:
    assert _decide(_answers(rs=_rs(selector_hash=None))) == _narrow(NO_TEMPLATE_HASH)


def test_a_replicaset_without_a_selector_is_malformed() -> None:
    rs = _rs()
    del rs["spec"]["selector"]
    assert _decide(_answers(rs=rs)) == _narrow(MALFORMED)


@pytest.mark.parametrize(
    "deployment",
    [
        _deployment(status__observedGeneration=2),
        _deployment(status__updatedReplicas=0),
        _deployment(status__replicas=2),
        {**_deployment(), "status": {}},
    ],
)
def test_a_rollout_in_progress_is_narrow(deployment: dict[str, Any]) -> None:
    assert _decide(_answers(deploy=deployment)) == _narrow(ROLLOUT_IN_PROGRESS)


@pytest.mark.parametrize(("replicas", "status"), [(1, 0), (0, 1), (2, 2)])
def test_another_replicaset_of_the_deployment_with_replicas_is_narrow(
    replicas: int, status: int
) -> None:
    old = _rs(name="agent-6c8e", uid=OTHER_UID, replicas=replicas, status=status)
    rss = {"metadata": {}, "items": [_rs(), old]}
    assert _decide(_answers(rss=rss)) == _narrow(OTHER_REPLICASET_ACTIVE)


def test_another_replicaset_whose_replicas_are_not_said_counts_as_active() -> None:
    """The API defaults a ReplicaSet's ``spec.replicas`` to 1: left out, it is read as 1."""
    old = _rs(name="agent-6c8e", uid=OTHER_UID, replicas=None, status=0)
    rss = {"metadata": {}, "items": [_rs(), old]}
    assert _decide(_answers(rss=rss)) == _narrow(OTHER_REPLICASET_ACTIVE)


def test_an_old_replicaset_scaled_to_zero_does_not_count() -> None:
    old = _rs(name="agent-6c8e", uid=OTHER_UID, replicas=0, status=0)
    stranger = _rs(name="other-1", uid="8b5e7f9a-1111", owner=Owner("other", "7b5e7f9a-1111"))
    rss = {"metadata": {}, "items": [_rs(), old, stranger]}
    assert _decide(_answers(rss=rss)).form == WIDE


def test_a_pod_of_another_owner_with_the_same_hash_is_narrow() -> None:
    stranger = _pod("copy-1", OTHER_UID, owner=Owner("copy", "8b5e7f9a-1111"))
    pods = {"metadata": {}, "items": [_pod(POD.name, POD.uid), stranger]}
    assert _decide(_answers(pods=pods)) == _narrow(HASH_SHARED)


def test_an_ended_pod_of_another_owner_is_not_listed_and_cannot_be_isolated() -> None:
    """Only live pods are listed: an ended pod is not isolated by any form, so it changes nothing
    of what the wide policy covers."""
    stranger = _pod("copy-1", OTHER_UID, "Succeeded", owner=Owner("copy", "8b5e7f9a-1111"))
    pods = {"metadata": {}, "items": [_pod(POD.name, POD.uid), stranger]}
    assert _decide(_answers(pods=pods)) == IsolationChoice(WIDE, HASH, None)


def test_the_suspect_cannot_force_narrow_by_piling_up_its_evicted_pods() -> None:
    """A suspect that evicts itself again and again leaves Failed pods of its ReplicaSet; past
    ``LIST_LIMIT`` of them the form must still be wide, since they are not listed."""
    ended = [
        _pod(f"agent-7d9f-{n:04d}", f"{n:04d}b5e7f9a-2222", "Failed") for n in range(LIST_LIMIT + 1)
    ]
    pods = {"metadata": {}, "items": [*ended, _pod(POD.name, POD.uid)]}
    assert _decide(_answers(pods=pods)) == IsolationChoice(WIDE, HASH, None)


@pytest.mark.parametrize("target_phase", ["Running", "Failed"])
def test_a_live_pod_with_the_hash_and_no_controller_is_hash_shared(target_phase: str) -> None:
    """A pod with the hash that no controller owns is another workload's (or nobody's): the wide
    form would isolate it. Narrow, even when the target itself has ended."""
    unowned = _pod("loose-1", OTHER_UID)
    del unowned["metadata"]["ownerReferences"]
    pods = {"metadata": {}, "items": [_pod(POD.name, POD.uid, target_phase), unowned]}
    assert _decide(_answers(pods=pods)) == _narrow(HASH_SHARED)


@pytest.mark.parametrize("phase", ["Failed", "Succeeded"])
def test_an_evicted_target_and_its_live_replacement_are_wide(phase: str) -> None:
    """The amendment: the pods of the same ReplicaSet are the target and its replacements, not
    other pods. A suspect that evicted itself before the check stays covered."""
    pods = {
        "metadata": {},
        "items": [_pod(POD.name, POD.uid, phase), _pod("agent-7d9f-zzzzz", OTHER_UID)],
    }
    assert _decide(_answers(pods=pods)) == IsolationChoice(WIDE, HASH, None)


def test_several_ended_pods_of_the_replicaset_and_one_live_are_wide() -> None:
    items = [_pod(f"agent-7d9f-{n}", f"{n}b5e7f9a-2222", "Failed") for n in range(1, 4)]
    pods = {"metadata": {}, "items": [*items, _pod(POD.name, POD.uid)]}
    assert _decide(_answers(pods=pods)).form == WIDE


@pytest.mark.parametrize("phase", ["Running", "Pending", "Unknown", None])
def test_two_live_pods_of_the_replicaset_are_narrow(phase: str | None) -> None:
    """A pod under graceful deletion is still Running next to its replacement: narrow."""
    second = _pod("agent-7d9f-zzzzz", OTHER_UID)
    if phase is None:
        del second["status"]
    else:
        second["status"]["phase"] = phase
    pods = {"metadata": {}, "items": [_pod(POD.name, POD.uid), second]}
    assert _decide(_answers(pods=pods)) == _narrow(TWO_LIVE_PODS)


@pytest.mark.parametrize("key", ["rss", "pods"])
def test_a_list_that_does_not_fit_is_narrow(key: str) -> None:
    more = {"metadata": {"continue": "token"}, "items": []}
    assert _decide(_answers(**{key: more})) == _narrow(LIST_TOO_LONG)


@pytest.mark.parametrize("key", ["rss", "pods"])
def test_a_list_longer_than_its_limit_is_narrow(key: str) -> None:
    items = [_pod(f"p-{n}", f"{n:04d}-aaaa") for n in range(LIST_LIMIT + 1)]
    assert _decide(_answers(**{key: {"metadata": {}, "items": items}})) == _narrow(LIST_TOO_LONG)


@pytest.mark.parametrize("key", ["rss", "pods"])
def test_a_list_with_items_left_is_narrow(key: str) -> None:
    more = {"metadata": {"remainingItemCount": 3}, "items": []}
    assert _decide(_answers(**{key: more})) == _narrow(LIST_TOO_LONG)


@pytest.mark.parametrize("key", ["rs", "deploy", "rss", "pods"])
@pytest.mark.parametrize("error", [ApiError(403, "GET"), ApiError(500, "GET"), TransportError("x")])
def test_an_error_is_narrow(key: str, error: Exception) -> None:
    assert _decide(_answers(**{key: error})) == _narrow(READ_FAILED)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("rs", {"metadata": "x"}),
        ("deploy", {"metadata": {"name": DEPLOY.name, "uid": DEPLOY.uid}, "spec": "x"}),
        ("deploy", _deployment(spec__replicas="1")),
        ("rss", {"items": "x"}),
        ("pods", {"metadata": {}, "items": [{"metadata": {"name": "x", "ownerReferences": "x"}}]}),
        ("pods", {"metadata": {}, "items": ["x"]}),
    ],
)
def test_a_malformed_answer_is_narrow(key: str, value: object) -> None:
    assert _decide(_answers(**{key: value})) == _narrow(MALFORMED)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("rs", _rs(uid=OTHER_UID)),
        ("rs", _rs(owner=Owner("agent", OTHER_UID))),
        ("deploy", {**_deployment(), "metadata": {"name": DEPLOY.name, "uid": OTHER_UID}}),
    ],
)
def test_an_owner_recreated_since_the_scope_is_narrow(key: str, value: object) -> None:
    assert _decide(_answers(**{key: value})) == _narrow(OWNER_CHANGED)


def test_a_selector_with_expressions_only_lists_without_a_label_filter() -> None:
    deployment = _deployment(
        spec__selector={"matchExpressions": [{"key": "app", "operator": "Exists"}]}
    )
    spy = SpyClient(_answers(deploy=deployment))
    assert decide_form(spy, NS, SCOPE).form == WIDE
    query = next(q for m, p, q in spy.calls if p == RS_LIST)
    assert query == {"limit": str(LIST_LIMIT)}


@pytest.mark.parametrize("reason", ["", "Not a code", None, 3])
def test_a_narrow_choice_needs_a_reason_code(reason: object) -> None:
    with pytest.raises(ValueError):
        IsolationChoice(NARROW, None, reason)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("form", "hash_", "reason"),
    [(WIDE, None, None), (WIDE, HASH, "x"), (NARROW, HASH, "x"), ("other", None, "x")],
)
def test_a_choice_of_another_shape_is_refused(form: str, hash_: str | None, reason: str) -> None:
    with pytest.raises(ValueError):
        IsolationChoice(form, hash_, reason)


def test_a_choice_reads_back_from_its_answer() -> None:
    for choice in (IsolationChoice(WIDE, HASH, None), _narrow(TWO_LIVE_PODS)):
        assert IsolationChoice.read(choice.answer()) == choice


@pytest.mark.parametrize(
    "answer",
    [
        None,
        {"form": "wide", "hash": HASH},
        {"form": "wide", "hash": HASH, "reason": None, "x": 1},
        {"form": "wide", "hash": "", "reason": None},
        {"form": "narrow", "hash": None, "reason": "Bad Reason"},
    ],
)
def test_an_answer_of_another_shape_is_not_read(answer: object) -> None:
    with pytest.raises(ValueError):
        IsolationChoice.read(answer)


# --- settle: the engine's rule for the check before the action ----------------------------------


def test_settle_without_a_granted_form_is_narrow_whatever_the_check_says() -> None:
    from bladerunner.policy.isolation import ISOLATION_UNKNOWN, settle

    wide = IsolationChoice(WIDE, HASH, None)
    assert settle(None, wide) == _narrow(ISOLATION_UNKNOWN)
    assert settle(None, None) == _narrow(ISOLATION_UNKNOWN)


def test_settle_never_turns_narrow_into_wide() -> None:
    from bladerunner.policy.isolation import HASH_CHANGED, NO_ANSWER, settle

    wide = IsolationChoice(WIDE, HASH, None)
    assert settle(_narrow(REPLICAS_NOT_ONE), wide) == _narrow(REPLICAS_NOT_ONE)
    assert settle(wide, None) == _narrow(NO_ANSWER)
    assert settle(wide, IsolationChoice(WIDE, "abc123", None)) == _narrow(HASH_CHANGED)
    assert settle(wide, _narrow(TWO_LIVE_PODS)) == _narrow(TWO_LIVE_PODS)
    assert settle(wide, wide) == wide
