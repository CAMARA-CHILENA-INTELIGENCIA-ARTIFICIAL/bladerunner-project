# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The actuator's scoped path to the cluster: what it offers, what it checks and when it stops."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any

import pytest

from bladerunner.k8s import contain
from bladerunner.k8s.actuator import CANCEL_ACTION, KubernetesActuator, Outcome
from bladerunner.k8s.client import (
    ApiError,
    Conflict,
    Forbidden,
    NotFound,
    TransportError,
    Unprocessable,
)
from bladerunner.k8s.contain import ACCESS_REVIEWS_PATH, ScopedCluster
from bladerunner.policy.capability import (
    ACTION_DEADLINE_S,
    DEFAULT_ORDER_TTL_S,
    KIND_ACT,
    NARROW,
    SUSPEND_DEADLINE_S,
    SUSPEND_ORDER_TTL_S,
    WIDE,
    Order,
    OrderIsolation,
    OrderKey,
    OrderObject,
    OrderScope,
    OrderTarget,
    new_order,
    sign_order,
)
from tests.k8s_fakes import ContainSpy

K_ACT = OrderKey(b"a" * 32)
NOW = 1_800_000_000.0
SESSION = "hs-0123456789abcdef"
UID = "0b5e7f9a-1111-4222-8333-944455556666"
POD = OrderTarget(kind="Pod", namespace="agents", name="agent-0", uid=UID)
RS = OrderObject("agent-7d9f", "1111-aaaa")
DEPLOY = OrderObject("agent", "2222-bbbb")
HPA = OrderObject("agent-hpa", "3333-cccc")
FULL = OrderScope(OrderObject(POD.name, UID), RS, DEPLOY, HPA)
HASH = "7d9f7d9f"

POD_PATH = "/api/v1/namespaces/agents/pods/agent-0"
RS_PATH = "/apis/apps/v1/namespaces/agents/replicasets/agent-7d9f"
DEPLOY_PATH = "/apis/apps/v1/namespaces/agents/deployments/agent"
HPA_PATH = "/apis/autoscaling/v2/namespaces/agents/horizontalpodautoscalers/agent-hpa"
OPS: list[dict[str, object]] = [{"op": "replace", "path": "/spec/x", "value": 1}]


def _owned(name: str, uid: str, kind: str = "", owner: OrderObject | None = None) -> dict[str, Any]:
    metadata: dict[str, Any] = {"name": name, "uid": uid}
    if owner is not None:
        metadata["ownerReferences"] = [
            {
                "apiVersion": "apps/v1",
                "kind": kind,
                "name": owner.name,
                "uid": owner.uid,
                "controller": True,
            }
        ]
    return {"metadata": metadata}


def _objects() -> dict[str, dict[str, Any]]:
    """A pod of a Deployment with an HPA, as the API answers them."""
    replicaset = _owned(RS.name, RS.uid, "Deployment", DEPLOY)
    replicaset["metadata"]["labels"] = {"pod-template-hash": HASH}
    hpa = _owned(HPA.name, HPA.uid)
    hpa["spec"] = {
        "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": DEPLOY.name}
    }
    return {
        POD_PATH: _owned(POD.name, UID, "ReplicaSet", RS),
        RS_PATH: replicaset,
        DEPLOY_PATH: _owned(DEPLOY.name, DEPLOY.uid),
        HPA_PATH: hpa,
    }


def _spy(**options: Any) -> ContainSpy:
    return ContainSpy(objects=_objects(), **options)


def _envelope(
    action: str = "steps_test",
    scope: OrderScope = FULL,
    isolation: OrderIsolation | None = None,
    now: float = NOW,
    ttl_s: int = DEFAULT_ORDER_TTL_S,
    session_id: str = SESSION,
    target: OrderTarget = POD,
) -> bytes:
    cancel = action == CANCEL_ACTION
    order = new_order(
        kind=KIND_ACT,
        session_id=session_id,
        decision_id="dc-1",
        action=action,
        target=target,
        now=now,
        ttl_s=ttl_s,
        scope=None if cancel else scope,
        isolation=None if cancel else isolation or OrderIsolation(NARROW),
    )
    return sign_order(K_ACT, order)


class _Clocks:
    def __init__(self) -> None:
        self.wall = NOW
        self.mono = 100.0

    def advance(self, seconds: float) -> None:
        self.wall += seconds
        self.mono += seconds


Step = Callable[[ScopedCluster], object]


def _actuator(spy: ContainSpy, *steps: Step, clocks: _Clocks | None = None) -> KubernetesActuator:
    """An actuator whose action is ``steps``, in order."""
    times = clocks or _Clocks()

    class Steps(KubernetesActuator):
        actions = frozenset({"steps_test"})

        def _run(self, order: Order, cluster: ScopedCluster) -> str:
            for step in steps:
                step(cluster)
            return "done"

    return Steps(spy, K_ACT, clock=lambda: times.wall, monotonic=lambda: times.mono)


def _patch_pod(cluster: ScopedCluster) -> object:
    return cluster.patch_pod(list(OPS))


def _patch_deployment(cluster: ScopedCluster) -> object:
    return cluster.patch_deployment(list(OPS))


def _patch_hpa(cluster: ScopedCluster) -> object:
    return cluster.patch_hpa(list(OPS))


# --- what it offers --------------------------------------------------------------------------


def test_contain_scope_offers_no_raw_client() -> None:
    """No attribute is the client or has its verbs, and the hook cannot add or reach one."""
    spy = _spy()
    seen: list[ScopedCluster] = []
    assert _actuator(spy, seen.append).perform(_envelope()).ok
    (cluster,) = seen
    assert not hasattr(cluster, "__dict__")
    values = [getattr(cluster, name) for name in type(cluster).__slots__]
    assert all(value is not spy for value in values)
    verbs = ("get", "create", "patch", "merge_patch", "delete", "stream_lines")
    for thing in (cluster, *values):
        assert not any(hasattr(thing, verb) for verb in verbs)
    assert {name for name in dir(cluster) if not name.startswith("_")} == {
        "release_isolation",
        "declared_flux",  # a bool: what the order says of Flux
        "read_pod",
        "read_replicaset",
        "read_deployment",
        "read_hpa",
        "patch_pod",
        "patch_deployment",
        "patch_hpa",
        "attach_stopper",
        "isolate",  # builds the session's isolation policy itself (k8s.isolate)
        "isolation_held",  # reads that policy back, by its own name (b9)
    }


def test_a_hook_that_reaches_for_the_client_fails() -> None:
    spy = _spy()
    outcome = _actuator(spy, lambda c: c._client.patch(POD_PATH, OPS)).perform(  # type: ignore[attr-defined]
        _envelope()
    )
    assert outcome == Outcome(False, "actuator_error")
    assert spy.trace == []


def test_reads_return_the_objects_of_the_scope() -> None:
    spy = _spy()
    found: list[object] = []
    steps: list[Step] = [
        lambda c: found.append(c.read_pod()),
        lambda c: found.append(c.read_replicaset()),
        lambda c: found.append(c.read_deployment()),
        lambda c: found.append(c.read_hpa()),
    ]
    assert _actuator(spy, *steps).perform(_envelope()).ok
    assert found == list(_objects().values())
    assert spy.calls == []


@pytest.mark.parametrize(
    "step",
    [
        _patch_deployment,
        _patch_hpa,
        lambda c: c.read_replicaset(),
        lambda c: c.read_deployment(),
        lambda c: c.read_hpa(),
    ],
)
def test_an_owner_the_order_does_not_name_is_out_of_reach(step: Step) -> None:
    spy = ContainSpy(objects={POD_PATH: _owned(POD.name, UID)})
    scope = OrderScope(FULL.pod)
    assert _actuator(spy, step).perform(_envelope(scope=scope)) == Outcome(False, "not_in_scope")
    assert spy.trace == []


# --- every write tests the uid ---------------------------------------------------------------


def test_every_write_tests_the_uid_of_the_object_it_writes() -> None:
    spy = _spy()
    outcome = _actuator(spy, _patch_deployment, _patch_hpa, _patch_pod).perform(_envelope())
    assert outcome == Outcome(True, "done")
    assert [(method, path) for method, path, _ in spy.calls] == [
        ("PATCH", DEPLOY_PATH),
        ("PATCH", HPA_PATH),
        ("PATCH", POD_PATH),
    ]
    for (_, _, ops), uid in zip(spy.calls, (DEPLOY.uid, HPA.uid, UID), strict=True):
        assert ops == [{"op": "test", "path": "/metadata/uid", "value": uid}, *OPS]


# --- the actuator's own rights ---------------------------------------------------------------


def test_the_actuator_checks_its_own_rights_before_acting() -> None:
    spy = _spy(review={"status": {"allowed": False}})
    assert _actuator(spy, _patch_pod).perform(_envelope()) == Outcome(False, "contain_not_bound")
    assert spy.calls == []
    ((method, path, body),) = spy.trace  # nothing else was asked of the API
    assert (method, path) == ("POST", ACCESS_REVIEWS_PATH)
    assert body["kind"] == "SelfSubjectAccessReview"
    assert body["spec"] == {
        "resourceAttributes": {
            "group": "",
            "resource": "pods",
            "verb": "patch",
            "namespace": "agents",
            "name": "agent-0",
        }
    }


def test_the_rights_are_checked_once_for_an_action() -> None:
    spy = _spy()
    assert _actuator(spy, _patch_pod, _patch_deployment).perform(_envelope()).ok
    assert [m for m, _, _ in spy.trace].count("POST") == 1
    assert spy.trace[0][0] == "POST"


@pytest.mark.parametrize(
    "review",
    [
        {},
        {"status": None},
        {"status": {}},
        {"status": {"allowed": "true"}},
        {"status": {"allowed": False, "evaluationError": "role not found"}},
    ],
)
def test_an_unclear_answer_about_the_rights_is_not_a_no_and_stops_the_action(
    review: dict[str, Any],
) -> None:
    spy = _spy(review=review)
    assert _actuator(spy, _patch_pod).perform(_envelope()) == Outcome(False, "rights_unknown")
    assert spy.calls == []


@pytest.mark.parametrize(
    ("error", "detail"),
    [
        (Forbidden(403, "POST"), "api_error_403"),
        (ApiError(500, "POST"), "api_error_500"),
        (TransportError("x"), "api_unreachable"),
    ],
)
def test_a_failed_review_applies_nothing_and_is_not_partial(error: Exception, detail: str) -> None:
    spy = _spy(review=error)
    assert _actuator(spy, _patch_pod).perform(_envelope()) == Outcome(False, detail)
    assert spy.calls == []


# --- the order's scope against the actuator's own reads --------------------------------------


def _without(path: str, key: str) -> Callable[[dict[str, Any]], None]:
    return lambda objects: objects[path]["metadata"].pop(key)


def _with_uid(path: str, uid: str) -> Callable[[dict[str, Any]], None]:
    return lambda objects: objects[path]["metadata"].update(uid=uid)


def _other_hpa_target(objects: dict[str, Any]) -> None:
    objects[HPA_PATH]["spec"]["scaleTargetRef"]["name"] = "another"


@pytest.mark.parametrize(
    ("change", "detail"),
    [
        (_with_uid(POD_PATH, "f" * 36), "target_recreated"),
        (_without(POD_PATH, "ownerReferences"), "scope_mismatch"),
        (_with_uid(RS_PATH, "9999"), "scope_mismatch"),
        (_without(RS_PATH, "ownerReferences"), "scope_mismatch"),
        (_with_uid(DEPLOY_PATH, "9999"), "scope_mismatch"),
        (_with_uid(HPA_PATH, "9999"), "scope_mismatch"),
        (_other_hpa_target, "scope_mismatch"),
        (lambda o: o[POD_PATH].update(metadata="x"), "malformed_answer"),
        (lambda o: o[HPA_PATH].update(spec=None), "malformed_answer"),
    ],
)
def test_a_scope_that_does_not_match_the_granter_read_is_refused(
    change: Callable[[dict[str, Any]], None], detail: str
) -> None:
    objects = _objects()
    change(objects)
    spy = ContainSpy(objects=objects)
    assert _actuator(spy, _patch_pod).perform(_envelope()) == Outcome(False, detail)
    assert spy.calls == []


@pytest.mark.parametrize(
    "scope",
    [
        OrderScope(FULL.pod),  # the pod has a ReplicaSet the order leaves out
        OrderScope(FULL.pod, RS),
        OrderScope(FULL.pod, OrderObject("other", RS.uid), DEPLOY, HPA),
        OrderScope(FULL.pod, RS, OrderObject("agent", "9999"), HPA),
    ],
)
def test_an_order_that_names_other_owners_is_refused(scope: OrderScope) -> None:
    spy = _spy()
    outcome = _actuator(spy, _patch_pod).perform(_envelope(scope=scope))
    assert outcome == Outcome(False, "scope_mismatch")
    assert spy.calls == []


def test_a_pod_of_another_controller_has_no_owner_in_the_scope() -> None:
    objects = {POD_PATH: _owned(POD.name, UID, "StatefulSet", OrderObject("db", "77"))}
    spy = ContainSpy(objects=objects)
    assert _actuator(spy, _patch_pod).perform(_envelope(scope=OrderScope(FULL.pod))).ok


def test_the_wide_hash_must_be_the_label_of_the_replicaset() -> None:
    wide = _envelope(isolation=OrderIsolation(WIDE, HASH))
    assert _actuator(_spy(), _patch_pod).perform(wide).ok
    spy = _spy()
    wrong = _envelope(isolation=OrderIsolation(WIDE, "7d9f"))  # the suffix of its name
    assert _actuator(spy, _patch_pod).perform(wrong) == Outcome(False, "scope_mismatch")
    assert spy.calls == []


# --- when it stops ---------------------------------------------------------------------------


def _during(spy: ContainSpy, when: str, act: Callable[[], object]) -> None:
    """Run ``act`` as the API answers the first call of kind ``when`` (``PATCH`` or ``GET``)."""
    original = spy.record
    pending = [act]

    def record(method: str, path: str, body: Any) -> None:
        original(method, path, body)
        if method == when and pending:
            pending.pop()()

    spy.record = record  # type: ignore[method-assign]


def test_an_action_past_its_deadline_makes_no_further_call() -> None:
    assert ACTION_DEADLINE_S == 20
    clocks, spy = _Clocks(), _spy()
    _during(spy, "PATCH", lambda: clocks.advance(ACTION_DEADLINE_S))
    outcome = _actuator(spy, _patch_pod, _patch_deployment, clocks=clocks).perform(_envelope())
    assert outcome == Outcome(False, "partial_deadline_exceeded")
    assert [path for _, path, _ in spy.calls] == [POD_PATH]


def _suspend_actuator(spy: ContainSpy, *steps: Step, clocks: _Clocks) -> KubernetesActuator:
    class Suspend(KubernetesActuator):
        actions = frozenset({"suspend"})

        def _run(self, order: Order, cluster: ScopedCluster) -> str:
            for step in steps:
                step(cluster)
            return "done"

    return Suspend(spy, K_ACT, clock=lambda: clocks.wall, monotonic=lambda: clocks.mono)


def test_a_suspend_action_has_its_own_longer_deadline() -> None:
    """Lb8 review I2: past the ordinary 20 s a suspend action may still call (its stopper's wait
    comes after the isolation), until ``SUSPEND_DEADLINE_S``."""
    clocks, spy = _Clocks(), _spy()
    _during(spy, "PATCH", lambda: clocks.advance(ACTION_DEADLINE_S + 1))
    envelope = _envelope(action="suspend", ttl_s=SUSPEND_ORDER_TTL_S)
    outcome = _suspend_actuator(spy, _patch_pod, _patch_pod, clocks=clocks).perform(envelope)
    assert outcome == Outcome(True, "done")
    clocks, spy = _Clocks(), _spy()
    _during(spy, "PATCH", lambda: clocks.advance(SUSPEND_DEADLINE_S))
    envelope = _envelope(action="suspend", ttl_s=SUSPEND_ORDER_TTL_S)
    outcome = _suspend_actuator(spy, _patch_pod, _patch_pod, clocks=clocks).perform(envelope)
    assert outcome == Outcome(False, "partial_deadline_exceeded")


def test_an_action_past_its_deadline_before_any_write_applied_nothing() -> None:
    clocks, spy = _Clocks(), _spy()
    _during(spy, "GET", lambda: clocks.advance(ACTION_DEADLINE_S))
    outcome = _actuator(spy, _patch_pod, clocks=clocks).perform(_envelope())
    assert outcome == Outcome(False, "deadline_exceeded")
    assert len(spy.trace) == 2  # the review and the read it passed during
    assert spy.calls == []


def test_the_deadline_is_not_moved_by_a_step_of_the_wall_clock() -> None:
    clocks, spy = _Clocks(), _spy()

    def step_back() -> None:
        clocks.mono += ACTION_DEADLINE_S
        clocks.wall -= 3600

    _during(spy, "PATCH", step_back)
    outcome = _actuator(spy, _patch_pod, _patch_pod, clocks=clocks).perform(_envelope())
    assert outcome == Outcome(False, "partial_deadline_exceeded")


@pytest.mark.parametrize(
    ("when", "detail"), [("GET", "order_expired"), ("PATCH", "partial_order_expired")]
)
def test_an_action_past_the_order_expiry_makes_no_further_call(when: str, detail: str) -> None:
    """An order that arrives late has less than the deadline left: its expiry counts first."""
    clocks, spy = _Clocks(), _spy()
    envelope = _envelope(ttl_s=5)
    _during(spy, when, lambda: clocks.advance(5))
    outcome = _actuator(spy, _patch_pod, _patch_deployment, clocks=clocks).perform(envelope)
    assert outcome == Outcome(False, detail)
    assert len(spy.calls) == (0 if when == "GET" else 1)


def test_a_hook_that_swallows_the_deadline_is_still_reported_past_it() -> None:
    clocks, spy = _Clocks(), _spy()
    _during(spy, "PATCH", lambda: clocks.advance(ACTION_DEADLINE_S))

    def careless(cluster: ScopedCluster) -> None:
        for _ in range(2):
            try:
                cluster.patch_pod(list(OPS))
            except Exception:  # noqa: BLE001, S110 - what a careless hook would do
                pass

    outcome = _actuator(spy, careless, clocks=clocks).perform(_envelope())
    assert outcome == Outcome(False, "partial_deadline_exceeded")


def test_an_action_that_ends_within_its_last_call_is_done() -> None:
    """The deadline stops calls; it does not turn what was done into a failure."""
    clocks, spy = _Clocks(), _spy()
    _during(spy, "PATCH", lambda: clocks.advance(ACTION_DEADLINE_S + 1))
    assert _actuator(spy, _patch_pod, clocks=clocks).perform(_envelope()) == Outcome(True, "done")


@pytest.mark.parametrize(
    ("when", "reply", "detail"),
    [("GET", "canceled_clean", "canceled"), ("PATCH", "canceled_late", "canceled_partial")],
)
def test_the_cancel_is_read_before_every_call_and_a_read_changed_nothing(
    when: str, reply: str, detail: str
) -> None:
    spy = _spy()
    actuator = _actuator(spy, _patch_pod, _patch_deployment)
    replies: list[Outcome] = []
    _during(spy, when, lambda: replies.append(actuator.perform(_envelope(CANCEL_ACTION))))
    assert actuator.perform(_envelope()) == Outcome(False, detail)
    assert replies == [Outcome(True, reply)]
    assert len(spy.calls) == (0 if when == "GET" else 1)


# --- after a write, a failure is partial -----------------------------------------------------


def test_a_failed_read_after_a_write_is_partial() -> None:
    spy = _spy()

    def gone(cluster: ScopedCluster) -> None:
        spy.objects.pop(DEPLOY_PATH)
        cluster.read_deployment()

    outcome = _actuator(spy, _patch_pod, gone).perform(_envelope())
    assert outcome == Outcome(False, "partial_api_error_404")


def test_a_write_that_may_have_applied_makes_a_later_clean_refusal_partial() -> None:
    """The first answer was lost and the hook went on; the second write is refused: the outcome
    may not say that nothing was applied."""
    errors: Mapping[str, object] = {
        POD_PATH: TransportError("lost"),
        DEPLOY_PATH: Conflict(409, "PATCH"),
    }
    spy = ContainSpy(errors, objects=_objects())

    def swallow(cluster: ScopedCluster) -> None:
        with pytest.raises(TransportError):
            cluster.patch_pod(list(OPS))

    outcome = _actuator(spy, swallow, _patch_deployment).perform(_envelope())
    assert outcome == Outcome(False, "partial_precondition_failed_409")


def test_a_failed_read_after_a_refused_write_is_not_partial() -> None:
    """A write the API refused (422) changed nothing, so neither did the action."""
    spy = ContainSpy({POD_PATH: Conflict(409, "PATCH")}, objects=_objects())

    def swallow(cluster: ScopedCluster) -> None:
        with pytest.raises(Conflict):
            cluster.patch_pod(list(OPS))
        spy.objects[POD_PATH] = TransportError("x")
        cluster.read_pod()

    assert _actuator(spy, swallow).perform(_envelope()) == Outcome(False, "api_unreachable")


def test_an_actuator_refuses_an_order_issued_before_it_started() -> None:
    spy = _spy()
    envelope = _envelope(now=NOW - 1)  # captured, and sent again after a restart
    outcome = _actuator(spy, _patch_pod).perform(envelope)
    assert outcome == Outcome(False, "issued_before_start")
    assert spy.trace == []


def test_every_outcome_code_fits_the_answer() -> None:
    from bladerunner.k8s import contain

    codes = [v for n, v in vars(contain).items() if n.isupper() and re.fullmatch("[a-z_]+", str(v))]
    assert codes and all(len("partial_" + code) <= 64 for code in codes)


# --- two sessions number their decisions alike -----------------------------------------------

OTHER_SESSION = "hs-fedcba9876543210"
OTHER_POD = OrderTarget(kind="Pod", namespace="agents", name="agent-1", uid="7777-dddd")
OTHER_SCOPE = OrderScope(OrderObject(OTHER_POD.name, OTHER_POD.uid))


def _two_pods() -> ContainSpy:
    path = "/api/v1/namespaces/agents/pods/agent-1"
    return ContainSpy(objects={**_objects(), path: _owned(OTHER_POD.name, OTHER_POD.uid)})


def test_the_same_decision_number_in_another_session_acts_on_its_own_pod() -> None:
    spy = _two_pods()
    actuator = _actuator(spy, _patch_pod)
    assert actuator.perform(_envelope()).ok
    other = _envelope(session_id=OTHER_SESSION, target=OTHER_POD, scope=OTHER_SCOPE)
    assert actuator.perform(other) == Outcome(True, "done")
    assert [path.rsplit("/", 1)[1] for _, path, _ in spy.calls] == ["agent-0", "agent-1"]


def test_a_cancel_of_one_session_leaves_the_next_session_on_the_pod_alone() -> None:
    spy = _spy()
    actuator = _actuator(spy, _patch_pod)
    assert actuator.perform(_envelope(CANCEL_ACTION)) == Outcome(True, "canceled_clean")
    assert actuator.perform(_envelope(session_id=OTHER_SESSION)) == Outcome(True, "done")
    assert actuator.perform(_envelope()) == Outcome(False, "canceled")  # its own still counts


def test_a_cancel_of_another_session_does_not_stop_a_running_action() -> None:
    spy = _spy()
    actuator = _actuator(spy, _patch_pod, _patch_deployment)
    cancel = _envelope(CANCEL_ACTION, session_id=OTHER_SESSION)
    replies: list[Outcome] = []
    _during(spy, "PATCH", lambda: replies.append(actuator.perform(cancel)))
    assert actuator.perform(_envelope()) == Outcome(True, "done")
    assert replies == [Outcome(True, "canceled_clean")]
    assert len(spy.calls) == 2


# --- a refusal the hook swallows -------------------------------------------------------------


def _careless(*steps: Step) -> Step:
    """A hook that goes on after each step that fails, as one that records a failed pin does."""

    def run(cluster: ScopedCluster) -> None:
        for step in steps:
            try:
                step(cluster)
            except Exception:  # noqa: BLE001, S110 - what is tested
                pass

    return run


@pytest.mark.parametrize(
    ("review", "detail"),
    [
        ({"status": {"allowed": False}}, "contain_not_bound"),
        ({}, "rights_unknown"),
        (Forbidden(403, "POST"), "api_error_403"),
        (TransportError("x"), "api_unreachable"),
    ],
)
def test_a_swallowed_refusal_of_the_rights_is_final_and_is_the_outcome(
    review: object, detail: str
) -> None:
    """The hook tries again and the API would now say yes: still no write and no success."""
    spy = _spy(review=review)

    def now_allowed(cluster: ScopedCluster) -> None:
        spy.review = {"status": {"allowed": True}}

    hook = _careless(_patch_pod, now_allowed, _patch_pod, _patch_deployment)
    assert _actuator(spy, hook).perform(_envelope()) == Outcome(False, detail)
    assert spy.calls == []
    assert len(spy.trace) == 1


def test_a_swallowed_scope_mismatch_is_final_and_is_the_outcome() -> None:
    spy = _spy()
    envelope = _envelope(scope=OrderScope(FULL.pod, RS))
    outcome = _actuator(spy, _careless(_patch_pod, _patch_pod)).perform(envelope)
    assert outcome == Outcome(False, "scope_mismatch")
    assert spy.calls == []


def test_a_swallowed_not_in_scope_is_the_outcome_only_if_nothing_was_written() -> None:
    objects = {POD_PATH: _owned(POD.name, UID)}
    envelope = _envelope(scope=OrderScope(FULL.pod))
    nothing = _actuator(ContainSpy(objects=objects), _careless(_patch_hpa))
    assert nothing.perform(envelope) == Outcome(False, "not_in_scope")
    pinned_less = _actuator(ContainSpy(objects=objects), _careless(_patch_hpa, _patch_pod))
    assert pinned_less.perform(envelope) == Outcome(True, "done")


def test_an_action_past_its_deadline_at_its_first_call_asks_the_api_nothing() -> None:
    clocks, spy = _Clocks(), _spy()
    slow: Step = lambda cluster: clocks.advance(ACTION_DEADLINE_S)
    outcome = _actuator(spy, slow, _patch_pod, clocks=clocks).perform(_envelope())
    assert outcome == Outcome(False, "deadline_exceeded")
    assert spy.trace == []


def test_a_controller_of_another_api_group_is_not_an_owner() -> None:
    objects = _objects()
    objects[POD_PATH]["metadata"]["ownerReferences"][0]["apiVersion"] = "example.com/v1"
    spy = ContainSpy(objects=objects)
    assert _actuator(spy, _patch_pod).perform(_envelope()) == Outcome(False, "scope_mismatch")
    assert _actuator(spy, _patch_pod).perform(_envelope(scope=OrderScope(FULL.pod))).ok


@pytest.mark.parametrize("status", [204, 302, 408, 500, 504])
def test_a_status_that_is_not_a_refusal_of_the_api_may_have_applied(status: int) -> None:
    spy = ContainSpy({POD_PATH: ApiError(status, "PATCH")}, objects=_objects())
    outcome = _actuator(spy, _patch_pod).perform(_envelope())
    assert outcome == Outcome(False, f"partial_api_error_{status}")


@pytest.mark.parametrize("status", [400, 429])
def test_a_refusal_of_the_api_applied_nothing(status: int) -> None:
    spy = ContainSpy({POD_PATH: ApiError(status, "PATCH")}, objects=_objects())
    assert _actuator(spy, _patch_pod).perform(_envelope()) == Outcome(False, f"api_error_{status}")


@pytest.mark.parametrize("status", [400, 403, 409, 422, 429])
def test_a_swallowed_refusal_of_every_write_is_not_a_success(status: int) -> None:
    """The API refused the only write and the hook goes on: nothing was written, so not ok."""
    error = {409: Conflict, 422: Unprocessable, 403: Forbidden}.get(status, ApiError)
    spy = ContainSpy({POD_PATH: error(status, "PATCH")}, objects=_objects())
    outcome = _actuator(spy, _careless(_patch_pod)).perform(_envelope())
    code = "precondition_failed" if status in (409, 422) else "api_error"
    assert outcome == Outcome(False, f"{code}_{status}")


def test_a_refused_write_before_one_that_landed_stays_a_success() -> None:
    """A pin that fails does not undo what came after it: the hook reports the pin itself."""
    spy = ContainSpy({DEPLOY_PATH: Forbidden(403, "PATCH")}, objects=_objects())
    outcome = _actuator(spy, _careless(_patch_deployment, _patch_pod)).perform(_envelope())
    assert outcome == Outcome(True, "done")


def test_a_swallowed_recreation_seen_by_a_later_read_is_the_outcome() -> None:
    """The checks passed; the pod is recreated before the hook's own read, which it swallows."""
    spy = _spy()

    def recreated(cluster: ScopedCluster) -> None:
        cluster.read_pod()
        spy.objects[POD_PATH] = _owned(POD.name, "9999-ffff", "ReplicaSet", RS)

    hook = _careless(lambda cluster: cluster.read_pod())
    outcome = _actuator(spy, recreated, hook).perform(_envelope())
    assert outcome == Outcome(False, "target_recreated")
    assert spy.calls == []


# --- an object of the scope that is gone (security re-review N1, ADR-016 item 9) -------------


def _scoped(spy: ContainSpy, isolation: OrderIsolation | None = None) -> ScopedCluster:
    order = new_order(
        kind=KIND_ACT,
        session_id=SESSION,
        decision_id="dc-1",
        action="steps_test",
        target=POD,
        now=NOW,
        ttl_s=DEFAULT_ORDER_TTL_S,
        scope=FULL,
        isolation=isolation or OrderIsolation(NARROW),
    )
    return ScopedCluster(spy, order, lambda _write: None, lambda: None, lambda _exc: None)


@pytest.mark.parametrize(("gone", "part"), [(POD_PATH, "PART_POD"), (HPA_PATH, "PART_HPA")])
def test_a_pod_or_an_hpa_that_is_gone_leaves_the_rest_of_the_scope_in_reach(
    gone: str, part: str
) -> None:
    """ADR-016 item 9: a release names what was applied, so it also works after the pod was
    replaced. The check reads every object of the scope the API still has, by its name and uid,
    and the links between them; a pod or an HPA it no longer has (404) cannot be written either,
    and the read of that object says it is gone, and which one it is."""
    objects = _objects()
    del objects[gone]
    spy = ContainSpy(objects=objects)
    cluster = _scoped(spy)
    assert cluster.read_deployment() == _objects()[DEPLOY_PATH]
    cluster.patch_deployment(list(OPS))
    read = cluster.read_pod if gone == POD_PATH else cluster.read_hpa
    with pytest.raises(contain.ObjectGone) as raised:
        read()
    assert raised.value.part == getattr(contain, part)
    assert isinstance(raised.value, NotFound) and raised.value.status == 404
    assert [(method, path) for method, path, _ in spy.calls] == [("PATCH", DEPLOY_PATH)]


@pytest.mark.parametrize(
    ("gone", "part"), [(RS_PATH, "PART_REPLICASET"), (DEPLOY_PATH, "PART_DEPLOYMENT")]
)
def test_a_replicaset_or_a_deployment_that_is_gone_fails_the_check_and_says_which(
    gone: str, part: str
) -> None:
    """Without them the links of the scope cannot be checked: the check fails, finally, and the
    404 names the object that answered it, not the one the hook asked for."""
    objects = _objects()
    del objects[gone]
    spy = ContainSpy(objects=objects)
    cluster = _scoped(spy)
    for read in (cluster.read_hpa, cluster.read_deployment, cluster.read_pod):
        with pytest.raises(contain.ObjectGone) as raised:
            read()
        assert raised.value.part == getattr(contain, part)
    assert spy.calls == []


def test_a_write_to_an_object_that_is_gone_says_which() -> None:
    spy = ContainSpy({DEPLOY_PATH: NotFound(404, "PATCH")}, objects=_objects())
    with pytest.raises(contain.ObjectGone) as raised:
        _scoped(spy).patch_deployment(list(OPS))
    assert raised.value.part == contain.PART_DEPLOYMENT


def test_a_target_pod_that_is_gone_is_never_isolated() -> None:
    """The wide form acts on creation: with no pod to read the uid of, nothing is created."""
    objects = _objects()
    del objects[POD_PATH]
    spy = ContainSpy(objects=objects)
    with pytest.raises(contain.ObjectGone) as raised:
        _scoped(spy, OrderIsolation(WIDE, HASH)).isolate()
    assert raised.value.part == contain.PART_POD
    assert spy.calls == []


def test_an_order_names_only_the_owners_there_are() -> None:
    """A ReplicaSet with no Deployment, and a Deployment with no HPA: the check stops at the last
    owner the order names."""
    objects = _objects()
    del objects[HPA_PATH]
    assert (
        _actuator(ContainSpy(objects=objects), _patch_deployment)
        .perform(_envelope(scope=OrderScope(FULL.pod, RS, DEPLOY)))
        .ok
    )
    objects = _objects()
    objects[RS_PATH]["metadata"].pop("ownerReferences")
    assert (
        _actuator(ContainSpy(objects=objects), _patch_pod)
        .perform(_envelope(scope=OrderScope(FULL.pod, RS)))
        .ok
    )
