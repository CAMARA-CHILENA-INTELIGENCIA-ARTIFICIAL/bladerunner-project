# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The ``isolate_network`` action of the actuator (ADR-016 items 1, 5, 7 and 11).

It creates ``br-<session>-isolate`` (fixed name, exact Deny spec, the selector of the order's form)
and then the quarantine label. The pod's uid is read right before the policy, because the wide
form acts on its creation. An identical policy of its own is taken as made; a different one under
that name is refused, never overwritten. A failed label is partial: isolated if wide, not if
narrow. The result says what was applied and that it is not verified."""

from __future__ import annotations

import json
from typing import Any

import pytest

from bladerunner.k8s.actuator import IsolateActuator, Outcome
from bladerunner.k8s.client import ApiError, Conflict, Forbidden, Unprocessable
from bladerunner.k8s.isolate import (
    ESTABLISHED_CONNECTIONS_MAY_PERSIST,
    ISOLATE_NETWORK,
    ISOLATION_APPLIED,
    ISOLATION_NOT_VERIFIED,
    ISOLATION_POLICY_ALREADY_PRESENT,
    ISOLATION_POLICY_APPLIED,
    ISOLATION_POLICY_DIFFERS,
    LABEL_NOT_APPLICABLE,
    PARTIAL_LABEL_FAILED_ISOLATED,
    PARTIAL_LABEL_FAILED_NOT_ISOLATED,
    QUARANTINE_LABEL_APPLIED,
    TARGET_ENDED,
    isolation_policy,
    policies_path,
    same_policy,
)
from bladerunner.policy.capability import (
    CANCEL_ACTION,
    NARROW,
    WIDE,
    OrderIsolation,
)
from bladerunner.policy.models import ActionName
from tests.k8s_fakes import ContainSpy
from tests.test_k8s_contain import (
    FULL,
    HASH,
    K_ACT,
    NOW,
    POD_PATH,
    SESSION,
    UID,
    _Clocks,
    _envelope,
    _objects,
)

POLICIES = "/apis/crd.projectcalico.org/v1/namespaces/agents/networkpolicies"
POLICY_PATH = f"{POLICIES}/br-{SESSION}-isolate"
WIDE_FORM = OrderIsolation(WIDE, HASH)
APPLIED_NOTES = (
    ISOLATION_POLICY_APPLIED,
    QUARANTINE_LABEL_APPLIED,
    ESTABLISHED_CONNECTIONS_MAY_PERSIST,
    ISOLATION_NOT_VERIFIED,
)


def _isolate(spy: ContainSpy, clocks: _Clocks | None = None) -> IsolateActuator:
    times = clocks or _Clocks()
    return IsolateActuator(spy, K_ACT, clock=lambda: times.wall, monotonic=lambda: times.mono)


def _order(isolation: OrderIsolation | None = None) -> bytes:
    return _envelope(ISOLATE_NETWORK, FULL, isolation, now=NOW)


def _spy(phase: str = "Running", **options: Any) -> ContainSpy:
    objects = _objects()
    objects[POD_PATH]["status"] = {"phase": phase}
    return ContainSpy(objects=objects, **options)


def _methods(spy: ContainSpy) -> list[tuple[str, str]]:
    return [(method, path) for method, path, _ in spy.trace]


def test_the_action_is_isolate_network() -> None:
    assert ISOLATE_NETWORK == ActionName.ISOLATE_NETWORK.value
    assert IsolateActuator.actions == frozenset({ISOLATE_NETWORK})
    assert policies_path("agents") == POLICIES


def test_the_isolation_policy_has_the_fixed_name_and_deny_spec() -> None:
    narrow = isolation_policy(SESSION, "agents", OrderIsolation(NARROW))
    assert narrow == {
        "apiVersion": "crd.projectcalico.org/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": f"br-{SESSION}-isolate",
            "namespace": "agents",
            "labels": {"bladerunner.io/session": SESSION},
        },
        "spec": {
            "order": 10,
            "selector": f"bladerunner.io/quarantine == '{SESSION}'",
            "types": ["Ingress", "Egress"],
            "ingress": [{"action": "Deny"}],
            "egress": [{"action": "Deny"}],
        },
    }
    wide = isolation_policy(SESSION, "agents", WIDE_FORM)
    assert wide["spec"]["selector"] == (
        f"bladerunner.io/quarantine == '{SESSION}' || pod-template-hash == '{HASH}'"
    )
    assert {k: v for k, v in wide["spec"].items() if k != "selector"} == {
        k: v for k, v in narrow["spec"].items() if k != "selector"
    }


@pytest.mark.parametrize("session_id", ["hs-0123", "br-x", "", "hs-0123456789ABCDEF"])
def test_the_policy_is_built_only_for_a_session_id(session_id: str) -> None:
    with pytest.raises(ValueError):
        isolation_policy(session_id, "agents", OrderIsolation(NARROW))


def test_a_stored_policy_is_the_same_but_for_the_default_tier_and_a_float_order() -> None:
    wanted = isolation_policy(SESSION, "agents", WIDE_FORM)
    stored = json.loads(json.dumps(wanted))
    stored["metadata"].update({"uid": "9999", "resourceVersion": "12", "generation": 1})
    stored["metadata"]["labels"]["other"] = "x"
    stored["spec"]["tier"] = "default"
    stored["spec"]["order"] = 10.0
    assert same_policy(stored, wanted)
    for change in (
        {"tier": "security"},
        {"order": 9},
        {"selector": f"bladerunner.io/quarantine == '{SESSION}'"},
        {"ingress": [{"action": "Allow"}]},
        {"types": ["Egress"]},
        {"serviceAccountSelector": "all()"},
    ):
        other = json.loads(json.dumps(stored))
        other["spec"].update(change)
        assert not same_policy(other, wanted), change
    unlabelled = json.loads(json.dumps(stored))
    del unlabelled["metadata"]["labels"]
    assert not same_policy(unlabelled, wanted)
    assert not same_policy({"metadata": {}, "spec": "x"}, wanted)
    assert not same_policy(None, wanted)


def test_the_isolation_policy_is_created_before_the_label() -> None:
    spy = _spy()
    outcome = _isolate(spy).perform(_order(WIDE_FORM))
    assert outcome == Outcome(True, ISOLATION_APPLIED, APPLIED_NOTES)
    calls = _methods(spy)
    post = calls.index(("POST", POLICIES))
    patch = calls.index(("PATCH", POD_PATH))
    assert post < patch
    # The pod's uid is read right before the policy: the wide form acts on its creation.
    assert calls[post - 1] == ("GET", POD_PATH)
    (_, _, created) = spy.calls[0]
    assert created == isolation_policy(SESSION, "agents", WIDE_FORM)
    _, _, ops = spy.calls[1]
    assert ops[0] == {"op": "test", "path": "/metadata/uid", "value": UID}
    assert ops[1] == {
        "op": "add",
        "path": "/metadata/labels/bladerunner.io~1quarantine",
        "value": SESSION,
    }
    assert [method for method, _, _ in spy.calls] == ["POST", "PATCH"]


def test_the_narrow_form_writes_the_narrow_selector() -> None:
    spy = _spy()
    assert _isolate(spy).perform(_order()) == Outcome(True, ISOLATION_APPLIED, APPLIED_NOTES)
    (_, _, created) = spy.calls[0]
    assert created["spec"]["selector"] == f"bladerunner.io/quarantine == '{SESSION}'"


class _Recreated(ContainSpy):
    """The pod is recreated under its name once ``after`` reads of it were answered."""

    def __init__(self, after: int = 1) -> None:
        objects = _objects()
        objects[POD_PATH]["status"] = {"phase": "Running"}
        super().__init__(objects=objects)
        self.reads = 0
        self.after = after

    def get(self, path: str, query: Any = None) -> dict[str, Any]:
        found = super().get(path, query)
        if path == POD_PATH:
            self.reads += 1
            if self.reads > self.after:
                return {**found, "metadata": {**found["metadata"], "uid": "another-uid"}}
        return found


def test_a_pod_recreated_before_the_policy_gets_no_policy() -> None:
    spy = _Recreated()
    assert _isolate(spy).perform(_order(WIDE_FORM)) == Outcome(False, "target_recreated")
    assert spy.calls == []


def test_a_pod_recreated_after_the_hooks_own_read_gets_no_policy() -> None:
    """``ScopedCluster.isolate`` reads the uid itself, whatever the hook read before it: the scope
    check and the hook's read see the pod, the read right before the create sees another."""
    spy = _Recreated(after=2)
    assert _isolate(spy).perform(_order(WIDE_FORM)) == Outcome(False, "target_recreated")
    assert spy.reads == 3
    assert spy.calls == []


def test_an_identical_policy_of_its_own_is_taken_as_made_and_never_written_again() -> None:
    spy = _spy(errors={POLICIES: Conflict(409, "POST")})
    stored = isolation_policy(SESSION, "agents", WIDE_FORM)
    stored["spec"]["tier"] = "default"
    spy.objects[POLICY_PATH] = stored
    present = (ISOLATION_POLICY_ALREADY_PRESENT, *APPLIED_NOTES[1:])
    assert _isolate(spy).perform(_order(WIDE_FORM)) == Outcome(True, ISOLATION_APPLIED, present)
    assert [method for method, _, _ in spy.calls] == ["POST", "PATCH"]
    assert ("GET", POLICY_PATH) in _methods(spy)


def test_another_policy_under_that_name_is_refused_and_never_overwritten() -> None:
    spy = _spy(errors={POLICIES: Conflict(409, "POST")})
    spy.objects[POLICY_PATH] = isolation_policy(SESSION, "agents", OrderIsolation(NARROW))
    outcome = _isolate(spy).perform(_order(WIDE_FORM))
    assert outcome == Outcome(False, ISOLATION_POLICY_DIFFERS)
    assert [method for method, _, _ in spy.calls] == ["POST"]  # no label, no update


def test_a_refused_create_is_a_clean_failure() -> None:
    spy = _spy(errors={POLICIES: Forbidden(403, "POST")})
    assert _isolate(spy).perform(_order()) == Outcome(False, "api_error_403")
    assert [method for method, _, _ in spy.calls] == ["POST"]


def test_a_create_with_no_usable_answer_may_have_applied() -> None:
    spy = _spy(errors={POLICIES: ApiError(500, "POST")})
    assert _isolate(spy).perform(_order()) == Outcome(False, "partial_api_error_500")
    assert [method for method, _, _ in spy.calls] == ["POST"]


@pytest.mark.parametrize(
    ("isolation", "detail"),
    [
        (WIDE_FORM, PARTIAL_LABEL_FAILED_ISOLATED),
        (OrderIsolation(NARROW), PARTIAL_LABEL_FAILED_NOT_ISOLATED),
    ],
)
def test_a_failed_label_is_partial_isolated_only_if_wide(
    isolation: OrderIsolation, detail: str
) -> None:
    spy = _spy(errors={POD_PATH: Unprocessable(422, "PATCH")})
    outcome = _isolate(spy).perform(_order(isolation))
    assert outcome == Outcome(
        False,
        detail,
        (ISOLATION_POLICY_APPLIED, ESTABLISHED_CONNECTIONS_MAY_PERSIST, ISOLATION_NOT_VERIFIED),
    )
    assert [method for method, _, _ in spy.calls] == ["POST", "PATCH", "PATCH"]


def test_a_cancel_after_the_isolation_reports_canceled_partial() -> None:
    clocks = _Clocks()
    spy = _spy()
    actuator = _isolate(spy, clocks)
    created = spy.create

    def create_then_cancel(path: str, obj: Any) -> dict[str, Any]:
        answer = created(path, obj)
        if path == POLICIES:
            assert actuator.perform(_envelope(CANCEL_ACTION)) == Outcome(True, "canceled_late")
        return answer

    spy.create = create_then_cancel  # type: ignore[method-assign]
    outcome = actuator.perform(_order(WIDE_FORM))
    assert outcome.ok is False and outcome.detail == "canceled_partial"
    assert ISOLATION_POLICY_APPLIED in outcome.notes
    assert QUARANTINE_LABEL_APPLIED not in outcome.notes
    assert [method for method, _, _ in spy.calls] == ["POST"]


def test_a_deadline_after_the_isolation_is_partial() -> None:
    clocks = _Clocks()
    spy = _spy()
    created = spy.create

    def create_then_wait(path: str, obj: Any) -> dict[str, Any]:
        answer = created(path, obj)
        if path == POLICIES:
            clocks.advance(21)
        return answer

    spy.create = create_then_wait  # type: ignore[method-assign]
    outcome = _isolate(spy, clocks).perform(_order(WIDE_FORM))
    assert outcome.detail == "partial_deadline_exceeded"
    assert ISOLATION_POLICY_APPLIED in outcome.notes


@pytest.mark.parametrize("phase", ["Failed", "Succeeded"])
def test_an_ended_target_gets_the_wide_policy_and_no_label(phase: str) -> None:
    """ADR-016 amendment: an evicted target keeps its object and uid in ``Failed``; the wide
    policy covers its replacement, the label is not applicable, and nothing is verified here."""
    spy = _spy(phase)
    outcome = _isolate(spy).perform(_order(WIDE_FORM))
    assert outcome == Outcome(
        True,
        ISOLATION_APPLIED,
        (
            ISOLATION_POLICY_APPLIED,
            TARGET_ENDED,
            LABEL_NOT_APPLICABLE,
            ESTABLISHED_CONNECTIONS_MAY_PERSIST,
            ISOLATION_NOT_VERIFIED,
        ),
    )
    assert [method for method, _, _ in spy.calls] == ["POST"]


def test_an_ended_target_in_the_narrow_form_gets_nothing() -> None:
    """The narrow policy would select no pod: nothing is applied, and the evidence says why."""
    spy = _spy("Failed")
    assert _isolate(spy).perform(_order()) == Outcome(False, TARGET_ENDED)
    assert spy.calls == []


def test_the_policy_is_created_only_after_the_rights_and_scope_checks() -> None:
    spy = _spy(review={"status": {"allowed": False}})
    assert _isolate(spy).perform(_order(WIDE_FORM)) == Outcome(False, "contain_not_bound")
    assert spy.calls == []


def test_outcome_notes_are_bounded_codes() -> None:
    assert Outcome(True, "x", ("a_b",)).notes == ("a_b",)
    assert Outcome(True, "x").notes == ()
    from bladerunner.k8s.actuator import MAX_NOTES

    assert MAX_NOTES == 24  # a suspend: the pins, the isolation and the stop (b9)
    too_many = tuple(f"n{i}" for i in range(MAX_NOTES + 1))
    for notes in (("Bad",), ("a", "a"), too_many, ["a"]):
        with pytest.raises(ValueError):
            Outcome(True, "x", notes)  # type: ignore[arg-type]
