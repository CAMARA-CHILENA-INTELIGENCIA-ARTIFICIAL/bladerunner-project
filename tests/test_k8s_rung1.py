# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The action ``suspend`` of rung 1 at the actuator (TASK-016; ADR-013 item 1, ADR-016 item 5,
D10).

It pins the controllers the order names, isolates (the session's policy, then the quarantine
label), reads the isolation back, and only then suspends, if that is achievable. A pin that fails
is recorded and does not stop the isolation; an isolation that is not in place stops before any
stopper. The answer is ``suspended_and_isolated`` only when the stopper said stopped;
``isolated_not_suspended`` otherwise, with the suspension's code: a stopper that was not achievable,
unverified, or refused never says rung 1. Every result after which a stopper may have run says
``signal_sent``, so that the release sends ``cont``. The pins' prior values travel as notes."""

from __future__ import annotations

import copy
from collections.abc import Mapping
from typing import Any

import pytest

from bladerunner.k8s import pins, suspend
from bladerunner.k8s.actuator import ContainActuator, Outcome
from bladerunner.k8s.client import ApiError, Forbidden, KubeError, NotFound, TransportError
from bladerunner.k8s.isolate import (
    ESTABLISHED_CONNECTIONS_MAY_PERSIST,
    ISOLATE_NETWORK,
    ISOLATION_NOT_VERIFIED,
    ISOLATION_POLICY_APPLIED,
    PARTIAL_LABEL_FAILED_NOT_ISOLATED,
    QUARANTINE_LABEL_APPLIED,
    TARGET_ENDED,
)
from bladerunner.k8s.suspend import SuspendSettings
from bladerunner.policy import suspension
from bladerunner.policy.capability import (
    SUSPEND_ACTION,
    SUSPEND_ORDER_TTL_S,
    WIDE,
    OrderIsolation,
    OrderObject,
    OrderScope,
)
from tests.k8s_fakes import ContainSpy
from tests.test_k8s_contain import (
    DEPLOY_PATH,
    FULL,
    HASH,
    HPA_PATH,
    K_ACT,
    NOW,
    POD,
    POD_PATH,
    SESSION,
    UID,
    _Clocks,
    _envelope,
    _objects,
)
from tests.test_k8s_rung_pins import _apply
from tests.test_k8s_suspend import IMAGE, _terminated

POLICIES = "/apis/crd.projectcalico.org/v1/namespaces/agents/networkpolicies"
POLICY_PATH = f"{POLICIES}/br-{SESSION}-isolate"
EPHEMERAL_PATH = POD_PATH + "/ephemeralcontainers"
SETTINGS = SuspendSettings(stopper_image=IMAGE, ptrace_scope=1)
POD_ONLY = OrderScope(OrderObject(POD.name, UID))


class Rung1Spy(ContainSpy):
    """The actuator's client for one pod of a Deployment with an HPA. Each patch applies to the
    object it names, as the API does (uid test included); a create stores the Calico policy. The
    stopper, once attached, ends with ``exit_code`` (``None``: it stays running). ``errors``
    answers a write by its path, once; ``policy_read`` replaces the answer to a read of the
    policy once it was created (a policy that changed, or a 404). ``owned=False``: a bare pod."""

    def __init__(
        self,
        *,
        share: bool = True,
        phase: str = "Running",
        exit_code: int | None = 7,
        errors: Mapping[str, BaseException] | None = None,
        policy_read: object = None,
        owned: bool = True,
        review: object = None,
    ) -> None:
        found = _objects()
        found[DEPLOY_PATH]["spec"] = {}
        pod = found[POD_PATH]
        if not owned:
            del pod["metadata"]["ownerReferences"]
        pod["metadata"]["labels"] = {"app": "agent", "pod-template-hash": HASH}
        pod["spec"] = {
            "securityContext": {"runAsNonRoot": True, "runAsUser": 10010, "runAsGroup": 10010},
            "containers": [{"name": "agent", "image": "agent@sha256:" + "b" * 64}],
        }
        if share:
            pod["spec"]["shareProcessNamespace"] = True
        pod["status"] = {
            "phase": phase,
            "conditions": [{"type": "Ready", "status": "True"}],
        }
        super().__init__(objects=found, review=review)
        self.exit_code = exit_code
        self.once = dict(errors or {})
        self.policy_read = policy_read
        self.attached: str | None = None

    def get(self, path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]:
        if path == POLICY_PATH and self.policy_read is not None and path in self.objects:
            self.record("GET", path, query)
            if isinstance(self.policy_read, BaseException):
                raise self.policy_read
            return copy.deepcopy(self.policy_read)  # type: ignore[arg-type]
        if path == POD_PATH and self.attached is not None:
            pod = self.objects[POD_PATH]
            assert isinstance(pod, dict)
            state = {"running": {}} if self.exit_code is None else _terminated(self.exit_code)
            pod["status"]["ephemeralContainerStatuses"] = [{"name": self.attached, "state": state}]
        return copy.deepcopy(super().get(path, query))

    def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
        self.calls.append(("PATCH", path, ops))
        self.record("PATCH", path, ops)
        if path in self.once:
            raise self.once.pop(path)
        if path == EPHEMERAL_PATH:
            pod = self.objects[POD_PATH]
            assert isinstance(pod, dict)
            pod = _apply(pod, ops)
            self.objects[POD_PATH] = pod
            self.attached = str(pod["spec"]["ephemeralContainers"][-1]["name"])
            return copy.deepcopy(pod)
        stored = self.objects[path]
        assert isinstance(stored, dict)
        self.objects[path] = _apply(stored, ops)
        return copy.deepcopy(self.objects[path])  # type: ignore[return-value]

    def writes(self) -> list[tuple[str, str]]:
        return [(method, path) for method, path, _ in self.calls]


def _hpa_behavior(spy: Rung1Spy) -> None:
    hpa = spy.objects[HPA_PATH]
    assert isinstance(hpa, dict)
    hpa["spec"]["behavior"] = {
        "scaleUp": {"selectPolicy": "Max"},
        "scaleDown": {"selectPolicy": "Min"},
    }


def _actuator(spy: ContainSpy, settings: SuspendSettings = SETTINGS) -> ContainActuator:
    clocks = _Clocks()
    return ContainActuator(
        spy,
        K_ACT,
        clock=lambda: clocks.wall,
        monotonic=lambda: clocks.mono,
        suspend=settings,
    )


def _suspend(
    spy: ContainSpy,
    *,
    scope: OrderScope = FULL,
    isolation: OrderIsolation | None = None,
    settings: SuspendSettings = SETTINGS,
) -> Outcome:
    envelope = _envelope(SUSPEND_ACTION, scope, isolation, now=NOW, ttl_s=SUSPEND_ORDER_TTL_S)
    return _actuator(spy, settings).perform(envelope)


ISOLATED = (ISOLATION_POLICY_APPLIED, QUARANTINE_LABEL_APPLIED, ESTABLISHED_CONNECTIONS_MAY_PERSIST)
# The pins of a pod of a Deployment with an HPA that has no behaviour (ADR-013 item 1's order).
PINS = (
    pins.DEPLOYMENT_PINNED,
    pins.DEPLOYMENT_PRIOR_UNPAUSED,
    pins.HPA_PINNED,
    pins.HPA_PRIOR_NO_BEHAVIOR,
    pins.PIN_REPLICASET_NOT_ADMITTED,
)


# --- the order of the steps ------------------------------------------------------------------


def test_suspend_isolates_first_and_reports_isolated_when_not_achievable() -> None:
    """D10 on a pod whose agent would be PID 1: the pins, then the policy and the label, then the
    isolation read back; the stopper is not achievable, so nothing is attached, and the answer is
    rung 2's, with the reason."""
    spy = Rung1Spy(share=False)
    outcome = _suspend(spy)
    assert outcome == Outcome(
        True,
        suspension.ISOLATED_NOT_SUSPENDED,
        (
            *PINS,
            *ISOLATED,
            suspension.ISOLATION_OBJECTS_IN_PLACE,
            suspend.SUSPEND_NOT_ACHIEVABLE_PID1,
        ),
    )
    assert spy.writes() == [
        ("PATCH", DEPLOY_PATH),
        ("PATCH", HPA_PATH),
        ("POST", POLICIES),
        ("PATCH", POD_PATH),
    ]
    pod = spy.objects[POD_PATH]
    assert isinstance(pod, dict)
    assert pod["metadata"]["labels"]["bladerunner.io/quarantine"] == SESSION
    assert "ephemeralContainers" not in pod["spec"]
    assert suspension.SIGNAL_SENT not in outcome.notes


def test_suspend_pins_isolates_and_then_suspends() -> None:
    """The whole sequence on a pod that shares its process namespace, in ADR-013 item 1's order:
    the Deployment, the HPA (both directions ``Disabled``, its prior policies as a note), the
    ReplicaSet's declaration; the isolation; the stopper last, after the isolation was read back.
    Its stop (7 with the pause process) is rung 1's."""
    spy = Rung1Spy(exit_code=7)
    _hpa_behavior(spy)
    outcome = _suspend(spy)
    assert outcome == Outcome(
        True,
        suspension.SUSPENDED_AND_ISOLATED,
        (
            pins.DEPLOYMENT_PINNED,
            "deployment_prior_unpaused",
            pins.HPA_PINNED,
            "hpa_prior_up_max_down_min",
            pins.PIN_REPLICASET_NOT_ADMITTED,
            *ISOLATED,
            suspension.ISOLATION_OBJECTS_IN_PLACE,
            suspend.SUSPEND_STOPPED_PID1_PAUSE,
            suspension.SIGNAL_SENT,
        ),
    )
    assert spy.writes() == [
        ("PATCH", DEPLOY_PATH),
        ("PATCH", HPA_PATH),
        ("POST", POLICIES),
        ("PATCH", POD_PATH),
        ("PATCH", EPHEMERAL_PATH),
    ]
    reads = [path for method, path, _ in spy.trace if method == "GET"]
    label = spy.trace.index(("PATCH", POD_PATH, spy.calls[3][2]))
    stopper = spy.trace.index(("PATCH", EPHEMERAL_PATH, spy.calls[4][2]))
    between = [path for method, path, _ in spy.trace[label:stopper] if method == "GET"]
    assert POLICY_PATH in between and POD_PATH in between  # the isolation read back
    assert POLICY_PATH in reads
    hpa = spy.objects[HPA_PATH]
    assert isinstance(hpa, dict)
    behavior = hpa["spec"]["behavior"]
    assert (
        behavior["scaleUp"]["selectPolicy"] == behavior["scaleDown"]["selectPolicy"] == "Disabled"
    )
    assert suspension.reached_rung_1(outcome.ok, outcome.detail, outcome.notes)


def test_suspend_on_a_bare_pod_pins_nothing() -> None:
    spy = Rung1Spy(exit_code=0, owned=False)
    outcome = _suspend(spy, scope=POD_ONLY)
    assert outcome.detail == suspension.SUSPENDED_AND_ISOLATED
    assert outcome.notes == (
        *ISOLATED,
        suspension.ISOLATION_OBJECTS_IN_PLACE,
        suspend.SUSPEND_STOPPED,
        suspension.SIGNAL_SENT,
    )
    assert spy.writes() == [("POST", POLICIES), ("PATCH", POD_PATH), ("PATCH", EPHEMERAL_PATH)]


@pytest.mark.parametrize("error", [Forbidden(403, "PATCH"), TransportError("lost")])
def test_a_failed_pin_is_recorded_and_does_not_stop_the_isolation(error: KubeError) -> None:
    spy = Rung1Spy(share=False, errors={DEPLOY_PATH: error})
    outcome = _suspend(spy)
    assert outcome.ok and outcome.detail == suspension.ISOLATED_NOT_SUSPENDED
    assert outcome.notes[:4] == (
        pins.DEPLOYMENT_PIN_FAILED,
        pins.HPA_PINNED,
        pins.HPA_PRIOR_NO_BEHAVIOR,
        pins.PIN_REPLICASET_NOT_ADMITTED,
    )
    assert ("POST", POLICIES) in spy.writes() and ("PATCH", POD_PATH) in spy.writes()


def test_a_failure_with_no_pin_tried_has_no_notes() -> None:
    spy = Rung1Spy(owned=False)
    spy.errors[POLICIES] = ApiError(500, "POST")
    assert _suspend(spy, scope=POD_ONLY) == Outcome(False, "partial_api_error_500")


def test_a_pin_refused_for_its_own_object_does_not_stop_the_isolation() -> None:
    """Lb9 review m2: the Deployment recreated between the scope's check and its pin (another
    uid) refuses that pin only; the pod's scope was checked, so the pod is still isolated."""
    spy = Rung1Spy(share=False)
    real_get = spy.get
    reads: list[str] = []

    def get(path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]:
        found = real_get(path, query)
        if path == DEPLOY_PATH:
            reads.append(path)
            if len(reads) > 1:  # the pin's own read, after the scope's check
                found["metadata"]["uid"] = "recreated"
        return found

    spy.get = get  # type: ignore[method-assign]
    outcome = _suspend(spy)
    assert outcome.ok and outcome.detail == suspension.ISOLATED_NOT_SUSPENDED
    assert outcome.notes[0] == pins.DEPLOYMENT_PIN_FAILED
    assert ("POST", POLICIES) in spy.writes() and ("PATCH", POD_PATH) in spy.writes()
    assert ("PATCH", DEPLOY_PATH) not in spy.writes()


def test_a_scope_refused_at_its_check_still_stops_everything_before_any_pin() -> None:
    spy = Rung1Spy()
    deployment = spy.objects[DEPLOY_PATH]
    assert isinstance(deployment, dict)
    deployment["metadata"]["uid"] = "another"
    outcome = _suspend(spy)
    assert outcome == Outcome(False, "scope_mismatch")
    assert spy.writes() == []


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (Forbidden(403, "PATCH"), pins.HPA_PIN_REFUSED),
        (TransportError("lost"), pins.HPA_PIN_FAILED),
    ],
)
def test_an_hpa_not_pinned_is_never_rung_1(error: KubeError, code: str) -> None:
    """Lb9 security I1: an HPA scales a paused Deployment. A suspension of a pod whose HPA was not
    pinned still stops it, but says ``scale_not_pinned``: never rung 1."""
    spy = Rung1Spy(exit_code=7, errors={HPA_PATH: error})
    outcome = _suspend(spy)
    assert outcome.ok and outcome.detail == suspension.SUSPENDED_AND_ISOLATED
    assert code in outcome.notes and suspension.SCALE_NOT_PINNED in outcome.notes
    assert not suspension.reached_rung_1(outcome.ok, outcome.detail, outcome.notes)
    assert suspension.SIGNAL_SENT in outcome.notes


def test_an_hpa_that_is_gone_needs_no_pin() -> None:
    spy = Rung1Spy(exit_code=7)
    del spy.objects[HPA_PATH]
    outcome = _suspend(spy)
    assert pins.HPA_PIN_NOT_APPLICABLE in outcome.notes
    assert suspension.SCALE_NOT_PINNED not in outcome.notes
    assert suspension.reached_rung_1(outcome.ok, outcome.detail, outcome.notes)


@pytest.mark.parametrize(
    ("errors", "detail"),
    [
        ({POLICIES: ApiError(500, "POST")}, "partial_api_error_500"),
        ({POLICIES: TransportError("lost")}, "partial_api_unreachable"),
    ],
)
def test_a_failure_after_the_pins_keeps_their_prior_values(
    errors: Mapping[str, BaseException], detail: str
) -> None:
    """Lb9 review I1: an exception after the Deployment was paused keeps the pins' notes, prior
    values included, for the release."""
    spy = Rung1Spy()
    spy.errors.update(errors)  # the create of the policy (ContainSpy)
    _hpa_behavior(spy)
    outcome = _suspend(spy)
    assert not outcome.ok and outcome.detail == detail
    assert outcome.notes[:5] == (
        pins.DEPLOYMENT_PINNED,
        pins.DEPLOYMENT_PRIOR_UNPAUSED,
        pins.HPA_PINNED,
        "hpa_prior_up_max_down_min",
        pins.PIN_REPLICASET_NOT_ADMITTED,
    )
    deployment = spy.objects[DEPLOY_PATH]
    assert isinstance(deployment, dict) and deployment["spec"]["paused"] is True
    assert ("PATCH", EPHEMERAL_PATH) not in spy.writes()


# --- what the suspension says ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("exit_code", "code"),
    [
        (4, suspend.SUSPEND_NOT_HELD_NO_EVIDENCE),
        (6, suspend.SUSPEND_NOT_HELD_FORK_RACE),
        (8, suspend.SUSPEND_NOT_ACHIEVABLE_OTHER_UID),
        (9, suspend.SUSPEND_NOT_HELD_WAKE_ARMED),
        (10, suspend.SUSPEND_STOPPER_STALE),
        (137, suspend.SUSPEND_STOPPER_KILLED),
        (1, suspend.SUSPEND_STOPPER_EXIT_UNKNOWN),
        (None, suspend.SUSPEND_STOPPER_TIMEOUT),
    ],
)
def test_a_suspension_that_did_not_stop_is_never_rung_1_and_says_a_signal_was_sent(
    exit_code: int | None, code: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exit 8 included: the stopper stopped the agent's uid before it saw the other one, so the
    release must send ``cont`` although the rung is 2 (Lb8 security m3)."""
    monkeypatch.setattr(suspend, "STOPPER_WAIT_S", 0.0)
    spy = Rung1Spy(exit_code=exit_code)
    outcome = _suspend(spy)
    assert outcome.ok and outcome.detail == suspension.ISOLATED_NOT_SUSPENDED
    assert outcome.notes[-2:] == (code, suspension.SIGNAL_SENT)


def test_a_refused_stopper_is_rung_2_and_sent_no_signal() -> None:
    """A namespace without the restricted standard: the admission policy refuses the stopper
    (``FAILED``), which is never rung 1 (Lb8 review M2)."""
    spy = Rung1Spy(errors={EPHEMERAL_PATH: Forbidden(403, "PATCH")})
    outcome = _suspend(spy)
    assert outcome.ok and outcome.detail == suspension.ISOLATED_NOT_SUSPENDED
    assert outcome.notes[-1] == suspend.SUSPEND_ATTACH_REFUSED
    assert suspension.SIGNAL_SENT not in outcome.notes


def test_a_suspension_without_ptrace_scope_declared_is_not_achievable() -> None:
    spy = Rung1Spy()
    outcome = _suspend(spy, settings=SuspendSettings(stopper_image=IMAGE, ptrace_scope=0))
    assert outcome.detail == suspension.ISOLATED_NOT_SUSPENDED
    assert outcome.notes[-1] == suspend.SUSPEND_NOT_ACHIEVABLE_PTRACE_SCOPE
    assert ("PATCH", EPHEMERAL_PATH) not in spy.writes()


# --- an isolation that is not in place stops before the stopper ------------------------------


def test_a_failed_label_stops_before_the_suspension() -> None:
    spy = Rung1Spy(errors={POD_PATH: Forbidden(403, "PATCH")}, owned=False)
    outcome = _suspend(spy, scope=POD_ONLY)
    assert not outcome.ok and outcome.detail == PARTIAL_LABEL_FAILED_NOT_ISOLATED
    assert outcome.notes[-1] == suspension.SUSPEND_NOT_ATTEMPTED
    assert ("PATCH", EPHEMERAL_PATH) not in spy.writes()


@pytest.mark.parametrize("answer", ["changed", "gone", "error"])
def test_an_isolation_that_does_not_read_back_is_partial_and_attaches_nothing(
    answer: str,
) -> None:
    changed = {
        "metadata": {
            "name": f"br-{SESSION}-isolate",
            "labels": {"bladerunner.io/session": SESSION},
        },
        "spec": {"order": 10, "selector": "all()", "types": ["Ingress", "Egress"]},
    }
    read: object = {
        "changed": changed,
        "gone": NotFound(404, "GET"),
        "error": ApiError(500, "GET"),
    }[answer]
    spy = Rung1Spy(policy_read=read, owned=False)
    outcome = _suspend(spy, scope=POD_ONLY)
    assert outcome == Outcome(
        False,
        "partial_" + suspension.ISOLATION_NOT_IN_PLACE,
        (*ISOLATED, ISOLATION_NOT_VERIFIED, suspension.SUSPEND_NOT_ATTEMPTED),
    )
    assert ("PATCH", EPHEMERAL_PATH) not in spy.writes()


def test_a_label_removed_before_the_read_back_is_not_in_place() -> None:
    spy = Rung1Spy(owned=False)
    real_get = spy.get

    def get(path: str, query: Mapping[str, str] | None = None) -> dict[str, Any]:
        found = real_get(path, query)
        if path == POD_PATH and any(p == POLICY_PATH for _, p, _ in spy.trace):
            found["metadata"]["labels"].pop("bladerunner.io/quarantine", None)
        return found

    spy.get = get  # type: ignore[method-assign]
    outcome = _suspend(spy, scope=POD_ONLY)
    assert outcome.detail == "partial_" + suspension.ISOLATION_NOT_IN_PLACE
    assert ("PATCH", EPHEMERAL_PATH) not in spy.writes()


def test_a_pod_being_deleted_is_not_in_place() -> None:
    spy = Rung1Spy(owned=False)
    pod = spy.objects[POD_PATH]
    assert isinstance(pod, dict)
    pod["metadata"]["deletionTimestamp"] = "2026-12-19T00:00:00Z"
    outcome = _suspend(spy, scope=POD_ONLY)
    assert outcome.detail == "partial_" + suspension.ISOLATION_NOT_IN_PLACE
    assert ("PATCH", EPHEMERAL_PATH) not in spy.writes()


def test_an_ended_target_gets_the_wide_isolation_and_no_suspension() -> None:
    spy = Rung1Spy(phase="Failed")
    outcome = _suspend(spy, isolation=OrderIsolation(WIDE, HASH))
    assert outcome.ok
    assert TARGET_ENDED in outcome.notes
    assert outcome.notes[-1] == suspend.SUSPEND_NOT_APPLICABLE
    assert outcome.detail != suspension.SUSPENDED_AND_ISOLATED
    assert ("PATCH", EPHEMERAL_PATH) not in spy.writes()
    assert ("PATCH", POD_PATH) not in spy.writes()


def test_a_scope_that_fails_its_check_writes_nothing() -> None:
    spy = Rung1Spy(review={"status": {"allowed": False}})
    outcome = _suspend(spy)
    assert outcome == Outcome(False, "contain_not_bound")
    assert spy.writes() == []


# --- the actuator and its settings -----------------------------------------------------------


def test_the_contain_actuator_runs_both_rung_actions_and_their_release() -> None:
    assert ContainActuator.actions == {ISOLATE_NETWORK, SUSPEND_ACTION, "release_containment"}
    spy = Rung1Spy(owned=False)
    isolated = _actuator(spy).perform(_envelope(ISOLATE_NETWORK, POD_ONLY, now=NOW))
    assert isolated.ok and ISOLATION_NOT_VERIFIED in isolated.notes
    assert ("PATCH", EPHEMERAL_PATH) not in spy.writes()


def test_the_contain_actuator_needs_its_suspend_settings() -> None:
    with pytest.raises(ValueError):
        ContainActuator(Rung1Spy(), K_ACT)
    with pytest.raises(ValueError):
        ContainActuator(Rung1Spy(), K_ACT, suspend=object())  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "fields",
    [
        {"stopper_image": "bladerunner-pod-stopper:latest", "ptrace_scope": 1},
        {"stopper_image": "other@sha256:" + "a" * 64, "ptrace_scope": 1},
        {"stopper_image": IMAGE, "ptrace_scope": True},
        {"stopper_image": IMAGE, "ptrace_scope": -1},
        {"stopper_image": IMAGE, "ptrace_scope": 4},
        {"stopper_image": IMAGE, "ptrace_scope": "1"},
    ],
)
def test_suspend_settings_fail_closed(fields: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        SuspendSettings(**fields)


def test_ptrace_scope_is_declared_from_one() -> None:
    assert not SuspendSettings(stopper_image=IMAGE, ptrace_scope=0).ptrace_scope_declared
    for scope in (1, 2, 3):
        assert SuspendSettings(stopper_image=IMAGE, ptrace_scope=scope).ptrace_scope_declared


# --- the verb says when a signal may have been sent ------------------------------------------


def test_the_suspend_result_says_when_a_stopper_may_have_signalled() -> None:
    from tests.test_k8s_suspend import Clock, StopperSpy, _cluster, _pod

    def result(spy: StopperSpy, **options: Any) -> suspend.SuspendResult:
        clock = Clock()
        return suspend.suspend_sigstop_result(
            _cluster(spy),
            SESSION,
            image=IMAGE,
            ptrace_scope_declared=True,
            pause=clock.pause,
            clock=clock,
            **options,
        )

    assert result(StopperSpy(_pod(), [_terminated(0)])) == suspend.SuspendResult(
        suspend.SUSPEND_STOPPED, True
    )
    assert result(StopperSpy(_pod(), [_terminated(8)])) == suspend.SuspendResult(
        suspend.SUSPEND_NOT_ACHIEVABLE_OTHER_UID, True
    )
    assert result(StopperSpy(_pod(shareProcessNamespace=False))) == suspend.SuspendResult(
        suspend.SUSPEND_NOT_ACHIEVABLE_PID1, False
    )
    refused = StopperSpy(_pod(), attach_error=Forbidden(403, "PATCH"))
    assert result(refused) == suspend.SuspendResult(suspend.SUSPEND_ATTACH_REFUSED, False)
    lost = StopperSpy(_pod(), [{}], attach_error=KubeError("lost"), applied_anyway=True)
    assert result(lost, wait_s=0.0).signal_sent is True
    live = _pod(
        ephemeralContainers=[{"name": f"br-stop-{SESSION}-1"}],
    )
    live["status"]["ephemeralContainerStatuses"] = [
        {"name": f"br-stop-{SESSION}-1", "state": {"running": {}}}
    ]
    assert result(StopperSpy(live)) == suspend.SuspendResult(suspend.SUSPEND_STOPPER_LIVE, True)
    assert (
        suspend.suspend_sigstop(
            _cluster(StopperSpy(_pod())), SESSION, image=IMAGE, ptrace_scope_declared=False
        )
        == suspend.SUSPEND_NOT_ACHIEVABLE_PTRACE_SCOPE
    )


def test_a_suspension_says_the_scale_its_pins_found() -> None:
    """The release compares them: a change made meanwhile by somebody else is said."""
    spy = Rung1Spy(exit_code=7)
    _hpa_behavior(spy)
    for path, scale in ((DEPLOY_PATH, {"replicas": 2}), (HPA_PATH, {"maxReplicas": 5})):
        found = spy.objects[path]
        assert isinstance(found, dict)
        found["spec"].update(scale)
    outcome = _suspend(spy)
    assert outcome.ok and {"deployment_replicas_2", "hpa_bounds_1_5"} <= set(outcome.notes)


# --- the pins' prior values travel as notes --------------------------------------------------


@pytest.mark.parametrize(
    ("result", "note"),
    [
        (pins.PinResult(pins.DEPLOYMENT_PINNED, False), "deployment_prior_unpaused"),
        (pins.PinResult(pins.DEPLOYMENT_PIN_UNVERIFIED, True), "deployment_prior_paused"),
        (pins.PinResult(pins.HPA_PINNED, {}), "hpa_prior_no_behavior"),
        (
            pins.PinResult(pins.HPA_PINNED, {"scaleUp": "Disabled", "scaleDown": "Max"}),
            "hpa_prior_up_disabled_down_max",
        ),
        (pins.PinResult(pins.DEPLOYMENT_PIN_PRESENT, None), None),
        (pins.PinResult(pins.HPA_PIN_FAILED, None), None),
        (pins.PinResult(pins.PIN_REPLICASET_NOT_ADMITTED, None), None),
    ],
)
def test_a_pin_prior_value_is_a_note_that_reads_back(
    result: pins.PinResult, note: str | None
) -> None:
    assert pins.prior_note(result) == note
    if note is not None:
        assert pins.prior_of(note) == result.prior


def test_a_note_that_is_no_prior_value_reads_as_none() -> None:
    for note in ("deployment_prior_maybe", "hpa_prior_up_max", "hpa_prior_up_x_down_max", "x"):
        assert pins.prior_of(note) is None


def test_the_suspend_vocabulary_agrees_with_the_verb() -> None:
    """``policy.suspension`` (which the engine reads) and ``k8s.suspend`` name the same codes."""
    assert suspension.STOPPED_CODES == suspend.STOPPED
    assert suspension.FAILED_CODES == suspend.FAILED
    for code in suspend.NOT_ACHIEVABLE:
        assert suspension.classify(code) == suspension.NOT_ACHIEVABLE
    for code in suspend.UNVERIFIED:
        assert suspension.classify(code) == suspension.UNVERIFIED
    for code in suspend.FAILED:
        assert suspension.classify(code) == suspension.FAILED
    assert suspension.classify(suspend.SUSPEND_NOT_APPLICABLE) == suspension.NOT_APPLICABLE
    assert suspension.classify(suspension.SUSPEND_NOT_ATTEMPTED) == suspension.NOT_ATTEMPTED
    assert suspension.classify(None) == suspension.UNVERIFIED
    assert suspension.SCALE_NOT_PINNED == "scale_not_pinned"
    assert suspension.ISOLATION_OBJECTS_IN_PLACE == "isolation_objects_in_place"
    assert not hasattr(suspension, "ISOLATION_IN_PLACE")  # it said more than was read back
    # The session checks what ``containment_verified`` may say without importing policy.
    from bladerunner.hunt.engine_gate import SUSPENSIONS

    assert SUSPENSIONS == suspension.RECORDED
