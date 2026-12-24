# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``release_containment`` in the actuator process (ADR-016 item 9): its order, what each step
counts as done, and what it leaves when it cannot go on."""

from __future__ import annotations

import copy
from collections.abc import Callable, Sequence
from typing import Any

import pytest

from bladerunner.k8s import contain, pins, suspend
from bladerunner.k8s.actuator import ContainActuator, Outcome
from bladerunner.k8s.client import ApiError, Forbidden, KubeError, NotFound, Unprocessable
from bladerunner.k8s.isolate import isolation_policy
from bladerunner.policy import release as vocabulary
from bladerunner.policy.capability import (
    CANCEL_ACTION,
    KIND_ACT,
    NARROW,
    SUSPEND_ORDER_TTL_S,
    WIDE,
    OrderIsolation,
    OrderRelease,
    OrderScope,
    new_order,
    sign_order,
)
from tests.test_k8s_contain import (
    DEPLOY_PATH,
    FULL,
    HASH,
    HPA_PATH,
    K_ACT,
    NOW,
    POD,
    POD_PATH,
    RS_PATH,
    SESSION,
    UID,
    _Clocks,
    _objects,
)
from tests.test_k8s_rung_pins import KEY, PatchingSpy, _apply

LABEL = "bladerunner.io/quarantine"
POLICY_PATH = (
    f"/apis/crd.projectcalico.org/v1/namespaces/agents/networkpolicies/br-{SESSION}-isolate"
)
EPHEMERAL_PATH = f"{POD_PATH}/ephemeralcontainers"
SETTINGS = suspend.SuspendSettings("bladerunner-pod-stopper@sha256:" + "a" * 64, 1)
STOP, CONT = f"br-stop-{SESSION}-1", f"br-cont-{SESSION}-1"
PRIORS = ("deployment_prior_unpaused", "hpa_prior_up_max_down_min")
WHOLE = (
    "resume_sent",
    "resume_unverified",
    "isolation_policy_released",
    "quarantine_label_released",
    "gitops_not_needed",
    "deployment_replicas_1",
    "deployment_released",
    "hpa_released",
)


def ended(code: int = 0, started: str = "10:00:00", finished: str = "10:00:05") -> dict[str, Any]:
    day = "2027-01-15T"
    return {
        "terminated": {
            "exitCode": code,
            "startedAt": f"{day}{started}Z",
            "finishedAt": f"{day}{finished}Z",
        }
    }


RUNNING: dict[str, Any] = {"running": {"startedAt": "2027-01-15T10:00:00Z"}}


class Cluster(PatchingSpy):
    """What a rung 1 left on the cluster. ``resumes`` are the states the resume container goes
    through, one per read of the pod (the last one repeats)."""

    def __init__(self, isolation: OrderIsolation | None = None) -> None:
        objects: dict[str, Any] = _objects()
        pod = objects[POD_PATH]
        pod["metadata"]["labels"] = {LABEL: SESSION, "app": "agent"}
        pod["spec"] = {
            "shareProcessNamespace": True,
            "securityContext": {"runAsUser": 10010, "runAsGroup": 10010},
            "containers": [{"name": "agent"}],
            "ephemeralContainers": [{"name": STOP}],
        }
        pod["status"] = {"phase": "Running"}
        objects[DEPLOY_PATH]["spec"] = {"replicas": 1, "paused": True}
        objects[DEPLOY_PATH]["metadata"]["annotations"] = {KEY: '{"paused":false}'}
        disabled = {"selectPolicy": "Disabled"}
        objects[HPA_PATH]["spec"]["behavior"] = {"scaleUp": disabled, "scaleDown": dict(disabled)}
        objects[HPA_PATH]["metadata"]["annotations"] = {KEY: '{"scaleDown":"Min","scaleUp":"Max"}'}
        policy = isolation_policy(SESSION, "agents", isolation or OrderIsolation(NARROW))
        policy["metadata"]["uid"] = "4444-dddd"
        objects[POLICY_PATH] = policy
        super().__init__(objects=objects, errors={})
        self.states: dict[str, dict[str, Any]] = {STOP: ended()}
        self.resumes = [ended(0, "11:00:00", "11:00:01")]
        self.resumed: str | None = None
        self.delete_errors: list[BaseException] = []
        self.kept = False  # the policy survives its delete
        self.before: Callable[[str, str], None] = lambda method, path: None

    def metadata(self, path: str) -> dict[str, Any]:
        found = self.objects[path]
        assert isinstance(found, dict)
        return found["metadata"]  # type: ignore[no-any-return]

    def spec(self, path: str) -> dict[str, Any]:
        found = self.objects[path]
        assert isinstance(found, dict)
        return found["spec"]  # type: ignore[no-any-return]

    def get(self, path: str, query: Any = None) -> dict[str, Any]:
        self.before("GET", path)
        if path == POD_PATH and path in self.objects and type(self.objects[path]) is dict:
            if self.resumed is not None:
                state = self.resumes.pop(0) if len(self.resumes) > 1 else self.resumes[0]
                self.states[self.resumed] = state
            status = self.objects[path]["status"]  # type: ignore[index]
            status["ephemeralContainerStatuses"] = [
                {"name": name, "state": state} for name, state in self.states.items() if state
            ]
        return copy.deepcopy(super().get(path, query))

    def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
        self.before("PATCH", path)
        if path != EPHEMERAL_PATH:
            return super().patch(path, ops)
        self.calls.append(("PATCH", path, ops))
        self.record("PATCH", path, ops)
        if self.queued.get(path):
            raise self.queued[path].pop(0)
        added: Any = ops[1]["value"]
        added = added[0] if type(added) is list else added  # the first one makes the list
        self.spec(POD_PATH).setdefault("ephemeralContainers", []).append(added)
        self.resumed = added["name"]
        return {}

    def delete(
        self, path: str, *, uid: str | None = None, propagation: str | None = None
    ) -> dict[str, Any]:
        self.before("DELETE", path)
        self.calls.append(("DELETE", path, uid))
        self.record("DELETE", path, uid)
        error = self.delete_errors.pop(0) if self.delete_errors else None
        if isinstance(error, ApiError):
            raise error
        if path not in self.objects:
            raise NotFound(404, "DELETE")
        if not self.kept:
            del self.objects[path]
        if error is not None:
            raise error
        return {}

    def writes(self) -> list[tuple[str, str]]:
        return [(method, path) for method, path, _ in self.calls]


def envelope(
    release: OrderRelease | None = None,
    *,
    isolation: OrderIsolation | None = None,
    scope: OrderScope = FULL,
    action: str = "release_containment",
    decision: str = "dc-2",
) -> bytes:
    cancel = action == CANCEL_ACTION
    order = new_order(
        kind=KIND_ACT,
        session_id=SESSION,
        decision_id=decision,
        action=action,
        target=POD,
        now=NOW,
        ttl_s=30 if cancel else SUSPEND_ORDER_TTL_S,
        scope=None if cancel else scope,
        isolation=None if cancel else isolation or OrderIsolation(NARROW),
        release=None if cancel else release or OrderRelease(True, *PRIORS),
    )
    return sign_order(K_ACT, order)


def actuator(spy: Cluster, clocks: _Clocks | None = None) -> ContainActuator:
    times = clocks or _Clocks()
    made = ContainActuator(
        spy, K_ACT, clock=lambda: times.wall, monotonic=lambda: times.mono, suspend=SETTINGS
    )
    made.release_clock, made.release_pause = lambda: times.mono, times.advance  # type: ignore[assignment]
    return made


def released(spy: Cluster, release: OrderRelease | None = None, **options: Any) -> Outcome:
    return actuator(spy).perform(envelope(release, **options))


def steps(outcome: Outcome) -> list[tuple[str, bool]]:
    read = vocabulary.read_steps(outcome.notes)
    assert read is not None
    return [(str(step["code"]), bool(step["done"])) for step in read.steps]


# --- the order of the release ---------------------------------------------------------------------


def test_release_order_is_cont_policy_label_pins() -> None:
    """ADR-016 item 9: the agent resumes while it is still isolated, and one step opens the
    network."""
    spy = Cluster()
    assert released(spy) == Outcome(True, "containment_released", WHOLE)
    assert spy.writes() == [
        ("PATCH", EPHEMERAL_PATH),
        ("DELETE", POLICY_PATH),
        ("PATCH", POD_PATH),
        ("PATCH", DEPLOY_PATH),
        ("PATCH", HPA_PATH),
    ]
    assert spy.metadata(POD_PATH)["labels"] == {"app": "agent"}
    assert spy.spec(DEPLOY_PATH)["paused"] is False
    assert spy.spec(HPA_PATH)["behavior"] == {
        "scaleUp": {"selectPolicy": "Max"},
        "scaleDown": {"selectPolicy": "Min"},
    }
    assert POLICY_PATH not in spy.objects
    assert KEY not in spy.metadata(DEPLOY_PATH)["annotations"]


def test_the_resume_is_the_admitted_container_and_nothing_else() -> None:
    spy = Cluster()
    released(spy)
    added = spy.calls[0][2][1]["value"]
    assert added == suspend.stopper_container(
        session_id=SESSION,
        action="cont",
        attempt=1,
        image=SETTINGS.stopper_image,
        target_container="agent",
        uid=10010,
        gid=10010,
    )
    assert spy.calls[0][2][0] == {"op": "test", "path": "/metadata/uid", "value": UID}
    assert spy.calls[1][2] == "4444-dddd"  # the policy that was read, and no other


def test_releasing_again_writes_nothing() -> None:
    spy = Cluster()
    released(spy)
    spy.calls.clear()
    again = released(spy)
    assert (again.ok, again.detail) == (True, "containment_released")
    assert steps(again) == [
        ("resume_not_needed", True),
        ("isolation_policy_absent", True),
        ("quarantine_label_absent", True),
        ("gitops_not_needed", True),
        ("deployment_pin_absent", True),
        ("hpa_pin_absent", True),
    ]
    assert spy.calls == []


def test_release_after_a_partial_apply_converges() -> None:
    """Only the policy landed: what was never done is nothing to undo."""
    spy = Cluster()
    del spy.metadata(POD_PATH)["labels"][LABEL]
    spy.spec(POD_PATH)["ephemeralContainers"] = []
    spy.states.clear()
    for path in (DEPLOY_PATH, HPA_PATH):
        spy.metadata(path)["annotations"].clear()
    spy.spec(DEPLOY_PATH)["paused"] = False
    spy.spec(HPA_PATH)["behavior"]["scaleUp"] = {"selectPolicy": "Max"}
    outcome = released(spy, OrderRelease(False))
    assert outcome.ok
    assert [code for code, _ in steps(outcome)] == [
        "resume_not_needed",
        "isolation_policy_released",
        "quarantine_label_absent",
        "gitops_not_needed",
        "deployment_pin_absent",
        "hpa_pin_absent",
    ]
    assert spy.writes() == [("DELETE", POLICY_PATH)]


def test_a_release_stops_at_the_first_step_that_is_not_done() -> None:
    """The network never opens on an agent that was not resumed."""
    spy = Cluster()
    spy.resumes = [ended(3)]
    outcome = released(spy)
    assert (outcome.ok, outcome.detail) == (False, "partial_release_not_complete")
    assert outcome.notes == ("resume_sent", "resume_not_done")
    assert spy.writes() == [("PATCH", EPHEMERAL_PATH)]
    assert POLICY_PATH in spy.objects


def test_both_pins_are_tried_even_if_the_first_fails() -> None:
    spy = Cluster()
    spy.queued[DEPLOY_PATH] = [Forbidden(403, "PATCH")]
    outcome = released(spy)
    assert not outcome.ok
    assert steps(outcome)[4:] == [("deployment_release_failed", False), ("hpa_released", True)]


# --- the resume -----------------------------------------------------------------------------------


def test_a_stopper_that_the_evidence_missed_is_resumed_all_the_same() -> None:
    """A timeout or a lost answer says nothing of the signal: the pod's own containers do."""
    spy = Cluster()
    assert released(spy, OrderRelease(False, *PRIORS)).notes[:2] == WHOLE[:2]


def test_a_signal_with_no_stopper_left_to_see_is_resumed_all_the_same() -> None:
    spy = Cluster()
    del spy.spec(POD_PATH)["ephemeralContainers"]
    spy.states.clear()
    assert released(spy).notes[:2] == WHOLE[:2]


@pytest.mark.parametrize(
    ("state", "needed"),
    [
        (ended(0, "10:00:06", "10:00:07"), False),
        (ended(0, "10:00:05", "10:00:07"), True),  # the same second as the end of the stop
        (ended(0, "09:00:00", "09:00:01"), True),  # before the stop
        (ended(3, "10:00:06", "10:00:07"), True),
        ({"terminated": {"exitCode": 0}}, True),  # nobody can say when
    ],
)
def test_a_resume_counts_only_if_it_began_after_every_stop(
    state: dict[str, Any], needed: bool
) -> None:
    spy = Cluster()
    spy.spec(POD_PATH)["ephemeralContainers"].append({"name": CONT})
    spy.states[CONT] = state
    spy.resumes = [ended(0, "11:00:00", "11:00:01")]
    outcome = released(spy)
    assert outcome.ok
    assert ("PATCH", EPHEMERAL_PATH) in spy.writes() or not needed
    assert ("resume_not_needed" in outcome.notes) is not needed
    if needed:
        assert spy.calls[0][2][1]["value"]["name"] == f"br-cont-{SESSION}-2"


def test_a_resume_of_an_earlier_release_that_still_runs_is_waited_for() -> None:
    spy = Cluster()
    spy.spec(POD_PATH)["ephemeralContainers"].append({"name": CONT})
    spy.resumed = CONT
    spy.resumes = [RUNNING, RUNNING, RUNNING, ended(0, "11:00:00", "11:00:01")]
    outcome = released(spy)
    assert outcome.ok
    assert outcome.notes[:2] == ("resume_sent", "resume_not_needed")  # it may be what runs now
    assert ("PATCH", EPHEMERAL_PATH) not in spy.writes()


def test_a_resume_of_an_earlier_release_that_never_ends_is_not_done() -> None:
    spy = Cluster()
    spy.spec(POD_PATH)["ephemeralContainers"].append({"name": CONT})
    spy.resumed, spy.resumes = CONT, [RUNNING]
    outcome = released(spy)
    assert outcome.notes == ("resume_sent", "resume_not_done")
    assert spy.calls == []


def test_the_resumes_are_bounded_and_the_network_stays_closed() -> None:
    spy = Cluster()
    for attempt in (1, 2, 3):
        name = f"br-cont-{SESSION}-{attempt}"
        spy.spec(POD_PATH)["ephemeralContainers"].append({"name": name})
        spy.states[name] = ended(3)
    outcome = released(spy)
    assert (outcome.ok, outcome.notes) == (
        False,
        ("resume_sent", "release_cont_budget_exhausted"),
    )
    assert spy.calls == []


def test_a_stopper_that_has_not_ended_is_woken_and_waited_for() -> None:
    """The suspect may have stopped it: the resume wakes it, and it ends without signalling."""
    spy = Cluster()
    spy.states[STOP] = RUNNING
    reads: list[int] = []

    def before(method: str, path: str) -> None:
        if path == POD_PATH and spy.resumed is not None:
            reads.append(1)
            if len(reads) == 4:
                spy.states[STOP] = ended(10)

    spy.before = before
    assert released(spy).ok
    stuck = Cluster()
    stuck.states[STOP] = RUNNING
    outcome = released(stuck)
    assert outcome.notes == ("resume_sent", "resume_stopper_live")
    assert POLICY_PATH in stuck.objects


@pytest.mark.parametrize(
    "spec",
    [
        {"containers": []},
        {"securityContext": {}},
        {"securityContext": {"runAsUser": 0, "runAsGroup": 0}},
        {"securityContext": {"runAsUser": 61000, "runAsGroup": 61000}},
    ],
)
def test_a_pod_the_stopper_would_not_run_in_is_refused(spec: dict[str, Any]) -> None:
    spy = Cluster()
    spy.spec(POD_PATH).update(spec)
    outcome = released(spy)
    assert (outcome.ok, outcome.notes) == (False, ("resume_refused",))
    assert spy.calls == []


def test_a_refused_attach_sent_nothing() -> None:
    spy = Cluster()
    spy.queued[EPHEMERAL_PATH] = [Forbidden(403, "PATCH")]
    outcome = released(spy)
    assert (outcome.detail, outcome.notes) == ("release_not_complete", ("resume_refused",))


def test_a_resume_whose_answer_was_lost_may_have_been_sent() -> None:
    spy = Cluster()
    spy.queued[EPHEMERAL_PATH] = [KubeError("lost")]
    outcome = released(spy)
    assert outcome.notes == ("resume_sent", "resume_not_done")


def _queued(spy: Cluster, after: int, *errors: BaseException | None) -> None:
    """Once the resume is attached, the reads of the pod from the ``after``-th on answer these."""
    seen: list[int] = []
    rest = list(errors)

    def before(method: str, path: str) -> None:
        if (method, path) == ("GET", POD_PATH) and spy.resumed is not None:
            seen.append(1)
            if len(seen) >= after and rest:
                error = rest.pop(0)
                if error is not None:
                    raise error

    spy.before = before


def test_a_pod_that_goes_while_it_is_resumed_has_nothing_left_to_resume() -> None:
    for after in (1, 2):
        spy = Cluster()
        _queued(spy, after, NotFound(404, "GET"))
        outcome = released(spy)
        assert outcome.ok
        assert outcome.notes[:2] == ("resume_sent", "resume_not_applicable")
    spy = Cluster()
    spy.queued[EPHEMERAL_PATH] = [NotFound(404, "PATCH")]
    assert released(spy).notes[0] == "resume_not_applicable"  # nothing was sent


def test_a_pod_that_cannot_be_read_after_its_resume_is_not_resumed() -> None:
    spy = Cluster()
    _queued(spy, 2, KubeError("lost"))
    outcome = released(spy)
    assert outcome.notes == ("resume_sent", "resume_stopper_live")
    assert POLICY_PATH in spy.objects


def test_a_pod_that_ends_while_an_earlier_resume_is_waited_for() -> None:
    spy = Cluster()
    spy.spec(POD_PATH)["ephemeralContainers"].append({"name": CONT})
    spy.resumed, spy.resumes = CONT, [*[RUNNING] * 3, ended(0, "11:00:00", "11:00:01")]

    def before(method: str, path: str) -> None:
        if len(spy.resumes) == 1:
            spy.objects[POD_PATH]["status"]["phase"] = "Succeeded"  # type: ignore[index]

    spy.before = before
    assert released(spy).notes[:2] == ("resume_sent", "resume_not_applicable")


@pytest.mark.parametrize("started", ["yesterday", "2027-01-15T11:00:00", 7])
def test_a_time_that_cannot_be_compared_is_no_proof_of_a_resume(started: object) -> None:
    spy = Cluster()
    spy.resumes = [{"terminated": {"exitCode": 0, "startedAt": started}}]
    assert released(spy).notes == ("resume_sent", "resume_not_done")


def test_a_label_someone_removed_is_put_back_for_the_resume() -> None:
    """``bladerunner-stopper-attach`` admits a resume only on a pod with the session's label."""
    spy = Cluster()
    del spy.metadata(POD_PATH)["labels"][LABEL]
    outcome = released(spy)
    assert outcome.ok
    assert "quarantine_label_restored" in outcome.notes
    assert LABEL not in spy.metadata(POD_PATH)["labels"]
    spy = Cluster()
    del spy.metadata(POD_PATH)["labels"]
    assert released(spy).ok


def test_a_pod_in_quarantine_of_another_session_is_not_taken_from_it() -> None:
    spy = Cluster()
    other = "hs-fedcba9876543210"
    spy.metadata(POD_PATH)["labels"][LABEL] = other
    outcome = released(spy)
    assert outcome.notes == ("resume_refused",)
    assert spy.calls == []
    # With nothing to resume, the policy is ours and the label is not.
    outcome = released(spy, OrderRelease(False, *PRIORS)) if _forget_stoppers(spy) else outcome
    assert outcome.ok
    assert "quarantine_label_changed" in outcome.notes
    assert spy.metadata(POD_PATH)["labels"][LABEL] == other


def _forget_stoppers(spy: Cluster) -> bool:
    spy.spec(POD_PATH)["ephemeralContainers"] = []
    spy.states.clear()
    return True


def test_a_label_that_cannot_be_put_back_stops_the_release() -> None:
    spy = Cluster()
    del spy.metadata(POD_PATH)["labels"][LABEL]
    spy.queued[POD_PATH] = [Forbidden(403, "PATCH")]
    assert released(spy).notes == ("resume_refused",)


# --- what is gone or was replaced -----------------------------------------------------------------


@pytest.mark.parametrize("how", ["gone", "recreated"])
def test_a_replaced_pod_has_nothing_to_resume_and_the_rest_is_released(how: str) -> None:
    spy = Cluster()
    if how == "gone":
        del spy.objects[POD_PATH]
    else:
        spy.metadata(POD_PATH)["uid"] = "9999-eeee"
    outcome = released(spy)
    assert outcome.ok
    assert [code for code, _ in steps(outcome)] == [
        "resume_not_applicable",
        "isolation_policy_released",
        "quarantine_label_not_applicable",
        "gitops_not_needed",
        "deployment_released",
        "hpa_released",
    ]
    assert not any(path.startswith(POD_PATH) for _, path in spy.writes())


def test_a_pod_that_ended_has_nothing_to_resume() -> None:
    spy = Cluster()
    spy.objects[POD_PATH]["status"]["phase"] = "Failed"  # type: ignore[index]
    outcome = released(spy)
    assert outcome.ok
    assert outcome.notes[0] == "resume_not_applicable"
    assert LABEL not in spy.metadata(POD_PATH)["labels"]


@pytest.mark.parametrize("phase", ["Running", "Failed"])
def test_a_pod_being_deleted_keeps_its_isolation_until_it_is_gone(phase: str) -> None:
    """A process may outlive its pod's deletion: with the pod in Terminating, lifting the policy
    gave its open connection back the whole network (kind, 2026-12-20). Nothing is written."""
    spy = Cluster()
    spy.metadata(POD_PATH)["deletionTimestamp"] = "2026-12-20T10:00:00Z"
    spy.objects[POD_PATH]["status"]["phase"] = phase  # type: ignore[index]
    outcome = released(spy)
    assert outcome == Outcome(False, "release_not_complete", ("resume_pod_terminating",))
    assert steps(outcome) == [("resume_pod_terminating", False)]
    assert spy.writes() == []
    assert POLICY_PATH in spy.objects


def test_a_pod_whose_deletion_starts_after_its_resume_keeps_its_isolation() -> None:
    """The pod is read again just before the policy goes: a deletion that began meanwhile keeps
    it, with a code of the policy's step."""
    spy = Cluster()
    spy.resumes = [RUNNING, ended(0, "11:00:00", "11:00:01")]

    def before(method: str, path: str) -> None:
        if method == "GET" and path == POD_PATH and len(spy.resumes) == 1:
            spy.metadata(POD_PATH)["deletionTimestamp"] = "2026-12-20T10:00:00Z"

    spy.before = before
    outcome = released(spy)
    assert not outcome.ok
    assert steps(outcome) == [
        ("resume_unverified", True),
        ("isolation_policy_kept_pod_terminating", False),
    ]
    read = vocabulary.read_steps(outcome.notes)
    assert read is not None and "isolation" not in read.lifted
    assert ("DELETE", POLICY_PATH) not in spy.writes()


def test_a_pod_that_cannot_be_read_before_the_policy_goes_keeps_its_isolation() -> None:
    spy = Cluster()
    _queued(spy, 3, KubeError("lost"))  # the wait, the read after exit 0, then this one
    outcome = released(spy)
    assert steps(outcome) == [
        ("resume_unverified", True),
        ("isolation_policy_kept_pod_unread", False),
    ]
    assert POLICY_PATH in spy.objects
    assert ("DELETE", POLICY_PATH) not in spy.writes()


def test_a_pod_that_is_gone_before_the_policy_goes_is_released_as_any_other() -> None:
    """Gone from the API, its processes had no network with the policy or without it (kind)."""
    spy = Cluster()
    _queued(spy, 3, contain.ObjectGone("pod", "GET"))
    outcome = released(spy)
    assert [code for code, _ in steps(outcome)][:2] == [
        "resume_unverified",
        "isolation_policy_released",
    ]


def test_a_pod_its_replicaset_let_go_of_is_still_the_one_that_was_contained() -> None:
    """A pod whose labels were changed has no controller any more: its name and uid are the
    order's, so it is released as any other."""
    spy = Cluster()
    del spy.metadata(POD_PATH)["ownerReferences"]
    assert released(spy) == Outcome(True, "containment_released", WHOLE)


def test_a_stop_that_ended_after_the_resume_began_may_have_signalled_after_it() -> None:
    spy = Cluster()
    spy.states[STOP] = RUNNING

    def before(method: str, path: str) -> None:
        if path == POD_PATH and spy.resumed is not None:
            spy.states[STOP] = ended(0, "10:59:59", "11:00:02")

    spy.before = before
    assert released(spy).notes == ("resume_sent", "resume_not_done")


def test_a_recreated_hpa_is_not_the_one_that_was_pinned() -> None:
    spy = Cluster()
    spy.metadata(HPA_PATH)["uid"] = "9999-eeee"
    outcome = released(spy)
    assert outcome.ok
    assert outcome.notes[-1] == "hpa_release_not_applicable"
    assert ("PATCH", HPA_PATH) not in spy.writes()


@pytest.mark.parametrize(
    ("paths", "deployment"),
    [
        ((RS_PATH,), "deployment_released"),
        ((RS_PATH, DEPLOY_PATH, HPA_PATH, POD_PATH), "deployment_release_not_applicable"),
    ],
)
def test_owners_that_are_gone_do_not_keep_the_policy(paths: Sequence[str], deployment: str) -> None:
    """The workload was deleted: our policy is still ours to remove."""
    spy = Cluster()
    for path in paths:
        del spy.objects[path]
    outcome = released(spy)
    assert outcome.ok
    assert deployment in outcome.notes
    assert POLICY_PATH not in spy.objects


def test_a_scope_that_does_not_match_releases_nothing() -> None:
    spy = Cluster()
    spy.metadata(RS_PATH)["ownerReferences"][0]["uid"] = "9999-eeee"
    assert released(spy) == Outcome(False, "scope_mismatch")
    assert spy.calls == []


def test_a_scope_without_owners_has_no_pins_to_release() -> None:
    spy = Cluster()
    del spy.metadata(POD_PATH)["ownerReferences"]
    outcome = released(spy, OrderRelease(True), scope=OrderScope(FULL.pod))
    assert outcome.ok
    assert outcome.notes[-2:] == ("deployment_not_in_scope", "hpa_not_in_scope")


# --- the policy -----------------------------------------------------------------------------------


WIDE_FORM = OrderIsolation(WIDE, HASH)


def _replicas(spy: Cluster, status: dict[str, Any] | None, generation: int = 3) -> None:
    """The ReplicaSet's status as its controller writes it; None leaves no status at all."""
    replicaset = spy.objects[RS_PATH]
    replicaset["metadata"]["generation"] = generation  # type: ignore[index]
    if status is None:
        replicaset.pop("status", None)  # type: ignore[union-attr]
    else:
        replicaset["status"] = status  # type: ignore[index]


def test_the_wide_form_is_released_too() -> None:
    spy = Cluster(WIDE_FORM)
    _replicas(spy, {"observedGeneration": 3, "replicas": 1, "terminatingReplicas": 0})
    assert released(spy, isolation=WIDE_FORM).ok
    assert POLICY_PATH not in spy.objects


@pytest.mark.parametrize(
    ("status", "generation", "code"),
    [
        (
            {"observedGeneration": 3, "replicas": 0, "terminatingReplicas": 1},
            3,
            "isolation_policy_kept_replicas_terminating",
        ),
        ({"observedGeneration": 3, "replicas": 1}, 3, "isolation_policy_kept_replicas_unknown"),
        (
            {"observedGeneration": 2, "replicas": 1, "terminatingReplicas": 0},
            3,
            "isolation_policy_kept_replicas_unknown",
        ),
        (
            {"observedGeneration": 3, "terminatingReplicas": True},
            3,
            "isolation_policy_kept_replicas_unknown",
        ),
        (None, 3, "isolation_policy_kept_replicas_unknown"),
    ],
)
def test_the_wide_form_keeps_its_policy_while_a_replacement_may_be_terminating(
    status: dict[str, Any] | None, generation: int, code: str
) -> None:
    """The wide policy also isolates the replacements of the pod, which the release cannot list:
    their ReplicaSet must say, fresh, that none of them is being deleted (security review of
    a1c9aee, I-1: target gone, replacement in Terminating, policy deleted)."""
    spy = Cluster(WIDE_FORM)
    _replicas(spy, status, generation)
    outcome = released(spy, isolation=WIDE_FORM)
    assert not outcome.ok
    assert steps(outcome)[-1] == (code, False)
    assert POLICY_PATH in spy.objects
    assert ("DELETE", POLICY_PATH) not in spy.writes()


@pytest.mark.parametrize("how", ["gone", "unread"])
def test_the_wide_form_with_the_target_gone_needs_its_replicaset(how: str) -> None:
    spy = Cluster(WIDE_FORM)
    del spy.objects[POD_PATH]
    if how == "gone":
        del spy.objects[RS_PATH]
    else:
        reads: list[str] = []

        def before(method: str, path: str) -> None:
            if (method, path) == ("GET", RS_PATH):
                reads.append(path)
                if len(reads) > 1:  # the first is the check of the order's scope
                    raise KubeError("lost")

        spy.before = before
    outcome = released(spy, isolation=WIDE_FORM)
    assert steps(outcome) == [
        ("resume_not_applicable", True),
        ("isolation_policy_kept_replicas_unknown", False),
    ]
    assert POLICY_PATH in spy.objects


def test_the_wide_form_with_the_target_gone_and_no_replacement_deleted_is_released() -> None:
    spy = Cluster(WIDE_FORM)
    del spy.objects[POD_PATH]
    _replicas(spy, {"observedGeneration": 3, "replicas": 1, "terminatingReplicas": 0})
    outcome = released(spy, isolation=WIDE_FORM)
    assert outcome.ok
    assert POLICY_PATH not in spy.objects


@pytest.mark.parametrize("status", [None, {"observedGeneration": 3, "terminatingReplicas": 1}])
def test_a_policy_a_person_removed_is_not_kept_and_the_release_reaches_the_pins(
    status: dict[str, Any] | None,
) -> None:
    """Re-review 1 of d69cd54, RR1-I1: the runbook's way out of ``..._replicas_unknown`` is to
    delete the policy by hand and sign again, which must then end."""
    spy = Cluster(WIDE_FORM)
    del spy.objects[POD_PATH]
    del spy.objects[POLICY_PATH]
    _replicas(spy, status)
    outcome = released(spy, isolation=WIDE_FORM)
    assert outcome.ok
    assert [code for code, _ in steps(outcome)][:2] == [
        "resume_not_applicable",
        "isolation_policy_absent",
    ]
    assert spy.spec(DEPLOY_PATH)["paused"] is False


def test_a_policy_that_cannot_be_read_back_is_kept_by_the_replicas_check() -> None:
    spy = Cluster(WIDE_FORM)
    _replicas(spy, None)
    policy_reads: list[str] = []

    def before(method: str, path: str) -> None:
        if (method, path) == ("GET", POLICY_PATH):
            policy_reads.append(path)
            if len(policy_reads) == 1:
                raise KubeError("lost")

    spy.before = before
    outcome = released(spy, isolation=WIDE_FORM)
    assert steps(outcome)[-1] == ("isolation_policy_kept_replicas_unknown", False)
    assert POLICY_PATH in spy.objects


def test_the_narrow_form_does_not_read_the_replicaset() -> None:
    spy = Cluster()
    _replicas(spy, None)
    assert released(spy).ok
    assert ("GET", RS_PATH) not in [(m, p) for m, p, *_ in spy.calls]


def test_another_policy_under_our_name_is_left_in_place() -> None:
    spy = Cluster()
    spy.spec(POLICY_PATH)["selector"] = "all()"
    outcome = released(spy)
    assert not outcome.ok
    assert outcome.notes[-1] == "isolation_policy_differs"
    assert ("DELETE", POLICY_PATH) not in spy.writes()
    assert spy.metadata(POD_PATH)["labels"][LABEL] == SESSION


def test_a_policy_that_is_still_there_after_its_delete_is_not_released() -> None:
    spy = Cluster()
    spy.kept = True
    assert released(spy).notes[-1] == "isolation_policy_release_unverified"


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (Forbidden(403, "DELETE"), "isolation_policy_release_failed"),
        (contain.Conflict(409, "DELETE"), "isolation_policy_release_failed"),
        (KubeError("lost"), "isolation_policy_released"),  # its absence was read back
    ],
)
def test_a_delete_counts_only_by_what_is_read_after_it(error: BaseException, code: str) -> None:
    spy = Cluster()
    spy.delete_errors = [error]
    assert code in released(spy).notes


def test_a_policy_that_cannot_be_read_back_is_unverified() -> None:
    spy = Cluster()
    spy.delete_errors = [KubeError("lost")]
    reads: list[int] = []

    def before(method: str, path: str) -> None:
        if (method, path) == ("GET", POLICY_PATH):
            reads.append(1)
            if len(reads) > 2:  # whether it is there, then the read before its delete
                raise KubeError("unreachable")

    spy.before = before
    assert released(spy).notes[-1] == "isolation_policy_release_unverified"


def test_a_policy_that_cannot_be_read_is_left_and_said() -> None:
    spy = Cluster()

    def before(method: str, path: str) -> None:
        if path == POLICY_PATH:
            raise KubeError("unreachable")

    spy.before = before
    assert released(spy).notes[-1] == "isolation_policy_release_failed"


def test_only_a_release_may_delete_the_policy_and_it_attaches_no_stop() -> None:
    spy = Cluster()
    order = new_order(
        kind=KIND_ACT, session_id=SESSION, decision_id="dc-1", action="suspend", target=POD,
        now=NOW, scope=FULL, isolation=OrderIsolation(NARROW),
    )  # fmt: skip
    told: list[Exception] = []
    quiet = contain.ScopedCluster(spy, order, lambda _w: None, lambda: None, told.append)
    with pytest.raises(contain.ActionRefused, match="not_in_scope"):
        quiet.release_isolation()
    assert len(told) == 1
    order = new_order(
        kind=KIND_ACT, session_id=SESSION, decision_id="dc-2", action="release_containment",
        target=POD, now=NOW, scope=FULL, isolation=OrderIsolation(NARROW),
        release=OrderRelease(True),
    )  # fmt: skip
    release = contain.ScopedCluster(spy, order, lambda _w: None, lambda: None, told.append)
    with pytest.raises(contain.ActionRefused, match="not_in_scope"):
        release.attach_stopper({"name": f"br-stop-{SESSION}-2"})
    assert spy.calls == []


# --- the label ------------------------------------------------------------------------------------


def test_a_label_that_changes_meanwhile_is_read_again() -> None:
    spy = Cluster()
    spy.queued[POD_PATH] = [Unprocessable(422, "PATCH")]
    assert "quarantine_label_released" in released(spy).notes
    spy = Cluster()
    spy.queued[POD_PATH] = [KubeError("lost")]
    assert "quarantine_label_released" in released(spy).notes


def test_a_label_that_is_still_in_the_answer_is_not_released() -> None:
    class Deaf(Cluster):
        def patch(self, path: str, ops: list[dict[str, object]]) -> dict[str, Any]:
            if path == POD_PATH:
                self.calls.append(("PATCH", path, ops))
                return copy.deepcopy(self.objects[path])  # type: ignore[return-value]
            return super().patch(path, ops)

    assert released(Deaf()).notes[-1] == "quarantine_label_release_failed"


def test_a_pod_that_goes_before_its_label_is_restored() -> None:
    spy = Cluster()
    del spy.metadata(POD_PATH)["labels"][LABEL]
    spy.queued[POD_PATH] = [NotFound(404, "PATCH")]
    assert released(spy).notes[0] == "resume_not_applicable"


def test_a_label_that_cannot_be_removed_stops_the_release() -> None:
    spy = Cluster()
    spy.queued[POD_PATH] = [Forbidden(403, "PATCH")] * 2
    outcome = released(spy)
    assert outcome.notes[-1] == "quarantine_label_release_failed"
    assert ("PATCH", DEPLOY_PATH) not in spy.writes()


# --- the pins and the evidence --------------------------------------------------------------------


def test_a_deployment_that_was_paused_before_the_session_stays_paused() -> None:
    spy = Cluster()
    spy.metadata(DEPLOY_PATH)["annotations"][KEY] = '{"paused":true}'
    outcome = released(spy, OrderRelease(True, "deployment_prior_paused", PRIORS[1]))
    assert outcome.ok
    assert "deployment_left_paused" in outcome.notes
    assert spy.spec(DEPLOY_PATH)["paused"] is True
    assert KEY not in spy.metadata(DEPLOY_PATH)["annotations"]


def test_the_release_takes_the_evidence_over_the_annotation() -> None:
    """The annotation is on an object the suspect may write: it is only said to disagree."""
    spy = Cluster()
    spy.metadata(DEPLOY_PATH)["annotations"][KEY] = '{"paused":true}'
    spy.metadata(HPA_PATH)["annotations"][KEY] = '{"scaleDown":"Disabled","scaleUp":"Disabled"}'
    outcome = released(spy)
    assert outcome.ok
    assert {"deployment_record_differs", "hpa_record_differs"} <= set(outcome.notes)
    assert spy.spec(DEPLOY_PATH)["paused"] is False
    assert spy.spec(HPA_PATH)["behavior"]["scaleUp"] == {"selectPolicy": "Max"}


def test_a_pin_whose_prior_value_nobody_recorded_is_left_to_a_person() -> None:
    spy = Cluster()
    outcome = released(spy, OrderRelease(True))
    assert not outcome.ok
    assert steps(outcome)[4:] == [
        ("deployment_release_prior_unknown", False),
        ("hpa_release_prior_unknown", False),
    ]
    assert spy.spec(DEPLOY_PATH)["paused"] is True


@pytest.mark.parametrize("gone", [(DEPLOY_PATH,), (HPA_PATH,), (DEPLOY_PATH, HPA_PATH)])
def test_a_pin_nobody_answered_for_is_never_taken_for_absent(gone: Sequence[str]) -> None:
    """L-I1: the pin's answer was lost and somebody deleted the record: the object is held, by us
    for all we know, so the release is partial and a person looks."""
    spy = Cluster()
    for path in gone:
        del spy.metadata(path)["annotations"][KEY]
    outcome = released(spy, OrderRelease(True, uncertain=("deployment", "hpa")))
    assert not outcome.ok
    assert steps(outcome)[4:] == [
        ("deployment_release_prior_unknown", False),
        ("hpa_release_prior_unknown", False),
    ]
    assert spy.spec(DEPLOY_PATH)["paused"] is True


def test_a_pin_nobody_answered_for_is_done_once_a_person_undid_it() -> None:
    spy = Cluster()
    for path in (DEPLOY_PATH, HPA_PATH):
        del spy.metadata(path)["annotations"][KEY]
    spy.spec(DEPLOY_PATH)["paused"] = False
    del spy.spec(HPA_PATH)["behavior"]
    outcome = released(spy, OrderRelease(True, uncertain=("deployment", "hpa")))
    assert outcome.ok
    assert steps(outcome)[4:] == [("deployment_pin_absent", True), ("hpa_pin_absent", True)]


def test_what_the_session_never_pinned_is_left_held_and_said() -> None:
    """Only an isolation was applied: a pause of the owner's is not ours, but it is declared."""
    spy = Cluster()
    for path in (DEPLOY_PATH, HPA_PATH):
        del spy.metadata(path)["annotations"][KEY]
    outcome = released(spy, OrderRelease(True))
    assert outcome.ok
    assert steps(outcome)[4:] == [("deployment_pin_absent", True), ("hpa_pin_absent", True)]
    assert {"deployment_still_paused", "hpa_still_disabled"} <= set(outcome.notes)
    assert spy.spec(DEPLOY_PATH)["paused"] is True


def test_a_record_somebody_deleted_has_its_own_code_and_the_evidence_rules() -> None:
    """M-7: whoever paused the object since would lose that pause, so a person must see it."""
    spy = Cluster()
    for path in (DEPLOY_PATH, HPA_PATH):
        del spy.metadata(path)["annotations"][KEY]
    outcome = released(spy)
    assert outcome.ok
    assert {"deployment_record_missing", "hpa_record_missing"} <= set(outcome.notes)
    assert not {"deployment_record_differs", "hpa_record_differs"} & set(outcome.notes)
    assert spy.spec(DEPLOY_PATH)["paused"] is False


def test_with_no_record_what_was_held_before_the_session_is_left_so_and_said() -> None:
    spy = Cluster()
    for path in (DEPLOY_PATH, HPA_PATH):
        del spy.metadata(path)["annotations"][KEY]
    both = "hpa_prior_up_disabled_down_disabled"
    outcome = released(spy, OrderRelease(True, "deployment_prior_paused", both))
    assert outcome.ok
    assert steps(outcome)[4:] == [("deployment_left_paused", True), ("hpa_left_disabled", True)]
    assert spy.spec(DEPLOY_PATH)["paused"] is True


def test_a_release_says_the_scale_it_finds_and_leaves_it() -> None:
    spy = Cluster()
    spy.spec(DEPLOY_PATH)["replicas"] = 50
    spy.spec(HPA_PATH).update({"minReplicas": 9, "maxReplicas": 99})
    outcome = released(spy)
    assert outcome.ok
    assert {"deployment_replicas_50", "hpa_bounds_9_99"} <= set(outcome.notes)
    assert spy.spec(DEPLOY_PATH)["replicas"] == 50
    assert (spy.spec(HPA_PATH)["minReplicas"], spy.spec(HPA_PATH)["maxReplicas"]) == (9, 99)


@pytest.mark.parametrize(
    "uncertain", [("pod",), ("hpa", "deployment"), ("hpa", "hpa"), "hpa", ["hpa"]]
)
def test_an_order_names_the_uncertain_pins_once_and_in_order(uncertain: Any) -> None:
    with pytest.raises(ValueError, match="malformed release"):
        OrderRelease(True, uncertain=uncertain)


# --- the whole ------------------------------------------------------------------------------------


def test_every_code_the_release_gives_is_in_the_vocabulary() -> None:
    names = {"STEPS", "CODES", "RELEASED", "NOT_COMPLETE", "RESUME_SENT", "LABEL_RESTORED"}
    codes = {
        value for name, value in vars(vocabulary).items() if name.isupper() and name not in names
        and type(value) is str and not name.startswith(("PIN_", "GITOPS_"))
    }  # fmt: skip
    assert codes <= set(vocabulary.CODES)
    gitops = {value for name, value in vars(pins).items() if name.startswith("GITOPS_")}
    assert gitops == set(vocabulary.GITOPS_CODES)
    for code in pins.RELEASED | pins.RELEASE_FAILURES:
        assert code in vocabulary.CODES
        assert vocabulary.CODES[code].done is (code in pins.RELEASED)
    assert suspend.RESUME_UNVERIFIED == vocabulary.RESUME_UNVERIFIED
    assert suspend.RESUME_STOPPER_LIVE == vocabulary.STOPPER_LIVE
    assert suspend.RESUME_NOT_DONE == vocabulary.RESUME_NOT_DONE


def test_a_release_past_its_deadline_keeps_what_it_did() -> None:
    spy, clocks = Cluster(), _Clocks()

    def before(method: str, path: str) -> None:
        if (method, path) == ("DELETE", POLICY_PATH):
            clocks.advance(100)

    spy.before = before
    outcome = actuator(spy, clocks).perform(envelope())
    assert outcome.detail == "partial_deadline_exceeded"
    assert outcome.notes == WHOLE[:2]


def test_a_canceled_release_makes_no_further_call() -> None:
    spy = Cluster()
    made = actuator(spy)

    def before(method: str, path: str) -> None:
        if (method, path) == ("DELETE", POLICY_PATH):
            assert made.perform(envelope(action=CANCEL_ACTION)).detail == "canceled_late"

    spy.before = before
    outcome = made.perform(envelope())
    assert (outcome.detail, outcome.notes) == ("canceled_partial", WHOLE[:2])
    assert spy.metadata(POD_PATH)["labels"][LABEL] == SESSION


def test_without_rights_nothing_is_released() -> None:
    spy = Cluster()
    spy.review = {"status": {"allowed": False}}
    assert released(spy) == Outcome(False, "contain_not_bound")
    assert spy.calls == []


def test_the_same_signed_order_is_good_once() -> None:
    spy = Cluster()
    made, order = actuator(spy), envelope()
    assert made.perform(order).ok
    assert not made.perform(order).ok


def test_the_fake_applies_patches_as_the_api_does() -> None:
    assert _apply({"a": {"b": 1}}, [{"op": "remove", "path": "/a/b"}]) == {"a": {}}
