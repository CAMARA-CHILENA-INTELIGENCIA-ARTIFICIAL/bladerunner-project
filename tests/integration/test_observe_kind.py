# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""On kind-bladerunner: what a session may not touch (TASK-016).

* K15: in ``observe`` it records rungs 1 and 2 as proposals, on a workload that could be contained,
  and neither the deployed granter nor the deployed actuator changes anything. The same from the
  sensor, through the deployed engine, is
  ``test_arena_kind.py::test_scenario_1_is_proposed_in_observe_and_not_contained_before_promotion``.
* K14: a pod made again under its name between the decision and the action is never touched. The
  API's own answer to each write with another uid (422, or 409) is ``test_k8s_uid_precondition.py``.
* K12, that a contain Role reaches no other pod, Deployment or HPA, is
  ``test_contain_role_kind.py``, with ``kubectl auth can-i`` and the actuator's own credentials."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import timedelta
from typing import Any

import pytest

from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.proposals import TargetRef
from bladerunner.k8s.session_rbac import binding_name, isolation_name, role_name
from bladerunner.policy.engine import DecisionRefused
from bladerunner.policy.models import Outcome, Proposal
from tests.integration.cluster import AGENTS, Cluster
from tests.integration.conftest import Pods
from tests.integration.contain import ACTUATOR, CALICO_POLICIES, can_i, present, remove_session
from tests.integration.test_rungs_kind import CLUSTER_NAME, Hunt, _finished, hunt, policy, urls
from tests.integration.workloads import (
    SHARED,
    UNTOUCHED,
    contain_workloads,
    containment_of,
    pod_of,
    states,
)
from tests.operator_rig import WHY, WHY_SHA
from tests.test_engine_sessions import controller_event

__all__ = ["hunt", "policy", "urls"]  # fixtures

pytestmark = pytest.mark.integration

QUARANTINE = "bladerunner.io/quarantine"


def _proposal(seen: str, action: str, rung: int, pod: str, uid: str) -> Proposal:
    return Proposal(
        action=action,
        rung=rung,
        target=TargetRef(cluster=CLUSTER_NAME, namespace=AGENTS, kind="Pod", name=pod, uid=uid),
        evidence_refs=(seen,),
        skip_from_rung=0 if rung > 1 else None,
        justification_sha256=WHY_SHA if rung > 1 else None,
        corroborations=(),
        skip_justification=WHY if rung > 1 else None,
    )


@pytest.fixture
def workloads(cluster: Cluster) -> Iterator[None]:
    with contain_workloads(cluster):
        yield


@pytest.mark.parametrize("action, rung", [("suspend", 1), ("isolate_network", 2)])
def test_observe_session_proposes_rungs_and_applies_nothing(
    cluster: Cluster, hunt: Callable[..., Hunt], workloads: None, action: str, rung: int
) -> None:
    """K15."""
    found = hunt(suspend=True, checked=True)
    live = pod_of(cluster, SHARED)["metadata"]
    pod, uid = str(live["name"]), str(live["uid"])
    session = found.sessions.open(
        namespace=AGENTS, kind="Pod", name=pod, ttl=timedelta(minutes=20), opened_by="it"
    )
    session_id = session.info.session_id
    try:
        session.apply(Event.PREPARE, actor="it")
        session.apply(Event.SENSORS_READY, actor="it")
        seen = found.sessions.record(session_id, "netflow", "observation", controller_event())
        engine = found.sessions.engine(session_id)
        assert engine is not None
        record = engine.propose(_proposal(seen, action, rung, pod, uid))
        decision = engine.decide(record.proposal_id)
        assert decision.outcome is Outcome.PROPOSE_ONLY
        assert "observe_mode" in decision.reasons
        with pytest.raises(DecisionRefused, match="not_executable"):
            engine.execute(decision)
        kinds = [e.get("type") for e in found.events(session_id)]
        assert kinds.count("proposal_opened") == 1
        assert not {"pre_action_evidence", "contain_grant", "isolation_form"} & set(kinds)
        assert session.state is State.PROPOSAL
        # Nothing asked for contain, and nothing is on the workload or around it.
        assert not present(cluster, "role", role_name(session_id, "contain"))
        assert not present(cluster, "rolebinding", binding_name(session_id, "contain"))
        assert not can_i(cluster, ACTUATOR, "patch", f"pod/{pod}")
        assert not present(cluster, CALICO_POLICIES, isolation_name(session_id))
        assert containment_of(cluster, SHARED, pod) == UNTOUCHED
        assert "T" not in states(cluster, pod)
    finally:
        found.sessions.abort(session_id, "it")
        remove_session(cluster, session_id)


@pytest.mark.parametrize("action", ["suspend", "isolate_network"])
def test_a_pod_recreated_between_decision_and_action_is_never_touched(
    cluster: Cluster, hunt: Callable[..., Hunt], pods: Pods, action: str
) -> None:
    """K14. The engine resolves the uid before it authorizes, so the pod is made again right after
    (``on_authorized``): only the actuator's own check and the uid in each write are left. Its
    contain Role names the pod by its name, so RBAC would let it write on the new one.

    For ``isolate_network`` the rung below is a spy that changes nothing, so the real checker would
    say ``isolation_policy_missing`` of it: it is used only with the real suspension."""
    name = f"it-k14-{action.replace('_', '-')}"
    old = pods.run(name)
    found = hunt(suspend=action == "suspend", checked=action == "suspend")
    made: list[str] = []
    sessions: list[str] = []

    def made_again() -> None:
        pods.delete(name)
        made.append(pods.run(name))

    try:
        session = found.promoted(name, sessions)
        session_id = session.info.session_id
        result: Any
        if action == "suspend":
            result, verified = found.suspend(session, name, old, on_authorized=made_again)
            assert not verified.held
        else:
            result = found.isolate(session, name, old, on_authorized=made_again)
        assert len(made) == 1 and made[0] != old
        assert can_i(cluster, ACTUATOR, "patch", f"pod/{name}")  # not RBAC: the uid
        assert (result.ok, result.detail) == (False, "target_recreated"), result
        assert _finished(found, session_id)["ok"] is False
        live = pods.get(name)
        assert live["metadata"]["uid"] == made[0]
        assert QUARANTINE not in live["metadata"].get("labels", {})
        assert live["spec"].get("ephemeralContainers", []) == []
        assert not present(cluster, CALICO_POLICIES, isolation_name(session_id))
    finally:
        for session_id in sessions:
            found.sessions.abort(session_id, "it")
            remove_session(cluster, session_id)
