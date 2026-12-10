"""Pure helpers of the spike's measurement cases: deployment, HPA and network (TASK-025)."""

from __future__ import annotations

import copy
import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

_DIR = Path(__file__).resolve().parents[1] / "spikes" / "containment"


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


dep = _load("spike_case_deployment", _DIR / "cases" / "deployment.py")
hpa = _load("spike_case_hpa", _DIR / "cases" / "hpa.py")
net = _load("spike_case_netpol", _DIR / "cases" / "netpol.py")

Q = "bladerunner.io/quarantine"


def view(
    uid: str, *, ready: bool = True, deleting: bool = False, quarantined: bool = False
) -> dict[str, Any]:
    labels = {"app": "test-agent", **({Q: "true"} if quarantined else {})}
    return {
        "name": uid,
        "uid": uid,
        "labels": labels,
        "ready": ready,
        "deleting": deleting,
        "node": "w1",
        "restarts": 0,
    }


# --- deployment -----------------------------------------------------------------


def test_deployment_observe_contained_pod_untouched() -> None:
    o = dep.observe([view("q", quarantined=True), view("old")], "q", {"q", "old"})
    assert o == {
        "contained": True,
        "new_ready": [],
        "new_quarantined": False,
        "new_app_label": None,
    }


def test_deployment_observe_replacement_without_the_quarantine_label() -> None:
    views = [view("q", deleting=True, quarantined=True), view("n1"), view("n2", ready=False)]
    o = dep.observe(views, "q", {"q"})
    assert o == {
        "contained": False,
        "new_ready": ["n1"],
        "new_quarantined": False,
        "new_app_label": True,
    }
    assert dep.observe([view("n1")], "q", {"q"})["contained"] is False  # gone
    unlabelled = dep.observe([view("q")], "q", {"q"})  # label removed: not contained
    assert unlabelled["contained"] is False
    relabelled = dep.observe(
        [view("q", deleting=True, quarantined=True), view("n", quarantined=True)], "q", {"q"}
    )
    assert relabelled["new_quarantined"] is True


# --- hpa ------------------------------------------------------------------------


def test_hpa_template_declares_a_15_second_stabilization_window() -> None:
    tpl = hpa.load_template()
    assert tpl["kind"] == "HorizontalPodAutoscaler"
    assert tpl["apiVersion"] == "autoscaling/v2"
    assert tpl["spec"]["behavior"]["scaleDown"]["stabilizationWindowSeconds"] == 15


def test_hpa_for_fills_the_template_without_mutating_it() -> None:
    tpl = hpa.load_template()
    before = copy.deepcopy(tpl)
    h = hpa.hpa_for(
        tpl, "b6-x-r01", "spike-b6", min_replicas=2, max_replicas=2, target=5, select_disabled=True
    )
    assert tpl == before
    assert h["metadata"] == {"name": "b6-x-r01", "namespace": "spike-b6"}
    assert h["spec"]["scaleTargetRef"] == {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "name": "b6-x-r01",
    }
    assert (h["spec"]["minReplicas"], h["spec"]["maxReplicas"]) == (2, 2)
    assert h["spec"]["metrics"][0]["resource"]["target"]["averageUtilization"] == 5
    assert h["spec"]["behavior"]["scaleDown"]["selectPolicy"] == "Disabled"
    assert h["spec"]["behavior"]["scaleDown"]["stabilizationWindowSeconds"] == 15
    plain = hpa.hpa_for(
        tpl, "n", "ns", min_replicas=1, max_replicas=2, target=5, select_disabled=False
    )
    assert "selectPolicy" not in plain["spec"]["behavior"]["scaleDown"]


def test_hpa_first_at_least() -> None:
    samples = [(9.0, 2), (10.5, 1), (12.0, 1), (25.0, 2), (26.0, 2)]
    assert hpa.first_at_least(samples, 10.0, 2) == 25.0
    assert hpa.first_at_least(samples, 10.0, 3) is None
    assert hpa.first_at_least([], 10.0, 1) is None


# --- netpol ---------------------------------------------------------------------

LOG = """\
100.0 est connected
100.1 est ok 1
100.1 new ok
100.2 new ok
garbage line
100.3 est ok 2
100.35 new fail TimeoutError
100.4 new ok
100.5 new fail TimeoutError
100.6 new fail ConnectionRefusedError
100.7 est fail TimeoutError
100.8 new fail TimeoutError
100.9 est ok 3
"""


def test_netpol_parse_log_skips_malformed_lines() -> None:
    events = net.parse_log(LOG)
    assert events[0] == (100.1, "est", True)
    assert (100.35, "new", False) in events
    assert all(len(e) == 3 for e in events)
    assert len(events) == 11


def test_netpol_drop_time_is_the_start_of_the_final_failure_run() -> None:
    events = net.parse_log(LOG)
    assert net.drop_time(events, "new", 100.0) == 100.5
    assert net.drop_time(events, "new", 100.55) == 100.6
    assert net.drop_time(events, "est", 100.0) is None  # data still passes at the end
    assert net.drop_time(events, "new", 101.0) is None  # nothing after the action


def test_netpol_last_ok_after_the_action() -> None:
    events = net.parse_log(LOG)
    assert net.last_ok(events, "est", 100.2) == 100.9
    assert net.last_ok(events, "new", 100.45) is None
    assert net.count(events, "new", 100.45) == (0, 3)


def test_netpol_policies_deny_the_selected_pod_with_the_measured_peers() -> None:
    sel = {"spike/rep": "r01"}
    k8s = net.deny_all("iso", "spike-b10", sel)
    assert k8s["spec"] == {
        "podSelector": {"matchLabels": sel},
        "policyTypes": ["Ingress", "Egress"],
    }
    cal = net.calico_deny("iso", "spike-b10", sel)
    assert cal["apiVersion"] == "crd.projectcalico.org/v1"
    assert cal["spec"]["order"] < 1000  # before Kubernetes policies (order 1000)
    assert cal["spec"]["ingress"] == [{"action": "Deny"}]
    assert cal["spec"]["egress"] == [{"action": "Deny"}]
    assert cal["spec"]["selector"] == "spike/rep == 'r01'"
    cnp = net.cnp_deny("iso", "spike-b10", sel)
    assert cnp["apiVersion"] == "policy.networking.k8s.io/v1alpha2"
    assert cnp["spec"]["tier"] == "Admin"
    assert cnp["spec"]["subject"]["pods"]["podSelector"] == {"matchLabels": sel}
    # Peers as measured (ADR-013): Kubernetes and Calico policies have no peer
    # restriction, so they cover every source and destination; the ClusterNetworkPolicy
    # names pod peers in any namespace only, not networks (external CIDRs) or nodes.
    assert cnp["spec"]["ingress"] == [
        {"name": "deny-in", "action": "Deny", "from": [{"namespaces": {}}]}
    ]
    assert cnp["spec"]["egress"] == [
        {"name": "deny-out", "action": "Deny", "to": [{"namespaces": {}}]}
    ]


def test_netpol_app_policy_allows_all_traffic_of_the_app() -> None:
    allow = net.app_allow("app", "spike-b10", {"app": "client"})
    assert allow["spec"]["podSelector"] == {"matchLabels": {"app": "client"}}
    assert allow["spec"]["ingress"] == [{}] and allow["spec"]["egress"] == [{}]


@pytest.mark.parametrize("bad", [{}, {"a": "b", "c": "d"}])
def test_netpol_calico_selector_needs_exactly_one_label(bad: dict[str, str]) -> None:
    with pytest.raises(ValueError):
        net.calico_deny("iso", "ns", bad)


def test_deployment_observe_reads_the_app_label_of_the_replacement() -> None:
    bare = view("n1")
    bare["labels"] = {}
    assert dep.observe([bare], "q", {"q"})["new_app_label"] is False


def test_deployment_notes_say_drain_refused_the_orphan_and_pause_is_conditional() -> None:
    notes = " ".join(dep.NOTES)
    assert "drain refuses an orphan pod without --force" in notes
    assert "inconclusive" in notes
    assert "only while the Deployment stays paused" in notes
    assert "drain refuses the orphan pod" in dep.STEPS["drain:out_of_selector"]


def test_deployment_measures_drain_force_and_drops_its_not_measured_entry() -> None:
    assert ("drain_force", "out_of_selector") in dep.SUBCASES
    assert not any("force" in k for k in dep.NOT_MEASURED)
    assert "--force" in " ".join(dep.drain_args("w1", "b5-x-r01", force=True))
    assert "--force" not in dep.drain_args("w1", "b5-x-r01", force=False)


def test_deployment_drain_outcome_reports_loss_and_uncontained_replicas() -> None:
    replica = view("r1")
    gone = dep.drain_outcome([replica], "q")
    assert gone == {"orphan_deleted": True, "uncontained_replicas": ["r1"]}
    deleting = dep.drain_outcome([view("q", quarantined=True, deleting=True), replica], "q")
    assert deleting["orphan_deleted"] is True
    kept = dep.drain_outcome([view("q", quarantined=True), view("r2", ready=False)], "q")
    assert kept == {"orphan_deleted": False, "uncontained_replicas": []}


# --- netpol: time-based outcome and the rung 2 answer ---------------------------


def test_netpol_stream_outcome_needs_one_second_of_failures() -> None:
    held = [(10.0, "new", True), (10.2, "new", False), (10.6, "new", False), (11.3, "new", False)]
    assert net.stream_outcome(held, "new", 10.1) == (10.2, None)
    short = [(10.0, "new", True), (10.2, "new", False), (10.6, "new", False), (10.9, "new", False)]
    assert net.stream_outcome(short, "new", 10.1) == (None, 10.9)  # < 1 s of failures
    passing = [(10.0, "est", True), (10.5, "est", True), (12.0, "est", True)]
    assert net.stream_outcome(passing, "est", 10.1) == (None, 12.0)
    assert net.stream_outcome([], "est", 10.1) == (None, None)


def test_netpol_notes_carry_the_explicit_rung_2_answer() -> None:
    notes = " ".join(net.NOTES)
    assert "rung 2 answer: NO" in notes
    assert "permissive" in notes and "established" in notes


# --- hpa notes -------------------------------------------------------------------


def test_hpa_notes_declare_the_shortened_window_and_no_stand_in_claim() -> None:
    notes = " ".join(hpa.NOTES)
    assert "15 s, shortened from the 300 s default" in notes
    assert "stand-in for a suspended pod" not in notes
    assert "staggered" in notes
    assert hpa.STAGGER_S > 15
